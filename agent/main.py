from __future__ import annotations

import hmac
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from app import __version__
from app.docker_service import DockerService


class RepoCredentials(BaseModel):
    repo_type: str = Field(..., pattern="^(local|s3)$")
    uri: str
    s3_region: str = ""
    s3_access_key: str = ""
    s3_secret_key: str = ""
    restic_password: str


class AgentBackupRequest(BaseModel):
    job_name: str
    selection_mode: str = Field(..., pattern="^(containers|stacks|all)$")
    targets: list[str] = Field(default_factory=list)
    consistency_mode: str = Field(default="hot", pattern="^(hot|stop)$")
    pre_hook_cmd: str = ""
    post_hook_cmd: str = ""
    tags: list[str] = Field(default_factory=list)
    repo: RepoCredentials


def _build_restic_env(repo: RepoCredentials) -> dict[str, str]:
    env = os.environ.copy()
    env["RESTIC_REPOSITORY"] = repo.uri
    env["RESTIC_PASSWORD"] = repo.restic_password
    if repo.repo_type == "s3":
        if repo.s3_access_key:
            env["AWS_ACCESS_KEY_ID"] = repo.s3_access_key
        if repo.s3_secret_key:
            env["AWS_SECRET_ACCESS_KEY"] = repo.s3_secret_key
        if repo.s3_region:
            env["AWS_DEFAULT_REGION"] = repo.s3_region
    return env


def _run_restic(restic_bin: str, args: list[str], env: dict[str, str], timeout: int = 3600) -> subprocess.CompletedProcess[str]:
    return subprocess.run([restic_bin, *args], env=env, capture_output=True, text=True, timeout=timeout)


def _require_agent_token(authorization: str | None = Header(default=None)) -> None:
    expected = os.getenv("LANTERNA_AGENT_TOKEN", "").strip()
    if not expected:
        raise HTTPException(status_code=503, detail="LANTERNA_AGENT_TOKEN non configurato sull'agent.")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token agent mancante.")
    provided = authorization.split(" ", 1)[1].strip()
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token agent non valido.")


def create_agent_app() -> FastAPI:
    host_root = Path(os.getenv("LANTERNA_HOST_ROOT", "/host/rootfs"))
    staging_root = Path(os.getenv("LANTERNA_AGENT_STAGING", "/tmp/lanterna-agent-staging"))
    staging_root.mkdir(parents=True, exist_ok=True)
    restic_bin = os.getenv("RESTIC_BIN", "restic").strip() or "restic"

    docker_svc = DockerService(host_root)
    app = FastAPI(title="Lanterna Agent", version=__version__)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "role": "agent"}

    @app.get("/discovery", dependencies=[Depends(_require_agent_token)])
    def discovery() -> dict[str, Any]:
        return docker_svc.list_containers_and_stacks()

    @app.post("/backup", dependencies=[Depends(_require_agent_token)])
    def run_backup(req: AgentBackupRequest) -> dict[str, Any]:
        logs: list[str] = [f"[Agent] Avvio backup remoto job '{req.job_name}'"]
        stopped_containers: list[Any] = []
        staging_dir = staging_root / f"run_{uuid.uuid4().hex[:10]}"
        env = _build_restic_env(req.repo)

        try:
            # 1. Verify / init Restic repository
            chk = _run_restic(restic_bin, ["snapshots", "--json"], env, timeout=60)
            if chk.returncode != 0:
                init_p = _run_restic(restic_bin, ["init"], env, timeout=60)
                if init_p.returncode != 0:
                    raise RuntimeError(f"Repository non accessibile: {(init_p.stderr or init_p.stdout).strip()}")
                logs.append("[Agent][Restic] Repository inizializzato.")
            else:
                logs.append("[Agent][Restic] Connessione al repository verificata.")

            # 2. Discover target containers on this node
            containers = docker_svc.resolve_target_containers(req.selection_mode, req.targets)
            if not containers:
                raise RuntimeError("Nessun container trovato su questo nodo per i criteri del job.")
            logs.append(f"[Agent][Docker] Container selezionati ({len(containers)}): {', '.join(c.name for c in containers)}")

            # 3. Pre-hooks
            if req.pre_hook_cmd:
                logs.append(f"[Agent][Hook] Pre-hook: {req.pre_hook_cmd}")
                hp = subprocess.run(req.pre_hook_cmd, shell=True, capture_output=True, text=True, timeout=300)
                if hp.returncode != 0:
                    raise RuntimeError(f"Pre-hook fallito: {(hp.stderr or hp.stdout).strip()}")

            for c in containers:
                lbl_hook = (c.attrs.get("Config", {}).get("Labels") or {}).get("lanterna.pre_backup", "")
                if lbl_hook and c.status == "running":
                    logs.append(f"[Agent][Hook] Pre-backup container {c.name}: {lbl_hook}")
                    docker_svc.run_container_hook(c, lbl_hook)

            # 4. Consistency stop
            if req.consistency_mode == "stop":
                for c in containers:
                    c.reload()
                    if c.status == "running":
                        logs.append(f"[Agent][Consistency] Arresto temporaneo '{c.name}'...")
                        c.stop(timeout=25)
                        stopped_containers.append(c)

            # 5. Prepare sources & run Restic backup
            backup_paths = docker_svc.prepare_backup_sources(containers, staging_dir, logs)
            cmd_args = ["backup", "--json", *backup_paths]
            for t in req.tags:
                cmd_args.extend(["--tag", t])

            bkp = _run_restic(restic_bin, cmd_args, env, timeout=3600)
            if bkp.returncode != 0:
                raise RuntimeError((bkp.stderr or bkp.stdout).strip() or "Errore Restic backup")

            snapshot_id = None
            summary = "Backup completato."
            for line in bkp.stdout.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                    if ev.get("message_type") == "summary":
                        snapshot_id = ev.get("snapshot_id")
                        files_new = ev.get("files_new", 0)
                        files_chg = ev.get("files_changed", 0)
                        summary = f"Snapshot {str(snapshot_id or '')[:8]} (nuovi: {files_new}, modificati: {files_chg})."
                except json.JSONDecodeError:
                    continue
            logs.append(f"[Agent][Restic] {summary}")

            # 6. Restart stopped containers
            while stopped_containers:
                c = stopped_containers.pop()
                logs.append(f"[Agent][Consistency] Riavvio '{c.name}'...")
                c.start()

            # 7. Post-hook
            if req.post_hook_cmd:
                logs.append(f"[Agent][Hook] Post-hook: {req.post_hook_cmd}")
                subprocess.run(req.post_hook_cmd, shell=True, capture_output=True, text=True, timeout=300)

            return {
                "ok": True,
                "snapshot_id": snapshot_id,
                "containers_count": len(containers),
                "logs": logs,
            }
        except Exception as exc:
            logs.append(f"[Agent][ERRORE] {exc}")
            while stopped_containers:
                c = stopped_containers.pop()
                try:
                    logs.append(f"[Agent][Recovery] Riavvio '{c.name}'...")
                    c.start()
                except Exception as r_exc:
                    logs.append(f"[Agent][CRITICO] Impossibile riavviare '{c.name}': {r_exc}")
            raise HTTPException(status_code=500, detail={"message": str(exc), "logs": logs}) from exc
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

    return app


app = create_agent_app()
