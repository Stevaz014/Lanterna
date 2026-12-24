from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app import __version__
from app.auth import COOKIE_NAME, require_user, resolve_current_user, verify_credentials
from app.config import Settings, get_settings
from app.crypto import SecretVault
from app.db import Database
from app.docker_service import DockerService
from app.notifications import NotificationError, NotificationService
from app.restic_service import ResticError, ResticService
from app.scheduler import BackupOrchestrator


# ---- Pydantic Schemas ----
class LoginPayload(BaseModel):
    username: str
    password: str


class RepositoryCreatePayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    repo_type: str = Field(..., pattern="^(local|s3)$")
    uri: str = Field(..., min_length=2)
    s3_region: str = ""
    s3_access_key: str = ""
    s3_secret_key: str = ""
    restic_password: str = Field(..., min_length=6)
    auto_init: bool = True


class RepositoryUpdatePayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    repo_type: str = Field(..., pattern="^(local|s3)$")
    uri: str = Field(..., min_length=2)
    s3_region: str = ""
    s3_access_key: str = ""
    s3_secret_key: str = ""
    restic_password: str = ""
    auto_init: bool = False


class JobPayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    repository_id: int
    secondary_repository_id: int | None = None
    node_id: int | None = None
    selection_mode: str = Field(..., pattern="^(containers|stacks|all)$")
    targets: list[str] = Field(default_factory=list)
    consistency_mode: str = Field(default="hot", pattern="^(hot|stop)$")
    pre_hook_cmd: str = ""
    post_hook_cmd: str = ""
    cron_expr: str = Field(..., min_length=9, max_length=60)
    enabled: bool = True
    keep_last: int = Field(default=7, ge=0, le=365)
    keep_daily: int = Field(default=7, ge=0, le=365)
    keep_weekly: int = Field(default=4, ge=0, le=104)
    keep_monthly: int = Field(default=6, ge=0, le=120)
    prune_after: bool = True


class RestorePayload(BaseModel):
    target_path: str = Field(default="/restore", min_length=2)


class NodeCreatePayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    url: str = Field(..., min_length=7, max_length=255)
    token: str = Field(..., min_length=6, max_length=255)


class NotificationSettingsPayload(BaseModel):
    smtp_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_security: str = Field(default="starttls", pattern="^(starttls|ssl|none)$")
    smtp_user: str = ""
    smtp_password: str = ""
    clear_smtp_password: bool = False
    smtp_from: str = ""
    smtp_to: str = ""
    smtp_notify_on: str = Field(default="always", pattern="^(always|failure|success)$")

    snmp_enabled: bool = False
    snmp_host: str = ""
    snmp_port: int = Field(default=162, ge=1, le=65535)
    snmp_community: str = "public"
    snmp_enterprise_oid: str = "1.3.6.1.4.1.99999.1"
    snmp_notify_on: str = Field(default="always", pattern="^(always|failure|success)$")

    zabbix_enabled: bool = False
    zabbix_host: str = ""
    zabbix_port: int = Field(default=10051, ge=1, le=65535)
    zabbix_target_host: str = "lanterna"
    zabbix_item_key: str = "lanterna.backup.status"
    zabbix_notify_on: str = Field(default="always", pattern="^(always|failure|success)$")

    discord_enabled: bool = False
    discord_webhook: str = ""
    clear_discord_webhook: bool = False
    discord_notify_on: str = Field(default="always", pattern="^(always|failure|success)$")

    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    clear_telegram_bot_token: bool = False
    telegram_chat_id: str = ""
    telegram_notify_on: str = Field(default="always", pattern="^(always|failure|success)$")


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or get_settings()
    vault = SecretVault(settings.secret_key)
    db = Database(settings.db_path)
    docker_svc = DockerService(settings.host_root)
    restic_svc = ResticService(settings.restic_bin, vault)
    notification_svc = NotificationService(db, vault)
    orchestrator = BackupOrchestrator(
        settings=settings,
        db=db,
        docker_svc=docker_svc,
        restic_svc=restic_svc,
        notification_svc=notification_svc,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        orchestrator.start()
        try:
            yield
        finally:
            orchestrator.shutdown()

    app = FastAPI(
        title="Lanterna",
        version=__version__,
        description="Docker Container & Volume Data Protection powered by Restic",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.vault = vault
    app.state.db = db
    app.state.docker_svc = docker_svc
    app.state.restic_svc = restic_svc
    app.state.notification_svc = notification_svc
    app.state.orchestrator = orchestrator

    def _sanitize_repo(r: dict[str, Any]) -> dict[str, Any]:
        out = dict(r)
        out.pop("s3_secret_key_enc", None)
        out.pop("restic_password_enc", None)
        return out

    def _sanitize_notifications(cfg: dict[str, Any]) -> dict[str, Any]:
        out = dict(cfg)
        enc = out.pop("smtp_password_enc", "")
        out["has_smtp_password"] = bool(enc)
        discord_enc = out.pop("discord_webhook_enc", "")
        out["has_discord_webhook"] = bool(discord_enc)
        tg_enc = out.pop("telegram_bot_token_enc", "")
        out["has_telegram_bot_token"] = bool(tg_enc)
        return out

    def _sanitize_node(n: dict[str, Any]) -> dict[str, Any]:
        out = dict(n)
        out.pop("token_enc", None)
        return out

    def _probe_remote_node(node: dict[str, Any]) -> dict[str, Any]:
        token = vault.decrypt(node["token_enc"])
        try:
            with httpx.Client(timeout=8) as client:
                resp = client.get(
                    f"{node['url']}/discovery",
                    headers={"Authorization": f"Bearer {token}"},
                )
            if resp.status_code >= 400:
                raise RuntimeError(f"HTTP {resp.status_code}")
            data = resp.json()
            db.update_node_status(
                node["id"],
                status="online" if data.get("connected") else "error",
                host_name=str(data.get("host_name") or ""),
                containers_count=len(data.get("containers") or []),
                last_error=str(data.get("error") or ""),
            )
            return data
        except Exception as exc:
            db.update_node_status(node["id"], status="offline", last_error=str(exc))
            return {"connected": False, "error": f"Agent non raggiungibile: {exc}", "containers": [], "stacks": []}

    def _enrich_job(j: dict[str, Any]) -> dict[str, Any]:
        out = dict(j)
        out["next_run_at"] = orchestrator.get_next_run_iso(out["id"])
        out["is_running"] = orchestrator.is_job_running(out["id"])
        return out

    # ---- Health & Auth ----
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/auth/me")
    def auth_me(
        request: Request,
        lanterna_session: str | None = Cookie(default=None),
    ) -> dict[str, Any]:
        user = resolve_current_user(request, settings, vault, lanterna_session)
        return {
            "authenticated": bool(user),
            "username": user,
            "auth_mode": settings.auth_mode,
            "default_password_active": settings.auth_mode == "builtin" and settings.admin_password == "lanterna",
        }

    @app.post("/api/auth/login")
    def auth_login(payload: LoginPayload, response: Response) -> dict[str, Any]:
        if not verify_credentials(payload.username, payload.password, settings):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenziali non valide.")
        token = vault.create_session_token(payload.username.strip())
        response.set_cookie(
            key=COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=86400 * 7,
        )
        return {"ok": True, "username": payload.username.strip()}

    @app.post("/api/auth/logout")
    def auth_logout(response: Response) -> dict[str, Any]:
        response.delete_cookie(COOKIE_NAME)
        return {"ok": True}

    # ---- Dashboard & Docker Discovery ----
    @app.get("/api/dashboard")
    def dashboard(_user: str = Depends(require_user)) -> dict[str, Any]:
        docker_status = docker_svc.get_status()
        repos = [_sanitize_repo(r) for r in db.list_repositories()]
        jobs = [_enrich_job(j) for j in db.list_jobs()]
        runs = db.list_runs(limit=15)

        success_runs = sum(1 for r in runs if r["status"] == "success")
        failed_runs = sum(1 for r in runs if r["status"] == "failed")

        return {
            "version": __version__,
            "timezone": settings.timezone,
            "restic_version": restic_svc.get_version(),
            "docker": docker_status,
            "counts": {
                "repositories": len(repos),
                "jobs_total": len(jobs),
                "jobs_enabled": sum(1 for j in jobs if j["enabled"]),
                "recent_success": success_runs,
                "recent_failed": failed_runs,
            },
            "jobs": jobs,
            "recent_runs": runs,
        }

    @app.get("/api/docker/discovery")
    def docker_discovery(node_id: int | None = None, _user: str = Depends(require_user)) -> dict[str, Any]:
        if node_id is None:
            return docker_svc.list_containers_and_stacks()
        node = db.get_node(node_id)
        if not node:
            raise HTTPException(status_code=404, detail="Nodo non trovato.")
        return _probe_remote_node(node)

    # ---- Remote Agent Nodes ----
    @app.get("/api/nodes")
    def list_nodes(_user: str = Depends(require_user)) -> list[dict[str, Any]]:
        return [_sanitize_node(n) for n in db.list_nodes()]

    @app.post("/api/nodes", status_code=status.HTTP_201_CREATED)
    def create_node(payload: NodeCreatePayload, _user: str = Depends(require_user)) -> dict[str, Any]:
        url = payload.url.strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="L'URL dell'agent deve iniziare con http:// o https://")
        try:
            node = db.create_node(name=payload.name, url=url, token_enc=vault.encrypt(payload.token.strip()))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Impossibile registrare il nodo: {exc}") from exc
        _probe_remote_node(node)
        return _sanitize_node(db.get_node(node["id"]) or node)

    @app.post("/api/nodes/{node_id}/test")
    def test_node(node_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        node = db.get_node(node_id)
        if not node:
            raise HTTPException(status_code=404, detail="Nodo non trovato.")
        _probe_remote_node(node)
        return _sanitize_node(db.get_node(node_id) or node)

    @app.delete("/api/nodes/{node_id}")
    def delete_node(node_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        if not db.get_node(node_id):
            raise HTTPException(status_code=404, detail="Nodo non trovato.")
        db.delete_node(node_id)
        return {"ok": True}

    # ---- Repositories ----
    @app.get("/api/repositories")
    def list_repositories(_user: str = Depends(require_user)) -> list[dict[str, Any]]:
        return [_sanitize_repo(r) for r in db.list_repositories()]

    @app.post("/api/repositories", status_code=status.HTTP_201_CREATED)
    def create_repository(payload: RepositoryCreatePayload, _user: str = Depends(require_user)) -> dict[str, Any]:
        uri = payload.uri.strip()
        if payload.repo_type == "s3" and not uri.startswith("s3:"):
            uri = f"s3:{uri}"
        if payload.repo_type == "s3" and (not payload.s3_access_key.strip() or not payload.s3_secret_key.strip()):
            raise HTTPException(status_code=400, detail="Access Key e Secret Key sono obbligatorie per i repository S3.")

        try:
            repo = db.create_repository(
                name=payload.name.strip(),
                repo_type=payload.repo_type,
                uri=uri,
                s3_region=payload.s3_region.strip(),
                s3_access_key=payload.s3_access_key.strip(),
                s3_secret_key_enc=vault.encrypt(payload.s3_secret_key.strip()),
                restic_password_enc=vault.encrypt(payload.restic_password),
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Impossibile salvare il repository: {exc}") from exc

        init_message = ""
        if payload.auto_init:
            try:
                init_message = restic_svc.init_or_verify(repo)
                db.update_repository_status(repo["id"], "ready")
            except ResticError as exc:
                db.update_repository_status(repo["id"], "error")
                init_message = str(exc)

        updated = db.get_repository(repo["id"]) or repo
        result = _sanitize_repo(updated)
        result["message"] = init_message
        return result

    @app.post("/api/repositories/{repo_id}/init")
    def init_repository(repo_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        repo = db.get_repository(repo_id)
        if not repo:
            raise HTTPException(status_code=404, detail="Repository non trovato.")
        try:
            msg = restic_svc.init_or_verify(repo)
            db.update_repository_status(repo_id, "ready")
            return {"ok": True, "status": "ready", "message": msg}
        except ResticError as exc:
            db.update_repository_status(repo_id, "error")
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/repositories/{repo_id}/check")
    def check_repository(repo_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        repo = db.get_repository(repo_id)
        if not repo:
            raise HTTPException(status_code=404, detail="Repository non trovato.")
        try:
            msg = restic_svc.check_integrity(repo)
            db.update_repository_status(repo_id, "ready")
            return {"ok": True, "message": msg}
        except ResticError as exc:
            db.update_repository_status(repo_id, "error")
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/repositories/{repo_id}/unlock")
    def unlock_repository(repo_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        repo = db.get_repository(repo_id)
        if not repo:
            raise HTTPException(status_code=404, detail="Repository non trovato.")
        try:
            msg = restic_svc.unlock(repo)
            return {"ok": True, "message": msg}
        except ResticError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/repositories/{repo_id}/snapshots")
    def repository_snapshots(repo_id: int, _user: str = Depends(require_user)) -> list[dict[str, Any]]:
        repo = db.get_repository(repo_id)
        if not repo:
            raise HTTPException(status_code=404, detail="Repository non trovato.")
        try:
            snaps = restic_svc.list_snapshots(repo)
            db.update_repository_status(repo_id, "ready")
            return snaps
        except ResticError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/repositories/{repo_id}/snapshots/{snapshot_id}/restore")
    def restore_snapshot(
        repo_id: int,
        snapshot_id: str,
        payload: RestorePayload,
        _user: str = Depends(require_user),
    ) -> dict[str, Any]:
        repo = db.get_repository(repo_id)
        if not repo:
            raise HTTPException(status_code=404, detail="Repository non trovato.")
        target = Path(payload.target_path).resolve() / snapshot_id[:8]
        try:
            msg = restic_svc.restore_snapshot(repo, snapshot_id, target)
            return {"ok": True, "message": msg, "target": str(target)}
        except ResticError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/repositories/{repo_id}/snapshots/{snapshot_id}/download")
    def download_snapshot(repo_id: int, snapshot_id: str, _user: str = Depends(require_user)) -> StreamingResponse:
        repo = db.get_repository(repo_id)
        if not repo:
            raise HTTPException(status_code=404, detail="Repository non trovato.")
        filename = f"lanterna-snapshot-{snapshot_id[:8]}.tar"
        return StreamingResponse(
            restic_svc.stream_snapshot_archive(repo, snapshot_id),
            media_type="application/x-tar",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.put("/api/repositories/{repo_id}")
    def update_repository(
        repo_id: int,
        payload: RepositoryUpdatePayload,
        _user: str = Depends(require_user),
    ) -> dict[str, Any]:
        existing = db.get_repository(repo_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Repository non trovato.")

        uri = payload.uri.strip()
        if payload.repo_type == "s3" and not uri.startswith("s3:"):
            uri = f"s3:{uri}"
        if payload.repo_type == "s3":
            if not payload.s3_access_key.strip():
                raise HTTPException(status_code=400, detail="Access Key obbligatoria per i repository S3.")
            if not payload.s3_secret_key.strip() and not existing.get("s3_secret_key_enc"):
                raise HTTPException(status_code=400, detail="Secret Key obbligatoria per i repository S3.")

        if payload.restic_password and len(payload.restic_password) < 6:
            raise HTTPException(status_code=400, detail="La password Restic deve avere almeno 6 caratteri.")

        s3_secret_enc = (
            vault.encrypt(payload.s3_secret_key.strip())
            if payload.s3_secret_key.strip()
            else existing.get("s3_secret_key_enc", "")
        )
        restic_pass_enc = (
            vault.encrypt(payload.restic_password)
            if payload.restic_password
            else existing.get("restic_password_enc", "")
        )

        try:
            updated = db.update_repository(
                repo_id,
                name=payload.name.strip(),
                repo_type=payload.repo_type,
                uri=uri,
                s3_region=payload.s3_region.strip(),
                s3_access_key=payload.s3_access_key.strip(),
                s3_secret_key_enc=s3_secret_enc,
                restic_password_enc=restic_pass_enc,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Impossibile aggiornare il repository: {exc}") from exc

        msg = "Repository aggiornato."
        if payload.auto_init and updated:
            try:
                msg = restic_svc.init_or_verify(updated)
                db.update_repository_status(repo_id, "ready")
            except ResticError as exc:
                db.update_repository_status(repo_id, "error")
                msg = str(exc)

        refreshed = db.get_repository(repo_id) or updated or existing
        result = _sanitize_repo(refreshed)
        result["message"] = msg
        return result

    @app.delete("/api/repositories/{repo_id}")
    def delete_repository(repo_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        repo = db.get_repository(repo_id)
        if not repo:
            raise HTTPException(status_code=404, detail="Repository non trovato.")
        try:
            db.delete_repository(repo_id)
            return {"ok": True}
        except Exception as exc:
            raise HTTPException(
                status_code=400,
                detail="Impossibile eliminare il repository: rimuovi prima i job collegati.",
            ) from exc

    # ---- Scheduled Backup Jobs ----
    @app.get("/api/jobs")
    def list_jobs(_user: str = Depends(require_user)) -> list[dict[str, Any]]:
        return [_enrich_job(j) for j in db.list_jobs()]

    @app.post("/api/jobs", status_code=status.HTTP_201_CREATED)
    def create_job(payload: JobPayload, _user: str = Depends(require_user)) -> dict[str, Any]:
        if payload.selection_mode != "all" and not payload.targets:
            raise HTTPException(status_code=400, detail="Seleziona almeno un container o uno stack.")
        try:
            orchestrator.validate_cron(payload.cron_expr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Espressione Cron non valida: {exc}") from exc

        if not db.get_repository(payload.repository_id):
            raise HTTPException(status_code=404, detail="Repository selezionato non esistente.")
        if payload.secondary_repository_id is not None:
            if payload.secondary_repository_id == payload.repository_id:
                raise HTTPException(status_code=400, detail="Il repository secondario deve essere diverso dal primario.")
            if not db.get_repository(payload.secondary_repository_id):
                raise HTTPException(status_code=404, detail="Repository secondario non esistente.")
        if payload.node_id is not None and not db.get_node(payload.node_id):
            raise HTTPException(status_code=404, detail="Nodo remoto selezionato non esistente.")

        try:
            job = db.create_job(payload.model_dump())
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Impossibile creare il job: {exc}") from exc

        orchestrator.reload_schedules()
        return _enrich_job(job)

    @app.put("/api/jobs/{job_id}")
    def update_job(job_id: int, payload: JobPayload, _user: str = Depends(require_user)) -> dict[str, Any]:
        if not db.get_job(job_id):
            raise HTTPException(status_code=404, detail="Job non trovato.")
        if not db.get_repository(payload.repository_id):
            raise HTTPException(status_code=404, detail="Repository selezionato non esistente.")
        if payload.secondary_repository_id is not None:
            if payload.secondary_repository_id == payload.repository_id:
                raise HTTPException(status_code=400, detail="Il repository secondario deve essere diverso dal primario.")
            if not db.get_repository(payload.secondary_repository_id):
                raise HTTPException(status_code=404, detail="Repository secondario non esistente.")
        if payload.node_id is not None and not db.get_node(payload.node_id):
            raise HTTPException(status_code=404, detail="Nodo remoto selezionato non esistente.")
        if payload.selection_mode != "all" and not payload.targets:
            raise HTTPException(status_code=400, detail="Seleziona almeno un container o uno stack.")
        try:
            orchestrator.validate_cron(payload.cron_expr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Espressione Cron non valida: {exc}") from exc

        updated = db.update_job(job_id, payload.model_dump())
        orchestrator.reload_schedules()
        return _enrich_job(updated or {})

    @app.post("/api/jobs/{job_id}/toggle")
    def toggle_job(job_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        job = db.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job non trovato.")
        updated = db.set_job_enabled(job_id, not job["enabled"])
        orchestrator.reload_schedules()
        return _enrich_job(updated or {})

    @app.post("/api/jobs/{job_id}/run")
    def run_job_now(job_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        job = db.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job non trovato.")
        accepted = orchestrator.trigger_job_async(job_id, trigger_type="manual")
        if not accepted:
            raise HTTPException(status_code=409, detail="Questo job è già in esecuzione.")
        return {"ok": True, "message": f"Avviato backup manuale per '{job['name']}'."}

    @app.delete("/api/jobs/{job_id}")
    def delete_job(job_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        if not db.get_job(job_id):
            raise HTTPException(status_code=404, detail="Job non trovato.")
        db.delete_job(job_id)
        orchestrator.reload_schedules()
        return {"ok": True}

    # ---- Reports ----
    @app.get("/api/reports/summary")
    def report_summary(days: int = 30, _user: str = Depends(require_user)) -> dict[str, Any]:
        return db.get_report_summary(days=days)

    # ---- Execution Runs & Logs ----
    @app.get("/api/runs")
    def list_runs(_user: str = Depends(require_user)) -> list[dict[str, Any]]:
        return db.list_runs(limit=50)

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: int, _user: str = Depends(require_user)) -> dict[str, Any]:
        run = db.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Esecuzione non trovata.")
        return run

    # ---- Notifications (SMTP & Monitoring Traps) ----
    @app.get("/api/notifications")
    def get_notifications(_user: str = Depends(require_user)) -> dict[str, Any]:
        return _sanitize_notifications(db.get_notification_settings())

    @app.put("/api/notifications")
    def update_notifications(
        payload: NotificationSettingsPayload,
        _user: str = Depends(require_user),
    ) -> dict[str, Any]:
        current = db.get_notification_settings()
        data = payload.model_dump()
        raw_pass = data.pop("smtp_password", "")
        clear_pass = data.pop("clear_smtp_password", False)

        if clear_pass:
            data["smtp_password_enc"] = ""
        elif raw_pass:
            data["smtp_password_enc"] = vault.encrypt(raw_pass)
        else:
            data["smtp_password_enc"] = current.get("smtp_password_enc", "")

        raw_discord = data.pop("discord_webhook", "").strip()
        clear_discord = data.pop("clear_discord_webhook", False)
        if clear_discord:
            data["discord_webhook_enc"] = ""
        elif raw_discord:
            data["discord_webhook_enc"] = vault.encrypt(raw_discord)
        else:
            data["discord_webhook_enc"] = current.get("discord_webhook_enc", "")

        raw_tg = data.pop("telegram_bot_token", "").strip()
        clear_tg = data.pop("clear_telegram_bot_token", False)
        if clear_tg:
            data["telegram_bot_token_enc"] = ""
        elif raw_tg:
            data["telegram_bot_token_enc"] = vault.encrypt(raw_tg)
        else:
            data["telegram_bot_token_enc"] = current.get("telegram_bot_token_enc", "")

        saved = db.save_notification_settings(data)
        return _sanitize_notifications(saved)

    @app.post("/api/notifications/test/{channel}")
    def test_notification(channel: str, _user: str = Depends(require_user)) -> dict[str, Any]:
        try:
            msg = notification_svc.send_test(channel)
            return {"ok": True, "message": msg}
        except NotificationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ---- Static Web UI ----
    static_dir = Path(__file__).parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(static_dir / "index.html")

    return app


app = create_app()
