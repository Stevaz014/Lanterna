from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterator

from app.crypto import SecretVault


class ResticError(RuntimeError):
    pass


class ResticService:
    def __init__(self, restic_bin: str, vault: SecretVault) -> None:
        self.restic_bin = restic_bin
        self.vault = vault

    def get_version(self) -> str:
        resolved = shutil.which(self.restic_bin)
        if not resolved:
            return "non installato"
        proc = subprocess.run([resolved, "version"], capture_output=True, text=True, timeout=10)
        return proc.stdout.strip() if proc.returncode == 0 else "errore"

    def _build_env(self, repo: dict[str, Any]) -> dict[str, str]:
        env = os.environ.copy()
        env["RESTIC_REPOSITORY"] = repo["uri"]
        env["RESTIC_PASSWORD"] = self.vault.decrypt(repo["restic_password_enc"])

        if repo["repo_type"] == "s3":
            env["AWS_ACCESS_KEY_ID"] = repo.get("s3_access_key", "")
            env["AWS_SECRET_ACCESS_KEY"] = self.vault.decrypt(repo.get("s3_secret_key_enc", ""))
            if repo.get("s3_region"):
                env["AWS_DEFAULT_REGION"] = repo["s3_region"]

        return env

    def _run(self, repo: dict[str, Any], args: list[str], timeout: int = 1800) -> subprocess.CompletedProcess[str]:
        extra_opts: list[str] = []
        uri_lower = (repo.get("uri") or "").lower()
        if repo.get("repo_type") == "s3" and ("oraclecloud.com" in uri_lower or "compat.objectstorage" in uri_lower):
            extra_opts.extend(["-o", "s3.bucket-lookup=path"])
        cmd = [self.restic_bin, *extra_opts, *args]
        try:
            return subprocess.run(
                cmd,
                env=self._build_env(repo),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError as exc:
            raise ResticError(f"Binario '{self.restic_bin}' non trovato nel sistema.") from exc
        except subprocess.TimeoutExpired as exc:
            raise ResticError(f"Comando Restic scaduto dopo {timeout}s ({' '.join(args[:2])}).") from exc

    def init_or_verify(self, repo: dict[str, Any]) -> str:
        if repo["repo_type"] == "local":
            Path(repo["uri"]).mkdir(parents=True, exist_ok=True)

        probe = self._run(repo, ["snapshots", "--json", "--latest", "1"], timeout=60)
        if probe.returncode == 0:
            return "Repository Restic già inizializzato e raggiungibile."

        probe_err = (probe.stderr or probe.stdout).strip()
        probe_lower = probe_err.lower()
        uninitialized = (
            "is there a repository at" in probe_lower
            or "does not exist" in probe_lower
            or "unable to open config file" in probe_lower
        )
        if not uninitialized and probe_err:
            raise ResticError(f"Repository non accessibile: {probe_err}")

        init_proc = self._run(repo, ["init"], timeout=60)
        if init_proc.returncode != 0:
            err = (init_proc.stderr or init_proc.stdout).strip()
            raise ResticError(f"Inizializzazione repository fallita: {err}")
        return (init_proc.stdout or "Repository Restic inizializzato con successo.").strip()

    def backup(
        self,
        repo: dict[str, Any],
        paths: list[Path],
        tags: list[str],
        host_label: str = "lanterna",
    ) -> tuple[str | None, str]:
        args = ["backup", "--json", "--host", host_label]
        for t in tags:
            args.extend(["--tag", t])
        args.extend(str(p) for p in paths)

        proc = self._run(repo, args, timeout=3600)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise ResticError(f"Backup Restic fallito (exit {proc.returncode}): {err}")

        snapshot_id: str | None = None
        summary_lines: list[str] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            if evt.get("message_type") == "summary":
                snapshot_id = evt.get("snapshot_id")
                added = evt.get("data_added", 0)
                files_new = evt.get("files_new", 0)
                files_changed = evt.get("files_changed", 0)
                dur = round(float(evt.get("total_duration", 0.0)), 2)
                summary_lines.append(
                    f"Snapshot: {snapshot_id} | Dati aggiunti: {added} B | "
                    f"File nuovi: {files_new}, modificati: {files_changed} | Durata Restic: {dur}s"
                )

        return snapshot_id, "\n".join(summary_lines) or "Backup completato."

    @staticmethod
    def _is_lock_error(err: str) -> bool:
        lower = err.lower()
        return "unable to create lock in backend" in lower or "repository is already locked" in lower

    def unlock(self, repo: dict[str, Any], remove_all: bool = False) -> str:
        """Remove stale locks (or all locks when remove_all=True) from a Restic repository."""
        args = ["unlock", "--remove-all"] if remove_all else ["unlock"]
        proc = self._run(repo, args, timeout=120)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise ResticError(f"Unlock fallito: {err}")
        return (proc.stdout or "Lock obsoleti rimossi dal repository.").strip()

    def _run_with_stale_lock_retry(
        self,
        repo: dict[str, Any],
        args: list[str],
        *,
        timeout: int,
        error_prefix: str,
    ) -> subprocess.CompletedProcess[str]:
        proc = self._run(repo, args, timeout=timeout)
        if proc.returncode == 0:
            return proc
        err = (proc.stderr or proc.stdout).strip()
        if self._is_lock_error(err):
            unlock_proc = self._run(repo, ["unlock"], timeout=120)
            if unlock_proc.returncode == 0:
                proc = self._run(repo, args, timeout=timeout)
                if proc.returncode == 0:
                    return proc
                err = (proc.stderr or proc.stdout).strip()
        raise ResticError(f"{error_prefix}: {err}")

    def apply_retention(
        self,
        repo: dict[str, Any],
        *,
        job_tag: str,
        keep_last: int,
        keep_daily: int,
        keep_weekly: int,
        keep_monthly: int,
        prune: bool,
    ) -> str:
        args = ["forget", "--tag", job_tag]
        if keep_last > 0:
            args.extend(["--keep-last", str(keep_last)])
        if keep_daily > 0:
            args.extend(["--keep-daily", str(keep_daily)])
        if keep_weekly > 0:
            args.extend(["--keep-weekly", str(keep_weekly)])
        if keep_monthly > 0:
            args.extend(["--keep-monthly", str(keep_monthly)])
        if prune:
            args.append("--prune")

        self._run_with_stale_lock_retry(
            repo,
            args,
            timeout=1800,
            error_prefix="Retention/Prune fallito",
        )
        return "Policy di retention applicata correttamente."

    def list_snapshots(self, repo: dict[str, Any]) -> list[dict[str, Any]]:
        proc = self._run(repo, ["snapshots", "--json"], timeout=90)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise ResticError(f"Impossibile leggere gli snapshot: {err}")
        try:
            items = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError:
            items = []
        if not isinstance(items, list):
            return []
        items.sort(key=lambda s: s.get("time", ""), reverse=True)
        return items

    def check_integrity(self, repo: dict[str, Any]) -> str:
        proc = self._run_with_stale_lock_retry(
            repo,
            ["check"],
            timeout=600,
            error_prefix="Controllo integrità fallito",
        )
        return (proc.stdout or "Controllo integrità superato senza errori.").strip()

    @staticmethod
    def can_direct_copy(src_repo: dict[str, Any], dst_repo: dict[str, Any]) -> bool:
        if src_repo.get("repo_type") == "s3" and dst_repo.get("repo_type") == "s3":
            return (
                src_repo.get("s3_access_key", "") == dst_repo.get("s3_access_key", "")
                and src_repo.get("s3_region", "") == dst_repo.get("s3_region", "")
            )
        return True

    def copy_snapshot(self, src_repo: dict[str, Any], dst_repo: dict[str, Any], snapshot_id: str) -> str:
        """Copy an encrypted snapshot from src_repo to dst_repo via `restic copy`."""
        env = self._build_env(dst_repo)
        env["RESTIC_FROM_REPOSITORY"] = src_repo["uri"]
        env["RESTIC_FROM_PASSWORD"] = self.vault.decrypt(src_repo["restic_password_enc"])
        if src_repo.get("repo_type") == "s3" and dst_repo.get("repo_type") != "s3":
            env["AWS_ACCESS_KEY_ID"] = src_repo.get("s3_access_key", "")
            env["AWS_SECRET_ACCESS_KEY"] = self.vault.decrypt(src_repo.get("s3_secret_key_enc", ""))
            if src_repo.get("s3_region"):
                env["AWS_DEFAULT_REGION"] = src_repo["s3_region"]

        extra_opts: list[str] = []
        combined_uris = f"{src_repo.get('uri', '')} {dst_repo.get('uri', '')}".lower()
        if "oraclecloud.com" in combined_uris or "compat.objectstorage" in combined_uris:
            extra_opts.extend(["-o", "s3.bucket-lookup=path"])

        cmd = [self.restic_bin, *extra_opts, "copy", snapshot_id]
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=3600)
        except subprocess.TimeoutExpired as exc:
            raise ResticError("Copia secondaria (restic copy) scaduta dopo 3600s.") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            if self._is_lock_error(err):
                self.unlock(dst_repo)
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=3600)
                if proc.returncode == 0:
                    return f"Snapshot {snapshot_id[:8]} copiato su repository secondario '{dst_repo['name']}'."
                err = (proc.stderr or proc.stdout).strip()
            raise ResticError(f"Copia secondaria fallita: {err}")
        return f"Snapshot {snapshot_id[:8]} copiato su repository secondario '{dst_repo['name']}'."

    def restore_snapshot(self, repo: dict[str, Any], snapshot_id: str, target_dir: Path) -> str:
        target_dir.mkdir(parents=True, exist_ok=True)
        proc = self._run(repo, ["restore", snapshot_id, "--target", str(target_dir)], timeout=1800)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise ResticError(f"Ripristino snapshot fallito: {err}")
        return f"Snapshot {snapshot_id} ripristinato in {target_dir}"

    def stream_snapshot_archive(self, repo: dict[str, Any], snapshot_id: str) -> Iterator[bytes]:
        cmd = [self.restic_bin, "dump", "--archive", "tar", snapshot_id, "/"]
        proc = subprocess.Popen(
            cmd,
            env=self._build_env(repo),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        try:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            proc.stdout.close()
            proc.wait(timeout=15)
