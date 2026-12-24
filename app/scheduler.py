from __future__ import annotations

import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

import httpx
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from app.config import Settings
from app.db import Database
from app.docker_service import DockerService
from app.notifications import JobNotificationEvent, NotificationService
from app.restic_service import ResticService


class BackupOrchestrator:
    def __init__(
        self,
        *,
        settings: Settings,
        db: Database,
        docker_svc: DockerService,
        restic_svc: ResticService,
        notification_svc: NotificationService | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.docker_svc = docker_svc
        self.restic_svc = restic_svc
        self.notification_svc = notification_svc
        self._tz = ZoneInfo(settings.timezone)
        self.scheduler = BackgroundScheduler(timezone=self._tz)
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="lanterna-job")
        self._running_jobs: set[int] = set()
        self._lock = threading.Lock()

    def start(self) -> None:
        if not self.scheduler.running:
            self.scheduler.start()
        self.reload_schedules()

    def shutdown(self) -> None:
        if self.scheduler.running:
            self.scheduler.shutdown(wait=False)
        self._executor.shutdown(wait=False)

    def validate_cron(self, cron_expr: str) -> None:
        CronTrigger.from_crontab(cron_expr.strip(), timezone=self._tz)

    def reload_schedules(self) -> None:
        if not self.scheduler.running:
            return
        self.scheduler.remove_all_jobs()
        for job in self.db.list_jobs():
            if not job["enabled"]:
                continue
            try:
                trigger = CronTrigger.from_crontab(job["cron_expr"], timezone=self._tz)
                self.scheduler.add_job(
                    self.trigger_job_async,
                    trigger=trigger,
                    args=[job["id"], "scheduled"],
                    id=f"job-{job['id']}",
                    replace_existing=True,
                    coalesce=True,
                    max_instances=1,
                )
            except ValueError:
                continue

    def get_next_run_iso(self, job_id: int) -> str | None:
        if not self.scheduler.running:
            return None
        sched_job = self.scheduler.get_job(f"job-{job_id}")
        if not sched_job or not sched_job.next_run_time:
            return None
        nxt: datetime = sched_job.next_run_time
        return nxt.isoformat()

    def is_job_running(self, job_id: int) -> bool:
        with self._lock:
            return job_id in self._running_jobs

    def trigger_job_async(self, job_id: int, trigger_type: str = "manual") -> bool:
        with self._lock:
            if job_id in self._running_jobs:
                return False
            self._running_jobs.add(job_id)
        self._executor.submit(self._execute_job_safe, job_id, trigger_type)
        return True

    def _execute_job_safe(self, job_id: int, trigger_type: str) -> None:
        try:
            self.execute_job_sync(job_id, trigger_type)
        finally:
            with self._lock:
                self._running_jobs.discard(job_id)

    def execute_job_sync(self, job_id: int, trigger_type: str = "manual") -> int:
        job = self.db.get_job(job_id)
        if not job:
            raise ValueError(f"Job {job_id} non trovato.")

        repo = self.db.get_repository(int(job["repository_id"]))
        if not repo:
            raise ValueError("Repository associato non trovato.")

        run_id = self.db.create_run(
            job_id=job_id,
            job_name=job["name"],
            repository_id=repo["id"],
            trigger_type=trigger_type,
        )

        started = time.monotonic()
        logs: list[str] = [
            f"[Lanterna] Avvio job '{job['name']}' ({trigger_type}) -> Repository '{repo['name']}'",
        ]
        stopped_containers: list[Any] = []
        staging_job_dir = self.settings.staging_dir / f"run_{run_id}"
        snapshot_id: str | None = None
        containers_count = 0
        backup_paths: list[Path] = []
        tags: list[str] = []

        try:
            job_tag = f"job:{job['name']}"
            node_id = job.get("node_id")

            if node_id:
                node = self.db.get_node(int(node_id))
                if not node:
                    raise RuntimeError(f"Nodo remoto ID {node_id} non trovato.")
                logs[0] = (
                    f"[Lanterna] Avvio job '{job['name']}' ({trigger_type}) "
                    f"su nodo '{node['name']}' -> Repository '{repo['name']}'"
                )
                token = self.restic_svc.vault.decrypt(node["token_enc"])
                repo_payload = {
                    "repo_type": repo["repo_type"],
                    "uri": repo["uri"],
                    "s3_region": repo.get("s3_region", ""),
                    "s3_access_key": repo.get("s3_access_key", ""),
                    "s3_secret_key": self.restic_svc.vault.decrypt(repo.get("s3_secret_key_enc", "")),
                    "restic_password": self.restic_svc.vault.decrypt(repo["restic_password_enc"]),
                }
                tags = ["lanterna", f"node:{node['name']}", job_tag]
                with httpx.Client(timeout=3600) as client:
                    resp = client.post(
                        f"{node['url']}/backup",
                        headers={"Authorization": f"Bearer {token}"},
                        json={
                            "job_name": job["name"],
                            "selection_mode": job["selection_mode"],
                            "targets": job["targets"],
                            "consistency_mode": job["consistency_mode"],
                            "pre_hook_cmd": job.get("pre_hook_cmd", ""),
                            "post_hook_cmd": job.get("post_hook_cmd", ""),
                            "tags": tags,
                            "repo": repo_payload,
                        },
                    )
                if resp.status_code >= 400:
                    err_body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                    detail = err_body.get("detail")
                    if isinstance(detail, dict):
                        logs.extend(detail.get("logs") or [])
                        raise RuntimeError(detail.get("message") or f"Errore agent HTTP {resp.status_code}")
                    raise RuntimeError(f"Errore agent HTTP {resp.status_code}: {resp.text[:250]}")

                res_data = resp.json()
                snapshot_id = res_data.get("snapshot_id")
                containers_count = int(res_data.get("containers_count") or 0)
                logs.extend(res_data.get("logs") or [])
                self.db.update_repository_status(repo["id"], "ready")
            else:
                # 1. Ensure Restic repository is initialized
                init_msg = self.restic_svc.init_or_verify(repo)
                self.db.update_repository_status(repo["id"], "ready")
                logs.append(f"[Restic] {init_msg}")

                # 2. Discover target containers
                containers = self.docker_svc.resolve_target_containers(job["selection_mode"], job["targets"])
                containers_count = len(containers)
                if containers_count == 0:
                    raise RuntimeError("Nessun container trovato per i criteri selezionati nel job.")

                names_str = ", ".join(c.name for c in containers)
                logs.append(f"[Docker] Container selezionati ({containers_count}): {names_str}")

                # 3. Optional job-level pre-hook & per-container label pre-hooks (while containers are running)
                if job.get("pre_hook_cmd"):
                    logs.append(f"[Hook] Esecuzione pre-hook job: {job['pre_hook_cmd']}")
                    hp = subprocess.run(job["pre_hook_cmd"], shell=True, capture_output=True, text=True, timeout=300)
                    if hp.returncode != 0:
                        raise RuntimeError(f"Pre-hook fallito: {(hp.stderr or hp.stdout).strip()}")

                for c in containers:
                    lbl_hook = (c.attrs.get("Config", {}).get("Labels") or {}).get("lanterna.pre_backup", "")
                    if lbl_hook and c.status == "running":
                        logs.append(f"[Hook] Pre-backup container {c.name}: {lbl_hook}")
                        self.docker_svc.run_container_hook(c, lbl_hook)

                # 4. Consistency mode: stop running containers gracefully if 'stop'
                if job["consistency_mode"] == "stop":
                    for c in containers:
                        c.reload()
                        if c.status == "running":
                            logs.append(f"[Consistency] Arresto temporaneo container '{c.name}'...")
                            c.stop(timeout=25)
                            stopped_containers.append(c)

                # 5. Resolve persistent volume & bind-mount paths + inspect metadata
                backup_paths = self.docker_svc.prepare_backup_sources(containers, staging_job_dir, logs)

                # 6. Execute encrypted Restic backup
                tags = ["lanterna", job_tag, *[f"container:{c.name}" for c in containers]]
                snapshot_id, summary = self.restic_svc.backup(repo, backup_paths, tags=tags)
                logs.append(f"[Restic] {summary}")

                # 7. Restart stopped containers immediately before running retention/prune
                while stopped_containers:
                    c = stopped_containers.pop()
                    logs.append(f"[Consistency] Riavvio container '{c.name}'...")
                    c.start()

                # 9. Optional post-hook
                if job.get("post_hook_cmd"):
                    logs.append(f"[Hook] Esecuzione post-hook job: {job['post_hook_cmd']}")
                    subprocess.run(job["post_hook_cmd"], shell=True, capture_output=True, text=True, timeout=300)

            # 8. Apply retention policy centrally
            ret_msg = self.restic_svc.apply_retention(
                repo,
                job_tag=job_tag,
                keep_last=job["keep_last"],
                keep_daily=job["keep_daily"],
                keep_weekly=job["keep_weekly"],
                keep_monthly=job["keep_monthly"],
                prune=job["prune_after"],
            )
            logs.append(f"[Retention] {ret_msg}")

            # 8b. Secondary / Offsite repository copy (3-2-1)
            sec_repo_id = job.get("secondary_repository_id")
            if sec_repo_id:
                sec_repo = self.db.get_repository(int(sec_repo_id))
                if not sec_repo:
                    raise RuntimeError(f"Repository secondario ID {sec_repo_id} non trovato.")
                logs.append(f"[Copia Secondaria] Avvio replica verso '{sec_repo['name']}'...")
                sec_init = self.restic_svc.init_or_verify(sec_repo)
                self.db.update_repository_status(sec_repo["id"], "ready")
                logs.append(f"[Copia Secondaria] {sec_init}")

                if snapshot_id and self.restic_svc.can_direct_copy(repo, sec_repo):
                    copy_msg = self.restic_svc.copy_snapshot(repo, sec_repo, snapshot_id)
                    logs.append(f"[Copia Secondaria] {copy_msg}")
                elif node_id:
                    node = self.db.get_node(int(node_id))
                    if not node:
                        raise RuntimeError(f"Nodo remoto ID {node_id} non trovato.")
                    token = self.restic_svc.vault.decrypt(node["token_enc"])
                    sec_payload = {
                        "repo_type": sec_repo["repo_type"],
                        "uri": sec_repo["uri"],
                        "s3_region": sec_repo.get("s3_region", ""),
                        "s3_access_key": sec_repo.get("s3_access_key", ""),
                        "s3_secret_key": self.restic_svc.vault.decrypt(sec_repo.get("s3_secret_key_enc", "")),
                        "restic_password": self.restic_svc.vault.decrypt(sec_repo["restic_password_enc"]),
                    }
                    with httpx.Client(timeout=3600) as client:
                        sec_resp = client.post(
                            f"{node['url']}/backup",
                            headers={"Authorization": f"Bearer {token}"},
                            json={
                                "job_name": job["name"],
                                "selection_mode": job["selection_mode"],
                                "targets": job["targets"],
                                "consistency_mode": "hot",
                                "pre_hook_cmd": "",
                                "post_hook_cmd": "",
                                "tags": tags,
                                "repo": sec_payload,
                            },
                        )
                    if sec_resp.status_code >= 400:
                        raise RuntimeError(f"Copia secondaria su agent fallita: HTTP {sec_resp.status_code}")
                    sec_snap = sec_resp.json().get("snapshot_id")
                    logs.append(f"[Copia Secondaria] Snapshot {sec_snap or '—'} replicato su '{sec_repo['name']}'.")
                else:
                    sec_snap, sec_summary = self.restic_svc.backup(sec_repo, backup_paths, tags=tags)
                    logs.append(f"[Copia Secondaria] {sec_summary} ({sec_snap or '—'})")

                sec_ret_msg = self.restic_svc.apply_retention(
                    sec_repo,
                    job_tag=job_tag,
                    keep_last=job["keep_last"],
                    keep_daily=job["keep_daily"],
                    keep_weekly=job["keep_weekly"],
                    keep_monthly=job["keep_monthly"],
                    prune=job["prune_after"],
                )
                logs.append(f"[Copia Secondaria][Retention] {sec_ret_msg}")

            logs.append("[Lanterna] Job completato con successo.")
            duration = time.monotonic() - started
            if self.notification_svc:
                logs.extend(
                    self.notification_svc.notify_job_result(
                        JobNotificationEvent(
                            job_name=job["name"],
                            repository_name=repo["name"],
                            status="success",
                            trigger_type=trigger_type,
                            duration_sec=duration,
                            snapshot_id=snapshot_id,
                            containers_count=containers_count,
                            summary=f"Backup completato ({containers_count} container, snapshot {snapshot_id or '—'}).",
                            log_tail="\n".join(logs[-15:]),
                        )
                    )
                )
            self.db.finish_run(
                run_id,
                job_id=job_id,
                status="success",
                duration_sec=duration,
                snapshot_id=snapshot_id,
                containers_count=containers_count,
                log_output="\n".join(logs),
            )
        except Exception as exc:
            logs.append(f"[ERRORE] {exc}")
            # Always guarantee stopped containers are restarted even on failure
            while stopped_containers:
                c = stopped_containers.pop()
                try:
                    logs.append(f"[Recovery] Riavvio container '{c.name}' dopo errore...")
                    c.start()
                except Exception as restart_exc:
                    logs.append(f"[CRITICO] Impossibile riavviare '{c.name}': {restart_exc}")

            duration = time.monotonic() - started
            if self.notification_svc:
                logs.extend(
                    self.notification_svc.notify_job_result(
                        JobNotificationEvent(
                            job_name=job["name"],
                            repository_name=repo["name"],
                            status="failed",
                            trigger_type=trigger_type,
                            duration_sec=duration,
                            snapshot_id=snapshot_id,
                            containers_count=containers_count,
                            summary=f"Backup fallito: {exc}",
                            log_tail="\n".join(logs[-15:]),
                        )
                    )
                )
            self.db.finish_run(
                run_id,
                job_id=job_id,
                status="failed",
                duration_sec=duration,
                snapshot_id=snapshot_id,
                containers_count=containers_count,
                log_output="\n".join(logs),
            )
        finally:
            shutil.rmtree(staging_job_dir, ignore_errors=True)

        return run_id
