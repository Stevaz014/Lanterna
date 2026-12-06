from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Database:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS repositories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    repo_type TEXT NOT NULL CHECK(repo_type IN ('local', 's3')),
                    uri TEXT NOT NULL,
                    s3_region TEXT NOT NULL DEFAULT '',
                    s3_access_key TEXT NOT NULL DEFAULT '',
                    s3_secret_key_enc TEXT NOT NULL DEFAULT '',
                    restic_password_enc TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'uninitialized',
                    last_checked_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE RESTRICT,
                    selection_mode TEXT NOT NULL CHECK(selection_mode IN ('containers', 'stacks', 'all')),
                    targets_json TEXT NOT NULL DEFAULT '[]',
                    consistency_mode TEXT NOT NULL CHECK(consistency_mode IN ('hot', 'stop')) DEFAULT 'hot',
                    pre_hook_cmd TEXT NOT NULL DEFAULT '',
                    post_hook_cmd TEXT NOT NULL DEFAULT '',
                    cron_expr TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    keep_last INTEGER NOT NULL DEFAULT 7,
                    keep_daily INTEGER NOT NULL DEFAULT 7,
                    keep_weekly INTEGER NOT NULL DEFAULT 4,
                    keep_monthly INTEGER NOT NULL DEFAULT 6,
                    prune_after INTEGER NOT NULL DEFAULT 1,
                    last_run_at TEXT,
                    last_status TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS job_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id INTEGER REFERENCES jobs(id) ON DELETE SET NULL,
                    job_name TEXT NOT NULL,
                    repository_id INTEGER REFERENCES repositories(id) ON DELETE SET NULL,
                    trigger_type TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('running', 'success', 'failed')),
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    duration_sec REAL,
                    snapshot_id TEXT,
                    containers_count INTEGER NOT NULL DEFAULT 0,
                    log_output TEXT NOT NULL DEFAULT ''
                );
                """
            )

    # ---- Repositories ----
    def list_repositories(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT r.*,
                       (SELECT COUNT(*) FROM jobs j WHERE j.repository_id = r.id) AS jobs_count
                FROM repositories r
                ORDER BY r.name ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_repository(self, repo_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM repositories WHERE id = ?", (repo_id,)).fetchone()
            return dict(row) if row else None

    def create_repository(
        self,
        *,
        name: str,
        repo_type: str,
        uri: str,
        s3_region: str,
        s3_access_key: str,
        s3_secret_key_enc: str,
        restic_password_enc: str,
    ) -> dict[str, Any]:
        now = utcnow_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO repositories (
                    name, repo_type, uri, s3_region, s3_access_key,
                    s3_secret_key_enc, restic_password_enc, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'uninitialized', ?)
                """,
                (name, repo_type, uri, s3_region, s3_access_key, s3_secret_key_enc, restic_password_enc, now),
            )
            repo_id = int(cur.lastrowid)
        return self.get_repository(repo_id)  # type: ignore[return-value]

    def update_repository_status(self, repo_id: int, status: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE repositories SET status = ?, last_checked_at = ? WHERE id = ?",
                (status, utcnow_iso(), repo_id),
            )

    def delete_repository(self, repo_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM repositories WHERE id = ?", (repo_id,))

    # ---- Jobs ----
    def list_jobs(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT j.*, r.name AS repository_name, r.repo_type AS repository_type
                FROM jobs j
                LEFT JOIN repositories r ON r.id = j.repository_id
                ORDER BY j.name ASC
                """
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["targets"] = json.loads(d.pop("targets_json", "[]"))
                d["enabled"] = bool(d["enabled"])
                d["prune_after"] = bool(d["prune_after"])
                result.append(d)
            return result

    def get_job(self, job_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT j.*, r.name AS repository_name, r.repo_type AS repository_type
                FROM jobs j
                LEFT JOIN repositories r ON r.id = j.repository_id
                WHERE j.id = ?
                """,
                (job_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["targets"] = json.loads(d.pop("targets_json", "[]"))
            d["enabled"] = bool(d["enabled"])
            d["prune_after"] = bool(d["prune_after"])
            return d

    def create_job(self, data: dict[str, Any]) -> dict[str, Any]:
        now = utcnow_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO jobs (
                    name, repository_id, selection_mode, targets_json, consistency_mode,
                    pre_hook_cmd, post_hook_cmd, cron_expr, enabled,
                    keep_last, keep_daily, keep_weekly, keep_monthly, prune_after, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["name"],
                    int(data["repository_id"]),
                    data["selection_mode"],
                    json.dumps(data.get("targets", [])),
                    data.get("consistency_mode", "hot"),
                    data.get("pre_hook_cmd", ""),
                    data.get("post_hook_cmd", ""),
                    data["cron_expr"],
                    1 if data.get("enabled", True) else 0,
                    int(data.get("keep_last", 7)),
                    int(data.get("keep_daily", 7)),
                    int(data.get("keep_weekly", 4)),
                    int(data.get("keep_monthly", 6)),
                    1 if data.get("prune_after", True) else 0,
                    now,
                ),
            )
            job_id = int(cur.lastrowid)
        return self.get_job(job_id)  # type: ignore[return-value]

    def update_job(self, job_id: int, data: dict[str, Any]) -> dict[str, Any] | None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE jobs SET
                    name = ?, repository_id = ?, selection_mode = ?, targets_json = ?,
                    consistency_mode = ?, pre_hook_cmd = ?, post_hook_cmd = ?, cron_expr = ?,
                    enabled = ?, keep_last = ?, keep_daily = ?, keep_weekly = ?, keep_monthly = ?, prune_after = ?
                WHERE id = ?
                """,
                (
                    data["name"],
                    int(data["repository_id"]),
                    data["selection_mode"],
                    json.dumps(data.get("targets", [])),
                    data.get("consistency_mode", "hot"),
                    data.get("pre_hook_cmd", ""),
                    data.get("post_hook_cmd", ""),
                    data["cron_expr"],
                    1 if data.get("enabled", True) else 0,
                    int(data.get("keep_last", 7)),
                    int(data.get("keep_daily", 7)),
                    int(data.get("keep_weekly", 4)),
                    int(data.get("keep_monthly", 6)),
                    1 if data.get("prune_after", True) else 0,
                    job_id,
                ),
            )
        return self.get_job(job_id)

    def set_job_enabled(self, job_id: int, enabled: bool) -> dict[str, Any] | None:
        with self.connect() as conn:
            conn.execute("UPDATE jobs SET enabled = ? WHERE id = ?", (1 if enabled else 0, job_id))
        return self.get_job(job_id)

    def delete_job(self, job_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))

    # ---- Job Runs ----
    def create_run(self, *, job_id: int, job_name: str, repository_id: int, trigger_type: str) -> int:
        now = utcnow_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO job_runs (job_id, job_name, repository_id, trigger_type, status, started_at)
                VALUES (?, ?, ?, ?, 'running', ?)
                """,
                (job_id, job_name, repository_id, trigger_type, now),
            )
            conn.execute("UPDATE jobs SET last_run_at = ?, last_status = 'running' WHERE id = ?", (now, job_id))
            return int(cur.lastrowid)

    def finish_run(
        self,
        run_id: int,
        *,
        job_id: int,
        status: str,
        duration_sec: float,
        snapshot_id: str | None,
        containers_count: int,
        log_output: str,
    ) -> None:
        now = utcnow_iso()
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE job_runs SET
                    status = ?, finished_at = ?, duration_sec = ?,
                    snapshot_id = ?, containers_count = ?, log_output = ?
                WHERE id = ?
                """,
                (status, now, round(duration_sec, 2), snapshot_id, containers_count, log_output, run_id),
            )
            conn.execute("UPDATE jobs SET last_status = ? WHERE id = ?", (status, job_id))

    def list_runs(self, limit: int = 40) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT jr.*, r.name AS repository_name
                FROM job_runs jr
                LEFT JOIN repositories r ON r.id = jr.repository_id
                ORDER BY jr.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_run(self, run_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM job_runs WHERE id = ?", (run_id,)).fetchone()
            return dict(row) if row else None
