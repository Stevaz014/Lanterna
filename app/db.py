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

                CREATE TABLE IF NOT EXISTS nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    url TEXT NOT NULL,
                    token_enc TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'unknown',
                    host_name TEXT NOT NULL DEFAULT '',
                    containers_count INTEGER NOT NULL DEFAULT 0,
                    last_seen_at TEXT,
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE RESTRICT,
                    secondary_repository_id INTEGER REFERENCES repositories(id) ON DELETE SET NULL,
                    node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL,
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

                CREATE TABLE IF NOT EXISTS notification_settings (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    smtp_enabled INTEGER NOT NULL DEFAULT 0,
                    smtp_host TEXT NOT NULL DEFAULT '',
                    smtp_port INTEGER NOT NULL DEFAULT 587,
                    smtp_security TEXT NOT NULL DEFAULT 'starttls',
                    smtp_user TEXT NOT NULL DEFAULT '',
                    smtp_password_enc TEXT NOT NULL DEFAULT '',
                    smtp_from TEXT NOT NULL DEFAULT '',
                    smtp_to TEXT NOT NULL DEFAULT '',
                    smtp_notify_on TEXT NOT NULL DEFAULT 'always',
                    snmp_enabled INTEGER NOT NULL DEFAULT 0,
                    snmp_host TEXT NOT NULL DEFAULT '',
                    snmp_port INTEGER NOT NULL DEFAULT 162,
                    snmp_community TEXT NOT NULL DEFAULT 'public',
                    snmp_enterprise_oid TEXT NOT NULL DEFAULT '1.3.6.1.4.1.99999.1',
                    snmp_notify_on TEXT NOT NULL DEFAULT 'always',
                    zabbix_enabled INTEGER NOT NULL DEFAULT 0,
                    zabbix_host TEXT NOT NULL DEFAULT '',
                    zabbix_port INTEGER NOT NULL DEFAULT 10051,
                    zabbix_target_host TEXT NOT NULL DEFAULT 'lanterna',
                    zabbix_item_key TEXT NOT NULL DEFAULT 'lanterna.backup.status',
                    zabbix_notify_on TEXT NOT NULL DEFAULT 'always',
                    discord_enabled INTEGER NOT NULL DEFAULT 0,
                    discord_webhook_enc TEXT NOT NULL DEFAULT '',
                    discord_notify_on TEXT NOT NULL DEFAULT 'always',
                    telegram_enabled INTEGER NOT NULL DEFAULT 0,
                    telegram_bot_token_enc TEXT NOT NULL DEFAULT '',
                    telegram_chat_id TEXT NOT NULL DEFAULT '',
                    telegram_notify_on TEXT NOT NULL DEFAULT 'always',
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO notification_settings (id, updated_at)
                VALUES (1, ?)
                """,
                (utcnow_iso(),),
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
            if "node_id" not in cols:
                conn.execute("ALTER TABLE jobs ADD COLUMN node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL")
            if "secondary_repository_id" not in cols:
                conn.execute(
                    "ALTER TABLE jobs ADD COLUMN secondary_repository_id INTEGER REFERENCES repositories(id) ON DELETE SET NULL"
                )

            notif_cols = {r[1] for r in conn.execute("PRAGMA table_info(notification_settings)").fetchall()}
            for col_name, col_def in (
                ("discord_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("discord_webhook_enc", "TEXT NOT NULL DEFAULT ''"),
                ("discord_notify_on", "TEXT NOT NULL DEFAULT 'always'"),
                ("telegram_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("telegram_bot_token_enc", "TEXT NOT NULL DEFAULT ''"),
                ("telegram_chat_id", "TEXT NOT NULL DEFAULT ''"),
                ("telegram_notify_on", "TEXT NOT NULL DEFAULT 'always'"),
            ):
                if col_name not in notif_cols:
                    conn.execute(f"ALTER TABLE notification_settings ADD COLUMN {col_name} {col_def}")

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

    def update_repository(
        self,
        repo_id: int,
        *,
        name: str,
        repo_type: str,
        uri: str,
        s3_region: str,
        s3_access_key: str,
        s3_secret_key_enc: str,
        restic_password_enc: str,
    ) -> dict[str, Any] | None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE repositories SET
                    name = ?, repo_type = ?, uri = ?, s3_region = ?,
                    s3_access_key = ?, s3_secret_key_enc = ?, restic_password_enc = ?
                WHERE id = ?
                """,
                (
                    name,
                    repo_type,
                    uri,
                    s3_region,
                    s3_access_key,
                    s3_secret_key_enc,
                    restic_password_enc,
                    repo_id,
                ),
            )
        return self.get_repository(repo_id)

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
                SELECT j.*, r.name AS repository_name, r.repo_type AS repository_type,
                       r2.name AS secondary_repository_name, r2.repo_type AS secondary_repository_type,
                       n.name AS node_name
                FROM jobs j
                LEFT JOIN repositories r ON r.id = j.repository_id
                LEFT JOIN repositories r2 ON r2.id = j.secondary_repository_id
                LEFT JOIN nodes n ON n.id = j.node_id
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
                SELECT j.*, r.name AS repository_name, r.repo_type AS repository_type,
                       r2.name AS secondary_repository_name, r2.repo_type AS secondary_repository_type,
                       n.name AS node_name
                FROM jobs j
                LEFT JOIN repositories r ON r.id = j.repository_id
                LEFT JOIN repositories r2 ON r2.id = j.secondary_repository_id
                LEFT JOIN nodes n ON n.id = j.node_id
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
                    name, repository_id, secondary_repository_id, node_id, selection_mode, targets_json,
                    consistency_mode, pre_hook_cmd, post_hook_cmd, cron_expr, enabled,
                    keep_last, keep_daily, keep_weekly, keep_monthly, prune_after, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["name"],
                    int(data["repository_id"]),
                    int(data["secondary_repository_id"]) if data.get("secondary_repository_id") else None,
                    int(data["node_id"]) if data.get("node_id") else None,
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
                    name = ?, repository_id = ?, secondary_repository_id = ?, node_id = ?, selection_mode = ?, targets_json = ?,
                    consistency_mode = ?, pre_hook_cmd = ?, post_hook_cmd = ?, cron_expr = ?,
                    enabled = ?, keep_last = ?, keep_daily = ?, keep_weekly = ?, keep_monthly = ?, prune_after = ?
                WHERE id = ?
                """,
                (
                    data["name"],
                    int(data["repository_id"]),
                    int(data["secondary_repository_id"]) if data.get("secondary_repository_id") else None,
                    int(data["node_id"]) if data.get("node_id") else None,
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

    def get_report_summary(self, days: int = 30) -> dict[str, Any]:
        from datetime import datetime, timedelta, timezone

        days = max(1, min(int(days), 365))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.connect() as conn:
            runs = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT jr.*, r.name AS repository_name
                    FROM job_runs jr
                    LEFT JOIN repositories r ON r.id = jr.repository_id
                    WHERE jr.started_at >= ?
                    ORDER BY jr.id DESC
                    """,
                    (cutoff,),
                ).fetchall()
            ]
        jobs = self.list_jobs()
        repos = self.list_repositories()

        total_runs = len(runs)
        success_runs = sum(1 for r in runs if r["status"] == "success")
        failed_runs = sum(1 for r in runs if r["status"] == "failed")
        finished_durations = [float(r["duration_sec"]) for r in runs if r.get("duration_sec") is not None]
        avg_duration = round(sum(finished_durations) / len(finished_durations), 2) if finished_durations else 0.0
        success_rate = round((success_runs / total_runs) * 100.0, 1) if total_runs > 0 else 0.0

        runs_by_job: dict[int, list[dict[str, Any]]] = {}
        for r in runs:
            jid = r.get("job_id")
            if jid is not None:
                runs_by_job.setdefault(int(jid), []).append(r)

        jobs_compliance = []
        for j in jobs:
            j_runs = runs_by_job.get(int(j["id"]), [])
            j_ok = sum(1 for r in j_runs if r["status"] == "success")
            j_fail = sum(1 for r in j_runs if r["status"] == "failed")
            latest = j_runs[0] if j_runs else None
            jobs_compliance.append(
                {
                    "job_id": j["id"],
                    "job_name": j["name"],
                    "node_name": j.get("node_name") or "Locale",
                    "repository_name": j.get("repository_name") or "—",
                    "secondary_repository_name": j.get("secondary_repository_name") or "—",
                    "enabled": j["enabled"],
                    "total_runs": len(j_runs),
                    "success_runs": j_ok,
                    "failed_runs": j_fail,
                    "last_status": j.get("last_status") or "mai eseguito",
                    "last_run_at": j.get("last_run_at"),
                    "last_snapshot_id": latest.get("snapshot_id") if latest else None,
                    "last_duration_sec": latest.get("duration_sec") if latest else None,
                }
            )

        repos_summary = [
            {
                "id": rp["id"],
                "name": rp["name"],
                "repo_type": rp["repo_type"],
                "uri": rp["uri"],
                "status": rp["status"],
                "jobs_count": rp.get("jobs_count", 0),
                "last_checked_at": rp.get("last_checked_at"),
            }
            for rp in repos
        ]

        return {
            "period_days": days,
            "generated_at": utcnow_iso(),
            "total_runs": total_runs,
            "success_runs": success_runs,
            "failed_runs": failed_runs,
            "success_rate": success_rate,
            "avg_duration_sec": avg_duration,
            "jobs_compliance": jobs_compliance,
            "repositories_summary": repos_summary,
        }

    # ---- Notification Settings ----
    def get_notification_settings(self) -> dict[str, Any]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM notification_settings WHERE id = 1").fetchone()
            if not row:
                now = utcnow_iso()
                conn.execute("INSERT INTO notification_settings (id, updated_at) VALUES (1, ?)", (now,))
                row = conn.execute("SELECT * FROM notification_settings WHERE id = 1").fetchone()
            d = dict(row)  # type: ignore[arg-type]
            d["smtp_enabled"] = bool(d["smtp_enabled"])
            d["snmp_enabled"] = bool(d["snmp_enabled"])
            d["zabbix_enabled"] = bool(d["zabbix_enabled"])
            d["discord_enabled"] = bool(d.get("discord_enabled"))
            d["telegram_enabled"] = bool(d.get("telegram_enabled"))
            return d

    def save_notification_settings(self, data: dict[str, Any]) -> dict[str, Any]:
        now = utcnow_iso()
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE notification_settings SET
                    smtp_enabled = ?,
                    smtp_host = ?,
                    smtp_port = ?,
                    smtp_security = ?,
                    smtp_user = ?,
                    smtp_password_enc = ?,
                    smtp_from = ?,
                    smtp_to = ?,
                    smtp_notify_on = ?,
                    snmp_enabled = ?,
                    snmp_host = ?,
                    snmp_port = ?,
                    snmp_community = ?,
                    snmp_enterprise_oid = ?,
                    snmp_notify_on = ?,
                    zabbix_enabled = ?,
                    zabbix_host = ?,
                    zabbix_port = ?,
                    zabbix_target_host = ?,
                    zabbix_item_key = ?,
                    zabbix_notify_on = ?,
                    discord_enabled = ?,
                    discord_webhook_enc = ?,
                    discord_notify_on = ?,
                    telegram_enabled = ?,
                    telegram_bot_token_enc = ?,
                    telegram_chat_id = ?,
                    telegram_notify_on = ?,
                    updated_at = ?
                WHERE id = 1
                """,
                (
                    1 if data.get("smtp_enabled") else 0,
                    (data.get("smtp_host") or "").strip(),
                    int(data.get("smtp_port") or 587),
                    (data.get("smtp_security") or "starttls").strip().lower(),
                    (data.get("smtp_user") or "").strip(),
                    data.get("smtp_password_enc", ""),
                    (data.get("smtp_from") or "").strip(),
                    (data.get("smtp_to") or "").strip(),
                    (data.get("smtp_notify_on") or "always").strip().lower(),
                    1 if data.get("snmp_enabled") else 0,
                    (data.get("snmp_host") or "").strip(),
                    int(data.get("snmp_port") or 162),
                    (data.get("snmp_community") or "public").strip(),
                    (data.get("snmp_enterprise_oid") or "1.3.6.1.4.1.99999.1").strip(),
                    (data.get("snmp_notify_on") or "always").strip().lower(),
                    1 if data.get("zabbix_enabled") else 0,
                    (data.get("zabbix_host") or "").strip(),
                    int(data.get("zabbix_port") or 10051),
                    (data.get("zabbix_target_host") or "lanterna").strip(),
                    (data.get("zabbix_item_key") or "lanterna.backup.status").strip(),
                    (data.get("zabbix_notify_on") or "always").strip().lower(),
                    1 if data.get("discord_enabled") else 0,
                    data.get("discord_webhook_enc", ""),
                    (data.get("discord_notify_on") or "always").strip().lower(),
                    1 if data.get("telegram_enabled") else 0,
                    data.get("telegram_bot_token_enc", ""),
                    (data.get("telegram_chat_id") or "").strip(),
                    (data.get("telegram_notify_on") or "always").strip().lower(),
                    now,
                ),
            )
        return self.get_notification_settings()

    # ---- Remote Agent Nodes ----
    def list_nodes(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM nodes ORDER BY name ASC").fetchall()
            return [dict(r) for r in rows]

    def get_node(self, node_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
            return dict(row) if row else None

    def create_node(self, *, name: str, url: str, token_enc: str) -> dict[str, Any]:
        now = utcnow_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO nodes (name, url, token_enc, status, created_at)
                VALUES (?, ?, ?, 'unknown', ?)
                """,
                (name.strip(), url.strip().rstrip("/"), token_enc, now),
            )
            nid = int(cur.lastrowid)
        return self.get_node(nid)  # type: ignore[return-value]

    def update_node_status(
        self,
        node_id: int,
        *,
        status: str,
        host_name: str = "",
        containers_count: int = 0,
        last_error: str = "",
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE nodes SET
                    status = ?, host_name = ?, containers_count = ?,
                    last_seen_at = ?, last_error = ?
                WHERE id = ?
                """,
                (status, host_name, containers_count, utcnow_iso(), last_error, node_id),
            )

    def delete_node(self, node_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
