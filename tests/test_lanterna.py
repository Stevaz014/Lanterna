from __future__ import annotations

import os
import tempfile
from pathlib import Path

os.environ.setdefault("LANTERNA_DATA_DIR", str(Path(tempfile.gettempdir()) / "lanterna-test-import"))

from fastapi.testclient import TestClient

from app.config import Settings
from app.crypto import SecretVault
from app.main import create_app
from app.notifications import (
    JobNotificationEvent,
    build_snmpv2_trap_packet,
    build_zabbix_trapper_packet,
    should_notify,
)


def _make_settings(tmp_path: Path, auth_mode: str = "builtin") -> Settings:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    staging = data_dir / "staging"
    staging.mkdir(parents=True, exist_ok=True)
    return Settings(
        data_dir=data_dir,
        db_path=data_dir / "lanterna.db",
        staging_dir=staging,
        host_root=tmp_path / "host_root",
        secret_key="test-master-secret-key-for-unit-tests",
        auth_mode=auth_mode,
        admin_user="stefano",
        admin_password="super-secret-password",
        timezone="Europe/Rome",
        restic_bin="restic",
    )


def test_secret_vault_encryption_and_sessions() -> None:
    vault = SecretVault("my-test-secret")
    encrypted = vault.encrypt("my-s3-secret-key")
    assert encrypted != "my-s3-secret-key"
    assert vault.decrypt(encrypted) == "my-s3-secret-key"

    token = vault.create_session_token("stefano", ttl_seconds=60)
    assert vault.verify_session_token(token) == "stefano"
    assert vault.verify_session_token(token + "tampered") is None


def test_builtin_auth_and_protected_endpoints(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, auth_mode="builtin"))
    with TestClient(app) as client:
        # Health is public
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        # Dashboard requires authentication
        unauth = client.get("/api/dashboard")
        assert unauth.status_code == 401

        # Wrong password rejected
        bad_login = client.post("/api/auth/login", json={"username": "stefano", "password": "wrong"})
        assert bad_login.status_code == 401

        # Valid login sets session cookie
        ok_login = client.post(
            "/api/auth/login",
            json={"username": "stefano", "password": "super-secret-password"},
        )
        assert ok_login.status_code == 200
        assert ok_login.json()["username"] == "stefano"

        # Create a repository (auto_init=False so test doesn't require restic binary)
        repo_res = client.post(
            "/api/repositories",
            json={
                "name": "Offsite S3",
                "repo_type": "s3",
                "uri": "https://s3.eu-west-1.amazonaws.com/my-bucket/lanterna",
                "s3_region": "eu-west-1",
                "s3_access_key": "AKIA_EXAMPLE",
                "s3_secret_key": "SECRET_KEY_VALUE",
                "restic_password": "restic-encryption-pass",
                "auto_init": False,
            },
        )
        assert repo_res.status_code == 201
        repo_body = repo_res.json()
        assert repo_body["uri"] == "s3:https://s3.eu-west-1.amazonaws.com/my-bucket/lanterna"
        # Ensure encrypted secrets are stripped from API output
        assert "s3_secret_key_enc" not in repo_body
        assert "restic_password_enc" not in repo_body

        # Invalid Cron rejected
        bad_job = client.post(
            "/api/jobs",
            json={
                "name": "Nightly Backup",
                "repository_id": repo_body["id"],
                "selection_mode": "stacks",
                "targets": ["traefik", "authentik"],
                "consistency_mode": "hot",
                "cron_expr": "invalid cron",
            },
        )
        assert bad_job.status_code == 400

        # Valid scheduled job created with next_run_at calculated
        good_job = client.post(
            "/api/jobs",
            json={
                "name": "Nightly Backup",
                "repository_id": repo_body["id"],
                "selection_mode": "stacks",
                "targets": ["traefik", "authentik"],
                "consistency_mode": "stop",
                "cron_expr": "0 2 * * *",
            },
        )
        assert good_job.status_code == 201
        job_data = good_job.json()
        assert job_data["next_run_at"] is not None
        assert job_data["targets"] == ["traefik", "authentik"]


def test_forward_auth_with_authentik_headers(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, auth_mode="forward_auth"))
    with TestClient(app) as client:
        # Without header -> 401
        assert client.get("/api/repositories").status_code == 401

        # With Authentik header -> authenticated seamlessly
        me = client.get("/api/auth/me", headers={"X-authentik-username": "stefano.landa"})
        assert me.status_code == 200
        assert me.json()["authenticated"] is True
        assert me.json()["username"] == "stefano.landa"

        repos = client.get("/api/repositories", headers={"X-authentik-username": "stefano.landa"})
        assert repos.status_code == 200


def test_notification_settings_api_and_secret_protection(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, auth_mode="forward_auth"))
    headers = {"X-authentik-username": "stefano"}
    with TestClient(app) as client:
        initial = client.get("/api/notifications", headers=headers)
        assert initial.status_code == 200
        assert initial.json()["smtp_enabled"] is False
        assert initial.json()["has_smtp_password"] is False
        assert "smtp_password_enc" not in initial.json()

        saved = client.put(
            "/api/notifications",
            headers=headers,
            json={
                "smtp_enabled": True,
                "smtp_host": "smtp.example.org",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_user": "lanterna@example.org",
                "smtp_password": "my-smtp-password",
                "smtp_from": "lanterna@example.org",
                "smtp_to": "admin@example.org",
                "smtp_notify_on": "failure",
                "snmp_enabled": True,
                "snmp_host": "10.0.0.10",
                "snmp_port": 162,
                "snmp_community": "homelab",
                "snmp_enterprise_oid": "1.3.6.1.4.1.99999.1",
                "snmp_notify_on": "always",
                "zabbix_enabled": True,
                "zabbix_host": "10.0.0.10",
                "zabbix_port": 10051,
                "zabbix_target_host": "lanterna",
                "zabbix_item_key": "lanterna.backup.status",
                "zabbix_notify_on": "always",
            },
        )
        assert saved.status_code == 200
        body = saved.json()
        assert body["smtp_enabled"] is True
        assert body["has_smtp_password"] is True
        assert "smtp_password_enc" not in body
        assert body["snmp_community"] == "homelab"
        assert body["zabbix_item_key"] == "lanterna.backup.status"

        # Empty password preserves existing encrypted secret
        kept = client.put(
            "/api/notifications",
            headers=headers,
            json={"smtp_enabled": True, "smtp_host": "smtp.example.org", "smtp_password": ""},
        )
        assert kept.status_code == 200
        assert kept.json()["has_smtp_password"] is True

        # Explicit clear removes secret
        cleared = client.put(
            "/api/notifications",
            headers=headers,
            json={"smtp_enabled": False, "clear_smtp_password": True},
        )
        assert cleared.status_code == 200
        assert cleared.json()["has_smtp_password"] is False


def test_notification_packet_builders_and_filters() -> None:
    import json
    import struct

    assert should_notify("always", "success") is True
    assert should_notify("always", "failed") is True
    assert should_notify("failure", "success") is False
    assert should_notify("failure", "failed") is True
    assert should_notify("success", "success") is True
    assert should_notify("success", "failed") is False

    event = JobNotificationEvent(
        job_name="nightly-db",
        repository_name="s3-offsite",
        status="failed",
        trigger_type="scheduled",
        duration_sec=14.5,
        snapshot_id=None,
        containers_count=3,
        summary="Restic lock timeout",
    )

    snmp_pkt = build_snmpv2_trap_packet(
        community="homelab",
        enterprise_oid="1.3.6.1.4.1.99999.1",
        event=event,
        uptime_ticks=12345,
    )
    assert snmp_pkt[0] == 0x30
    assert b"homelab" in snmp_pkt
    assert b"nightly-db" in snmp_pkt
    assert b"Restic lock timeout" in snmp_pkt

    zbx_pkt = build_zabbix_trapper_packet(
        target_host="lanterna-node",
        item_key="lanterna.backup.status",
        event=event,
    )
    assert zbx_pkt.startswith(b"ZBXD\x01")
    payload_len = struct.unpack("<Q", zbx_pkt[5:13])[0]
    payload = json.loads(zbx_pkt[13 : 13 + payload_len].decode("utf-8"))
    assert payload["request"] == "sender data"
    assert payload["data"][0]["host"] == "lanterna-node"
    assert payload["data"][0]["key"] == "lanterna.backup.status"
    inner = json.loads(payload["data"][0]["value"])
    assert inner["status"] == "failed"
    assert inner["ok"] is False
    assert inner["job"] == "nightly-db"


def test_multi_node_registration_and_agent_auth(tmp_path: Path, monkeypatch) -> None:
    from agent.main import create_agent_app

    app = create_app(_make_settings(tmp_path, auth_mode="forward_auth"))
    headers = {"X-authentik-username": "stefano"}

    with TestClient(app) as client:
        # Create repo & remote node (node won't be reachable in unit test -> offline status recorded safely)
        repo_res = client.post(
            "/api/repositories",
            headers=headers,
            json={
                "name": "S3 Shared",
                "repo_type": "s3",
                "uri": "https://s3.eu-west-1.amazonaws.com/shared-bucket/lanterna",
                "s3_access_key": "AKIA_TEST",
                "s3_secret_key": "SECRET_TEST",
                "restic_password": "restic-pass-123",
                "auto_init": False,
            },
        )
        assert repo_res.status_code == 201

        node_res = client.post(
            "/api/nodes",
            headers=headers,
            json={"name": "ovh-node-02", "url": "http://127.0.0.1:59999", "token": "super-agent-token"},
        )
        assert node_res.status_code == 201
        node_body = node_res.json()
        assert node_body["name"] == "ovh-node-02"
        assert "token_enc" not in node_body
        assert node_body["status"] == "offline"

        # Bind backup job to remote node
        job_res = client.post(
            "/api/jobs",
            headers=headers,
            json={
                "name": "OVH Node 02 Backup",
                "repository_id": repo_res.json()["id"],
                "node_id": node_body["id"],
                "selection_mode": "all",
                "cron_expr": "0 3 * * *",
            },
        )
        assert job_res.status_code == 201
        assert job_res.json()["node_id"] == node_body["id"]
        assert job_res.json()["node_name"] == "ovh-node-02"

    # Verify lanterna-agent token enforcement
    monkeypatch.setenv("LANTERNA_AGENT_TOKEN", "agent-secret-token")
    agent_app = create_agent_app()
    with TestClient(agent_app) as agent_client:
        assert agent_client.get("/health").status_code == 200
        assert agent_client.get("/discovery").status_code == 401
        assert agent_client.get("/discovery", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert agent_client.get("/discovery", headers={"Authorization": "Bearer agent-secret-token"}).status_code == 200


def test_restic_stale_lock_auto_unlock_and_endpoint(tmp_path: Path, monkeypatch) -> None:
    import subprocess
    from app.restic_service import ResticService

    settings = _make_settings(tmp_path, auth_mode="forward_auth")
    svc = ResticService("restic", SecretVault(settings.secret_key))
    calls: list[list[str]] = []

    def fake_run(repo, args, timeout=300):
        calls.append(args)
        if args[0] == "forget" and len(calls) == 1:
            return subprocess.CompletedProcess(
                args=args,
                returncode=1,
                stdout="",
                stderr="unable to create lock in backend: repository is already locked by PID 28353",
            )
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="successfully removed locks", stderr="")

    monkeypatch.setattr(svc, "_run", fake_run)
    msg = svc.apply_retention(
        {"id": 1, "uri": "/tmp/repo"},
        job_tag="job-1",
        keep_last=7,
        keep_daily=7,
        keep_weekly=4,
        keep_monthly=6,
        prune=True,
    )
    assert "retention" in msg.lower()
    assert [c[0] for c in calls] == ["forget", "unlock", "forget"]

    # Also verify /api/repositories/{id}/unlock endpoint
    app = create_app(settings)
    headers = {"X-authentik-username": "stefano"}
    with TestClient(app) as client:
        repo_res = client.post(
            "/api/repositories",
            headers=headers,
            json={
                "name": "Local Unlock Test",
                "repo_type": "local",
                "uri": str(tmp_path / "repo"),
                "restic_password": "secret-pass",
                "auto_init": False,
            },
        )
        assert repo_res.status_code == 201
        repo_id = repo_res.json()["id"]
        assert client.post(f"/api/repositories/{repo_id + 999}/unlock", headers=headers).status_code == 404


def test_discord_and_telegram_notifications(tmp_path: Path, monkeypatch) -> None:
    import app.notifications as notif_mod

    sent_requests: list[tuple[str, dict]] = []

    class DummyResp:
        status_code = 200
        text = "ok"

    class DummyHttpxClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def post(self, url, json=None, **kwargs):
            sent_requests.append((str(url), json or {}))
            return DummyResp()

    monkeypatch.setattr(notif_mod.httpx, "Client", DummyHttpxClient)

    app = create_app(_make_settings(tmp_path, auth_mode="forward_auth"))
    headers = {"X-authentik-username": "stefano"}
    with TestClient(app) as client:
        put_res = client.put(
            "/api/notifications",
            headers=headers,
            json={
                "discord_enabled": True,
                "discord_webhook": "https://discord.com/api/webhooks/123456/secret-token",
                "discord_notify_on": "always",
                "telegram_enabled": True,
                "telegram_bot_token": "123456:ABC-DEF-secret",
                "telegram_chat_id": "-100998877",
                "telegram_notify_on": "failure",
            },
        )
        assert put_res.status_code == 200
        body = put_res.json()
        assert body["discord_enabled"] is True
        assert body["has_discord_webhook"] is True
        assert "discord_webhook_enc" not in body
        assert body["telegram_enabled"] is True
        assert body["has_telegram_bot_token"] is True
        assert body["telegram_chat_id"] == "-100998877"
        assert "telegram_bot_token_enc" not in body

        assert client.post("/api/notifications/test/discord", headers=headers).status_code == 200
        assert client.post("/api/notifications/test/telegram", headers=headers).status_code == 200

    assert len(sent_requests) == 2
    assert sent_requests[0][0] == "https://discord.com/api/webhooks/123456/secret-token"
    assert "embeds" in sent_requests[0][1]
    assert sent_requests[1][0] == "https://api.telegram.org/bot123456:ABC-DEF-secret/sendMessage"
    assert sent_requests[1][1]["chat_id"] == "-100998877"


def test_oci_s3_path_lookup_and_timeout_error(tmp_path: Path, monkeypatch) -> None:
    import subprocess
    import pytest
    from app.restic_service import ResticError, ResticService

    vault = SecretVault("test-oci-secret")
    svc = ResticService("restic", vault)
    captured_cmds: list[list[str]] = []

    def fake_subproc_run(cmd, **kwargs):
        captured_cmds.append(cmd)
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="[]", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_subproc_run)
    oci_repo = {
        "repo_type": "s3",
        "uri": "s3:https://axe3vmr9m6du.compat.objectstorage.eu-frankfurt-1.oraclecloud.com/lanterna",
        "s3_access_key": "AK",
        "s3_secret_key_enc": vault.encrypt("SK"),
        "s3_region": "eu-frankfurt-1",
        "restic_password_enc": vault.encrypt("pass"),
    }
    svc.init_or_verify(oci_repo)
    assert captured_cmds[0][:3] == ["restic", "-o", "s3.bucket-lookup=path"]

    def fake_timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)

    monkeypatch.setattr(subprocess, "run", fake_timeout)
    with pytest.raises(ResticError, match="scaduto dopo 60s"):
        svc.init_or_verify(oci_repo)


def test_repo_edit_secondary_copy_and_reports(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, auth_mode="forward_auth"))
    headers = {"X-authentik-username": "stefano"}
    with TestClient(app) as client:
        r1 = client.post(
            "/api/repositories",
            headers=headers,
            json={
                "name": "Primary RustFS",
                "repo_type": "s3",
                "uri": "http://10.14.53.11:9000/lanterna",
                "s3_access_key": "AK1",
                "s3_secret_key": "SK1",
                "restic_password": "password1",
                "auto_init": False,
            },
        )
        assert r1.status_code == 201
        repo1 = r1.json()

        # Edit repository preserving secret key & restic password when omitted
        upd = client.put(
            f"/api/repositories/{repo1['id']}",
            headers=headers,
            json={
                "name": "Primary RustFS Edited",
                "repo_type": "s3",
                "uri": "http://10.14.53.11:9000/lanterna",
                "s3_region": "eu-west-1",
                "s3_access_key": "AK1",
                "s3_secret_key": "",
                "restic_password": "",
                "auto_init": False,
            },
        )
        assert upd.status_code == 200
        assert upd.json()["name"] == "Primary RustFS Edited"
        assert upd.json()["s3_region"] == "eu-west-1"
        assert "s3_secret_key_enc" not in upd.json()

        r2 = client.post(
            "/api/repositories",
            headers=headers,
            json={
                "name": "Secondary OCI",
                "repo_type": "local",
                "uri": str(tmp_path / "oci_mock"),
                "restic_password": "password2",
                "auto_init": False,
            },
        )
        assert r2.status_code == 201
        repo2 = r2.json()

        # Same primary and secondary rejected
        bad_job = client.post(
            "/api/jobs",
            headers=headers,
            json={
                "name": "Invalid 3-2-1",
                "repository_id": repo1["id"],
                "secondary_repository_id": repo1["id"],
                "selection_mode": "all",
                "cron_expr": "0 2 * * *",
            },
        )
        assert bad_job.status_code == 400

        # Valid 3-2-1 job created
        ok_job = client.post(
            "/api/jobs",
            headers=headers,
            json={
                "name": "Infra 3-2-1",
                "repository_id": repo1["id"],
                "secondary_repository_id": repo2["id"],
                "selection_mode": "all",
                "cron_expr": "0 2 * * *",
            },
        )
        assert ok_job.status_code == 201
        assert ok_job.json()["secondary_repository_name"] == "Secondary OCI"

        # Reports summary endpoint
        rep = client.get("/api/reports/summary?days=30", headers=headers)
        assert rep.status_code == 200
        rep_body = rep.json()
        assert rep_body["period_days"] == 30
        assert len(rep_body["jobs_compliance"]) == 1
        assert rep_body["jobs_compliance"][0]["secondary_repository_name"] == "Secondary OCI"
        assert len(rep_body["repositories_summary"]) == 2
