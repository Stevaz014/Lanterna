from __future__ import annotations

import os
import tempfile
from pathlib import Path

os.environ.setdefault("LANTERNA_DATA_DIR", str(Path(tempfile.gettempdir()) / "lanterna-test-import"))

from fastapi.testclient import TestClient

from app.config import Settings
from app.crypto import SecretVault
from app.main import create_app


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
