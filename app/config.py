from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    db_path: Path
    staging_dir: Path
    host_root: Path
    secret_key: str
    auth_mode: str  # "builtin" | "forward_auth" | "disabled"
    admin_user: str
    admin_password: str
    timezone: str
    restic_bin: str


def _load_or_create_secret_key(data_dir: Path) -> str:
    env_key = os.getenv("LANTERNA_SECRET_KEY", "").strip()
    if env_key:
        return env_key

    key_file = data_dir / ".secret_key"
    if key_file.is_file():
        existing = key_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing

    data_dir.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_urlsafe(48)
    key_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return generated


def get_settings() -> Settings:
    data_dir = Path(os.getenv("LANTERNA_DATA_DIR", "/data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)

    staging_dir = Path(os.getenv("LANTERNA_STAGING_DIR", str(data_dir / "staging"))).resolve()
    staging_dir.mkdir(parents=True, exist_ok=True)

    host_root = Path(os.getenv("LANTERNA_HOST_ROOT", "/host/rootfs"))
    auth_mode = os.getenv("AUTH_MODE", "builtin").strip().lower()
    if auth_mode not in {"builtin", "forward_auth", "disabled"}:
        auth_mode = "builtin"

    return Settings(
        data_dir=data_dir,
        db_path=data_dir / "lanterna.db",
        staging_dir=staging_dir,
        host_root=host_root,
        secret_key=_load_or_create_secret_key(data_dir),
        auth_mode=auth_mode,
        admin_user=os.getenv("ADMIN_USER", "admin").strip() or "admin",
        admin_password=os.getenv("ADMIN_PASSWORD", "lanterna"),
        timezone=os.getenv("TZ", "Europe/Rome").strip() or "Europe/Rome",
        restic_bin=os.getenv("RESTIC_BIN", "restic").strip() or "restic",
    )
