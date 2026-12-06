from __future__ import annotations

import hmac
from fastapi import Cookie, HTTPException, Request, status

from app.config import Settings
from app.crypto import SecretVault

COOKIE_NAME = "lanterna_session"

FORWARD_AUTH_HEADERS = (
    "X-authentik-username",
    "Remote-User",
    "X-Forwarded-User",
    "X-Auth-Request-User",
)


def resolve_current_user(
    request: Request,
    settings: Settings,
    vault: SecretVault,
    session_cookie: str | None = None,
) -> str | None:
    if settings.auth_mode == "disabled":
        return "local-admin"

    if settings.auth_mode == "forward_auth":
        for header in FORWARD_AUTH_HEADERS:
            val = request.headers.get(header, "").strip()
            if val:
                return val
        # Fallback to session cookie if accessed directly via internal IP
        if session_cookie:
            return vault.verify_session_token(session_cookie)
        return None

    # Built-in authentication
    token = session_cookie
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    return vault.verify_session_token(token)


def verify_credentials(username: str, password: str, settings: Settings) -> bool:
    user_ok = hmac.compare_digest(username.strip(), settings.admin_user)
    pass_ok = hmac.compare_digest(password, settings.admin_password)
    return user_ok and pass_ok


def require_user(
    request: Request,
    lanterna_session: str | None = Cookie(default=None),
) -> str:
    settings: Settings = request.app.state.settings
    vault: SecretVault = request.app.state.vault
    user = resolve_current_user(request, settings, vault, lanterna_session)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Autenticazione richiesta.")
    return user
