"""CSRF protection via double-submit with server-side session token."""

import hmac
import secrets

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.security.auth import REFRESH_TOKEN_COOKIE
from app.security.rbac import get_current_user_optional, get_current_user_or_cookie

CSRF_SESSION_KEY = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"

# Safe HTTP methods that do not require CSRF validation
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def generate_csrf_token() -> str:
    return secrets.token_hex(32)


async def get_csrf_token(
    request: Request,
    _user: dict = Depends(get_current_user_or_cookie),
) -> dict:
    """Generate and store a CSRF token in the server-side session."""
    token = request.session.get(CSRF_SESSION_KEY)
    if not token:
        token = generate_csrf_token()
        request.session[CSRF_SESSION_KEY] = token
    return {"csrf_token": token}


async def verify_csrf(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> None:
    """FastAPI dependency: validate CSRF token on state-changing requests.

    Safe methods (GET, HEAD, OPTIONS) are always skipped.

    Non-browser API clients (API key auth, direct integrations) will not have a
    server-side CSRF session token — those requests are skipped automatically.
    Only browser sessions that have fetched a CSRF token via GET /auth/csrf-token
    are subject to strict validation.
    """
    if request.method.upper() in _SAFE_METHODS:
        return

    session_token: str = request.session.get(CSRF_SESSION_KEY, "")
    has_refresh_cookie = bool(request.cookies.get(REFRESH_TOKEN_COOKIE))
    # A dummy or invalid Authorization header must not skip CSRF. Only a verified
    # Bearer access token counts as API-client authentication.
    valid_bearer = await get_current_user_optional(request, db) is not None

    # Cookie-authenticated browser mutations must present a CSRF token.
    # Valid Bearer API clients without a CSRF session remain exempt.
    if not session_token:
        if has_refresh_cookie and not valid_bearer:
            raise HTTPException(status_code=403, detail="CSRF token missing")
        return

    header_token: str = request.headers.get(CSRF_HEADER, "")

    if not header_token:
        raise HTTPException(status_code=403, detail="CSRF token missing")

    if not hmac.compare_digest(session_token.encode(), header_token.encode()):
        raise HTTPException(status_code=403, detail="CSRF token mismatch")
