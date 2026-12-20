"""Authentication and session API routes."""

import uuid
from datetime import datetime, timezone, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, HTTPException
from sqlalchemy import delete, or_, select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.database import get_db
from app.models import ApiKey, AuditLog, Session, User
from app.schemas.auth import (
    ApiKeyCreateRequest,
    ApiKeyResponse,
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    SessionResponse,
    CreateUserRequest,
    UpdateUserRequest,
)
from app.security.auth import (
    REFRESH_TOKEN_COOKIE,
    create_access_token,
    create_refresh_token,
    verify_token,
    blocklist_add,
    blocklist_check,
    hash_password,
    verify_password,
    validate_password_policy,
    check_lockout,
    record_failed_login,
    clear_failed_logins,
    get_progressive_delay,
    get_recent_failure_count,
    create_session,
    get_user_sessions,
    generate_api_key,
)
from app.security.rbac import get_current_user, require_permission, get_role_permissions
from app.security.exceptions import SecurityError
from app.security.csrf import get_csrf_token, verify_csrf

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE_MAX_AGE = 7 * 24 * 3600  # 7 days


def _identity_actor(user: dict | None) -> str | None:
    if not user:
        return None
    return str(user.get("username") or user.get("sub") or "") or None


def _add_identity_audit(
    db: AsyncSession,
    *,
    action: str,
    actor: str | None,
    target: str | None,
    details: dict,
) -> None:
    db.add(
        AuditLog(
            id=str(uuid.uuid4()),
            action=action,
            alert_id=target,
            analyst=actor,
            details=details,
        )
    )


def _set_refresh_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=REFRESH_TOKEN_COOKIE,
        value=token,
        max_age=REFRESH_COOKIE_MAX_AGE,
        httponly=True,
        secure=not get_settings().debug,
        samesite="strict",
        path="/",
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(key=REFRESH_TOKEN_COOKIE, path="/")


@router.post("/login", response_model=LoginResponse)
async def login(
    request: Request,
    response: Response,
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """Authenticate user; set httpOnly refresh cookie; return access token."""
    import asyncio

    locked, locked_until = await check_lockout(db, body.username)
    if locked:
        raise HTTPException(
            status_code=423,
            detail=f"Account locked until {locked_until.isoformat() if locked_until else 'later'}",
        )
    fail_count = await get_recent_failure_count(db, body.username)
    if fail_count > 0:
        delay = get_progressive_delay(fail_count)
        await asyncio.sleep(delay)
    stmt = select(User).where(User.username == body.username, User.is_active.is_(True))
    r = await db.execute(stmt)
    user = r.scalar_one_or_none()
    client_ip = request.client.host if request.client else None
    if not user or not verify_password(body.password, user.password_hash):
        await record_failed_login(db, body.username, client_ip)
        _add_identity_audit(
            db,
            action="auth.login_failure",
            actor=body.username,
            target=None,
            details={"username": body.username, "ip_address": client_ip, "reason": "invalid_credentials"},
        )
        raise HTTPException(status_code=401, detail="Invalid username or password")
    await clear_failed_logins(db, user.username)
    access_token, _ = create_access_token(user.id, user.role)
    refresh_token, refresh_jti = create_refresh_token(user.id, user.role)
    await create_session(
        db,
        user.id,
        refresh_jti,
        client_ip,
        request.headers.get("user-agent"),
    )
    _add_identity_audit(
        db,
        action="auth.login_success",
        actor=str(user.id),
        target=str(user.id),
        details={"username": user.username, "role": user.role, "ip_address": client_ip},
    )
    from app.config import get_settings
    settings = get_settings()
    expires_in = getattr(settings, "access_token_expire_minutes", 15) * 60
    _set_refresh_cookie(response, refresh_token)
    return LoginResponse(access_token=access_token, token_type="bearer", expires_in=expires_in)


@router.post("/setup")
async def first_time_setup(
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """Create first admin user. Only works if no real users exist."""
    if body.username.strip().lower() == "demo-analyst":
        raise HTTPException(status_code=400, detail="Username is reserved")
    if await _setup_complete(db):
        raise HTTPException(
            status_code=403,
            detail="Setup already completed. Use admin account.",
        )
    from app.security.auth import hash_password, validate_password_policy

    validate_password_policy(body.password, body.username)
    user = User(
        username=body.username,
        email=f"{body.username}@kestrel.local",
        password_hash=hash_password(body.password),
        role="admin",
        is_active=True,
        updated_at=datetime.now(timezone.utc),
    )
    db.add(user)
    await db.commit()
    return {"created": True, "username": user.username}


@router.get("/setup-status")
async def setup_status(db: AsyncSession = Depends(get_db)):
    """Check if initial setup is complete. The demo analyst does not count."""
    return {"setup_complete": await _setup_complete(db)}


async def _setup_complete(db: AsyncSession) -> bool:
    """Demo analyst does not complete setup. Any other user, including an admin named demo-analyst, does."""
    result = await db.execute(
        select(func.count())
        .select_from(User)
        .where(or_(User.username != "demo-analyst", User.role != "senior_analyst"))
    )
    return (result.scalar() or 0) > 0


@router.get("/demo-status")
async def demo_status():
    """Public flag used by the frontend to start a seamless demo session."""
    settings = get_settings()
    return {
        "demo_mode": bool(settings.demo_mode),
        "strict_auth": not bool(settings.demo_mode),
    }


@router.post("/demo-session")
async def demo_session(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Issue a real JWT for the demo analyst when DEMO_MODE is enabled.

    Protected APIs still require this token. When DEMO_MODE is false the
    endpoint returns 404 so production deployments stay fail-closed.
    """
    import secrets

    settings = get_settings()
    if not settings.demo_mode:
        raise HTTPException(status_code=404, detail="Demo mode is disabled")

    username = "demo-analyst"
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if user is None:
        user = User(
            username=username,
            email="demo-analyst@kestrel.local",
            password_hash=hash_password(secrets.token_urlsafe(24) + "Aa1!"),
            role="senior_analyst",
            is_active=True,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(user)
        await db.flush()
    elif not user.is_active:
        raise HTTPException(status_code=403, detail="Demo analyst account is disabled")

    # Demo sessions always use the fixed senior_analyst role.
    demo_role = "senior_analyst"
    access_token, _ = create_access_token(user.id, demo_role)
    refresh_token, refresh_jti = create_refresh_token(user.id, demo_role)
    client_ip = request.client.host if request.client else None
    await create_session(
        db,
        user.id,
        refresh_jti,
        client_ip,
        request.headers.get("user-agent"),
    )
    _add_identity_audit(
        db,
        action="auth.demo_session",
        actor=str(user.id),
        target=str(user.id),
        details={"username": user.username, "role": demo_role, "ip_address": client_ip},
    )
    expires_in = getattr(settings, "access_token_expire_minutes", 15) * 60
    _set_refresh_cookie(response, refresh_token)
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": {"id": str(user.id), "username": user.username, "role": demo_role},
        "demo_mode": True,
    }


@router.get("/csrf-token")
async def csrf_token(data: dict = Depends(get_csrf_token)):
    """Return a CSRF token bound to the current server session."""
    return data


@router.post("/users", status_code=201)
async def create_user(
    body: CreateUserRequest,
    _admin: dict = Depends(require_permission("admin:write")),
    _csrf: None = Depends(verify_csrf),
    db: AsyncSession = Depends(get_db),
):
    """Admin only: create a new user with a specific role."""
    from app.security.auth import hash_password, validate_password_policy

    validate_password_policy(body.password, body.username)
    existing = await db.execute(select(User).where(User.username == body.username))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Username already exists")
    user = User(
        username=body.username,
        email=body.email or f"{body.username}@kestrel.local",
        password_hash=hash_password(body.password),
        role=body.role,
        is_active=True,
        updated_at=datetime.now(timezone.utc),
    )
    db.add(user)
    await db.flush()
    _add_identity_audit(
        db,
        action="identity.user_create",
        actor=_identity_actor(_admin),
        target=str(user.id),
        details={"username": user.username, "role": user.role, "is_active": user.is_active},
    )
    await db.commit()
    return {"username": user.username, "role": user.role, "created": True}


@router.get("/users/analysts")
async def list_analysts(
    _user: Annotated[dict, Depends(require_permission("alerts:assign"))],
    db: AsyncSession = Depends(get_db),
):
    """
    Return active users who can be assigned alerts (analyst, senior_analyst, admin).
    Viewers are excluded — they cannot work alerts.
    Accessible by senior_analyst and admin (requires alerts:assign).
    Returns minimal fields: id, username, role.
    """
    r = await db.execute(
        select(User)
        .where(
            User.is_active.is_(True),
            User.role.in_(["analyst", "senior_analyst", "admin"]),
        )
        .order_by(User.username.asc())
    )
    analysts = r.scalars().all()
    return {
        "analysts": [
            {"id": u.id, "username": u.username, "role": u.role}
            for u in analysts
        ]
    }


@router.get("/users")
async def list_users(
    _admin: dict = Depends(require_permission("admin:write")),
    db: AsyncSession = Depends(get_db),
):
    r = await db.execute(select(User).order_by(User.created_at.desc()))
    users = r.scalars().all()
    return {
        "users": [
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "role": u.role,
                "is_active": u.is_active,
                "created_at": u.created_at.isoformat() if u.created_at else None,
            }
            for u in users
        ]
    }


@router.patch("/users/{user_id}")
async def update_user(
    user_id: int,
    body: UpdateUserRequest,
    _admin: dict = Depends(require_permission("admin:write")),
    _csrf: None = Depends(verify_csrf),
    db: AsyncSession = Depends(get_db),
):
    r = await db.execute(select(User).where(User.id == user_id))
    u = r.scalar_one_or_none()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    old_role = u.role
    old_active = bool(u.is_active)
    if body.role is not None:
        u.role = body.role
    if body.is_active is not None:
        u.is_active = body.is_active
    u.updated_at = datetime.now(timezone.utc)
    _add_identity_audit(
        db,
        action="identity.user_update",
        actor=_identity_actor(_admin),
        target=str(u.id),
        details={
            "username": u.username,
            "old_role": old_role,
            "new_role": u.role,
            "old_is_active": old_active,
            "new_is_active": bool(u.is_active),
        },
    )
    await db.commit()
    return {"updated": True}

@router.post("/refresh", response_model=LoginResponse)
async def refresh(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Validate refresh cookie; rotate tokens; set new httpOnly cookie."""
    token = request.cookies.get(REFRESH_TOKEN_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token")
    try:
        payload = verify_token(token)
    except SecurityError:
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid token type")
    jti = payload.get("jti") or ""
    if await blocklist_check(db, jti):
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=401, detail="Token revoked")
    user_id = int(payload["sub"])
    role = payload.get("role", "analyst")
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    if user.username == "demo-analyst":
        if not get_settings().demo_mode:
            _clear_refresh_cookie(response)
            raise HTTPException(status_code=401, detail="Demo mode is disabled")
        role = "senior_analyst"
    # Revoke old refresh (rotation) and delete its session row
    await blocklist_add(db, jti, datetime.fromtimestamp(payload["exp"], tz=timezone.utc))
    await db.execute(delete(Session).where(Session.refresh_jti == jti))
    # New tokens
    access_token, _ = create_access_token(user_id, role)
    refresh_token, refresh_jti = create_refresh_token(user_id, role)
    client_ip = request.client.host if request.client else None
    await create_session(
        db,
        user_id,
        refresh_jti,
        client_ip,
        request.headers.get("user-agent"),
    )
    _add_identity_audit(
        db,
        action="auth.token_refresh",
        actor=str(user_id),
        target=str(user_id),
        details={"user_id": user_id, "role": role, "ip_address": client_ip},
    )
    settings = get_settings()
    expires_in = getattr(settings, "access_token_expire_minutes", 15) * 60
    _set_refresh_cookie(response, refresh_token)
    return LoginResponse(access_token=access_token, token_type="bearer", expires_in=expires_in)


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
):
    """Blocklist access jti and refresh jti; clear cookie."""
    auth = request.headers.get("Authorization")
    if auth and auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1].strip()
        try:
            payload = verify_token(token)
            exp_ts = payload.get("exp")
            if exp_ts:
                await blocklist_add(db, payload["jti"], datetime.fromtimestamp(exp_ts, tz=timezone.utc))
        except SecurityError:
            pass
    refresh_token = request.cookies.get(REFRESH_TOKEN_COOKIE)
    if refresh_token:
        try:
            payload = verify_token(refresh_token)
            exp_ts = payload.get("exp")
            if exp_ts:
                await blocklist_add(db, payload["jti"], datetime.fromtimestamp(exp_ts, tz=timezone.utc))
        except SecurityError:
            pass
    _clear_refresh_cookie(response)
    _add_identity_audit(
        db,
        action="auth.logout",
        actor=_identity_actor(user),
        target=str(user.get("sub")) if user.get("sub") else None,
        details={"username": user.get("username") or user.get("sub")},
    )
    return {"status": "ok"}


@router.post("/change-password")
async def change_password(
    body: ChangePasswordRequest,
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
):
    """Validate old password; enforce new password policy; update hash."""
    user_id = int(user["sub"])
    stmt = select(User).where(User.id == user_id)
    r = await db.execute(stmt)
    u = r.scalar_one_or_none()
    if not u or not verify_password(body.old_password, u.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    validate_password_policy(body.new_password, u.username)
    u.password_hash = hash_password(body.new_password)
    _add_identity_audit(
        db,
        action="identity.password_change",
        actor=_identity_actor(user),
        target=str(u.id),
        details={"username": u.username},
    )
    await db.commit()
    return {"status": "ok"}


@router.get("/sessions", response_model=list[SessionResponse])
async def list_sessions(
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user),
):
    """List active sessions for current user."""
    user_id = int(user["sub"])
    sessions = await get_user_sessions(db, user_id)
    return [
        SessionResponse(
            id=s.id,
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            created_at=s.created_at.isoformat() if s.created_at else "",
            last_activity=s.last_activity.isoformat() if s.last_activity else None,
        )
        for s in sessions
    ]


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: int,
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
):
    """Revoke a specific session (blocklist its refresh token)."""
    user_id = int(user["sub"])
    stmt = select(Session).where(Session.id == session_id, Session.user_id == user_id)
    r = await db.execute(stmt)
    session = r.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    # Blocklist refresh token so it cannot be used again (exp far future)
    block_exp = datetime.now(timezone.utc) + timedelta(days=8)
    await blocklist_add(db, session.refresh_jti, block_exp)
    _add_identity_audit(
        db,
        action="identity.session_revoke",
        actor=_identity_actor(user),
        target=str(session_id),
        details={"user_id": user_id},
    )
    await db.delete(session)
    await db.commit()
    return {"status": "ok"}


@router.post("/api-keys", response_model=ApiKeyResponse)
async def create_api_key(
    body: ApiKeyCreateRequest,
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(require_permission("users:manage")),
    _csrf: None = Depends(verify_csrf),
):
    """Generate new API key (admin only). Key returned once."""
    import json
    allowed = get_role_permissions(user.get("role", ""))
    for p in body.permissions:
        if p not in allowed:
            raise HTTPException(status_code=403, detail=f"Permission not allowed: {p}")
    plain_key, key_hash = generate_api_key(body.permissions)
    created_by = int(user["sub"])
    api_key = ApiKey(
        key_hash=key_hash,
        name=body.name,
        permissions=json.dumps(body.permissions),
        created_by_id=created_by,
    )
    db.add(api_key)
    await db.flush()
    _add_identity_audit(
        db,
        action="identity.api_key_create",
        actor=_identity_actor(user),
        target=str(api_key.id),
        details={"name": body.name, "permissions": body.permissions},
    )
    await db.commit()
    return ApiKeyResponse(
        id=api_key.id,
        name=api_key.name,
        key=plain_key,
        permissions=body.permissions,
        created_at=api_key.created_at.isoformat() if api_key.created_at else "",
    )


@router.get("/users/{user_id}/activity")
async def get_user_activity(
    user_id: str,
    _admin: Annotated[dict, Depends(require_permission("users:manage"))],
    db: AsyncSession = Depends(get_db),
):
    """Return last 50 audit events where the actor or target matches the user (admin only)."""
    try:
        parsed_user_id = int(user_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid user id") from exc

    # Look up user to get username for matching
    target_user = (
        await db.execute(select(User).where(User.id == parsed_user_id))
    ).scalar_one_or_none()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    username = target_user.username
    subject_actor = str(parsed_user_id)

    rows = (
        await db.execute(
            select(AuditLog)
            .where(AuditLog.analyst.in_([username, subject_actor]))
            .order_by(AuditLog.timestamp.desc())
            .limit(50)
        )
    ).scalars().all()

    return {
        "user_id": str(parsed_user_id),
        "username": username,
        "total": len(rows),
        "events": [
            {
                "id": r.id,
                "action": r.action,
                "target": r.alert_id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "ip_address": r.ip_address,
                "details": r.details,
                "method": r.method,
                "path": r.path,
            }
            for r in rows
        ],
    }
