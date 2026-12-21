"""Legacy HTML pages accept refresh-session cookies and keep mutations CSRF-protected."""

import uuid
from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import User
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.security.auth import hash_password


async def _ensure_analyst() -> None:
    async with SessionLocal() as db:
        existing = (
            await db.execute(select(User).where(User.username == "page-analyst"))
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                User(
                    username="page-analyst",
                    email="page-analyst@kestrel.local",
                    password_hash=hash_password("StrongP@ssw0rd!"),
                    role="analyst",
                    is_active=True,
                    updated_at=datetime.now(timezone.utc),
                )
            )
            await db.commit()


async def _login(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": "page-analyst", "password": "StrongP@ssw0rd!"},
    )
    assert response.status_code == 200
    assert response.cookies.get("soc_refresh_token")


@pytest.mark.asyncio
async def test_unauthenticated_legacy_pages_return_401():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for path in ("/", "/alerts", "/incidents"):
            response = await client.get(path)
            assert response.status_code == 401, path


@pytest.mark.asyncio
async def test_cookie_authenticated_browser_navigation_to_legacy_pages():
    await _ensure_analyst()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await _login(client)
        for path in ("/", "/alerts", "/incidents"):
            response = await client.get(path)
            assert response.status_code == 200, path
            assert "text/html" in response.headers.get("content-type", "")


@pytest.mark.asyncio
async def test_cookie_authenticated_alert_update_requires_csrf_and_succeeds():
    await _ensure_analyst()
    alert_id = str(uuid.uuid4())
    async with SessionLocal() as db:
        db.add(
            Alert(
                id=alert_id,
                title="Legacy page status update",
                source="test",
                severity=AlertSeverity.LOW,
                category="Auth",
                status=AlertStatus.OPEN,
            )
        )
        await db.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await _login(client)
        missing_csrf = await client.patch(
            f"/api/v1/alerts/{alert_id}",
            json={"status": "in_progress"},
        )
        assert missing_csrf.status_code == 403

        dummy_bearer = await client.patch(
            f"/api/v1/alerts/{alert_id}",
            json={"status": "in_progress"},
            headers={"Authorization": "Bearer dummy"},
        )
        assert dummy_bearer.status_code == 403

        csrf = await client.get("/api/v1/auth/csrf-token")
        assert csrf.status_code == 200
        token = csrf.json()["csrf_token"]
        updated = await client.patch(
            f"/api/v1/alerts/{alert_id}",
            json={"status": "in_progress"},
            headers={"X-CSRF-Token": token},
        )
        assert updated.status_code == 200

        detail = await client.get(f"/alerts/{alert_id}")
        assert detail.status_code == 200
        assert "Legacy page status update" in detail.text

    async with SessionLocal() as db:
        row = await db.get(Alert, alert_id)
        assert row is not None
        assert row.status == AlertStatus.IN_PROGRESS
