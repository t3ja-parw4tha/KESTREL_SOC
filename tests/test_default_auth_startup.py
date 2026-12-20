"""Default startup must fail closed: no demo JWT and 401 on protected routes."""

import os

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings, get_settings
from app.main import app


@pytest.mark.asyncio
async def test_settings_default_demo_mode_is_false(monkeypatch):
    monkeypatch.delenv("DEMO_MODE", raising=False)
    settings = Settings(_env_file=None)
    assert settings.demo_mode is False


@pytest.mark.asyncio
async def test_default_startup_enforces_auth_and_issues_no_demo_jwt():
    os.environ["DEMO_MODE"] = "false"
    get_settings.cache_clear()
    try:
        settings = Settings(_env_file=None)
        assert settings.demo_mode is False
        assert get_settings().demo_mode is False
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            status = await client.get("/api/v1/auth/demo-status")
            assert status.status_code == 200
            body = status.json()
            assert body["demo_mode"] is False
            assert body["strict_auth"] is True

            session = await client.post("/api/v1/auth/demo-session")
            assert session.status_code == 404
            assert "access_token" not in session.json()

            for path in (
                "/api/v1/alerts",
                "/api/v1/incidents",
                "/api/v1/dashboard/stats",
                "/",
                "/alerts",
                "/incidents",
            ):
                response = await client.get(path)
                assert response.status_code == 401, path
                assert "access_token" not in response.text
    finally:
        os.environ["DEMO_MODE"] = "false"
        get_settings.cache_clear()
