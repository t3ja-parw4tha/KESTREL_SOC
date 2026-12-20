"""Tests for live demo replay and demo session endpoints."""

import os

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import get_settings
from app.main import app
from app.security.auth import create_access_token


@pytest.mark.asyncio
async def test_demo_replay_requires_auth():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/api/v1/demo/replay", json={"scenarios": []})
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_demo_replay_ingests_three_scenarios():
    os.environ["DEMO_MODE"] = "true"
    get_settings.cache_clear()
    token, _ = create_access_token(user_id=1, role="admin")
    headers = {"Authorization": f"Bearer {token}"}
    try:
        await _replay_three_scenarios(headers)
    finally:
        os.environ["DEMO_MODE"] = "false"
        get_settings.cache_clear()


async def _replay_three_scenarios(headers: dict) -> None:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=headers) as client:
        response = await client.post(
            "/api/v1/demo/replay",
            json={
                "scenarios": [
                    "brute_force_credential_compromise",
                    "purview_dlp_exfiltration",
                    "endpoint_malware_lateral_movement",
                ]
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert body["ingested"] >= 8
        assert body["errors"] == []

        alerts = await client.get("/api/v1/alerts")
        assert alerts.status_code == 200
        incidents = await client.get("/api/v1/incidents")
        assert incidents.status_code == 200
        coverage = await client.get("/api/v1/mitre/coverage")
        assert coverage.status_code == 200
        playbooks = await client.get("/api/v1/playbooks")
        assert playbooks.status_code == 200
        assert any("Purview DLP" in (p.get("name") or "") for p in playbooks.json())


@pytest.mark.asyncio
async def test_demo_replay_disabled_when_demo_mode_false():
    os.environ["DEMO_MODE"] = "false"
    get_settings.cache_clear()
    token, _ = create_access_token(user_id=1, role="admin")
    headers = {"Authorization": f"Bearer {token}"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=headers) as client:
        response = await client.post("/api/v1/demo/replay", json={"scenarios": []})
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_demo_session_disabled_when_demo_mode_false():
    get_settings.cache_clear()
    os.environ["DEMO_MODE"] = "false"
    get_settings.cache_clear()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        status = await client.get("/api/v1/auth/demo-status")
        assert status.status_code == 200
        session = await client.post("/api/v1/auth/demo-session")
    assert session.status_code == 404
    get_settings.cache_clear()


@pytest.mark.asyncio
async def test_demo_session_issues_jwt_when_enabled():
    os.environ["DEMO_MODE"] = "true"
    get_settings.cache_clear()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            status = await client.get("/api/v1/auth/demo-status")
            assert status.json()["demo_mode"] is True
            session = await client.post("/api/v1/auth/demo-session")
            assert session.status_code == 200
            token = session.json()["access_token"]
            alerts = await client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {token}"})
            assert alerts.status_code == 200
            unauth = await client.get("/api/v1/alerts")
            assert unauth.status_code == 401
            os.environ["DEMO_MODE"] = "false"
            get_settings.cache_clear()
            refreshed = await client.post("/api/v1/auth/refresh")
            assert refreshed.status_code == 401
    finally:
        os.environ["DEMO_MODE"] = "false"
        get_settings.cache_clear()
