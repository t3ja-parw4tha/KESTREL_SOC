"""Incident notes, status updates, and report export."""

import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from app.database import SessionLocal
from app.main import app
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.security.auth import create_access_token


async def _seed_incident() -> str:
    incident_id = str(uuid.uuid4())
    async with SessionLocal() as db:
        db.add(
            Alert(
                id=str(uuid.uuid4()),
                title="Correlated brute force",
                source="Sentinel",
                severity=AlertSeverity.HIGH,
                category="Auth",
                status=AlertStatus.OPEN,
                incident_group_id=incident_id,
                risk_score=72,
            )
        )
        await db.commit()
    return incident_id


@pytest.mark.asyncio
async def test_incident_note_status_and_markdown_export():
    incident_id = await _seed_incident()
    token, _ = create_access_token(user_id=1, role="analyst")
    headers = {"Authorization": f"Bearer {token}"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=headers) as client:
        patched = await client.patch(f"/api/v1/incidents/{incident_id}", json={"status": "in_progress"})
        assert patched.status_code == 200
        note = await client.post(
            f"/api/v1/incidents/{incident_id}/notes",
            json={"body": "Validated VPN source IP and locked the account."},
        )
        assert note.status_code == 200
        detail = await client.get(f"/api/v1/incidents/{incident_id}")
        assert detail.status_code == 200
        assert detail.json()["status"] == "in_progress"
        assert detail.json()["notes"]
        exported = await client.get(f"/api/v1/incidents/{incident_id}/export?format=markdown")
        assert exported.status_code == 200
        assert "Incident Report" in exported.text
        json_export = await client.get(f"/api/v1/incidents/{incident_id}/export?format=json")
        assert json_export.status_code == 200
        assert json_export.json()["incident_id"] == incident_id
