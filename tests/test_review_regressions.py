"""Regression coverage for demo, ingest, mapping, and correlation review fixes."""

import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.config import get_settings
from app.core.decision_engine.correlation import correlate_alerts
from app.core.decision_engine.types import NormalizedAlert
from app.core.ingest import process_events
from app.core.mitre.mapping import map_alert_to_techniques
from app.core.parsers import parse_event
from app.database import SessionLocal
from app.main import app
from app.models import Playbook, User
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.services.demo_replay import brute_force_events, ensure_demo_playbooks


def _alert(**kwargs) -> NormalizedAlert:
    defaults = dict(
        id=str(uuid.uuid4()),
        title="Data alert",
        source="Purview",
        severity="High",
        category="Data",
        asset_id=None,
        user_id=None,
        source_ip=None,
        alert_type="usb_exfiltration",
        timestamp=datetime.now(timezone.utc),
        raw={},
        mitre_techniques=[{"technique_id": "T1213"}],
        enrichment={},
    )
    defaults.update(kwargs)
    return NormalizedAlert(**defaults)


def test_purview_underscore_alert_type_maps_without_title_keyword():
    alert = parse_event(
        "Purview",
        {
            "Title": "Policy match",
            "AlertType": "usb_exfiltration",
            "Severity": "High",
        },
    )
    techniques = {item.technique_id for item in map_alert_to_techniques(alert)}
    assert "T1052" in techniques


def test_purview_email_alert_does_not_match_ai_substring():
    alert = parse_event(
        "Purview",
        {
            "Title": "Email outbound policy match for failed delivery",
            "AlertType": "email_outbound_policy",
            "Severity": "High",
        },
    )
    techniques = {item.technique_id for item in map_alert_to_techniques(alert)}
    assert "T1114" in techniques
    assert "T1567" in techniques


def test_unrelated_data_alerts_do_not_correlate_on_generic_technique():
    now = datetime.now(timezone.utc)
    current = _alert(id="a1", user_id="alice", timestamp=now)
    other = _alert(id="a2", user_id="bob", timestamp=now)
    result = correlate_alerts(current, [other])
    assert result.correlated_alert_ids == []
    assert result.incident_group_id is None


def test_correlation_reuses_oldest_existing_incident_group():
    now = datetime.now(timezone.utc)
    older = _alert(
        id="a1",
        user_id="alice",
        asset_id="LAPTOP-1",
        timestamp=now - timedelta(minutes=4),
        incident_group_id="group-older",
    )
    newer = _alert(
        id="a2",
        user_id="alice",
        asset_id="LAPTOP-1",
        timestamp=now - timedelta(minutes=1),
        incident_group_id="group-newer",
    )
    current = _alert(id="a3", user_id="alice", asset_id="LAPTOP-1", timestamp=now)
    result = correlate_alerts(current, [newer, older])
    assert result.incident_group_id == "group-older"


def test_correlation_reuses_existing_incident_group_across_minutes():
    now = datetime.now(timezone.utc)
    earlier = _alert(
        id="a1",
        user_id="alice",
        asset_id="LAPTOP-1",
        timestamp=now - timedelta(minutes=2),
        incident_group_id="group-existing",
    )
    current = _alert(
        id="a2",
        user_id="alice",
        asset_id="LAPTOP-1",
        timestamp=now,
    )
    result = correlate_alerts(current, [earlier])
    assert "a1" in result.correlated_alert_ids
    assert result.incident_group_id == "group-existing"


def test_demo_bruteforce_events_parse_as_auth():
    for event in brute_force_events():
        parsed = parse_event("Sentinel", event)
        assert parsed.category == "Auth"


@pytest.mark.asyncio
async def test_demo_session_does_not_block_setup_and_rejects_disabled_account():
    os.environ["DEMO_MODE"] = "true"
    get_settings.cache_clear()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            before = await client.get("/api/v1/auth/setup-status")
            session = await client.post("/api/v1/auth/demo-session")
            assert session.status_code == 200
            after = await client.get("/api/v1/auth/setup-status")
            assert after.json()["setup_complete"] == before.json()["setup_complete"]
            unauth = await client.get("/api/v1/alerts")
            assert unauth.status_code == 401

        async with SessionLocal() as db:
            user = (
                await db.execute(select(User).where(User.username == "demo-analyst"))
            ).scalar_one()
            user.is_active = False
            user.role = "admin"
            await db.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            disabled = await client.post("/api/v1/auth/demo-session")
            assert disabled.status_code == 403
    finally:
        os.environ["DEMO_MODE"] = "false"
        get_settings.cache_clear()
        async with SessionLocal() as db:
            user = (
                await db.execute(select(User).where(User.username == "demo-analyst"))
            ).scalar_one_or_none()
            if user is not None:
                user.is_active = True
                user.role = "senior_analyst"
                await db.commit()


@pytest.mark.asyncio
async def test_demo_replay_does_not_reactivate_disabled_playbook():
    async with SessionLocal() as db:
        existing = (
            await db.execute(
                select(Playbook).where(Playbook.name == "Brute-Force Triage - Identity Attack Pattern")
            )
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                Playbook(
                    name="Brute-Force Triage - Identity Attack Pattern",
                    description="disabled for test",
                    is_active=False,
                    trigger_type="alert_created",
                    conditions=[],
                    actions=[],
                )
            )
        else:
            existing.is_active = False
        await db.commit()
        await ensure_demo_playbooks(db)
        await db.commit()
        row = (
            await db.execute(
                select(Playbook).where(Playbook.name == "Brute-Force Triage - Identity Attack Pattern")
            )
        ).scalar_one()
        assert row.is_active is False


@pytest.mark.asyncio
async def test_tagged_alert_still_deduplicates():
    title = "Repeated VPN brute force"
    async with SessionLocal() as db:
        db.add(
            Alert(
                id=str(uuid.uuid4()),
                title=f"[BRUTEFORCE_TRIAGE] {title}",
                source="Sentinel",
                severity=AlertSeverity.HIGH,
                category="Auth",
                status=AlertStatus.IN_PROGRESS,
                enrichment={"duplicate_count": 1},
            )
        )
        await db.commit()
        ingested, errors = await process_events(
            db,
            "Sentinel",
            [
                {
                    "DisplayName": title,
                    "AlertType": "Auth",
                    "Severity": "High",
                    "UserPrincipalName": "alex.chen@examplecorp.local",
                }
            ],
        )
        await db.commit()
        assert errors == []
        assert ingested == []
        row = (
            await db.execute(select(Alert).where(Alert.title == f"[BRUTEFORCE_TRIAGE] {title}"))
        ).scalar_one()
        assert row.enrichment["duplicate_count"] == 2


@pytest.mark.asyncio
async def test_failed_ingest_event_does_not_persist(monkeypatch):
    from app.core import ingest as ingest_mod

    async def _boom(*_args, **_kwargs):
        raise RuntimeError("forced-playbook-failure")

    monkeypatch.setattr(ingest_mod, "run_playbooks_for_alert", _boom)
    marker = f"rollback-{uuid.uuid4()}"
    async with SessionLocal() as db:
        ingested, errors = await process_events(
            db,
            "Sentinel",
            [{"DisplayName": marker, "AlertType": "Auth", "Severity": "Low"}],
        )
        await db.commit()
        assert ingested == []
        assert errors
        row = (await db.execute(select(Alert).where(Alert.title == marker))).scalar_one_or_none()
        assert row is None
