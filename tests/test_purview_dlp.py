"""Unit and integration tests for Microsoft Purview DLP ingest, mapping, and playbook."""

from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.decision_engine.engine import run_decision_engine
from app.core.decision_engine.types import DecisionInput
from app.core.mitre.mapping import map_alert_to_techniques
from app.core.parsers import parse_event
from app.core.parsers.purview import PurviewParser
from app.main import app
from app.playbooks.dlp import apply_dlp_response, assess_audit_to_block, is_purview_dlp_alert
from app.security.auth import create_access_token
from ingestors.microsoft_purview import normalize_purview_event, sample_demo_events


USB_EVENT = {
    "Title": "Endpoint DLP: sensitive files copied to USB",
    "Severity": "High",
    "AlertType": "usb_exfiltration",
    "PolicyName": "Block USB transfer of PII",
    "EnforcementMode": "Audit",
    "SensitiveInformationTypes": ["PII", "Source Code"],
    "UserPrincipalName": "morgan.lee@examplecorp.local",
    "DeviceName": "LAPTOP-FIN-014",
    "ClientIP": "10.20.4.18",
    "Timestamp": datetime.now(timezone.utc).isoformat(),
}


def test_purview_parser_extracts_user_device_and_category():
    parser = PurviewParser()
    parsed = parser.parse(USB_EVENT)
    assert parsed.category == "Data"
    assert parsed.user_id == "morgan.lee@examplecorp.local"
    assert parsed.asset_id == "LAPTOP-FIN-014"
    assert parsed.severity == "High"


def test_normalize_purview_event_keeps_policy_fields():
    normalized = normalize_purview_event(USB_EVENT)
    assert normalized["PolicyName"] == "Block USB transfer of PII"
    assert normalized["EnforcementMode"] == "Audit"
    assert "PII" in normalized["SensitiveInformationTypes"]


def test_sample_demo_events_cover_required_alert_types():
    types = {event["AlertType"] for event in sample_demo_events()}
    assert {
        "usb_exfiltration",
        "email_outbound_policy",
        "cloud_sharing_violation",
        "copilot_prompt_leak",
        "insider_bulk_download",
    }.issubset(types)


def test_purview_usb_maps_to_exfiltration_over_physical_medium():
    alert = parse_event("Purview", USB_EVENT)
    techniques = {t.technique_id for t in map_alert_to_techniques(alert)}
    assert "T1052" in techniques
    assert "T1213" in techniques


def test_purview_risk_score_includes_dlp_modifiers():
    alert = parse_event("Purview", USB_EVENT)
    output = run_decision_engine(DecisionInput(alert=alert, asset=None, threat=None, history=None))
    assert output.risk_score >= 60


def test_dlp_playbook_records_response_actions():
    from app.models.alert import Alert, AlertSeverity, AlertStatus

    alert = Alert(
        id="dlp-1",
        title=USB_EVENT["Title"],
        source="Purview",
        severity=AlertSeverity.HIGH,
        category="Data",
        status=AlertStatus.OPEN,
        raw=USB_EVENT,
        enrichment={},
    )
    assert is_purview_dlp_alert(alert)
    apply_dlp_response(alert)
    assert alert.assigned_to == "dlp-ir-queue"
    assert alert.enrichment["dlp_response"]["policy_name"] == "Block USB transfer of PII"
    assessment = assess_audit_to_block(USB_EVENT)
    assert assessment["recommended_mode"] == "Block"


@pytest.mark.asyncio
async def test_purview_ingest_endpoint_creates_alert():
    token, _ = create_access_token(user_id=1, role="admin")
    headers = {"Authorization": f"Bearer {token}"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=headers) as client:
        response = await client.post(
            "/api/v1/ingest",
            json={"source": "Purview", "events": [USB_EVENT]},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["ingested"] == 1
    assert body["alerts"]
