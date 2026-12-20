"""Synthetic multi-stage SOC scenarios for zero-setup live demo replay."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.ingest import process_events
from app.models.playbook import Playbook
from app.playbooks.library import PLAYBOOK_LIBRARY
from ingestors.microsoft_purview import sample_demo_events

SCENARIO_IDS = (
    "brute_force_credential_compromise",
    "purview_dlp_exfiltration",
    "endpoint_malware_lateral_movement",
)


def _ts(minutes_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()


def brute_force_events() -> list[dict[str, Any]]:
    user = "alex.chen@examplecorp.local"
    attacker = "203.0.113.77"
    return [
        {
            "Severity": "High",
            "DisplayName": "Brute force: multiple failed logins against finance VPN",
            "AlertType": "BruteForce",
            "Category": "Auth",
            "UserPrincipalName": user,
            "SourceIP": attacker,
            "CompromisedEntity": "VPN-GW-01",
            "StartTime": _ts(12),
        },
        {
            "Severity": "High",
            "DisplayName": "Brute force password spray against privileged accounts",
            "AlertType": "BruteForce",
            "Category": "Auth",
            "UserPrincipalName": user,
            "SourceIP": attacker,
            "CompromisedEntity": "VPN-GW-01",
            "StartTime": _ts(10),
        },
        {
            "Severity": "Critical",
            "DisplayName": "Successful login after brute force from untrusted IP",
            "AlertType": "success_after_failures",
            "Category": "Auth",
            "UserPrincipalName": user,
            "SourceIP": attacker,
            "CompromisedEntity": "VPN-GW-01",
            "StartTime": _ts(8),
            "success_after_failures": True,
        },
    ]


def malware_lateral_events() -> list[dict[str, Any]]:
    return [
        {
            "title": "Trojan dropper executed from user download",
            "severity": "High",
            "category": "Execution",
            "devices": [
                {
                    "deviceDnsName": "WKS-HR-019",
                    "networkInterfaces": [{"ipAddress": "10.20.8.19"}],
                }
            ],
            "relatedUser": {"userName": "riley.nguyen@examplecorp.local"},
            "alertCreationTime": _ts(7),
            "mitreTechniques": [{"id": "T1204", "category": "Execution"}],
        },
        {
            "title": "Suspicious lateral movement over SMB admin share",
            "severity": "Critical",
            "category": "LateralMovement",
            "devices": [
                {
                    "deviceDnsName": "WKS-HR-019",
                    "networkInterfaces": [{"ipAddress": "10.20.8.19"}],
                }
            ],
            "relatedUser": {"userName": "riley.nguyen@examplecorp.local"},
            "alertCreationTime": _ts(5),
            "mitreTechniques": [{"id": "T1021", "category": "LateralMovement"}],
        },
        {
            "event_type": "alert",
            "src_ip": "10.20.8.19",
            "dest_ip": "198.51.100.24",
            "alert": {
                "severity": 1,
                "signature": "ET MALWARE Possible C2 Beacon",
                "category": "Malware",
            },
            "timestamp": _ts(4),
        },
    ]


async def ensure_demo_playbooks(db: AsyncSession) -> list[str]:
    """Install built-in playbooks needed for a visible demo response trail."""
    installed: list[str] = []
    wanted = {"dlp_enforcement", "bruteforce_triage", "ransomware_triage"}
    for template in PLAYBOOK_LIBRARY:
        if template.key not in wanted:
            continue
        existing = (
            await db.execute(select(Playbook).where(Playbook.name == template.name))
        ).scalar_one_or_none()
        if existing:
            existing.is_active = True
            continue
        db.add(
            Playbook(
                name=template.name,
                description=template.description,
                is_active=True,
                trigger_type=template.trigger_type,
                conditions=template.conditions,
                actions=template.actions,
            )
        )
        installed.append(template.key)
    await db.flush()
    return installed


async def replay_scenarios(
    db: AsyncSession,
    scenario_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Ingest synthetic scenarios through the real parse/score/correlate pipeline."""
    selected = scenario_ids or list(SCENARIO_IDS)
    unknown = [sid for sid in selected if sid not in SCENARIO_IDS]
    if unknown:
        raise ValueError(f"Unknown scenario ids: {unknown}")

    await ensure_demo_playbooks(db)
    replay_tag = datetime.now(timezone.utc).strftime("%H%M%S")

    batches: list[tuple[str, str, list[dict[str, Any]]]] = []
    if "brute_force_credential_compromise" in selected:
        batches.append(("brute_force_credential_compromise", "Sentinel", brute_force_events()))
    if "purview_dlp_exfiltration" in selected:
        batches.append(("purview_dlp_exfiltration", "Purview", sample_demo_events()))
    if "endpoint_malware_lateral_movement" in selected:
        malware = malware_lateral_events()
        batches.append(("endpoint_malware_lateral_movement", "Defender", malware[:2]))
        batches.append(("endpoint_malware_lateral_movement", "Suricata", malware[2:]))

    ingested: list[str] = []
    errors: list[str] = []
    scenario_counts: dict[str, int] = {sid: 0 for sid in selected}
    for scenario_id, source, events in batches:
        stamped: list[dict[str, Any]] = []
        for event in events:
            item = dict(event)
            title = str(item.get("Title") or item.get("DisplayName") or item.get("title") or "Demo alert")
            unique_title = f"{title} [{replay_tag}]"
            if "DisplayName" in item:
                item["DisplayName"] = unique_title
            if "Title" in item:
                item["Title"] = unique_title
            if "title" in item:
                item["title"] = unique_title
            if source == "Suricata":
                alert = dict(item.get("alert") or {})
                alert["signature"] = unique_title
                item["alert"] = alert
            # Always mint a fresh alert id so repeated demo clicks do not collide.
            item["id"] = None
            item.pop("AlertId", None)
            stamped.append(item)
        ids, batch_errors = await process_events(db, source, stamped)
        ingested.extend(ids)
        errors.extend(batch_errors)
        scenario_counts[scenario_id] = scenario_counts.get(scenario_id, 0) + len(ids)

    return {
        "status": "ok",
        "scenarios": selected,
        "ingested": len(ingested),
        "alert_ids": ingested,
        "scenario_alert_counts": scenario_counts,
        "errors": errors,
        "ai_mode": "rule_based_fallback_when_unconfigured",
    }
