"""Microsoft Purview DLP enforcement and response playbook."""

from __future__ import annotations

from typing import Any

from app.models.alert import Alert


DLP_RESPONSE_STEPS: tuple[dict[str, str], ...] = (
    {
        "id": "audit-to-block",
        "label": "Assess impact of moving the matched DLP policy from Audit to Block",
    },
    {
        "id": "quarantine-share",
        "label": "Quarantine the file and revoke anonymous or external sharing links",
    },
    {
        "id": "notify-user-soc",
        "label": "Notify the user and the SOC distribution list of the DLP match",
    },
    {
        "id": "preserve-evidence",
        "label": "Preserve Purview activity records and endpoint evidence",
    },
)


def is_purview_dlp_alert(alert: Alert) -> bool:
    """Return True when the alert originated from Purview DLP / Insider Risk."""
    source = (alert.source or "").strip().lower()
    category = (alert.category or "").strip().lower()
    title = (alert.title or "").lower()
    if source == "purview":
        return True
    if category == "data" and any(token in title for token in ("dlp", "purview", "usb", "copilot")):
        return True
    return False


def assess_audit_to_block(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Estimate the operational impact of switching a DLP policy to Block."""
    payload = raw or {}
    mode = str(payload.get("EnforcementMode") or payload.get("enforcement_mode") or "Audit")
    sits = payload.get("SensitiveInformationTypes") or payload.get("sensitive_information_types") or []
    sit_count = len(sits) if isinstance(sits, list) else 1
    already_blocking = mode.lower() == "block"
    return {
        "current_mode": mode,
        "recommended_mode": "Block" if not already_blocking else "Block",
        "sensitive_type_count": sit_count,
        "user_impact": "low" if already_blocking else "medium",
        "rationale": (
            "Policy already blocks the activity; confirm business exceptions."
            if already_blocking
            else "Audit/Warn mode allowed the activity; Block would prevent repeat exfiltration."
        ),
    }


def apply_dlp_response(alert: Alert) -> None:
    """Record DLP response actions on the alert without calling external APIs."""
    if not is_purview_dlp_alert(alert):
        return
    enrichment = dict(alert.enrichment or {})
    raw = alert.raw if isinstance(alert.raw, dict) else {}
    enrichment["dlp_response"] = {
        "playbook": "purview_dlp_enforcement",
        "policy_name": raw.get("PolicyName") or raw.get("policy_name"),
        "enforcement_mode": raw.get("EnforcementMode") or raw.get("enforcement_mode"),
        "sensitive_information_types": raw.get("SensitiveInformationTypes")
        or raw.get("sensitive_information_types")
        or [],
        "impact_assessment": assess_audit_to_block(raw),
        "actions": [dict(step) for step in DLP_RESPONSE_STEPS],
        "status": "queued",
    }
    tags = list(enrichment.get("playbook_tags") or [])
    if "DLP_ENFORCEMENT" not in tags:
        tags.append("DLP_ENFORCEMENT")
    enrichment["playbook_tags"] = tags
    alert.enrichment = enrichment
    if not alert.assigned_to:
        alert.assigned_to = "dlp-ir-queue"
