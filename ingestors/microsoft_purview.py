"""Microsoft Purview DLP and Insider Risk telemetry ingestor.

Normalizes Purview DLP / Insider Risk alerts into the KESTREL ingest schema
and optionally pushes them to POST /api/v1/ingest. No credentials are stored
in source; tokens come from the environment.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ingestors.shared.api_client import IngestApiClient
from ingestors.shared.config import IngestorConfig
from ingestors.shared.logger import get_logger

SOURCE_NAME = "Purview"
log = get_logger("kestrel.ingestors.purview")

SUPPORTED_ALERT_TYPES = (
    "usb_exfiltration",
    "email_outbound_policy",
    "cloud_sharing_violation",
    "copilot_prompt_leak",
    "insider_bulk_download",
)

_ENFORCEMENT_MODES = {"audit", "warn", "block"}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value).strip()
    return [text] if text else []


def normalize_purview_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Purview DLP / Insider Risk record to the KESTREL event schema."""
    alert_type = str(
        raw.get("AlertType") or raw.get("alert_type") or raw.get("Operation") or "dlp_policy_match"
    ).strip()
    mode = str(raw.get("EnforcementMode") or raw.get("enforcement_mode") or "Audit").strip()
    if mode.lower() not in _ENFORCEMENT_MODES:
        mode = "Audit"
    sits = _as_list(
        raw.get("SensitiveInformationTypes")
        or raw.get("sensitive_information_types")
        or raw.get("SensitiveInfoTypes")
    )
    timestamp = (
        raw.get("Timestamp")
        or raw.get("timestamp")
        or raw.get("CreationTime")
        or datetime.now(timezone.utc).isoformat()
    )
    title = str(
        raw.get("Title")
        or raw.get("title")
        or raw.get("PolicyName")
        or "Microsoft Purview DLP Alert"
    )
    return {
        "id": raw.get("AlertId") or raw.get("id"),
        "Title": title,
        "title": title,
        "Severity": raw.get("Severity") or raw.get("severity") or "High",
        "AlertType": alert_type,
        "alert_type": alert_type,
        "Category": "Data",
        "PolicyName": raw.get("PolicyName") or raw.get("policy_name") or "Unnamed DLP Policy",
        "EnforcementMode": mode.title() if mode.lower() != "audit" else "Audit",
        "SensitiveInformationTypes": sits,
        "UserPrincipalName": raw.get("UserPrincipalName") or raw.get("user_id") or raw.get("Actor"),
        "DeviceName": raw.get("DeviceName") or raw.get("device_name") or raw.get("Workload"),
        "Workload": raw.get("Workload") or raw.get("workload") or "Microsoft 365",
        "Operation": raw.get("Operation") or raw.get("operation") or alert_type,
        "ClientIP": raw.get("ClientIP") or raw.get("SourceIP") or raw.get("source_ip"),
        "Destination": raw.get("Destination") or raw.get("Recipient") or raw.get("SiteUrl"),
        "Timestamp": timestamp,
        "InsiderRiskLevel": raw.get("InsiderRiskLevel") or raw.get("RiskLevel"),
        "raw_source": "Microsoft Purview",
    }


def load_events_from_file(path: Path) -> list[dict[str, Any]]:
    """Load Purview events from a JSON array or JSONL file."""
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        payload = json.loads(stripped)
        if not isinstance(payload, list):
            raise ValueError("JSON file must contain an array of events")
        return [normalize_purview_event(item) for item in payload if isinstance(item, dict)]
    events: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if isinstance(item, dict):
            events.append(normalize_purview_event(item))
    return events


def sample_demo_events() -> list[dict[str, Any]]:
    """Synthetic Purview DLP events for local replay. No real personal data."""
    now = datetime.now(timezone.utc).isoformat()
    samples = [
        {
            "AlertId": "purview-usb-001",
            "Title": "Endpoint DLP: sensitive files copied to USB",
            "Severity": "High",
            "AlertType": "usb_exfiltration",
            "PolicyName": "Block USB transfer of PII and source code",
            "EnforcementMode": "Audit",
            "SensitiveInformationTypes": ["PII", "Source Code"],
            "UserPrincipalName": "morgan.lee@examplecorp.local",
            "DeviceName": "LAPTOP-FIN-014",
            "Workload": "Endpoint",
            "Operation": "FileCopiedToRemovableMedia",
            "ClientIP": "10.20.4.18",
            "Timestamp": now,
        },
        {
            "AlertId": "purview-email-001",
            "Title": "Outbound email matched PHI DLP policy",
            "Severity": "High",
            "AlertType": "email_outbound_policy",
            "PolicyName": "Protect PHI in outbound mail",
            "EnforcementMode": "Warn",
            "SensitiveInformationTypes": ["PHI"],
            "UserPrincipalName": "morgan.lee@examplecorp.local",
            "DeviceName": "EXO-MAILBOX",
            "Workload": "Exchange",
            "Operation": "DlpRuleMatch",
            "Destination": "external-partner@example.net",
            "Timestamp": now,
        },
        {
            "AlertId": "purview-share-001",
            "Title": "Anonymous sharing link created for PCI records",
            "Severity": "Critical",
            "AlertType": "cloud_sharing_violation",
            "PolicyName": "Block anonymous SaaS sharing of PCI",
            "EnforcementMode": "Block",
            "SensitiveInformationTypes": ["PCI"],
            "UserPrincipalName": "morgan.lee@examplecorp.local",
            "DeviceName": "SHAREPOINT-FINANCE",
            "Workload": "SharePoint",
            "Operation": "AnonymousLinkCreated",
            "SiteUrl": "https://examplecorp.sharepoint.local/sites/finance",
            "Timestamp": now,
        },
        {
            "AlertId": "purview-copilot-001",
            "Title": "Copilot prompt contained source code secrets",
            "Severity": "High",
            "AlertType": "copilot_prompt_leak",
            "PolicyName": "Detect sensitive data in AI prompts",
            "EnforcementMode": "Audit",
            "SensitiveInformationTypes": ["Source Code"],
            "UserPrincipalName": "morgan.lee@examplecorp.local",
            "DeviceName": "M365-COPILOT",
            "Workload": "Copilot",
            "Operation": "AIPromptSubmitted",
            "Timestamp": now,
        },
        {
            "AlertId": "purview-insider-001",
            "Title": "Insider risk: bulk download of sensitive files",
            "Severity": "Critical",
            "AlertType": "insider_bulk_download",
            "PolicyName": "Insider Risk Management - departing user",
            "EnforcementMode": "Audit",
            "SensitiveInformationTypes": ["PII", "PHI"],
            "UserPrincipalName": "morgan.lee@examplecorp.local",
            "DeviceName": "LAPTOP-FIN-014",
            "Workload": "InsiderRisk",
            "Operation": "BulkDownload",
            "InsiderRiskLevel": "High",
            "Timestamp": now,
        },
    ]
    return [normalize_purview_event(item) for item in samples]


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest Microsoft Purview DLP alerts into KESTREL")
    parser.add_argument("--file", type=Path, help="JSON or JSONL file of Purview alerts")
    parser.add_argument("--demo", action="store_true", help="Push synthetic demo events")
    parser.add_argument("--dry-run", action="store_true", help="Print normalized events without posting")
    args = parser.parse_args()

    if args.file:
        events = load_events_from_file(args.file)
    elif args.demo:
        events = sample_demo_events()
    else:
        parser.error("Provide --file or --demo")
        return

    if args.dry_run:
        print(json.dumps(events, indent=2))
        return

    client = IngestApiClient(IngestorConfig.from_env(SOURCE_NAME))
    result = client.post_events(events)
    log.info("purview.ingest complete ingested=%s", result.get("ingested"))


if __name__ == "__main__":
    main()
