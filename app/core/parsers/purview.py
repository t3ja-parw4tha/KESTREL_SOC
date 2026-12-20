"""Microsoft Purview DLP and Insider Risk alert parser."""

from __future__ import annotations

from typing import Any

from app.core.parsers.base import BaseParser, ParsedEvent, parse_timestamp

_SEVERITY_MAP = {
    "informational": "Low",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}

_ALERT_TYPE_CATEGORY = {
    "usb_exfiltration": "Data",
    "email_outbound_policy": "Data",
    "cloud_sharing_violation": "Data",
    "copilot_prompt_leak": "Data",
    "insider_bulk_download": "Data",
    "insider_risk": "Data",
}


def _first(*values: Any) -> str | None:
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return None


class PurviewParser(BaseParser):
    """Parser for Microsoft Purview DLP / Insider Risk Management alerts."""

    def get_severity(self, event: dict[str, Any]) -> str:
        raw = _first(event.get("Severity"), event.get("severity"), event.get("RiskLevel"))
        if not raw:
            mode = (_first(event.get("EnforcementMode"), event.get("enforcement_mode")) or "").lower()
            if mode == "block":
                return "High"
            if mode == "warn":
                return "Medium"
            return "Medium"
        return _SEVERITY_MAP.get(raw.lower(), "Medium")

    def get_category(self, event: dict[str, Any]) -> str:
        alert_type = (
            _first(event.get("AlertType"), event.get("alert_type"), event.get("Operation")) or ""
        ).lower()
        if alert_type in _ALERT_TYPE_CATEGORY:
            return _ALERT_TYPE_CATEGORY[alert_type]
        blob = " ".join(
            str(event.get(k) or "")
            for k in ("Title", "title", "PolicyName", "Workload", "Category")
        ).lower()
        if any(token in blob for token in ("dlp", "exfil", "usb", "share", "copilot", "insider")):
            return "Data"
        return "Policy"

    def extract_title(self, event: dict[str, Any]) -> str:
        title = _first(
            event.get("Title"),
            event.get("title"),
            event.get("AlertName"),
            event.get("PolicyName"),
        )
        if title:
            return title[:500]
        return "Microsoft Purview DLP Alert"

    def extract_asset_id(self, event: dict[str, Any]) -> str | None:
        return _first(
            event.get("DeviceName"),
            event.get("device_name"),
            event.get("Workload"),
            event.get("SiteUrl"),
            event.get("asset_id"),
        )

    def extract_user_id(self, event: dict[str, Any]) -> str | None:
        return _first(
            event.get("UserPrincipalName"),
            event.get("user_id"),
            event.get("UserId"),
            event.get("Actor"),
        )

    def extract_source_ip(self, event: dict[str, Any]) -> str | None:
        return _first(
            event.get("ClientIP"),
            event.get("SourceIP"),
            event.get("source_ip"),
            event.get("IPAddress"),
        )

    def parse(self, event: dict[str, Any]) -> ParsedEvent:
        dest = _first(event.get("Destination"), event.get("dest_ip"), event.get("Recipient"))
        ts = parse_timestamp(
            event.get("Timestamp")
            or event.get("timestamp")
            or event.get("CreationTime")
            or event.get("TimeGenerated")
        )
        return ParsedEvent(
            title=self.extract_title(event),
            severity=self.get_severity(event),
            category=self.get_category(event),
            asset_id=self.extract_asset_id(event),
            user_id=self.extract_user_id(event),
            source_ip=self.extract_source_ip(event),
            dest_ip=dest,
            timestamp=ts,
            raw=dict(event),
        )
