"""Exfiltration response helpers used by the SOAR playbook library."""

from app.models.alert import Alert


def matches_exfiltration(alert: Alert) -> bool:
    category = (alert.category or "").lower()
    title = (alert.title or "").lower()
    source = (alert.source or "").lower()
    return category == "data" or "exfil" in title or source == "purview"
