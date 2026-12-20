"""Brute-force response helpers used by the SOAR playbook library."""

from app.models.alert import Alert


def matches_brute_force(alert: Alert) -> bool:
    title = (alert.title or "").lower()
    category = (alert.category or "").lower()
    return "brute" in title or (category == "auth" and "failed login" in title)
