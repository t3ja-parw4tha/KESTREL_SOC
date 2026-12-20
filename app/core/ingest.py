"""
Shared ingest processing: parse, decision engine, persist.
Used by API ingest endpoint and by pull connectors (runner).
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.alert_clustering import assign_alert_cluster
from app.core.decision_engine.engine import run_decision_engine
from app.core.decision_engine.types import DecisionInput, NormalizedAlert
from app.core.mitre.mapping import map_alert_to_techniques
from app.core.parsers import parse_event
from app.models import Alert, AlertDecision
from app.models.alert import AlertSeverity, AlertStatus
from app.observability.metrics import ALERTS_INGESTED
from app.playbooks.dlp import apply_dlp_response
from app.security.sanitization import sanitize_log_data
from app.services.soar import run_playbooks_for_alert

DEDUP_WINDOW_MINUTES = 60  # Deduplicate within a 60-minute window
CORRELATION_LOOKBACK_MINUTES = 30
CORRELATION_RECENT_LIMIT = 50
_TAG_PREFIX = re.compile(r"^(?:\[[A-Z0-9_]+\]\s+)+")


def _alert_to_normalized(alert: Alert) -> NormalizedAlert:
    raw_mitre = alert.mitre_techniques
    mitre_list: list[dict] = []
    if isinstance(raw_mitre, dict) and "items" in raw_mitre:
        mitre_list = raw_mitre.get("items") or []
    elif isinstance(raw_mitre, list):
        mitre_list = raw_mitre
    raw = alert.raw if isinstance(alert.raw, dict) else {}
    alert_type = str(raw.get("alert_type") or raw.get("AlertType") or raw.get("type") or "")
    return NormalizedAlert(
        id=alert.id,
        title=alert.title,
        source=alert.source,
        severity=alert.severity.value if alert.severity else str(alert.severity),
        category=alert.category,
        asset_id=alert.asset_id,
        user_id=alert.user_id,
        source_ip=alert.source_ip,
        dest_ip=alert.dest_ip,
        alert_type=alert_type,
        timestamp=_event_timestamp(raw, alert.created_at),
        raw=raw,
        mitre_techniques=mitre_list or None,
        enrichment=alert.enrichment,
        incident_group_id=alert.incident_group_id,
    )


def _event_timestamp(raw: dict, fallback: datetime | None) -> datetime:
    """Prefer the parsed event time stored at ingest over the insert time."""
    value = raw.get("_event_timestamp")
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    if fallback is None:
        return datetime.now(timezone.utc)
    return fallback if fallback.tzinfo else fallback.replace(tzinfo=timezone.utc)


def _dedup_title(title: str) -> str:
    """Strip playbook tag prefixes so tagged alerts still deduplicate."""
    return _TAG_PREFIX.sub("", title or "")[:512]


async def _load_recent_alerts(db: AsyncSession) -> list[NormalizedAlert]:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=CORRELATION_LOOKBACK_MINUTES)
    result = await db.execute(
        select(Alert)
        .where(Alert.created_at >= cutoff)
        .order_by(Alert.created_at.desc())
        .limit(CORRELATION_RECENT_LIMIT)
    )
    return [_alert_to_normalized(row) for row in result.scalars().all()]


async def _find_duplicate(db: AsyncSession, title: str, source: str) -> Alert | None:
    """Return an existing open alert with the same title+source within the dedup window."""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=DEDUP_WINDOW_MINUTES)
    wanted = _dedup_title(title)
    result = await db.execute(
        select(Alert)
        .where(
            Alert.source == source,
            Alert.status.in_([AlertStatus.OPEN, AlertStatus.IN_PROGRESS]),
            Alert.created_at >= cutoff,
        )
        .order_by(Alert.created_at.desc())
        .limit(100)
    )
    for row in result.scalars().all():
        if _dedup_title(row.title) == wanted:
            return row
    return None


async def process_events(
    db: AsyncSession,
    source: str,
    events: list[dict],
) -> tuple[list[str], list[str]]:
    """
    Sanitize, parse, run decision engine, and persist alerts.
    Returns (ingested_ids, errors). Caller commits and enqueues enrichment/notifications.
    """
    ingested_ids: list[str] = []
    errors: list[str] = []
    for idx, raw_event in enumerate(events):
        try:
            async with db.begin_nested():
                alert_id = await _ingest_one(db, source, raw_event)
            if alert_id:
                ingested_ids.append(alert_id)
        except Exception as exc:
            errors.append(f"Event index={idx}: {exc}")
    return ingested_ids, errors


async def _ingest_one(db: AsyncSession, source: str, raw_event: dict) -> str | None:
    """Persist one event. Raises on failure so the caller can roll back the savepoint."""
    sanitized = sanitize_log_data(raw_event)
    normalized = parse_event(source, sanitized)
    raw = dict(normalized.raw or {})
    raw["_event_timestamp"] = normalized.timestamp.isoformat()
    normalized.raw = raw

    mitre_objs = map_alert_to_techniques(normalized)
    mitre_dicts = [
        {
            "technique_id": technique.technique_id,
            "technique_name": technique.technique_name,
            "tactic": technique.tactic,
            "subtechniques": list(technique.subtechniques),
        }
        for technique in mitre_objs
    ]
    normalized.mitre_techniques = mitre_dicts  # type: ignore[assignment]

    decision_input = DecisionInput(
        alert=normalized,
        asset=None,
        threat=None,
        history=None,
    )
    await db.flush()
    recent_alerts = await _load_recent_alerts(db)
    decision_output = run_decision_engine(decision_input, recent_alerts=recent_alerts)

    existing = await _find_duplicate(db, normalized.title[:512], normalized.source)
    if existing is not None:
        enrichment = dict(existing.enrichment or {})
        enrichment["duplicate_count"] = enrichment.get("duplicate_count", 1) + 1
        existing.enrichment = enrichment
        await db.flush()
        return None

    alert_id = normalized.id or str(uuid.uuid4())
    try:
        severity_enum = AlertSeverity(normalized.severity)
    except ValueError:
        severity_enum = AlertSeverity.HIGH

    db_alert = Alert(
        id=alert_id,
        title=normalized.title[:512],
        source=normalized.source,
        severity=severity_enum,
        category=normalized.category,
        status=AlertStatus.OPEN,
        asset_id=normalized.asset_id,
        user_id=normalized.user_id,
        source_ip=normalized.source_ip,
        dest_ip=getattr(normalized, "dest_ip", None),
        mitre_techniques=mitre_dicts,
        raw=normalized.raw,
        enrichment={},
        risk_score=decision_output.risk_score,
        risk_level=decision_output.risk_level,
        confidence=decision_output.confidence,
        incident_group_id=decision_output.incident_group_id,
        correlated_alert_ids=(
            {"ids": decision_output.correlated_alert_ids}
            if decision_output.correlated_alert_ids
            else None
        ),
    )
    db.add(db_alert)
    await db.flush()
    db.add(
        AlertDecision(
            id=str(uuid.uuid4()),
            alert_id=alert_id,
            risk_score=decision_output.risk_score,
            risk_level=decision_output.risk_level,
            confidence=decision_output.confidence,
            explanation={"items": decision_output.explanation},
            recommended_actions={"items": decision_output.recommended_actions},
            mitre_techniques={"items": mitre_dicts},
            correlated_alert_ids=(
                {"ids": decision_output.correlated_alert_ids}
                if decision_output.correlated_alert_ids
                else None
            ),
            incident_group_id=decision_output.incident_group_id,
            engine_version=decision_output.engine_version,
        )
    )

    if not db_alert.incident_group_id:
        cluster = await assign_alert_cluster(db, db_alert)
        if cluster:
            db_alert.enrichment = {
                **(db_alert.enrichment or {}),
                "ai_cluster": cluster,
            }

    if decision_output.incident_group_id and decision_output.correlated_alert_ids:
        related = await db.execute(
            select(Alert).where(Alert.id.in_(decision_output.correlated_alert_ids))
        )
        for peer in related.scalars().all():
            if not peer.incident_group_id:
                peer.incident_group_id = decision_output.incident_group_id

    await run_playbooks_for_alert(db, db_alert)
    apply_dlp_response(db_alert)

    ALERTS_INGESTED.labels(
        source=normalized.source,
        severity=normalized.severity,
        category=normalized.category,
    ).inc()
    return alert_id
