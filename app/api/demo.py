"""Zero-setup live demo / attack replay API."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.database import get_db
from app.security.csrf import verify_csrf
from app.security.rbac import require_permission
from app.services.demo_replay import SCENARIO_IDS, replay_scenarios

router = APIRouter(prefix="/demo", tags=["demo"])


class DemoReplayRequest(BaseModel):
    scenarios: list[str] = Field(default_factory=lambda: list(SCENARIO_IDS), max_length=8)


class DemoReplayResponse(BaseModel):
    status: str
    scenarios: list[str]
    ingested: int
    alert_ids: list[str]
    scenario_alert_counts: dict[str, int]
    errors: list[str]
    ai_mode: str


@router.get("/scenarios")
async def list_demo_scenarios(
    _user: Annotated[dict, Depends(require_permission("dashboard:read"))],
) -> dict:
    """List synthetic attack-replay scenarios available without external API keys."""
    return {
        "items": [
            {
                "id": "brute_force_credential_compromise",
                "name": "Brute-Force and Credential Compromise",
                "sources": ["Sentinel"],
            },
            {
                "id": "purview_dlp_exfiltration",
                "name": "Microsoft Purview DLP Data Exfiltration",
                "sources": ["Purview"],
            },
            {
                "id": "endpoint_malware_lateral_movement",
                "name": "Endpoint Malware Lateral Movement",
                "sources": ["Defender", "Suricata"],
            },
        ]
    }


@router.post("/replay", response_model=DemoReplayResponse)
async def replay_demo(
    body: DemoReplayRequest,
    _user: Annotated[dict, Depends(require_permission("ingest:write"))],
    _csrf: Annotated[None, Depends(verify_csrf)],
    db: AsyncSession = Depends(get_db),
) -> DemoReplayResponse:
    """Replay synthetic multi-stage SOC scenarios through the live ingest pipeline."""
    if not get_settings().demo_mode:
        raise HTTPException(status_code=404, detail="Demo mode is disabled")
    try:
        result = await replay_scenarios(db, body.scenarios)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await db.commit()
    return DemoReplayResponse(**result)
