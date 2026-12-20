"""HTTP client that posts normalized events to the KESTREL ingest API."""

from __future__ import annotations

from typing import Any

import httpx

from ingestors.shared.config import IngestorConfig
from ingestors.shared.logger import get_logger

log = get_logger("kestrel.ingestors.api")


class IngestApiClient:
    """Posts batches of events to POST /api/v1/ingest."""

    def __init__(self, config: IngestorConfig) -> None:
        self._config = config

    def post_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        if not events:
            return {"status": "ok", "ingested": 0, "alerts": [], "errors": []}
        if not self._config.api_token:
            raise RuntimeError("KESTREL_API_TOKEN is required to push events")
        url = f"{self._config.api_base_url}/api/v1/ingest"
        headers = {
            "Authorization": f"Bearer {self._config.api_token}",
            "Content-Type": "application/json",
        }
        payload = {"source": self._config.source_name, "events": events}
        with httpx.Client(timeout=self._config.timeout_seconds) as client:
            response = client.post(url, json=payload, headers=headers)
            response.raise_for_status()
            data = response.json()
            log.info("ingest.ok source=%s ingested=%s", self._config.source_name, data.get("ingested"))
            return data
