"""Shared configuration for standalone KESTREL ingestors."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class IngestorConfig:
    """Runtime settings loaded from the environment. No secrets are hardcoded."""

    api_base_url: str
    api_token: str
    source_name: str
    timeout_seconds: float = 15.0

    @classmethod
    def from_env(cls, source_name: str) -> "IngestorConfig":
        return cls(
            api_base_url=os.environ.get("KESTREL_API_URL", "http://localhost:8000").rstrip("/"),
            api_token=os.environ.get("KESTREL_API_TOKEN", ""),
            source_name=source_name,
            timeout_seconds=float(os.environ.get("KESTREL_INGEST_TIMEOUT", "15")),
        )
