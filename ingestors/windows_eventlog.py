"""Windows Event Log JSON ingestor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ingestors.shared.api_client import IngestApiClient
from ingestors.shared.config import IngestorConfig


def load_windows_events(path: Path) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        return [payload]
    return []


def main() -> None:
    parser = argparse.ArgumentParser(description="Forward Windows Event Log JSON to KESTREL")
    parser.add_argument("--file", type=Path, required=True)
    args = parser.parse_args()
    IngestApiClient(IngestorConfig.from_env("WindowsEventLog")).post_events(load_windows_events(args.file))


if __name__ == "__main__":
    main()
