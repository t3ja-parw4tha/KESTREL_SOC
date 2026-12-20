"""Suricata EVE JSON ingestor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ingestors.shared.api_client import IngestApiClient
from ingestors.shared.config import IngestorConfig


def load_eve_alerts(path: Path) -> list[dict]:
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if item.get("event_type") == "alert":
            events.append(item)
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="Forward Suricata EVE alerts to KESTREL")
    parser.add_argument("--file", type=Path, required=True)
    args = parser.parse_args()
    events = load_eve_alerts(args.file)
    IngestApiClient(IngestorConfig.from_env("Suricata")).post_events(events)


if __name__ == "__main__":
    main()
