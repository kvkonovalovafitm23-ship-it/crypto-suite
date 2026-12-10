import json
import logging
from datetime import datetime, timezone
from pathlib import Path

SENSITIVE = {"password", "key", "private_key", "nonce", "iv", "salt", "secret"}

def _clean(data):
    if isinstance(data, dict):
        return {k: ("***" if k.lower() in SENSITIVE else _clean(v)) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [_clean(v) for v in data]
    return data

def log_event(operation, status="OK", **details):
    path = Path("logs")
    path.mkdir(exist_ok=True)
    record = {"time": datetime.now(timezone.utc).isoformat(),
              "operation": operation, "status": status, **_clean(details)}
    with (path / "events.log").open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record
