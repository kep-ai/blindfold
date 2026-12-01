"""Incremental reader for logs/audit.jsonl (one AuditEvent JSON per line)."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Union

DEFAULT_AUDIT = Path(__file__).resolve().parent.parent / "logs" / "audit.jsonl"


def read_new_events(path: Union[str, Path], offset: int = 0) -> tuple[list[dict], int]:
    """Parse complete lines after byte `offset`. Returns (events, new_offset).

    A trailing partial line (writer mid-write) is left for the next call; malformed lines are skipped.
    A file shorter than `offset` (truncated or rotated) is re-read from the start.
    """
    p = Path(path)
    if not p.exists():
        return [], 0
    size = p.stat().st_size
    if size < offset:
        offset = 0
    with p.open("rb") as f:
        f.seek(offset)
        chunk = f.read()
    end = chunk.rfind(b"\n")
    if end == -1:
        return [], offset
    events = []
    for line in chunk[:end].split(b"\n"):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line.decode("utf-8"))
        except ValueError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events, offset + end + 1


def tail(path: Union[str, Path], n: int = 100) -> list[dict]:
    events, _ = read_new_events(path, 0)
    return events[-n:]


def format_row(ev: dict) -> dict:
    """Flatten an AuditEvent dict into display columns."""
    ts = ev.get("ts")
    clock = time.strftime("%H:%M:%S", time.localtime(ts)) if isinstance(ts, (int, float)) else ""
    return {
        "time": clock,
        "event": ev.get("event", ""),
        "entity/label": ev.get("label_or_entity", ""),
        "outcome": ev.get("outcome", ""),
        "reason": ev.get("reason", ""),
        "origin": ev.get("origin", ""),
        "hash": ev.get("value_hash", ""),
        "session": ev.get("session_id", ""),
    }
