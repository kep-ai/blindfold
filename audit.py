"""Append-only JSONL audit log. Never receives a secret value, only salted hashes."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import asdict
from typing import Any

from shared.types import AuditEvent

_lock = threading.Lock()


def value_hash(value: str) -> str:
    """sha256(AUDIT_SALT + value)[:16]. Raises if AUDIT_SALT is unset (fail closed)."""
    salt = os.environ.get("AUDIT_SALT")
    if not salt:
        raise RuntimeError("AUDIT_SALT is not set")
    return hashlib.sha256((salt + value).encode("utf-8")).hexdigest()[:16]


class AuditLog:
    def __init__(self, path: str = "logs/audit.jsonl"):
        self.path = path

    def write(self, session_id: str, event: str, label: str = "", outcome: str = "",
              reason: str = "", origin: str = "", vhash: str = "",
              extra: dict[str, Any] | None = None) -> None:
        ev = AuditEvent(ts=time.time(), session_id=session_id, event=event,  # type: ignore[arg-type]
                        label_or_entity=label, outcome=outcome, reason=reason,
                        origin=origin, value_hash=vhash, extra=extra or {})
        try:
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, exist_ok=True)
            line = json.dumps(asdict(ev), ensure_ascii=False)
            with _lock, open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass  # logging must never break or leak; the decision path still fails closed elsewhere
