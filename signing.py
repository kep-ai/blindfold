"""HMAC signing helpers. CONTRACT section 7: canonical JSON, HMAC-SHA256, hex digest."""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(key: str | bytes, obj: Any) -> str:
    k = key.encode("utf-8") if isinstance(key, str) else key
    return hmac.new(k, canonical(obj), hashlib.sha256).hexdigest()


def verify_sig(key: str | bytes, obj: Any, signature: str | None) -> bool:
    if not signature:
        return False
    return hmac.compare_digest(sign(key, obj), signature.strip().lower())
