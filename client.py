"""verify(): signed POST to the VPS, strict response checking. Never logs secrets."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Callable

import requests

from shared.types import VerifyRequest, VerifyResult
from telephony.signing import canonical, sign, verify_sig

_REQ_FIELDS = ("request_id", "label", "hint", "origin", "amount", "nonce", "expires_at")
_RESP_FIELDS = {"request_id", "digits", "nonce"}
_MAX_DIGITS = 12


class HttpTelephony:
    def __init__(self, vps_url: str, hmac_key: str, verify_mode: str = "popup",
                 timeout_s: float = 75.0, audit_log_path: str = "logs/audit.jsonl",
                 clock: Callable[[], float] = time.time):
        self._url = (vps_url or "").rstrip("/")
        self._key = hmac_key or ""
        # Anything but an explicit "call" is popup mode: no network, fail safe.
        self._mode = "call" if (verify_mode or "").strip().lower() == "call" else "popup"
        self._timeout = float(timeout_s)
        self._audit_path = Path(audit_log_path)
        self._clock = clock
        self._lock = threading.Lock()
        self._used_nonces: set[str] = set()
        self._seen_sigs: set[str] = set()

    # ------------------------------------------------------------ public
    def verify(self, req: VerifyRequest) -> VerifyResult:
        result = self._verify(req)
        self._audit(req, result)
        return result

    # ------------------------------------------------------------ internals
    def _fail(self, req: VerifyRequest, error: str) -> VerifyResult:
        return VerifyResult(request_id=req.request_id, ok=False, digits="", error=error)

    def _verify(self, req: VerifyRequest) -> VerifyResult:
        if self._mode == "popup":
            return self._fail(req, "popup_mode")
        if not self._url or not self._key:
            return self._fail(req, "not_configured")
        if self._clock() >= req.expires_at:
            return self._fail(req, "expired")
        with self._lock:
            if req.nonce in self._used_nonces:
                return self._fail(req, "replay")
            self._used_nonces.add(req.nonce)

        body = {f: getattr(req, f) for f in _REQ_FIELDS}  # explicit: nothing else can leak
        raw = canonical(body)
        deadline = time.monotonic() + self._timeout
        try:
            resp = requests.post(
                f"{self._url}/verify", data=raw, allow_redirects=False,
                headers={"Content-Type": "application/json", "X-Signature": sign(self._key, body)},
                timeout=(min(10.0, self._timeout), max(0.05, deadline - time.monotonic())),
            )
        except requests.Timeout:
            return self._fail(req, "timeout")
        except requests.RequestException:
            return self._fail(req, "http_error")

        if resp.status_code != 200:
            return self._fail(req, "http_error")
        try:
            data = json.loads(resp.content)
        except ValueError:
            return self._fail(req, "bad_response")
        if not isinstance(data, dict):
            return self._fail(req, "bad_response")

        sig = resp.headers.get("X-Signature", "")
        if not verify_sig(self._key, data, sig):
            return self._fail(req, "bad_signature")

        if self._clock() > req.expires_at:
            return self._fail(req, "expired")

        with self._lock:
            if sig.lower() in self._seen_sigs:
                return self._fail(req, "replay")
            nonce = data.get("nonce")
            if nonce != req.nonce:
                # Validly signed but not for this request: a replayed older response.
                if isinstance(nonce, str) and nonce in self._used_nonces:
                    return self._fail(req, "replay")
                return self._fail(req, "bad_response")
            if data.get("request_id") != req.request_id:
                return self._fail(req, "bad_response")
            digits = data.get("digits")
            if (set(data) != _RESP_FIELDS or not isinstance(digits, str)
                    or len(digits) > _MAX_DIGITS or (digits and not digits.isdigit())):
                return self._fail(req, "bad_response")
            self._seen_sigs.add(sig.lower())
        return VerifyResult(request_id=req.request_id, ok=True, digits=digits, error="")

    def _audit(self, req: VerifyRequest, result: VerifyResult) -> None:
        # Event shape = shared.types.AuditEvent. No digits, keys, signatures or nonces.
        event = {
            "ts": time.time(), "session_id": "", "event": "verification",
            "label_or_entity": req.label,
            "outcome": "ok" if result.ok else (result.error or "failed"),
            "reason": result.error, "origin": req.origin, "value_hash": "",
            "extra": {"request_id": req.request_id, "mode": self._mode},
        }
        try:
            self._audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock, open(self._audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
        except OSError:
            pass
