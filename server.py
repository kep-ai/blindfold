"""VPS-side /verify endpoint. Stdlib only. Run: python -m telephony.vps_endpoint.server

Verifies the HMAC signature, expiry and nonce freshness, places a call through a Caller,
and returns signed {request_id, digits, nonce}. It never decides anything: the gate on
the laptop compares digits with the on-screen code. It never receives display_code."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs

try:  # works both as a package (tests) and as a copied standalone folder
    from .caller import Caller, FakeCaller, build_prompt
except ImportError:  # pragma: no cover
    from caller import Caller, FakeCaller, build_prompt  # type: ignore

FIELDS = {"request_id", "label", "hint", "origin", "amount", "nonce", "expires_at"}
MAX_BODY = 4096
MAX_TTL_S = 90          # refuse requests whose expiry is further out than this
MAX_FIELD_LEN = 200


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(key: str, obj) -> str:
    return hmac.new(key.encode("utf-8"), canonical(obj), hashlib.sha256).hexdigest()


class _State:
    def __init__(self, key: str, caller: Caller, clock=time.time):
        self.key, self.caller, self.clock = key, caller, clock
        self.nonces: dict[str, float] = {}
        self.lock = threading.Lock()
        self.call_lock = threading.Lock()  # one phone call at a time

    def claim_nonce(self, nonce: str, expires_at: float) -> bool:
        now = self.clock()
        with self.lock:
            for n in [n for n, e in self.nonces.items() if e < now - 300]:
                del self.nonces[n]
            if nonce in self.nonces:
                return False
            self.nonces[nonce] = expires_at
            return True


def make_server(hmac_key: str, caller: Caller, host: str = "127.0.0.1", port: int = 0,
                clock=time.time) -> ThreadingHTTPServer:
    if not hmac_key:
        raise ValueError("hmac_key required")
    state = _State(hmac_key, caller, clock)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # never log bodies/headers
            pass

        def _send(self, status: int, body: bytes, sig: Optional[str] = None,
                  ctype: str = "application/json"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            if sig:
                self.send_header("X-Signature", sig)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _err(self, status: int, code: str):
            self._send(status, canonical({"error": code}))

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._err(400, "bad_length")
            if length <= 0 or length > MAX_BODY:
                return self._err(400, "bad_length")
            raw = self.rfile.read(length)

            if self.path.startswith("/twilio/") and hasattr(state.caller, "handle_webhook"):
                return self._twilio(raw)
            if self.path != "/verify":
                return self._err(404, "not_found")

            try:
                data = json.loads(raw)
            except ValueError:
                return self._err(400, "bad_json")
            if not isinstance(data, dict):
                return self._err(400, "bad_json")
            sig = (self.headers.get("X-Signature") or "").strip().lower()
            if not sig or not hmac.compare_digest(sign(state.key, data), sig):
                return self._err(401, "bad_signature")
            if set(data) != FIELDS:
                return self._err(400, "bad_fields")
            strs = FIELDS - {"expires_at"}
            if not all(isinstance(data[k], str) and len(data[k]) <= MAX_FIELD_LEN for k in strs):
                return self._err(400, "bad_fields")
            if not data["request_id"] or not data["nonce"] or not data["label"]:
                return self._err(400, "bad_fields")
            exp = data["expires_at"]
            if isinstance(exp, bool) or not isinstance(exp, (int, float)):
                return self._err(400, "bad_fields")
            now = state.clock()
            if now >= exp:
                return self._err(410, "expired")
            if exp - now > MAX_TTL_S:
                return self._err(400, "ttl_too_long")
            if not state.claim_nonce(data["nonce"], exp):
                return self._err(409, "replay")

            prompt = build_prompt(data["label"], data["hint"], data["origin"], data["amount"])
            with state.call_lock:
                remaining = exp - state.clock()
                if remaining <= 0:
                    return self._err(410, "expired")
                try:
                    digits = state.caller.collect_digits(prompt, remaining)
                except Exception:
                    return self._err(502, "call_failed")
            if digits is None:
                return self._err(504, "no_answer")
            if not isinstance(digits, str) or not digits.isdigit() or len(digits) > 12:
                return self._err(502, "bad_digits")
            resp = {"request_id": data["request_id"], "digits": digits, "nonce": data["nonce"]}
            self._send(200, canonical(resp), sign(state.key, resp))

        def _twilio(self, raw: bytes):
            form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
            base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
            try:
                twiml = state.caller.handle_webhook(
                    self.path, base + self.path, form, self.headers.get("X-Twilio-Signature", ""))
            except PermissionError:
                return self._err(403, "forbidden")
            self._send(200, twiml.encode(), ctype="text/xml")

        def do_GET(self):
            self._err(405, "method_not_allowed")

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    key = os.environ.get("VPS_HMAC_KEY", "")
    if not key:
        raise SystemExit("VPS_HMAC_KEY is required")
    kind = os.environ.get("CALLER", "fake").lower()
    if kind == "twilio":
        try:
            from .caller import TwilioCaller
        except ImportError:  # pragma: no cover
            from caller import TwilioCaller  # type: ignore
        caller: Caller = TwilioCaller(
            os.environ["TWILIO_ACCOUNT_SID"], os.environ["TWILIO_AUTH_TOKEN"],
            os.environ["TWILIO_FROM"], os.environ["USER_PHONE"], os.environ["PUBLIC_BASE_URL"])
    else:
        caller = FakeCaller(digits=os.environ.get("FAKE_DIGITS", "00"))
    host, port = os.environ.get("BIND_HOST", "127.0.0.1"), int(os.environ.get("PORT", "8443"))
    srv = make_server(key, caller, host, port)
    print(f"blindfold /verify listening on {host}:{port} caller={kind}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
