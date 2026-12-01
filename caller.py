"""Pluggable phone-call backends for the VPS endpoint. Stdlib only (TwilioCaller imports
the `twilio` SDK lazily and is only needed on the VPS)."""
from __future__ import annotations

import re
import threading
import time
from typing import Optional, Protocol


class Caller(Protocol):
    def collect_digits(self, prompt: str, timeout_s: float) -> Optional[str]:
        """Place a call, speak `prompt`, return the DTMF digits the user keyed, or None
        if nobody answered / no input within timeout_s."""


_SAFE = re.compile(r"[^A-Za-z0-9 .,:/@_\-₹$]")


def clean(text: str, limit: int = 60) -> str:
    """Request fields are untrusted: strip anything that could break speech/TwiML markup."""
    return _SAFE.sub("", str(text))[:limit].strip()


def build_prompt(label: str, hint: str, origin: str, amount: str) -> str:
    host = clean(origin.split("://", 1)[-1])
    parts = [f"Blindfold check. A browser agent wants to use your {clean(label)}"]
    if clean(hint):
        parts.append(clean(hint))
    parts.append(f"on {host}")
    if clean(amount):
        parts.append(f"for {clean(amount)}")
    return (" ".join(parts) + ". If this is you, enter the two digit code shown on your "
            "screen, then press hash. Otherwise hang up.")


class FakeCaller:
    """Local stand-in: records calls, returns preset digits (None = user never answers)."""

    def __init__(self, digits: Optional[str] = "00", delay_s: float = 0.0):
        self.digits = digits
        self.delay_s = delay_s
        self.calls: list[dict] = []

    def collect_digits(self, prompt: str, timeout_s: float) -> Optional[str]:
        self.calls.append({"prompt": prompt, "timeout_s": timeout_s})
        time.sleep(min(self.delay_s, max(timeout_s, 0)))
        return self.digits


class TwilioCaller:
    """Real calls via Twilio. NOT exercised by the test-suite (needs a Twilio account and a
    public URL). Requires on the VPS: `pip install twilio`, env TWILIO_ACCOUNT_SID,
    TWILIO_AUTH_TOKEN, TWILIO_FROM, USER_PHONE (E.164), PUBLIC_BASE_URL (https, reachable by
    Twilio). The server delegates POST /twilio/gather/<id> to handle_webhook()."""

    def __init__(self, account_sid: str, auth_token: str, from_number: str,
                 to_number: str, public_base_url: str):
        from twilio.rest import Client  # lazy: only on the VPS
        self._client = Client(account_sid, auth_token)
        self._auth_token = auth_token
        self._from, self._to = from_number, to_number
        self._base = public_base_url.rstrip("/")
        self._lock = threading.Lock()
        self._pending: dict[str, dict] = {}
        self._counter = 0

    def collect_digits(self, prompt: str, timeout_s: float) -> Optional[str]:
        with self._lock:
            self._counter += 1
            cid = f"c{self._counter}-{int(time.time())}"
            slot = {"event": threading.Event(), "digits": None}
            self._pending[cid] = slot
        action = f"{self._base}/twilio/gather/{cid}"
        twiml = (f'<Response><Gather input="dtmf" numDigits="2" timeout="10" action="{action}" '
                 f'method="POST"><Say>{prompt}</Say></Gather><Say>No input received.</Say></Response>')
        call = self._client.calls.create(twiml=twiml, to=self._to, from_=self._from,
                                         timeout=int(min(timeout_s, 30)))
        slot["event"].wait(timeout_s)
        try:
            if not slot["event"].is_set():
                self._client.calls(call.sid).update(status="completed")
        except Exception:
            pass
        with self._lock:
            self._pending.pop(cid, None)
        return slot["digits"]

    def handle_webhook(self, path: str, url: str, form: dict, signature: str) -> str:
        """Returns TwiML to send back. Rejects requests not signed by Twilio."""
        from twilio.request_validator import RequestValidator
        if not RequestValidator(self._auth_token).validate(url, form, signature):
            raise PermissionError("bad twilio signature")
        cid = path.rsplit("/", 1)[-1]
        with self._lock:
            slot = self._pending.get(cid)
        if slot is not None:
            slot["digits"] = form.get("Digits")
            slot["event"].set()
        return "<Response><Say>Thank you. Goodbye.</Say></Response>"
