"""Stand-ins used until the real redactor / gate / vault / telephony land. FAKE data only."""
from __future__ import annotations

import re
from typing import Any

from shared.types import (
    CredentialRequest, Decision, DomElement, Observation, RedactedObservation, Risk, Session,
    VaultRow, VerifyRequest, VerifyResult,
)

_PATTERNS = [
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("EMAIL", re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")),
    ("PAN", re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b")),
    ("PHONE", re.compile(r"(?:\+91[\s-]?)?\b[6-9]\d{9}\b")),
    ("NAME", re.compile(r"Ravi Kumar")),  # stub only: the real redactor does NER
]


class StubRedactor:
    def __init__(self, **_: Any):
        self._maps: dict[str, dict[str, str]] = {}

    def _tok(self, sid: str, kind: str, val: str) -> str:
        m = self._maps.setdefault(sid, {})
        if val not in m:
            m[val] = f"[{kind}_{sum(1 for v in m.values() if v.startswith('[' + kind + '_')) + 1}]"
        return m[val]

    def _mask(self, sid: str, s: str) -> str:
        for kind, rx in _PATTERNS:
            s = rx.sub(lambda mo, k=kind: self._tok(sid, k, mo.group(0)), s)
        return s

    def _walk(self, sid: str, o: Any) -> Any:
        if isinstance(o, str):
            return self._mask(sid, o)
        if isinstance(o, list):
            return [self._walk(sid, x) for x in o]
        if isinstance(o, dict):
            if o.get("type") == "password" and o.get("value"):
                return {**o, "value": self._tok(sid, "PASSWORD", o["value"])}
            return {k: self._walk(sid, v) for k, v in o.items()}
        return o

    def redact(self, obs: Observation) -> RedactedObservation:
        sid = obs.session_id
        dom = []
        for d in obs.dom:
            v = self._mask(sid, d.value)
            if d.input_type == "password" and d.value:
                v = self._tok(sid, "PASSWORD", d.value)
            dom.append(DomElement(**{**d.__dict__, "text": self._mask(sid, d.text), "value": v}))
        return RedactedObservation(
            session_id=sid, url=obs.url, screenshot_png=obs.screenshot_png,  # stub: pixels not masked
            page_text=self._mask(sid, obs.page_text), dom=dom,
            accessibility_tree=self._walk(sid, obs.accessibility_tree), findings=[], latency_ms=0.0,
        )


_ALLOWED = {"CARD", "EMAIL", "PHONE", "NAME"}
_FAKE_VALUES = {  # CONTRACT section 9, fake
    "CARD": "4111 1111 1111 1111", "EMAIL": "test.user@example.com", "PHONE": "9876543210",
    "NAME": "Ravi Kumar", "PAN": "ABCPE1234F", "AADHAAR": "2345 6789 0125",
}


class StubGate:
    def decide(self, session: Session, req: CredentialRequest) -> Decision:
        ok = req.label in _ALLOWED and req.origin.startswith("http://localhost")
        return Decision(req.request_id, "approved" if ok else "denied", "stub")


class StubVault:
    def get_row(self, label: str):
        if label not in _FAKE_VALUES:
            return None
        return VaultRow(label, b"", ["http://localhost:8000"], Risk.LOW)

    def fill(self, page: Any, req: CredentialRequest) -> bool:
        val = _FAKE_VALUES.get(req.label)
        if val is None:
            return False
        page.fill(req.field.selector, val)
        return True


class StubTelephony:
    def verify(self, req: VerifyRequest) -> VerifyResult:
        return VerifyResult(req.request_id, ok=False, error="stub")


def stub_show_code(request_id: str, label: str, hint: str, code: str) -> None:
    print(f"[stub ui] verification code for {label}: {code}")


def stub_ask_code(request_id: str, timeout_s: float):
    return ""
