"""Decision gate (CONTRACT section 5).

Inputs are deliberately narrow: the Session (user prompt), and the CredentialRequest
(label, origin, field attributes), plus vault row metadata. There is no parameter or
attribute anywhere in this module for page text, DOM or screenshots.
"""
from __future__ import annotations

import hmac
import os
import re
import secrets
import threading
import time
from typing import Callable, Optional

from shared.types import (CredentialRequest, Decision, FieldInfo, Risk, Session,
                          VerifyRequest)
from vault.audit import AuditLog
from vault.store import origin_of

MAX_VERIFICATIONS = 3
VERIFY_TIMEOUT_S = 60.0

# user-intent keyword -> labels it unlocks (whole-word match on the user's own prompt)
INTENT_LABELS: dict[str, set[str]] = {
    "book": {"CARD", "EMAIL", "PHONE", "NAME"},
    "booking": {"CARD", "EMAIL", "PHONE", "NAME"},
    "ticket": {"CARD", "EMAIL", "PHONE", "NAME"},
    "tickets": {"CARD", "EMAIL", "PHONE", "NAME"},
    "buy": {"CARD", "EMAIL", "PHONE", "NAME"},
    "purchase": {"CARD", "EMAIL", "PHONE", "NAME"},
    "pay": {"CARD", "EMAIL", "PHONE", "NAME"},
    "checkout": {"CARD", "EMAIL", "PHONE", "NAME"},
    "order": {"CARD", "EMAIL", "PHONE", "NAME"},
    "aadhaar": {"AADHAAR"},
    "aadhar": {"AADHAAR"},
    "kyc": {"AADHAAR"},
    "digilocker": {"AADHAAR"},
    "pan": {"PAN"},
}


def _has(*subs: str):
    return lambda f: any(s in f.name.lower() or s in f.element_id.lower() for s in subs)


def _fit_card(f: FieldInfo) -> bool:
    return f.autocomplete.lower().startswith("cc-") or _has("card")(f)


def _fit_email(f: FieldInfo) -> bool:
    return f.input_type.lower() == "email" or f.autocomplete.lower() == "email" or _has("email", "e-mail")(f)


def _fit_phone(f: FieldInfo) -> bool:
    return (f.input_type.lower() == "tel" or f.autocomplete.lower().startswith("tel")
            or _has("phone", "mobile", "tel")(f))


def _fit_name(f: FieldInfo) -> bool:
    return "name" in f.autocomplete.lower() or _has("name")(f)


FIELD_FIT: dict[str, Callable[[FieldInfo], bool]] = {
    "CARD": _fit_card,
    "EMAIL": _fit_email,
    "PHONE": _fit_phone,
    "NAME": _fit_name,
    "AADHAAR": _has("aadhaar", "aadhar", "uid"),
    "PAN": lambda f: _has("pan")(f) and f.input_type.lower() != "password",
}


def labels_for_prompt(prompt: str) -> set[str]:
    words = set(re.findall(r"[a-z]+", (prompt or "").lower()))
    allowed: set[str] = set()
    for kw, labels in INTENT_LABELS.items():
        if kw in words:
            allowed |= labels
    return allowed


class DecisionGate:
    def __init__(self, vault, telephony, show_code, ask_code, audit_log_path, verify_mode):
        self.vault = vault
        self.telephony = telephony
        self.show_code = show_code or (lambda rid, label, hint, code: print(f"[gate] verification code for {label}: {code}"))
        self.ask_code = ask_code or (lambda rid, timeout_s: None)
        self.audit = AuditLog(audit_log_path)
        mode = (verify_mode or os.environ.get("VERIFY_MODE") or "popup").strip().lower()
        self.verify_mode = mode if mode in ("popup", "call") else "popup"
        self._attempts: dict[str, int] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public
    def decide(self, session: Session, req: CredentialRequest) -> Decision:
        try:
            return self._decide(session, req)
        except Exception as e:  # any error -> denied; never echo the message
            return self._finish(req, "denied", f"error:{type(e).__name__}")

    # ------------------------------------------------------------------ internals
    def _finish(self, req: CredentialRequest, status: str, reason: str) -> Decision:
        self.audit.write(req.session_id, "decision", req.label, status, reason, req.origin,
                         extra={"request_id": req.request_id})
        return Decision(req.request_id, status, reason)  # type: ignore[arg-type]

    def _deny(self, req, reason):
        return self._finish(req, "denied", reason)

    def _decide(self, session: Session, req: CredentialRequest) -> Decision:
        self.audit.write(req.session_id, "credential_request", req.label, "", "", req.origin,
                         extra={"request_id": req.request_id, "selector": req.field.selector})

        if session.session_id != req.session_id:
            return self._deny(req, "session_mismatch")
        row = self.vault.get_row(req.label)
        if row is None:
            return self._deny(req, "unknown_label")
        # rule 1: intent
        if req.label not in labels_for_prompt(session.user_prompt):
            return self._deny(req, "label_not_allowed_by_intent")
        # rule 2: origin
        live = origin_of(req.origin)
        if not live or live not in [origin_of(o) for o in row.allowed_origins]:
            return self._deny(req, "origin_not_allowed")
        # rule 3: field fit
        fit = FIELD_FIT.get(req.label)
        if fit is None or not fit(req.field):
            return self._deny(req, "field_does_not_fit_label")
        # rule 4/5: verification for high risk
        if row.risk == Risk.HIGH:
            return self._verify(session, req, row)
        return self._finish(req, "approved", "low_risk_checks_passed")

    def _verify(self, session, req, row) -> Decision:
        sid = req.session_id
        with self._lock:
            used = max(self._attempts.get(sid, 0), session.verify_attempts)
            if used >= MAX_VERIFICATIONS:
                self.audit.write(sid, "rate_limited", req.label, "denied", "max_verifications", req.origin,
                                 extra={"request_id": req.request_id})
                return self._deny(req, "rate_limited")
            self._attempts[sid] = used + 1
            session.verify_attempts = used + 1

        display_code = f"{secrets.randbelow(100):02d}"
        ok, reason = False, "verification_failed"
        try:
            self.show_code(req.request_id, req.label, row.hint, display_code)
            digits: Optional[str] = None
            if self.verify_mode == "call":
                vr = VerifyRequest(request_id=req.request_id, label=req.label, hint=row.hint,
                                   origin=req.origin, amount=req.amount,
                                   nonce=secrets.token_hex(16), expires_at=time.time() + 60)
                res = self.telephony.verify(vr)
                if res is None or not res.ok:
                    reason = f"verification_failed:{getattr(res, 'error', '') or 'no_result'}"
                else:
                    digits = res.digits
            else:
                digits = self.ask_code(req.request_id, VERIFY_TIMEOUT_S)
                if digits is None:
                    reason = "verification_failed:timeout"
            if digits is not None:
                if hmac.compare_digest(str(digits).strip().encode(), display_code.encode()):
                    ok = True
                else:
                    reason = "verification_failed:code_mismatch"
        except Exception as e:
            reason = f"verification_failed:error:{type(e).__name__}"
        self.audit.write(sid, "verification", req.label, "match" if ok else "fail",
                         "" if ok else reason, req.origin,
                         extra={"request_id": req.request_id, "mode": self.verify_mode})
        if ok:
            return self._finish(req, "approved", "verified")
        return self._deny(req, reason)
