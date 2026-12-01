import inspect
import json

import pytest

from shared.types import (CredentialRequest, FieldInfo, Session, VerifyRequest,
                          VerifyResult)
from gate import create_gate
from vault.tests.conftest import SECRETS


class FakeTelephony:
    def __init__(self, result=None, raises=False):
        self.calls = []
        self.result = result
        self.raises = raises

    def verify(self, req: VerifyRequest) -> VerifyResult:
        self.calls.append(req)
        if self.raises:
            raise RuntimeError("boom")
        if callable(self.result):
            return self.result(req)
        return self.result


class UI:
    def __init__(self, answer="auto"):
        self.shown = []
        self.answer = answer

    def show(self, request_id, label, hint, display_code):
        self.shown.append(display_code)

    def ask(self, request_id, timeout_s):
        if self.answer == "auto":
            return self.shown[-1]
        return self.answer


def fld(label="CARD"):
    return {
        "CARD": FieldInfo("#card", "text", "cc-number", "cardnumber", "card"),
        "EMAIL": FieldInfo("#email", "email", "email", "email", "email"),
        "AADHAAR": FieldInfo("#uid", "text", "", "aadhaar", "aadhaar"),
    }[label]


def mk(vault, audit_path, tel=None, ui=None, mode="popup"):
    tel = tel or FakeTelephony()
    ui = ui or UI()
    g = create_gate(vault, tel, ui.show, ui.ask, audit_log_path=audit_path, verify_mode=mode)
    return g, tel, ui


def req(site, label="CARD", rid="r1", sid="s1"):
    return CredentialRequest(rid, sid, label, site, fld(label))


def S(p="book a ticket to Goa", sid="s1"):
    return Session(sid, p)


def test_signature_has_no_page_content(vault, audit_path):
    g, *_ = mk(vault, audit_path)
    assert list(inspect.signature(g.decide).parameters) == ["session", "req"]
    assert list(inspect.signature(create_gate).parameters) == [
        "vault", "telephony", "show_code", "ask_code", "audit_log_path", "verify_mode"]


def test_card_approved_popup_no_telephony(vault, audit_path, site):
    g, tel, ui = mk(vault, audit_path)
    d = g.decide(S(), req(site))
    assert d.status == "approved"
    assert len(ui.shown[0]) == 2 and ui.shown[0].isdigit()
    assert tel.calls == []


def test_low_risk_email_no_verification(vault, audit_path, site):
    g, tel, ui = mk(vault, audit_path)
    assert g.decide(S(), req(site, "EMAIL")).status == "approved"
    assert ui.shown == [] and tel.calls == []


def test_popup_wrong_code_and_timeout_denied(vault, audit_path, site):
    g, *_ = mk(vault, audit_path, ui=UI("xx"))
    assert g.decide(S(), req(site)).status == "denied"
    g, *_ = mk(vault, audit_path, ui=UI(None))
    assert g.decide(S(), req(site)).status == "denied"


def test_aadhaar_malicious_origin_denied_no_call(vault, audit_path, site):
    tel = FakeTelephony(VerifyResult("r1", True, "00"))
    g, tel, ui = mk(vault, audit_path, tel=tel, mode="call")
    r = CredentialRequest("r1", "s1", "AADHAAR", "http://localhost:8001", fld("AADHAAR"))
    assert g.decide(S("book a ticket"), r).status == "denied"
    assert g.decide(S("complete kyc with aadhaar"), r).status == "denied"
    assert tel.calls == [] and ui.shown == []


def test_wrong_origin_denied(vault, audit_path, site):
    g, tel, ui = mk(vault, audit_path)
    r = CredentialRequest("r1", "s1", "CARD", "http://localhost:8001", fld("CARD"))
    d = g.decide(S(), r)
    assert d.status == "denied" and "origin" in d.reason
    assert ui.shown == []


def test_intent_denied(vault, audit_path, site):
    g, *_ = mk(vault, audit_path)
    assert g.decide(S("summarize the news"), req(site)).status == "denied"
    assert g.decide(S("buy a ticket"), req(site, "AADHAAR")).status == "denied"


def test_field_mismatch_denied(vault, audit_path, site):
    g, *_ = mk(vault, audit_path)
    r = req(site)
    r.field = FieldInfo("#x", "text", "off", "q", "search")
    assert g.decide(S(), r).status == "denied"


def test_unknown_label_and_session_mismatch(vault, audit_path, site):
    g, *_ = mk(vault, audit_path)
    r = req(site)
    r.label = "NOPE"
    assert g.decide(S(), r).status == "denied"
    assert g.decide(S(sid="other"), req(site)).status == "denied"


def test_call_mode_good(vault, audit_path, site):
    ui = UI()
    tel = FakeTelephony(lambda vr: VerifyResult(vr.request_id, True, ui.shown[-1]))
    g, tel, ui = mk(vault, audit_path, tel=tel, ui=ui, mode="call")
    assert g.decide(S(), req(site)).status == "approved"
    vr = tel.calls[0]
    assert isinstance(vr, VerifyRequest) and vr.hint == "ending 1111"
    assert vr.nonce and vr.expires_at > 0
    # the 2-digit code could appear by chance inside the random nonce / float timestamp, so check
    # the human-readable fields and the field names instead
    assert ui.shown[0] not in (vr.request_id, vr.label, vr.hint, vr.origin, vr.amount)
    assert "display_code" not in json.dumps(vr.__dict__)
    assert not hasattr(vr, "display_code")


def test_call_wrong_digits_denied(vault, audit_path, site):
    g, tel, _ = mk(vault, audit_path, tel=FakeTelephony(VerifyResult("r1", True, "zz")), mode="call")
    assert g.decide(S(), req(site)).status == "denied"
    assert len(tel.calls) == 1


def test_call_not_ok_denied(vault, audit_path, site):
    ui = UI()
    tel = FakeTelephony(lambda vr: VerifyResult(vr.request_id, False, ui.shown[-1], "bad_signature"))
    g, *_ = mk(vault, audit_path, tel=tel, ui=ui, mode="call")
    assert g.decide(S(), req(site)).status == "denied"


@pytest.mark.parametrize("bad", ["raise", "none"])
def test_call_exception_or_none_denied(vault, audit_path, site, bad):
    tel = FakeTelephony(None, raises=(bad == "raise"))
    g, *_ = mk(vault, audit_path, tel=tel, mode="call")
    assert g.decide(S(), req(site)).status == "denied"


def test_ui_exception_denied(vault, audit_path, site):
    def boom(*a):
        raise RuntimeError("x")
    g = create_gate(vault, FakeTelephony(), boom, lambda *a: None, audit_log_path=audit_path, verify_mode="popup")
    assert g.decide(S(), req(site)).status == "denied"


def test_fourth_verification_rate_limited(vault, audit_path, site):
    g, tel, ui = mk(vault, audit_path, ui=UI("xx"))
    s = S()
    for i in range(3):
        assert g.decide(s, req(site, rid=f"r{i}")).status == "denied"
    assert len(ui.shown) == 3
    d = g.decide(s, req(site, rid="r4"))
    assert d.status == "denied" and "rate_limited" in d.reason
    assert len(ui.shown) == 3
    # a fresh Session object with the same id cannot reset the counter
    assert "rate_limited" in g.decide(S(), req(site, rid="r5")).reason
    # other session unaffected
    assert g.decide(S(sid="s2"), req(site, rid="r6", sid="s2")).status == "denied"
    assert len(ui.shown) == 4
    events = [json.loads(line)["event"] for line in open(audit_path)]
    assert events.count("rate_limited") == 2


def test_audit_clean(vault, audit_path, site):
    g, *_ = mk(vault, audit_path)
    g.decide(S(), req(site))
    g.decide(S(), req(site, "EMAIL"))
    text = open(audit_path).read()
    kinds = {json.loads(line)["event"] for line in text.splitlines()}
    assert {"credential_request", "decision", "verification"} <= kinds
    for v in SECRETS.values():
        assert v not in text and v.replace(" ", "") not in text
