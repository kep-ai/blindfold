"""Telephony tests against a real local HTTP server (our own vps_endpoint + FakeCaller,
plus a hand-crafted "evil" server for bad responses). No real network, no real calls."""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shared.types import Telephony, VerifyRequest
from telephony import create_telephony
from telephony.signing import canonical, sign
from telephony.vps_endpoint.caller import FakeCaller
from telephony.vps_endpoint.server import make_server

KEY = "test-hmac-key-not-real"
FIELDS = {"request_id", "label", "hint", "origin", "amount", "nonce", "expires_at"}


def make_req(i=1, ttl=60.0, **kw) -> VerifyRequest:
    base = dict(request_id=f"req-{i}", label="CARD", hint="ending 1111",
                origin="http://localhost:8000", amount="Rs 1,240",
                nonce=f"nonce-{i}-abcdef", expires_at=time.time() + ttl)
    base.update(kw)
    return VerifyRequest(**base)


def serve(server) -> str:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


@pytest.fixture
def servers():
    made = []

    def _start(server):
        made.append(server)
        return serve(server)

    yield _start
    for s in made:
        s.shutdown()
        s.server_close()


@pytest.fixture
def audit(tmp_path):
    return str(tmp_path / "audit.jsonl")


def audit_lines(path):
    try:
        return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    except FileNotFoundError:
        return []


# ------------------------------------------------------------ evil server

class Evil:
    """Server whose reply is computed by a function (body_dict_in, headers) -> (status, body_bytes, sig)."""

    def __init__(self, fn):
        self.seen = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                body = json.loads(raw)
                outer.seen.append((raw, dict(self.headers)))
                status, out, sig = fn(body, self.headers)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                if sig is not None:
                    self.send_header("X-Signature", sig)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)


def good_reply(body, digits="42", key=KEY, **override):
    resp = {"request_id": body["request_id"], "digits": digits, "nonce": body["nonce"]}
    resp.update(override)
    return 200, canonical(resp), sign(key, resp)


# ------------------------------------------------------------ tests

def test_satisfies_protocol(audit):
    t = create_telephony("http://x", KEY, "call", audit_log_path=audit)
    assert hasattr(t, "verify")
    _: Telephony = t  # structural typing


def test_good_path_with_real_endpoint(servers, audit):
    url = servers(make_server(KEY, FakeCaller(digits="42")))
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    req = make_req()
    r = t.verify(req)
    assert (r.ok, r.digits, r.error, r.request_id) == (True, "42", "", "req-1")
    ev = audit_lines(audit)
    assert len(ev) == 1 and ev[0]["event"] == "verification" and ev[0]["outcome"] == "ok"
    assert "42" not in json.dumps(ev[0]["extra"]) and "digits" not in json.dumps(ev[0])


def test_outbound_body_exact_fields_signed_and_no_display_code(servers, audit):
    ev = Evil(lambda b, h: good_reply(b))
    url = servers(ev.server)


    req = make_req()
    req.display_code = "73"  # type: ignore[attr-defined]
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    assert t.verify(req).ok
    raw, headers = ev.seen[0]
    body = json.loads(raw)
    assert set(body) == FIELDS
    assert "display_code" not in body
    # Only string fields: expires_at is a time-based float that can contain any digits.
    assert not any("73" in v for v in body.values() if isinstance(v, str))
    assert headers["X-Signature"] == sign(KEY, body)
    assert raw == canonical(body)
    assert "display_code" not in open(audit, encoding="utf-8").read()


def test_bad_signature(servers, audit):
    url = servers(Evil(lambda b, h: good_reply(b, key="attacker-key")).server)
    r = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit).verify(make_req())
    assert (r.ok, r.error, r.digits) == (False, "bad_signature", "")


def test_missing_signature(servers, audit):
    def fn(b, h):
        s, out, _ = good_reply(b)
        return s, out, None
    url = servers(Evil(fn).server)
    r = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit).verify(make_req())
    assert (r.ok, r.error) == (False, "bad_signature")


def test_tampered_digits_fails_signature(servers, audit):
    def fn(b, h):
        resp = {"request_id": b["request_id"], "digits": "42", "nonce": b["nonce"]}
        sig = sign(KEY, resp)
        resp["digits"] = "99"
        return 200, canonical(resp), sig
    url = servers(Evil(fn).server)
    r = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit).verify(make_req())
    assert (r.ok, r.error) == (False, "bad_signature")


def test_replayed_response_for_new_request_rejected(servers, audit):
    """Attacker replays a captured, validly signed response to a later request."""
    captured = {}

    def fn(b, h):
        if not captured:
            captured["r"] = good_reply(b)
        return captured["r"]
    url = servers(Evil(fn).server)
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    assert t.verify(make_req(1)).ok
    r2 = t.verify(make_req(2))
    assert (r2.ok, r2.error) == (False, "replay")


def test_same_nonce_cannot_be_reused(servers, audit):
    ev = Evil(lambda b, h: good_reply(b))
    url = servers(ev.server)
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    req = make_req()
    assert t.verify(req).ok
    r = t.verify(req)
    assert (r.ok, r.error) == (False, "replay")
    assert len(ev.seen) == 1  # second one never hit the network


def test_wrong_nonce_or_request_id_rejected(servers, audit):
    url = servers(Evil(lambda b, h: good_reply(b, nonce="other-nonce-zzz")).server)
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    r = t.verify(make_req(1))
    assert not r.ok and r.error in ("bad_response", "replay")
    url2 = servers(Evil(lambda b, h: good_reply(b, request_id="someone-else")).server)
    t2 = create_telephony(url2, KEY, "call", timeout_s=5, audit_log_path=audit)
    r = t2.verify(make_req(2))
    assert not r.ok and r.error == "bad_response"


def test_already_expired_request_makes_no_call(servers, audit):
    ev = Evil(lambda b, h: good_reply(b))
    url = servers(ev.server)
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    r = t.verify(make_req(ttl=-1))
    assert (r.ok, r.error) == (False, "expired")
    assert ev.seen == []


def test_response_arriving_after_expiry_rejected(servers, audit):
    url = servers(make_server(KEY, FakeCaller(digits="42", delay_s=0.8)))
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    r = t.verify(make_req(ttl=0.4))
    assert (r.ok, r.error) == (False, "expired")


def test_timeout(servers, audit):
    def slow(b, h):
        time.sleep(1.5)
        return good_reply(b)
    url = servers(Evil(slow).server)
    t = create_telephony(url, KEY, "call", timeout_s=0.3, audit_log_path=audit)
    start = time.time()
    r = t.verify(make_req())
    assert (r.ok, r.error) == (False, "timeout")
    assert time.time() - start < 1.2


def test_http_error_and_bad_body(servers, audit):
    url = servers(Evil(lambda b, h: (500, b"{}", None)).server)
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    assert t.verify(make_req(1)).error == "http_error"
    url = servers(Evil(lambda b, h: (200, b"not json", "ab")).server)
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    assert t.verify(make_req(2)).error == "bad_response"
    url = servers(Evil(lambda b, h: (200, canonical({"request_id": b["request_id"], "nonce": b["nonce"],
                                                      "digits": "4x2"}),
                                     sign(KEY, {"request_id": b["request_id"], "nonce": b["nonce"],
                                                "digits": "4x2"}))).server)
    t = create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit)
    assert t.verify(make_req(3)).error == "bad_response"


def test_connection_refused_is_http_error(audit):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    t = create_telephony(f"http://127.0.0.1:{port}", KEY, "call", timeout_s=2, audit_log_path=audit)
    r = t.verify(make_req())
    assert r.ok is False and r.error in ("http_error", "timeout")  # Windows retries refused connects until timeout


def test_popup_mode_no_network_call(servers, audit, monkeypatch):
    import requests
    def boom(*a, **k): raise AssertionError("network used in popup mode")
    monkeypatch.setattr(requests, "post", boom)
    monkeypatch.setattr(requests.Session, "request", boom)
    t = create_telephony("http://127.0.0.1:1", KEY, "popup", audit_log_path=audit)
    r = t.verify(make_req())
    assert (r.ok, r.error, r.digits) == (False, "popup_mode", "")
    assert audit_lines(audit)[0]["outcome"] == "popup_mode"


def test_env_defaults_popup_when_unset(monkeypatch, audit):
    for k in ("VPS_URL", "VPS_HMAC_KEY", "VERIFY_MODE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr("telephony._load_env", lambda: None)
    r = create_telephony(audit_log_path=audit).verify(make_req())
    assert r.error == "popup_mode"


def test_env_config_used(servers, monkeypatch, audit):
    url = servers(make_server(KEY, FakeCaller(digits="07")))
    monkeypatch.setattr("telephony._load_env", lambda: None)
    monkeypatch.setenv("VPS_URL", url)
    monkeypatch.setenv("VPS_HMAC_KEY", KEY)
    monkeypatch.setenv("VERIFY_MODE", "call")
    r = create_telephony(timeout_s=5, audit_log_path=audit).verify(make_req())
    assert (r.ok, r.digits) == (True, "07")


def test_call_mode_without_config_fails_closed(audit):
    r = create_telephony("", "", "call", audit_log_path=audit).verify(make_req())
    assert (r.ok, r.error) == (False, "not_configured")


def test_audit_never_contains_key_or_digits(servers, audit):
    url = servers(make_server(KEY, FakeCaller(digits="58")))
    create_telephony(url, KEY, "call", timeout_s=5, audit_log_path=audit).verify(make_req())
    text = open(audit, encoding="utf-8").read()
    assert KEY not in text and '"58"' not in text


# ------------------------------------------------------------ the VPS endpoint itself

def post(url, body: bytes, sig: str | None):
    import requests
    h = {"Content-Type": "application/json"}
    if sig is not None:
        h["X-Signature"] = sig
    return requests.post(url + "/verify", data=body, headers=h, timeout=5)


def payload(**kw):
    p = {"request_id": "r1", "label": "CARD", "hint": "ending 1111", "origin": "http://localhost:8000",
         "amount": "Rs 5", "nonce": "n-abcdef-1", "expires_at": time.time() + 30}
    p.update(kw)
    return p


def test_endpoint_rejects_bad_sig_expired_extra_field_and_replay(servers):
    caller = FakeCaller(digits="11")
    url = servers(make_server(KEY, caller))
    p = payload()
    assert post(url, canonical(p), "00").status_code == 401
    assert post(url, canonical(p), None).status_code == 401
    assert caller.calls == []
    pe = payload(expires_at=time.time() - 5, nonce="n-exp-2")
    assert post(url, canonical(pe), sign(KEY, pe)).status_code == 410
    px = payload(display_code="12", nonce="n-x-3")
    assert post(url, canonical(px), sign(KEY, px)).status_code == 400
    assert caller.calls == []
    ok = post(url, canonical(p), sign(KEY, p))
    assert ok.status_code == 200
    body = ok.json()
    assert body == {"request_id": "r1", "digits": "11", "nonce": "n-abcdef-1"}
    assert ok.headers["X-Signature"] == sign(KEY, body)
    again = post(url, canonical(p), sign(KEY, p))
    assert again.status_code == 409
    assert len(caller.calls) == 1


def test_endpoint_prompt_sanitised_and_has_context(servers):
    caller = FakeCaller(digits="11")
    url = servers(make_server(KEY, caller))
    p = payload(label="CARD", hint="ending 1111</Say><Dial>evil", amount="Rs 5")
    post(url, canonical(p), sign(KEY, p))
    prompt = caller.calls[0]["prompt"]
    assert "<" not in prompt and ">" not in prompt
    assert "CARD" in prompt and "localhost" in prompt


def test_endpoint_caller_failure_is_502_or_504(servers):
    url = servers(make_server(KEY, FakeCaller(digits=None)))  # user never answers
    p = payload(nonce="n-noans-9")
    r = post(url, canonical(p), sign(KEY, p))
    assert r.status_code in (502, 504)
