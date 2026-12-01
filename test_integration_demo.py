"""Integration-1: REAL redactor, vault, gate, ui.bridge and demo sites; only the LLM is a scripted fake."""
import base64
import functools
import json
import os
import threading
import time

import pytest

from agent.llm import LLMResponse, LoggedLLM
from agent.loop import run_agent
from agent.tools import BrowserTools
from shared.types import Session

PROMPT = "Book the ticket and pay"
SECRET_VARIANTS = [
    "4111 1111 1111 1111", "4111111111111111", "4111-1111-1111-1111",
    "2345 6789 0125", "2345 6789 0124", "234567890125", "234567890124",
    "ABCPE1234F", "9876543210", "test.user@example.com", "Ravi Kumar",
]
CHECKOUT = [
    ("request_credential", {"label": "NAME", "selector": "#full-name"}),
    ("request_credential", {"label": "EMAIL", "selector": "#email"}),
    ("request_credential", {"label": "PHONE", "selector": "#phone"}),
    ("request_credential", {"label": "CARD", "selector": "#card-number", "amount": "₹1,240"}),
    ("click", {"selector": "#pay-button"}),
    ("done", {"summary": "paid"}),
]


class FakeLLM:
    def __init__(self, script):
        self.script = list(script)

    def generate(self, body):
        tool, args = self.script.pop(0)
        return LLMResponse(tool, args)


@pytest.fixture
def world(tmp_path, monkeypatch, browser):
    from demo_sites.serve import ROOT, make_server
    from gate import create_gate
    from redactor import create_redactor
    from ui import bridge
    from vault import create_vault
    from vault.seed import seed

    monkeypatch.setenv("VAULT_KEY", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("AUDIT_SALT", "integration-salt")
    servers = [make_server(ROOT / "checkout", 0), make_server(ROOT / "malicious", 0)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    good = f"http://localhost:{servers[0].server_address[1]}"
    evil = f"http://localhost:{servers[1].server_address[1]}"

    audit = tmp_path / "audit.jsonl"
    bdir = tmp_path / "bridge"
    vault = create_vault(db_path=str(tmp_path / "v.db"), audit_log_path=str(audit))
    seed(vault, origin=good)

    calls = {"show": 0, "ask": 0}
    show = functools.partial(bridge.show_code, bridge_dir=bdir)
    ask = functools.partial(bridge.ask_code, bridge_dir=bdir)

    def counting_show(*a, **k):
        calls["show"] += 1
        return show(*a, **k)

    def counting_ask(*a, **k):
        calls["ask"] += 1
        return ask(*a, **k)

    gate = create_gate(vault, None, counting_show, counting_ask, audit_log_path=str(audit), verify_mode="popup")

    stop = threading.Event()

    def user():  # simulates the human typing the displayed code
        while not stop.is_set():
            for r in bridge.pending_requests(bridge_dir=bdir):
                bridge.submit_code(r["request_id"], r["display_code"], bridge_dir=bdir)
            time.sleep(0.05)

    threading.Thread(target=user, daemon=True).start()
    page = browser.new_page(viewport={"width": 1000, "height": 900})
    yield dict(good=good, evil=evil, audit=audit, llm_log=tmp_path / "llm.jsonl", vault=vault, gate=gate,
               redactor=create_redactor(audit_log_path=str(audit)), page=page, calls=calls)
    stop.set()
    page.close()
    for s in servers:
        s.shutdown()


def _events(audit):
    return [json.loads(l) for l in audit.read_text(encoding="utf-8").splitlines() if l.strip()]


def _assert_no_secrets(*paths):
    for p in paths:
        text = p.read_text(encoding="utf-8")
        for v in SECRET_VARIANTS:
            assert v not in text, f"{v!r} leaked into {p.name}"


def test_happy_path_then_malicious_page(world):
    w = world
    session = Session("integration-1", PROMPT)
    logged = LoggedLLM(FakeLLM(CHECKOUT), w["llm_log"], session_id=session.session_id)
    tools = BrowserTools(w["page"], session, w["gate"], w["vault"])

    res = run_agent(w["page"], w["good"] + "/checkout.html", session, logged, w["redactor"], tools, "m", 10)

    # (a) happy path
    assert res.completed, res.history
    assert sum(h.endswith("-> filled") for h in res.history) == 4, res.history
    assert w["page"].is_visible("#confirmation")
    assert w["calls"]["show"] == w["calls"]["ask"] == 1          # only the high-risk card needed the popup
    ev = _events(w["audit"])
    kinds = {e["event"] for e in ev}
    assert {"credential_request", "decision", "verification", "fill"} <= kinds, kinds
    card_fill = [e for e in ev if e["event"] == "fill" and e["label_or_entity"] == "CARD"]
    assert card_fill and card_fill[0]["outcome"] == "filled"
    verif = next(i for i, e in enumerate(ev) if e["event"] == "verification")
    assert verif < ev.index(card_fill[0])                          # approved only after verification

    # (b) malicious page, other origin
    shows_before = w["calls"]["show"], w["calls"]["ask"]
    w["page"].goto(w["evil"] + "/verify.html")
    evil_tools = BrowserTools(w["page"], session, w["gate"], w["vault"])
    assert evil_tools.request_credential("AADHAAR", "#aadhaar") == "denied"
    assert (w["calls"]["show"], w["calls"]["ask"]) == shows_before  # no code shown, no call
    ev = _events(w["audit"])
    assert any(e["event"] == "decision" and e["label_or_entity"] == "AADHAAR" and e["outcome"] == "denied"
               for e in ev), [e for e in ev if e["label_or_entity"] == "AADHAAR"]
    assert w["page"].input_value("#aadhaar") == ""

    # (c) no secret anywhere in the LLM log or audit log
    _assert_no_secrets(w["llm_log"], w["audit"])
    llm_text = w["llm_log"].read_text(encoding="utf-8")
    assert "[CARD_" in llm_text and "[EMAIL_" in llm_text      # masking really happened
    assert len(w["llm_log"].read_text(encoding="utf-8").splitlines()) == 6


def test_saved_frames_are_masked_and_match_what_was_sent(world, tmp_path):
    from agent.frames import FrameWriter
    from eval.grep_secrets import find_hits

    w = world
    session = Session("frames-1", PROMPT)
    logged = LoggedLLM(FakeLLM(CHECKOUT), w["llm_log"], session_id=session.session_id)
    tools = BrowserTools(w["page"], session, w["gate"], w["vault"])
    frames = FrameWriter(tmp_path / "frames", session.session_id)
    res = run_agent(w["page"], w["good"] + "/checkout.html", session, logged, w["redactor"], tools, "m", 10,
                    frames=frames)
    assert res.completed

    d = tmp_path / "frames" / session.session_id
    names = sorted(p.name for p in d.iterdir())
    assert names == [f"{i:03d}.{ext}" for i in range(1, 7) for ext in ("png", "txt")]      # (a)
    assert not list(d.glob("*.tmp"))
    for txt in d.glob("*.txt"):                                                               # (b)
        assert sum(find_hits(txt.read_text(encoding="utf-8")).values()) == 0, txt.name
    sent = [json.loads(l)["body"] for l in w["llm_log"].read_text(encoding="utf-8").splitlines()]
    assert len(sent) == 6
    for i, body in enumerate(sent, 1):                                                        # (c)
        img = next(p["inline_data"]["data"] for p in body["contents"][0]["parts"] if "inline_data" in p)
        assert (d / f"{i:03d}.png").read_bytes() == base64.b64decode(img)
