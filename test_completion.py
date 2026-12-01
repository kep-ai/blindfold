import sys
import time

import pytest

from agent.loop import run_agent
from agent.stubs import StubGate, StubRedactor, StubVault
from agent.tools import BrowserTools
from agent.tests.test_agent import CHECKOUT, FakeLLM, _setup
from shared.types import Session


def test_model_claims_success_but_no_confirmation_means_not_completed(page, site, tmp_path):
    script = [("done", {"summary": "Ticket successfully booked and payment confirmed"})]
    session, fake, logged, tools = _setup(page, tmp_path, script)
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", 5)
    assert res.completed is False
    assert res.model_summary.startswith("Ticket successfully booked")
    assert "NOT found" in res.summary


def test_max_steps_without_confirmation_is_not_completed(page, site, tmp_path):
    script = [("click", {"selector": "#name"})] * 2
    session, fake, logged, tools = _setup(page, tmp_path, script)
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", 2)
    assert res.completed is False


def test_confirmation_present_means_completed(page, site, tmp_path):
    session, fake, logged, tools = _setup(page, tmp_path, CHECKOUT)
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", 10)
    assert res.completed is True and "present" in res.summary


def test_confirmation_selector_and_text_are_configurable(page, site, tmp_path):
    session, fake, logged, tools = _setup(page, tmp_path, CHECKOUT)
    tools.confirm_text = "text that never appears"
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", 10)
    assert res.completed is False


def test_main_exits_nonzero_when_not_completed(monkeypatch, capsys):
    from agent import run as run_mod
    res = run_mod.RunResult(completed=False, model_summary="I did it!", summary="max steps reached")
    monkeypatch.setattr(run_mod, "run", lambda *a, **k: res)
    monkeypatch.setattr(run_mod, "_use_os_trust_store", lambda: None)
    monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x"])
    with pytest.raises(SystemExit) as e:
        run_mod.main()
    assert e.value.code == 1
    out = capsys.readouterr().out
    assert "completed=False" in out and "I did it!" in out


def test_click_on_disabled_submitted_button_returns_quickly(page, site, tmp_path):
    session, fake, logged, tools = _setup(page, tmp_path, CHECKOUT)
    run_agent(page, site, session, logged, StubRedactor(), tools, "m", 10)
    t0 = time.monotonic()
    assert tools.click("#pay") == "ok: already submitted"
    assert time.monotonic() - t0 < 1.5


class FakePage:
    url = "http://localhost:1/x"

    def __init__(self, click_errors):
        self.calls, self.errors = [], list(click_errors)

    def bring_to_front(self):
        self.calls.append("front")

    def evaluate(self, js, arg=None):
        return False

    def click(self, selector, timeout=None):
        self.calls.append(("click", timeout))
        if self.errors:
            raise self.errors.pop(0)

    def wait_for_timeout(self, ms):
        pass


class TimeoutError(Exception):  # same name as playwright's, which is what the tool matches on
    pass


def _tools(page):
    return BrowserTools(page, Session("s", "p"), StubGate(), StubVault())


def test_click_timeout_retries_once_after_bring_to_front():
    p = FakePage([TimeoutError("t")])
    assert _tools(p).click("#pay") == "ok"
    clicks = [i for i, c in enumerate(p.calls) if isinstance(c, tuple)]
    assert len(clicks) == 2 and p.calls[clicks[0] + 1] == "front"      # front between the two attempts
    assert p.calls[clicks[0]][1] == 10_000


def test_click_timeout_twice_is_an_error_not_a_hang():
    p = FakePage([TimeoutError("t"), TimeoutError("t")])
    assert _tools(p).click("#pay") == "error: TimeoutError"
    assert sum(isinstance(c, tuple) for c in p.calls) == 2


def test_chromium_launch_args_include_anti_throttling_flags(monkeypatch, tmp_path):
    import playwright.sync_api as sync_api
    from agent import run as run_mod
    seen = {}

    class Stop(Exception):
        pass

    class PW:
        class chromium:
            @staticmethod
            def launch(**kw):
                seen.update(kw)
                raise Stop

    class CM:
        def __enter__(self):
            return PW

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(sync_api, "sync_playwright", lambda: CM())
    comps = {"redactor": StubRedactor(), "vault": StubVault(), "gate": StubGate()}
    with pytest.raises(Stop):
        run_mod.run("p", llm=FakeLLM([]), components=comps, llm_log=str(tmp_path / "l.jsonl"), headed=True)
    for flag in ("--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
                 "--disable-background-timer-throttling"):
        assert flag in seen["args"]
    assert seen["headless"] is False
