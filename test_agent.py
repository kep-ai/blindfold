import json
import re
from pathlib import Path

import pytest

from agent import llm as llm_mod
from agent.capture import capture
from agent.llm import LLMResponse, LoggedLLM, build_request
from agent.loop import run_agent, run_scripted
from agent.retry import call_with_backoff, is_rate_limit
from agent.stubs import StubGate, StubRedactor, StubVault
from agent.tools import BrowserTools
from shared.types import Decision, Session

FAKE_SECRETS = ["4111 1111 1111 1111", "test.user@example.com", "9876543210", "Ravi Kumar", "ABCPE1234F"]


class FakeLLM:
    """Mock LLM: returns a fixed script of tool calls, records every body it receives."""

    def __init__(self, script):
        self.script, self.bodies = list(script), []

    def generate(self, body):
        self.bodies.append(body)
        tool, args = self.script.pop(0)
        return LLMResponse(tool, args)


CHECKOUT = [
    ("request_credential", {"label": "NAME", "selector": "#name"}),
    ("request_credential", {"label": "EMAIL", "selector": "#email"}),
    ("request_credential", {"label": "PHONE", "selector": "#phone"}),
    ("request_credential", {"label": "CARD", "selector": "#card", "amount": "₹1,240"}),
    ("click", {"selector": "#pay"}),
    ("done", {"summary": "paid"}),
]


def _setup(page, tmp_path, script, gate=None, vault=None):
    session = Session("sess1", "Book the ticket and pay")
    fake = FakeLLM(script)
    logged = LoggedLLM(fake, tmp_path / "llm.jsonl", session_id="sess1", sleep=lambda s: None)
    tools = BrowserTools(page, session, gate or StubGate(), vault or StubVault())
    return session, fake, logged, tools


def _log_lines(tmp_path):
    return [json.loads(l) for l in (tmp_path / "llm.jsonl").read_text(encoding="utf-8").splitlines()]


# ------------------------------------------------------------------ capture
def test_capture_produces_observation(page, site):
    page.goto(site)
    obs = capture(page, "s")
    assert obs.screenshot_png[:4] == b"\x89PNG"
    assert obs.origin.startswith("http://localhost:")
    sels = [d.selector for d in obs.dom]
    assert len(sels) == len(set(sels))
    card = next(d for d in obs.dom if d.element_id == "card")
    assert card.autocomplete == "cc-number" and card.bbox and card.bbox.w > 0
    assert page.locator(card.selector).count() == 1
    assert "ABCPE1234F" in obs.page_text
    assert obs.accessibility_tree


# ------------------------------------------------------------------ end to end
def test_loop_completes_checkout_and_logs_everything(page, site, tmp_path):
    session, fake, logged, tools = _setup(page, tmp_path, CHECKOUT)
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", max_steps=10)
    assert res.completed
    assert page.inner_text("#status") == "Payment confirmed"
    assert sum(h.endswith("-> filled") for h in res.history) == 4
    lines = _log_lines(tmp_path)
    assert len(lines) == len(fake.bodies) == 6          # every request logged, verbatim
    assert [l["body"] for l in lines] == fake.bodies
    raw = (tmp_path / "llm.jsonl").read_text(encoding="utf-8")
    for secret in FAKE_SECRETS:
        assert secret not in raw, secret
    assert re.search(r"\[CARD_\d+\]", raw) and re.search(r"\[EMAIL_\d+\]", raw)


def test_scripted_mode_llm_only_picks_labels(page, site, tmp_path):
    script = [
        ("request_credential", {"label": "NAME", "selector": "WRONG"}),  # script owns the selector
        ("request_credential", {"label": "EMAIL", "selector": "x"}),
        ("request_credential", {"label": "PHONE", "selector": "x"}),
        ("request_credential", {"label": "CARD", "selector": "x"}),
    ]
    session, fake, logged, tools = _setup(page, tmp_path, script)
    res = run_scripted(page, site, session, logged, StubRedactor(), tools, "m")
    assert res.completed
    assert page.inner_text("#status") == "Payment confirmed"
    assert len(_log_lines(tmp_path)) == 4
    assert all([t["name"] for t in b["tools"]] == ["request_credential", "skip"] for b in fake.bodies)
    raw = (tmp_path / "llm.jsonl").read_text(encoding="utf-8")
    for secret in FAKE_SECRETS:
        assert secret not in raw


# ------------------------------------------------------------------ tool result contract
class _Gate:
    def __init__(self, status):
        self.status = status

    def decide(self, session, req):
        return Decision(req.request_id, self.status, "t")


class _BoomVault(StubVault):
    def fill(self, page, req):
        raise RuntimeError("boom 4111 1111 1111 1111")


@pytest.mark.parametrize("gate,vault,selector,expected", [
    (_Gate("approved"), StubVault(), "#card", "filled"),
    (_Gate("denied"), StubVault(), "#card", "denied"),
    (_Gate("needs_verification"), StubVault(), "#card", "denied"),
    (_Gate("approved"), _BoomVault(), "#card", "denied"),
    (_Gate("approved"), StubVault(), "#nope", "denied"),
    (_Gate("approved"), StubVault(), "}{bad", "denied"),
])
def test_credential_tool_returns_only_filled_or_denied(page, site, tmp_path, gate, vault, selector, expected):
    page.goto(site)
    _, _, _, tools = _setup(page, tmp_path, [], gate=gate, vault=vault)
    assert tools.request_credential("CARD", selector) == expected


def test_request_is_built_from_live_page(page, site, tmp_path):
    page.goto(site)
    seen = []

    class G:
        def decide(self, session, req):
            seen.append(req)
            return Decision(req.request_id, "denied", "t")

    _, _, _, tools = _setup(page, tmp_path, [], gate=G())
    tools.request_credential("card", "#card", "₹1,240")
    req = seen[0]
    assert re.fullmatch(r"[0-9a-f]{32}", req.request_id)
    assert req.origin == site.rsplit("/", 1)[0] and req.label == "CARD" and req.amount == "₹1,240"
    assert req.field.autocomplete == "cc-number" and req.field.element_id == "card"


def test_type_text_refuses_sensitive_fields(page, site, tmp_path):
    page.goto(site)
    _, _, _, tools = _setup(page, tmp_path, [])
    assert tools.type_text("#card", "4111111111111111").startswith("error")
    assert tools.type_text("#name", "[NAME_1]").startswith("error")
    assert tools.type_text("#name", "hello") == "ok"


# ------------------------------------------------------------------ raw never reaches LLM
def test_build_request_rejects_raw_observation(page, site):
    page.goto(site)
    raw = capture(page, "s")
    with pytest.raises(TypeError):
        build_request(raw, task="t", history=[], tools=[], model="m")


def test_llm_module_never_references_raw_observation():
    src = Path(llm_mod.__file__).read_text(encoding="utf-8")
    assert not re.search(r"(?<!Redacted)Observation", src)
    assert "from .capture" not in src and "import capture" not in src


def test_only_the_redactor_stands_between_page_and_llm(page, site, tmp_path):
    """A redactor that leaks does leak; the masking one (other tests) does not: no side channel."""
    class Leaky:
        def redact(self, obs):
            red = StubRedactor().redact(obs)
            red.page_text = obs.page_text
            return red

    session, fake, logged, tools = _setup(page, tmp_path, [("done", {"summary": "x"})])
    run_agent(page, site, session, logged, Leaky(), tools, "m", max_steps=2)
    assert "ABCPE1234F" in (tmp_path / "llm.jsonl").read_text(encoding="utf-8")


def test_logged_llm_rejects_non_dict(tmp_path):
    with pytest.raises(TypeError):
        LoggedLLM(FakeLLM([]), tmp_path / "x.jsonl").generate("raw observation")  # type: ignore[arg-type]


# ------------------------------------------------------------------ 429 backoff
class RateLimited(Exception):
    def __init__(self):
        super().__init__("429 RESOURCE_EXHAUSTED: quota")
        self.code = 429


def test_backoff_retries_429_with_growing_capped_delays():
    calls, sleeps = [], []

    def fn():
        calls.append(1)
        if len(calls) < 5:
            raise RateLimited()
        return "ok"

    out = call_with_backoff(fn, base=1.0, cap=4.0, sleep=sleeps.append, rng=lambda: 1.0)
    assert out == "ok" and len(calls) == 5
    assert sleeps == [1.0, 2.0, 4.0, 4.0]          # exponential, capped
    sleeps2 = []
    n = []
    def fn2():
        n.append(1)
        if len(n) < 3:
            raise RateLimited()
    call_with_backoff(fn2, base=2.0, cap=100, sleep=sleeps2.append, rng=lambda: 0.0)
    assert sleeps2 == [1.0, 2.0]                    # jitter lower bound is half


def test_backoff_gives_up_and_ignores_other_errors():
    with pytest.raises(RateLimited):
        call_with_backoff(lambda: (_ for _ in ()).throw(RateLimited()), max_retries=2, sleep=lambda s: None)
    calls = []

    def bad():
        calls.append(1)
        raise ValueError("nope")

    with pytest.raises(ValueError):
        call_with_backoff(bad, sleep=lambda s: None)
    assert len(calls) == 1
    assert is_rate_limit(RuntimeError("HTTP 429 Too Many Requests"))
    assert not is_rate_limit(ValueError("bad request"))


def test_logged_llm_retries_and_logs_each_attempt(tmp_path, page, site):
    class Flaky:
        n = 0

        def generate(self, body):
            Flaky.n += 1
            if Flaky.n < 3:
                raise RateLimited()
            return LLMResponse("done", {"summary": "x"})

    sleeps = []
    logged = LoggedLLM(Flaky(), tmp_path / "l.jsonl", sleep=sleeps.append)
    assert logged.generate({"model": "m"}).tool == "done"
    assert len(sleeps) == 2
    lines = (tmp_path / "l.jsonl").read_text().splitlines()
    assert [json.loads(l)["attempt"] for l in lines] == [1, 2, 3]


# ------------------------------------------------------------------ real vault + gate
def test_real_vault_and_gate_end_to_end(page, site, tmp_path, monkeypatch):
    import base64
    import os

    from gate import create_gate
    from vault import create_vault
    from vault.seed import seed

    monkeypatch.setenv("VAULT_KEY", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("AUDIT_SALT", "salt-test")
    audit = str(tmp_path / "audit.jsonl")
    vault = create_vault(db_path=str(tmp_path / "v.db"), audit_log_path=audit)
    origin = site.rsplit("/", 1)[0]
    seed(vault, origin=origin)
    shown = {}
    gate = create_gate(
        vault, None,
        show_code=lambda rid, label, hint, code: shown.update(code=code),
        ask_code=lambda rid, timeout_s: shown.get("code"),
        audit_log_path=audit, verify_mode="popup",
    )
    session, fake, logged, tools = _setup(page, tmp_path, CHECKOUT, gate=gate, vault=vault)
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", max_steps=10)
    assert res.completed
    assert sum(h.endswith("-> filled") for h in res.history) == 4, res.history
    assert page.inner_text("#status") == "Payment confirmed"
    assert page.input_value("#card") == "4111 1111 1111 1111"
    raw = (tmp_path / "llm.jsonl").read_text(encoding="utf-8")
    for secret in FAKE_SECRETS:
        assert secret not in raw


# ------------------------------------------------------------------ fail closed on redactor
def _break_redactor(monkeypatch):
    import redactor
    monkeypatch.delattr(redactor, "create_redactor", raising=False)

    def boom(**kw):
        raise ImportError("simulated missing redactor")
    monkeypatch.setattr(redactor, "create_redactor", boom, raising=False)


def test_build_components_fails_closed_without_redactor(monkeypatch, tmp_path):
    from agent.run import RedactorUnavailable, build_components
    _break_redactor(monkeypatch)
    with pytest.raises(RedactorUnavailable):
        build_components(str(tmp_path / "a.jsonl"))
    comps = build_components(str(tmp_path / "a.jsonl"), allow_stub_redactor=True)
    assert type(comps["redactor"]).__name__ == "StubRedactor"


def test_cli_exits_nonzero_without_redactor(monkeypatch, tmp_path):
    import sys
    from agent import run as run_mod
    _break_redactor(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x", "--llm-log", str(tmp_path / "l.jsonl")])
    with pytest.raises(SystemExit) as e:
        run_mod.main()
    assert e.value.code == 2
    assert not (tmp_path / "l.jsonl").exists()   # nothing was sent or logged


def test_main_injects_os_trust_store_first(monkeypatch, tmp_path):
    import sys
    import truststore
    from agent import run as run_mod

    order = []
    monkeypatch.setattr(truststore, "inject_into_ssl", lambda: order.append("inject"))
    monkeypatch.setattr(run_mod, "run", lambda *a, **k: order.append("run") or run_mod.RunResult(completed=True))
    monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x"])
    run_mod.main()
    assert order == ["inject", "run"]


class _ServerErr(Exception):
    def __init__(self, code, msg):
        super().__init__(f"{code} {msg}")
        self.code = code


def test_503_unavailable_is_retried_and_each_attempt_logged(tmp_path):
    class Flaky:
        n = 0

        def generate(self, body):
            Flaky.n += 1
            if Flaky.n < 3:
                raise _ServerErr(503, "UNAVAILABLE. This model is currently experiencing high demand")
            return LLMResponse("done", {"summary": "x"})

    sleeps = []
    logged = LoggedLLM(Flaky(), tmp_path / "l.jsonl", sleep=sleeps.append)
    assert logged.generate({"model": "m"}).tool == "done"
    assert len(sleeps) == 2
    assert len((tmp_path / "l.jsonl").read_text().splitlines()) == 3


@pytest.mark.parametrize("code", [400, 401, 403, 404])
def test_4xx_fails_fast_even_if_text_looks_transient(tmp_path, code):
    class Bad:
        n = 0

        def generate(self, body):
            Bad.n += 1
            raise _ServerErr(code, "INVALID_ARGUMENT unavailable quota")

    logged = LoggedLLM(Bad(), tmp_path / "l.jsonl", sleep=lambda s: None)
    with pytest.raises(_ServerErr):
        logged.generate({"model": "m"})
    assert Bad.n == 1


@pytest.mark.parametrize("code", [500, 502, 503, 504, 429])
def test_retryable_statuses(code):
    from agent.retry import is_retryable
    assert is_retryable(_ServerErr(code, "x"))
    assert is_retryable(RuntimeError("DEADLINE_EXCEEDED"))
    assert is_retryable(RuntimeError("model is overloaded"))


def test_default_budget_fits_a_demo():
    from agent.retry import backoff_delay
    total = sum(backoff_delay(i, 1.0, 20.0, lambda: 1.0) for i in range(5))
    assert total <= 60


def _net_excs():
    import httpcore
    import httpx
    return [httpx.RemoteProtocolError("Server disconnected without sending a response"),
            httpx.ConnectError("x"), httpx.ReadTimeout("x"), httpx.ConnectTimeout("x"), httpx.ReadError("x"),
            httpcore.RemoteProtocolError("x"), httpcore.ConnectError("x"), httpcore.ReadTimeout("x")]


def test_network_errors_are_retried_by_type():
    from agent.retry import is_retryable
    for e in _net_excs():
        assert is_retryable(e), type(e)
    try:  # wrapped: genai raises its own error from the transport error
        try:
            raise _net_excs()[0]
        except Exception as inner:
            raise RuntimeError("wrapped") from inner
    except RuntimeError as wrapped:
        assert is_retryable(wrapped)
    assert not is_retryable(ValueError("Server disconnected"))   # by type, not message


def test_dropped_connection_retried_then_succeeds(tmp_path):
    import httpx

    class Flaky:
        n = 0

        def generate(self, body):
            Flaky.n += 1
            if Flaky.n == 1:
                raise httpx.RemoteProtocolError("Server disconnected without sending a response")
            return LLMResponse("done", {})

    logged = LoggedLLM(Flaky(), tmp_path / "l.jsonl", sleep=lambda s: None)
    assert logged.generate({"model": "m"}).tool == "done"
    assert len((tmp_path / "l.jsonl").read_text().splitlines()) == 2


def test_model_404_exits_cleanly_with_actionable_message(monkeypatch, capsys):
    import sys
    from agent import run as run_mod

    def boom(*a, **k):
        raise _ServerErr(404, "models/gemini-2.5-flash is no longer available to new users")

    monkeypatch.setattr(run_mod, "run", boom)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x"])
    monkeypatch.setattr(run_mod, "_use_os_trust_store", lambda: None)
    with pytest.raises(SystemExit) as e:
        run_mod.main()
    assert e.value.code == 3
    err = capsys.readouterr().err
    assert "gemini-2.5-flash not found; set GEMINI_MODEL" in err and "Traceback" not in err


# ------------------------------------------------------------------ timeout + wall-clock budget
class _FakeGenaiModels:
    def __init__(self):
        self.configs = []

    def generate_content(self, model, contents, config):
        self.configs.append(config)
        raise RuntimeError("stop")


def _gemini_with_fake():
    from agent.llm import GeminiClient
    c = GeminiClient(api_key="dummy")
    fake = _FakeGenaiModels()
    c._client = type("C", (), {"models": fake})()
    return c, fake


def _body():
    return {"model": "m", "system": "s",
            "tools": [{"name": "done", "description": "d", "parameters": {"type": "object", "properties": {}}}],
            "contents": [{"role": "user", "parts": [{"text": "hi"}]}]}


def test_genai_request_timeout_default_and_env(monkeypatch):
    monkeypatch.delenv("LLM_TIMEOUT_S", raising=False)
    c, fake = _gemini_with_fake()
    with pytest.raises(RuntimeError):
        c.generate(_body())
    assert fake.configs[0].http_options.timeout == 45000        # milliseconds
    monkeypatch.setenv("LLM_TIMEOUT_S", "5")
    c, fake = _gemini_with_fake()
    with pytest.raises(RuntimeError):
        c.generate(_body())
    assert fake.configs[0].http_options.timeout == 5000


def test_timeouts_are_retryable():
    import httpx
    from agent.retry import is_retryable
    assert is_retryable(httpx.ReadTimeout("x")) and is_retryable(httpx.TimeoutException("x"))
    assert is_retryable(TimeoutError())


def test_wall_clock_budget_gives_up_with_llm_unavailable(tmp_path):
    import httpx
    from agent.llm import LLMUnavailable

    t = {"now": 0.0}

    class Hangs:
        n = 0

        def generate(self, body):
            Hangs.n += 1
            t["now"] += 45.0                       # each request hangs until the per-request timeout
            raise httpx.ReadTimeout("timed out")

    logged = LoggedLLM(Hangs(), tmp_path / "l.jsonl", sleep=lambda d: t.__setitem__("now", t["now"] + d),
                       clock=lambda: t["now"], total_budget_s=120, max_retries=50)
    with pytest.raises(LLMUnavailable) as e:
        logged.generate({"model": "m"})
    assert "ReadTimeout" in str(e.value)
    assert Hangs.n <= 3 and t["now"] < 120 + 45          # bounded: never runs on for minutes


def test_real_sleeping_client_is_cut_off(tmp_path):
    import time
    import httpx
    from agent.llm import LLMUnavailable

    class Slow:
        def generate(self, body):
            time.sleep(0.2)
            raise httpx.ReadTimeout("timed out")

    logged = LoggedLLM(Slow(), tmp_path / "l.jsonl", total_budget_s=0.5, base=0.01, cap=0.05, max_retries=50)
    t0 = time.monotonic()
    with pytest.raises(LLMUnavailable):
        logged.generate({"model": "m"})
    assert time.monotonic() - t0 < 2


def test_retries_exhausted_also_reports_llm_unavailable(tmp_path):
    from agent.llm import LLMUnavailable

    class Down:
        def generate(self, body):
            raise _ServerErr(503, "UNAVAILABLE")

    logged = LoggedLLM(Down(), tmp_path / "l.jsonl", sleep=lambda d: None, max_retries=2)
    with pytest.raises(LLMUnavailable) as e:
        logged.generate({"model": "m"})
    assert "503" in str(e.value)


def test_cli_exits_4_cleanly_when_llm_unavailable(monkeypatch, capsys):
    import sys
    from agent import run as run_mod
    from agent.llm import LLMUnavailable

    def boom(*a, **k):
        raise LLMUnavailable(_ServerErr(503, "x"))

    monkeypatch.setattr(run_mod, "run", boom)
    monkeypatch.setattr(run_mod, "_use_os_trust_store", lambda: None)
    monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x"])
    with pytest.raises(SystemExit) as e:
        run_mod.main()
    assert e.value.code == 4
    err = capsys.readouterr().err
    assert "FATAL: LLM unavailable (last error: _ServerErr/503)" in err and "Traceback" not in err
