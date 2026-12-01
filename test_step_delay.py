import sys

import pytest

from agent.loop import run_agent, run_scripted
from agent.stubs import StubRedactor
from agent.tests.test_agent import CHECKOUT, _setup


def test_delay_sleeps_between_steps_only(page, site, tmp_path):
    sleeps = []
    session, fake, logged, tools = _setup(page, tmp_path, CHECKOUT)
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", 10,
                    step_delay=2, sleep=sleeps.append)
    assert res.completed and res.steps == 6
    assert sleeps == [2] * (res.steps - 1)          # not after the final step; delay doesn't affect completed


def test_zero_delay_never_calls_sleep(page, site, tmp_path):
    def boom(_):
        raise AssertionError("sleep called")

    session, fake, logged, tools = _setup(page, tmp_path, CHECKOUT)
    res = run_agent(page, site, session, logged, StubRedactor(), tools, "m", 10, sleep=boom)
    assert res.completed


def test_no_pause_after_last_step_when_max_steps_reached(page, site, tmp_path):
    sleeps = []
    session, fake, logged, tools = _setup(page, tmp_path, [("click", {"selector": "#name"})] * 3)
    run_agent(page, site, session, logged, StubRedactor(), tools, "m", 3, step_delay=1, sleep=sleeps.append)
    assert len(sleeps) == 2


def test_scripted_mode_delay(page, site, tmp_path):
    sleeps = []
    script = [("request_credential", {"label": l, "selector": "x"}) for l in ("NAME", "EMAIL", "PHONE", "CARD")]
    session, fake, logged, tools = _setup(page, tmp_path, script)
    res = run_scripted(page, site, session, logged, StubRedactor(), tools, "m", step_delay=2, sleep=sleeps.append)
    assert res.completed
    assert sleeps == [2] * (res.steps - 1)


def test_argparse_rejects_negative_step_delay(monkeypatch, capsys):
    from agent import run as run_mod
    monkeypatch.setattr(run_mod, "_use_os_trust_store", lambda: None)
    monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x", "--step-delay", "-1"])
    with pytest.raises(SystemExit) as e:
        run_mod.main()
    assert e.value.code == 2
    assert "must be >= 0" in capsys.readouterr().err


def test_cli_passes_step_delay(monkeypatch):
    from agent import run as run_mod
    seen = {}
    monkeypatch.setattr(run_mod, "_use_os_trust_store", lambda: None)
    monkeypatch.setattr(run_mod, "run", lambda *a, **k: seen.update(k) or run_mod.RunResult(completed=True))
    monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x", "--step-delay", "2"])
    run_mod.main()
    assert seen["step_delay"] == 2.0
