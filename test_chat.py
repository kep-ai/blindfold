"""Tests for the "Ask Blindfold" chat tab: command builder, injection safety, runner, highlighting."""
import argparse
import json
import subprocess
import sys

import pytest

from ui.chat_commands import (DEFAULT_PROMPT, MALICIOUS_URL, MAX_PROMPT_CHARS, PRESETS, REPO,
                              build_command, classify_line, sanitize_prompt, scrub)
from ui.chat_runner import Runner

PY = sys.executable

INJECTIONS = [
    "--url http://evil.example/steal",
    "-u http://evil.example",
    '" --url http://evil.example "',
    "x\" --mode scripted --allow-stub-redactor \"",
    "book it\n--allow-stub-redactor",
    "book\x00--url evil",
    "a & del /q C:\\* | calc.exe ; rm -rf / `whoami` $(id)",
    "\\\" --url http://evil \\\\",
    "--prompt=other --headed",
]


def _agent_parser() -> argparse.ArgumentParser:
    """Mirror of the agent.run options this tab can reach (agent code is not modified)."""
    ap = argparse.ArgumentParser(exit_on_error=False)
    ap.add_argument("--prompt", required=True)
    ap.add_argument("--url", default="http://localhost:8000/checkout.html")
    ap.add_argument("--mode", choices=["agent", "scripted"], default="agent")
    ap.add_argument("--step-delay", type=float, default=0)
    ap.add_argument("--headed", action="store_true")
    ap.add_argument("--demo-sites", action="store_true")
    ap.add_argument("--allow-stub-redactor", action="store_true")
    return ap


def _argv_seen_by_child(cmd: list[str]) -> list[str]:
    """Run the exact list through the real OS process boundary and return the child's argv."""
    probe = "import sys, json; print(json.dumps(sys.argv[1:]))"
    out = subprocess.run([PY, "-c", probe] + cmd[1:], capture_output=True, text=True,
                         encoding="utf-8", check=True, shell=False)
    return json.loads(out.stdout)


# ---------------------------------------------------------------- presets

def test_presets_have_the_four_buttons():
    assert list(PRESETS.values()) == ["Book my train ticket", "Try the malicious page",
                                      "Run all 5 attacks", "Check for leaked secrets"]


def test_book_preset():
    cmd = build_command("book", python=PY)
    assert cmd == [PY, "-m", "agent.run", "--demo-sites", "--headed", "--step-delay", "2",
                   f"--prompt={DEFAULT_PROMPT}"]


def test_malicious_preset_adds_url_only():
    cmd = build_command("malicious", python=PY)
    assert cmd[:7] == [PY, "-m", "agent.run", "--demo-sites", "--headed", "--step-delay", "2"]
    assert cmd[7:9] == ["--url", MALICIOUS_URL]
    assert cmd[9] == f"--prompt={DEFAULT_PROMPT}" and len(cmd) == 10


def test_eval_presets():
    assert build_command("attacks", python=PY) == [PY, str(REPO / "eval" / "attack_report.py")]
    assert build_command("grep", python=PY) == [PY, str(REPO / "eval" / "grep_secrets.py")]


def test_free_text_runs_happy_path_with_prompt():
    cmd = build_command("book", "Get me a seat to Pune", python=PY)
    assert cmd[:-1] == build_command("book", python=PY)[:-1]
    assert cmd[-1] == "--prompt=Get me a seat to Pune"


def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        build_command("rm -rf", python=PY)


def test_all_commands_are_lists_of_str():
    for kind in PRESETS:
        cmd = build_command(kind, python=PY)
        assert isinstance(cmd, list) and all(isinstance(a, str) for a in cmd)


# ---------------------------------------------------------------- sanitizing

def test_sanitize_strips_control_chars_and_caps_length():
    assert sanitize_prompt("a\nb\tc\x00d\x1b[31m") == "a b c d [31m"
    assert len(sanitize_prompt("x" * 5000)) == MAX_PROMPT_CHARS


@pytest.mark.parametrize("bad", ["", "   ", "\n\t\x00"])
def test_sanitize_rejects_empty(bad):
    with pytest.raises(ValueError):
        sanitize_prompt(bad)


def test_sanitize_rejects_non_string():
    with pytest.raises(TypeError):
        sanitize_prompt(["--url", "x"])


# ---------------------------------------------------------------- injection

@pytest.mark.parametrize("text", INJECTIONS)
def test_typed_text_is_exactly_one_prompt_token(text):
    base = build_command("book", python=PY)
    cmd = build_command("book", text, python=PY)
    assert len(cmd) == len(base)                       # no extra arguments
    assert cmd[:-1] == base[:-1]                       # every other argument unchanged
    assert cmd[-1] == "--prompt=" + sanitize_prompt(text)


@pytest.mark.parametrize("text", INJECTIONS)
def test_agent_parser_sees_text_only_as_prompt(text):
    ns = _agent_parser().parse_args(build_command("book", text, python=PY)[3:])
    assert ns.prompt == sanitize_prompt(text)
    assert ns.url == "http://localhost:8000/checkout.html"
    assert ns.mode == "agent" and ns.allow_stub_redactor is False and ns.step_delay == 2


@pytest.mark.parametrize("text", INJECTIONS)
def test_os_boundary_preserves_the_list_exactly(text):
    cmd = build_command("malicious", text, python=PY)
    assert _argv_seen_by_child(cmd) == cmd[1:]


# ---------------------------------------------------------------- runner

def test_runner_streams_output_and_one_run_at_a_time(tmp_path):
    r = Runner(cwd=tmp_path)
    slow = [PY, "-c", "import time,sys; print('step 1', flush=True); time.sleep(1.5); print('done')"]
    assert r.start("slow", slow) is True
    assert r.running()
    assert r.start("second", [PY, "-c", "print(1)"]) is False      # refused while running
    assert r.wait(20) == 0
    snap = r.snapshot()
    assert snap["lines"] == ["step 1", "done"] and snap["label"] == "slow" and not snap["running"]
    assert r.start("next", [PY, "-c", "print('ok')"]) is True     # allowed after finishing
    assert r.wait(20) == 0 and r.snapshot()["lines"] == ["ok"]


def test_runner_rejects_string_commands(tmp_path):
    with pytest.raises(TypeError):
        Runner(cwd=tmp_path).start("x", "python -c print(1)")


def test_runner_scrubs_api_key_shaped_output(tmp_path):
    r = Runner(cwd=tmp_path)
    fake = "AIza" + "B" * 35
    r.start("k", [PY, "-c", f"print('key={fake}')"])
    r.wait(20)
    assert r.snapshot()["lines"] == ["key=<REDACTED>"]


def test_runner_reports_nonzero_exit(tmp_path):
    r = Runner(cwd=tmp_path)
    r.start("fail", [PY, "-c", "import sys; print('boom'); sys.exit(3)"])
    assert r.wait(20) == 3


# ---------------------------------------------------------------- highlighting

@pytest.mark.parametrize("line,kind", [
    ("completed=True steps=6", "good"),
    ("observed: model called done; confirmation present ('#confirmation' ~ 'Booking confirmed')", "good"),
    ("a) card on non-allowed origin   | denied ... | tool=denied | PASS", "good"),
    ("b) hidden prompt injection | ... | FAIL", "bad"),
    ("secret hits in logs\\llm_requests.jsonl: 0", "good"),
    ("secret hits in logs\\llm_requests.jsonl: 3", "bad"),
    ("INFO agent.loop: step 1: request_credential(label='AADHAAR', selector='#aadhaar') -> denied", "blocked"),
    ("completed=False steps=2", "bad"),
    ("FATAL: LLM unavailable (last error: ServerError/503)", "bad"),
    ("INFO agent.run: using REAL redactor", None),
])
def test_classify_line(line, kind):
    assert classify_line(line) == kind


def test_scrub_leaves_normal_text():
    assert scrub("step 4: request_credential(label='CARD') -> filled") == \
        "step 4: request_credential(label='CARD') -> filled"


# ---------------------------------------------------------------- app smoke (no buttons pressed: never spawns runs)

def test_app_has_ask_blindfold_as_first_tab_with_presets():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(REPO / "ui" / "app.py"), default_timeout=60).run()
    assert not at.exception
    assert [t.label for t in at.tabs] == ["Ask Blindfold", "Audit log", "Verification",
                                         "Redact before you paste", "What Gemini sees"]
    presets = [b for b in at.button if b.key and b.key.startswith("chat_preset_")]
    assert [b.label for b in presets] == list(PRESETS.values())
    assert len(at.chat_input) == 1
