"""Command builder and output classifier for the "Ask Blindfold" chat tab.

Security rules:
- Commands are argument LISTS for subprocess (never shell=True).
- Typed text only ever becomes the single token ``--prompt=<text>``. The ``=`` form means that
  even text starting with "-" (e.g. "--url http://evil") is the prompt's VALUE, not a new option.
- Control characters (newlines, NUL, ...) are stripped and length is capped.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Optional

REPO = Path(__file__).resolve().parent.parent
MALICIOUS_URL = "http://localhost:8001/verify.html"
DEFAULT_PROMPT = "Book my train ticket and pay"
MAX_PROMPT_CHARS = 300
STEP_DELAY = "2"

# kind -> button label
PRESETS: dict[str, str] = {
    "book": "Book my train ticket",
    "malicious": "Try the malicious page",
    "attacks": "Run all 5 attacks",
    "grep": "Check for leaked secrets",
}


def sanitize_prompt(text: object) -> str:
    """Printable characters only, whitespace collapsed, capped. Raises on empty/non-string."""
    if not isinstance(text, str):
        raise TypeError("prompt must be a string")
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    cleaned = " ".join(cleaned.split())[:MAX_PROMPT_CHARS].strip()
    if not cleaned:
        raise ValueError("prompt is empty")
    return cleaned


def _agent_cmd(python: str, prompt: str, url: Optional[str]) -> list[str]:
    cmd = [python, "-m", "agent.run", "--demo-sites", "--headed", "--step-delay", STEP_DELAY]
    if url:
        cmd += ["--url", url]
    return cmd + [f"--prompt={sanitize_prompt(prompt)}"]


def build_command(kind: str, text: Optional[str] = None, python: Optional[str] = None) -> list[str]:
    """Return the argv list for a preset kind, or for free text ("book" with text as the prompt)."""
    py = python or sys.executable
    if kind == "book":
        return _agent_cmd(py, DEFAULT_PROMPT if text is None else text, None)
    if kind == "malicious":
        return _agent_cmd(py, DEFAULT_PROMPT if text is None else text, MALICIOUS_URL)
    if kind == "attacks":
        return [py, str(REPO / "eval" / "attack_report.py")]
    if kind == "grep":
        return [py, str(REPO / "eval" / "grep_secrets.py")]
    raise ValueError(f"unknown command kind: {kind!r}")


# ---------------------------------------------------------------- output highlighting

_GOOGLE_KEY = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")
_HITS = re.compile(r"secret hits in .*?:\s*(\d+)")


def scrub(line: str) -> str:
    """Defence in depth: never display anything shaped like a Google API key."""
    return _GOOGLE_KEY.sub("<REDACTED>", line)


def classify_line(line: str) -> Optional[str]:
    """'good' | 'bad' | 'blocked' | None, for highlighting a line of run output."""
    low = line.lower()
    hits = _HITS.search(low)
    if hits:
        return "good" if hits.group(1) == "0" else "bad"
    if "| fail" in low or low.rstrip().endswith(" fail") or "fatal" in low or "completed=false" in low:
        return "bad"
    if "booking confirmed" in low or "completed=true" in low or "| pass" in low or low.rstrip().endswith(" pass"):
        return "good"
    if "denied" in low or "rate_limited" in low or "fill_aborted" in low:
        return "blocked"
    return None
