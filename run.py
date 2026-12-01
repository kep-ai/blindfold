"""Entry point: python -m agent.run --prompt "Book the ticket and pay" [--mode agent|scripted]"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import time
import uuid
from typing import Any

from shared.types import Session

from . import stubs
from .frames import FrameWriter
from .llm import DEFAULT_MODEL, GeminiClient, LLMUnavailable, LoggedLLM
from .loop import RunResult, run_agent, run_scripted
from .tools import DEFAULT_CONFIRM_SELECTOR, DEFAULT_CONFIRM_TEXT, BrowserTools

log = logging.getLogger("agent.run")
DEFAULT_URL = "http://localhost:8000/checkout.html"
# Keep a headed window rendering even when the user switches to another window (e.g. to type the popup code).
CHROMIUM_ARGS = [
    "--disable-backgrounding-occluded-windows",
    "--disable-renderer-backgrounding",
    "--disable-background-timer-throttling",
]


def _real_or_stub(name: str, factory):
    try:
        obj = factory()
        log.info("using REAL %s", name)
        return obj
    except ImportError as exc:
        log.info("using STUB %s (%s)", name, exc)
        return None


class RedactorUnavailable(RuntimeError):
    """The real redactor could not be loaded and the stub was not explicitly allowed."""


def build_components(audit_log_path: str = "logs/audit.jsonl", allow_stub_redactor: bool = False) -> dict[str, Any]:
    def mk_redactor():
        from redactor import create_redactor
        return create_redactor(audit_log_path=audit_log_path)

    def mk_vault():
        from vault import create_vault
        return create_vault(db_path="vault/vault.db")

    def mk_tel():
        from telephony import create_telephony
        return create_telephony()

    try:
        redactor = mk_redactor()
        log.info("using REAL redactor")
    except Exception as exc:  # fail CLOSED: never silently fall back to the stub
        if not allow_stub_redactor:
            raise RedactorUnavailable(
                f"real redactor unavailable ({type(exc).__name__}: {exc}); refusing to send anything to the "
                "LLM. Pass --allow-stub-redactor only for local testing.") from exc
        log.warning("!!! USING STUB REDACTOR: page content is NOT properly masked. Testing only. !!!")
        redactor = stubs.StubRedactor()
    vault = _real_or_stub("vault", mk_vault) or stubs.StubVault()
    tel = _real_or_stub("telephony", mk_tel) or stubs.StubTelephony()

    def mk_gate():
        from gate import create_gate
        try:
            from ui.bridge import ask_code, show_code
        except ImportError:
            log.info("using STUB ui bridge")
            show_code, ask_code = stubs.stub_show_code, stubs.stub_ask_code
        return create_gate(vault, tel, show_code, ask_code, audit_log_path=audit_log_path)

    gate = _real_or_stub("gate", mk_gate) or stubs.StubGate()
    return {"redactor": redactor, "vault": vault, "telephony": tel, "gate": gate}


def run(prompt: str, *, url: str = DEFAULT_URL, mode: str = "agent", max_steps: int = 15,
        llm_log: str = "logs/llm_requests.jsonl", audit_log: str = "logs/audit.jsonl",
        headed: bool = False, llm=None, confirm_selector: str | None = None, confirm_text: str | None = None, components: dict | None = None,
        allow_stub_redactor: bool = False, frames_dir: str | None = None,
        step_delay: float = 0.0, sleep=time.sleep) -> RunResult:
    from playwright.sync_api import sync_playwright

    # a mocked LLM never leaves the machine, so the stub redactor is acceptable there
    comps = components or build_components(audit_log, allow_stub_redactor or llm is not None)
    session = Session(session_id=uuid.uuid4().hex, user_prompt=prompt)
    model = os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL
    inner = llm or GeminiClient(model)
    frames = FrameWriter(frames_dir, session.session_id) if frames_dir else None
    logged = LoggedLLM(inner, llm_log, session_id=session.session_id)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=not headed, args=CHROMIUM_ARGS)
        try:
            page = browser.new_page(viewport={"width": 1000, "height": 900})
            tools = BrowserTools(page, session, comps["gate"], comps["vault"],
                                 confirm_selector or DEFAULT_CONFIRM_SELECTOR, confirm_text or DEFAULT_CONFIRM_TEXT)
            if mode == "scripted":
                return run_scripted(page, url, session, logged, comps["redactor"], tools, model, frames, step_delay, sleep)
            return run_agent(page, url, session, logged, comps["redactor"], tools, model, max_steps, frames,
                             step_delay, sleep)
        finally:
            browser.close()


def _use_os_trust_store() -> None:
    """Make Python use the OS certificate store instead of certifi's bundle, so HTTPS works behind
    antivirus or corporate TLS-interception proxies (e.g. AVG's "Web/Mail Shield Root" CA, which is in
    the Windows store but not in certifi). Side effect: the intercepting software can see our traffic,
    which is why only masked observations may ever be sent. Must run before any network client exists."""
    try:
        import truststore
        truststore.inject_into_ssl()
    except ImportError:
        log.warning("truststore not installed; using certifi CA bundle (HTTPS may fail behind TLS interception)")


def _non_negative_float(text: str) -> float:
    try:
        v = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if v < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return v


def resolve_save_frames(save_frames: bool | None, demo_sites: bool) -> bool:
    """Explicit --save-frames / --no-save-frames wins; otherwise on only with --demo-sites."""
    return demo_sites if save_frames is None else save_frames


def main() -> None:
    _use_os_trust_store()
    from dotenv import load_dotenv

    load_dotenv()
    ap = argparse.ArgumentParser()
    ap.add_argument("--prompt", required=True)
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--mode", choices=["agent", "scripted"], default="agent")
    ap.add_argument("--max-steps", type=int, default=15)
    ap.add_argument("--llm-log", default="logs/llm_requests.jsonl")
    ap.add_argument("--audit-log", default="logs/audit.jsonl")
    ap.add_argument("--headed", action="store_true")
    ap.add_argument("--confirm-selector", default=None, help="success element (default #confirmation)")
    ap.add_argument("--confirm-text", default=None, help='text it must contain (default "Booking confirmed")')
    ap.add_argument("--step-delay", type=_non_negative_float, default=0.0, metavar="SECONDS",
                    help="pause after each step so viewers can follow (default 0)")
    ap.add_argument("--demo-sites", action="store_true", help="serve demo_sites on :8000 and :8001 first")
    ap.add_argument("--save-frames", action=argparse.BooleanOptionalAction, default=None,
                    help="save masked frames sent to the LLM (default: on with --demo-sites)")
    ap.add_argument("--frames-dir", default="logs/frames")
    ap.add_argument("--allow-stub-redactor", action="store_true",
                    help="UNSAFE: use the stub redactor if the real one is missing (testing only)")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if a.demo_sites:
        from demo_sites.serve import start_servers
        start_servers()
    try:
        res = run(a.prompt, url=a.url, mode=a.mode, max_steps=a.max_steps, llm_log=a.llm_log,
                  audit_log=a.audit_log, headed=a.headed, allow_stub_redactor=a.allow_stub_redactor,
                  confirm_selector=a.confirm_selector, confirm_text=a.confirm_text, step_delay=a.step_delay,
                  frames_dir=a.frames_dir if resolve_save_frames(a.save_frames, a.demo_sites) else None)
    except RedactorUnavailable as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        sys.exit(2)
    except LLMUnavailable as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        sys.exit(4)
    except Exception as exc:
        from .retry import status_of
        if status_of(exc) == 404:
            model = os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL
            print(f"FATAL: model {model} not found; set GEMINI_MODEL to an available Flash model "
                  f"(e.g. gemini-flash-latest)", file=sys.stderr)
            sys.exit(3)
        raise
    print(f"completed={res.completed} steps={res.steps}")
    print(f"observed: {res.summary}")
    print(f"model_summary (unverified): {res.model_summary}")
    if not res.completed:
        sys.exit(1)


if __name__ == "__main__":
    main()
