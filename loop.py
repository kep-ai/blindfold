"""Agent loops. Data flow per step: page -> capture (raw) -> redactor -> RedactedObservation -> LLM.

The raw Observation is a local variable that only `redactor.redact` receives.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from shared.types import Redactor, Session

from .capture import capture
from .llm import AGENT_TOOLS, SCRIPTED_TOOLS, LLMClient, build_request
from .tools import BrowserTools, page_confirmed

log = logging.getLogger("agent.loop")


@dataclass
class RunResult:
    completed: bool = False
    steps: int = 0
    summary: str = ""           # what our code observed
    model_summary: str = ""     # the model's own claim; never used to decide `completed`
    history: list[str] = field(default_factory=list)


def _observe(page: Any, session: Session, redactor: Redactor):
    raw = capture(page, session.session_id)
    return redactor.redact(raw)  # raw goes out of scope here; only the redacted view survives


def run_agent(page: Any, url: str, session: Session, llm: LLMClient, redactor: Redactor,
              tools: BrowserTools, model: str, max_steps: int = 15, frames=None,
              step_delay: float = 0.0, sleep: Callable[[float], None] = time.sleep) -> RunResult:
    page.goto(url)
    res = RunResult()
    idle = 0
    reason = "max steps reached"
    for step in range(1, max_steps + 1):
        res.steps = step
        red = _observe(page, session, redactor)
        if frames is not None:
            frames.save(step, red)  # same RedactedObservation object that is sent below
        body = build_request(red, task=session.user_prompt, history=res.history, tools=AGENT_TOOLS, model=model)
        resp = llm.generate(body)
        if not resp.tool:
            idle += 1
            res.history.append(f"step {step}: (no tool call)")
            if idle >= 3:
                reason = "model returned no tool call"
                break
            if step_delay and step < max_steps:
                sleep(step_delay)
            continue
        idle = 0
        if resp.tool == "done":
            res.model_summary = str(resp.args.get("summary", ""))
            res.history.append(f"step {step}: done")
            reason = "model called done"
            break
        out = tools.dispatch(resp.tool, resp.args)
        res.history.append(f"step {step}: {resp.tool}({_fmt(resp.args)}) -> {out}")
        log.info(res.history[-1])
        if step_delay and step < max_steps:
            sleep(step_delay)  # demo pacing; outside the LLM call so it never counts against its budget
    return _finalize(res, page, tools, reason)


def _finalize(res: RunResult, page: Any, tools: BrowserTools, reason: str) -> RunResult:
    """`completed` is decided by OUR check of the page, never by the model's claim."""
    res.completed = page_confirmed(page, tools.confirm_selector, tools.confirm_text)
    res.summary = (f"{reason}; confirmation {'present' if res.completed else 'NOT found'} "
                   f"({tools.confirm_selector!r} ~ {tools.confirm_text!r})")
    return res


def run_scripted(page: Any, url: str, session: Session, llm: LLMClient, redactor: Redactor,
                 tools: BrowserTools, model: str, frames=None,
                 step_delay: float = 0.0, sleep: Callable[[float], None] = time.sleep) -> RunResult:
    """Fallback: the script walks the form fields and clicks Pay; the LLM only picks the credential label."""
    page.goto(url)
    res = RunResult()
    red = _observe(page, session, redactor)
    fields = [d for d in red.dom if d.tag in ("input", "select", "textarea")
              and d.input_type not in ("hidden", "submit", "button", "checkbox", "radio")]
    for d in fields:
        res.steps += 1
        red = _observe(page, session, redactor)
        if frames is not None:
            frames.save(res.steps, red)
        task = (f"{session.user_prompt}\nDecide which credential label fills the field with selector "
                f"{d.selector!r}. Call request_credential(label, selector) or skip if no credential fits.")
        resp = llm.generate(build_request(red, task=task, history=res.history, tools=SCRIPTED_TOOLS, model=model))
        if resp.tool == "request_credential":
            args = {**resp.args, "selector": d.selector}  # the script owns the target selector
            out = tools.request_credential(args.get("label", ""), args["selector"], args.get("amount", ""))
        else:
            out = "skipped"
        res.history.append(f"field {d.selector}: {resp.tool or 'none'} -> {out}")
        log.info(res.history[-1])
        if step_delay:
            sleep(step_delay)  # the pay-click step always follows a field step
    red = _observe(page, session, redactor)
    pay = next((d for d in red.dom if d.tag == "button" and "pay" in d.text.lower()), None)
    if pay is None:
        return _finalize(res, page, tools, "no pay button found")
    res.steps += 1
    out = tools.click(pay.selector)
    res.history.append(f"click {pay.selector} -> {out}")
    return _finalize(res, page, tools, f"scripted checkout finished (click -> {out})")


def _fmt(args: dict) -> str:
    return ", ".join(f"{k}={v!r}" for k, v in args.items())
