"""Everything that talks to the cloud LLM.

Invariant: the ONLY way to build a request is `build_request(RedactedObservation, ...)`, and the
LLM client only accepts the resulting plain dict. This module never imports the raw page capture type.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

from shared.types import RedactedObservation

from .retry import call_with_backoff, is_retryable, status_of

log = logging.getLogger("agent.llm")

DEFAULT_MODEL = "gemini-flash-latest"
MAX_TEXT = 4000

SYSTEM_PROMPT = (
    "You are a browser agent completing a task on a web page. You see a screenshot and a text/DOM "
    "description of the page in which every sensitive value has been replaced by placeholders such "
    "as [CARD_1] or [EMAIL_2]. You never see real secrets and must never invent or type them. "
    "To fill a sensitive field (card, email, phone, name, Aadhaar, PAN ...) call request_credential "
    "with the credential label and the field's CSS selector; it returns only 'filled' or 'denied'. "
    "Use click for buttons and type_text only for non-sensitive text. Call done when the task is "
    "finished or cannot proceed. Call exactly one tool per turn."
)


class LLMUnavailable(RuntimeError):
    """Retries or the wall-clock budget ran out on transient errors."""

    def __init__(self, last: BaseException):
        st = status_of(last)
        super().__init__(f"LLM unavailable (last error: {type(last).__name__}{'/' + str(st) if st else ''})")
        self.last = last


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except (KeyError, ValueError):
        return default


class ToolSpec(dict):
    """{'name', 'description', 'parameters': JSON schema}"""


TOOL_REQUEST_CREDENTIAL = ToolSpec(
    name="request_credential",
    description="Ask the local vault to fill a sensitive field. Returns 'filled' or 'denied'.",
    parameters={
        "type": "object",
        "properties": {
            "label": {"type": "string", "description": "CARD, EMAIL, PHONE, NAME, AADHAAR, PAN ..."},
            "selector": {"type": "string", "description": "CSS selector of the target input"},
            "amount": {"type": "string", "description": "Optional payment amount shown on the page"},
        },
        "required": ["label", "selector"],
    },
)
TOOL_CLICK = ToolSpec(
    name="click", description="Click an element.",
    parameters={"type": "object", "properties": {"selector": {"type": "string"}}, "required": ["selector"]},
)
TOOL_TYPE = ToolSpec(
    name="type_text", description="Type non-sensitive text into an input.",
    parameters={
        "type": "object",
        "properties": {"selector": {"type": "string"}, "text": {"type": "string"}},
        "required": ["selector", "text"],
    },
)
TOOL_DONE = ToolSpec(
    name="done", description="Finish the task.",
    parameters={"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]},
)
TOOL_SKIP = ToolSpec(
    name="skip", description="This field needs no credential.",
    parameters={"type": "object", "properties": {"reason": {"type": "string"}}},
)
AGENT_TOOLS = [TOOL_REQUEST_CREDENTIAL, TOOL_CLICK, TOOL_TYPE, TOOL_DONE]
SCRIPTED_TOOLS = [TOOL_REQUEST_CREDENTIAL, TOOL_SKIP]


def _dom_for_llm(obs: RedactedObservation) -> list[dict[str, str]]:
    out = []
    for d in obs.dom:
        row = {
            "selector": d.selector, "tag": d.tag, "text": d.text, "value": d.value,
            "type": d.input_type, "autocomplete": d.autocomplete, "name": d.name, "id": d.element_id,
        }
        out.append({k: v for k, v in row.items() if v})
    return out


def build_request(
    obs: RedactedObservation,
    *,
    task: str,
    history: list[str],
    tools: list[ToolSpec],
    model: str,
    system: str = SYSTEM_PROMPT,
) -> dict[str, Any]:
    """Serialise a RedactedObservation (and nothing else from the page) into the request body."""
    if not isinstance(obs, RedactedObservation):
        raise TypeError("build_request accepts only a RedactedObservation")
    text = (
        f"TASK: {task}\n\nURL: {obs.url}\n\nHISTORY:\n" + ("\n".join(history[-12:]) or "(none)")
        + f"\n\nPAGE TEXT:\n{obs.page_text[:MAX_TEXT]}\n\nELEMENTS (json):\n"
        + json.dumps(_dom_for_llm(obs), ensure_ascii=False)
    )
    return {
        "model": model,
        "system": system,
        "contents": [{
            "role": "user",
            "parts": [
                {"text": text},
                {"inline_data": {"mime_type": "image/png", "data": base64.b64encode(obs.screenshot_png).decode()}},
            ],
        }],
        "tools": [dict(t) for t in tools],
    }


class LLMResponse:
    def __init__(self, tool: str = "", args: Optional[dict] = None, text: str = ""):
        self.tool, self.args, self.text = tool, args or {}, text

    def __repr__(self) -> str:  # pragma: no cover
        return f"LLMResponse({self.tool!r}, {self.args!r})"


class LLMClient(Protocol):
    def generate(self, body: dict[str, Any]) -> LLMResponse: ...


class GeminiClient:
    """Gemini via browser_use.ChatGoogle (model + key resolution). Calls are synchronous so they
    can never overlap sync Playwright calls."""

    def __init__(self, model: Optional[str] = None, api_key: Optional[str] = None):
        from browser_use import ChatGoogle

        self.model = model or os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL
        key = api_key or os.environ.get("GOOGLE_API_KEY")
        self._client = ChatGoogle(self.model, api_key=key).pydantic_model().client
        self.timeout_s = _env_float("LLM_TIMEOUT_S", 45.0)   # per HTTP request

    def generate(self, body: dict[str, Any]) -> LLMResponse:
        from google.genai import types

        parts = []
        for p in body["contents"][0]["parts"]:
            if "text" in p:
                parts.append(types.Part.from_text(text=p["text"]))
            else:
                parts.append(types.Part.from_bytes(
                    data=base64.b64decode(p["inline_data"]["data"]), mime_type=p["inline_data"]["mime_type"]))
        decls = [
            types.FunctionDeclaration(name=t["name"], description=t["description"],
                                      parameters_json_schema=t["parameters"])
            for t in body["tools"]
        ]
        cfg = types.GenerateContentConfig(
            http_options=types.HttpOptions(timeout=int(self.timeout_s * 1000)),  # milliseconds
            system_instruction=body["system"],
            tools=[types.Tool(function_declarations=decls)],
            tool_config=types.ToolConfig(function_calling_config=types.FunctionCallingConfig(mode="ANY")),
        )
        resp = self._client.models.generate_content(
            model=body["model"], contents=[types.Content(role="user", parts=parts)], config=cfg)
        calls = resp.function_calls or []
        if calls:
            return LLMResponse(calls[0].name, dict(calls[0].args or {}))
        return LLMResponse(text=resp.text or "")


class LoggedLLM:
    """Logs every outbound request body verbatim (one JSON per line, one line per attempt),
    with exponential backoff on 429."""

    def __init__(
        self,
        inner: LLMClient,
        log_path: str | Path = "logs/llm_requests.jsonl",
        *,
        session_id: str = "",
        max_retries: int = 5,
        base: float = 1.0,
        cap: float = 20.0,
        sleep: Callable[[float], None] = time.sleep,
        total_budget_s: Optional[float] = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.inner, self.log_path, self.session_id = inner, Path(log_path), session_id
        self.total_budget_s = _env_float("LLM_BUDGET_S", 120.0) if total_budget_s is None else total_budget_s
        self.clock = clock
        self._retry = dict(max_retries=max_retries, base=base, cap=cap, sleep=sleep)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _log(self, body: dict[str, Any], attempt: int) -> None:
        line = json.dumps({"ts": time.time(), "session_id": self.session_id, "attempt": attempt, "body": body},
                          ensure_ascii=False)
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    def generate(self, body: dict[str, Any]) -> LLMResponse:
        if not isinstance(body, dict):
            raise TypeError("LLM requests are plain dicts built by build_request")
        attempt = {"n": 0}

        def once() -> LLMResponse:
            attempt["n"] += 1
            self._log(body, attempt["n"])
            return self.inner.generate(body)

        try:
            return call_with_backoff(once, deadline=self.clock() + self.total_budget_s, clock=self.clock,
                                     **self._retry)
        except Exception as exc:
            if is_retryable(exc):
                raise LLMUnavailable(exc) from exc
            raise
