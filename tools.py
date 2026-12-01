"""Browser actions exposed to the LLM. The credential tool returns ONLY 'filled' or 'denied'."""
from __future__ import annotations

import logging
import re
import uuid
from typing import Any

from shared.types import CredentialRequest, FieldInfo, Gate, Session, ToolResult, Vault

from .capture import origin_of

log = logging.getLogger("agent.tools")

_PLACEHOLDER = re.compile(r"\[[A-Z_]+_\d+\]")
_FIELD_JS = """(sel) => {
  const all = document.querySelectorAll(sel);
  if (all.length !== 1) return null;
  const el = all[0];
  return {input_type: el.getAttribute('type') || '', autocomplete: el.getAttribute('autocomplete') || '',
          name: el.getAttribute('name') || '', element_id: el.id || ''};
}"""


CLICK_TIMEOUT_MS = 10_000
DEFAULT_CONFIRM_SELECTOR = "#confirmation"
DEFAULT_CONFIRM_TEXT = "Booking confirmed"

_CONFIRMED_JS = """([sel, text]) => {
  const el = document.querySelector(sel);
  if (!el) return false;
  const r = el.getBoundingClientRect(), s = getComputedStyle(el);
  const visible = r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
  return visible && (el.innerText || '').toLowerCase().includes(text.toLowerCase());
}"""
_SUBMITTED_JS = """([sel, csel, text]) => {
  const b = document.querySelector(sel);
  if (!b || !b.disabled) return false;
  const el = document.querySelector(csel);
  if (!el) return false;
  const r = el.getBoundingClientRect(), s = getComputedStyle(el);
  return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden'
    && (el.innerText || '').toLowerCase().includes(text.toLowerCase());
}"""


def page_confirmed(page: Any, selector: str = DEFAULT_CONFIRM_SELECTOR, text: str = DEFAULT_CONFIRM_TEXT) -> bool:
    """Our own success check: the confirmation element is visible and contains the text."""
    try:
        return bool(page.evaluate(_CONFIRMED_JS, [selector, text]))
    except Exception:
        return False


class BrowserTools:
    def __init__(self, page: Any, session: Session, gate: Gate, vault: Vault,
                 confirm_selector: str = DEFAULT_CONFIRM_SELECTOR, confirm_text: str = DEFAULT_CONFIRM_TEXT):
        self.page, self.session, self.gate, self.vault = page, session, gate, vault
        self.confirm_selector, self.confirm_text = confirm_selector, confirm_text

    def _front(self) -> None:
        """A backgrounded/occluded window gets rendering throttled, which stalls Playwright's actionability checks."""
        try:
            self.page.bring_to_front()
        except Exception:
            pass

    def _already_submitted(self, selector: str) -> bool:
        try:
            return bool(self.page.evaluate(_SUBMITTED_JS, [selector, self.confirm_selector, self.confirm_text]))
        except Exception:
            return False

    # -- the credential tool -------------------------------------------------
    def request_credential(self, label: str, selector: str, amount: str = "") -> ToolResult:
        try:
            attrs = self.page.evaluate(_FIELD_JS, selector)
        except Exception:  # bad selector etc.
            return "denied"
        if not attrs:
            return "denied"
        req = CredentialRequest(
            request_id=uuid.uuid4().hex,
            session_id=self.session.session_id,
            label=str(label).strip().upper(),
            origin=origin_of(self.page.url),
            field=FieldInfo(selector=selector, **attrs),
            amount=str(amount or ""),
        )
        try:
            decision = self.gate.decide(self.session, req)
            if decision.status != "approved":
                return "denied"
            return "filled" if self.vault.fill(self.page, req) else "denied"
        except Exception:  # timeout / error -> denied (CONTRACT section 5)
            log.exception("credential request failed")
            return "denied"
        finally:
            self._front()  # the user may have switched windows to type the popup code

    # -- ordinary actions ----------------------------------------------------
    def click(self, selector: str) -> str:
        self._front()
        if self._already_submitted(selector):
            return "ok: already submitted"
        try:
            try:
                self.page.click(selector, timeout=CLICK_TIMEOUT_MS)
            except Exception as exc:
                if type(exc).__name__ != "TimeoutError":
                    raise
                self._front()
                if self._already_submitted(selector):
                    return "ok: already submitted"
                self.page.click(selector, timeout=CLICK_TIMEOUT_MS)  # retry once
            self.page.wait_for_timeout(300)
            return "ok"
        except Exception as exc:
            return f"error: {type(exc).__name__}"

    def type_text(self, selector: str, text: str) -> str:
        self._front()
        if _PLACEHOLDER.search(text or ""):
            return "error: placeholders are not real values; use request_credential"
        try:
            attrs = self.page.evaluate(_FIELD_JS, selector)
            if not attrs:
                return "error: element not found"
            ac = attrs["autocomplete"].lower()
            if attrs["input_type"] == "password" or ac.startswith("cc-") or "card" in attrs["name"].lower():
                return "error: sensitive field; use request_credential"
            self.page.fill(selector, text, timeout=3000)
            return "ok"
        except Exception as exc:
            return f"error: {type(exc).__name__}"

    def dispatch(self, name: str, args: dict) -> str:
        if name == "request_credential":
            return self.request_credential(args.get("label", ""), args.get("selector", ""), args.get("amount", ""))
        if name == "click":
            return self.click(args.get("selector", ""))
        if name == "type_text":
            return self.type_text(args.get("selector", ""), args.get("text", ""))
        return f"error: unknown tool {name}"
