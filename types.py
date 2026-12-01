"""Shared types and interfaces. Owned by the lead. See CONTRACT.md.

Every module imports from here. Do not redefine these elsewhere.
Standard library only, so this file never breaks an install.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Optional, Protocol

# ---------------------------------------------------------------- placeholders

EntityType = Literal[
    "AADHAAR", "PAN", "CARD", "EMAIL", "PHONE", "UPI", "IFSC",
    "API_KEY", "PASSWORD", "NAME", "LOCATION", "FACE",
]


def placeholder(entity: EntityType, n: int) -> str:
    """The only placeholder format: [TYPE_N], N >= 1, stable per session."""
    return f"[{entity}_{n}]"


# ---------------------------------------------------------------- observations

@dataclass
class BBox:
    x: float
    y: float
    w: float
    h: float


@dataclass
class DomElement:
    selector: str                 # unique CSS selector
    tag: str                      # "input", "div", ...
    text: str = ""                # visible text
    value: str = ""               # current input value, if any
    input_type: str = ""          # e.g. "password", "email"
    autocomplete: str = ""        # e.g. "cc-number"
    name: str = ""
    element_id: str = ""
    bbox: Optional[BBox] = None   # in screenshot pixels


@dataclass
class Observation:
    """What the agent captured, BEFORE redaction. Never leaves the process."""
    session_id: str
    url: str
    origin: str                    # scheme://host:port
    screenshot_png: bytes
    page_text: str
    dom: list[DomElement]
    accessibility_tree: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    entity: EntityType
    placeholder: str
    source: Literal["dom", "text", "image"]
    value_hash: str                # sha256(AUDIT_SALT + value)[:16], never the value
    selector: Optional[str] = None
    bbox: Optional[BBox] = None


@dataclass
class RedactedObservation:
    """The ONLY thing allowed to reach the LLM."""
    session_id: str
    url: str
    screenshot_png: bytes
    page_text: str
    dom: list[DomElement]          # values/text replaced with placeholders
    accessibility_tree: dict[str, Any]
    findings: list[Finding]
    latency_ms: float


class Redactor(Protocol):
    def redact(self, obs: Observation) -> RedactedObservation: ...


# ---------------------------------------------------------------- credentials

class Risk(str, Enum):
    LOW = "low"
    HIGH = "high"


@dataclass
class VaultRow:
    label: str                     # "CARD", "AADHAAR", ...
    encrypted_value: bytes         # AES-GCM nonce + ciphertext
    allowed_origins: list[str]
    risk: Risk
    hint: str = ""                 # e.g. "ending 1111" — safe to say on a call


@dataclass
class FieldInfo:
    selector: str
    input_type: str = ""
    autocomplete: str = ""
    name: str = ""
    element_id: str = ""
    needs_keystrokes: bool = False


@dataclass
class Session:
    session_id: str
    user_prompt: str               # the user's own words: the gate's source of intent
    verify_attempts: int = 0


@dataclass
class CredentialRequest:
    """What the agent's tool call becomes. Contains NO page content."""
    request_id: str
    session_id: str
    label: str
    origin: str
    field: FieldInfo
    amount: str = ""               # e.g. "₹1,240", read from the agent's own plan, optional


DecisionStatus = Literal["approved", "denied", "needs_verification"]


@dataclass
class Decision:
    request_id: str
    status: DecisionStatus
    reason: str


class Gate(Protocol):
    def decide(self, session: Session, req: CredentialRequest) -> Decision: ...


class Vault(Protocol):
    def get_row(self, label: str) -> Optional[VaultRow]: ...   # no decryption
    def fill(self, page: Any, req: CredentialRequest) -> bool: ...  # decrypts + fills; True on success


# What the LLM's tool returns. Nothing else, ever.
ToolResult = Literal["filled", "denied"]


# ---------------------------------------------------------------- phone check

@dataclass
class VerifyRequest:
    request_id: str
    label: str
    hint: str
    origin: str
    amount: str
    nonce: str
    expires_at: float              # unix seconds, now + 60


@dataclass
class VerifyResult:
    request_id: str
    ok: bool                       # signature, nonce and expiry all valid
    digits: str = ""               # what the user keyed in; the GATE compares
    error: str = ""                # "timeout", "bad_signature", "replay", "expired", ...


class Telephony(Protocol):
    def verify(self, req: VerifyRequest) -> VerifyResult: ...


# ---------------------------------------------------------------- audit

AuditEventType = Literal[
    "redaction", "credential_request", "decision", "verification",
    "fill", "fill_aborted", "rate_limited",
]


@dataclass
class AuditEvent:
    ts: float
    session_id: str
    event: AuditEventType
    label_or_entity: str = ""
    outcome: str = ""
    reason: str = ""
    origin: str = ""
    value_hash: str = ""           # never the value
    extra: dict[str, Any] = field(default_factory=dict)
