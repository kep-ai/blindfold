"""Encrypted credential vault: SQLite + AES-GCM. Only fill() decrypts."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
from typing import Any, Optional
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from shared.types import CredentialRequest, Risk, VaultRow

from .audit import AuditLog, value_hash

_SCHEMA = """CREATE TABLE IF NOT EXISTS vault (
    label TEXT PRIMARY KEY,
    encrypted_value BLOB NOT NULL,
    allowed_origins TEXT NOT NULL,
    risk TEXT NOT NULL,
    hint TEXT NOT NULL DEFAULT ''
)"""


def _load_key() -> bytes:
    raw = os.environ.get("VAULT_KEY", "")
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception:
        raise RuntimeError("VAULT_KEY is missing or not valid base64") from None
    if len(key) != 32:
        raise RuntimeError("VAULT_KEY must decode to 32 bytes")
    return key


def origin_of(url: str) -> str:
    """scheme://host[:port] with default ports dropped, lower-cased."""
    p = urlsplit(url)
    if not p.scheme or not p.hostname:
        return ""
    host = p.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = p.port
    default = {"http": 80, "https": 443}.get(p.scheme)
    return f"{p.scheme}://{host}" + (f":{port}" if port and port != default else "")


def _norm_type(t: str) -> str:
    t = (t or "").strip().lower()
    return "text" if t == "" else t


class SqliteVault:
    def __init__(self, db_path: str = "vault/vault.db", audit_log_path: str = "logs/audit.jsonl"):
        self.db_path = db_path
        self.audit = AuditLog(audit_log_path)
        d = os.path.dirname(db_path)
        if d:
            os.makedirs(d, exist_ok=True)
        with self._conn() as c:
            c.execute(_SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    # ------------------------------------------------------------ write side (seed only)
    def put(self, label: str, value: str, allowed_origins: list[str], risk: Risk, hint: str = "") -> None:
        nonce = os.urandom(12)
        ct = AESGCM(_load_key()).encrypt(nonce, value.encode("utf-8"), label.encode("utf-8"))
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO vault VALUES (?,?,?,?,?)",
                      (label, nonce + ct, json.dumps(allowed_origins), Risk(risk).value, hint))

    # ------------------------------------------------------------ read side
    def get_row(self, label: str) -> Optional[VaultRow]:
        with self._conn() as c:
            r = c.execute("SELECT label, encrypted_value, allowed_origins, risk, hint FROM vault WHERE label=?",
                          (label,)).fetchone()
        if r is None:
            return None
        return VaultRow(label=r[0], encrypted_value=bytes(r[1]), allowed_origins=json.loads(r[2]),
                        risk=Risk(r[3]), hint=r[4])

    def _decrypt(self, row: VaultRow) -> str:
        blob = row.encrypted_value
        return AESGCM(_load_key()).decrypt(blob[:12], blob[12:], row.label.encode("utf-8")).decode("utf-8")

    # ------------------------------------------------------------ fill
    def _abort(self, req: CredentialRequest, reason: str) -> bool:
        self.audit.write(req.session_id, "fill_aborted", req.label, "aborted", reason, req.origin,
                         extra={"request_id": req.request_id})
        return False

    def fill(self, page: Any, req: CredentialRequest) -> bool:
        value = ""
        try:
            row = self.get_row(req.label)
            if row is None:
                return self._abort(req, "no_such_credential")

            live = origin_of(page.url)
            allowed = [origin_of(o) for o in row.allowed_origins]
            if not live or live != origin_of(req.origin):
                return self._abort(req, "page_origin_mismatch")
            if live not in allowed:
                return self._abort(req, "origin_not_allowed")

            loc = page.locator(req.field.selector)
            if loc.count() != 1:
                return self._abort(req, "selector_not_found")
            f = req.field
            attrs = {
                "type": _norm_type(loc.get_attribute("type") or ""),
                "autocomplete": (loc.get_attribute("autocomplete") or "").strip().lower(),
                "name": loc.get_attribute("name") or "",
                "id": loc.get_attribute("id") or "",
            }
            want = {
                "type": _norm_type(f.input_type),
                "autocomplete": (f.autocomplete or "").strip().lower(),
                "name": f.name or "",
                "id": f.element_id or "",
            }
            if attrs != want:
                return self._abort(req, "field_changed")

            value = self._decrypt(row)
            if f.needs_keystrokes:
                page.type(f.selector, value)
            else:
                page.fill(f.selector, value)
            self.audit.write(req.session_id, "fill", req.label, "filled", "", live,
                             vhash=value_hash(value), extra={"request_id": req.request_id})
            return True
        except Exception as e:  # never echo exception text: it could carry page/DB content
            return self._abort(req, f"error:{type(e).__name__}")
        finally:
            value = ""
