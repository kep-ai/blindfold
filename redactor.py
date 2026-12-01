"""The redactor: masks PII in screenshot, page text and DOM/accessibility tree (CONTRACT 3-4).

Placeholder maps live only in memory inside `_Session`; nothing here ever writes a raw value
anywhere. The audit log gets hashes only.
"""
from __future__ import annotations

import dataclasses
import re
import time
from typing import Any, Optional

import cv2
import numpy as np

from redactor import faces as faces_mod
from redactor.audit import AuditLog, get_salt, value_hash
from redactor.detectors import find_all
from shared.types import (
    AuditEvent, BBox, DomElement, Finding, Observation, RedactedObservation, placeholder,
)

# Entities by field attributes (autocomplete token / input type) when the field has a value.
_AUTOCOMPLETE_ENTITY = {
    "cc-number": "CARD", "cc-csc": "PASSWORD", "cc-name": "NAME", "name": "NAME",
    "given-name": "NAME", "family-name": "NAME", "additional-name": "NAME",
    "email": "EMAIL", "tel": "PHONE", "tel-national": "PHONE",
    "current-password": "PASSWORD", "new-password": "PASSWORD", "one-time-code": "PASSWORD",
}
_TYPE_ENTITY = {"password": "PASSWORD", "email": "EMAIL", "tel": "PHONE"}
_PASSWORDISH = re.compile(r"password|passcode|\bpin\b|cvv|cvc|\botp\b", re.I)
_DIGIT_ENTITIES = {"AADHAAR", "CARD", "PHONE"}
_MIN_SWEEP_LEN = 4


def _canon(entity: str, value: str) -> str:
    if entity in _DIGIT_ENTITIES:
        digits = re.sub(r"\D", "", value)
        return digits[-10:] if entity == "PHONE" else (digits or value.lower())
    if entity in ("EMAIL", "UPI"):
        return value.strip().lower()
    if entity in ("PAN", "IFSC"):
        return value.strip().upper()
    if entity in ("NAME", "LOCATION"):
        return " ".join(value.lower().split())
    return value


class _Session:
    """Per-session_id placeholder map. In memory only."""

    def __init__(self) -> None:
        self.ids: dict[tuple[str, str], int] = {}
        self.counters: dict[str, int] = {}
        self.sweep: dict[str, tuple[str, str]] = {}  # lowercased raw -> (entity, placeholder)
        self._rx: Optional[re.Pattern] = None

    def placeholder(self, entity: str, value: str) -> str:
        key = (entity, _canon(entity, value))
        n = self.ids.get(key)
        if n is None:
            n = self.counters.get(entity, 0) + 1
            self.counters[entity] = n
            self.ids[key] = n
        return placeholder(entity, n)  # type: ignore[arg-type]

    def learn(self, entity: str, value: str, ph: str) -> None:
        raws = {value.strip()}
        if entity in _DIGIT_ENTITIES:
            raws.add(re.sub(r"\D", "", value))
        if entity == "NAME":
            raws.update(w for w in value.split() if len(w) >= _MIN_SWEEP_LEN)
        for r in raws:
            if len(r) >= _MIN_SWEEP_LEN and r.lower() not in self.sweep:
                self.sweep[r.lower()] = (entity, ph)
                self._rx = None

    def sweep_regex(self) -> Optional[re.Pattern]:
        if not self.sweep:
            return None
        if self._rx is None:
            alts = sorted(self.sweep, key=len, reverse=True)
            self._rx = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(a) for a in alts) + r")(?!\w)", re.I)
        return self._rx


class Redactor:
    def __init__(
        self,
        audit_log_path: str = "logs/audit.jsonl",
        *,
        face_detector=None,
        enable_faces: bool = True,
        use_ner: bool = True,
        audit_salt: Optional[str] = None,
    ) -> None:
        self._audit = AuditLog(audit_log_path)
        self._salt = audit_salt if audit_salt is not None else get_salt()
        self._sessions: dict[str, _Session] = {}
        self._face_detector = face_detector
        self._enable_faces = enable_faces
        self._use_ner = use_ner
        if enable_faces and face_detector is None:
            self._face_detector = faces_mod.default_detector()  # init cost paid here, once
        self._warm_up()

    def _warm_up(self) -> None:
        """Pay first-call costs (regex compile, png codec, detector) now, not on the first redact()."""
        real_audit, self._audit = self._audit, AuditLog.null()
        try:
            img = np.full((900, 1280, 3), 255, np.uint8)
            data = cv2.imencode(".png", img)[1].tobytes()
            dom = [
                DomElement("#w1", "input", value="warm.up@example.com", input_type="email",
                           bbox=BBox(10, 10, 200, 20)),
                DomElement("#w2", "img", text="warm", bbox=BBox(300, 10, 160, 160)),
                DomElement("#w3", "input", value="x", input_type="password", bbox=BBox(10, 40, 200, 20)),
            ]
            self.redact(Observation(
                "__warmup__", "http://warmup/", "http://warmup", data,
                "Name: Warm Up 4111 1111 1111 1111 ABCPE1234F 9876543210", dom,
                {"role": "x", "children": [{"name": "Password", "value": "pw"}]}))
        finally:
            self._audit = real_audit
            self._sessions.pop("__warmup__", None)

    # ------------------------------------------------------------ public
    def redact(self, obs: Observation) -> RedactedObservation:
        t0 = time.perf_counter()
        sess = self._sessions.setdefault(obs.session_id, _Session())
        findings: list[Finding] = []
        regions: list[BBox] = []
        img_boxes = [e.bbox for e in obs.dom if e.tag.lower() == "img" and e.bbox is not None]

        # 1. DOM first: field values teach the session which strings are secret.
        dom = [self._mask_element(sess, el, findings, regions) for el in obs.dom]
        # 2. text, url and accessibility tree (swept for everything learned so far).
        page_text = self._mask_text(sess, obs.page_text, "text", findings)
        url = self._mask_text(sess, obs.url, "text", findings, record=False)
        tree = self._mask_tree(sess, obs.accessibility_tree, findings)
        # 3. pixels
        shot = self._mask_screenshot(obs.screenshot_png, regions, findings, sess, img_boxes)

        findings = self._dedupe(findings)
        self._write_audit(obs, findings)
        return RedactedObservation(
            session_id=obs.session_id, url=url, screenshot_png=shot, page_text=page_text,
            dom=dom, accessibility_tree=tree, findings=findings,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    # ------------------------------------------------------------ findings
    def _add(self, sess: _Session, findings: list[Finding], entity: str, value: str, source: str,
             selector: Optional[str] = None, bbox: Optional[BBox] = None, learn: bool = True) -> str:
        ph = sess.placeholder(entity, value)
        if learn:
            sess.learn(entity, value, ph)
        findings.append(Finding(
            entity=entity, placeholder=ph, source=source,  # type: ignore[arg-type]
            value_hash=value_hash(self._salt, value), selector=selector, bbox=bbox,
        ))
        return ph

    @staticmethod
    def _dedupe(findings: list[Finding]) -> list[Finding]:
        seen, out = set(), []
        for f in findings:
            k = (f.entity, f.value_hash, f.source, f.selector)
            if k not in seen:
                seen.add(k)
                out.append(f)
        return out

    def _write_audit(self, obs: Observation, findings: list[Finding]) -> None:
        now = time.time()
        self._audit.write([
            AuditEvent(
                ts=now, session_id=obs.session_id, event="redaction", label_or_entity=f.entity,
                outcome="masked", origin=obs.origin, value_hash=f.value_hash,
                extra={"source": f.source, "placeholder": f.placeholder, "selector": f.selector},
            )
            for f in findings
        ])

    # ------------------------------------------------------------ text
    def _mask_text(self, sess: _Session, text: str, source: str, findings: list[Finding],
                   selector: Optional[str] = None, bbox: Optional[BBox] = None, record: bool = True) -> str:
        if not text:
            return text
        sink = findings if record else []
        out, last = [], 0
        for m in find_all(text, use_ner=self._use_ner):
            out.append(text[last:m.start])
            out.append(self._add(sess, sink, m.entity, m.value, source, selector, bbox))
            last = m.end
        out.append(text[last:])
        masked = "".join(out)
        rx = sess.sweep_regex()
        if rx is not None:
            def sub(m: re.Match) -> str:
                entity, ph = sess.sweep[m.group(0).lower()]
                sink.append(Finding(entity=entity, placeholder=ph, source=source,  # type: ignore[arg-type]
                                    value_hash=value_hash(self._salt, m.group(0)), selector=selector, bbox=bbox))
                return ph
            masked = rx.sub(sub, masked)
        return masked

    # ------------------------------------------------------------ DOM
    @staticmethod
    def _field_entity(el: DomElement) -> Optional[str]:
        if el.input_type.lower() == "password":
            return "PASSWORD"
        for token in el.autocomplete.lower().split():
            if token in _AUTOCOMPLETE_ENTITY:
                return _AUTOCOMPLETE_ENTITY[token]
        if el.tag.lower() == "input":
            return _TYPE_ENTITY.get(el.input_type.lower())
        return None

    def _mask_element(self, sess: _Session, el: DomElement, findings: list[Finding],
                      regions: list[BBox]) -> DomElement:
        new = dataclasses.replace(el)
        before = len(findings)
        entity = self._field_entity(el)
        if entity == "PASSWORD" and el.input_type.lower() == "password":
            # Always masked, whatever the value (empty box too).
            ph = self._add(sess, findings, "PASSWORD", el.value or f"<pw:{el.selector}>", "dom",
                           el.selector, el.bbox, learn=bool(el.value))
            if el.value:
                new.value = ph
        elif entity and el.value.strip():
            new.value = self._add(sess, findings, entity, el.value.strip(), "dom", el.selector, el.bbox)
        elif el.value:
            new.value = self._mask_text(sess, el.value, "dom", findings, el.selector, el.bbox)
        new.text = self._mask_text(sess, el.text, "dom", findings, el.selector, el.bbox)
        if len(findings) > before and el.bbox is not None:
            regions.append(el.bbox)
        return new

    # ------------------------------------------------------------ accessibility tree
    def _mask_tree(self, sess: _Session, node: Any, findings: list[Finding]) -> Any:
        if isinstance(node, str):
            return self._mask_text(sess, node, "dom", findings)
        if isinstance(node, list):
            return [self._mask_tree(sess, n, findings) for n in node]
        if isinstance(node, dict):
            pwd = any(isinstance(node.get(k), str) and _PASSWORDISH.search(node[k])
                      for k in ("name", "label", "description", "placeholder"))
            out = {}
            for k, v in node.items():
                if k == "value" and pwd and isinstance(v, str) and v:
                    out[k] = self._add(sess, findings, "PASSWORD", v, "dom")
                else:
                    out[k] = self._mask_tree(sess, v, findings)
            return out
        return node

    # ------------------------------------------------------------ pixels
    def _mask_screenshot(self, png: bytes, regions: list[BBox], findings: list[Finding],
                         sess: _Session, img_boxes: Optional[list] = None) -> bytes:
        if not png:
            return png
        img = cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            return b""  # undecodable: fail closed, never pass raw pixels through
        H, W = img.shape[:2]
        changed = False
        faces: list = []
        if self._enable_faces and self._face_detector is not None:
            faces = list(self._face_detector(img))
            if img_boxes:
                faces = faces_mod.merge_boxes(
                    faces + faces_mod.detect_in_images(img, self._face_detector, img_boxes))
            if faces:
                faces_mod.blur_boxes(img, faces)
                changed = True
        for i, (x, y, w, h) in enumerate(faces, 1):
            findings.append(Finding(
                entity="FACE", placeholder=placeholder("FACE", i), source="image",
                value_hash=value_hash(self._salt, f"face:{x},{y},{w},{h}"),
                bbox=BBox(float(x), float(y), float(w), float(h)),
            ))
        for b in regions:
            x0, y0 = max(0, int(b.x) - 2), max(0, int(b.y) - 2)
            x1, y1 = min(W, int(b.x + b.w) + 3), min(H, int(b.y + b.h) + 3)
            if x1 > x0 and y1 > y0:
                img[y0:y1, x0:x1] = 0
                changed = True
        if not changed:
            return png
        ok, buf = cv2.imencode(".png", img, [cv2.IMWRITE_PNG_COMPRESSION, 1])
        return buf.tobytes() if ok else b""


def create_redactor(audit_log_path: str = "logs/audit.jsonl", **kwargs) -> Redactor:
    return Redactor(audit_log_path, **kwargs)
