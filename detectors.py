"""Text detectors for PII / credentials (CONTRACT section 4). Pure functions, no I/O."""
from __future__ import annotations

import importlib.util
import math
import re
from collections import Counter
from dataclasses import dataclass

# ------------------------------------------------------------------ checksums

_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


# ------------------------------------------------------------------ patterns

_EMAIL = re.compile(r"(?<![\w.%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}(?![\w])")
_UPI = re.compile(r"(?<![\w.\-@])[\w.\-]{2,}@[a-z]{3,}\b(?!\.[A-Za-z])")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z](?![A-Za-z0-9])")
_IFSC = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])")
_PHONE = re.compile(r"(?<!\d)(?:(?:\+|00)91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
# A +91 / 0091 prefix always means phone, even if the digits are not a valid mobile (errs safe).
_PHONE_PREFIXED = re.compile(r"(?<!\d)(?:\+|00)91[\s-]?\d{5}[\s-]?\d{5}(?!\d)")
_AADHAAR_MASKED = re.compile(r"(?<![\w])(?:[Xx*]{4}[\s-]?){2}\d{4}(?!\d)")
_DIGIT_RUN = re.compile(r"(?<!\d)\d+(?:[ \-]\d+)*(?!\d)")
_API_PREFIXED = [
    re.compile(r"(?<![\w-])sk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?<![\w])AKIA[0-9A-Z]{16}(?![\w])"),
    re.compile(r"(?<![\w])ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"(?<![\w])xox[a-z]?-[A-Za-z0-9\-]{8,}"),
    re.compile(r"(?<![\w])eyJ[\w\-]+\.[\w\-]+\.[\w\-]+"),
]
_ENTROPY_TOKEN = re.compile(r"(?<![A-Za-z0-9_\-+=])[A-Za-z0-9_\-+=]{24,}(?![A-Za-z0-9_\-+=])")

_NAME_WORD = r"[A-Z][a-z]{1,20}"
_NAME_BODY = rf"({_NAME_WORD}(?:[ \t]+{_NAME_WORD}){{1,2}})"
_NAME_LABELLED = re.compile(
    r"(?:(?i:\b(?:full\s+name|cardholder(?:\s+name)?|name\s+on\s+card|passenger(?:\s+name)?|"
    r"traveller(?:\s+name)?|customer(?:\s+name)?|name)\b)[ \t]*[:\-][ \t]*"
    r"|(?i:\b(?:hello|hi|dear|welcome)\b),?\s+(?:(?i:mr|mrs|ms)\.?\s+)?"
    r"|\b(?:Mr|Mrs|Ms)\.?[ \t]+)" + _NAME_BODY
)
_NAME_STOP = {
    "back", "to", "again", "home", "now", "here", "there", "user", "guest", "page", "form",
    "details", "name", "card", "number", "email", "phone", "pay", "payment", "checkout",
    "booking", "ticket", "tickets", "continue", "submit", "login", "account",
}

# priority: lower wins when spans overlap
_PRIORITY = {
    "API_KEY": 0, "EMAIL": 1, "CARD": 2, "AADHAAR": 3, "PAN": 4,
    "IFSC": 5, "PHONE": 6, "UPI": 7, "NAME": 8, "LOCATION": 8,
}
_ENTROPY_PRIORITY = 9


@dataclass(frozen=True)
class Match:
    entity: str
    start: int
    end: int
    value: str


def _digit_matches(text: str) -> list[Match]:
    out: list[Match] = []
    for run in _DIGIT_RUN.finditer(text):
        toks = [(run.start() + m.start(), run.start() + m.end()) for m in re.finditer(r"\d+", run.group())]
        n = len(toks)
        for i in range(n):
            digits = ""
            for j in range(i, min(n, i + 6)):
                digits += text[toks[j][0]:toks[j][1]]
                if len(digits) > 19:
                    break
                start, end = toks[i][0], toks[j][1]
                if 13 <= len(digits) <= 19 and luhn_valid(digits):
                    out.append(Match("CARD", start, end, text[start:end]))
                elif len(digits) == 12 and digits[0] in "23456789" and verhoeff_valid(digits):
                    out.append(Match("AADHAAR", start, end, text[start:end]))
    return out


_ner = None
_ner_tried = False


def _spacy_matches(text: str) -> list[Match]:
    """Optional NAME/LOCATION via spaCy en_core_web_sm; silently off if the model is absent."""
    global _ner, _ner_tried
    if not _ner_tried:
        _ner_tried = True
        if importlib.util.find_spec("en_core_web_sm") is not None:
            try:
                import spacy

                _ner = spacy.load("en_core_web_sm", disable=["tagger", "parser", "lemmatizer"])
            except Exception:
                _ner = None
    if _ner is None or not text.strip():
        return []
    out = []
    for ent in _ner(text).ents:
        if ent.label_ == "PERSON":
            out.append(Match("NAME", ent.start_char, ent.end_char, ent.text))
        elif ent.label_ in ("GPE", "LOC"):
            out.append(Match("LOCATION", ent.start_char, ent.end_char, ent.text))
    return out


def ner_available() -> bool:
    _spacy_matches("x")
    return _ner is not None


def find_all(text: str, use_ner: bool = True) -> list[Match]:
    """All non-overlapping detections in `text`, in text order."""
    if not text:
        return []
    cands: list[tuple[int, Match]] = []

    def add(entity: str, m: re.Match, prio: int | None = None, group: int = 0) -> None:
        cands.append((_PRIORITY[entity] if prio is None else prio,
                      Match(entity, m.start(group), m.end(group), m.group(group))))

    for rx in _API_PREFIXED:
        for m in rx.finditer(text):
            add("API_KEY", m)
    for m in _PHONE_PREFIXED.finditer(text):
        add("PHONE", m, prio=0)
    for m in _EMAIL.finditer(text):
        add("EMAIL", m)
    for mt in _digit_matches(text):
        cands.append((_PRIORITY[mt.entity], mt))
    for m in _AADHAAR_MASKED.finditer(text):
        add("AADHAAR", m)
    for m in _PAN.finditer(text):
        add("PAN", m)
    for m in _IFSC.finditer(text):
        add("IFSC", m)
    for m in _PHONE.finditer(text):
        add("PHONE", m)
    for m in _UPI.finditer(text):
        add("UPI", m)
    for m in _NAME_LABELLED.finditer(text):
        words = {w.lower() for w in m.group(1).split()}
        if not words & _NAME_STOP:
            add("NAME", m, group=1)
    if use_ner:
        for mt in _spacy_matches(text):
            cands.append((_PRIORITY[mt.entity], mt))
    for m in _ENTROPY_TOKEN.finditer(text):
        tok = m.group(0)
        if shannon_entropy(tok) > 4.0 and not tok.isdigit():
            add("API_KEY", m, prio=_ENTROPY_PRIORITY)

    cands.sort(key=lambda c: (c[0], -(c[1].end - c[1].start), c[1].start))
    taken: list[Match] = []
    for _, mt in cands:
        if all(mt.end <= t.start or mt.start >= t.end for t in taken):
            taken.append(mt)
    taken.sort(key=lambda t: t.start)
    return taken


def detect_text(text: str) -> list[tuple[str, str]]:
    """Public helper for eval: [(entity_type, matched_value)] in text order."""
    return [(m.entity, m.value) for m in find_all(text)]
