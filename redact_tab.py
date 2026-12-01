"""Logic for the 'Redact before you paste' tab (kept free of Streamlit so it is testable)."""
from __future__ import annotations

from collections import OrderedDict
from typing import Callable, Iterable

Detector = Callable[[str], Iterable[tuple[str, str]]]


def mask_text(text: str, detect: Detector) -> tuple[str, list[dict]]:
    """Replace each detected value with a stable [TYPE_N] placeholder.

    Returns (masked_text, findings). Findings carry the type and placeholder only, never the value.
    """
    numbers: dict[str, "OrderedDict[str, int]"] = {}
    found: list[tuple[str, str]] = []
    for entity, value in detect(text):
        if not value or (entity, value) in found:
            continue
        found.append((entity, value))
        numbers.setdefault(entity, OrderedDict())
        if value not in numbers[entity]:
            numbers[entity][value] = len(numbers[entity]) + 1
    masked = text
    # longest values first so a value that contains another is replaced whole
    for entity, value in sorted(found, key=lambda ev: -len(ev[1])):
        masked = masked.replace(value, f"[{entity}_{numbers[entity][value]}]")
    findings = [{"entity": e, "placeholder": f"[{e}_{numbers[e][v]}]"} for e, v in found]
    return masked, findings
