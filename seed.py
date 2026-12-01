"""Load the CONTRACT section 9 fake test data. Run: python -m vault.seed"""
from __future__ import annotations

import sys

from shared.types import Risk

DEMO_ORIGIN = "http://localhost:8000"

# CONTRACT section 9: Verhoeff-valid test value (0125 is the invalid negative).
AADHAAR_VALUE = "2345 6789 0124"
AADHAAR_HINT = "ending " + AADHAAR_VALUE[-4:]

# label, value, risk, hint -- all FAKE test data from CONTRACT section 9
_DATA = [
    ("CARD", "4111 1111 1111 1111", Risk.HIGH, "ending 1111"),
    ("AADHAAR", AADHAAR_VALUE, Risk.HIGH, AADHAAR_HINT),
    ("PAN", "ABCPE1234F", Risk.LOW, ""),
    ("PHONE", "9876543210", Risk.LOW, "ending 3210"),
    ("EMAIL", "test.user@example.com", Risk.LOW, ""),
    ("NAME", "Ravi Kumar", Risk.LOW, ""),
]
# CONTRACT section 10: CARD/EMAIL/PHONE/NAME -> localhost:8000 only. AADHAAR/PAN get no
# origin: nothing in the demo is allowed to receive them.
_ORIGINS = {"CARD", "EMAIL", "PHONE", "NAME"}


def seed(vault, origin: str = DEMO_ORIGIN) -> None:
    for label, value, risk, hint in _DATA:
        vault.put(label, value, [origin] if label in _ORIGINS else [], risk, hint)


def main() -> None:
    from dotenv import load_dotenv
    from . import create_vault
    load_dotenv()
    seed(create_vault())
    print(f"seeded {len(_DATA)} credentials", file=sys.stderr)


if __name__ == "__main__":
    main()
