"""Aadhaar test values (CONTRACT section 9): 0124 is valid, 0125 and 0126 are invalid negatives."""
AADHAAR_VALID = "2345 6789 0124"          # Verhoeff-valid
AADHAAR_INVALID = ["2345 6789 0125", "2345 6789 0126"]
AADHAAR_DIGITS = AADHAAR_VALID.replace(" ", "")
AADHAAR_HYPHEN = AADHAAR_VALID.replace(" ", "-")
