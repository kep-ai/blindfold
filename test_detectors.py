import pytest

from redactor import detect_text
from redactor.tests.constants import AADHAAR_DIGITS, AADHAAR_INVALID, AADHAAR_VALID
from redactor.detectors import luhn_valid, shannon_entropy, verhoeff_valid


def types(text):
    return {(e, v) for e, v in detect_text(text)}


def ents(text):
    return [e for e, _ in detect_text(text)]


# ------------------------------------------------------------- checksums
def test_verhoeff():
    assert verhoeff_valid(AADHAAR_DIGITS)
    assert not any(verhoeff_valid(x.replace(" ", "")) for x in AADHAAR_INVALID)


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_entropy():
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy("abcdefghijklmnopqrstuvwx") > 4.0


# ------------------------------------------------------------- aadhaar
@pytest.mark.parametrize("s", [AADHAAR_VALID, AADHAAR_VALID.replace(" ", "-"), AADHAAR_DIGITS])
def test_aadhaar_valid(s):
    assert ("AADHAAR", s) in types(f"my id is {s} ok")


@pytest.mark.parametrize("s", AADHAAR_INVALID)
def test_aadhaar_bad_checksum(s):
    assert "AADHAAR" not in ents(f"id {s}")


def test_aadhaar_first_digit():
    # 0/1 start is never Aadhaar even if checksum passes
    assert "AADHAAR" not in ents("id 1234 5678 9012")


def test_aadhaar_masked():
    assert ("AADHAAR", "XXXX XXXX 1234") in types("Aadhaar XXXX XXXX 1234 linked")


# ------------------------------------------------------------- card
@pytest.mark.parametrize("s", ["4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111"])
def test_card_valid(s):
    assert ("CARD", s) in types(f"card {s} exp")


def test_card_bad_luhn():
    assert "CARD" not in ents("card 4111 1111 1111 1112")


def test_card_next_to_phone():
    found = types("call 9876543210 4111 1111 1111 1111")
    assert ("CARD", "4111 1111 1111 1111") in found
    assert ("PHONE", "9876543210") in found


# ------------------------------------------------------------- others
def test_pan():
    assert ("PAN", "ABCPE1234F") in types("PAN: ABCPE1234F.")
    assert "PAN" not in ents("ABCDE1234F")  # 4th char D is not a valid holder type


def test_phone():
    assert ("PHONE", "9876543210") in types("tel 9876543210")
    assert ("PHONE", "+91 9876543210") in types("tel +91 9876543210")
    assert "PHONE" not in ents("tel 5876543210")  # must start 6-9
    assert "PHONE" not in ents("order 98765432101")  # 11 digits


def test_email():
    assert ("EMAIL", "test.user@example.com") in types("mail test.user@example.com now")


def test_upi_not_email():
    found = types("pay ravi.k@okaxis please")
    assert ("UPI", "ravi.k@okaxis") in found
    assert "UPI" not in ents("mail test.user@example.com")


def test_ifsc():
    assert ("IFSC", "HDFC0001234") in types("IFSC HDFC0001234")
    assert "IFSC" not in ents("HDFC1001234")


@pytest.mark.parametrize(
    "key",
    [
        "sk-abcdEFGH12345678",
        "AKIAABCDEFGHIJKLMNOP",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "xoxb-1234567890-abcdefgh",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcDEF123_-xyz",
        "aB3dE5gH7jK9mN1pQ3sT5vW7yZ",  # entropy path
    ],
)
def test_api_key(key):
    assert ("API_KEY", key) in types(f"token {key} end")


def test_plain_words_not_api_key():
    assert ents("The quick brown fox jumps over the lazy dog, checkout page") == []


def test_labelled_name():
    assert ("NAME", "Ravi Kumar") in types("Name: Ravi Kumar")
    assert ("NAME", "Ravi Kumar") in types("Welcome, Ravi Kumar!")
    assert "NAME" not in ents("Welcome Back")


def test_clean_text():
    assert detect_text("Pay Rs 1,240 for 2 tickets to Goa") == []


@pytest.mark.parametrize("digits,ok", [
    ("2363", True), ("2364", False),
    ("234567890124", True), ("234567890125", False), ("234567890126", False),
])
def test_verhoeff_explicit(digits, ok):
    assert verhoeff_valid(digits) is ok


@pytest.mark.parametrize("s", [
    "+91 7789813131", "+91-7789813131", "+917789813131", "0091 7789813131",
    "0091-9876543210", "+91 98765 43210", "+91 3389622939",
])
def test_country_code_numbers_are_phone_only(s):
    assert detect_text(f"Call me at {s}") == [("PHONE", s)]
    assert detect_text(s) == [("PHONE", s)]


def test_aadhaar_starting_with_9_without_prefix():
    for s in ["9123 4567 8905", "912345678905"]:
        assert detect_text(s) == [("AADHAAR", s)]
    assert detect_text("Aadhaar: 9123 4567 8905") == [("AADHAAR", "9123 4567 8905")]
    assert detect_text("9123 4567 8901") == []
