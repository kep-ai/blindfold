import json

from shared.types import CredentialRequest, FieldInfo, Risk

from .conftest import SECRETS


def card_req(site, **fld):
    f = dict(selector="#card", input_type="text", autocomplete="cc-number", name="cardnumber", element_id="card")
    f.update(fld)
    return CredentialRequest("r1", "s1", "CARD", site, FieldInfo(**f))


def test_get_row_no_decrypt(vault, site):
    row = vault.get_row("CARD")
    assert row.risk == Risk.HIGH and row.hint == "ending 1111"
    assert row.allowed_origins == [site]
    assert SECRETS["CARD"].encode() not in row.encrypted_value
    assert vault.get_row("AADHAAR").risk == Risk.HIGH
    assert vault.get_row("EMAIL").risk == Risk.LOW
    assert vault.get_row("NOPE") is None


def test_db_has_no_plaintext(vault, tmp_path):
    raw = open(tmp_path / "v.db", "rb").read()
    for v in SECRETS.values():
        assert v.encode() not in raw


def test_fill_ok(vault, page, site):
    assert vault.fill(page, card_req(site)) is True
    assert page.input_value("#card") == SECRETS["CARD"]


def test_fill_keystrokes(vault, page, site):
    assert vault.fill(page, card_req(site, needs_keystrokes=True)) is True
    assert page.input_value("#card") == SECRETS["CARD"]


def test_fill_wrong_page_origin(vault, page, site):
    other = site.replace("127.0.0.1", "localhost")
    page.goto(other + "/form.html")
    assert vault.fill(page, card_req(site)) is False
    assert page.input_value("#card") == ""


def test_fill_req_origin_not_allowed(vault, page, site):
    assert vault.fill(page, card_req("http://evil.example")) is False
    assert page.input_value("#card") == ""


def test_fill_selector_missing(vault, page, site):
    assert vault.fill(page, card_req(site, selector="#nope")) is False


def test_fill_attributes_changed(vault, page, site):
    page.evaluate("document.querySelector('#card').setAttribute('autocomplete','off')")
    assert vault.fill(page, card_req(site)) is False
    assert page.input_value("#card") == ""
    page.evaluate("document.querySelector('#card').setAttribute('autocomplete','cc-number');"
                  "document.querySelector('#card').name='x'")
    assert vault.fill(page, card_req(site)) is False


def test_fill_unknown_label(vault, page, site):
    r = card_req(site)
    r.label = "NOPE"
    assert vault.fill(page, r) is False


def test_audit_no_secrets(vault, page, site, audit_path):
    vault.fill(page, card_req(site))
    vault.fill(page, card_req(site, selector="#nope"))
    text = open(audit_path).read()
    events = [json.loads(line) for line in text.splitlines()]
    kinds = [e["event"] for e in events]
    assert "fill" in kinds and "fill_aborted" in kinds
    fill = next(e for e in events if e["event"] == "fill")
    assert len(fill["value_hash"]) == 16
    for v in SECRETS.values():
        assert v not in text and v.replace(" ", "") not in text
