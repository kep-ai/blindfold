import json
import re
import statistics

import cv2
import numpy as np
import pytest

from redactor import create_redactor
from redactor.tests.constants import AADHAAR_DIGITS
from shared.types import BBox, DomElement, Observation

SECRETS = {
    "CARD": "4111111111111111",
    "AADHAAR": AADHAAR_DIGITS,
    "PAN": "abcpe1234f",
    "PHONE": "9876543210",
    "EMAIL": "test.user@example.com",
    "NAME": "ravikumar",
    "PASSWORD": "s3cret!pass",
}


def leaks(blob: str) -> list[str]:
    """Secret labels still present in blob, ignoring case, spaces, hyphens and +91."""
    flat = re.sub(r"[\s\-]", "", blob).lower()
    return [k for k, v in SECRETS.items() if v in flat]


def blob_of(red) -> str:
    return json.dumps(
        {"t": red.page_text, "u": red.url, "d": [vars(e) | {"bbox": None} for e in red.dom],
         "a": red.accessibility_tree}, ensure_ascii=False)


def png(w=400, h=300, color=(255, 255, 255)):
    img = np.full((h, w, 3), color, np.uint8)
    return img, cv2.imencode(".png", img)[1].tobytes()


def make_obs(dom=None, text="", session="s1", shot=None, tree=None, url="http://localhost:8000/x"):
    return Observation(
        session_id=session, url=url, origin="http://localhost:8000",
        screenshot_png=shot if shot is not None else png()[1], page_text=text,
        dom=dom or [], accessibility_tree=tree or {},
    )


def make_redactor(audit_path, **kw):
    kw.setdefault("enable_faces", False)
    return create_redactor(audit_path, **kw)


# --------------------------------------------------------------- text
def test_text_masked_with_stable_placeholders(audit_path):
    r = make_redactor(audit_path)
    t = "PAN ABCPE1234F mail test.user@example.com card 4111 1111 1111 1111 again 4111-1111-1111-1111"
    a = r.redact(make_obs(text=t))
    assert a.page_text == "PAN [PAN_1] mail [EMAIL_1] card [CARD_1] again [CARD_1]"
    b = r.redact(make_obs(text="x test.user@example.com ABCPE1234F other tel 9123456780"))
    assert b.page_text == "x [EMAIL_1] [PAN_1] other tel [PHONE_1]"  # stable across observations
    c = r.redact(make_obs(text="ABCPE1234F", session="other"))
    assert c.page_text == "[PAN_1]"
    d = r.redact(make_obs(text="a@example.com c@example.org", session="other"))
    assert d.page_text == "[EMAIL_1] [EMAIL_2]"


def test_negatives_not_masked(audit_path):
    r = make_redactor(audit_path)
    out = r.redact(make_obs(text="a 2345 6789 0125 2345 6789 0126 b 4111 1111 1111 1112")).page_text
    assert "[AADHAAR" not in out and "[CARD" not in out


# --------------------------------------------------------------- dom
def test_dom_values_and_password(audit_path):
    r = make_redactor(audit_path)
    dom = [
        DomElement("#pw", "input", value="hunter22", input_type="password", bbox=BBox(10, 10, 100, 20)),
        DomElement("#pw2", "input", value="", input_type="password", bbox=BBox(10, 40, 100, 20)),
        DomElement("#c", "input", value="4111 1111 1111 1112", autocomplete="cc-number"),
        DomElement("#n", "input", value="Ravi Kumar", autocomplete="name"),
        DomElement("#t", "div", text="Hi Ravi Kumar, mail test.user@example.com"),
        DomElement("#ok", "button", text="Pay 1,240"),
    ]
    out = r.redact(make_obs(dom=dom, text="you typed hunter22 for Ravi Kumar"))
    by = {e.selector: e for e in out.dom}
    assert by["#pw"].value == "[PASSWORD_1]"
    assert by["#pw2"].value == ""
    assert by["#c"].value == "[CARD_1]"  # field attributes mask even invalid-checksum card input
    assert by["#n"].value == "[NAME_1]"
    assert by["#t"].text == "Hi [NAME_1], mail [EMAIL_1]"
    assert by["#ok"].text == "Pay 1,240"
    assert out.page_text == "you typed [PASSWORD_1] for [NAME_1]"
    kinds = {f.entity for f in out.findings}
    assert {"PASSWORD", "CARD", "NAME", "EMAIL"} <= kinds
    assert not [f for f in out.findings if f.selector == "#ok"]


def test_input_not_mutated(audit_path):
    r = make_redactor(audit_path)
    el = DomElement("#e", "input", value="test.user@example.com")
    obs = make_obs(dom=[el], text="test.user@example.com")
    r.redact(obs)
    assert el.value == "test.user@example.com" and obs.page_text == "test.user@example.com"


def test_accessibility_tree(audit_path):
    r = make_redactor(audit_path)
    tree = {"role": "WebArea", "children": [
        {"role": "textbox", "name": "Password", "value": "pw-xyz-1234"},
        {"role": "textbox", "name": "Email", "value": "test.user@example.com"},
        {"role": "text", "name": "PAN ABCPE1234F"},
    ]}
    out = r.redact(make_obs(tree=tree)).accessibility_tree
    kids = out["children"]
    assert kids[0]["value"] == "[PASSWORD_1]"
    assert kids[1]["value"] == "[EMAIL_1]"
    assert kids[2]["name"] == "PAN [PAN_1]"
    assert tree["children"][0]["value"] == "pw-xyz-1234"  # input untouched


# --------------------------------------------------------------- screenshot
def test_screenshot_regions_blacked_only_where_needed(audit_path):
    r = make_redactor(audit_path)
    img, data = png(color=(200, 200, 200))
    dom = [
        DomElement("#e", "input", value="test.user@example.com", bbox=BBox(50, 50, 100, 20)),
        DomElement("#ok", "button", text="Pay", bbox=BBox(50, 150, 100, 20)),
    ]
    out = r.redact(make_obs(dom=dom, shot=data))
    red = cv2.imdecode(np.frombuffer(out.screenshot_png, np.uint8), cv2.IMREAD_COLOR)
    assert red[50:70, 50:150].max() == 0
    assert (red[150:170, 50:150] == 200).all()


def test_empty_password_box_still_blacked(audit_path):
    r = make_redactor(audit_path)
    img, data = png(color=(200, 200, 200))
    dom = [DomElement("#pw", "input", input_type="password", bbox=BBox(20, 20, 80, 20))]
    red = cv2.imdecode(np.frombuffer(r.redact(make_obs(dom=dom, shot=data)).screenshot_png, np.uint8), 1)
    assert red[20:40, 20:100].max() == 0


def test_undecodable_screenshot_fails_closed(audit_path):
    r = make_redactor(audit_path)
    assert r.redact(make_obs(shot=b"not a png")).screenshot_png == b""
    assert r.redact(make_obs(shot=b"")).screenshot_png == b""


def test_face_blur_with_injected_detector(audit_path):
    """Synthetic path: a fake detector supplies the box (no real face image/model available)."""
    rng = np.random.default_rng(0)
    img = rng.integers(0, 255, (300, 400, 3), dtype=np.uint8)
    data = cv2.imencode(".png", img)[1].tobytes()
    r = create_redactor(audit_path, face_detector=lambda im: [(100, 80, 64, 64)])
    out = r.redact(make_obs(shot=data))
    red = cv2.imdecode(np.frombuffer(out.screenshot_png, np.uint8), cv2.IMREAD_COLOR)
    assert red[90:130, 110:150].std() < img[90:130, 110:150].std() / 4  # blurred
    assert (red[:50] == img[:50]).all()  # elsewhere untouched
    faces = [f for f in out.findings if f.entity == "FACE"]
    assert len(faces) == 1 and faces[0].placeholder == "[FACE_1]" and faces[0].source == "image"


def test_real_face_detector_loads_and_runs_on_blank(audit_path):
    r = create_redactor(audit_path)  # real backend (mediapipe model if present, else opencv-haar)
    out = r.redact(make_obs())
    assert not [f for f in out.findings if f.entity == "FACE"]


# --------------------------------------------------------------- audit
def test_audit_log_has_hashes_never_values(audit_path):
    r = make_redactor(audit_path)
    dom = [DomElement("#p", "input", value="hunter22", input_type="password")]
    r.redact(make_obs(dom=dom, text="ABCPE1234F test.user@example.com 4111 1111 1111 1111 9876543210"))
    raw = open(audit_path, encoding="utf-8").read()
    for v in ["ABCPE1234F", "test.user@example.com", "4111", "9876543210", "hunter22"]:
        assert v not in raw
    events = [json.loads(line) for line in raw.splitlines()]
    assert events and all(e["event"] == "redaction" for e in events)
    assert all(re.fullmatch(r"[0-9a-f]{16}", e["value_hash"]) for e in events)
    import hashlib
    assert hashlib.sha256(b"test-salt-not-realABCPE1234F").hexdigest()[:16] in {e["value_hash"] for e in events}


def test_default_audit_path_arg():
    import inspect
    from redactor import create_redactor as c
    assert inspect.signature(c).parameters["audit_log_path"].default == "logs/audit.jsonl"


def test_plus91_phone_masked_whole_in_all_views(audit_path):
    r = make_redactor(audit_path)
    img, data = png(color=(200, 200, 200))
    dom = [DomElement("#p", "div", text="Call +91 3389622939 now", bbox=BBox(30, 30, 120, 20))]
    out = r.redact(make_obs(dom=dom, text="Call +91 3389622939 now", shot=data,
                            tree={"name": "tel +91-7789813131"}))
    assert out.page_text == "Call [PHONE_1] now"
    assert out.dom[0].text == "Call [PHONE_1] now"
    assert out.accessibility_tree["name"] == "tel [PHONE_2]"
    red = cv2.imdecode(np.frombuffer(out.screenshot_png, np.uint8), cv2.IMREAD_COLOR)
    assert red[30:50, 30:150].max() == 0
