"""End to end on a real Playwright capture of the checkout fixture."""
import re

import cv2
import numpy as np

from redactor import create_redactor
from redactor.tests.test_redactor import SECRETS, blob_of, leaks


def decode(png):
    return cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_COLOR)


def test_raw_capture_actually_contains_secrets(checkout_obs):
    """Guard: if this fails the leak assertions below prove nothing."""
    raw = blob_of(checkout_obs)
    assert set(leaks(raw)) == set(SECRETS)


def test_all_secrets_gone_from_all_views(checkout_obs, audit_path):
    r = create_redactor(audit_path, enable_faces=False)
    out = r.redact(checkout_obs)
    assert leaks(blob_of(out)) == []
    # the aria snapshot specifically
    assert leaks(out.accessibility_tree["aria_snapshot"]) == []
    # nothing sensitive in the audit log either
    assert leaks(open(audit_path, encoding="utf-8").read()) == []
    # benign content survives
    assert "Book 2 tickets to Goa" in out.page_text
    assert any(e.selector == "#coupon" and e.value == "GOA10" for e in out.dom)
    for ph in ("[CARD_1]", "[EMAIL_1]", "[PAN_1]", "[AADHAAR_1]", "[PHONE_1]", "[NAME_1]", "[PASSWORD_1]"):
        assert ph in blob_of(out), ph


def test_screenshot_boxes_blacked(checkout_obs, audit_path):
    r = create_redactor(audit_path, enable_faces=False)
    out = r.redact(checkout_obs)
    img = decode(out.screenshot_png)
    by = {e.selector: e for e in checkout_obs.dom}
    for sel in ("#name", "#email", "#phone", "#card", "#password", "#pan", "#savedmail", "#kyc", "#oncard", "#mobile"):
        b = by[sel].bbox
        region = img[int(b.y) + 1:int(b.y + b.h) - 1, int(b.x) + 1:int(b.x + b.w) - 1]
        assert region.size and region.max() == 0, sel
    b = by["#coupon"].bbox
    assert decode(checkout_obs.screenshot_png)[int(b.y):int(b.y + b.h), int(b.x):int(b.x + b.w)].tolist() == \
        img[int(b.y):int(b.y + b.h), int(b.x):int(b.x + b.w)].tolist()  # benign field untouched
    b = by["h1"].bbox if "h1" in by else None
    assert img.shape == decode(checkout_obs.screenshot_png).shape


def test_photo_blurred_via_synthetic_detector(checkout_obs, audit_path):
    photo = next(e for e in checkout_obs.dom if e.selector == "#photo").bbox
    box = (int(photo.x), int(photo.y), int(photo.w), int(photo.h))
    r = create_redactor(audit_path, face_detector=lambda im: [box])
    out = r.redact(checkout_obs)
    assert [f.entity for f in out.findings].count("FACE") == 1
    img, orig = decode(out.screenshot_png), decode(checkout_obs.screenshot_png)
    cx, cy = box[0] + box[2] // 2, box[1] + box[3] // 2
    assert not (img[cy - 20:cy + 20, cx - 20:cx + 20] == orig[cy - 20:cy + 20, cx - 20:cx + 20]).all()


def test_latency_under_200ms(checkout_obs, audit_path):
    r = create_redactor(audit_path)  # real face detector, loaded once at construction
    r.redact(checkout_obs)  # warm up (first-call caches)
    ms = []
    for i in range(10):
        ms.append(r.redact(checkout_obs).latency_ms)
    ms.sort()
    print(f"\nlatency ms: min={ms[0]:.1f} median={ms[len(ms)//2]:.1f} max={ms[-1]:.1f}")
    assert ms[len(ms) // 2] < 200
    assert ms[-1] < 300


def test_repeat_observation_is_stable(checkout_obs, audit_path):
    r = create_redactor(audit_path, enable_faces=False)
    a, b = r.redact(checkout_obs), r.redact(checkout_obs)
    assert a.page_text == b.page_text and blob_of(a) == blob_of(b)


# ------------------------------------------------- real demo page (read-only use of demo_sites/)
DEMO = __import__("pathlib").Path(__file__).resolve().parents[2] / "demo_sites" / "checkout" / "checkout.html"


def _demo_obs():
    import pytest
    if not DEMO.exists():
        pytest.skip("demo_sites checkout not present")
    from playwright.sync_api import sync_playwright
    from redactor.tests.capture import capture_observation
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1280, "height": 900})
        page.goto(DEMO.as_uri())
        try:
            return capture_observation(page)
        finally:
            b.close()


def test_real_demo_face_is_blurred(audit_path):
    obs = _demo_obs()
    photo = next(e for e in obs.dom if e.tag == "img").bbox
    out = create_redactor(audit_path).redact(obs)
    assert [f.entity for f in out.findings].count("FACE") >= 1
    a, b = decode(obs.screenshot_png), decode(out.screenshot_png)
    x, y, w, h = int(photo.x), int(photo.y), int(photo.w), int(photo.h)
    face = (slice(y + h // 4, y + 3 * h // 4), slice(x + w // 4, x + 3 * w // 4))
    assert not (a[face] == b[face]).all()
    assert np.abs(a[face].astype(int) - b[face].astype(int)).mean() > 3


def test_first_call_latency_under_200ms(checkout_obs, audit_path):
    r = create_redactor(audit_path)  # construction warms everything up
    first = r.redact(checkout_obs).latency_ms
    print(f"\nfirst-call latency ms: {first:.1f}")
    assert first < 200
