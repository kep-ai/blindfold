import json
import threading
import time

import pytest

from ui import bridge
from ui.audit_tail import format_row, read_new_events, tail
from ui.redact_tab import mask_text


# ------------------------------------------------------------------ bridge

def test_roundtrip_with_threads(tmp_path):
    bridge.show_code("r1", "CARD", "ending 1111", "47", bridge_dir=tmp_path)
    pending = bridge.pending_requests(bridge_dir=tmp_path)
    assert pending[0]["display_code"] == "47" and pending[0]["label"] == "CARD"

    def ui_side():
        time.sleep(0.3)
        bridge.submit_code("r1", "47", bridge_dir=tmp_path)

    threading.Thread(target=ui_side).start()
    assert bridge.ask_code("r1", 5, bridge_dir=tmp_path) == "47"
    assert bridge.pending_requests(bridge_dir=tmp_path) == []
    assert list(tmp_path.iterdir()) == []  # cleaned up


def test_timeout_returns_none_and_cleans(tmp_path):
    bridge.show_code("r2", "CARD", "", "12", bridge_dir=tmp_path)
    t = time.monotonic()
    assert bridge.ask_code("r2", 0.3, bridge_dir=tmp_path) is None
    assert time.monotonic() - t < 2
    assert list(tmp_path.iterdir()) == []


def test_answered_request_not_pending(tmp_path):
    bridge.show_code("r3", "CARD", "", "12", bridge_dir=tmp_path)
    bridge.submit_code("r3", "12", bridge_dir=tmp_path)
    assert bridge.pending_requests(bridge_dir=tmp_path) == []


def test_show_code_clears_stale_answer(tmp_path):
    bridge.submit_code("r4", "99", bridge_dir=tmp_path)
    bridge.show_code("r4", "CARD", "", "12", bridge_dir=tmp_path)
    assert bridge.ask_code("r4", 0.2, bridge_dir=tmp_path) is None


def test_rejects_path_traversal(tmp_path):
    with pytest.raises(ValueError):
        bridge.show_code("../evil", "CARD", "", "12", bridge_dir=tmp_path)


def test_env_dir_and_no_tmp_leftovers(tmp_path, monkeypatch):
    monkeypatch.setenv("BLINDFOLD_UI_BRIDGE_DIR", str(tmp_path / "x"))
    bridge.show_code("r5", "CARD", "", "12")
    assert [p.name for p in (tmp_path / "x").iterdir()] == ["r5.request.json"]


def test_default_dir_is_under_logs():
    assert bridge.DEFAULT_DIR.parts[-2:] == ("logs", "ui_bridge")


# ------------------------------------------------------------- audit tail

def test_tail_incremental_and_partial_line(tmp_path):
    p = tmp_path / "audit.jsonl"
    assert read_new_events(p, 0) == ([], 0)
    p.write_text(json.dumps({"event": "decision", "ts": 1.0}) + "\n" + '{"event": "fi', encoding="utf-8")
    ev, off = read_new_events(p, 0)
    assert [e["event"] for e in ev] == ["decision"]
    with p.open("a", encoding="utf-8") as f:
        f.write('ll"}\nnot json\n' + json.dumps({"event": "redaction"}) + "\n")
    ev2, off2 = read_new_events(p, off)
    assert [e["event"] for e in ev2] == ["fill", "redaction"]
    assert read_new_events(p, off2) == ([], off2)


def test_tail_handles_truncation(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_text(json.dumps({"event": "a"}) + "\n" + json.dumps({"event": "b"}) + "\n")
    _, off = read_new_events(p, 0)
    p.write_text(json.dumps({"event": "c"}) + "\n")
    ev, _ = read_new_events(p, off)
    assert [e["event"] for e in ev] == ["c"]
    assert tail(p, 1)[0]["event"] == "c"


def test_format_row():
    row = format_row({"ts": 0, "event": "decision", "label_or_entity": "CARD", "outcome": "denied"})
    assert row["event"] == "decision" and row["entity/label"] == "CARD" and row["outcome"] == "denied"


# ------------------------------------------------------------- redact tab

def fake_detect(text):
    out = []
    if "4111 1111 1111 1111" in text:
        out.append(("CARD", "4111 1111 1111 1111"))
    if "a@example.com" in text:
        out.append(("EMAIL", "a@example.com"))
    return out


def test_mask_text_stable_placeholders():
    masked, findings = mask_text("card 4111 1111 1111 1111 twice 4111 1111 1111 1111 mail a@example.com", fake_detect)
    assert masked == "card [CARD_1] twice [CARD_1] mail [EMAIL_1]"
    assert [f["placeholder"] for f in findings] == ["[CARD_1]", "[EMAIL_1]"]
    assert "4111" not in json.dumps(findings)


def test_mask_text_nothing_found():
    assert mask_text("hello", lambda t: []) == ("hello", [])
