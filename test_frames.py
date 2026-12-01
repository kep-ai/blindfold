import pytest

from agent.capture import capture
from agent.frames import FrameWriter
from agent.run import resolve_save_frames


def test_writer_rejects_raw_observation(page, site, tmp_path):
    page.goto(site)
    raw = capture(page, "s")
    with pytest.raises(TypeError):
        FrameWriter(tmp_path, "s").save(1, raw)
    assert not any(tmp_path.rglob("*"))          # nothing written


def test_writer_writes_once_per_step_png_and_txt(tmp_path):
    from shared.types import RedactedObservation
    red = RedactedObservation("s", "u", b"\x89PNGfake", "masked [CARD_1]", [], {}, [], 0.0)
    w = FrameWriter(tmp_path, "s")
    w.save(1, red)
    red.page_text = "changed"
    w.save(1, red)                                # retry of the same step: not rewritten
    assert (tmp_path / "s" / "001.png").read_bytes() == b"\x89PNGfake"
    assert (tmp_path / "s" / "001.txt").read_text(encoding="utf-8") == "masked [CARD_1]"


@pytest.mark.parametrize("save,demo,expected", [
    (None, True, True), (None, False, False), (False, True, False), (True, False, True),
])
def test_save_frames_flag_defaults(save, demo, expected):
    assert resolve_save_frames(save, demo) is expected


def test_cli_flag_parsing(monkeypatch, tmp_path):
    import sys
    from agent import run as run_mod

    seen = {}
    monkeypatch.setattr(run_mod, "_use_os_trust_store", lambda: None)
    monkeypatch.setattr(run_mod, "run", lambda *a, **k: seen.update(k) or run_mod.RunResult(completed=True))
    import demo_sites.serve as serve
    monkeypatch.setattr(serve, "start_servers", lambda *a, **k: None)
    for argv, want in [(["--demo-sites"], True), ([], False), (["--demo-sites", "--no-save-frames"], False)]:
        seen.clear()
        monkeypatch.setattr(sys, "argv", ["agent.run", "--prompt", "x", "--frames-dir", str(tmp_path), *argv])
        run_mod.main()
        assert (seen["frames_dir"] == str(tmp_path)) is want, argv
        if not want:
            assert seen["frames_dir"] is None
