"""Cross-process bridge between the gate (agent process) and the Streamlit UI.

Tiny JSON files under a directory (default ``logs/ui_bridge/``, override with the
``BLINDFOLD_UI_BRIDGE_DIR`` env var or the ``bridge_dir`` argument):

    <request_id>.request.json   written by show_code(): label, hint, display_code
    <request_id>.answer.json    written by the UI via submit_code(): the typed code

Only the one-time display code is stored here. Never put a vault secret in this directory.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Optional, Union

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "logs" / "ui_bridge"
_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_POLL_S = 0.1

PathLike = Union[str, Path, None]


def bridge_path(bridge_dir: PathLike = None) -> Path:
    if bridge_dir is not None:
        return Path(bridge_dir)
    env = os.environ.get("BLINDFOLD_UI_BRIDGE_DIR")
    return Path(env) if env else DEFAULT_DIR


def _file(request_id: str, kind: str, bridge_dir: PathLike) -> Path:
    if not _ID_RE.match(request_id) or request_id in (".", ".."):
        raise ValueError(f"invalid request_id: {request_id!r}")
    return bridge_path(bridge_dir) / f"{request_id}.{kind}.json"


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read(path: Path) -> Optional[dict]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


# ------------------------------------------------------------- gate side

def show_code(request_id: str, label: str, hint: str, display_code: str,
              *, bridge_dir: PathLike = None) -> None:
    """Publish a pending verification so the UI can show the code. Clears any stale answer."""
    _unlink(_file(request_id, "answer", bridge_dir))
    _atomic_write(_file(request_id, "request", bridge_dir), {
        "request_id": request_id, "label": label, "hint": hint,
        "display_code": display_code, "created": time.time(),
    })


def ask_code(request_id: str, timeout_s: float, *, bridge_dir: PathLike = None) -> Optional[str]:
    """Block until the UI submits a code for request_id, or timeout (-> None). Cleans up either way."""
    answer = _file(request_id, "answer", bridge_dir)
    deadline = time.monotonic() + max(0.0, timeout_s)
    result: Optional[str] = None
    while True:
        data = _read(answer)
        if data is not None and "code" in data:
            result = str(data["code"])
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(_POLL_S)
    clear(request_id, bridge_dir=bridge_dir)
    return result


# --------------------------------------------------------------- UI side

def pending_requests(*, bridge_dir: PathLike = None) -> list[dict]:
    """Requests shown but not yet answered, oldest first."""
    d = bridge_path(bridge_dir)
    if not d.exists():
        return []
    out = []
    for p in d.glob("*.request.json"):
        data = _read(p)
        if data is None:
            continue
        if not (d / p.name.replace(".request.json", ".answer.json")).exists():
            out.append(data)
    return sorted(out, key=lambda r: r.get("created", 0))


def submit_code(request_id: str, code: str, *, bridge_dir: PathLike = None) -> None:
    """The UI records what the user typed."""
    _atomic_write(_file(request_id, "answer", bridge_dir), {"code": code, "submitted": time.time()})


def clear(request_id: str, *, bridge_dir: PathLike = None) -> None:
    _unlink(_file(request_id, "request", bridge_dir))
    _unlink(_file(request_id, "answer", bridge_dir))
