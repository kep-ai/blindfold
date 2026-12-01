"""Save the masked frames that are SENT to the LLM, for the demo UI.

Layout: <root>/<session_id>/<step:03d>.png (masked screenshot bytes, verbatim) and <step:03d>.txt (masked
page text). Each file is written atomically; the .png first and the .txt LAST, so "both exist" means complete.
Only a RedactedObservation is accepted: there is no path from the raw capture to disk.
"""
from __future__ import annotations

import os
from pathlib import Path

from shared.types import RedactedObservation


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


class FrameWriter:
    def __init__(self, root: str | Path, session_id: str):
        self.dir = Path(root) / session_id
        self._saved: set[int] = set()

    def save(self, step: int, obs: RedactedObservation) -> None:
        if not isinstance(obs, RedactedObservation):
            raise TypeError("FrameWriter accepts only a RedactedObservation")
        if step in self._saved:  # once per step (LLM retries do not re-save)
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(self.dir / f"{step:03d}.png", obs.screenshot_png)
        _atomic_write(self.dir / f"{step:03d}.txt", obs.page_text.encode("utf-8"))
        self._saved.add(step)
