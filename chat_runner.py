"""Runs one chat command at a time in a subprocess and collects its output for the UI."""
from __future__ import annotations

import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

from ui.chat_commands import REPO, scrub

MAX_LINES = 2000


class Runner:
    """Process-wide single-run executor. start() refuses while a run is active."""

    def __init__(self, cwd: Path = REPO):
        self._cwd = cwd
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._lines: list[str] = []
        self._label = ""
        self._returncode: Optional[int] = None
        self._run_id = 0
        self._started = 0.0

    def running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._returncode is None

    def start(self, label: str, cmd: list[str]) -> bool:
        if not isinstance(cmd, list) or not all(isinstance(a, str) for a in cmd):
            raise TypeError("cmd must be a list of strings")
        with self._lock:
            if self._proc is not None and self._returncode is None:
                return False
            env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
            self._lines, self._label, self._returncode = [], label, None
            self._run_id += 1
            self._started = time.time()
            try:
                self._proc = subprocess.Popen(  # argument list, never shell=True
                    cmd, cwd=str(self._cwd), env=env, shell=False,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", bufsize=1)
            except OSError as exc:
                self._proc = None
                self._lines = [f"FATAL: could not start: {type(exc).__name__}"]
                self._returncode = -1
                return True
            proc = self._proc
        threading.Thread(target=self._pump, args=(proc,), daemon=True).start()
        return True

    def _pump(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = scrub(raw.rstrip("\r\n"))
            with self._lock:
                self._lines.append(line)
                if len(self._lines) > MAX_LINES:
                    del self._lines[: len(self._lines) - MAX_LINES]
        rc = proc.wait()
        with self._lock:
            self._returncode = rc

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "run_id": self._run_id,
                "label": self._label,
                "lines": list(self._lines),
                "returncode": self._returncode,
                "running": self._proc is not None and self._returncode is None,
                "elapsed": (time.time() - self._started) if self._started else 0.0,
            }

    def wait(self, timeout: float) -> Optional[int]:
        """For tests: block until the current run ends (or timeout)."""
        end = time.time() + timeout
        while time.time() < end:
            if not self.running():
                with self._lock:
                    return self._returncode
            time.sleep(0.05)
        return None
