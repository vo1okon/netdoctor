"""Lightweight faulthandler watchdog dumping all thread stacks on UI main-thread stalls."""

from __future__ import annotations

import faulthandler
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


class UiHangWatchdog:
    """Monitor main-thread heartbeat and append all-thread tracebacks to `log_path` when stalled."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        threshold_sec: float = 5.0,
        poll_interval: float = 0.5,
        dump_cooldown_sec: float = 15.0,
    ) -> None:
        self.log_path = Path(log_path)
        self.threshold_sec = max(0.05, float(threshold_sec))
        self.poll_interval = max(0.02, float(poll_interval))
        self.dump_cooldown_sec = max(0.0, float(dump_cooldown_sec))
        self._stop_event = threading.Event()
        self._last_beat = time.monotonic()
        self._last_dump = 0.0
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def beat(self) -> None:
        """Record a main-thread heartbeat (lock-free hot path)."""
        self._last_beat = time.monotonic()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._last_beat = time.monotonic()
            self._last_dump = 0.0
            self._thread = threading.Thread(target=self._run, name="ui-hang-watchdog", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Signal the watchdog to exit immediately without blocking the caller."""
        self._stop_event.set()

    def _run(self) -> None:
        while not self._stop_event.wait(self.poll_interval):
            now = time.monotonic()
            stall_sec = now - self._last_beat
            if stall_sec <= self.threshold_sec:
                continue
            if self._last_dump > 0.0 and (now - self._last_dump) < self.dump_cooldown_sec:
                continue
            self._last_dump = now
            self._dump(stall_sec)

    def _dump(self, stall_sec: float) -> None:
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
            with self.log_path.open("a", encoding="utf-8", errors="replace") as fh:
                fh.write(f"\n=== UI HANG DETECTED at {stamp} (stall={stall_sec:.2f}s) ===\n")
                fh.flush()
                faulthandler.dump_traceback(file=fh, all_threads=True)
                fh.flush()
        except OSError:
            pass
