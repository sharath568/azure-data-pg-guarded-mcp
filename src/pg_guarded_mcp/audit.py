"""Append-only JSON Lines audit log: one line per tool call, literals redacted."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path


class Audit:
    def __init__(self, path: str | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()

    def write(self, **fields) -> None:
        if not self.path:
            return
        rec = {"ts": datetime.now(UTC).isoformat(timespec="milliseconds"), **fields}
        line = json.dumps(rec, default=str)
        with self._lock, self.path.open("a") as f:
            f.write(line + "\n")
