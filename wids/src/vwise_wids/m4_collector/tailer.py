"""Inode-aware async log tailer for rsyslog landing files (S12 §2)."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable
from pathlib import Path


class FileTailer:
    """Tails a text file, detecting logrotate inode changes without copytruncate."""

    def __init__(self, path: Path, on_line: Callable[[str], None], poll_s: float = 0.2) -> None:
        self.path = path
        self.on_line = on_line
        self.poll_s = poll_s
        self._inode: int | None = None
        self._offset: int = 0

    def poll_once(self) -> int:
        if not self.path.exists():
            return 0
        st = self.path.stat()
        inode = getattr(st, "st_ino", None)
        if self._inode is not None and inode != self._inode or st.st_size < self._offset:
            self._offset = 0
        self._inode = inode

        lines_read = 0
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self._offset, os.SEEK_SET)
            for line in fh:
                if line.endswith("\n") or line.strip():
                    self.on_line(line)
                    lines_read += 1
            self._offset = fh.tell()
        return lines_read

    async def run(self) -> None:
        while True:
            self.poll_once()
            await asyncio.sleep(self.poll_s)
