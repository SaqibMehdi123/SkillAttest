"""Bounded, portable output capture for subprocess-based sandbox modes.

``select()`` only works on sockets on Windows, so pipes are drained by one
reader thread each. Memory stays bounded however much a command prints:
each stream keeps at most ``limit`` bytes and keeps *draining* past the cap
so the writer never blocks. The process is killed when the wall-clock
deadline passes or when both streams overflow (an output flood).
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

__all__ = ["Captured", "capture"]

_CHUNK = 65536


class _CappedReader(threading.Thread):
    def __init__(self, fd: int, limit: int):
        super().__init__(daemon=True)
        self._fd = fd
        self._limit = limit
        self.buffer = bytearray()
        self.overflowed = False

    def run(self) -> None:
        while True:
            try:
                chunk = os.read(self._fd, _CHUNK)
            except OSError:
                return
            if not chunk:
                return
            room = self._limit - len(self.buffer)
            if room > 0:
                self.buffer.extend(chunk[:room])
            if len(chunk) > max(room, 0):
                self.overflowed = True


@dataclass(frozen=True)
class Captured:
    stdout: bytes
    stderr: bytes
    truncated: bool
    timed_out: bool
    returncode: int


def capture(
    proc: subprocess.Popen,
    *,
    limit: int,
    timeout: float,
    kill: Callable[[], None],
    grace: float = 2.0,
) -> Captured:
    """Collect ``proc``'s output under a byte cap and a wall-clock ``timeout``.

    ``kill`` terminates the process (and, where applicable, its process
    group); it is also invoked after a normal exit so stray background
    children cannot keep the pipes open.
    """
    readers = []
    for stream in (proc.stdout, proc.stderr):
        reader = _CappedReader(stream.fileno(), limit) if stream is not None else None
        if reader is not None:
            reader.start()
        readers.append(reader)

    deadline = time.monotonic() + timeout
    timed_out = False
    while True:
        try:
            proc.wait(timeout=0.05)
            break
        except subprocess.TimeoutExpired:
            pass
        flooded = all(r is not None and r.overflowed for r in readers)
        if flooded or time.monotonic() >= deadline:
            timed_out = not flooded
            kill()
            proc.wait()
            break

    kill()  # reap leftover background children holding the pipes
    for reader in readers:
        if reader is not None:
            reader.join(grace)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass

    out, err = (bytes(r.buffer) if r is not None else b"" for r in readers)
    truncated = any(r is not None and r.overflowed for r in readers)
    return Captured(out, err, truncated, timed_out, proc.returncode)
