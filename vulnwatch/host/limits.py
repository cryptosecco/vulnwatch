"""Deadlines. Inside the process a timer cuts a check that takes too long; outside, the whole process is killed.

The timer reaches Python code, regular expressions, file reads and subprocesses. What it cannot reach (a call stuck in
the kernel) is covered by `supervise`: the check of this Mac always runs in a process of its own.
"""
import os
import signal
import subprocess
import threading
import time
from contextlib import contextmanager
from typing import Callable, Iterator, List, Optional

from .fs import ReadError

# Seconds.
LISTS = 180        # the malware lists
OSV = 900          # OSV's exports, once, when quarantine is turned on
CHECK = 180        # each check
AGENTS = 300       # the agents' environment: it reads the most
MALWARE = 300      # hashing
FILE = 5           # reading and understanding one file
PROGRAM = 45       # one thing that runs, its scripts and its signature included
TOTAL = 900        # all the checks together
DEEP = 1800        # Sunday's
GRACE = 300        # quarantine and reports, which are not interrupted halfway


class Timeout(BaseException):
    """Not an Exception: the guards around single files must not take it for a bad file. `owner`: whose time is up."""

    def __init__(self, owner: object = None):
        super().__init__()
        self.owner = owner


class Deadline:
    def __init__(self, end: float):
        self.end = end


_AGAIN = 1.0  # seconds: an alarm swallowed by careless code (a __del__) rings again
_running: List[Deadline] = []  # from the outermost in


def _ring(signum, frame) -> None:
    now = time.monotonic()
    for d in _running:
        if d.end <= now:
            raise Timeout(d)
    _arm()


def _arm() -> None:
    if not _running:
        signal.setitimer(signal.ITIMER_REAL, 0)
        return
    signal.setitimer(signal.ITIMER_REAL, max(min(d.end for d in _running) - time.monotonic(), 0.001), _AGAIN)


@contextmanager
def limit(seconds: float) -> Iterator[Deadline]:
    """Limits may sit one inside the other: whoever catches a Timeout must check that its own time is up."""
    mine = Deadline(time.monotonic() + max(seconds, 0.001))
    if threading.current_thread() is not threading.main_thread():
        yield mine  # signals reach the main thread only; `supervise` still holds
        return
    depth = len(_running)
    old = signal.signal(signal.SIGALRM, _ring) if not depth else None
    _running.append(mine)
    try:
        _arm()
        yield mine
    finally:
        del _running[depth:]
        _arm()
        if not depth:
            signal.signal(signal.SIGALRM, old)


def timed(seconds: float, fn: Callable, *args):
    """One file's own time: past it, ReadError("time")."""
    with limit(seconds) as mine:
        try:
            return fn(*args)
        except Timeout as e:
            if e.owner is not mine:
                raise
            raise ReadError("time") from None


def kill_after(deep: bool, quarantine: bool) -> int:
    return LISTS + (OSV if quarantine else 0) + TOTAL + (DEEP if deep else 0) + GRACE


def supervise(argv: List[str], seconds: float) -> Optional[int]:
    """Run a program in a session of its own; at the deadline kill it with everything it started. None = killed."""
    try:
        p = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        return 127
    try:
        return p.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        pass
    finally:
        # Also when it ended by itself: nothing it started may outlive it.
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass  # stuck in the kernel: it holds its own lock, not the daily run's
    return None
