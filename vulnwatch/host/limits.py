"""Deadlines. Inside the process a timer cuts a check that takes too long; outside, the whole process is killed.

The timer reaches Python code, regular expressions, file reads and subprocesses. What it cannot reach (a call stuck in
the kernel) is covered by `supervise`: the check of this Mac always runs in a process of its own.
"""
import os
import signal
import subprocess
import threading
from contextlib import contextmanager
from typing import Iterator, List, Optional

# Seconds.
LISTS = 180        # the malware lists
OSV = 900          # OSV's exports, once, when quarantine is turned on
CHECK = 180        # each check
AGENTS = 300       # the agents' environment: it reads the most
MALWARE = 300      # hashing
TOTAL = 900        # all the checks together
DEEP = 1800        # Sunday's
GRACE = 300        # quarantine and reports, which are not interrupted halfway


class Timeout(BaseException):
    """Not an Exception: the guards around single files must not take it for a bad file."""


@contextmanager
def limit(seconds: float) -> Iterator[None]:
    if threading.current_thread() is not threading.main_thread():
        yield  # signals reach the main thread only; `supervise` still holds
        return

    def on_alarm(signum, frame):
        raise Timeout()

    old = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, max(seconds, 0.001))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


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
