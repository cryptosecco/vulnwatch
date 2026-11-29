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
GRACE = 600        # quarantine and reports: a move that could not finish in the time left is not started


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


_PARENT, _UNTIL = "VULNWATCH_PARENT", "VULNWATCH_UNTIL"


def _stopped(signum, frame):
    raise SystemExit(128 + signum)


def supervise(argv: List[str], seconds: float) -> Optional[int]:
    """Run a program in a session of its own; at the deadline kill it with everything it started. None = killed.

    It is killed also when this process is asked to stop; when this process is killed outright, `follow_parent` sees to it.
    """
    main = threading.current_thread() is threading.main_thread()
    old = {x: signal.signal(x, _stopped) for x in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(x) != signal.SIG_IGN} if main else {}
    env = dict(os.environ, **{_PARENT: str(os.getpid()), _UNTIL: repr(clock() + seconds)})
    p = None
    try:
        try:
            p = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, start_new_session=True, env=env)
        except OSError:
            return 127
        try:
            return p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            pass
    finally:
        # Also when it ended by itself: nothing it started may outlive it.
        if p is not None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        for x, handler in old.items():
            signal.signal(x, handler)
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass  # stuck in the kernel: it holds its own lock, not the daily run's
    return None


def clock() -> float:
    """The same in every process, unlike time.monotonic(); it stands still while the Mac sleeps."""
    return time.clock_gettime(time.CLOCK_UPTIME_RAW)


def until() -> Optional[float]:
    """When this process will be killed, on `clock`; None when nobody supervises it."""
    try:
        return float(os.environ.pop(_UNTIL))
    except (KeyError, ValueError):
        return None


def follow_parent() -> None:
    """In the supervised process: end, with everything it started, as soon as whoever started it is no longer there."""
    try:
        parent = int(os.environ.pop(_PARENT))
    except (KeyError, ValueError):
        return

    def watch() -> None:
        while os.getppid() == parent:
            time.sleep(0.5)
        if os.getpgrp() == os.getpid():
            os.killpg(os.getpid(), signal.SIGKILL)
        os.kill(os.getpid(), signal.SIGKILL)

    threading.Thread(target=watch, daemon=True).start()
