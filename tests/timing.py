"""Time in the tests, without depending on how fast this machine is or on what else it is doing."""
import time

from vulnwatch.host import limits

FOREVER = 600.0  # what would take this long was certainly cut ...
SOON = 120.0     # ... if it ended within this
_STEP = 8        # a linear cost grows by this much, a quadratic one by its square
_MOST = 24.0     # halfway, whatever the noise
_LITTLE = 0.1    # seconds at the full size: no quadratic costs so little
_ROUNDS = 6


def _cost(fn, arg):
    """Seconds of this process, not of the clock."""
    t = time.process_time()
    fn(arg)
    return time.process_time() - t


def assert_linear(case, fn, make, big, what=""):
    """`fn(make(n))` costs in proportion to n. The best of several measures count: noise only ever adds."""
    small, large = make(big // _STEP), make(big)
    few = much = float("inf")
    try:
        for _ in range(_ROUNDS):
            with limits.limit(SOON):  # against what never ends; the comparison is what judges
                much = min(much, _cost(fn, large))
                if much <= _LITTLE:
                    return
                few = min([few] + [_cost(fn, small) for _ in range(3)])
            if much <= _MOST * few:
                return
    except limits.Timeout:
        case.fail("%s: still running after %d seconds" % (what, SOON))
    case.fail("%s: %.3f s, then %.3f s for %d times as much" % (what, few, much, _STEP))


def repeated(head, unit, tail=""):
    """A text of about n characters, for `assert_linear`."""
    return lambda n: head + unit * (n // len(unit)) + tail


def expire(left=None, outermost=False):
    """In the middle of something slow: the time of the limit it runs under is up now, and nobody waits for it. `left` gets
    the seconds it still had. Never returns."""
    d = limits._running[0 if outermost else -1]
    if left is not None:
        left.append(d.end - time.monotonic())
    d.end = 0.0
    limits._arm()
    time.sleep(FOREVER)
    raise AssertionError("not cut")
