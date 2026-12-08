"""Order of a host check: the public lists, the read-only checks, known malware, quarantine (if on), the report, the
baseline; on Sundays the deep check. Every step has a deadline, and all of it runs in a process of its own."""
import os
import time
from datetime import datetime
from typing import Callable, List, Optional, Sequence, Tuple

from ..config import Config
from ..net import Fetcher
from ..sanitize import clean_text
from ..sources import malhash, osv
from ..store import Store
from . import agents, autostart, baseline, deep as deep_mod, defenses, limits, malware, processes, quarantine, shell, spyware
from .context import HostContext
from .fs import under
from .model import CheckResult, HostSummary, Target, local_date
from .report import notification_text, prune, write_report

_CHECKS = (autostart, defenses, processes, spyware, agents, shell)
SUNDAY = 6


def is_sunday(now: datetime) -> bool:
    return now.astimezone().weekday() == SUNDAY


def sync_lists(fetcher: Fetcher, store: Store, now: datetime, cfg: Config, tmp_dir: str, fresh: bool = False,
               seconds: float = limits.LISTS, osv_seconds: float = limits.OSV) -> List[str]:
    """Public downloads only, before this process reads anything of the Mac. Returns the errors; the old lists stay."""
    errors: List[str] = []
    steps = [(seconds, lambda: malhash.sync(fetcher, store, now, fresh))]
    if cfg.host.quarantine:
        steps.append((osv_seconds, lambda: osv.refresh_malicious(fetcher, store, now, cfg.osv_ecosystems, tmp_dir, cfg.osv_zip_max_bytes)))
    for limit, step in steps:
        try:
            with limits.limit(limit):
                errors += step().errors
        except limits.Timeout:
            errors.append("lists: stopped after %d seconds" % limit)
        except Exception as e:  # noqa: BLE001 - a list that cannot be refreshed must not stop the check
            errors.append(str(e))
    return [clean_text(e, 200) for e in errors[:20]]


def _run(r: CheckResult, fn: Callable[[], object], seconds: float) -> None:
    """One broken or endless check must not stop the others. What it found until then stays in `r`."""
    if seconds <= 0:
        r.unseen.append((r.check, "", "time"))
        r.blind = True
        return
    try:
        with limits.limit(seconds):
            fn()
    except limits.Timeout:
        r.unseen.append((r.check, "", "time"))
        r.blind = True
    except Exception as e:  # noqa: BLE001
        r.error = type(e).__name__


def run_host(ctx: HostContext, report_dir: str, deep: bool, dev: bool = False, notify: Optional[Callable[[str], None]] = None,
             list_errors: Sequence[str] = (), check_seconds: float = limits.CHECK, agents_seconds: float = limits.AGENTS, malware_seconds: float = limits.MALWARE,
             total_seconds: float = limits.TOTAL, deep_seconds: float = limits.DEEP) -> Tuple[int, HostSummary]:
    date = local_date(ctx.now)
    base_date, base, base_used, base_skipped = ctx.store.host_base(date)
    first = base_date is None and base_skipped is None  # a baseline that cannot be read is not a first run
    on = ctx.cfg.host.quarantine and not dev
    results: List[CheckResult] = []
    targets: List[Target] = []
    end = time.monotonic() + total_seconds
    for mod in _CHECKS:
        r = CheckResult(mod.CHECK)
        results.append(r)
        own = agents_seconds if mod is agents else check_seconds
        _run(r, lambda: mod.check(ctx, r), min(own, end - time.monotonic()))
    again = [e.path for e in map(baseline.from_dict, base) if e is not None and e.kind == "known_malware" and e.path]
    r = CheckResult(malware.CHECK)
    results.append(r)
    _run(r, lambda: malware.check(ctx, again, r, targets), min(malware_seconds, end - time.monotonic()))

    actions: List[dict] = []

    def report(state: str) -> HostSummary:
        d = baseline.diff(results, base_date, base)
        held = _held(ctx)
        gone = [e for e in d.gone if not any(_in_quarantine(e.path, x) for x in held)]
        doc = baseline.to_base(d.entries, dict(d.kept, **_first_seen(d)), date)
        kept = [e for e in map(baseline.from_dict, d.kept.values()) if e is not None]
        ignores = baseline.still_ignored(d.entries + kept, ctx.store.host_ignores())
        s = HostSummary(date, first, results, baseline.shown(d.entries, d.status, first, ignores), d.status,
                        baseline.shown(gone, {}, True), ignores, malhash.status(ctx.store), on,
                        actions, state, base_date, baseline.shown(kept, {}, True, ignores), base_used,
                        ctx.store.base_sha256(doc), tuple(list_errors), held, ctx.store.state_numbers(), base_skipped)
        # The report first: news that nobody could read must still be news tomorrow.
        write_report(s, report_dir)
        ctx.store.save_host_base(date, doc)
        prune(report_dir, ctx.now)
        return s

    if on:
        try:
            actions += quarantine.recover(ctx)
        except Exception:  # noqa: BLE001 - the report must come out
            actions.append({"time": ctx.now.isoformat(), "action": "recover", "id": "", "path": "", "status": "failed", "problems": ["error"]})
        actions += quarantine.run(ctx, targets)
    s = report("running" if deep else "no")
    if deep:
        r = CheckResult(deep_mod.CHECK)
        results.append(r)
        found: List[Target] = []
        _run(r, lambda: deep_mod.check(ctx, r, found), deep_seconds)
        done = {t.path for t in targets}
        if on:
            actions += quarantine.run(ctx, [t for t in found if t.path not in done])
        s = report("done")
    text = notification_text(s)
    if text and notify is not None:
        notify(text)
    return 0, s


def _held(ctx: HostContext) -> List[dict]:
    try:
        return quarantine.listing(ctx)
    except Exception:  # noqa: BLE001
        return []


def _in_quarantine(path: str, item: dict) -> bool:
    """What was moved to quarantine is there: it is not gone."""
    where = item["path"]
    if not path or not isinstance(where, str):
        return False
    return path == where or (item.get("kind") == "package" and "node_modules" in os.path.dirname(where).split("/") and under(path, where))


def _first_seen(d: baseline.Diff) -> dict:
    """Base documents of the entries that are still here, so the day they were first seen is kept."""
    return {i: d.base[i] for i in d.status if i in d.base}


def reports(report_dir: str) -> List[str]:
    try:
        return sorted(os.path.join(report_dir, n) for n in os.listdir(report_dir) if n.startswith("host-") and n.endswith(".md"))
    except OSError:
        return []
