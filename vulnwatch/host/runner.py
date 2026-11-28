"""Order of a host check: the read-only checks, known malware, quarantine (if on), the report; on Sundays the deep check."""
import os
from datetime import datetime
from typing import Callable, List, Optional, Tuple

from ..config import Config
from ..net import Fetcher
from ..sanitize import clean_text
from ..sources import malhash, osv
from ..store import Store
from . import agents, autostart, baseline, deep as deep_mod, defenses, malware, processes, quarantine, shell, spyware
from .context import HostContext
from .model import CheckResult, HostSummary, Target
from .report import notification_text, write_report

_CHECKS = (autostart, defenses, processes, spyware, agents, shell)
SUNDAY = 6


def is_sunday(now: datetime) -> bool:
    return now.astimezone().weekday() == SUNDAY


def sync_lists(fetcher: Fetcher, store: Store, now: datetime, cfg: Config, tmp_dir: str) -> List[str]:
    """Public downloads only, before anything on this Mac is read. Returns the errors; the old lists stay in use."""
    errors: List[str] = []
    steps = [lambda: malhash.sync(fetcher, store, now)]
    if cfg.host.quarantine:
        steps.append(lambda: osv.refresh_malicious(fetcher, store, now, cfg.osv_ecosystems, tmp_dir, cfg.osv_zip_max_bytes))
    for step in steps:
        try:
            errors += step().errors
        except Exception as e:  # noqa: BLE001 - a list that cannot be refreshed must not stop the check
            errors.append(str(e))
    return [clean_text(e, 200) for e in errors[:20]]


def _run(check: str, fn: Callable) -> Tuple[CheckResult, List[Target]]:
    try:
        got = fn()
    except Exception as e:  # noqa: BLE001 - one broken check must not stop the others
        return CheckResult(check, error=type(e).__name__), []
    return got if isinstance(got, tuple) else (got, [])


def run_host(ctx: HostContext, report_dir: str, deep: bool, dev: bool = False, notify: Optional[Callable[[str], None]] = None,
             list_errors: Tuple[str, ...] = ()) -> Tuple[int, HostSummary]:
    date = ctx.now.strftime("%Y-%m-%d")
    base_date, base = ctx.store.host_base(date)
    on = ctx.cfg.host.quarantine and not dev
    results: List[CheckResult] = []
    targets: List[Target] = []
    for mod in _CHECKS:
        r, _ = _run(mod.CHECK, lambda: mod.check(ctx))
        results.append(r)
    again = [e.path for e in map(baseline.from_dict, base) if e is not None and e.kind == "known_malware" and e.path]
    r, found = _run(malware.CHECK, lambda: malware.check(ctx, again))
    results.append(r)
    targets += found

    actions: List[dict] = []

    def summary(state: str) -> HostSummary:
        d = baseline.diff(results, base_date, base)
        lists = malhash.status(ctx.store)
        for x in lists:
            x["errors"] = [e for e in list_errors if e.startswith(x["name"])]
        ctx.store.save_host_base(date, baseline.to_base(d.entries, dict(d.kept, **_first_seen(d)), date))
        return HostSummary(date, base_date is None, results, d.entries, d.status, d.gone, ctx.store.ignores(), lists, on, actions,
                           state, base_date)

    if on:
        actions += quarantine.run(ctx, targets)
    s = summary("running" if deep else "no")
    write_report(s, report_dir)
    if deep:
        r, found = _run(deep_mod.CHECK, lambda: deep_mod.check(ctx))
        results.append(r)
        done = {t.path for t in targets}
        if on:
            actions += quarantine.run(ctx, [t for t in found if t.path not in done])
        s = summary("done")
        write_report(s, report_dir)
    text = notification_text(s)
    if text and notify is not None:
        notify(text)
    return 0, s


def _first_seen(d: baseline.Diff) -> dict:
    """Base documents of the entries that are still here, so the day they were first seen is kept."""
    return {i: d.base[i] for i in d.status if i in d.base}


def reports(report_dir: str) -> List[str]:
    try:
        return sorted(os.path.join(report_dir, n) for n in os.listdir(report_dir) if n.startswith("host-") and n.endswith(".md"))
    except OSError:
        return []
