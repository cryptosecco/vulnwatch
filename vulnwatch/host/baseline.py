"""Yesterday's baseline: what is new, changed or gone today. What could not be read today is never called gone."""
import dataclasses
import os
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from .fs import under
from .model import SEVERITIES, CheckResult, HostEntry

# Only the Sunday check sees these: on the other days their absence means nothing.
WEEKLY = ("executable", "app_signature")
# Why nothing is known today about what is under a path.
_UNREAD = ("denied", "protected", "too_big", "cloud", "symlink", "not_regular", "malformed", "error", "depth", "limit", "secret", "time")


@dataclass
class Diff:
    entries: List[HostEntry]
    status: Dict[str, str]
    gone: List[HostEntry]
    kept: Dict[str, dict]  # base entries that could not be looked at today: they stay in the base as they were
    base: Dict[str, dict]


def from_dict(d: object) -> Optional[HostEntry]:
    try:
        e = HostEntry(check=str(d["check"]), kind=str(d["kind"]), key=str(d["key"]), severity=str(d["severity"]), name=str(d["name"]),
                      path=str(d["path"]), fingerprint=str(d["fingerprint"]), reasons=tuple(str(x) for x in d["reasons"]),
                      lines=tuple(int(x) for x in d["lines"]), detail=tuple((str(k), str(v)) for k, v in d["detail"]),
                      group=str(d.get("group") or ""), later=str(d.get("later") or ""))
    except (KeyError, TypeError, ValueError):
        return None
    return e if e.severity in SEVERITIES and e.later in SEVERITIES + ("",) else None


def to_base(entries: Iterable[HostEntry], previous: Dict[str, dict], date: str) -> List[dict]:
    """The base to save: today's entries with the day each was first seen, plus what could not be looked at."""
    out = {i: d for i, d in previous.items()}
    for e in entries:
        doc = dataclasses.asdict(e)
        doc["id"] = e.id
        doc["first_seen"] = previous.get(e.id, {}).get("first_seen") or date
        out[e.id] = doc
    return [out[i] for i in sorted(out)]


def _unique(results: Iterable[CheckResult]) -> List[HostEntry]:
    out: Dict[str, HostEntry] = {}
    for r in results:
        for e in r.entries:
            old = out.get(e.id)
            if old is None or SEVERITIES.index(e.severity) > SEVERITIES.index(old.severity):
                out[e.id] = e
    return list(out.values())


def _not_looked_at(e: HostEntry, kinds: set, checks: set, places: set) -> bool:
    if e.kind in kinds or e.check in checks:
        return True
    return bool(e.path) and any(under(e.path, p) for p in places)


def _status(was: Optional[HostEntry], e: HostEntry) -> str:
    if was is None:
        return "new"
    return "changed" if was.fingerprint != e.fingerprint or SEVERITIES.index(e.severity) > SEVERITIES.index(was.severity) else "same"


def diff(results: List[CheckResult], base_date: Optional[str], base: List[dict]) -> Diff:
    entries = _unique(results)
    old: Dict[str, Tuple[HostEntry, dict]] = {}
    for d in base:
        e = from_dict(d)
        if e is not None:
            old[e.id] = (e, d)
    status = {e.id: _status(old[e.id][0] if e.id in old else None, e) for e in entries}
    kinds = set().union(*(r.blind_kinds for r in results)) if results else set()
    if not any(r.check == "deep" and r.error is None for r in results):
        kinds |= set(WEEKLY)
    checks = {r.check for r in results if r.error is not None or r.blind}
    places = {p for r in results for p in r.blind_paths}
    places |= {p for r in results for _, p, why in r.unseen if os.path.isabs(p) and why in _UNREAD}
    gone, kept = [], {}
    for i, (e, d) in old.items():
        if i in status:
            continue
        if _not_looked_at(e, kinds, checks, places):
            kept[i] = d
        else:
            gone.append(e)
    return Diff(entries, status, gone, kept, {i: d for i, (_, d) in old.items()})


def _grouped(entries: Iterable[HostEntry], status: Dict[str, str], settled: bool, ignored: Iterable[str]) -> List[List[HostEntry]]:
    ignored = set(ignored)
    out: List[List[HostEntry]] = []
    groups: Dict[tuple, List[HostEntry]] = {}
    for e in entries:
        st = status.get(e.id, "")
        if e.later and (settled or st == "same"):
            e = dataclasses.replace(e, severity=e.later)
        if e.group:
            groups.setdefault((e.check, e.kind, e.group, e.severity, st, e.id in ignored), []).append(e)
        else:
            out.append([e])
    return out + [sorted(es, key=lambda e: (e.path, e.key)) for es in groups.values()]


def shown(entries: Iterable[HostEntry], status: Dict[str, str], settled: bool, ignored: Iterable[str] = ()) -> List[HostEntry]:
    """What a report shows: identical things in several places once (never an ignored one with one that is not), and with a
    milder severity what is known and has not changed (`settled`: all of it, on the first run). The baseline keeps every
    one of them, as it was found."""
    return [dataclasses.replace(es[0], also=tuple(e.path for e in es[1:])) if len(es) > 1 else es[0]
            for es in _grouped(entries, status, settled, ignored)]


def still_ignored(entries: Iterable[HostEntry], ignores: Dict[str, Tuple[str, str, str]]) -> Dict[str, str]:
    """Entry id -> reason, of what is as it was when the owner ignored it: the same content, and not worse."""
    out = {}
    for e in entries:
        fp, severity, reason = ignores.get(e.id, ("", "", ""))
        if severity in SEVERITIES and fp == e.fingerprint and SEVERITIES.index(e.severity) <= SEVERITIES.index(severity):
            out[e.id] = reason
    return out


def covered(entry_id: str, base: List[dict], before: List[dict], settled: bool, ignores: Dict[str, Tuple[str, str, str]]) -> List[HostEntry]:
    """What the report of this base showed as one entry, as it was found: all that ignoring that entry ignores."""
    was = {e.id: e for e in map(from_dict, before) if e is not None}
    now = {e.id: e for e in map(from_dict, base) if e is not None}
    status = {i: _status(was.get(i), e) for i, e in now.items()}
    for es in _grouped(now.values(), status, settled, still_ignored(now.values(), ignores)):
        if any(e.id == entry_id for e in es):
            return [now[e.id] for e in es]
    return []
