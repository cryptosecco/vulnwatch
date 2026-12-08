"""Yesterday's baseline: what is new, changed or gone today. What could not be read today is never called gone.

A thing keeps its id when its key is the same. It also keeps it, from an entry of yesterday that is no longer there, when
it is that one with other content in the same slot (changed), or that one, as it was, in a folder whose random name is
all that is different (the same). One for one: what has no entry of yesterday to take the place of is new."""
import dataclasses
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from .fs import under
from .model import SEVERITIES, CheckResult, HostEntry, entry_id

# Only the Sunday check sees these: on the other days their absence means nothing.
WEEKLY = ("executable", "app_signature")
# Why nothing is known today about what is under a path.
_ID = re.compile(r"^[0-9a-f]{12}$")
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
                      group=str(d.get("group") or ""), later=str(d.get("later") or ""), slot=str(d.get("slot") or ""),
                      twin=str(d.get("twin") or ""), ident=str(d.get("ident") or ""))
    except (KeyError, TypeError, ValueError):
        return None
    if e.severity not in SEVERITIES or e.later not in SEVERITIES + ("",) or (e.ident and not _ID.match(e.ident)):
        return None
    if e.kind == "hook" and not e.fingerprint:
        # Written before the command of a hook was its fingerprint: it is what its key ends with.
        e = dataclasses.replace(e, fingerprint=e.key.rpartition("|")[2])
    return e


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
    if was.key != e.key and not (e.twin and was.twin == e.twin and was.fingerprint == e.fingerprint):
        return "changed"  # another one in its slot, whatever the fingerprints say: only one that moved as it was is the same
    return "changed" if was.fingerprint != e.fingerprint or SEVERITIES.index(e.severity) > SEVERITIES.index(was.severity) else "same"


def _pairs(fresh: List[HostEntry], left: List[HostEntry], same) -> List[Tuple[HostEntry, HostEntry]]:
    """Each of today's unknown entries with one of yesterday's that is no longer there and is the `same` thing: one for
    one, in order. An entry more than those that went stays new."""
    waiting: Dict[tuple, List[HostEntry]] = {}
    for was in sorted(left, key=lambda e: (e.path, e.key), reverse=True):
        if same(was):
            waiting.setdefault((was.kind,) + same(was), []).append(was)
    out = []
    for e in sorted(fresh, key=lambda e: (e.path, e.key)):
        found = waiting.get((e.kind,) + same(e)) if same(e) else None
        if found:
            out.append((e, found.pop()))
    return out


def _moved(e: HostEntry) -> tuple:
    return (e.twin, e.fingerprint) if e.twin else ()


def _replaced(e: HostEntry) -> tuple:
    return (e.slot,) if e.slot else ()


def _old(base: List[dict], own: set) -> Dict[str, Tuple[HostEntry, dict]]:
    """The entries of a base by id. `own`: the ids that today's entries have by their own keys."""
    old: Dict[str, Tuple[HostEntry, dict]] = {}
    for d in base:
        e = from_dict(d)
        if e is None:
            continue
        if e.ident in own:  # the thing this id belongs to is back: each has its own again
            e = dataclasses.replace(e, ident="")
            d = dict(d, id=e.id, ident="")
        old[e.id] = (e, d)
    return old


def diff(results: List[CheckResult], base_date: Optional[str], base: List[dict]) -> Diff:
    entries = _unique(results)
    old = _old(base, {e.id for e in entries})
    kinds = set().union(*(r.blind_kinds for r in results)) if results else set()
    if not any(r.check == "deep" and r.error is None for r in results):
        kinds |= set(WEEKLY)
    checks = {r.check for r in results if r.error is not None or r.blind}
    places = {p for r in results for p in r.blind_paths}
    places |= {p for r in results for _, p, why in r.unseen if os.path.isabs(p) and why in _UNREAD}
    # Yesterday's entry of each of today's: the one with its key, whatever id that one has kept.
    by_key = {entry_id(e.kind, e.key): i for i, (e, _) in old.items()}
    was: Dict[str, str] = {e.id: by_key[e.id] for e in entries if e.id in by_key}
    taken = set(was.values())
    left = [e for i, (e, _) in old.items() if i not in taken and not _not_looked_at(e, kinds, checks, places)]
    for rule in (_moved, _replaced):
        fresh = [e for e in entries if e.id not in was]
        for e, before in _pairs(fresh, [x for x in left if x.id not in taken], rule):
            was[e.id] = before.id
            taken.add(before.id)
    entries = [dataclasses.replace(e, ident=was[e.id]) if was.get(e.id, e.id) != e.id else e for e in entries]
    status = {e.id: _status(old[e.id][0] if e.id in old else None, e) for e in entries}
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
    """Entry id -> reason, of what is as it was when the owner ignored it: the same content, and not worse.

    A hook ignored before its command was its fingerprint was ignored with none: that choice holds only while the hook
    has the id of its own key, which the command is part of. For one that took the id of another it proves nothing."""
    out = {}
    for e in entries:
        fp, severity, reason = ignores.get(e.id, ("", "", ""))
        as_it_was = fp == e.fingerprint or (not fp and e.kind == "hook" and not e.ident)
        if severity in SEVERITIES and as_it_was and SEVERITIES.index(e.severity) <= SEVERITIES.index(severity):
            out[e.id] = reason
    return out


def covered(shown_id: str, base: List[dict], before: List[dict], settled: bool, ignores: Dict[str, Tuple[str, str, str]]) -> List[HostEntry]:
    """What the report of this base showed as one entry, as it was found: all that ignoring that entry ignores."""
    now = {e.id: e for e in map(from_dict, base) if e is not None}
    was = {i: e for i, (e, _) in _old(before, {entry_id(e.kind, e.key) for e in now.values()}).items()}
    status = {i: _status(was.get(i), e) for i, e in now.items()}
    for es in _grouped(now.values(), status, settled, still_ignored(now.values(), ignores)):
        if any(e.id == shown_id for e in es):
            return [now[e.id] for e in es]
    return []
