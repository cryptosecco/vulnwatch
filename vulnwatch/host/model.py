"""What `vulnwatch host` finds. Entries carry codes, names and paths; never the content of a file."""
import dataclasses
import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Tuple

SEVERITIES = ("info", "low", "medium", "high", "critical")
# How much one file, one check and one name may put in a report and in the baseline. Counted severity by severity: many
# small things never use up the room of a serious one.
PER_FILE = 200
PER_CHECK = {"info": 10_000, "low": 1000, "medium": 1000, "high": 1000, "critical": 1000}
UNSEEN = 1000
_NAME, _KEY, _DETAIL, _PATH = 300, 1500, 400, 4096


def local_date(now: datetime) -> str:
    """The date in every name: reports, baseline, quarantine folders. The local one, as for Sunday."""
    return now.astimezone().strftime("%Y-%m-%d")


def at_least(severity: str, floor: str) -> bool:
    return SEVERITIES.index(severity) >= SEVERITIES.index(floor)


def entry_id(kind: str, key: str) -> str:
    """Stable across days: it depends only on what the thing is and where it is. The comparison with the day before
    (baseline.diff) lets a thing keep it when its content or the random name of its folder is all that changed."""
    return hashlib.sha256(("host|%s|%s" % (kind, key)).encode("utf-8", "surrogatepass")).hexdigest()[:12]


@dataclass(frozen=True)
class HostEntry:
    check: str
    kind: str
    key: str
    severity: str
    name: str = ""
    path: str = ""
    fingerprint: str = ""
    reasons: Tuple[str, ...] = ()
    lines: Tuple[int, ...] = ()
    detail: Tuple[Tuple[str, str], ...] = ()
    group: str = ""                # the same thing in other places has the same one: shown once
    later: str = ""                # its severity once it is in the baseline and has not changed
    also: Tuple[str, ...] = ()     # the other places, filled in when it is shown
    # Where it is, without what it is: one that goes as another comes in the same slot is that one, changed.
    slot: str = ""
    # Its key with the random names of the folders above it taken out: the same thing, as it was, in a folder renewed
    # under another such name is that one.
    twin: str = ""
    ident: str = ""                # the id it keeps from the day before, when its key no longer gives it

    @property
    def id(self) -> str:
        return self.ident or entry_id(self.kind, self.key)


def _short(value: str, n: int) -> str:
    if len(value) <= n:
        return value
    return value[:n // 2] + "…" + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _bounded(e: HostEntry) -> HostEntry:
    if max(len(e.key), len(e.slot), len(e.twin)) <= _KEY and len(e.name) <= _NAME and len(e.path) <= _PATH \
            and all(len(v) <= _DETAIL for _, v in e.detail):
        return e
    return dataclasses.replace(e, name=_short(e.name, _NAME), key=_short(e.key, _KEY), path=_short(e.path, _PATH),
                               slot=_short(e.slot, _KEY), twin=_short(e.twin, _KEY),
                               detail=tuple((k, _short(v, _DETAIL)) for k, v in e.detail))


class _Entries(list):
    """Bounded: what is left out is listed as not examined, and yesterday's entries of that place are kept."""

    def __init__(self, r: "CheckResult"):
        super().__init__()
        self.r = r
        self.count: Dict[Tuple[str, str], int] = {}

    def append(self, e: HostEntry) -> None:
        e = _bounded(e)
        mine, all_ = (e.path, e.severity), ("", e.severity)
        if e.path and self.count.get(mine, 0) >= PER_FILE:
            self.r.unseen.append((e.kind, e.path, "limit"))
            self.r.blind_paths.add(e.path)
            return
        if self.count.get(all_, 0) >= PER_CHECK[e.severity]:
            self.r.unseen.append((self.r.check, "", "limit"))
            self.r.blind = True
            return
        for k in {mine, all_}:
            self.count[k] = self.count.get(k, 0) + 1
        super().append(e)

    def extend(self, entries: Iterable[HostEntry]) -> None:
        for e in entries:
            self.append(e)

    def __iadd__(self, entries: Iterable[HostEntry]):
        self.extend(entries)
        return self


class _Unseen(list):
    """Each row once, and not too many: after that the whole check is blind, for the places are no longer known."""

    def __init__(self, r: "CheckResult"):
        super().__init__()
        self.r = r
        self.known: set = set()

    def append(self, row: Tuple[str, str, str]) -> None:
        row = (row[0], _short(row[1], _PATH), row[2])
        if row in self.known:
            return
        if len(self) >= UNSEEN:
            self.r.blind = True
            row = (self.r.check, "", "limit")
            if row in self.known:
                return
        self.known.add(row)
        super().append(row)

    def extend(self, rows: Iterable[Tuple[str, str, str]]) -> None:
        for row in rows:
            self.append(row)

    def __iadd__(self, rows: Iterable[Tuple[str, str, str]]):
        self.extend(rows)
        return self


@dataclass
class CheckResult:
    check: str
    entries: List[HostEntry] = field(default_factory=list)
    # (code of what, path or "", code of why): shown as "not examined", never as clean.
    unseen: List[Tuple[str, str, str]] = field(default_factory=list)
    error: Optional[str] = None
    # (code, state) rows for the defences table; state is on, off or unknown.
    status: List[Tuple[str, str, str]] = field(default_factory=list)
    # Kinds whose source could not be read today: their absence proves nothing, so yesterday's entries are kept.
    blind_kinds: set = field(default_factory=set)
    # The same, for everything under a folder.
    blind_paths: set = field(default_factory=set)
    # The same, for the whole check: a step broke, ran out of time or hit a limit.
    blind: bool = False

    def __post_init__(self):
        entries, unseen = self.entries, self.unseen
        self.unseen, self.entries = _Unseen(self), _Entries(self)
        self.unseen.extend(unseen)
        self.entries.extend(entries)


@dataclass(frozen=True)
class Target:
    """Something certain enough to be quarantined (never a heuristic)."""
    entry_id: str
    path: str
    reason: str            # known_malware or malicious_package
    sha256: str = ""       # for files: the hash that matched
    package: str = ""      # for packages: exact name, version and OSV id
    version: str = ""
    advisory: str = ""


@dataclass
class HostSummary:
    date: str
    first_run: bool
    results: List[CheckResult]
    entries: List[HostEntry]
    status: Dict[str, str]                       # entry id -> new, changed, same
    gone: List[HostEntry]
    ignored: Dict[str, str]
    lists: List[dict]
    quarantine_on: bool
    actions: List[dict]
    deep: str                                    # no, done, running
    base_date: Optional[str] = None
    # Serious and other entries of the days before that could not be looked at today: neither gone nor solved.
    kept: List[HostEntry] = field(default_factory=list)
    # SHA-256 of the baseline used and of the one saved, for whoever keeps them outside this Mac.
    base_used: str = ""
    base_saved: str = ""
    errors: Tuple[str, ...] = ()                 # of the downloads
    quarantined: List[dict] = field(default_factory=list)  # what is in quarantine now
    numbers: Dict[str, dict] = field(default_factory=dict)  # of what is ignored and of what was put back
    base_skipped: Optional[str] = None           # the newest baseline that could not be read, if one was passed over
