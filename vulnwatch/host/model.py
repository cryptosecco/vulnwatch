"""What `vulnwatch host` finds. Entries carry codes, names and paths; never the content of a file."""
import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

SEVERITIES = ("info", "low", "medium", "high", "critical")


def at_least(severity: str, floor: str) -> bool:
    return SEVERITIES.index(severity) >= SEVERITIES.index(floor)


def entry_id(kind: str, key: str) -> str:
    """Stable across days: it depends only on what the thing is and where it is."""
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

    @property
    def id(self) -> str:
        return entry_id(self.kind, self.key)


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
