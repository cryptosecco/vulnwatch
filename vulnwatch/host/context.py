"""Everything a check needs, injectable so the tests run on a fake home and a fake system root."""
import ctypes
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

from ..config import Config
from .fs import Guard, canonical, fold, real_path, under
from .sign import Signer

_PS = re.compile(r"^\s*(\d+)\s+(\d+)\s*$")
_VERSION = re.compile(r"^v?\d+(?:[._]\d+)+[\w.+-]*$")
_OPAQUE = re.compile(r"^(?=.*\d)[A-Za-z0-9_-]{16,}$|^[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$")
BIN_DIRS = ("~/.local/bin", "~/bin", "~/.npm-global/bin", "~/.cargo/bin", "~/.bun/bin", "~/go/bin", "~/.volta/bin")
SYSTEM_BIN_DIRS = ("/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin", "/opt/homebrew/sbin")


@dataclass(frozen=True)
class Process:
    pid: int
    uid: int
    path: str  # "" when the kernel does not tell


def system_processes(run) -> List[Process]:
    """Processes with the path the kernel reports (argv[0], what ps prints, can be forged)."""
    r = run(["/bin/ps", "-axo", "pid=,uid="], timeout=30)
    if r.returncode != 0:
        raise RuntimeError("ps")
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    buf = ctypes.create_string_buffer(4096)
    out = []
    for line in r.stdout.splitlines():
        m = _PS.match(line)
        if not m:
            continue
        n = lib.proc_pidpath(int(m.group(1)), buf, ctypes.c_uint32(4096))
        out.append(Process(int(m.group(1)), int(m.group(2)), os.fsdecode(buf.raw[:n]) if n > 0 else ""))
    return out


@dataclass
class HostContext:
    cfg: Config
    run: Callable
    now: datetime
    home: str
    uid: int
    store: object
    actions_log: str
    root: str = ""
    path_env: str = ""
    until: Optional[float] = None  # when this process will be killed, on limits.clock()
    processes: Callable[[], List[Process]] = None
    guard: Guard = None
    signer: Signer = None
    # real path -> why it is hashed against the malware lists
    candidates: Dict[str, str] = field(default_factory=dict)
    # What is installed or running, asked once (None: not everything could be looked at).
    applications: List[Optional[set]] = field(default_factory=list)
    # (plist path, label, program real path or "")
    agents: List[Tuple[str, str, str]] = field(default_factory=list)

    def __post_init__(self):
        self.home = real_path(self.home)
        if self.processes is None:
            self.processes = lambda: system_processes(self.run)
        if self.guard is None:
            # The state folder holds the quarantine: nothing in it is scanned.
            self.guard = Guard(self.home, tuple(self.cfg.protected_dirs) + (self.cfg.state_dir,))
        if self.signer is None:
            self.signer = Signer(self.run, self.root)

    def sys(self, path: str) -> str:
        return self.root + path

    def user(self, rel: str) -> str:
        return os.path.join(self.home, rel)

    def show(self, path: str) -> str:
        """Paths under the home start with ~ in reports; stable keys use the same form."""
        path = canonical(path)
        if self.root and under(path, self.root):
            return path[len(self.root):] or "/"
        return "~" + path[len(self.home):] if under(path, self.home) else path

    def stable(self, path: str) -> str:
        """Path with versions and random names removed, so an app update is not a new thing every day."""
        parts = self.show(path).split("/")
        return "/".join("<v>" if _VERSION.match(p) else "<id>" if _OPAQUE.match(p) else p for p in parts)

    def twin(self, key: str, path: str) -> str:
        """A key that starts with its path, as it is under any other random name of the folders above (HostEntry.twin):
        a tool that renews the folder of a profile gives it a new name, and what is in it is still what it was. Empty
        when no name in the path is random."""
        shown, stable = (self.show(path), self.stable(path)) if path else ("", "")
        return stable + key[len(shown):] if stable != shown and key.startswith(shown) else ""

    def candidate(self, path: str, why: str) -> None:
        target = real_path(path)
        if not self.guard.blocked(target) and os.path.isfile(target):
            self.candidates.setdefault(target, why)

    def suspicious_place(self, path: str) -> Optional[str]:
        """temp, downloads, shared, volume, hidden or None: where software that belongs to nobody usually runs from."""
        path = canonical(os.path.normpath(path))
        low = fold(path)
        for d, code in (("/tmp", "temp"), ("/private/tmp", "temp"), ("/var/tmp", "temp"), ("/private/var/tmp", "temp"),
                        ("/Users/Shared", "shared"), ("/dev/shm", "temp")):
            if under(low, fold(self.sys(d))):
                return code
        if under(low, fold(self.user("Downloads"))):
            return "downloads"
        if under(low, "/volumes"):
            return "volume"
        base = self.home if under(path, self.home) else self.root or "/"
        rel = os.path.relpath(path, base).split(os.sep)
        if any(p.startswith(".") and p not in (".", "..") for p in rel):
            return "hidden"
        return None

    def bin_dirs(self) -> List[str]:
        dirs = [self.sys(d) for d in SYSTEM_BIN_DIRS] + [self.user(d[2:]) for d in BIN_DIRS] + list(self.cfg.host.bin_dirs)
        if self.cfg.npm_global is not None:
            dirs.append(os.path.join(self.cfg.npm_global.prefix, "bin"))
        return list(dict.fromkeys(d.rstrip("/") for d in dirs))

    def path_dirs(self) -> List[str]:
        dirs = [self.sys(d) for d in ("/usr/bin", "/bin", "/usr/sbin", "/sbin")] + self.bin_dirs()
        dirs += [d for d in self.path_env.split(":") if os.path.isabs(d)] if not self.root else []
        return list(dict.fromkeys(d.rstrip("/") for d in dirs))
