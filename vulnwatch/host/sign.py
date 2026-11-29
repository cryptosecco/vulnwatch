"""Code signatures through Apple's codesign. An unknown answer is never taken for a good one."""
import os
import re
from dataclasses import dataclass
from typing import Callable, Dict, List

from .fs import canonical, fold, under

_TEAM = re.compile(r"^TeamIdentifier=([A-Z0-9]{10})$", re.MULTILINE)
CODESIGN = "/usr/bin/codesign"
# Apple's own software, and what Apple signs for the App Store.
APPLE = "anchor apple or (anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"
# Sealed by System Integrity Protection: Apple's own, not writable even by root.
SYSTEM_DIRS = ("/System", "/bin", "/sbin", "/usr", "/Library/Apple")
NOT_SYSTEM = ("/usr/local",)


def system_path(path: str, root: str = "") -> bool:
    """Trusted as Apple's without looking: only the plain spelling of a path in a sealed folder."""
    path = canonical(path)
    if os.path.normpath(path) != path or under(path, root + "/System/Volumes"):
        return False
    if any(under(path, root + p) for p in NOT_SYSTEM):
        return False
    return any(under(path, root + p) for p in SYSTEM_DIRS)


def forbidden_path(path: str, root: str = "") -> bool:
    """Never to be touched: the same folders, however the path is written, and anything left under /System."""
    path = fold(canonical(path))
    if any(under(path, fold(root + p)) for p in NOT_SYSTEM):
        return False
    return under(path, "/.vol") or any(under(path, fold(root + p)) for p in SYSTEM_DIRS)


@dataclass(frozen=True)
class Signature:
    state: str  # apple, team, adhoc, unsigned, untrusted, invalid, unknown
    team: str = ""

    @property
    def weak(self) -> bool:
        return self.state not in ("apple", "team")


class Signer:
    def __init__(self, run: Callable, root: str = "", timeout: float = 30):
        self._run, self._root, self._timeout = run, root, timeout
        self._cache: Dict[str, Signature] = {}

    def _verify(self, path: str, requirement: str, extra: List[str]):
        return self._run([CODESIGN, "--verify"] + extra + ["-R=" + requirement, path], timeout=self._timeout)

    def signature(self, path: str) -> Signature:
        """Who signed this executable (resources of the surrounding app are not re-hashed here)."""
        if path not in self._cache:
            self._cache[path] = self._signature(path)
        return self._cache[path]

    def _signature(self, path: str) -> Signature:
        if system_path(path, self._root):
            return Signature("apple")
        r = self._run([CODESIGN, "-dv", "--verbose=2", path], timeout=self._timeout)
        text = (r.stderr or "") + (r.stdout or "")
        if r.returncode != 0:
            return Signature("unsigned" if "not signed at all" in text else "unknown")
        if "Signature=adhoc" in text:
            return Signature("adhoc")
        m = _TEAM.search(text)
        ok = self._verify(path, "anchor apple generic" if m else "anchor apple", ["--ignore-resources"])
        if ok.returncode == 0:
            return Signature("team", m.group(1)) if m else Signature("apple")
        if ok.returncode == 3:
            return Signature("untrusted")  # signed, but not with a certificate issued by Apple
        return Signature("invalid" if ok.returncode == 1 else "unknown")

    def surely_apple(self, path: str) -> bool:
        """True only when codesign says that it is Apple's own software: the answer that lets a name of Apple's be believed."""
        return system_path(path, self._root) or self._verify(path, "anchor apple", []).returncode == 0

    def is_apple(self, path: str) -> bool:
        """True unless codesign says clearly that Apple did not sign it: the answer that stops a quarantine."""
        if forbidden_path(path, self._root):
            return True
        r = self._verify(path, APPLE, [])
        if r.returncode == 3:
            return False
        # A folder that is no bundle at all has no signature either (an npm package, a folder named like an app).
        unsigned = ("not signed at all",) + (("bundle format unrecognized",) if os.path.isdir(path) else ())
        return not (r.returncode == 1 and any(x in (r.stderr or "") for x in unsigned))
