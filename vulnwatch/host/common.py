"""Helpers shared by the checks."""
import os
import plistlib
import re
from typing import Callable, Iterable, List, Optional, Tuple

from . import limits
from .context import HostContext
from .fs import ReadError, loads, read_head, under
from .model import CheckResult, at_least

PLUTIL = "/usr/bin/plutil"
_MACHO = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbf"}
_PLACE_SEVERITY = {"temp": "high", "downloads": "high", "shared": "high", "volume": "medium", "protected": "medium",
                   "hidden": "medium"}
_PLACE_SIGNED = {"temp": "medium", "downloads": "medium", "shared": "medium", "volume": "medium", "hidden": "info"}
# Hidden folders where developer tools normally live: still recorded, less alarming.
_DEV_HIDDEN = (".nvm", ".volta", ".cargo", ".rustup", ".bun", ".npm-global", ".local/bin", ".local/share", ".pyenv", ".rbenv",
               ".asdf", ".vscode/extensions", ".cursor/extensions")
_SIGN_SEVERITY = {"unsigned": "medium", "untrusted": "medium", "invalid": "high", "adhoc": "low", "unknown": "low"}
_HOMEBREW = ("/opt/homebrew/", "/usr/local/Cellar/", "/usr/local/opt/")


def worst_of(severities: Iterable[str]) -> str:
    out = "info"
    for s in severities:
        if at_least(s, out):
            out = s
    return out


def is_macho(path: str) -> bool:
    try:
        return read_head(path, 4) in _MACHO
    except ReadError:
        return False


def program_reasons(ctx: HostContext, path: str, always_sign: bool = False) -> List[Tuple[str, str]]:
    """(reason, severity) for an executable: where it sits and who signed it."""
    place = ctx.suspicious_place(path)
    if ctx.guard.blocked(path):
        # Opening it would make macOS ask for permission: only the place is known, and that alone is worth a look.
        place = place if place and place != "hidden" else "protected"
        return [("place_" + place, _PLACE_SEVERITY[place])]
    sig = ctx.signer.signature(path) if always_sign or is_macho(path) else None
    strong = sig is not None and not sig.weak
    out = []
    if place:
        out.append(("place_" + place, _PLACE_SIGNED[place] if strong else _PLACE_SEVERITY[place]))
        if place == "hidden" and not strong and _dev_tool(ctx, path):
            out[-1] = ("place_hidden", "low")
    if sig is not None and sig.state in _SIGN_SEVERITY:
        brewed = sig.state == "adhoc" and path.startswith(tuple(ctx.root + p for p in _HOMEBREW))
        out.append(("sign_" + sig.state, "info" if brewed else _SIGN_SEVERITY[sig.state]))
    return out


def on_disk(ctx: HostContext, r: CheckResult, kind: str, path: str) -> bool:
    """Is the program there? A guarded folder is not looked into: the place is judged, the rest is said to be unseen."""
    if ctx.guard.blocked(path):
        r.unseen.append((kind, path, "protected"))
        return True
    return os.path.exists(path)


CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def read_plist(ctx: HostContext, path: str, data: bytes) -> Tuple[Optional[dict], bool]:
    """A property list as launchd reads it: what Python refuses (control characters, an old format) goes through plutil.
    True: only the XML of plutil could say it, and control characters in it had to be replaced. A date or data, which
    JSON cannot say, send a file there too: that alone replaces nothing."""
    try:
        doc = plistlib.loads(data)
    except Exception:  # noqa: BLE001 - plistlib raises many things on hostile input
        doc = None
    if isinstance(doc, dict):
        return doc, False
    for form in ("json", "xml1"):  # JSON loses no character, but cannot say dates and data
        r = ctx.run([PLUTIL, "-convert", form, "-o", "-", "--", path], timeout=15)
        if r.returncode != 0 or not r.stdout:
            continue
        try:
            doc = loads(r.stdout) if form == "json" else plistlib.loads(CONTROL.sub("\ufffd", r.stdout).encode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(doc, dict):
            # U+FFFD: something had been replaced already, on the way here.
            return doc, form == "xml1" and (CONTROL.search(r.stdout) is not None or "\ufffd" in r.stdout)
    return None, False


def _dev_tool(ctx: HostContext, path: str) -> bool:
    return any(under(path, ctx.user(d)) for d in _DEV_HIDDEN)


def blind(r: CheckResult, kind: str, why: str = "command") -> None:
    """A source that could not be read: reported, and yesterday's entries of that kind are kept as they were."""
    r.unseen.append((kind, "", why))
    r.blind_kinds.add(kind)


def run_steps(r: CheckResult, steps: List[Tuple[str, Callable[[], None]]]) -> None:
    """One broken step must not stop the others, and must not look clean: the whole check becomes blind."""
    for kind, fn in steps:
        try:
            fn()
        except Exception:  # noqa: BLE001
            r.unseen.append((kind, "", "error"))
            r.blind = True


def guarded(r: CheckResult, kind: str, path: str, fn: Callable, *args, seconds: float = limits.PROGRAM):
    """One broken file must not blind a step. What was known about it yesterday is kept."""
    try:
        return limits.timed(seconds, fn, *args)
    except ReadError as e:
        if e.reason != "missing":
            r.unseen.append((kind, path, e.reason))
    except Exception:  # noqa: BLE001
        r.unseen.append((kind, path, "error"))
        r.blind_paths.add(path)
    return None
