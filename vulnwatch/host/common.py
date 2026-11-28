"""Helpers shared by the checks."""
import os
from typing import Callable, Iterable, List, Tuple

from .context import HostContext
from .fs import ReadError, open_regular, under
from .model import CheckResult, at_least

_MACHO = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbf"}
_PLACE_SEVERITY = {"temp": "high", "downloads": "high", "shared": "high", "volume": "medium", "hidden": "medium"}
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
        return _head(path) in _MACHO
    except ReadError:
        return False


def _head(path: str) -> bytes:
    fd = open_regular(path, 1 << 62, to_hash=True)
    try:
        return os.read(fd, 4)
    finally:
        os.close(fd)


def program_reasons(ctx: HostContext, path: str, always_sign: bool = False) -> List[Tuple[str, str]]:
    """(reason, severity) for an executable: where it sits and who signed it."""
    if ctx.guard.blocked(path):
        sig = None  # opening it would make macOS ask for permission: only the place is known
    else:
        sig = ctx.signer.signature(path) if always_sign or is_macho(path) else None
    strong = sig is not None and not sig.weak
    out = []
    place = ctx.suspicious_place(path)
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


def _dev_tool(ctx: HostContext, path: str) -> bool:
    return any(under(path, ctx.user(d)) for d in _DEV_HIDDEN)


def blind(r: CheckResult, kind: str, why: str = "command") -> None:
    """A source that could not be read: reported, and yesterday's entries of that kind are kept as they were."""
    r.unseen.append((kind, "", why))
    r.blind_kinds.add(kind)


def run_steps(r: CheckResult, steps: List[Tuple[str, Callable[[], None]]]) -> None:
    """One broken step must not stop the others, and must not look clean."""
    for kind, fn in steps:
        try:
            fn()
        except Exception:  # noqa: BLE001
            r.unseen.append((kind, "", "error"))
            r.blind_kinds.add(kind)
