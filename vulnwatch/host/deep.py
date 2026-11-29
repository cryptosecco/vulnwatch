"""Sunday's deep check: the hash of every executable on the PATH and the full signature of every installed app."""
import os
import plistlib
import stat as st
import time
from typing import Dict, List, Optional, Tuple

from .common import blind, guarded, run_steps
from .context import HostContext
from .fs import ReadError, list_dir, read_bytes, real_path, under, walk
from .malware import compare
from .model import CheckResult, HostEntry, Target
from .sign import CODESIGN, system_path
from .redact import digest

CHECK = "deep"
BUDGET = 1800.0
_APP_TIMEOUT = 180
APP_SECONDS = _APP_TIMEOUT + 150  # the whole verification of one application, its wrapper included
_SEVERITY = {"unsigned": "medium", "untrusted": "medium", "invalid": "high", "adhoc": "low"}


def _executables(ctx: HostContext, r: CheckResult) -> List[str]:
    out = []
    for d in ctx.path_dirs():
        try:
            entries = list_dir(d)
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("executable", d, e.reason))
            continue
        for e in entries:
            target = real_path(e.path)
            try:
                if not ctx.guard.blocked(target) and st.S_ISREG(os.stat(target).st_mode) and os.stat(target).st_mode & 0o111:
                    out.append(target)
            except OSError:
                continue
    return list(dict.fromkeys(out))


def _apps(ctx: HostContext, r: CheckResult, deadline: float, mains: List[str]) -> None:
    for d in ctx.cfg.app_dirs:
        try:
            apps = [e for e in list_dir(d) if e.name.endswith(".app") and not e.is_symlink()]
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("app_signature", d, e.reason))
            continue
        for app in apps:
            if time.monotonic() > deadline:
                return blind(r, "app_signature", "time")
            main = _main_executable(app.path)
            if main:
                mains.append(main)
            guarded(r, "app_signature", app.path, _signature, ctx, r, app.name, app.path, seconds=APP_SECONDS)


def _main_executable(app: str) -> str:
    try:
        info = plistlib.loads(read_bytes(os.path.join(app, "Contents", "Info.plist"), 5_000_000))
        name = info.get("CFBundleExecutable")
    except Exception:  # noqa: BLE001 - no usable Info.plist: the signature check still says so
        return ""
    if not isinstance(name, str) or not name or "/" in name:
        return ""
    p = real_path(os.path.join(app, "Contents", "MacOS", name))
    return p if os.path.isfile(p) else ""


def _verified(ctx: HostContext, path: str) -> Tuple[str, str]:
    sig = ctx.signer.signature(path)
    if sig.state not in ("apple", "team"):
        return sig.state, sig.team
    # Now the whole bundle, resources included: it takes longer and only happens here.
    full = ctx.run([CODESIGN, "--verify", path], timeout=_APP_TIMEOUT)
    return sig.state if full.returncode == 0 else "invalid" if full.returncode == 1 else "unknown", sig.team


def _wrapped(ctx: HostContext, app: str) -> str:
    """The executable kept elsewhere that an application is only a link to, or "": it has an Info.plist and nothing else."""
    found = [(what, os.path.relpath(p, app)) for what, p in walk(app, ctx.guard, 4, 20)]
    links = [rel for what, rel in found if os.path.islink(os.path.join(app, rel))]
    if len(links) != 1 or os.path.dirname(links[0]) != "Contents/MacOS" or {rel for _, rel in found} - {links[0], "Contents/Info.plist", "Contents/PkgInfo"}:
        return ""
    target = _main_executable(app)
    if not target or target != real_path(os.path.join(app, links[0])) or under(target, real_path(app)) or ctx.guard.blocked(target):
        return ""
    return target


def _signature(ctx: HostContext, r: CheckResult, name: str, path: str) -> None:
    state, team = _verified(ctx, path)
    if state not in ("apple", "team"):
        target = _wrapped(ctx, path)
        if target:
            inner, team_ = _verified(ctx, target)
            if inner in ("apple", "team"):
                r.entries.append(HostEntry(CHECK, "app_signature", ctx.show(path), "low", name, path, digest("wrapper", inner, team_, ctx.stable(target)),
                                           ("app_wrapper",), detail=(("team", team_), ("target", ctx.show(target)))))
                return
    if state == "unknown":
        r.unseen.append(("app_signature", path, "command"))
        return
    r.entries.append(HostEntry(CHECK, "app_signature", ctx.show(path), _SEVERITY.get(state, "info"), name, path, digest(state, team),
                               ("sign_" + state,) if state in _SEVERITY else (), detail=(("team", team),) if team else ()))


def check(ctx: HostContext, r: Optional[CheckResult] = None, targets: Optional[List[Target]] = None) -> Tuple[CheckResult, List[Target]]:
    r = CheckResult(CHECK) if r is None else r
    targets = [] if targets is None else targets
    known = ctx.store.known_hashes()
    deadline = time.monotonic() + BUDGET
    mains: List[str] = []

    def executables() -> None:
        hashes: Dict[str, str] = {}
        paths = _executables(ctx, r)
        compare(ctx, r, paths, known, targets, hashes)
        # Apple's sealed folders are compared with the lists but not recorded: macOS updates change them all.
        r.entries.extend(HostEntry(CHECK, "executable", ctx.show(p), "info", os.path.basename(p), p, h[:16])
                         for p, h in hashes.items() if not system_path(p, ctx.root))

    def mains_step() -> None:
        compare(ctx, r, list(dict.fromkeys(mains)), known, targets)

    run_steps(r, [("executable", executables), ("app_signature", lambda: _apps(ctx, r, deadline, mains)), ("known_malware", mains_step)])
    if not known:
        r.unseen.append(("malware_lists", "", "no_lists"))
        r.blind_kinds.add("known_malware")
    unique = {t.path: t for t in targets}
    targets[:] = list(unique.values())
    return r, targets
