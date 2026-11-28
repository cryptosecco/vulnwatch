"""Sunday's deep check: the hash of every executable on the PATH and the full signature of every installed app."""
import os
import plistlib
import stat as st
import time
from typing import Dict, List, Optional, Tuple

from .common import blind, guarded, run_steps
from .context import HostContext
from .fs import ReadError, list_dir, read_bytes, real_path
from .malware import compare
from .model import CheckResult, HostEntry, Target
from .sign import CODESIGN, system_path
from .redact import digest

CHECK = "deep"
BUDGET = 1800.0
_APP_TIMEOUT = 180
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
            guarded(r, "app_signature", app.path, _signature, ctx, r, app.name, app.path)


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


def _signature(ctx: HostContext, r: CheckResult, name: str, path: str) -> None:
    sig = ctx.signer.signature(path)
    if sig.state in ("apple", "team"):
        # Now the whole bundle, resources included: it takes longer and only happens here.
        full = ctx.run([CODESIGN, "--verify", path], timeout=_APP_TIMEOUT)
        state = sig.state if full.returncode == 0 else "invalid" if full.returncode == 1 else "unknown"
    else:
        state = sig.state
    if state == "unknown":
        r.unseen.append(("app_signature", path, "command"))
        return
    r.entries.append(HostEntry(CHECK, "app_signature", ctx.show(path), _SEVERITY.get(state, "info"), name, path, digest(state, sig.team),
                               ("sign_" + state,) if state in _SEVERITY else (), detail=(("team", sig.team),) if sig.team else ()))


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
