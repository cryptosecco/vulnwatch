"""macOS's own defences: is each one on, and is XProtect up to date. An unknown answer is never 'on'."""
import os
import plistlib
import re
from datetime import datetime, timezone
from typing import Optional, Tuple

from .common import run_steps
from .context import HostContext
from .fs import ReadError, read_bytes
from .model import CheckResult, HostEntry

CHECK = "defenses"
_XPROTECT = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
_SOFTWARE_UPDATE = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
_VERSION = re.compile(r"Version:\s*(\d+).*?Installed:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
_OLD_DAYS = 30
_COMMANDS = (
    # code, argv, text when on, text when off, severity when off
    ("sip", ["/usr/bin/csrutil", "status"], r"status: enabled\.", r"status: (?:disabled|unknown \(Custom)", "high"),
    ("gatekeeper", ["/usr/sbin/spctl", "--status"], r"assessments enabled", r"assessments disabled", "high"),
    ("filevault", ["/usr/bin/fdesetup", "status"], r"FileVault is On", r"FileVault is Off", "medium"),
    ("firewall", ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], r"Firewall is (?:enabled|blocking)",
     r"Firewall is disabled", "medium"),
)


def _put(r: CheckResult, code: str, state: str, detail: str, severity: str) -> None:
    r.status.append((code, state, detail))
    if state == "unknown":
        r.unseen.append((code, "", "command"))
        r.blind_kinds.add("defense")
    elif state != "on":
        r.entries.append(HostEntry(CHECK, "defense", code, severity, "", "", state))


def _command(ctx: HostContext, r: CheckResult, code, argv, on, off, severity) -> None:
    out = ctx.run(argv, timeout=20)
    text = (out.stdout or "") + (out.stderr or "")
    # "off" is looked for first: a partly disabled SIP prints both words.
    state = "off" if re.search(off, text) else "on" if re.search(on, text) and out.returncode == 0 else "unknown"
    _put(r, code, state, "", severity)


def _xprotect_version(ctx: HostContext) -> Optional[Tuple[str, datetime]]:
    out = ctx.run(["/usr/bin/xprotect", "version"], timeout=20)
    m = _VERSION.search(out.stdout or "") if out.returncode == 0 else None
    if m:
        return m.group(1), datetime.strptime(m.group(2), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    p = ctx.sys(_XPROTECT)
    try:
        info = plistlib.loads(read_bytes(p))
        when = datetime.fromtimestamp(os.lstat(p).st_mtime, timezone.utc)
        return str(int(info["CFBundleShortVersionString"])), when
    except (ReadError, OSError, KeyError, TypeError, ValueError, plistlib.InvalidFileException):
        return None


def _xprotect(ctx: HostContext, r: CheckResult) -> None:
    got = _xprotect_version(ctx)
    if got is None:
        return _put(r, "xprotect", "unknown", "", "medium")
    version, when = got
    days = (ctx.now - when).days
    _put(r, "xprotect", "on" if days <= _OLD_DAYS else "old", "%s, %s" % (version, when.strftime("%Y-%m-%d")), "medium")


def _updates(ctx: HostContext, r: CheckResult) -> None:
    try:
        doc = plistlib.loads(read_bytes(ctx.sys(_SOFTWARE_UPDATE)))
    except Exception:  # noqa: BLE001 - unreadable or malformed: unknown, not on
        doc = None
    if not isinstance(doc, dict):
        return _put(r, "xprotect_updates", "unknown", "", "high")
    # macOS installs security data by default: only an explicit "no" turns it off.
    off = any(doc.get(k) in (False, 0) and doc.get(k) is not None for k in ("ConfigDataInstall", "CriticalUpdateInstall"))
    _put(r, "xprotect_updates", "off" if off else "on", "", "high")


def check(ctx: HostContext, r: Optional[CheckResult] = None) -> CheckResult:
    r = CheckResult(CHECK) if r is None else r
    steps = [(c[0], lambda c=c: _command(ctx, r, *c)) for c in _COMMANDS]
    run_steps(r, steps + [("xprotect", lambda: _xprotect(ctx, r)), ("xprotect_updates", lambda: _updates(ctx, r))])
    return r
