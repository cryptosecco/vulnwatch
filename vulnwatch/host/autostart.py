"""What starts by itself: launch agents and daemons, login items, cron, profiles, extensions, injected plug-ins."""
import os
import plistlib
import re
from typing import List, Optional, Tuple

from .commands import INTERPRETERS, Script, scripts, scripts_of
from .common import CONTROL, blind, guarded, on_disk, program_reasons, read_plist, run_steps, worst_of
from .context import HostContext
from .fs import ReadError, list_dir, read_bytes, read_text, real_path, resolve
from .model import CheckResult, HostEntry
from .patterns import scan
from .redact import LOADER_VARS, digest, redact, redact_argv
from .runs import Runs
from .sign import system_path

CHECK = "autostart"
LAUNCHCTL = "/bin/launchctl"
_DISABLED = re.compile(r'^\s*"([^"]{1,200})" => (\w+)', re.MULTILINE)
_SYSEXT = re.compile(r"^\S*\t\S*\t([A-Z0-9]{10})\t(\S+) \(([^)]*)\)[^\[]*\[([^\]]*)\]", re.MULTILINE)
_KEXT = re.compile(r"\s([A-Za-z][\w-]*(?:\.[\w-]+)+) \([^)]*\)")
_CRON = re.compile(r"^\s*(?:@\w+|(?:\S+\s+){4}\S+)\s+(.+)$")
_PROFILE = re.compile(r"profileIdentifier:\s*(\S+)")
_PLUGIN_DIRS = (("/Library/Security/SecurityAgentPlugins", "medium"), ("/Library/StartupItems", "medium"),
                ("/Library/ScriptingAdditions", "medium"), ("~/Library/ScriptingAdditions", "medium"),
                ("/Library/Input Methods", "low"), ("~/Library/Input Methods", "low"),
                ("/Library/DirectoryServices/PlugIns", "medium"))


def _programs(ctx: HostContext, doc: dict) -> Tuple[List[str], List[Script]]:
    args = doc.get("ProgramArguments")
    args = [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
    prog = doc.get("Program")
    if isinstance(prog, str):
        args = [prog] + args[1:] if args else [prog]
    cwd = doc.get("WorkingDirectory")
    found = scripts_of(args, {"HOME": ctx.home}, cwd if isinstance(cwd, str) and os.path.isabs(cwd) else "/")
    if args and os.path.isabs(args[0]):
        found = [Script(args[0], os.path.normpath(args[0]))] + found
    return args, list(dict.fromkeys(found))


def _names(value: object) -> List[str]:
    return sorted(str(k) for k in value) if isinstance(value, (dict, list, tuple)) else []


def _launch_entry(ctx: HostContext, r: CheckResult, runs: Runs, kind: str, path: str) -> None:
    reasons: List[Tuple[str, str]] = []
    label, fp = os.path.basename(path), ""
    found: List[Script] = []
    real = resolve(path, ctx.guard)
    data = read_bytes(real)
    doc, lossy = read_plist(ctx, real, data)
    if doc is None:
        reasons.append(("unreadable_plist", "medium"))
        fp = digest(data.hex())
        doc = {}
    else:
        label = doc.get("Label") if isinstance(doc.get("Label"), str) else label
        args, found = _programs(ctx, doc)
        env = _names(doc.get("EnvironmentVariables"))
        if any(k.startswith("DYLD_") for k in env):
            reasons.append(("dyld", "high"))
        if any(LOADER_VARS.match(k) for k in env):
            reasons.append(("env_redirect", "medium"))
        reasons += [(h.code, h.severity) for h in scan(" ".join(args), "exec")]
        fp = digest(label, *redact_argv(args), "|", *env, "|", doc.get("RunAtLoad"), bool(doc.get("KeepAlive")),
                    str(doc.get("StartInterval"))[:40], _names(doc.get("WatchPaths")))
        if lossy or any(s.path is not None and CONTROL.search(s.path) for s in found):
            reasons.append(("control_characters", "medium"))
        if lossy:  # whatever was replaced
            fp = digest(fp, data.hex())
        ctx.candidate(path, kind)
    reals = []
    for s in found:
        if s.path is None:
            reasons.append(("unresolved_script", "medium"))
            r.unseen.append((kind, path, "unresolved"))
            continue
        real = real_path(s.path)
        if real in reals:
            continue
        reals.append(real)
        if not on_disk(ctx, r, kind, real):
            reasons.append(("missing_program", "low"))
            continue
        reasons += program_reasons(ctx, real)
        ctx.candidate(real, kind)
        if not ctx.guard.blocked(real):
            reasons += runs.one("autorun", real, judged=True)
    if label.startswith("com.apple.") or os.path.basename(path).startswith("com.apple."):
        if not (len(reals) == 1 and not ctx.guard.blocked(reals[0]) and os.path.exists(reals[0]) and ctx.signer.surely_apple(reals[0])
                and not INTERPRETERS.match(os.path.basename(reals[0]))):
            reasons.append(("apple_name", "high"))
    if os.path.basename(path).startswith("."):
        reasons.append(("hidden_file", "medium"))
    for real in reals or [""]:
        ctx.agents.append((path, label, real))
    r.entries.append(HostEntry(CHECK, kind, ctx.show(path), worst_of(s for _, s in reasons), label, path, fp,
                               tuple(dict.fromkeys(x for x, _ in reasons))))


def _launch(ctx: HostContext, r: CheckResult) -> None:
    runs = Runs(ctx, r, CHECK)
    for d, kind in ((ctx.user("Library/LaunchAgents"), "launch_agent"), (ctx.sys("/Library/LaunchAgents"), "launch_agent"),
                    (ctx.sys("/Library/LaunchDaemons"), "launch_daemon")):
        try:
            entries = list_dir(d)
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append((kind, d, e.reason))
                r.blind_kinds.add(kind)
            continue
        for e in entries:
            if e.name.lower().endswith(".plist"):
                n = len(r.entries)
                guarded(r, kind, e.path, _launch_entry, ctx, r, runs, kind, e.path)
                if not any(x.kind == kind and x.path == e.path for x in r.entries[n:]):
                    # It could not be read or judged: that alone is worth a look, and it stays in the baseline.
                    r.entries.append(HostEntry(CHECK, kind, ctx.show(e.path), "medium", e.name, e.path, "", ("unread_plist",)))


def _login_items(ctx: HostContext, r: CheckResult) -> None:
    r.unseen.append(("login_item", "/var/db/com.apple.backgroundtaskmanagement", "needs_fda"))
    out = ctx.run([LAUNCHCTL, "print-disabled", "gui/%d" % ctx.uid], timeout=20)
    if out.returncode != 0:
        blind(r, "background_item")
    known = {label for _, label, _ in ctx.agents}
    for label, state in _DISABLED.findall(out.stdout or ""):
        if not label.startswith("com.apple.") and label not in known:
            r.entries.append(HostEntry(CHECK, "background_item", label, "info", label, "", state))
    for d in ctx.cfg.app_dirs:
        try:
            apps = [e for e in list_dir(d) if e.name.endswith(".app")]
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("embedded_item", d, e.reason))
            continue
        for app in apps:
            for sub in ("LoginItems", "LaunchAgents", "LaunchDaemons"):
                try:
                    items = list_dir(os.path.join(app.path, "Contents", "Library", sub))
                except ReadError:
                    continue
                r.entries += [HostEntry(CHECK, "embedded_item", "%s|%s|%s" % (app.name, sub, i.name), "info", i.name, i.path)
                              for i in items if not i.name.startswith(".")]


def _cron_line(ctx: HostContext, r: CheckResult, runs: Runs, n: int, line: str) -> None:
    reasons = [(h.code, h.severity) for h in scan(line, "exec")]
    m = _CRON.match(line)
    if m:
        for s in scripts(m.group(1), {"HOME": ctx.home}, ctx.home):
            if s.path is None:
                reasons.append(("unresolved_script", "medium"))
                r.unseen.append(("cron", "", "unresolved"))
            elif not system_path(s.path, ctx.root):
                reasons += program_reasons(ctx, real_path(s.path)) if on_disk(ctx, r, "cron", s.path) else []
                reasons += runs.one("autorun", s.path, judged=True)
    r.entries.append(HostEntry(CHECK, "cron", "user|" + digest(redact(line)), worst_of(s for _, s in reasons), "crontab", "", "",
                               tuple(dict.fromkeys(x for x, _ in reasons)), (n,)))


def _cron(ctx: HostContext, r: CheckResult) -> None:
    runs = Runs(ctx, r, CHECK)
    out = ctx.run(["/usr/bin/crontab", "-l"], timeout=20)
    if out.returncode != 0 and "no crontab for" not in (out.stderr or ""):
        blind(r, "cron")
    elif out.returncode == 0:
        for n, line in enumerate((out.stdout or "").splitlines(), 1):
            if line.strip() and not line.lstrip().startswith("#"):
                guarded(r, "cron", "crontab", _cron_line, ctx, r, runs, n, line)
    for p in ("/etc/crontab", "/etc/periodic.conf", "/etc/periodic.conf.local", "/etc/rc.local", "/etc/launchd.conf"):
        p = ctx.sys(p)
        try:
            text = read_text(p)
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("cron", p, e.reason))
            continue
        hits = scan(text, "exec")
        if text.strip():
            r.entries.append(HostEntry(CHECK, "cron_file", ctx.show(p), worst_of(h.severity for h in hits), os.path.basename(p), p,
                                       digest(redact(text)), tuple(dict.fromkeys(h.code for h in hits)), tuple(h.line for h in hits)))
    r.unseen.append(("other_crontabs", "/usr/lib/cron/tabs", "root_only"))


def _profiles(ctx: HostContext, r: CheckResult) -> None:
    r.unseen.append(("device_profiles", "", "root_only"))
    out = ctx.run(["/usr/bin/profiles", "list"], timeout=30)
    if out.returncode != 0:
        blind(r, "profile")
    for pid in dict.fromkeys(_PROFILE.findall(out.stdout or "")):
        r.entries.append(HostEntry(CHECK, "profile", pid, "medium", pid))
    out = ctx.run(["/usr/bin/profiles", "status", "-type", "enrollment"], timeout=30)
    if out.returncode != 0:
        blind(r, "mdm")
    elif re.search(r"MDM enrollment:\s*Yes", out.stdout or ""):
        r.entries.append(HostEntry(CHECK, "mdm", "enrolled", "low"))
    base = ctx.sys("/Library/Managed Preferences")
    for d in (base, os.path.join(base, os.path.basename(ctx.home))):
        try:
            for e in list_dir(d):
                if e.name.endswith(".plist"):
                    r.entries.append(HostEntry(CHECK, "managed_preference", ctx.show(e.path), "low", e.name, e.path))
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("managed_preference", d, e.reason))


def _extensions(ctx: HostContext, r: CheckResult) -> None:
    out = ctx.run(["/usr/bin/systemextensionsctl", "list"], timeout=30)
    if out.returncode != 0:
        blind(r, "system_extension")
    for team, bid, _ver, state in _SYSEXT.findall(out.stdout or ""):
        r.entries.append(HostEntry(CHECK, "system_extension", bid, "info", bid, "", digest(team, state),
                                   detail=(("team", team), ("state", state))))
    out = ctx.run(["/usr/bin/kmutil", "showloaded", "--list-only"], timeout=60)
    if out.returncode != 0:
        blind(r, "kernel_extension")
    for name in dict.fromkeys(_KEXT.findall(out.stdout or "")):
        if not name.startswith("com.apple."):
            r.entries.append(HostEntry(CHECK, "kernel_extension", name, "medium", name))


def _plugins(ctx: HostContext, r: CheckResult) -> None:
    for d, severity in _PLUGIN_DIRS:
        d = ctx.user(d[2:]) if d.startswith("~/") else ctx.sys(d)
        try:
            for e in list_dir(d):
                if not e.name.startswith("."):
                    r.entries.append(HostEntry(CHECK, "plugin", ctx.show(e.path), severity, e.name, e.path))
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("plugin", d, e.reason))
    d = ctx.sys("/Library/PrivilegedHelperTools")
    try:
        for e in list_dir(d):
            if not e.name.startswith(".") and e.is_file():
                reasons = program_reasons(ctx, e.path)
                ctx.candidate(e.path, "helper")
                r.entries.append(HostEntry(CHECK, "helper", ctx.show(e.path), worst_of(s for _, s in reasons), e.name, e.path, "",
                                           tuple(x for x, _ in reasons)))
    except ReadError as e:
        if e.reason != "missing":
            r.unseen.append(("helper", d, e.reason))
    p = ctx.sys("/Library/Preferences/com.apple.loginwindow.plist")
    try:
        doc = plistlib.loads(read_bytes(p))
        for key in ("LoginHook", "LogoutHook"):
            if isinstance(doc, dict) and doc.get(key):
                r.entries.append(HostEntry(CHECK, "login_hook", key, "high", key, p, digest(redact(str(doc[key])))))
    except ReadError as e:
        if e.reason != "missing":
            r.unseen.append(("login_hook", p, e.reason))


def check(ctx: HostContext, r: Optional[CheckResult] = None) -> CheckResult:
    r = CheckResult(CHECK) if r is None else r
    run_steps(r, [("launch_agent", lambda: _launch(ctx, r)), ("background_item", lambda: _login_items(ctx, r)),
                  ("cron", lambda: _cron(ctx, r)), ("profile", lambda: _profiles(ctx, r)),
                  ("system_extension", lambda: _extensions(ctx, r)), ("plugin", lambda: _plugins(ctx, r))])
    return r
