"""Running programs, listening ports and connections. Command lines are never read: they carry secrets."""
import ipaddress
import os
import re
from typing import Dict, List, Optional, Tuple

from .common import blind, guarded, on_disk, program_reasons, run_steps, worst_of
from .context import HostContext
from .fs import canonical
from .model import CheckResult, HostEntry
from .redact import digest
from .sign import system_path

CHECK = "processes"
LSOF = "/usr/sbin/lsof"
_EPHEMERAL = 49152
_COMMON_PORTS = {22, 53, 80, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5222, 5223, 5228, 7844, 8443, 19302, 41641}
_LOCAL = re.compile(r"^(?:127\.|\[::1\]|localhost)")


def parse_lsof(text: str) -> List[Tuple[int, str, str]]:
    """(pid, command, socket name) from `lsof -Fpcn`."""
    out, pid, cmd = [], 0, ""
    for line in text.splitlines():
        tag, val = line[:1], line[1:]
        if tag == "p" and val.isdigit():
            pid, cmd = int(val), ""
        elif tag == "c":
            cmd = val
        elif tag == "n" and pid:
            out.append((pid, cmd, val))
    return out


def _port(addr: str) -> Tuple[str, int]:
    host, _, port = addr.rpartition(":")
    return host, int(port) if port.isdigit() else 0


def _processes(ctx: HostContext, r: CheckResult, paths: Dict[int, str], reasons: Dict[str, List[Tuple[str, str]]]) -> None:
    nopath = 0
    for p in ctx.processes():
        if not p.path:
            nopath += 1
            continue
        path = canonical(p.path)
        paths[p.pid] = path
        if path not in reasons:
            reasons[path] = []
            if not system_path(path, ctx.root):
                guarded(r, "process", path, _process, ctx, r, path, reasons)
    if nopath:
        r.unseen.append(("process", "", "no_path"))


def _process(ctx: HostContext, r: CheckResult, path: str, reasons: Dict[str, List[Tuple[str, str]]]) -> None:
    if not on_disk(ctx, r, "process", path):
        found = [("missing_program", "low")]
        place = ctx.suspicious_place(path)
        if place in ("temp", "downloads", "shared"):
            found.append(("place_" + place, "high"))
    else:
        found = program_reasons(ctx, path, always_sign=True)
        ctx.candidate(path, "process")
    reasons[path] = found
    if found:
        r.entries.append(HostEntry(CHECK, "process", ctx.stable(path), worst_of(s for _, s in found), os.path.basename(path),
                                   path, digest(*sorted(x for x, _ in found)), tuple(x for x, _ in found)))


def _sockets(ctx: HostContext, r: CheckResult, kind: str, state: str) -> List[Tuple[int, str, str]]:
    out = ctx.run([LSOF, "-nP", "-iTCP", "-sTCP:" + state, "-Fpcn"], timeout=60)
    # lsof exits with 1 when it found nothing, and also when it could not see part of the system.
    if out.returncode not in (0, 1):
        blind(r, kind)
        return []
    return parse_lsof(out.stdout or "")


def _add(seen: Dict[str, HostEntry], e: HostEntry) -> None:
    old = seen.get(e.key)
    if old is None or worst_of((old.severity, e.severity)) != old.severity:
        seen[e.key] = e


def _listeners(ctx: HostContext, r: CheckResult, paths, reasons) -> None:
    seen: Dict[str, HostEntry] = {}
    for pid, cmd, name in _sockets(ctx, r, "listener", "LISTEN"):
        addr, port = _port(name)
        path = paths.get(pid, "")
        who = ctx.stable(path) if path else cmd
        scope = "local" if _LOCAL.match(name) else "all"
        bad = worst_of(s for _, s in reasons.get(path, []))
        severity = "high" if bad == "high" else "low" if scope == "all" and not (path and system_path(path, ctx.root)) else "info"
        _add(seen, HostEntry(CHECK, "listener", "%s|%s|%s" % (who, "ephemeral" if port >= _EPHEMERAL else port, scope), severity,
                             os.path.basename(path) or cmd, path, "", tuple(x for x, _ in reasons.get(path, [])),
                             detail=(("port", str(port)), ("scope", scope))))
    r.entries += seen.values()


def _public(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]").split("%")[0]).is_global
    except ValueError:
        return False


def _connections(ctx: HostContext, r: CheckResult, paths, reasons) -> None:
    seen: Dict[str, HostEntry] = {}
    for pid, cmd, name in _sockets(ctx, r, "connection", "ESTABLISHED"):
        _, arrow, remote = name.partition("->")
        host, port = _port(remote)
        if not arrow or not (_public(host) or _DOC.match(host)):
            continue
        path = paths.get(pid, "")
        if path and system_path(path, ctx.root):
            continue
        bad = worst_of(s for _, s in reasons.get(path, []))
        if bad in ("medium", "high"):
            severity = bad
        elif port not in _COMMON_PORTS:
            severity = "low"
        else:
            continue
        who = ctx.stable(path) if path else cmd
        _add(seen, HostEntry(CHECK, "connection", "%s|%s" % (who, port), severity, os.path.basename(path) or cmd, path, "",
                             tuple(x for x, _ in reasons.get(path, [])), detail=(("remote", host), ("port", str(port)))))
    r.entries += seen.values()


# Addresses reserved for documentation count as public: they never belong to a local network.
_DOC = re.compile(r"^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$")


def check(ctx: HostContext, r: Optional[CheckResult] = None) -> CheckResult:
    r = CheckResult(CHECK) if r is None else r
    paths: Dict[int, str] = {}
    reasons: Dict[str, List[Tuple[str, str]]] = {}
    r.unseen.append(("other_users_sockets", "", "root_only"))
    run_steps(r, [("process", lambda: _processes(ctx, r, paths, reasons))])
    if "process" in r.blind_kinds:
        # Without the program behind a socket every key would change: better not to look than to raise false news.
        blind(r, "listener")
        blind(r, "connection")
        return r
    run_steps(r, [("listener", lambda: _listeners(ctx, r, paths, reasons)),
                  ("connection", lambda: _connections(ctx, r, paths, reasons))])
    return r
