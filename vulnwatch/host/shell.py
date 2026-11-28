"""Shell startup files, SSH keys that may log in, sudo rules, and the commands on the PATH."""
import base64
import binascii
import hashlib
import os
import re
import stat as st

from .common import is_macho, run_steps, worst_of
from .context import SYSTEM_BIN_DIRS, HostContext
from .fs import ReadError, list_dir, read_text, resolve
from .model import CheckResult, HostEntry
from .patterns import scan
from .redact import digest, fingerprint_text, redact

CHECK = "shell"
_USER_FILES = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout",
               ".profile", ".bash_aliases", ".zsh_aliases", ".aliases", ".inputrc", ".config/fish/config.fish", ".config/zsh/.zshrc",
               ".tcshrc", ".cshrc", ".kshrc")
_SYSTEM_FILES = ("/etc/zshrc", "/etc/zprofile", "/etc/zshenv", "/etc/profile", "/etc/bashrc", "/etc/paths")
# Replacing one of these steals a password or everything typed after it.
_SENSITIVE = {"sudo", "su", "ssh", "scp", "login", "passwd", "security", "codesign", "spctl", "curl", "git", "open", "osascript",
              "ls", "cat", "ps", "launchctl", "crontab"}
_KEY = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk-ssh|sk-ecdsa)-[\w@.-]+)\s+([A-Za-z0-9+/=]{20,})")
_SSH_EXEC = re.compile(r"^\s*(ProxyCommand|LocalCommand|KnownHostsCommand|Match\s+(?:\S+\s+)*?exec)\b[\s=]*(.*)$", re.IGNORECASE)


def _startup(ctx: HostContext, r: CheckResult) -> None:
    for p in [ctx.user(f) for f in _USER_FILES] + [ctx.sys(f) for f in _SYSTEM_FILES]:
        if not os.path.lexists(p):
            continue
        try:
            text = read_text(resolve(p, ctx.guard))
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("shell_file", p, e.reason))
            continue
        hits = scan(text, "exec")
        r.entries.append(HostEntry(CHECK, "shell_file", ctx.show(p), worst_of(h.severity for h in hits), os.path.basename(p), p,
                                   fingerprint_text(text), tuple(dict.fromkeys(h.code for h in hits)), tuple(h.line for h in hits)[:20]))


def _key_fingerprint(blob: str) -> str:
    try:
        return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob, validate=True)).digest()).decode().rstrip("=")
    except (binascii.Error, ValueError):
        return "?"


def _ssh(ctx: HostContext, r: CheckResult) -> None:
    for name in ("authorized_keys", "authorized_keys2", "rc"):
        p = ctx.user(".ssh/" + name)
        try:
            text = read_text(resolve(p, ctx.guard))
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("authorized_key", p, e.reason))
            continue
        if name == "rc":
            hits = scan(text, "exec")
            r.entries.append(HostEntry(CHECK, "shell_file", ctx.show(p), worst_of(["low"] + [h.severity for h in hits]), "rc", p,
                                       fingerprint_text(text), tuple(dict.fromkeys(h.code for h in hits)), tuple(h.line for h in hits)))
            continue
        for n, line in enumerate(text.splitlines(), 1):
            m = None if line.lstrip().startswith("#") else _KEY.search(line)
            if m:
                options = line[:m.start()].strip()
                fp = _key_fingerprint(m.group(2))
                # A key that may log in is always worth a look; with a forced command, more so.
                r.entries.append(HostEntry(
                    CHECK, "authorized_key", "%s|%s|%s" % (name, fp, digest(redact(options))),
                    worst_of(["medium"] + [h.severity for h in scan(options, "exec")]), m.group(1), p, "",
                    ("key_options",) if options else (), (n,), (("key", fp),)))
    p = ctx.user(".ssh/config")
    try:
        text = read_text(resolve(p, ctx.guard))
    except ReadError as e:
        if e.reason != "missing":
            r.unseen.append(("ssh_config", p, e.reason))
        return
    for n, line in enumerate(text.splitlines(), 1):
        m = _SSH_EXEC.match(line)
        if m:
            word = "Match exec" if m.group(1).lower().startswith("match") else m.group(1)
            r.entries.append(HostEntry(CHECK, "ssh_config", "%s|%s" % (word, digest(redact(m.group(2)))),
                                       worst_of(["low"] + [h.severity for h in scan(m.group(2), "exec")]), word, p, "", (), (n,)))


def _sudoers(ctx: HostContext, r: CheckResult) -> None:
    p = ctx.sys("/etc/sudoers")
    try:
        for n, line in enumerate(read_text(p).splitlines(), 1):
            if "NOPASSWD" in line and not line.lstrip().startswith("#"):
                r.entries.append(HostEntry(CHECK, "sudoers_rule", digest(line.strip()), "medium", "NOPASSWD", p, "", ("sudo_nopasswd",), (n,)))
    except ReadError as e:
        if e.reason != "missing":
            r.unseen.append(("sudoers", p, e.reason))
    d = ctx.sys("/etc/sudoers.d")
    try:
        for e in list_dir(d):
            if not e.name.startswith("."):
                r.entries.append(HostEntry(CHECK, "sudoers_file", ctx.show(e.path), "low", e.name, e.path,
                                           str(e.stat(follow_symlinks=False).st_size)))
    except (ReadError, OSError) as e:
        if getattr(e, "reason", "") != "missing":
            r.unseen.append(("sudoers", d, getattr(e, "reason", "error")))


def _commands(ctx: HostContext, r: CheckResult) -> None:
    system = {}
    for d in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        try:
            system.update((e.name, True) for e in list_dir(ctx.sys(d)))
        except ReadError:
            pass
    brewed = tuple(ctx.sys(d) for d in SYSTEM_BIN_DIRS)
    for d in ctx.bin_dirs():
        try:
            entries = list_dir(d)
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("command", d, e.reason))
            continue
        for e in entries:
            if e.name.startswith("."):
                continue
            try:
                real = os.path.realpath(e.path)
                if ctx.guard.blocked(real):
                    r.unseen.append(("command", e.path, "protected"))
                    continue
                info = os.stat(real)
            except OSError:
                continue
            if not st.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
                continue
            reasons = []
            if e.name in _SENSITIVE and e.name in system and not (d in brewed and "/Cellar/" in real):
                reasons.append(("masks_system", "medium"))
            place = ctx.suspicious_place(real)
            if place in ("temp", "shared", "downloads"):
                reasons.append(("place_" + place, "high"))
            ctx.candidate(real, "command")
            # An update keeps its place and its kind; a command that starts pointing elsewhere does not.
            r.entries.append(HostEntry(CHECK, "command", ctx.show(e.path), worst_of(s for _, s in reasons), e.name, e.path,
                                       digest(ctx.stable(real), is_macho(real)), tuple(x for x, _ in reasons)))


def check(ctx: HostContext) -> CheckResult:
    r = CheckResult(CHECK)
    run_steps(r, [("shell_file", lambda: _startup(ctx, r)), ("authorized_key", lambda: _ssh(ctx, r)),
                  ("sudoers", lambda: _sudoers(ctx, r)), ("command", lambda: _commands(ctx, r))])
    return r
