"""Quarantine and restore. Moves, never deletes and never copies: one atomic rename that cannot overwrite anything.

The file is identified by its open descriptor, not by its path: what is moved is checked again after the move and put
back when it is not exactly what matched. Anything uncertain (an unknown signature, a link, another name for the same
file) is left where it is and reported.
"""
import ctypes
import errno
import json
import os
import re
import stat as st
from typing import Dict, List, Optional, Tuple

from ..apply import log_action
from ..sources import iso
from .context import HostContext
from .fs import HASH_MAX, ReadError, open_regular, read_text, sha256_fd, under
from .model import Target
from .sign import system_path

MAX_PER_RUN = 10
LAUNCHCTL = "/bin/launchctl"
INSTALL_ROOT = "/usr/local/libexec/vulnwatch"
_ID = re.compile(r"^[0-9a-f]{12}$")
_FOLDER = re.compile(r"^([0-9a-f]{12})(?:-\d{1,4})?$")
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_BUNDLE = re.compile(r"\.(?:app|framework|bundle|xpc|appex|plugin|kext|systemextension|prefPane|component|driver|qlgenerator|saver)$",
                     re.IGNORECASE)
_NOFOLLOW_ANY = 0x20000000  # macOS: fail if any part of the path is a symbolic link
_RENAME_EXCL = 0x00000004   # macOS: fail if the destination exists
_SF_RESTRICTED = 0x00080000
_SF_NOUNLINK = 0x00100000
_FLAGS = st.UF_IMMUTABLE | st.UF_APPEND | st.SF_IMMUTABLE | st.SF_APPEND | _SF_RESTRICTED | _SF_NOUNLINK
_ITEM = "item"
_META = "meta.json"


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _rename(sfd: int, src: str, dfd: int, dst: str) -> None:
    lib = ctypes.CDLL(None, use_errno=True)
    fn = lib.renameatx_np
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(sfd, os.fsencode(src), dfd, os.fsencode(dst), _RENAME_EXCL) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def _open_dir(path: str) -> int:
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | _NOFOLLOW_ANY)


def _base(ctx: HostContext) -> str:
    return os.path.join(os.path.realpath(ctx.cfg.state_dir), "quarantine")


def _identity(t: Target) -> str:
    return t.sha256 or "%s@%s" % (t.package, t.version)


def _allowed_path(ctx: HostContext, path: object) -> str:
    if not isinstance(path, str) or not os.path.isabs(path) or os.path.normpath(path) != path or "\0" in path \
            or not os.path.basename(path):
        raise Refused("path")
    if system_path(path, ctx.root) or system_path(path):
        raise Refused("system")
    own = [os.path.realpath(p) for p in (ctx.cfg.state_dir, ctx.cfg.log_dir)] + [ctx.cfg.state_dir, ctx.cfg.log_dir, INSTALL_ROOT]
    if any(under(path, p) for p in own):
        raise Refused("own")
    return path


def _not_apple(ctx: HostContext, path: str) -> None:
    places, d = [path], os.path.dirname(path)
    while d not in ("/", ""):
        if _BUNDLE.search(d):
            places.append(d)
        d = os.path.dirname(d)
    if any(ctx.signer.is_apple(p) for p in places):
        raise Refused("apple")


def _open_item(t: Target, name: str, pfd: int) -> Tuple[int, os.stat_result]:
    info = os.stat(name, dir_fd=pfd, follow_symlinks=False)
    if st.S_ISLNK(info.st_mode):
        raise Refused("symlink")
    if info.st_flags & _FLAGS:
        raise Refused("flags")
    if t.package:
        if not st.S_ISDIR(info.st_mode):
            raise Refused("changed")
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
    else:
        if info.st_nlink > 1:
            raise Refused("hard_links")
        fd = open_regular(name, HASH_MAX, dir_fd=pfd, to_hash=True)
    now = os.fstat(fd)
    if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
        os.close(fd)
        raise Refused("changed")
    return fd, now


def _matches(t: Target, fd: int) -> bool:
    if not t.package:
        return sha256_fd(fd) == t.sha256
    try:
        pj = open_regular("package.json", 5_000_000, dir_fd=fd)
    except ReadError:
        return False
    with os.fdopen(pj, "rb") as f:
        try:
            doc = json.loads(f.read().decode("utf-8", "replace"))
        except ValueError:
            return False
    return isinstance(doc, dict) and doc.get("name") == t.package and doc.get("version") == t.version


def _folder(ctx: HostContext, date: str, eid: str) -> str:
    base = _base(ctx)
    for d in (base, os.path.join(base, date)):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        fd = _open_dir(d)  # a link planted in place of the folder stops here
        try:
            if os.fstat(fd).st_uid != os.geteuid():
                raise Refused("own")
            os.fchmod(fd, 0o700)
        finally:
            os.close(fd)
    for n in range(1, 1000):
        d = os.path.join(base, date, eid if n == 1 else "%s-%d" % (eid, n))
        try:
            os.mkdir(d, 0o700)
            return d
        except FileExistsError:
            continue
    raise Refused("path")


def _write_meta(qfd: int, meta: dict) -> None:
    tmp = _META + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600, dir_fd=qfd)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    os.rename(tmp, _META, src_dir_fd=qfd, dst_dir_fd=qfd)


def _unload(ctx: HostContext, t: Target, path: str, problems: List[str]) -> List[dict]:
    out = []
    for plist, label, program in dict.fromkeys(ctx.agents):
        inside = bool(t.package) and bool(program) and under(program, path)
        if not inside and path not in (program, os.path.realpath(plist)):
            continue
        if under(plist, ctx.sys("/Library/LaunchDaemons")):
            problems.append("daemon")  # the system domain needs the owner's password
            continue
        if not _LABEL.match(label):
            problems.append("label")
            continue
        service = "gui/%d/%s" % (ctx.uid, label)
        if any(a["label"] == label for a in out):
            continue
        loaded = ctx.run([LAUNCHCTL, "print", service], timeout=20).returncode == 0
        gone = False
        if loaded:
            gone = ctx.run([LAUNCHCTL, "bootout", service], timeout=60).returncode == 0
            if not gone:
                problems.append("bootout")
        out.append({"plist": plist, "label": label, "unloaded": gone})
    return out


def _finish(ctx: HostContext, action: str, rec: dict) -> dict:
    record = dict({"time": ctx.now.isoformat(), "action": action}, **rec)
    log_action(ctx.actions_log, record)
    return record


def _quarantine(ctx: HostContext, t: Target, rec: dict) -> None:
    if os.geteuid() == 0:
        raise Refused("root")
    path = _allowed_path(ctx, t.path)
    if t.package and "node_modules" not in os.path.dirname(path).split("/"):
        raise Refused("not_a_package")
    if ctx.store.is_restored(path, _identity(t)):
        raise Refused("restored_by_owner")
    parent, name = os.path.split(path)
    try:
        pfd = _open_dir(parent)
    except OSError as e:
        raise Refused("symlink" if e.errno == errno.ELOOP else "missing") from e
    fd = qfd = -1
    folder = ""
    moved = False
    try:
        fd, info = _open_item(t, name, pfd)
        if not _matches(t, fd):
            raise Refused("changed")
        _not_apple(ctx, path)
        if st.S_ISDIR(info.st_mode) and info.st_dev != os.stat(os.path.realpath(ctx.cfg.state_dir)).st_dev:
            raise Refused("other_volume")
        folder = _folder(ctx, ctx.now.strftime("%Y-%m-%d"), t.entry_id)
        qfd = _open_dir(folder)
        rec["agents"] = _unload(ctx, t, path, rec["problems"])
        meta = {"id": t.entry_id, "status": "moving", "path": path, "mode": st.S_IMODE(info.st_mode), "ino": info.st_ino,
                "dev": info.st_dev, "kind": "package" if t.package else "file", "sha256": t.sha256, "package": t.package,
                "version": t.version, "advisory": t.advisory, "reason": t.reason, "agents": rec["agents"], "time": iso(ctx.now)}
        _write_meta(qfd, meta)
        try:
            _rename(pfd, name, qfd, _ITEM)
        except OSError as e:
            raise Refused("other_volume") if e.errno == errno.EXDEV else e
        moved = True
        there = os.stat(_ITEM, dir_fd=qfd, follow_symlinks=False)
        # The name may have been given to another file, or the content rewritten, between the check and the move.
        if (there.st_dev, there.st_ino) != (info.st_dev, info.st_ino) or not _matches(t, fd):
            try:
                _rename(qfd, _ITEM, pfd, name)
            except OSError:
                # The old name was taken meanwhile: whatever was moved stays in the folder, whole, for the owner.
                rec["where"], rec["status"] = folder, "failed"
                rec["problems"].append("stuck")
                return
            moved = False
            raise Refused("changed")
        rec["where"] = folder
        try:
            os.fchmod(fd, 0)
            meta["status"] = "quarantined"
            _write_meta(qfd, meta)
        except OSError:
            rec["problems"].append("error")  # moved all the same, and `restore` works from the first note
    finally:
        if folder and not moved:
            _load(ctx, rec.get("agents") or [])
            _discard(folder)
        for f in (fd, qfd, pfd):
            if f >= 0:
                os.close(f)


def _discard(folder: str) -> None:
    """Remove the empty folder of a move that did not happen; with the item still inside this fails, as it should."""
    try:
        if not os.path.lexists(os.path.join(folder, _ITEM)):
            for n in (_META, _META + ".tmp"):
                if os.path.lexists(os.path.join(folder, n)):
                    os.unlink(os.path.join(folder, n))
            os.rmdir(folder)
    except OSError:
        pass


def run(ctx: HostContext, targets: List[Target]) -> List[dict]:
    out = []
    for t in targets:
        rec = {"id": t.entry_id, "path": t.path, "reason": t.reason, "sha256": t.sha256, "package": t.package, "version": t.version,
               "advisory": t.advisory, "problems": [], "status": "quarantined"}
        try:
            if len(targets) > MAX_PER_RUN:
                raise Refused("too_many")  # so many matches at once look like a bad list: the owner decides
            _quarantine(ctx, t, rec)
        except Refused as e:
            rec["status"], rec["problems"] = "refused", [e.code]
        except ReadError as e:
            rec["status"], rec["problems"] = "refused", [e.reason]
        except OSError as e:
            rec["status"], rec["problems"] = "failed", ["denied" if e.errno in (errno.EACCES, errno.EPERM) else "error"]
        out.append(_finish(ctx, "quarantine", rec))
    return out


def _metas(ctx: HostContext) -> List[Tuple[str, dict]]:
    out = []
    base = _base(ctx)
    try:
        dates = sorted(os.listdir(base), reverse=True)
    except OSError:
        return []
    for date in dates:
        d = os.path.join(base, date)
        try:
            names = sorted(os.listdir(d), key=lambda n: (len(n), n), reverse=True)
        except OSError:
            continue
        for n in names:
            m = _FOLDER.match(n)
            if not m:
                continue
            try:
                doc = json.loads(read_text(os.path.join(d, n, _META)))
            except (ReadError, ValueError):
                continue
            if isinstance(doc, dict) and doc.get("id") == m.group(1):
                out.append((os.path.join(d, n), doc))
    return out


def listing(ctx: HostContext) -> List[Dict[str, object]]:
    return [{"id": m["id"], "path": m.get("path"), "status": m.get("status"), "time": m.get("time")} for _, m in _metas(ctx)]


def _load(ctx: HostContext, agents: List[dict]) -> List[str]:
    problems = []
    for a in agents:
        if not isinstance(a, dict) or a.get("unloaded") is not True:
            continue
        plist = a.get("plist")
        folders = (ctx.user("Library/LaunchAgents"), ctx.sys("/Library/LaunchAgents"))
        ok = isinstance(plist, str) and os.path.normpath(plist) == plist and os.path.dirname(plist) in folders and os.path.isfile(plist)
        if not ok or ctx.run([LAUNCHCTL, "bootstrap", "gui/%d" % ctx.uid, plist], timeout=60).returncode != 0:
            problems.append("bootstrap")
    return problems


def _restore(ctx: HostContext, folder: str, meta: dict, rec: dict) -> None:
    if os.geteuid() == 0:
        raise Refused("root")
    path = _allowed_path(ctx, meta.get("path"))
    rec["path"] = path
    mode = meta.get("mode")
    if not isinstance(mode, int) or isinstance(mode, bool) or not 0 <= mode <= 0o7777:
        raise Refused("unknown_id")
    parent, name = os.path.split(path)
    try:
        pfd = _open_dir(parent)
    except OSError as e:
        raise Refused("parent") from e
    qfd = -1
    opened = False
    back = False
    try:
        try:
            os.stat(name, dir_fd=pfd, follow_symlinks=False)
            raise Refused("exists")
        except FileNotFoundError:
            pass
        qfd = _open_dir(folder)
        info = os.stat(_ITEM, dir_fd=qfd, follow_symlinks=False)
        is_file = meta.get("kind") == "file"
        if info.st_ino != meta.get("ino") or not (st.S_ISREG if is_file else st.S_ISDIR)(info.st_mode):
            raise Refused("changed")
        if is_file:
            os.chmod(_ITEM, 0o500, dir_fd=qfd)
            opened = True
            fd = open_regular(_ITEM, HASH_MAX, dir_fd=qfd)
            try:
                if sha256_fd(fd) != meta.get("sha256"):
                    raise Refused("changed")
            finally:
                os.close(fd)
        os.chmod(_ITEM, mode, dir_fd=qfd)
        opened = True
        try:
            _rename(qfd, _ITEM, pfd, name)
        except OSError as e:
            raise Refused("exists") if e.errno == errno.EEXIST else e
        back = True
        meta["status"] = "restored"
        try:
            _write_meta(qfd, meta)
        except OSError:
            rec["problems"].append("error")
    finally:
        if opened and not back:
            try:
                os.chmod(_ITEM, 0, dir_fd=qfd)
            except OSError:
                pass
        for f in (qfd, pfd):
            if f >= 0:
                os.close(f)


def restore(ctx: HostContext, eid: object) -> dict:
    rec = {"id": eid if isinstance(eid, str) and _ID.match(eid) else "", "path": "", "problems": [], "status": "restored"}
    found: Optional[Tuple[str, dict]] = next(((d, m) for d, m in _metas(ctx) if rec["id"] and m["id"] == rec["id"]
                                              and m.get("status") in ("quarantined", "moving")
                                              and os.path.lexists(os.path.join(d, _ITEM))), None)
    try:
        if found is None:
            raise Refused("unknown_id")
        folder, meta = found
        _restore(ctx, folder, meta, rec)
        identity = meta.get("sha256") or "%s@%s" % (meta.get("package"), meta.get("version"))
        ctx.store.add_restored(rec["path"], identity, iso(ctx.now))
        agents = meta.get("agents")
        rec["problems"] += _load(ctx, agents if isinstance(agents, list) else [])
    except Refused as e:
        rec["status"], rec["problems"] = "refused", [e.code]
    except (OSError, ReadError) as e:
        denied = getattr(e, "errno", None) in (errno.EACCES, errno.EPERM) or getattr(e, "reason", "") == "denied"
        rec["status"], rec["problems"] = "failed", ["denied" if denied else "error"]
    return _finish(ctx, "restore", rec)
