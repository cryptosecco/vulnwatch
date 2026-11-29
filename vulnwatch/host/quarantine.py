"""Quarantine and restore. Moves, never deletes and never copies: one atomic rename that cannot overwrite anything.

The file is identified by its open descriptor, not by its path: what is moved is checked again after the move and put
back when it is not exactly what matched. Anything uncertain (an unknown signature, a link, another name for the same
file) is left where it is and reported.
"""
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import stat as st
from typing import Dict, List, Optional, Tuple

from ..sources import iso
from . import limits
from .context import HostContext
from .fs import HASH_MAX, ReadError, loads, open_regular, read_text, real_path, sha256_fd, under
from .model import Target, local_date
from .sign import forbidden_path

MAX_PER_DAY = 10
OWN_LABEL = "local.vulnwatch"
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
_SERVICE_PATH = re.compile(r"^\s*path = (/.+?)\s*$", re.MULTILINE)
_TREE_FILES = 50_000
_TREE_BYTES = 1_000_000_000
_ITEM = "item"
_META = "meta.json"
_IN = ("quarantined", "moving", "stuck")
# Seconds, at worst.
_PRINT, _BOOT = 20, 60
_HASH, _TREE_TIME, _REPORT = 60, 180, 60


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ActionLog:
    """actions.jsonl, opened before anything moves: without a place to write it down, nothing moves."""

    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
        info = os.fstat(self.fd)
        if not st.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            self.close()
            raise OSError(errno.EINVAL, "actions.jsonl")

    def write(self, record: dict) -> None:
        data = (json.dumps(record, ensure_ascii=True) + "\n").encode("ascii")
        if os.write(self.fd, data) != len(data):
            raise OSError(errno.ENOSPC, "actions.jsonl")
        os.fsync(self.fd)

    def close(self) -> None:
        os.close(self.fd)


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
    return os.path.join(real_path(ctx.cfg.state_dir), "quarantine")


def _identity(t: Target) -> str:
    return t.sha256 or "%s@%s" % (t.package, t.version)


def _allowed_path(ctx: HostContext, path: object) -> str:
    if not isinstance(path, str) or not os.path.isabs(path) or os.path.normpath(path) != path or "\0" in path \
            or not os.path.basename(path):
        raise Refused("path")
    if forbidden_path(path, ctx.root) or forbidden_path(path):
        raise Refused("system")
    own = [real_path(p) for p in (ctx.cfg.state_dir, ctx.cfg.log_dir)] + [ctx.cfg.state_dir, ctx.cfg.log_dir, INSTALL_ROOT]
    if any(under(path, p) for p in own):
        raise Refused("own")
    return path


def _not_apple(ctx: HostContext, path: str) -> None:
    if any(ctx.signer.is_apple(p) for p in _places(path)):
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
        if os.pread(fd, 2, 0) == b"MZ":
            os.close(fd)
            raise Refused("windows")  # a Windows program does nothing here: only reported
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
            doc = loads(f.read().decode("utf-8", "replace"))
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


def _agents(ctx: HostContext, t: Target, path: str) -> List[Tuple[str, str]]:
    """The launch agents that run it, or that it is."""
    out = []
    for plist, label, program in dict.fromkeys(ctx.agents):
        inside = bool(t.package) and bool(program) and under(program, path)
        if inside or path in (program, real_path(plist)):
            out.append((plist, label))
    return out


def _places(path: str) -> List[str]:
    places, d = [path], os.path.dirname(path)
    while d not in ("/", ""):
        if _BUNDLE.search(d):
            places.append(d)
        d = os.path.dirname(d)
    return places


def _cost(ctx: HostContext, t: Target, path: str) -> float:
    """How long one move can take when everything answers as late as it may."""
    return (_TREE_TIME if t.package else _HASH) + len(_places(path)) * ctx.signer._timeout + len(_agents(ctx, t, path)) * (_PRINT + 2 * _BOOT)


def _in_time(ctx: HostContext, seconds: float) -> None:
    if ctx.until is not None and limits.clock() + seconds + _REPORT > ctx.until:
        raise Refused("no_time")


def _unload(ctx: HostContext, t: Target, path: str, problems: List[str]) -> List[dict]:
    out = []
    for plist, label in _agents(ctx, t, path):
        if under(plist, ctx.sys("/Library/LaunchDaemons")):
            problems.append("daemon")  # the system domain needs the owner's password
            continue
        if not _LABEL.match(label):
            problems.append("label")
            continue
        service = "gui/%d/%s" % (ctx.uid, label)
        if any(a["label"] == label for a in out):
            continue
        r = ctx.run([LAUNCHCTL, "print", service], timeout=_PRINT)
        gone = False
        if r.returncode == 0:
            # The label is only what the file claims: the service must have been loaded from this very file.
            m = _SERVICE_PATH.search(r.stdout or "")
            low = label.casefold()
            if low == OWN_LABEL or low.startswith("com.apple.") or not m or real_path(m.group(1)) != real_path(plist):
                problems.append("not_its_service")
                continue
            gone = ctx.run([LAUNCHCTL, "bootout", service], timeout=_BOOT).returncode == 0
            if not gone:
                problems.append("bootout")
        out.append({"plist": plist, "label": label, "unloaded": gone})
    return out


def _record(ctx: HostContext, action: str, rec: dict) -> dict:
    return dict({"time": ctx.now.isoformat(), "action": action}, **rec)


def _finish(ctx: HostContext, log: Optional[ActionLog], action: str, rec: dict) -> dict:
    try:
        if log is None:
            raise OSError(errno.EBADF, "actions.jsonl")
        log.write(_record(ctx, action, rec))
    except OSError:
        rec["problems"].append("log")
    return _record(ctx, action, rec)


def _same_volume(ctx: HostContext, info: os.stat_result) -> bool:
    return info.st_dev == os.stat(real_path(ctx.cfg.state_dir)).st_dev


def _tree(item: str) -> str:
    """Identity of a folder: every name, type, size and content in it (contents up to a budget)."""
    rows, left = [], _TREE_BYTES
    for d, dirs, files in os.walk(item, followlinks=False):
        dirs.sort()
        for n in sorted(dirs + files):
            p = os.path.join(d, n)
            rel = os.path.relpath(p, item)
            try:
                info = os.lstat(p)
                if st.S_ISLNK(info.st_mode):
                    what = "link " + os.readlink(p)
                elif st.S_ISREG(info.st_mode):
                    what = "file %d" % info.st_size
                    if info.st_size <= left:
                        left -= info.st_size
                        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                        try:
                            what += " " + sha256_fd(fd)
                        finally:
                            os.close(fd)
                else:
                    what = "type %o" % st.S_IFMT(info.st_mode)
            except OSError as e:
                what = "unreadable %s" % e.errno
            rows.append("%s\0%s" % (rel, what))
            if len(rows) > _TREE_FILES:
                raise Refused("too_big")
    return hashlib.sha256("\n".join(sorted(rows)).encode("utf-8", "surrogatepass")).hexdigest()


def _quarantine(ctx: HostContext, t: Target, rec: dict, log: ActionLog) -> None:
    if os.geteuid() == 0:
        raise Refused("root")
    path = _allowed_path(ctx, t.path)
    if t.package and "node_modules" not in os.path.dirname(path).split("/"):
        raise Refused("not_a_package")
    _in_time(ctx, _cost(ctx, t, path))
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
        if st.S_ISDIR(info.st_mode) and not _same_volume(ctx, info):
            raise Refused("other_volume")
        folder = _folder(ctx, local_date(ctx.now), t.entry_id)
        qfd = _open_dir(folder)
        tree = _tree(path) if t.package else ""
        meta = {"id": t.entry_id, "status": "moving", "path": path, "mode": st.S_IMODE(info.st_mode), "ino": info.st_ino,
                "dev": info.st_dev, "kind": "package" if t.package else "file", "sha256": t.sha256, "package": t.package,
                "version": t.version, "advisory": t.advisory, "reason": t.reason, "agents": [], "tree": tree, "time": iso(ctx.now)}
        _write_meta(qfd, meta)
        try:
            log.write(_record(ctx, "quarantine", dict(rec, status="moving", where=folder)))
        except OSError as e:
            raise Refused("log") from e
        rec["agents"] = meta["agents"] = _unload(ctx, t, path, rec["problems"])
        if meta["agents"]:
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
                meta["status"] = "stuck"
                _write_meta(qfd, meta)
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
        if folder and not moved and not os.path.lexists(os.path.join(folder, _ITEM)):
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


def _used_today(ctx: HostContext) -> int:
    """Everything moved today by any run, put back or not."""
    try:
        return sum(1 for n in os.listdir(os.path.join(_base(ctx), local_date(ctx.now))) if _FOLDER.match(n))
    except OSError:
        return 0


def run(ctx: HostContext, targets: List[Target]) -> List[dict]:
    if not targets:
        return []
    out = []
    log: Optional[ActionLog] = None
    try:
        log = ActionLog(ctx.actions_log)
    except OSError:
        pass
    # So many matches look like a bad list: the owner decides. The count is for the day, over all the runs; what the owner
    # has already put back is left alone, and does not count.
    back = [ctx.store.is_restored(t.path, _identity(t)) for t in targets]
    too_many = _used_today(ctx) + back.count(False) > MAX_PER_DAY
    for t, restored in zip(targets, back):
        rec = {"id": t.entry_id, "path": t.path, "reason": t.reason, "sha256": t.sha256, "package": t.package, "version": t.version,
               "advisory": t.advisory, "problems": [], "status": "quarantined"}
        try:
            if log is None:
                raise Refused("log")
            if restored:
                raise Refused("restored_by_owner")
            if too_many:
                raise Refused("too_many")
            _quarantine(ctx, t, rec, log)
        except Refused as e:
            rec["status"], rec["problems"] = "refused", [e.code]
        except ReadError as e:
            rec["status"], rec["problems"] = "refused", [e.reason]
        except OSError as e:
            rec["status"], rec["problems"] = "failed", ["denied" if e.errno in (errno.EACCES, errno.EPERM) else "error"]
        except Exception:  # noqa: BLE001 - the report must come out, with whatever happened in it
            rec["status"], rec["problems"] = "failed", ["error"]
        if log is None:
            out.append(_record(ctx, "quarantine", rec))
        else:
            out.append(_finish(ctx, log, "quarantine", rec))
    if log is not None:
        log.close()
    return out


def _is_it(qfd: int, meta: dict) -> bool:
    """The item is the very file, or folder, of the note, with the content that matched."""
    info = os.stat(_ITEM, dir_fd=qfd, follow_symlinks=False)
    package = meta.get("kind") == "package"
    # The device number may change at a restart; the item sits in our own folder, so the inode is enough.
    if info.st_ino != meta.get("ino") or info.st_dev != os.fstat(qfd).st_dev or not (st.S_ISDIR if package else st.S_ISREG)(info.st_mode):
        return False
    os.chmod(_ITEM, 0o700 if package else 0o500, dir_fd=qfd, follow_symlinks=False)
    if not package:
        fd = open_regular(_ITEM, HASH_MAX, dir_fd=qfd, to_hash=True)
    else:
        fd = os.open(_ITEM, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=qfd)
    try:
        t = Target("", "", "", sha256=str(meta.get("sha256")), package=str(meta.get("package")) if package else "", version=str(meta.get("version")))
        return _matches(t, fd) and (not package or _tree_at(qfd) == meta.get("tree"))
    finally:
        os.close(fd)


def _tree_at(qfd: int) -> str:
    return _tree(os.path.join(os.fsdecode(fcntl.fcntl(qfd, fcntl.F_GETPATH, b"\0" * 1024).rstrip(b"\0")), _ITEM))


def _mode(meta: dict) -> Optional[int]:
    mode = meta.get("mode")
    return mode if isinstance(mode, int) and not isinstance(mode, bool) and 0 <= mode <= 0o7777 else None


def _put_back(ctx: HostContext, qfd: int, meta: dict) -> None:
    """What was moved is not what matched: back to where it was, if nothing has taken its name."""
    parent, name = os.path.split(_allowed_path(ctx, meta.get("path")))
    pfd = _open_dir(parent)
    try:
        info, mode = os.stat(_ITEM, dir_fd=qfd, follow_symlinks=False), _mode(meta)
        if info.st_ino == meta.get("ino") and mode is not None:  # its permissions are known: they may have been taken away
            os.chmod(_ITEM, mode & 0o777, dir_fd=qfd, follow_symlinks=False)
        _rename(qfd, _ITEM, pfd, name)
    finally:
        os.close(pfd)


def _recover(ctx: HostContext, folder: str, meta: dict, rec: dict) -> None:
    agents = meta.get("agents")
    agents = agents if isinstance(agents, list) else []
    qfd = _open_dir(folder)
    try:
        if os.path.lexists(os.path.join(folder, _ITEM)):
            _in_time(ctx, (_TREE_TIME if meta.get("kind") == "package" else _HASH) + len(agents) * _BOOT)
            if _is_it(qfd, meta):
                os.chmod(_ITEM, 0, dir_fd=qfd, follow_symlinks=False)
                meta["status"] = "quarantined"
                _write_meta(qfd, meta)
                return
            try:
                _put_back(ctx, qfd, meta)
            except (OSError, Refused):
                meta["status"] = "stuck"
                _write_meta(qfd, meta)
                rec["status"] = "failed"
                rec["problems"].append("stuck")
                return
            rec["status"] = "put back"
            rec["problems"].append("changed")
        else:
            _in_time(ctx, len(agents) * _BOOT)
            rec["status"] = "not moved"
        rec["problems"] += _load(ctx, agents)
    finally:
        os.close(qfd)
    _discard(folder)


def recover(ctx: HostContext) -> List[dict]:
    """A run that was killed halfway: what had been moved is checked and closed, or put back; agents that had only been
    unloaded are loaded again. Everything that happened is an action of the report."""
    out = []
    for folder, meta in _metas(ctx):
        if meta.get("status") != "moving":
            continue
        rec = {"id": meta["id"], "path": meta["path"] if isinstance(meta.get("path"), str) else "", "reason": "", "problems": [],
               "status": "quarantined", "where": folder}
        log: Optional[ActionLog] = None
        try:
            log = ActionLog(ctx.actions_log)
            _recover(ctx, folder, meta, rec)
        except Refused as e:
            rec["status"], rec["problems"] = "failed", [e.code]
        except Exception:  # noqa: BLE001
            rec["status"], rec["problems"] = "failed", ["log" if log is None else "error"]
        if log is None:
            out.append(_record(ctx, "recover", rec))
        else:
            out.append(_finish(ctx, log, "recover", rec))
            log.close()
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
                doc = loads(read_text(os.path.join(d, n, _META)))
            except (ReadError, ValueError):
                continue
            if isinstance(doc, dict) and doc.get("id") == m.group(1):
                out.append((os.path.join(d, n), doc))
    return out


def listing(ctx: HostContext) -> List[Dict[str, object]]:
    """What can be put back, a move interrupted halfway included."""
    return [{"id": m["id"], "path": m.get("path"), "status": m.get("status"), "time": m.get("time"), "kind": m.get("kind"), "where": d} for d, m in _metas(ctx)
            if m.get("status") in _IN and os.path.lexists(os.path.join(d, _ITEM))]


def _load(ctx: HostContext, agents: List[dict]) -> List[str]:
    problems = []
    for a in agents:
        if not isinstance(a, dict) or a.get("unloaded") is not True:
            continue
        plist = a.get("plist")
        folders = (ctx.user("Library/LaunchAgents"), ctx.sys("/Library/LaunchAgents"))
        ok = isinstance(plist, str) and os.path.normpath(plist) == plist and os.path.dirname(plist) in folders and os.path.isfile(plist)
        if not ok or ctx.run([LAUNCHCTL, "bootstrap", "gui/%d" % ctx.uid, plist], timeout=_BOOT).returncode != 0:
            problems.append("bootstrap")
    return problems


def _restore(ctx: HostContext, folder: str, meta: dict, rec: dict) -> None:
    if os.geteuid() == 0:
        raise Refused("root")
    path = _allowed_path(ctx, meta.get("path"))
    rec["path"] = path
    mode = _mode(meta)
    if mode is None:
        raise Refused("unknown_id")
    stuck = meta.get("status") == "stuck"  # moved by mistake: it goes back with the content it has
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
        if stuck:
            pass
        elif info.st_ino != meta.get("ino") or not (st.S_ISREG if is_file else st.S_ISDIR)(info.st_mode):
            raise Refused("changed")
        elif is_file:
            os.chmod(_ITEM, 0o500, dir_fd=qfd, follow_symlinks=False)
            opened = True
            fd = open_regular(_ITEM, HASH_MAX, dir_fd=qfd)
            try:
                if sha256_fd(fd) != meta.get("sha256"):
                    raise Refused("changed")
            finally:
                os.close(fd)
        elif meta.get("tree"):
            os.chmod(_ITEM, 0o700, dir_fd=qfd, follow_symlinks=False)
            opened = True
            if _tree(os.path.join(folder, _ITEM)) != meta["tree"]:
                raise Refused("changed")
        if not stuck:
            # Only the ordinary permissions: special bits (setuid) are not given back.
            os.chmod(_ITEM, mode & 0o777, dir_fd=qfd, follow_symlinks=False)
            opened = True
        elif info.st_ino == meta.get("ino") and (info.st_mode ^ mode) & 0o777:
            os.chmod(_ITEM, mode & 0o777, dir_fd=qfd, follow_symlinks=False)  # the very file: looking at it had changed them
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
                os.chmod(_ITEM, 0, dir_fd=qfd, follow_symlinks=False)
            except OSError:
                pass
        for f in (qfd, pfd):
            if f >= 0:
                os.close(f)


def restore(ctx: HostContext, eid: object) -> dict:
    rec = {"id": eid if isinstance(eid, str) and _ID.match(eid) else "", "path": "", "problems": [], "status": "restored"}
    try:
        log: Optional[ActionLog] = ActionLog(ctx.actions_log)
    except OSError:
        log = None
    found: Optional[Tuple[str, dict]] = next(((d, m) for d, m in _metas(ctx) if rec["id"] and m["id"] == rec["id"]
                                              and m.get("status") in _IN
                                              and os.path.lexists(os.path.join(d, _ITEM))), None)
    try:
        if found is None:
            raise Refused("unknown_id")
        folder, meta = found
        stuck = meta.get("status") == "stuck"
        _restore(ctx, folder, meta, rec)
        if not stuck:
            identity = meta.get("sha256") or "%s@%s" % (meta.get("package"), meta.get("version"))
            ctx.store.add_restored(rec["path"], identity, iso(ctx.now))
        agents = meta.get("agents")
        rec["problems"] += _load(ctx, agents if isinstance(agents, list) else [])
    except Refused as e:
        rec["status"], rec["problems"] = "refused", [e.code]
    except (OSError, ReadError) as e:
        denied = getattr(e, "errno", None) in (errno.EACCES, errno.EPERM) or getattr(e, "reason", "") == "denied"
        rec["status"], rec["problems"] = "failed", ["denied" if denied else "error"]
    out = _finish(ctx, log, "restore", rec)
    if log is not None:
        log.close()
    return out
