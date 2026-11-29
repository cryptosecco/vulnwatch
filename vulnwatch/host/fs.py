"""Safe, read-only file access: no symlinks at the last step, regular files only, size caps, never secrets,
never the folders that would make macOS ask for permission or download from iCloud."""
import errno
import hashlib
import json
import os
import stat as st
import unicodedata
from typing import Dict, Iterator, List, Sequence, Tuple

from .redact import is_secret_name

TEXT_MAX = 1_000_000
HASH_MAX = 512_000_000
_DATALESS = 0x40000000  # SF_DATALESS: content lives in the cloud, reading it would download it
_HOME_BLOCKED = ("Desktop", "Documents", "Downloads", "Pictures", "Movies", "Music", ".Trash", "Library/Mobile Documents",
                 "Library/CloudStorage", "Library/Containers", "Library/Group Containers", "Library/Mail",
                 "Library/Messages", "Library/Safari", "Library/Calendars", "Library/HomeKit", "Library/Photos",
                 "Library/Application Support/AddressBook", "Library/Application Support/com.apple.TCC",
                 "Library/Metadata/CoreSpotlight")


class ReadError(Exception):
    """reason: missing, denied, symlink, not_regular, too_big, secret, protected, cloud, error."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _reason(e: OSError) -> str:
    if e.errno in (errno.ENOENT, errno.ENOTDIR):
        return "missing"
    if e.errno in (errno.EACCES, errno.EPERM):
        return "denied"
    if e.errno == errno.ELOOP:
        return "symlink"
    return "error"


def under(path: str, parent: str) -> bool:
    parent = parent.rstrip("/")
    return path == parent or path.startswith(parent + "/")


def fold(path: str) -> str:
    """Names as the disk compares them: capitals and accents written another way are the same file."""
    return unicodedata.normalize("NFD", path).casefold()


_DATA = "/System/Volumes/Data"
_PATH_MAX = 4096


def canonical(path: str) -> str:
    """One spelling per file: everything on the data volume can also be reached through /System/Volumes/Data."""
    while path[:len(_DATA) + 1].casefold() == _DATA.casefold() + "/":
        short = path[len(_DATA):]
        there = path
        while not os.path.lexists(there):
            there = os.path.dirname(there)
        try:
            same = len(there) > len(_DATA) and os.path.samefile(there, there[len(_DATA):])
        except OSError:
            same = False
        if not same:
            break
        path = short
    return path


def real_path(path: str) -> str:
    return canonical(os.path.realpath(path)) if possible(path) else path


def possible(path: str) -> bool:
    """Could there be a file with this path at all?"""
    return "\0" not in path and len(path) <= _PATH_MAX


class Guard:
    """Folders that are never entered: the owner's protected_dirs and what macOS guards with a prompt.

    They are recognised by name, however it is written, and by identity: another way to the same folder is the folder.
    """

    def __init__(self, home: str, protected: Sequence[str]):
        paths = [os.path.join(home, p) for p in _HOME_BLOCKED] + list(protected) + ["/Volumes"]
        self._names = tuple(sorted({fold(p.rstrip("/")) for p in paths} | {fold(real_path(p)) for p in paths}))
        self._ids = {i for i in map(self._id, paths) if i is not None}
        self._dirs: Dict[str, bool] = {}

    @staticmethod
    def _id(path: str):
        try:
            s = os.stat(path)
        except (OSError, ValueError):
            return None
        return s.st_dev, s.st_ino

    def _dir(self, d: str) -> bool:
        got = self._dirs.get(d)
        if got is None:
            parent = os.path.dirname(d)
            # From the top down, and no further than a protected folder: nothing inside one is ever looked at.
            got = (parent != d and self._dir(parent)) or self._id(d) in self._ids
            if len(self._dirs) < 200_000:
                self._dirs[d] = got
        return got

    def blocked(self, path: str) -> bool:
        if not possible(path):
            return False  # there is nothing there to enter
        path = canonical(os.path.normpath(path)) if path else path
        if under(path, "/.vol"):
            return True  # a path by inode: it could be anything
        folded = fold(path)
        if any(under(folded, p) for p in self._names):
            return True
        return self._dir(os.path.dirname(path)) or self._id(path) in self._ids


def loads(text: str):
    """JSON from a file anyone may have written: no endless numbers, no bottomless nesting. ValueError on both."""
    try:
        doc = json.loads(text.lstrip("\ufeff"), parse_int=lambda s: int(s) if len(s) <= 40 else 0)
    except RecursionError as e:
        raise ValueError("nested") from e
    level = [doc]
    for _ in range(100):
        level = [v for o in level for v in (o.values() if isinstance(o, dict) else o if isinstance(o, list) else ())
                 if isinstance(v, (dict, list))]
        if not level:
            return doc
    raise ValueError("nested")


def resolve(path: str, guard: Guard) -> str:
    """The real file behind a path, or ReadError when it is missing or sits in a folder we do not enter."""
    if not possible(path):
        raise ReadError("missing")
    if guard.blocked(path):
        raise ReadError("protected")
    target = real_path(path)
    if guard.blocked(target):
        raise ReadError("protected")
    if not exists(target):
        raise ReadError("missing")
    return target


def _flags(info: os.stat_result) -> int:
    return getattr(info, "st_flags", 0)


def read_head(path: str, n: int) -> bytes:
    """The first bytes of a program, whatever its size and its name."""
    fd = open_regular(path, 1 << 62, to_hash=True)
    try:
        return os.read(fd, n)
    except OSError as e:
        raise ReadError(_reason(e)) from e
    finally:
        os.close(fd)


def open_regular(path: str, max_bytes: int, dir_fd=None, to_hash: bool = False) -> int:
    """File descriptor of a regular, small enough, non-secret file. Never blocks on FIFOs, never follows a link.

    `to_hash`: an executable is hashed whatever its name, or malware could hide behind the name of a credential.
    """
    try:
        info = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
        if is_secret_name(path) and not (to_hash and st.S_ISREG(info.st_mode) and info.st_mode & 0o111):
            raise ReadError("secret")
        if st.S_ISLNK(info.st_mode):
            raise ReadError("symlink")
        if not st.S_ISREG(info.st_mode):
            raise ReadError("not_regular")
        if _flags(info) & _DATALESS:
            raise ReadError("cloud")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as e:
        raise ReadError(_reason(e)) from e
    info = os.fstat(fd)
    if not st.S_ISREG(info.st_mode) or info.st_size > max_bytes:
        os.close(fd)
        raise ReadError("too_big" if st.S_ISREG(info.st_mode) else "not_regular")
    return fd


def read_bytes(path: str, max_bytes: int = TEXT_MAX) -> bytes:
    fd = open_regular(path, max_bytes)
    try:
        with os.fdopen(fd, "rb") as f:
            data = f.read(max_bytes + 1)
    except OSError as e:
        raise ReadError(_reason(e)) from e
    if len(data) > max_bytes:
        raise ReadError("too_big")
    return data


def read_text(path: str, max_bytes: int = TEXT_MAX) -> str:
    return read_bytes(path, max_bytes).decode("utf-8", "replace")


def sha256_fd(fd: int) -> str:
    h = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            return h.hexdigest()
        h.update(chunk)


def sha256_file(path: str, max_bytes: int = HASH_MAX) -> str:
    fd = open_regular(path, max_bytes, to_hash=True)
    try:
        return sha256_fd(fd)
    except OSError as e:
        raise ReadError(_reason(e)) from e
    finally:
        os.close(fd)


def exists(path: str) -> bool:
    """False only when it is not there: a folder that cannot be searched says nothing, and that is an error."""
    try:
        os.lstat(path)
        return True
    except OSError as e:
        if _reason(e) == "missing":
            return False
        raise ReadError(_reason(e)) from e


def list_dir(path: str) -> List[os.DirEntry]:
    try:
        with os.scandir(path) as it:
            return sorted(it, key=lambda e: e.name)
    except OSError as e:
        raise ReadError(_reason(e)) from e


def walk(root: str, guard: Guard, max_depth: int, max_files: int, skip: Sequence[str] = (),
         leaves: Sequence[str] = ()) -> Iterator[Tuple[str, str]]:
    """Yield ("file", path), (reason, dir) for what is not entered, ("leaf", dir) for folders named in `leaves` and at most
    one ("limit", root). Symlinked folders are not entered."""
    left = max_files
    stack = [(root, 0)]
    while stack:
        d, depth = stack.pop()
        if guard.blocked(d):
            yield "protected", d
            continue
        try:
            entries = list_dir(d)
        except ReadError as e:
            if e.reason != "missing":
                yield e.reason, d
            continue
        subdirs = []
        for e in entries:
            if e.is_dir(follow_symlinks=False):
                if e.name in leaves:
                    yield "leaf", e.path
                elif e.name not in skip:
                    if depth < max_depth:
                        subdirs.append((e.path, depth + 1))
                    else:
                        yield "depth", e.path
            elif left <= 0:
                yield "limit", root
                return
            else:
                left -= 1
                yield "file", e.path
        stack.extend(reversed(subdirs))
