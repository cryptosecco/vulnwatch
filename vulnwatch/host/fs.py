"""Safe, read-only file access: no symlinks at the last step, regular files only, size caps, never secrets,
never the folders that would make macOS ask for permission or download from iCloud."""
import errno
import hashlib
import os
import stat as st
from typing import Iterator, List, Sequence, Tuple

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


class Guard:
    """Folders that are never entered: the owner's protected_dirs and what macOS guards with a prompt."""

    def __init__(self, home: str, protected: Sequence[str]):
        paths = [os.path.join(home, p) for p in _HOME_BLOCKED] + list(protected) + ["/Volumes"]
        self._paths = tuple(sorted({p.rstrip("/") for p in paths} | {os.path.realpath(p) for p in paths}))

    def blocked(self, path: str) -> bool:
        return any(under(path, p) for p in self._paths)


def resolve(path: str, guard: Guard) -> str:
    """The real file behind a path, or ReadError when it is missing or sits in a folder we do not enter."""
    if guard.blocked(path):
        raise ReadError("protected")
    real = os.path.realpath(path)
    if guard.blocked(real):
        raise ReadError("protected")
    if not os.path.lexists(real):
        raise ReadError("missing")
    return real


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
        if getattr(info, "st_flags", 0) & _DATALESS:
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


def list_dir(path: str) -> List[os.DirEntry]:
    try:
        with os.scandir(path) as it:
            return sorted(it, key=lambda e: e.name)
    except OSError as e:
        raise ReadError(_reason(e)) from e


def walk(root: str, guard: Guard, max_depth: int, max_files: int, skip: Sequence[str] = ()) -> Iterator[Tuple[str, str]]:
    """Yield ("file", path), ("denied", dir) and at most one ("limit", root). Symlinked folders are not entered."""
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
                if e.name not in skip:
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
