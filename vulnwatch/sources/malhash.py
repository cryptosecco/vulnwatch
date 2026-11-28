"""Public lists of malware hashes, downloaded whole from GitHub and compared locally (docs/host.md says why these two).

Every file is checked against the Git blob hash of the commit it belongs to; a list that shrinks suddenly is refused.
"""
import hashlib
import re
from datetime import datetime
from typing import Dict, List, NamedTuple, Tuple
from urllib.parse import quote

from ..i18n import t
from ..net import Fetcher, FetchError
from ..sanitize import clean_text
from ..store import Store
from . import SyncStats, as_dict, as_list, iso, req_str

API = "https://api.github.com/repos/"
RAW = "https://raw.githubusercontent.com/"
_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_FILE_MAX = 5_000_000
_TREE_MAX = 30_000_000
_FILES_MAX = 2000
_MAX_FAILURES = 5
# Hashes that match files anyone has: the empty file and a lone newline.
_HARMLESS = {hashlib.sha256(b).hexdigest() for b in (b"", b"\n", b"\r\n", b"\0")}

Entries = List[Tuple[str, str]]


class Source(NamedTuple):
    name: str
    repo: str
    branch: str
    path_re: str
    certain: bool   # every entry is declared a malware sample: the only kind that can be quarantined
    licence: str
    min_hashes: int


SOURCES = (
    Source("eset", "eset/malware-ioc", "master", r"^(?:[A-Za-z0-9_.+-][A-Za-z0-9_.+ -]*/){1,5}samples\.sha256$", True,
           "BSD-2-Clause", 3000),
    Source("signature-base", "Neo23x0/signature-base", "master", r"^iocs/hash-iocs\.txt$", False, "Detection Rule License 1.1", 500),
)


def certain(name: str) -> bool:
    return any(s.name == name and s.certain for s in SOURCES)


def _parse_plain(text: str) -> Entries:
    out = []
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        if not _SHA256.match(line):
            raise ValueError(t("malformed line", "riga malformata"))
        out.append((line, ""))
    return out


def _parse_commented(text: str) -> Entries:
    out = []
    for line in text.splitlines():
        h, sep, note = line.strip().partition(";")
        if sep and _SHA256.match(h.lower()):  # MD5 and SHA-1 entries are too weak to accuse a file
            out.append((h.lower(), clean_text(note, 160)))
    return out


def _parse(source: Source, body: bytes) -> Entries:
    text = body.decode("utf-8", "replace")
    entries = _parse_plain(text) if source.certain else _parse_commented(text)
    return [(h, note) for h, note in dict(entries).items() if h not in _HARMLESS]


def _git_blob(body: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()


def _wanted(source: Source, tree: dict) -> Dict[str, str]:
    if tree.get("truncated") is not False:
        raise ValueError(t("incomplete file list", "elenco dei file incompleto"))
    out: Dict[str, str] = {}
    for x in as_list(tree.get("tree"), "tree"):
        x = as_dict(x, "tree")
        path = req_str(x.get("path"), "path")
        if x.get("type") != "blob" or not re.match(source.path_re, path) or ".." in path.split("/"):
            continue
        blob, size = x.get("sha"), x.get("size")
        if not isinstance(blob, str) or not _SHA1.match(blob) or not isinstance(size, int) or not 0 <= size <= _FILE_MAX:
            raise ValueError(t("invalid file entry", "voce di file non valida"))
        out[path] = blob
    if not out or len(out) > _FILES_MAX:
        raise ValueError(t("unexpected number of files: %d", "numero di file inatteso: %d") % len(out))
    return out


def _sync_one(s: Source, fetcher: Fetcher, store: Store, now: datetime, stats: SyncStats) -> None:
    doc = as_dict(fetcher.get_json("%s%s/branches/%s" % (API, s.repo, s.branch), max_bytes=2_000_000), "branch")
    stats.fetched += 1
    commit = as_dict(doc.get("commit"), "commit").get("sha")
    if not isinstance(commit, str) or not _SHA1.match(commit):
        raise ValueError(t("invalid commit", "commit non valido"))
    known = store.hash_files(s.name)
    if known and store.get_cursor("malhash_commit_" + s.name) == commit:
        store.set_cursor("malhash_ok_" + s.name, iso(now))
        return
    tree = as_dict(fetcher.get_json("%s%s/git/trees/%s?recursive=1" % (API, s.repo, commit), max_bytes=_TREE_MAX), "tree")
    stats.fetched += 1
    wanted = _wanted(s, tree)
    if len(wanted) * 2 < len(known):
        raise ValueError(t("the list shrank from %d to %d files: kept the old one",
                           "la lista è scesa da %d a %d file: tengo quella vecchia") % (len(known), len(wanted)))
    failures = 0
    for path, blob in sorted(wanted.items()):
        if known.get(path) == blob:
            continue
        try:
            body = fetcher.get("%s%s/%s/%s" % (RAW, s.repo, commit, quote(path)), max_bytes=_FILE_MAX)
            stats.fetched += 1
            if _git_blob(body) != blob:
                raise ValueError(t("content does not match its Git hash", "il contenuto non corrisponde al suo hash Git"))
            entries = _parse(s, body)
        except (FetchError, ValueError) as e:
            failures += 1
            stats.errors.append("%s %s: %s" % (s.name, clean_text(path, 80), e))
            if failures >= _MAX_FAILURES:
                break
            continue
        store.put_hash_file(s.name, path, blob, entries, iso(now))
        stats.stored += len(entries)
    if failures:
        stats.incomplete = True
        return
    for path in set(known) - set(wanted):
        store.drop_hash_file(s.name, path)
    count = store.hash_count(s.name)
    if count < s.min_hashes:
        raise ValueError(t("only %d hashes", "solo %d hash") % count)
    store.set_cursor("malhash_commit_" + s.name, commit)
    store.set_cursor("malhash_ok_" + s.name, iso(now))


def sync(fetcher: Fetcher, store: Store, now: datetime) -> SyncStats:
    stats = SyncStats("malhash")
    for s in SOURCES:
        try:
            _sync_one(s, fetcher, store, now, stats)
        except FetchError as e:
            stats.failed += 1
            stats.errors.append("%s: %s" % (s.name, e))
        except ValueError as e:
            stats.incomplete = True
            stats.errors.append("%s: %s" % (s.name, e))
    return stats


def status(store: Store) -> List[dict]:
    return [{"name": s.name, "url": "https://github.com/" + s.repo, "licence": s.licence, "certain": s.certain,
             "count": store.hash_count(s.name), "commit": store.get_cursor("malhash_commit_" + s.name) or "",
             "updated": store.get_cursor("malhash_ok_" + s.name) or ""} for s in SOURCES]
