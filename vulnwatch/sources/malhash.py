"""Public lists of malware hashes, downloaded whole from GitHub and compared locally (docs/host.md says why these two).

Every file is checked against the Git blob hash of the commit it belongs to. A new version is checked whole, in memory,
and replaces the old one in a single transaction; one that loses too many hashes is not used.
"""
import hashlib
import re
from datetime import datetime
from typing import Dict, List, NamedTuple, Optional, Tuple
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
_TOTAL_MAX = 30_000_000
_MAX_FAILURES = 5
_KEEP = 0.9  # a version that loses more than a tenth of the hashes is not used
# Hashes that match files anyone has: the empty file and a lone newline.
_HARMLESS = {hashlib.sha256(b).hexdigest() for b in (b"", b"\n", b"\r\n", b"\0")}
# Files that ESET's own notes call clean or legitimate (abused by malware, not malware): VLC, ProcDump, PuTTY's plink,
# an Office component, antivirus stubs, installers' helpers, a driver. Checked on commit 8921a81.
_NOT_MALWARE = {
    "6a1f91b94bc6c7167967983a78aa1c8780decad66c278e3d7da5e8d4dbec4412", "20ae23a6793e58761a28949dec7e910ce6479ab9c2b7bcbd7a1bb4df1171c503",
    "6bb5f3a7147660db416b838893c7d0734872ada9f7db68b1d019043a1cb89397", "64bc6cf6b6e9850cea2a36cabc88982b0b936dd7f0bc169a2f6dd2a5d1e86abf",
    "02a81aea451cdfa2cd6668e3b814c4e50c6025e36b70ab972a8cc68aba5b3222", "f4c8369e4de1f12cc5a71eb5586b38fc78a9d8db2b189b8c25ef17a572d4d6b7",
    "828e81aa16b2851561fff6d3127663ea2d1d68571f06cbd732fdf5672086924d", "023d722cbbdd04e3db77de7e6e3cfeabcef21ba5b2f04c3f3a33691801dd45eb",
    "80a7ff01de553cb099452cb9fac5762caf96c0c3cd9c5ad229739da7f2a2ca72", "abbf9c57ad3068c8aafaf443297e9448e8657b6ac16e1a8bdde5ba87254708e1",
    "c57fd715bcb6d5ece60745d036496ac37e0c13f14098776c9168c0381a01409f", "63cf1e1e7ea20a69f8a6b9d16468673b92cfe2560ad1012422ec3001a7e837cf",
    "41128b82fa12379034b3c42bdecf8e3b435089f19a5d57726a2a784c25e9d91f", "dd5a6c162eff8103f6e06149faf1287feeb6dbbbb9bbca031145767fd69ce500",
    "1215584b4fa69130799f6cf5efe467f380dc68b14ed2c76f63ca6b461ad57246",
}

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
    return [(h, note) for h, note in dict(entries).items() if h not in _HARMLESS and h not in _NOT_MALWARE]


def _git_blob(body: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()


def _wanted(source: Source, tree: dict) -> Dict[str, str]:
    if tree.get("truncated") is not False:
        raise ValueError(t("incomplete file list", "elenco dei file incompleto"))
    out: Dict[str, str] = {}
    total = 0
    for x in as_list(tree.get("tree"), "tree"):
        x = as_dict(x, "tree")
        path = req_str(x.get("path"), "path")
        if x.get("type") != "blob" or not re.match(source.path_re, path) or ".." in path.split("/"):
            continue
        blob, size = x.get("sha"), x.get("size")
        if not isinstance(blob, str) or not _SHA1.match(blob) or not isinstance(size, int) or not 0 <= size <= _FILE_MAX:
            raise ValueError(t("invalid file entry", "voce di file non valida"))
        out[path] = blob
        total += size
    if not out or len(out) > _FILES_MAX or total > _TOTAL_MAX:
        raise ValueError(t("unexpected number of files or size: %d, %d", "numero di file o dimensione inattesi: %d, %d") % (len(out), total))
    return out


def _snapshot(s: Source, fetcher: Fetcher, stats: SyncStats, commit: str, wanted: Dict[str, str], known: Dict[str, str],
              old: Dict[str, Entries]) -> Optional[Dict[str, Tuple[str, Entries]]]:
    """Every file of the new version, in memory: nothing is stored until all of it has been checked."""
    out: Dict[str, Tuple[str, Entries]] = {}
    failures = 0
    for path, blob in sorted(wanted.items()):
        if known.get(path) == blob:
            out[path] = (blob, old.get(path, []))
            continue
        try:
            body = fetcher.get("%s%s/%s/%s" % (RAW, s.repo, commit, quote(path)), max_bytes=_FILE_MAX)
            stats.fetched += 1
            if _git_blob(body) != blob:
                raise ValueError(t("content does not match its Git hash", "il contenuto non corrisponde al suo hash Git"))
            out[path] = (blob, _parse(s, body))
        except (FetchError, ValueError) as e:
            failures += 1
            stats.errors.append("%s %s: %s" % (s.name, clean_text(path, 80), e))
            if failures >= _MAX_FAILURES:
                break
    if failures:
        stats.incomplete = True
        return None
    return out


def _sync_one(s: Source, fetcher: Fetcher, store: Store, now: datetime, stats: SyncStats, fresh: bool) -> None:
    doc = as_dict(fetcher.get_json("%s%s/branches/%s" % (API, s.repo, s.branch), max_bytes=2_000_000), "branch")
    stats.fetched += 1
    commit = as_dict(doc.get("commit"), "commit").get("sha")
    if not isinstance(commit, str) or not _SHA1.match(commit):
        raise ValueError(t("invalid commit", "commit non valido"))
    now_ = _one_status(store, s)
    # What is stored must be what was stored: otherwise it is downloaded again, whatever the commit says.
    known = {} if fresh or now_["tampered"] else store.hash_files(s.name)
    if known and now_["commit"] == commit:
        store.set_cursor("malhash_ok_" + s.name, iso(now))
        store.set_cursor("malhash_held_" + s.name, "")
        store.set_cursor("malhash_held_count_" + s.name, "")
        store.set_cursor("malhash_accepted_" + s.name, "")
        return
    tree = as_dict(fetcher.get_json("%s%s/git/trees/%s?recursive=1" % (API, s.repo, commit), max_bytes=_TREE_MAX), "tree")
    stats.fetched += 1
    wanted = _wanted(s, tree)
    files = _snapshot(s, fetcher, stats, commit, wanted, known, store.hash_entries(s.name))
    if files is None:
        return
    count = len({h for _, entries in files.values() for h, _ in entries})
    before, least = now_["expected"] or now_["count"], s.min_hashes
    accepted = _number(store, "malhash_accepted_" + s.name)
    if accepted:  # the owner has looked at a drop to this number, and said yes
        before, least = min(before, accepted), min(least, int(accepted * _KEEP))
    if count < max(least, 1) or count < before * _KEEP:
        # Emptied, cut down or replaced upstream: the copy in use stays, and the report says so.
        store.set_cursor("malhash_held_" + s.name, iso(now))
        store.set_cursor("malhash_held_count_" + s.name, str(count))
        raise ValueError(t("the new version has %d hashes instead of %d: not used, the previous copy stays",
                           "la nuova versione ha %d hash invece di %d: non la uso, resta la copia precedente") % (count, before))
    store.replace_hashes(s.name, files, iso(now), {
        "malhash_commit_" + s.name: commit, "malhash_ok_" + s.name: iso(now), "malhash_held_" + s.name: "", "malhash_held_count_" + s.name: "",
        "malhash_accepted_" + s.name: "", "malhash_count_" + s.name: str(count)}, "malhash_digest_" + s.name, keep_seen=not now_["tampered"])
    stats.stored += count


def _number(store: Store, cursor: str) -> int:
    value = store.get_cursor(cursor)
    return int(value) if value and value.isdigit() else 0


def accept(store: Store, name: str, count: int) -> bool:
    """The owner accepts that a list has become this short: only the number of a version that was refused, and only once."""
    if count <= 0 or not store.get_cursor("malhash_held_" + name) or _number(store, "malhash_held_count_" + name) != count:
        return False
    store.set_cursor("malhash_accepted_" + name, str(count))
    return True


def sync(fetcher: Fetcher, store: Store, now: datetime, fresh: bool = False) -> SyncStats:
    """`fresh`: download everything again, whatever the local copy says (on Sundays)."""
    stats = SyncStats("malhash")
    for s in SOURCES:
        try:
            _sync_one(s, fetcher, store, now, stats, fresh)
        except FetchError as e:
            stats.failed += 1
            stats.errors.append("%s: %s" % (s.name, e))
        except ValueError as e:
            stats.incomplete = True
            stats.errors.append("%s: %s" % (s.name, e))
    return stats


def _one_status(store: Store, s: Source) -> dict:
    count, digest = store.hash_count(s.name), store.hash_digest(s.name)
    recorded, held = store.get_cursor("malhash_digest_" + s.name), bool(store.get_cursor("malhash_held_" + s.name))
    return {"name": s.name, "url": "https://github.com/" + s.repo, "licence": s.licence, "certain": s.certain, "count": count,
            "digest": digest[:16] if count else "", "commit": store.get_cursor("malhash_commit_" + s.name) or "",
            "updated": store.get_cursor("malhash_ok_" + s.name) or "", "held": held, "held_count": _number(store, "malhash_held_count_" + s.name) if held else 0,
            "expected": _number(store, "malhash_count_" + s.name),
            # Changed here without a new version upstream, or emptied.
            "tampered": recorded is not None and recorded != digest,
            "empty": count == 0 and bool(store.hash_files(s.name))}


def status(store: Store) -> List[dict]:
    return [_one_status(store, s) for s in SOURCES]
