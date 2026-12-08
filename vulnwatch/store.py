"""Local archive (sqlite). Its content is untrusted data: nothing here is a cached security verdict."""
import fcntl
import hashlib
import json
import os
import sqlite3
import uuid
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from .host import baseline
from .i18n import t
from .model import (
    Advisory,
    AuditResult,
    Finding,
    advisory_from_dict,
    audit_from_dict,
    finding_from_dict,
    to_dict,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (source TEXT NOT NULL, id TEXT NOT NULL, doc TEXT NOT NULL,
    fetched_at TEXT NOT NULL, PRIMARY KEY (source, id));
CREATE TABLE IF NOT EXISTS cursors (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending (kind TEXT NOT NULL, key TEXT NOT NULL, seq INTEGER NOT NULL,
    PRIMARY KEY (kind, key));
CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT,
    status TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS findings (run_id TEXT NOT NULL, finding_id TEXT NOT NULL, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audits (run_id TEXT NOT NULL, finding_id TEXT NOT NULL, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ignores (finding_id TEXT PRIMARY KEY, reason TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hash_files (source TEXT NOT NULL, path TEXT NOT NULL, blob TEXT NOT NULL, fetched_at TEXT NOT NULL,
    PRIMARY KEY (source, path));
CREATE TABLE IF NOT EXISTS hashes (sha256 TEXT NOT NULL, source TEXT NOT NULL, path TEXT NOT NULL, note TEXT NOT NULL,
    first_seen TEXT NOT NULL, PRIMARY KEY (sha256, source, path));
CREATE TABLE IF NOT EXISTS host_base (date TEXT PRIMARY KEY, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS host_restored (path TEXT NOT NULL, identity TEXT NOT NULL, restored_at TEXT NOT NULL,
    PRIMARY KEY (path, identity));
CREATE TABLE IF NOT EXISTS host_ignored (entry_id TEXT PRIMARY KEY, ignore_id TEXT NOT NULL, doc TEXT NOT NULL);
"""


class BaseUnreadable(ValueError):
    """The baseline of the host check of this date is damaged."""


def _base_doc(text: object) -> Optional[List[dict]]:
    """A stored baseline, or None if it is not one."""
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return None
    return doc if isinstance(doc, list) else None


class Store:
    def __init__(self, path: str):
        # The check of this Mac runs in a process of its own: neither waits for the other for long, neither fails at once.
        self._db = sqlite3.connect(path, timeout=60)
        try:
            columns = [r[1] for r in self._db.execute("PRAGMA table_info(hashes)")]
            if columns and "first_seen" not in columns:  # public data of an older layout: downloaded again
                self._db.executescript("DROP TABLE hashes; DROP TABLE IF EXISTS hash_files;")
            self._db.executescript(_SCHEMA)
            self._db.commit()
        except sqlite3.DatabaseError:
            self._db.close()
            raise

    def close(self) -> None:
        self._db.close()

    # advisories
    def put_advisory(self, adv: Advisory, fetched_at: str) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO advisories (source, id, doc, fetched_at) VALUES (?, ?, ?, ?)",
            (adv.source, adv.id, json.dumps(to_dict(adv)), fetched_at),
        )
        self._db.commit()

    def put_advisories(self, advs: Iterable[Advisory], fetched_at: str) -> None:
        self._db.executemany(
            "INSERT OR REPLACE INTO advisories (source, id, doc, fetched_at) VALUES (?, ?, ?, ?)",
            ((a.source, a.id, json.dumps(to_dict(a)), fetched_at) for a in advs),
        )
        self._db.commit()

    def get_advisory(self, source: str, id_: str) -> Optional[Advisory]:
        row = self._db.execute("SELECT doc FROM advisories WHERE source = ? AND id = ?", (source, id_)).fetchone()
        return advisory_from_dict(json.loads(row[0])) if row else None

    def has_advisory(self, source: str, id_: str) -> bool:
        return self._db.execute("SELECT 1 FROM advisories WHERE source = ? AND id = ?", (source, id_)).fetchone() is not None

    def advisories(self, source: Optional[str] = None, id_prefix: Optional[str] = None) -> Iterator[Advisory]:
        if source is None:
            cur = self._db.execute("SELECT doc FROM advisories ORDER BY source, id")
        elif id_prefix:
            cur = self._db.execute("SELECT doc FROM advisories WHERE source = ? AND substr(id, 1, ?) = ? ORDER BY id",
                                   (source, len(id_prefix), id_prefix))
        else:
            cur = self._db.execute("SELECT doc FROM advisories WHERE source = ? ORDER BY id", (source,))
        for (doc,) in cur:
            yield advisory_from_dict(json.loads(doc))

    # cursors
    def get_cursor(self, name: str) -> Optional[str]:
        row = self._db.execute("SELECT value FROM cursors WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def set_cursor(self, name: str, value: str) -> None:
        self._db.execute("INSERT OR REPLACE INTO cursors (name, value) VALUES (?, ?)", (name, value))
        self._db.commit()

    # pending queue
    def queue(self, kind: str, key: str) -> None:
        self._db.execute(
            "INSERT OR IGNORE INTO pending (kind, key, seq) "
            "VALUES (?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM pending))",
            (kind, key),
        )
        self._db.commit()

    def pending(self, kind: str, limit: int) -> List[str]:
        rows = self._db.execute("SELECT key FROM pending WHERE kind = ? ORDER BY seq LIMIT ?", (kind, limit))
        return [r[0] for r in rows]

    def done(self, kind: str, key: str) -> None:
        self._db.execute("DELETE FROM pending WHERE kind = ? AND key = ?", (kind, key))
        self._db.commit()

    # runs and findings
    def start_run(self, started_at: str) -> str:
        run_id = uuid.uuid4().hex[:12]
        self._db.execute("INSERT INTO runs (run_id, started_at) VALUES (?, ?)", (run_id, started_at))
        self._db.commit()
        return run_id

    def finish_run(self, run_id: str, status: str, summary: dict) -> None:
        self._db.execute(
            "UPDATE runs SET finished_at = datetime('now'), status = ?, summary = ? WHERE run_id = ?",
            (status, json.dumps(summary), run_id),
        )
        self._db.commit()

    def save_findings(self, run_id: str, findings: List[Finding], audits: Dict[str, AuditResult]) -> None:
        self._db.executemany(
            "INSERT INTO findings (run_id, finding_id, doc) VALUES (?, ?, ?)",
            [(run_id, f.id, json.dumps(to_dict(f))) for f in findings],
        )
        self._db.executemany(
            "INSERT INTO audits (run_id, finding_id, doc) VALUES (?, ?, ?)",
            [(run_id, fid, json.dumps(to_dict(a))) for fid, a in audits.items()],
        )
        self._db.commit()

    def last_run(self) -> Optional[Dict[str, Optional[str]]]:
        row = self._db.execute(
            "SELECT started_at, finished_at, status FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
        return None if row is None else {"started_at": row[0], "finished_at": row[1], "status": row[2]}

    def has_completed_run(self) -> bool:
        return self._latest_run() is not None

    def pending_count(self) -> int:
        return int(self._db.execute("SELECT COUNT(*) FROM pending").fetchone()[0])

    def _latest_run(self) -> Optional[str]:
        row = self._db.execute(
            "SELECT run_id FROM runs WHERE status IN ('ok', 'partial') ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else None

    def latest_findings(self) -> Tuple[Optional[str], List[Finding], Dict[str, AuditResult]]:
        run_id = self._latest_run()
        if run_id is None:
            return None, [], {}
        fs = [finding_from_dict(json.loads(d)) for (d,) in
              self._db.execute("SELECT doc FROM findings WHERE run_id = ? ORDER BY rowid", (run_id,))]
        audits = {fid: audit_from_dict(json.loads(d)) for fid, d in
                  self._db.execute("SELECT finding_id, doc FROM audits WHERE run_id = ?", (run_id,))}
        return run_id, fs, audits

    def find(self, fid: str) -> Optional[Finding]:
        _, fs, _ = self.latest_findings()
        return next((f for f in fs if f.id == fid), None)

    # ignores
    def add_ignore(self, fid: str, reason: str, created_at: str) -> None:
        """An entry of the host check is ignored as the last check found it: those places, with that content.

        If the last baseline cannot be read nobody knows what the entry covers: nothing is written (BaseUnreadable),
        unless the id is of a vulnerability, which has nothing to do with it."""
        row = self._db.execute("SELECT date, doc FROM host_base ORDER BY rowid DESC LIMIT 1").fetchone()
        seen = []
        if row is not None:
            doc = _base_doc(row[1])
            if doc is None and self.find(fid) is None:
                raise BaseUnreadable(row[0])
            before, old, _, skipped = self.host_base(row[0])
            seen = baseline.covered(fid, doc or [], old, before is None and skipped is None, self.host_ignores())
        with self._db:
            self._db.execute("INSERT OR REPLACE INTO ignores (finding_id, reason, created_at) VALUES (?, ?, ?)", (fid, reason, created_at))
            self._db.executemany("INSERT OR REPLACE INTO host_ignored (entry_id, ignore_id, doc) VALUES (?, ?, ?)",
                                 [(e.id, fid, json.dumps([e.fingerprint, e.severity])) for e in seen])

    def ignores(self) -> Dict[str, str]:
        return {fid: reason for fid, reason in self._db.execute("SELECT finding_id, reason FROM ignores")}

    def host_ignores(self) -> Dict[str, Tuple[str, str, str]]:
        """Entry id -> (fingerprint, severity, reason) of what is ignored on this Mac."""
        out: Dict[str, Tuple[str, str, str]] = {}
        for i, doc, reason in self._db.execute(
                "SELECT h.entry_id, h.doc, i.reason FROM host_ignored h JOIN ignores i ON i.finding_id = h.ignore_id"):
            try:
                fp, severity = json.loads(doc)
            except (TypeError, ValueError):  # damaged: it ignores nothing
                continue
            out[i] = (str(fp), str(severity), reason)
        return out

    # malware hash lists
    def hash_files(self, source: str) -> Dict[str, str]:
        return dict(self._db.execute("SELECT path, blob FROM hash_files WHERE source = ?", (source,)))

    def put_hash_file(self, source: str, path: str, blob: str, entries: Iterable[Tuple[str, str]], fetched_at: str) -> None:
        with self._db:
            self._put_hash_file(source, path, blob, entries, fetched_at, self._first_seen(source))

    def _first_seen(self, source: str) -> Dict[str, str]:
        return dict(self._db.execute("SELECT sha256, MIN(first_seen) FROM hashes WHERE source = ? GROUP BY sha256", (source,)))

    def _put_hash_file(self, source, path, blob, entries, fetched_at, seen: Dict[str, str]) -> None:
        self._db.execute("DELETE FROM hashes WHERE source = ? AND path = ?", (source, path))
        self._db.executemany("INSERT OR REPLACE INTO hashes (sha256, source, path, note, first_seen) VALUES (?, ?, ?, ?, ?)",
                             [(h, source, path, note, seen.get(h, fetched_at)) for h, note in entries])
        self._db.execute("INSERT OR REPLACE INTO hash_files (source, path, blob, fetched_at) VALUES (?, ?, ?, ?)",
                         (source, path, blob, fetched_at))

    def replace_hashes(self, source: str, files: Dict[str, Tuple[str, List[Tuple[str, str]]]], fetched_at: str,
                       cursors: Dict[str, str], digest_cursor: str, keep_seen: bool = True) -> None:
        """A whole list at once, or nothing: {path: (blob, entries)}. The day each hash was first seen is kept, unless what
        is stored cannot be trusted: then all of it is as new as today."""
        with self._db:
            seen = self._first_seen(source) if keep_seen else {}
            self._db.execute("DELETE FROM hashes WHERE source = ?", (source,))
            self._db.execute("DELETE FROM hash_files WHERE source = ?", (source,))
            for path, (blob, entries) in files.items():
                self._put_hash_file(source, path, blob, entries, fetched_at, seen)
            self._db.executemany("INSERT OR REPLACE INTO cursors (name, value) VALUES (?, ?)",
                                 list(cursors.items()) + [(digest_cursor, self.hash_digest(source))])

    def hash_digest(self, source: str) -> str:
        """One number for a whole list: the same hashes, in the same files, seen first on the same days, and nothing else."""
        h = hashlib.sha256()
        for row in self._db.execute("SELECT sha256, path, first_seen FROM hashes WHERE source = ? ORDER BY sha256, path", (source,)):
            h.update(("%s\0%s\0%s\n" % row).encode("utf-8", "surrogatepass"))
        return h.hexdigest()

    def hash_entries(self, source: str) -> Dict[str, List[Tuple[str, str]]]:
        out: Dict[str, List[Tuple[str, str]]] = {}
        for path, h, note in self._db.execute("SELECT path, sha256, note FROM hashes WHERE source = ? ORDER BY path, sha256", (source,)):
            out.setdefault(path, []).append((h, note))
        return out

    def hash_count(self, source: str) -> int:
        return int(self._db.execute("SELECT COUNT(DISTINCT sha256) FROM hashes WHERE source = ?", (source,)).fetchone()[0])

    def known_hashes(self) -> Dict[str, List[Tuple[str, str, str, str]]]:
        """sha256 -> (list, file of the list, note, day first seen)."""
        out: Dict[str, List[Tuple[str, str, str, str]]] = {}
        for h, source, path, note, seen in self._db.execute(
                "SELECT sha256, source, path, note, first_seen FROM hashes ORDER BY source, path"):
            out.setdefault(h, []).append((source, path, note, seen))
        return out

    # baseline of the host check, one per day
    def host_base(self, before: str) -> Tuple[Optional[str], List[dict], str, Optional[str]]:
        """The newest baseline older than `before` (a second run on the same day compares with the same one), its SHA-256,
        and the newest one that could not be read and was passed over.

        One that cannot be read is passed over for the one before it: more looks new, nothing looks known. The report
        gives the date and the SHA-256 of the one used, and says which one it skipped."""
        skipped = None
        for date, text in self._db.execute("SELECT date, doc FROM host_base WHERE date < ? ORDER BY date DESC", (before,)).fetchall():
            doc = _base_doc(text)
            if doc is not None:
                return date, doc, hashlib.sha256(text.encode("utf-8")).hexdigest(), skipped
            skipped = skipped or date
        return None, [], "", skipped

    @staticmethod
    def base_sha256(entries: List[dict]) -> str:
        return hashlib.sha256(json.dumps(entries, sort_keys=True).encode("utf-8")).hexdigest()

    def save_host_base(self, date: str, entries: List[dict], keep: int = 14) -> None:
        with self._db:
            self._db.execute("INSERT OR REPLACE INTO host_base (date, doc) VALUES (?, ?)", (date, json.dumps(entries, sort_keys=True)))
            self._db.execute("DELETE FROM host_base WHERE date NOT IN (SELECT date FROM host_base ORDER BY date DESC LIMIT ?)", (keep,))

    def malicious_records(self, packages: Iterable[str]) -> List[Advisory]:
        """OSV's MAL records that name one of these packages, read at once: no cursor stays open on the archive."""
        out: List[Advisory] = []
        for name in packages:
            rows = self._db.execute("SELECT doc FROM advisories WHERE source = 'osv' AND substr(id, 1, 4) = 'MAL-' AND instr(doc, ?) > 0",
                                    (json.dumps(name),)).fetchall()
            out += [advisory_from_dict(json.loads(d)) for (d,) in rows]
        return out

    # what the owner put back from quarantine is not moved again
    def add_restored(self, path: str, identity: str, restored_at: str) -> None:
        with self._db:
            self._db.execute("INSERT OR REPLACE INTO host_restored (path, identity, restored_at) VALUES (?, ?, ?)",
                             (json.dumps(path), identity, restored_at))

    def is_restored(self, path: str, identity: str) -> bool:
        return self._db.execute("SELECT 1 FROM host_restored WHERE path = ? AND identity = ?",
                                (json.dumps(path), identity)).fetchone() is not None

    def state_numbers(self) -> Dict[str, dict]:
        """How many, and a digest, of what the owner ignores and of what they put back: to be kept outside this Mac."""
        out = {}
        for name, query, more in (("ignores", "SELECT finding_id, reason, created_at FROM ignores", "SELECT entry_id, ignore_id, doc FROM host_ignored"),
                                  ("restored", "SELECT path, identity, restored_at FROM host_restored", None)):
            rows = sorted(json.dumps(row) for row in self._db.execute(query))
            covered = sorted(json.dumps(row) for row in self._db.execute(more)) if more else []
            out[name] = {"count": len(rows), "digest": hashlib.sha256("\n".join(rows + covered).encode("utf-8")).hexdigest()[:16]}
        return out


class AlreadyRunning(Exception):
    pass


class RunLock:
    def __init__(self, path: str):
        self.path = path
        self._fd: Optional[int] = None

    def __enter__(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise AlreadyRunning(t("already running", "già in esecuzione"))
        self._fd = fd
        try:
            os.utime(self.path, None)  # the lock's age tells how long the current run has been going
        except OSError:
            pass
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None
        return False
