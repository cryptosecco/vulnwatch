"""What runs by itself (hooks, launch agents, cron): its content is read, fingerprinted and compared, wherever it is."""
import os
from typing import Dict, List, Optional, Sequence, Tuple

from . import limits
from .commands import Script
from .common import is_macho, program_reasons, worst_of
from .context import HostContext
from .fs import TEXT_MAX, ReadError, fold, read_head, read_text, resolve, sha256_file
from .model import CheckResult, HostEntry, at_least
from .patterns import fingerprint, scan
from .redact import digest, fingerprint_text, is_secret_name
from .sign import system_path

# Legitimate in the owner's own scripts: serious when it appears or changes, worth a look while it stays as it was.
_LATER = {"bot_endpoint": "medium"}
_BUMP = {"low": "medium", "medium": "high"}
_SLASHES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".php", ".scpt", ".json", ".jsonc", ".go", ".rs", ".swift", ".java")


def has_slash_comments(path: str) -> bool:
    return path.lower().endswith(_SLASHES)


# Read at every start and obeyed as they are: a text that describes an attack is not excused in them.
OBEYED = ("claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", "soul.md", "instructions.md", ".cursorrules",
          ".windsurfrules", "copilot-instructions.md")


def _obeyed(path: str) -> bool:
    folder, name = os.path.split(path)
    return fold(name) in OBEYED or fold(os.path.basename(folder)) == "rules"


def text_hits(ctx: HostContext, r: CheckResult, check: str, path: str, text: str, context: str, auto: bool) -> None:
    """One entry per kind of pattern in a file. `auto`: it runs without anyone asking, so everything counts for more."""
    found: Dict[str, List] = {}
    for h in scan(text, context, has_slash_comments(path), not _obeyed(path)):
        found.setdefault(h.code, []).append(h)
    content = fingerprint_text(text) if found else ""
    for code, hs in sorted(found.items()):
        severity = worst_of(h.severity for h in hs)
        severity = _BUMP.get(severity, severity) if auto else severity
        later = _LATER.get(code, "")
        key = "%s|%s" % (ctx.show(path), code)
        r.entries.append(HostEntry(check, "text_pattern", key, severity,
                                   os.path.basename(path), path, fingerprint(text, hs), (code,), tuple(h.line for h in hs)[:20],
                                   group=digest(code, content), later=later if later and at_least(severity, later) else "",
                                   twin=ctx.twin(key, path)))


class Runs:
    def __init__(self, ctx: HostContext, r: CheckResult, check: str):
        self.ctx, self.r, self.check = ctx, r, check
        self.done: set = set()

    def all(self, kind: str, owner: str, found: Sequence[Script], judged: bool = False) -> List[Tuple[str, str]]:
        """Follow the scripts of one command. Returns reasons for the entry that runs them."""
        reasons: List[Tuple[str, str]] = []
        for s in found:
            if s.path is None:
                reasons.append(("unresolved_script", "medium"))
                self.r.unseen.append((kind, owner, "unresolved"))
                continue
            if s.guess:
                reasons.append(("default_path", "info"))
            if not self._system(s.path):
                reasons += [x for x in self.one(kind, s.path, judged) if not (s.guess and x[0] == "missing_program")]
        return reasons

    def _system(self, path: str) -> bool:
        return system_path(path, self.ctx.root) or system_path(path)

    def one(self, kind: str, path: str, judged: bool = False) -> List[Tuple[str, str]]:
        """Read one script or program. `judged`: place and signature are already in the entry that runs it."""
        try:
            real = resolve(path, self.ctx.guard)
        except ReadError as e:
            if e.reason == "missing":
                return [("missing_program", "low")]
            self.r.unseen.append((kind, path, e.reason))
            return [] if judged else self._place(path)
        if real in self.done or os.path.isdir(real) or self._system(real):
            return []
        self.done.add(real)
        self.ctx.candidate(real, kind)
        try:
            reasons, fp, text = limits.timed(limits.PROGRAM, self._look, real, judged)
        except ReadError as e:
            self.r.unseen.append((kind, real, e.reason))
            return [("unread_script", "medium")]
        except Exception:  # noqa: BLE001
            self.r.unseen.append((kind, real, "error"))
            return [("unread_script", "medium")]
        key = self.ctx.show(real)
        self.r.entries.append(HostEntry(self.check, kind, key, worst_of(s for _, s in reasons), os.path.basename(real),
                                        real, fp, tuple(dict.fromkeys(x for x, _ in reasons)), twin=self.ctx.twin(key, real)))
        if text is not None:
            try:
                limits.timed(limits.FILE, text_hits, self.ctx, self.r, self.check, real, text, "script", True)
            except ReadError as e:
                self.r.unseen.append((kind, real, e.reason))
                return [("unread_script", "medium")]
        return []

    def _place(self, path: str) -> List[Tuple[str, str]]:
        # Hidden folders are where agents keep their own scripts.
        return [x for x in program_reasons(self.ctx, path) if x[0].startswith("place_") and x[0] != "place_hidden"]

    def _look(self, real: str, judged: bool) -> Tuple[List[Tuple[str, str]], str, Optional[str]]:
        if is_macho(real):
            reasons = [] if judged else [x for x in program_reasons(self.ctx, real, always_sign=True) if x[0] != "place_hidden"]
            sig = self.ctx.signer.signature(real)
            # Signed by somebody: an update keeps the signature. By nobody: only the content tells them apart.
            return reasons, digest(sig.state, sig.team) if not sig.weak else sha256_file(real)[:16], None
        if is_secret_name(real) and not os.stat(real).st_mode & 0o111:
            raise ReadError("secret")
        head = read_head(real, 512)
        place = [] if judged else self._place(real)
        reasons = place + ([("binary_hook", "low" if head.startswith(b"FasdUAS") else "medium")] if b"\0" in head else [])
        if os.stat(real).st_size > TEXT_MAX:
            self.r.unseen.append(("script", real, "too_big"))
            return reasons, sha256_file(real)[:16], None
        if is_secret_name(real):
            return reasons + [("credential_name", "medium")], sha256_file(real)[:16], None
        text = read_text(real)
        return reasons, fingerprint_text(text), text
