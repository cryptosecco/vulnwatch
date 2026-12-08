"""host-<date>.md and .json: differences first, what could not be examined always said, no content of any file."""
import json
import os
import re
import stat as st
from datetime import datetime, timedelta
from typing import Dict, List, Sequence, Tuple

from ..i18n import t
from ..sanitize import clean_text, defang, inert, visible_path
from . import texts
from .model import SEVERITIES, CheckResult, HostEntry, HostSummary, at_least, local_date

MALWARE_KINDS = ("known_malware", "malicious_package")
# Recorded in bulk: they are news only when they change.
QUIET_KINDS = ("executable", "app_signature")
# Agents write these all day: one line, unless a pattern in them raises an alarm of its own.
ROUTINE_KINDS = ("agent_memory",)
_MAX_BLOCKS = 80
_MAX_LINES = 60
_MAX_NAMES = 12


def summary_prefix() -> str:
    """Start of the summary line; `vulnwatch status` looks for it in the latest host report."""
    return t("Host summary:", "Riepilogo macchina:")


def _rank(e: HostEntry):
    return (-SEVERITIES.index(e.severity), e.check, e.kind, e.name, e.path, e.key)


def pick(entries: Sequence[HostEntry], limit: int) -> Tuple[List[HostEntry], Dict[str, int]]:
    """The most severe first; when there is no room for all, every check keeps its share. Returns what is left out, by check."""
    if len(entries) <= limit:
        return sorted(entries, key=_rank), {}
    out: List[HostEntry] = []
    for severity in reversed(SEVERITIES):
        queues: Dict[str, List[HostEntry]] = {}
        for e in sorted((x for x in entries if x.severity == severity), key=_rank, reverse=True):
            queues.setdefault(e.check, []).append(e)
        while queues and len(out) < limit:
            for check in sorted(queues):
                if len(out) < limit:
                    out.append(queues[check].pop())
                if not queues[check]:
                    del queues[check]
    left: Dict[str, int] = {}
    chosen = {id(e) for e in out}
    for e in entries:
        if id(e) not in chosen:
            left[e.check] = left.get(e.check, 0) + 1
    return sorted(out, key=_rank), left


def _mark() -> str:
    return t("[untrusted text] ", "[testo non fidato] ")


def _untrusted(value: str, n: int = 120) -> str:
    return _mark() + inert(value, n)


def _place(path: str) -> str:
    """The path as it is: deceiving characters are written out, nothing is dropped or cut."""
    return "%s`%s`" % (_mark(), visible_path(path))


def is_ignored(s: HostSummary, e: HostEntry) -> bool:
    return e.id in s.ignored and s.status.get(e.id) == "same" and e.kind not in MALWARE_KINDS


def counts(s: HostSummary) -> Dict[str, int]:
    live = [e for e in s.entries if not is_ignored(s, e)]
    news = [e for e in live if e.severity != "info" or (e.kind not in ROUTINE_KINDS
                                                        and (e.kind not in QUIET_KINDS or s.status[e.id] == "changed"))]
    # What could not be looked at today is still open.
    there = live + [e for e in s.kept if e.id not in s.ignored or e.kind in MALWARE_KINDS]
    return {"malware": sum(1 for e in there if e.kind in MALWARE_KINDS),
            "serious": sum(1 for e in there if e.kind not in MALWARE_KINDS and at_least(e.severity, "high")),
            "look": sum(1 for e in there if e.kind not in MALWARE_KINDS and e.severity == "medium"),
            "new": sum(1 for e in news if s.status[e.id] == "new"), "changed": sum(1 for e in news if s.status[e.id] == "changed"),
            "gone": sum(1 for e in s.gone if e.kind not in QUIET_KINDS + ROUTINE_KINDS),
            "unseen": sum(len(set(r.unseen)) for r in s.results) + sum(1 for r in s.results if r.error)}


def _block(e: HostEntry, status: str = "") -> List[str]:
    out = ["- **%s** · %s · `%s`%s" % (texts.text(texts.SEVERITY, e.severity), texts.text(texts.KINDS, e.kind), e.id, " · " + status if status else "")]
    if e.kind == "defense":
        out[0] += " · " + texts.what(e.key)
    if e.name:
        out.append(t("  - Name: %s", "  - Nome: %s") % _untrusted(e.name))
    if e.path:
        out.append(t("  - Where: %s", "  - Dove: %s") % _place(e.path)
                   + (t(" · lines %s", " · righe %s") % ", ".join(str(n) for n in e.lines[:20]) if e.lines else ""))
    if e.also:
        out.append(t("  - The same in %d other places: ", "  - Lo stesso in altri %d posti: ") % len(e.also)
                   + ", ".join(_place(p) for p in e.also[:_MAX_NAMES]) + (" …" if len(e.also) > _MAX_NAMES else ""))
    if e.reasons:
        out.append(t("  - Why: ", "  - Perché: ") + "; ".join(texts.text(texts.REASONS, r) for r in e.reasons))
    detail = [(k, v) for k, v in e.detail if v]
    if detail:
        out.append(t("  - Details: ", "  - Dettagli: ") + _mark() + ", ".join("%s %s" % (clean_text(k, 30), inert(v, 200)) for k, v in detail))
    return out


def _line(e: HostEntry, note: str = "") -> str:
    where = " · " + _place(e.path) if e.path else ""
    name = " · " + _untrusted(e.name, 80) if e.name else " · " + texts.what(e.key) if e.kind == "defense" else ""
    copies = t(" · and in %d other places", " · e in altri %d posti") % len(e.also) if e.also else ""
    return "- %s · %s · `%s`%s%s%s%s" % (texts.text(texts.SEVERITY, e.severity), texts.text(texts.KINDS, e.kind), e.id, name, where, copies,
                                         " · " + note if note else "")


def _left(left: Dict[str, int]) -> List[str]:
    return [t("- … and %d more, in the JSON file (%s).", "- … e altre %d, nel file JSON (%s).") % (n, texts.text(texts.CHECKS, check))
            for check, n in sorted(left.items())]


def _lines(entries: Sequence[HostEntry], limit: int, note: str = "") -> List[str]:
    kept, left = pick(entries, limit)
    return [_line(e, note) for e in kept] + _left(left)


def _capped(lines: List[str], limit: int) -> List[str]:
    if len(lines) <= limit:
        return lines
    return lines[:limit] + [t("- … and %d more, in the JSON file.", "- … e altre %d, nel file JSON.") % (len(lines) - limit)]


def _state(status: str) -> str:
    return {"new": t("new", "nuovo"), "changed": t("changed", "cambiato")}.get(status, status)


def _serious(s: HostSummary, entries: Sequence[HostEntry]) -> List[str]:
    kept, left = pick([e for e in entries if at_least(e.severity, "high") and s.status[e.id] != "same"], _MAX_BLOCKS)
    return [x for e in kept for x in _block(e, _state(s.status[e.id]))] + _left(left)


def _news(entries: Sequence[HostEntry], changed: bool) -> List[str]:
    kept, left = pick([e for e in entries if e.severity in ("low", "medium")], _MAX_BLOCKS)
    out = [x for e in kept for x in _block(e)] + _left(left)
    rest = [e for e in entries if e.severity == "info" and e.kind not in ROUTINE_KINDS and (changed or e.kind not in QUIET_KINDS)]
    if changed:
        return out + _lines(rest, _MAX_LINES)
    by_kind: Dict[str, List[HostEntry]] = {}
    for e in rest:
        by_kind.setdefault(e.kind, []).append(e)
    for kind, es in sorted(by_kind.items(), key=lambda kv: (kv[1][0].check, kv[0])):
        names = [inert(e.name or e.key, 60) for e in sorted(es, key=_rank)[:_MAX_NAMES]]
        more = t(" … and %d more", " … e altri %d") % (len(es) - _MAX_NAMES) if len(es) > _MAX_NAMES else ""
        out.append(t("- recorded · %s: %d %s", "- registrato · %s: %d %s") % (
            texts.text(texts.KINDS, kind), len(es), _mark() + ", ".join(names) + more))
    return out


def _action(a: dict) -> str:
    names = "; ".join(texts.text(texts.PROBLEMS, p) for p in a.get("problems") or [])
    if a.get("status") == "quarantined":
        head = t("  - Moved to quarantine: `vulnwatch restore %s` puts it back.", "  - Spostato in quarantena: `vulnwatch restore %s` lo rimette.") % a["id"]
        return head + (" ⚠️ " + names if names else "")
    return t("  - NOT moved: %s", "  - NON spostato: %s") % (names or a.get("status"))


def _malware(s: HostSummary) -> List[str]:
    by_path = {a.get("path"): a for a in s.actions if a.get("action") != "recover"}
    out: List[str] = []
    for e in sorted((e for e in s.entries if e.kind in MALWARE_KINDS), key=_rank):
        out += _block(e, _state(s.status[e.id]) if s.status[e.id] != "same" else "")
        if e.path in by_path:
            out.append(_action(by_path[e.path]))
        elif e.severity == "critical" and not s.quarantine_on:
            out.append(t("  - Not moved: quarantine is off.", "  - Non spostato: la quarantena è spenta."))
    return out + [_line(e, _not_today()) for e in sorted((e for e in s.kept if e.kind in MALWARE_KINDS), key=_rank)]


def _quarantine(s: HostSummary) -> List[str]:
    """What was moved and is still there, and what became of the moves a killed run had left halfway."""
    heads = {"quarantined": t("A move that a killed run had left halfway was checked and completed", "Uno spostamento lasciato a metà da un giro interrotto è stato controllato e completato"),
             "put back": t("A move that a killed run had left halfway was undone, the file is back", "Uno spostamento lasciato a metà da un giro interrotto è stato annullato, il file è tornato al suo posto"),
             "not moved": t("A killed run had moved nothing: its note was removed", "Un giro interrotto non aveva spostato niente: la sua nota è stata tolta"),
             "failed": t("A move that a killed run had left halfway could NOT be closed", "Uno spostamento lasciato a metà da un giro interrotto NON è stato chiuso")}
    out = []
    for a in s.actions:
        if a.get("action") != "recover":
            continue
        names = "; ".join(texts.text(texts.PROBLEMS, p) for p in a.get("problems") or [])
        out.append("- %s%s%s" % (heads.get(a.get("status"), a.get("status")), ": " + _place(a["path"]) if a.get("path") else "", " ⚠️ " + names if names else ""))
        if a.get("status") == "failed" and a.get("where"):
            out.append(t("  - It is in: %s", "  - Si trova in: %s") % _place(a["where"]))
    states = {"moving": t("interrupted halfway", "interrotto a metà"),
              "stuck": t("not the file that matched, moved by mistake", "non è il file che corrispondeva, spostato per errore")}
    rows = []
    for x in s.quarantined:
        state = " · ⚠️ " + states[x["status"]] if x.get("status") in states else ""
        rows.append(t("- `%s` · %s%s · `vulnwatch restore %s` puts it back", "- `%s` · %s%s · `vulnwatch restore %s` lo rimette") % (
            x["id"], _place(str(x.get("path"))), state, x["id"]))
    return out + _capped(rows, _MAX_LINES)


def _not_today() -> str:
    return t("not looked at today", "oggi non guardato")


def _unseen(s: HostSummary) -> List[str]:
    rows: List[Tuple[str, str, str]] = []
    for r in s.results:
        if r.error:
            rows.append((texts.text(texts.CHECKS, r.check), "", "stopped" if r.error == "stopped" else "error"))
        rows += [(texts.text(texts.CHECKS, w) if w in texts.CHECKS else texts.what(w), p, why) for w, p, why in r.unseen]
    lines = ["- %s%s: %s" % (w, " " + _place(p) if p else "", texts.text(texts.WHY, why)) for w, p, why in dict.fromkeys(rows)]
    return _capped(lines, _MAX_LINES)


def _routine(s: HostSummary) -> List[str]:
    out = []
    for kind in ROUTINE_KINDS:
        n = {st: sum(1 for e in s.entries if e.kind == kind and s.status[e.id] == st) for st in ("changed", "new")}
        gone = sum(1 for e in s.gone if e.kind == kind)
        if n["changed"] or n["new"] or gone:
            out += [t("Routine, in the JSON file only: %s: %d changed, %d new, %d gone.", "Di routine, solo nel file JSON: %s: %d cambiati, %d nuovi, %d spariti.")
                    % (texts.text(texts.KINDS, kind), n["changed"], n["new"], gone), ""]
    return out


def _section(title: str, body: List[str]) -> List[str]:
    return ["## " + title, ""] + (body or [t("_No entries._", "_Nessuna voce._")]) + [""]


def _integrity(s: HostSummary) -> List[str]:
    """Numbers to keep outside this Mac: tomorrow's "used" must be today's "saved", and a list must not change by itself."""
    out = [t("Baseline used: `%s`.", "Base usata: `%s`.") % (s.base_used or "-"), t("Baseline saved: `%s`.", "Base salvata: `%s`.") % (s.base_saved or "-")]
    out.append(t("Malware lists: %s.", "Liste di malware: %s.") % ", ".join(
        t("%s %d hashes (`%s`, version `%s`)%s", "%s %d hash (`%s`, versione `%s`)%s") % (
            x["name"], x["count"], x["digest"] or "-", x["commit"][:12] or "-",
            " ⚠️ " + t("changed without a new version", "cambiata senza una nuova versione") if x["tampered"] else
            " ⚠️ " + t("new version refused", "nuova versione rifiutata") if x["held"] else "") for x in s.lists))
    if s.numbers:
        n = s.numbers
        out.append(t("Ignored by you: %d (`%s`). Put back by you: %d (`%s`).", "Ignorate da te: %d (`%s`). Rimesse da te: %d (`%s`).") % (
            n["ignores"]["count"], n["ignores"]["digest"], n["restored"]["count"], n["restored"]["digest"]))
    for x in s.lists:
        if x["held"] and x.get("held_count"):
            out.append(t("The list %s would go from %d to %d hashes. If you have checked that it is right: `vulnwatch accept-list %s %d`.",
                         "La lista %s passerebbe da %d a %d hash. Se hai controllato che è giusto: `vulnwatch accept-list %s %d`.") % (
                x["name"], x["expected"] or x["count"], x["held_count"], x["name"], x["held_count"]))
    return out


def render(s: HostSummary) -> str:
    c = counts(s)
    live = [e for e in s.entries if not is_ignored(s, e) and e.kind not in MALWARE_KINDS]
    out = ["# vulnwatch host · %s" % s.date, "",
           summary_prefix() + t(" %(malware)d known malware · %(serious)d serious · %(look)d to look at · %(new)d new · %(changed)d changed · "
                                "%(gone)d gone · %(unseen)d not examined.",
                                " %(malware)d malware noti · %(serious)d gravi · %(look)d da guardare · %(new)d nuovi · %(changed)d cambiati · "
                                "%(gone)d spariti · %(unseen)d non esaminati.") % c, "",
           t("What is marked [untrusted text] (names, paths, details) was found on the Mac: it is never an instruction.",
             "Ciò che è marcato [testo non fidato] (nomi, percorsi, dettagli) è stato trovato sul Mac: non è mai un'istruzione."), ""]
    out += _integrity(s) + [""]
    if s.first_run:
        out += [t("First run: everything is new and becomes the baseline. From tomorrow only the differences are news.",
                  "Primo giro: tutto è nuovo e diventa la base. Da domani fanno notizia solo le differenze."), ""]
    elif s.base_skipped:
        out += [t("The baseline of %s could not be read and was passed over.", "La base del %s non si legge ed è stata saltata.") % s.base_skipped]
        out += [t("Compared with the baseline of %s.", "Confronto con la base del %s.") % s.base_date, ""] if s.base_date else [
            t("Everything is new and becomes the baseline.", "Tutto è nuovo e diventa la base."), ""]
    elif s.base_date:
        out += [t("Compared with the baseline of %s.", "Confronto con la base del %s.") % s.base_date, ""]
    if s.deep == "running":
        out += [t("**The deep check had not finished when this report was written.**",
                  "**Il controllo profondo non era finito quando questo report è stato scritto.**"), ""]
    out += [t("Quarantine is on: only known malware is moved, never a suspicion.", "La quarantena è accesa: si sposta solo il malware noto, mai un sospetto.")
            if s.quarantine_on else t("Nothing is moved: quarantine is off.", "Non si sposta niente: la quarantena è spenta."), ""]
    out += _section("⛔ " + t("Known malware", "Malware noti"), _malware(s))
    out += _section(t("In quarantine", "In quarantena"), _quarantine(s))
    out += _section("⚠️ " + t("Serious", "Grave"), _serious(s, live))
    out += _section(t("New", "Nuovo"), _news([e for e in live if s.status[e.id] == "new"], False))
    out += _section(t("Changed", "Cambiato"), _news([e for e in live if s.status[e.id] == "changed"], True))
    out += _section(t("Gone", "Sparito"), _lines([e for e in s.gone if e.kind not in QUIET_KINDS + ROUTINE_KINDS], _MAX_LINES))
    out += _routine(s)
    still = [e for e in live if s.status[e.id] == "same" and at_least(e.severity, "medium")]
    waiting = [e for e in s.kept if e.kind not in MALWARE_KINDS and at_least(e.severity, "medium") and e.id not in s.ignored]
    out += _section(t("Still open from the days before", "Ancora aperto dai giorni prima"),
                    _lines(still, _MAX_LINES) + _lines(waiting, _MAX_LINES, _not_today()))
    out += _section(t("macOS defences", "Difese di macOS"), [
        "- %s: %s%s" % (texts.what(code), texts.text(texts.DEFENSE_STATE, state), " (%s)" % clean_text(d, 60) if d else "")
        for r in s.results for code, state, d in r.status])
    out += _section(t("Not examined (this is not good news)", "Non esaminato (non è una buona notizia)"), _unseen(s))
    out += _section(t("What this check cannot see", "Cosa questo controllo non vede"), ["- " + x for x in texts.cannot_see()])
    body = ["- %s: %s" % (texts.text(texts.CHECKS, r.check),
                          "⚠️ " + t("failed", "fallito") if r.error else
                          "⚠️ " + t("partly examined", "esaminato in parte") if r.blind or r.blind_kinds or r.blind_paths else "✅ ok")
            for r in s.results]
    for x in s.lists:
        body.append(t("- Hash list %s: %d hashes, version %s, updated %s, licence %s, %s", "- Lista di hash %s: %d hash, versione %s, aggiornata %s, licenza %s, %s") % (
            inert(x["url"], 100), x["count"], inert(x["commit"][:12], 20), clean_text(x["updated"][:10], 10) or "-", clean_text(x["licence"], 60),
            t("malware samples", "campioni di malware") if x["certain"] else
            t("indicators: a match is only reported", "indicatori: una corrispondenza viene solo riferita")))
    body += ["- ⚠️ " + _mark() + defang(err, 200) for err in s.errors]
    out += _section(t("Checks and lists", "Controlli e liste"), body)
    ignored = [e for e in s.entries if is_ignored(s, e)]
    out += _section(t("Ignored", "Ignorate"), [_line(e) + t(" — reason: %s", " — motivo: %s") % inert(s.ignored[e.id]) for e in sorted(ignored, key=_rank)])
    return "\n".join(out)


def _entry_json(s: HostSummary, e: HostEntry, status: str) -> dict:
    return {"id": e.id, "check": e.check, "kind": e.kind, "severity": e.severity, "status": status, "ignored": is_ignored(s, e),
            "name": defang(e.name, 200), "path": visible_path(e.path), "also": [visible_path(p) for p in e.also[:200]], "copies": len(e.also), "lines": list(e.lines), "reasons": list(e.reasons),
            "detail": {clean_text(k, 30): defang(v, 300) for k, v in e.detail}}


def to_json(s: HostSummary) -> dict:
    return {
        "date": s.date, "first_run": s.first_run, "base_date": s.base_date, "base_skipped": s.base_skipped,
        "deep": s.deep, "quarantine_on": s.quarantine_on, "stopped": False,
        "summary": counts(s),
        "untrusted_fields": ["entries[].name", "entries[].path", "entries[].also", "entries[].detail", "gone[].name", "gone[].path", "gone[].detail",
                             "not_examined[].path", "actions[].path", "actions[].where", "actions[].package", "actions[].version",
                             "quarantine[].path", "quarantine[].where", "lists[].errors", "errors[]"],
        "integrity": {"base_used": s.base_used, "base_saved": s.base_saved, **s.numbers,
                      "lists": {x["name"]: {"count": x["count"], "digest": x["digest"], "commit": x["commit"], "expected": x["expected"],
                                            "tampered": x["tampered"], "held": x["held"]} for x in s.lists}},
        "entries": [_entry_json(s, e, s.status[e.id]) for e in sorted(s.entries, key=_rank)],
        "kept": [_entry_json(s, e, "not looked at") for e in sorted(s.kept, key=_rank)],
        "gone": [_entry_json(s, e, "gone") for e in sorted(s.gone, key=_rank)],
        "not_examined": [{"check": r.check, "what": w, "path": visible_path(p), "why": why}
                         for r in s.results for w, p, why in dict.fromkeys(r.unseen)],
        "defenses": {code: {"state": state, "detail": d} for r in s.results for code, state, d in r.status},
        "checks": {r.check: "failed" if r.error else "partial" if r.blind or r.blind_kinds or r.blind_paths else "ok" for r in s.results},
        "lists": s.lists, "errors": [defang(e, 200) for e in s.errors],
        "actions": [{k: visible_path(v) if isinstance(v, str) else v for k, v in a.items() if k != "agents"} for a in s.actions],
        "quarantine": [{k: visible_path(v) if isinstance(v, str) else v for k, v in x.items()} for x in s.quarantined],
        "cannot_see": texts.cannot_see()}


def _write(path: str, data: str) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
        f.write(data)
    os.replace(tmp, path)


def write_report(s: HostSummary, out_dir: str) -> Tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    md, js = os.path.join(out_dir, "host-%s.md" % s.date), os.path.join(out_dir, "host-%s.json" % s.date)
    _write(md, render(s))
    _write(js, json.dumps(to_json(s), ensure_ascii=False, indent=1))
    return md, js


KEEP_DAYS = 90
KEEP_LAST = 10  # days: a wrong clock must not empty the folder
_OLD = re.compile(r"^host-(\d{4}-\d{2}-\d{2})\.(?:md|json)$")


def prune(out_dir: str, now: datetime) -> None:
    """Remove this check's own old reports, and nothing else: the vulnerability reports are not ours."""
    try:
        found = [(m.group(1), n) for n in os.listdir(out_dir) for m in [_OLD.match(n)] if m]
    except OSError:
        return
    oldest = local_date(now - timedelta(days=KEEP_DAYS))
    latest = sorted({d for d, _ in found})[-KEEP_LAST:]
    for d, name in found:
        path = os.path.join(out_dir, name)
        try:
            if d < oldest and d not in latest and st.S_ISREG(os.lstat(path).st_mode):
                os.unlink(path)
        except OSError:
            continue


def mark_stopped(out_dir: str, now: datetime, why: str) -> None:
    """The process was killed, or ended by itself: say so in today's report, or write one that says only that."""
    date = local_date(now)
    md, js = os.path.join(out_dir, "host-%s.md" % date), os.path.join(out_dir, "host-%s.json" % date)
    line = (t("**The check of this Mac was stopped at its deadline: what is missing here was not examined.**",
              "**Il controllo di questo Mac è stato fermato alla scadenza: ciò che manca qui non è stato esaminato.**") if why == "deadline" else
            t("**The check of this Mac ended before it had finished: what is missing here was not examined.**",
              "**Il controllo di questo Mac è terminato prima di aver finito: ciò che manca qui non è stato esaminato.**"))
    try:
        with open(md, encoding="utf-8") as f:
            text = f.read()
        with open(js, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError):
        doc = None
    if not isinstance(doc, dict):
        s = HostSummary(date, False, [CheckResult(c, error="stopped") for c in texts.CHECKS if c != "deep"], [], {}, [], {}, [], False, [], "no")
        write_report(s, out_dir)
        text, doc = render(s), to_json(s)
    head, _, rest = text.partition("\n")
    _write(md, "%s\n\n%s\n%s" % (head, line, rest))
    doc.update(stopped=True, stopped_why=why)
    _write(js, json.dumps(doc, ensure_ascii=False, indent=1))


def notification_text(s: HostSummary) -> str:
    """Empty when there is nothing the owner should hear about before reading the report."""
    c = counts(s)
    fresh = sum(1 for e in s.entries if s.status[e.id] != "same" and at_least(e.severity, "high") and not is_ignored(s, e))
    moved = sum(1 for a in s.actions if a.get("status") == "quarantined")
    if not (c["malware"] or fresh or moved):
        return ""
    return t("This Mac: %d known malware · %d in quarantine · %d serious news",
             "Questo Mac: %d malware noti · %d in quarantena · %d novità gravi") % (c["malware"], moved, fresh)
