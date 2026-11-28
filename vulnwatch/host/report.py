"""host-<date>.md and .json: differences first, what could not be examined always said, no content of any file."""
import json
import os
from typing import Dict, List, Tuple

from ..i18n import t
from ..sanitize import clean_text, defang, inert
from . import texts
from .model import SEVERITIES, HostEntry, HostSummary, at_least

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


def _untrusted(value: str, n: int = 120) -> str:
    return t("[untrusted text] ", "[testo non fidato] ") + inert(value, n)


def is_ignored(s: HostSummary, e: HostEntry) -> bool:
    return e.id in s.ignored and s.status.get(e.id) == "same" and e.kind not in MALWARE_KINDS


def counts(s: HostSummary) -> Dict[str, int]:
    live = [e for e in s.entries if not is_ignored(s, e)]
    news = [e for e in live if e.severity != "info" or (e.kind not in ROUTINE_KINDS
                                                        and (e.kind not in QUIET_KINDS or s.status[e.id] == "changed"))]
    return {"malware": sum(1 for e in live if e.kind in MALWARE_KINDS),
            "serious": sum(1 for e in live if e.kind not in MALWARE_KINDS and at_least(e.severity, "high")),
            "look": sum(1 for e in live if e.kind not in MALWARE_KINDS and e.severity == "medium"),
            "new": sum(1 for e in news if s.status[e.id] == "new"), "changed": sum(1 for e in news if s.status[e.id] == "changed"),
            "gone": sum(1 for e in s.gone if e.kind not in QUIET_KINDS + ROUTINE_KINDS),
            "unseen": sum(len(set(r.unseen)) for r in s.results) + sum(1 for r in s.results if r.error)}


def _block(e: HostEntry) -> List[str]:
    out = ["- **%s** · %s · `%s`" % (texts.text(texts.SEVERITY, e.severity), texts.text(texts.KINDS, e.kind), e.id)]
    if e.kind == "defense":
        out[0] += " · " + texts.what(e.key)
    if e.name:
        out.append(t("  - Name: %s", "  - Nome: %s") % _untrusted(e.name))
    if e.path:
        out.append(t("  - Where: %s", "  - Dove: %s") % inert(e.path, 400)
                   + (t(" · lines %s", " · righe %s") % ", ".join(str(n) for n in e.lines[:20]) if e.lines else ""))
    if e.reasons:
        out.append(t("  - Why: ", "  - Perché: ") + "; ".join(texts.text(texts.REASONS, r) for r in e.reasons))
    detail = [(k, v) for k, v in e.detail if v]
    if detail:
        out.append(t("  - Details: ", "  - Dettagli: ") + ", ".join("%s %s" % (clean_text(k, 30), inert(v, 200)) for k, v in detail))
    return out


def _line(e: HostEntry) -> str:
    where = " · " + inert(e.path, 300) if e.path else ""
    name = " · " + _untrusted(e.name, 80) if e.name else " · " + texts.what(e.key) if e.kind == "defense" else ""
    return "- %s · %s · `%s`%s%s" % (texts.text(texts.SEVERITY, e.severity), texts.text(texts.KINDS, e.kind), e.id, name, where)


def _capped(lines: List[str], limit: int) -> List[str]:
    if len(lines) <= limit:
        return lines
    return lines[:limit] + [t("- … and %d more, in the JSON file.", "- … e altre %d, nel file JSON.") % (len(lines) - limit)]


def _news(entries: List[HostEntry], changed: bool) -> List[str]:
    alerts = sorted((e for e in entries if e.severity != "info"), key=_rank)
    out: List[str] = []
    for e in alerts[:_MAX_BLOCKS]:
        out += _block(e)
    if len(alerts) > _MAX_BLOCKS:
        out.append(t("- … and %d more, in the JSON file.", "- … e altre %d, nel file JSON.") % (len(alerts) - _MAX_BLOCKS))
    rest = [e for e in entries if e.severity == "info" and e.kind not in ROUTINE_KINDS and (changed or e.kind not in QUIET_KINDS)]
    if changed:
        out += _capped([_line(e) for e in sorted(rest, key=_rank)], _MAX_LINES)
        return out
    by_kind: Dict[str, List[HostEntry]] = {}
    for e in rest:
        by_kind.setdefault(e.kind, []).append(e)
    for kind, es in sorted(by_kind.items(), key=lambda kv: (kv[1][0].check, kv[0])):
        names = [inert(e.name or e.key, 60) for e in sorted(es, key=_rank)[:_MAX_NAMES]]
        more = t(" … and %d more", " … e altri %d") % (len(es) - _MAX_NAMES) if len(es) > _MAX_NAMES else ""
        out.append(t("- recorded · %s: %d %s", "- registrato · %s: %d %s") % (
            texts.text(texts.KINDS, kind), len(es), t("[untrusted text] ", "[testo non fidato] ") + ", ".join(names) + more))
    return out


def _action(a: dict) -> str:
    names = "; ".join(texts.text(texts.PROBLEMS, p) for p in a.get("problems") or [])
    if a.get("status") == "quarantined":
        head = t("  - Moved to quarantine: `vulnwatch restore %s` puts it back.", "  - Spostato in quarantena: `vulnwatch restore %s` lo rimette.") % a["id"]
        return head + (" ⚠️ " + names if names else "")
    return t("  - NOT moved: %s", "  - NON spostato: %s") % (names or a.get("status"))


def _malware(s: HostSummary) -> List[str]:
    by_path = {a.get("path"): a for a in s.actions}
    out: List[str] = []
    for e in sorted((e for e in s.entries if e.kind in MALWARE_KINDS), key=_rank):
        out += _block(e)
        if e.path in by_path:
            out.append(_action(by_path[e.path]))
        elif e.severity == "critical" and not s.quarantine_on:
            out.append(t("  - Not moved: quarantine is off.", "  - Non spostato: la quarantena è spenta."))
    return out


def _unseen(s: HostSummary) -> List[str]:
    rows: List[Tuple[str, str, str]] = []
    for r in s.results:
        if r.error:
            rows.append((texts.text(texts.CHECKS, r.check), "", "error"))
        rows += [(texts.what(w), p, why) for w, p, why in r.unseen]
    lines = ["- %s%s: %s" % (w, " " + inert(p, 300) if p else "", texts.text(texts.WHY, why)) for w, p, why in dict.fromkeys(rows)]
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


def render(s: HostSummary) -> str:
    c = counts(s)
    live = [e for e in s.entries if not is_ignored(s, e) and e.kind not in MALWARE_KINDS]
    out = ["# vulnwatch host · %s" % s.date, "",
           summary_prefix() + t(" %(malware)d known malware · %(serious)d serious · %(look)d to look at · %(new)d new · %(changed)d changed · "
                                "%(gone)d gone · %(unseen)d not examined.",
                                " %(malware)d malware noti · %(serious)d gravi · %(look)d da guardare · %(new)d nuovi · %(changed)d cambiati · "
                                "%(gone)d spariti · %(unseen)d non esaminati.") % c, ""]
    if s.first_run:
        out += [t("First run: everything is new and becomes the baseline. From tomorrow only the differences are news.",
                  "Primo giro: tutto è nuovo e diventa la base. Da domani fanno notizia solo le differenze."), ""]
    else:
        out += [t("Compared with the baseline of %s.", "Confronto con la base del %s.") % s.base_date, ""]
    if s.deep == "running":
        out += [t("**The deep check is still running: this report will be rewritten.**",
                  "**Il controllo profondo è ancora in corso: questo report verrà riscritto.**"), ""]
    out += [t("Quarantine is on: only known malware is moved, never a suspicion.", "La quarantena è accesa: si sposta solo il malware noto, mai un sospetto.")
            if s.quarantine_on else t("Nothing is moved: quarantine is off.", "Non si sposta niente: la quarantena è spenta."), ""]
    out += _section("⛔ " + t("Known malware", "Malware noti"), _malware(s))
    out += _section(t("New", "Nuovo"), _news([e for e in live if s.status[e.id] == "new"], False))
    out += _section(t("Changed", "Cambiato"), _news([e for e in live if s.status[e.id] == "changed"], True))
    out += _section(t("Gone", "Sparito"), _capped([_line(e) for e in sorted(s.gone, key=_rank) if e.kind not in QUIET_KINDS + ROUTINE_KINDS], _MAX_LINES))
    out += _routine(s)
    still = sorted((e for e in live if s.status[e.id] == "same" and at_least(e.severity, "medium")), key=_rank)
    out += _section(t("Still open from the days before", "Ancora aperto dai giorni prima"),
                    _capped([_line(e) for e in still], _MAX_LINES))
    out += _section(t("macOS defences", "Difese di macOS"), [
        "- %s: %s%s" % (texts.what(code), texts.text(texts.DEFENSE_STATE, state), " (%s)" % clean_text(d, 60) if d else "")
        for r in s.results for code, state, d in r.status])
    out += _section(t("Not examined (this is not good news)", "Non esaminato (non è una buona notizia)"), _unseen(s))
    out += _section(t("What this check cannot see", "Cosa questo controllo non vede"), ["- " + x for x in texts.cannot_see()])
    body = ["- %s: %s" % (texts.text(texts.CHECKS, r.check),
                          "⚠️ " + t("failed", "fallito") if r.error else
                          "⚠️ " + t("partly examined", "esaminato in parte") if r.blind_kinds else "✅ ok") for r in s.results]
    for x in s.lists:
        body.append(t("- Hash list %s: %d hashes, version %s, updated %s, licence %s, %s", "- Lista di hash %s: %d hash, versione %s, aggiornata %s, licenza %s, %s") % (
            inert(x["url"], 100), x["count"], inert(x["commit"][:12], 20), clean_text(x["updated"][:10], 10) or "-", clean_text(x["licence"], 60),
            t("malware samples: a match is certain", "campioni di malware: una corrispondenza è certa") if x["certain"] else
            t("indicators: a match is only reported", "indicatori: una corrispondenza viene solo riferita")))
        for err in x.get("errors") or []:
            body.append("  - ⚠️ " + defang(err, 200))
    out += _section(t("Checks and lists", "Controlli e liste"), body)
    ignored = [e for e in s.entries if is_ignored(s, e)]
    out += _section(t("Ignored", "Ignorate"), [_line(e) + t(" — reason: %s", " — motivo: %s") % inert(s.ignored[e.id]) for e in sorted(ignored, key=_rank)])
    return "\n".join(out)


def _entry_json(s: HostSummary, e: HostEntry, status: str) -> dict:
    return {"id": e.id, "check": e.check, "kind": e.kind, "severity": e.severity, "status": status, "ignored": is_ignored(s, e),
            "name": defang(e.name, 200), "path": defang(e.path, 1000).replace("[:]//", "://"), "lines": list(e.lines), "reasons": list(e.reasons),
            "detail": {clean_text(k, 30): defang(v, 300) for k, v in e.detail}}


def to_json(s: HostSummary) -> dict:
    return {
        "date": s.date, "first_run": s.first_run, "base_date": s.base_date, "deep": s.deep, "quarantine_on": s.quarantine_on,
        "summary": counts(s), "untrusted_fields": ["name", "path", "detail"],
        "entries": [_entry_json(s, e, s.status[e.id]) for e in sorted(s.entries, key=_rank)],
        "gone": [_entry_json(s, e, "gone") for e in sorted(s.gone, key=_rank)],
        "not_examined": [{"check": r.check, "what": w, "path": defang(p, 1000), "why": why}
                         for r in s.results for w, p, why in dict.fromkeys(r.unseen)],
        "defenses": {code: {"state": state, "detail": d} for r in s.results for code, state, d in r.status},
        "checks": {r.check: "failed" if r.error else "partial" if r.blind_kinds else "ok" for r in s.results},
        "lists": s.lists, "actions": [{k: defang(v, 1000) if isinstance(v, str) else v for k, v in a.items() if k != "agents"} for a in s.actions],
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


def notification_text(s: HostSummary) -> str:
    """Empty when there is nothing the owner should hear about before reading the report."""
    c = counts(s)
    fresh = sum(1 for e in s.entries if s.status[e.id] != "same" and at_least(e.severity, "high") and not is_ignored(s, e))
    moved = sum(1 for a in s.actions if a.get("status") == "quarantined")
    if not (c["malware"] or fresh or moved):
        return ""
    return t("This Mac: %d known malware · %d in quarantine · %d serious news",
             "Questo Mac: %d malware noti · %d in quarantena · %d novità gravi") % (c["malware"], moved, fresh)
