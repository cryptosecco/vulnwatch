"""Command line: run, host, restore, apply, ignore, report, selfcheck. User-facing text goes through i18n.t()."""
import argparse
import dataclasses
import getpass
import glob
import json
import os
import shutil
import tempfile
import time
from datetime import datetime, timezone
from typing import List, Optional

from . import report as report_mod
from . import setup as setup_mod
from .apply import apply_finding, can_apply, instructions
from .brew_client import BrewClient, brew_env
from .config import Config, ConfigError, load_config
from .host import limits, quarantine, texts
from .host.context import HostContext
from .host.report import mark_stopped
from .host.runner import is_sunday, run_host, sync_lists
from .i18n import language, set_language, t
from .inventory import collect
from .net import Fetcher, UrllibTransport
from .proc import Runner
from .runner import RunContext, apply_context, make_audit, malicious_index, reinventory, run_daily
from .sanitize import clean_text
from .selfcheck import verify
from .status import status_lines
from .sources import iso, malhash
from .store import AlreadyRunning, BaseUnreadable, RunLock, Store

INSTALL_ROOT = "/usr/local/libexec/vulnwatch"
PLIST = "/Library/LaunchAgents/local.vulnwatch.plist"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STALE_LOCK_HOURS = 6
_STALE_HOST_HOURS = 2
PYTHON = "/usr/bin/python3"


def _config(dev: bool, config_path: Optional[str]) -> Config:
    default = os.path.join(REPO_ROOT if dev else INSTALL_ROOT, "config", "config.json")
    cfg = load_config(config_path or default)
    if dev:
        cfg = dataclasses.replace(cfg, state_dir=cfg.state_dir + "-dev", log_dir=cfg.log_dir + "-dev", auto_apply=False)
    return cfg


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnwatch", description=t("Daily vulnerability check for this Mac.",
                                                                "Controllo giornaliero delle vulnerabilità di questo Mac."))
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help=t("run the daily check now", "esegue il controllo giornaliero"))
    h = sub.add_parser("host", help=t("check this Mac and the agents' environment now (reads and reports)",
                                      "controlla ora questo Mac e l'ambiente degli agenti (legge e riferisce)"))
    h.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)  # what `run` and `host` start
    h.add_argument("--deep", action="store_true", help=t("also run Sunday's deep check", "fa anche il controllo profondo della domenica"))
    rs = sub.add_parser("restore", help=t("put a quarantined item back; without an id, list them",
                                          "rimette un elemento in quarantena; senza id, li elenca"))
    rs.add_argument("id", nargs="?")
    a = sub.add_parser("apply", help=t("apply a report entry after a fresh audit",
                                       "applica una voce del report dopo un nuovo audit"))
    a.add_argument("id")
    a.add_argument("--accept-fresh", action="store_true",
                   help=t("accept a version younger than the cooldown", "accetta una versione più giovane del cooldown"))
    i = sub.add_parser("ignore", help=t("ignore an entry, with a reason", "ignora una voce, con un motivo"))
    i.add_argument("id")
    i.add_argument("--reason", required=True)
    al = sub.add_parser("accept-list", help=t("accept that a malware list has become shorter, by the number in the report",
                                              "accetta che una lista di malware si sia accorciata, con il numero scritto nel report"))
    al.add_argument("name")
    al.add_argument("count", type=int)
    rp = sub.add_parser("report", help=t("print the path of the latest report", "mostra il percorso dell'ultimo report"))
    sub.add_parser("selfcheck", help=t("verify the installed copy", "verifica l'installazione"))
    st = sub.add_parser("status", help=t("show installation, schedule and the latest run",
                                         "mostra installazione, pianificazione e ultimo run"))
    sub.add_parser("setup", help=t("detect this Mac and write config/config.json (use ./setup.sh)",
                                   "rileva questo Mac e scrive config/config.json (usa ./setup.sh)"))
    for sp in (r, h, rs, a, i, al, rp, st):
        sp.add_argument("--dev", action="store_true", help=t("use the development copy; no automatic applies",
                                                              "usa la copia di sviluppo; niente applicazioni automatiche"))
    return p


def _confirm_prompt() -> str:
    return t("Apply %s %s -> %s? [y/N] ", "Applicare %s %s -> %s? [s/N] ")


def _confirmed(answer: str) -> bool:
    yes = ("s", "si", "sì") if language() == "it" else ("y", "yes")
    return answer.strip().lower() in yes


def _ctx(cfg: Config, dev: bool, problems: List[str], tmp: str, store: Store, run: Runner, fetcher: Fetcher,
         notify=None) -> RunContext:
    brew = BrewClient(run, cfg.brew)

    skipped: List[str] = []

    def inventory():
        del skipped[:]
        if cfg.brew is None:
            return collect(cfg, run, None, skipped)
        r = run([cfg.brew, "info", "--json=v2", "--installed"], timeout=300, env=brew_env())
        if r.returncode != 0:
            raise RuntimeError(t("brew info --installed failed", "brew info --installed non riuscito"))
        return collect(cfg, run, json.loads(r.stdout), skipped)

    return RunContext(
        cfg=cfg, fetcher=fetcher, store=store, run=run, brew=brew, now=datetime.now(timezone.utc), tmp_dir=tmp,
        dev=dev, selfcheck=lambda: problems, inventory=inventory,
        notify=notify or (lambda t: report_mod.notify(t, run)),
        report_dir=os.path.join(cfg.state_dir, "reports"), actions_log=os.path.join(cfg.log_dir, "actions.jsonl"),
        lockfiles_skipped=skipped)


def _run(cfg: Config, dev: bool, problems: List[str], notify) -> int:
    try:
        run, store = Runner(), Store(os.path.join(cfg.state_dir, "state.db"))
        fetcher = Fetcher(UrllibTransport(), cfg.allowed_hosts, min_interval=cfg.min_request_interval,
                          host_intervals=cfg.host_intervals)
        tmp = tempfile.mkdtemp(dir=cfg.state_dir)
    except Exception:
        notify(t("vulnwatch: startup error, see the logs", "vulnwatch: errore in avvio, vedi i log"))
        raise
    ctx = _ctx(cfg, dev, problems, tmp, store, run, fetcher, notify)
    try:
        code, summary = run_daily(ctx)
        print("Report: %s" % os.path.join(ctx.report_dir, summary.date + ".md"))
        return code
    except Exception:
        notify(t("vulnwatch: unexpected error, see the logs", "vulnwatch: errore inatteso, vedi i log"))
        raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        _write_request_log(cfg, ctx.now, fetcher)
        store.close()


def _host_context(cfg: Config, run: Runner, store: Store, now: datetime) -> HostContext:
    return HostContext(cfg=cfg, run=run, now=now, home=os.path.expanduser("~"), uid=os.getuid(), store=store,
                       actions_log=os.path.join(cfg.log_dir, "actions.jsonl"), path_env=os.environ.get("PATH", ""))


def _worker_argv(dev: bool, deep: bool) -> List[str]:
    return [PYTHON, "-I", "-B", os.path.join(REPO_ROOT, "vulnwatch.py"), "host", "--worker"] + (["--dev"] if dev else []) \
        + (["--deep"] if deep else [])


def _host(cfg: Config, dev: bool, deep: bool, notify) -> int:
    """The check of this Mac, in a process of its own: it has read nothing before its public downloads, it does not hold
    the daily run's lock, and it is killed at its deadline with everything it started."""
    now = datetime.now(timezone.utc)
    seconds = limits.kill_after(deep or is_sunday(now), cfg.host.quarantine and not dev)
    code = limits.supervise(_worker_argv(dev, deep), seconds)
    if code not in (0, 4):
        # Whatever happened to it, a report that is missing or half written must not look like a clean one.
        try:
            mark_stopped(os.path.join(cfg.state_dir, "reports"), now, "deadline" if code is None else "ended")
        except Exception:  # noqa: BLE001
            pass
        if code is None:
            notify(t("vulnwatch: the check of this Mac was stopped at its deadline", "vulnwatch: il controllo di questo Mac è stato fermato alla scadenza"))
        elif code != 3:  # on 3 the process has said it itself
            notify(t("vulnwatch: the check of this Mac ended before it had finished", "vulnwatch: il controllo di questo Mac è terminato prima di aver finito"))
        return 3
    if code == 4 and _lock_age_hours(os.path.join(cfg.state_dir, "host.lock")) > _STALE_HOST_HOURS:
        notify(t("vulnwatch: the check of this Mac is stuck", "vulnwatch: il controllo di questo Mac è bloccato"))
    return code


def _host_worker(cfg: Config, dev: bool, deep: bool, notify) -> int:
    limits.follow_parent()
    until = limits.until()
    run, store = Runner(), Store(os.path.join(cfg.state_dir, "state.db"))
    now = datetime.now(timezone.utc)
    deep = deep or is_sunday(now)
    fetcher = Fetcher(UrllibTransport(), cfg.allowed_hosts, min_interval=cfg.min_request_interval, host_intervals=cfg.host_intervals)
    tmp = tempfile.mkdtemp(dir=cfg.state_dir)
    try:
        # I1: every public download first, this Mac afterwards.
        errors = sync_lists(fetcher, store, now, cfg, tmp, fresh=deep)
        _write_request_log(cfg, now, fetcher)
        report_dir = os.path.join(cfg.state_dir, "reports")
        ctx = _host_context(cfg, run, store, now)
        ctx.until = until
        code, summary = run_host(ctx, report_dir, deep, dev, notify, errors)
        print("Host report: %s" % os.path.join(report_dir, "host-%s.md" % summary.date))
        return code
    except Exception as e:  # noqa: BLE001
        print(t("The check of this Mac failed: %s", "Il controllo di questo Mac è fallito: %s") % clean_text(type(e).__name__, 60))
        notify(t("vulnwatch: the check of this Mac failed, see the logs", "vulnwatch: il controllo di questo Mac è fallito, vedi i log"))
        return 3
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        store.close()


def _restore(cfg: Config, eid: Optional[str]) -> int:
    store = Store(os.path.join(cfg.state_dir, "state.db"))
    try:
        ctx = _host_context(cfg, Runner(), store, datetime.now(timezone.utc))
        if eid is None:
            items = quarantine.listing(ctx)
            for x in items:
                note = {"moving": t("interrupted halfway", "interrotto a metà"), "stuck": t("moved by mistake", "spostato per errore")}.get(x["status"])
                print("%s  %s  %s%s" % (x["id"], clean_text(x["time"], 20), clean_text(x["path"], 400), "  (%s)" % note if note else ""))
            if not items:
                print(t("Nothing in quarantine.", "Nessun elemento in quarantena."))
            return 0
        rec = quarantine.restore(ctx, eid)
        if rec["status"] == "restored":
            print(t("Put back: %s", "Rimesso: %s") % clean_text(rec["path"], 400))
        else:
            print(t("Not restored.", "Non rimesso."))
        for p in rec["problems"]:
            print("- " + texts.text(texts.PROBLEMS, p))
        return 0 if rec["status"] == "restored" else 1
    finally:
        store.close()


def _accept_list(store: Store, name: str, count: int) -> int:
    if malhash.accept(store, name, count):
        print(t("Accepted: the next check will use the shorter list, if it still has about %d hashes.",
                "Accettato: il prossimo controllo userà la lista più corta, se ha ancora circa %d hash.") % count)
        return 0
    held = [(x["name"], x["held_count"]) for x in malhash.status(store) if x["held_count"]]
    print(t("Nothing accepted: no refused version with that name and number.", "Niente accettato: nessuna versione rifiutata con quel nome e quel numero."))
    for n, c in held:
        print(t("- %s: refused at %d hashes", "- %s: rifiutata a %d hash") % (n, c))
    return 1


def _write_request_log(cfg: Config, now: datetime, fetcher: Optional[Fetcher]) -> None:
    """Every HTTP request vulnwatch makes, in run and in apply, goes to requests-<UTC date>.log."""
    if fetcher is None:
        return
    with open(os.path.join(cfg.log_dir, "requests-%s.log" % now.strftime("%Y-%m-%d")), "a", encoding="utf-8") as f:
        f.write("".join(u + "\n" for u in fetcher.request_log))


def _apply(cfg: Config, dev: bool, fid: str, accept_fresh: bool) -> int:
    run, store = Runner(), Store(os.path.join(cfg.state_dir, "state.db"))
    fetcher: Optional[Fetcher] = None
    try:
        f = store.find(fid)
        if f is None:
            print(t("Entry %s not found in the latest report.", "Voce %s non trovata nell'ultimo report.") % clean_text(fid, 40))
            return 1
        if not can_apply(f):
            print(instructions(f))
            return 0
        fetcher = Fetcher(UrllibTransport(), cfg.allowed_hosts, min_interval=cfg.min_request_interval,
                          host_intervals=cfg.host_intervals)
        ctx = _ctx(cfg, dev, [], "", store, run, fetcher)
        live = reinventory(ctx, f.item)
        if live is None or live.version != f.item.version:
            print(t("State changed: %s is now %s, the report said %s. Run vulnwatch run again before applying.",
                    "Lo stato è cambiato: %s ora risulta %s, il report diceva %s. Rilancia vulnwatch run prima di applicare.") % (
                clean_text(f.item.name, 100), clean_text(live.version, 60) if live else t("not installed", "non installato"),
                clean_text(f.item.version, 60)))
            return 1
        note = None
        if f.item.kind in ("brew_formula", "brew_cask"):
            try:
                ctx.brew.update()
            except ValueError as e:
                note = t("brew update failed: %s", "brew update non riuscito: %s") % e
        audit_fn = make_audit(ctx, f, note, malicious_index(store), accept_fresh=accept_fresh, interactive=True)
        if audit_fn is None:
            print(instructions(f))
            return 0
        fresh = audit_fn()
        print(t("Audit of %s %s:", "Audit di %s %s:") % (f.item.kind, clean_text(f.item.name, 100)))
        for c in fresh.checks:
            print("  %-24s %-8s %s" % (c.name, c.status, clean_text(c.detail, 200)))
        if not fresh.green:
            print(t("Audit not green: nothing applied.", "Audit non verde: non applico nulla."))
            return 1
        answer = input(_confirm_prompt() % (clean_text(f.item.name, 100), clean_text(f.item.version, 60),
                                            fresh.candidate_version or t("update", "aggiornamento")))
        if not _confirmed(answer):
            print(t("Cancelled.", "Annullato."))
            return 0
        outcome = apply_finding(f, audit_fn, apply_context(ctx, fresh.candidate_version, accept_fresh))
        print(t("Outcome: %s", "Esito: %s") % outcome.status)
        for p in outcome.problems:
            print("- " + clean_text(p, 300))
        return 0 if outcome.status.startswith("applied") else 1
    finally:
        _write_request_log(cfg, datetime.now(timezone.utc), fetcher)
        store.close()


def _lock_age_hours(path: str) -> float:
    try:
        return (time.time() - os.path.getmtime(path)) / 3600.0
    except OSError:
        return 0.0


def main(argv: List[str], config_path: Optional[str] = None, notifier=None) -> int:
    if argv and argv[0] == "setup":
        if os.path.realpath(REPO_ROOT) == os.path.realpath(INSTALL_ROOT):
            print("Run setup from your clone of the repository: ./setup.sh")
            return 2
        return setup_mod.main(argv[1:], REPO_ROOT)
    args = _parser().parse_args(argv)
    dev = bool(getattr(args, "dev", False))
    is_run = args.cmd == "run"
    notify = notifier or (lambda t: report_mod.notify(t, Runner()))
    try:
        cfg = _config(dev, config_path)
    except ConfigError as e:
        print("Invalid configuration: %s" % e)
        if is_run:
            notify("vulnwatch: invalid configuration, job stopped")
        return 1
    set_language(cfg.language)
    if getpass.getuser() != cfg.user:
        print(t("vulnwatch runs only for the user %s.", "vulnwatch gira solo per l'utente %s.") % cfg.user)
        return 1
    if args.cmd == "status":
        # Read-only: no state folder, database or log is created just to look.
        db = os.path.join(cfg.state_dir, "state.db")
        store = Store(db) if os.path.isfile(db) else None
        try:
            for line in status_lines(cfg, INSTALL_ROOT, PLIST, Runner(), os.getuid(), store):
                print(line)
        finally:
            if store is not None:
                store.close()
        return 0
    if args.cmd == "selfcheck":
        problems = verify(INSTALL_ROOT, PLIST)
        for p in problems:
            print("- " + p)
        print(t("Installation intact.", "Installazione integra.") if not problems else t("Suspected tampering.", "Manomissione sospetta."))
        return 2 if problems else 0
    problems: List[str] = []
    if dev:
        print(t("--dev mode: self-check skipped, automatic lane off.", "Modalità --dev: auto-controllo saltato, corsia automatica spenta."))
    else:
        problems = verify(INSTALL_ROOT, PLIST)
    try:
        os.makedirs(cfg.state_dir, mode=0o700, exist_ok=True)
        os.makedirs(cfg.log_dir, mode=0o700, exist_ok=True)
    except OSError:
        if is_run:
            notify(t("vulnwatch: startup error, see the logs", "vulnwatch: errore in avvio, vedi i log"))
        raise
    if args.cmd == "report":
        files = sorted(glob.glob(os.path.join(cfg.state_dir, "reports", "[0-9]*.md")))
        print(files[-1] if files else t("No report yet.", "Nessun report ancora."))
        return 0 if files else 1
    if args.cmd == "ignore":
        store = Store(os.path.join(cfg.state_dir, "state.db"))
        try:
            store.add_ignore(args.id, clean_text(args.reason, 300), iso(datetime.now(timezone.utc)))
        except BaseUnreadable as e:
            print(t("The baseline of the check of this Mac (%s) cannot be read, so there is no telling what entry %s covers. "
                    "Nothing was ignored, and what you had ignored is as it was. Run `vulnwatch host` to write a new baseline, "
                    "then ignore the entry again.",
                    "La base del controllo di questo Mac (%s) non si legge, quindi non si può sapere cosa copre la voce %s. "
                    "Non è stato ignorato niente, e ciò che avevi ignorato è com'era. Lancia `vulnwatch host` per scrivere una "
                    "base nuova, poi ignora di nuovo la voce.") % (clean_text(str(e), 20), clean_text(args.id, 40)))
            return 1
        finally:
            store.close()
        print(t("Entry %s ignored. It stays visible in the Ignored section of the report.",
                "Voce %s ignorata. Resterà visibile nella sezione Ignorate del report.") % clean_text(args.id, 40))
        return 0
    if problems and not is_run:
        for p in problems:
            print("- " + p)
        print(t("Suspected tampering: nothing applied.", "Manomissione sospetta: non applico nulla.") if args.cmd == "apply" else
              t("Suspected tampering: stopped.", "Manomissione sospetta: mi fermo."))
        return 2
    if args.cmd == "accept-list":
        store = Store(os.path.join(cfg.state_dir, "state.db"))
        try:
            return _accept_list(store, args.name, args.count)
        finally:
            store.close()
    if args.cmd == "host" and not args.worker:
        return _host(cfg, dev, args.deep, notify)
    # The check of this Mac has a lock of its own: whatever happens to it, the daily run starts.
    lock_path = os.path.join(cfg.state_dir, "host.lock" if args.cmd in ("host", "restore") else "run.lock")
    lock = RunLock(lock_path)
    try:
        lock.__enter__()
    except AlreadyRunning:
        print(t("already running", "già in esecuzione"))
        if is_run and _lock_age_hours(lock_path) > _STALE_LOCK_HOURS:
            notify(t("vulnwatch: run stuck for more than %d hours", "vulnwatch: esecuzione bloccata da più di %d ore") % _STALE_LOCK_HOURS)
        return 4
    interrupted = False
    try:
        try:
            if is_run:
                return _run(cfg, dev, problems, notify)
            if args.cmd == "host":
                return _host_worker(cfg, dev, args.deep, notify)
            if args.cmd == "restore":
                return _restore(cfg, args.id)
            return _apply(cfg, dev, args.id, args.accept_fresh)
        except (KeyboardInterrupt, SystemExit):
            interrupted = True  # whoever stopped the run did not ask for anything else
            raise
        finally:
            lock.__exit__(None, None, None)
    finally:
        if is_run and cfg.host.enabled and not problems and not interrupted:
            try:
                _host(cfg, dev, False, notify)
            except Exception:  # noqa: BLE001 - the vulnerability check has its own outcome
                try:
                    notify(t("vulnwatch: the check of this Mac failed, see the logs", "vulnwatch: il controllo di questo Mac è fallito, vedi i log"))
                except Exception:  # noqa: BLE001
                    pass
