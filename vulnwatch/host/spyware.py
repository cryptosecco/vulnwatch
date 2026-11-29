"""Browser extensions and apps that can watch the screen, the keyboard, the microphone or the camera."""
import os
import plistlib
import re
import sqlite3
from typing import Dict, Iterator, List, Optional, Set, Tuple

from ..sanitize import clean_text
from .common import blind, guarded, on_disk, program_reasons, run_steps, worst_of
from .context import HostContext
from .fs import ReadError, fold, list_dir, loads, read_bytes, real_path
from .model import SEVERITIES, CheckResult, HostEntry
from .redact import digest, safe_url

CHECK = "spyware"
_APP_SUPPORT = "Library/Application Support"
_JSON_MAX = 40_000_000
_SKIP_NAMES = re.compile(r"^(?:com\.apple\..*|AddressBook|CallHistory.*|MobileSync|Knowledge|CloudDocs|iCloud|FaceTime|vulnwatch)$")
_EXT_ID = re.compile(r"^[a-p]{32}$")
_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,29}$")
_STORES = ("https://clients2.google.com", "https://edge.microsoft.com", "https://extension-updates.opera.com",
           "https://go-updater.brave.com", "https://extensionupdater.brave.com")
_BROAD = re.compile(r"^(?:<all_urls>|(?:\*|https?)://\*/.*)$")
_POWERFUL = {"debugger", "proxy", "desktopCapture", "pageCapture", "nativeMessaging", "management", "vpnProvider",
             "webRequestAuthProvider", "contentSettings", "privacy"}
_SHARP = {"debugger", "proxy", "desktopCapture", "vpnProvider", "webRequestAuthProvider"}
_COMPONENT = (5, 10)
_LOCATIONS = {4: "ext_unpacked", 8: "ext_unpacked", 2: "ext_sideloaded", 3: "ext_sideloaded", 6: "ext_sideloaded",
              7: "ext_policy", 9: "ext_policy"}
_TCC = {"kTCCServiceScreenCapture": "screen", "kTCCServiceListenEvent": "keyboard", "kTCCServicePostEvent": "control",
        "kTCCServiceAccessibility": "accessibility", "kTCCServiceMicrophone": "microphone", "kTCCServiceCamera": "camera",
        "kTCCServiceSystemPolicyAllFiles": "full disk"}
_DECLARED = (("NSCameraUsageDescription", "camera"), ("NSMicrophoneUsageDescription", "microphone"),
             ("NSAppleEventsUsageDescription", "automation"), ("NSSpeechRecognitionUsageDescription", "speech"))


# Where a browser's data are -> its application. Of the others nothing is said.
_APPS = {"Google/Chrome": "Google Chrome.app", "Google/Chrome Beta": "Google Chrome Beta.app", "Google/Chrome Canary": "Google Chrome Canary.app",
         "BraveSoftware/Brave-Browser": "Brave Browser.app", "Microsoft Edge": "Microsoft Edge.app", "Arc/User Data": "Arc.app",
         "Dia/User Data": "Dia.app", "Comet": "Comet.app", "Vivaldi": "Vivaldi.app", "Chromium": "Chromium.app",
         "com.operasoftware.Opera": "Opera.app"}


_MAX_FOLDERS = 5000


def _applications(ctx: HostContext) -> Optional[Set[str]]:
    """The names of all that is installed or running. None: something could not be looked at."""
    names: Set[str] = set()
    try:
        for p in ctx.processes():
            names.update(fold(x) for x in p.path.split("/") if x.lower().endswith(".app"))
    except Exception:  # noqa: BLE001
        return None
    stack = list(dict.fromkeys(list(ctx.cfg.app_dirs) + [ctx.sys("/Applications"), ctx.user("Applications")]))
    looked = 0
    while stack:
        d = stack.pop()
        looked += 1
        if looked > _MAX_FOLDERS or ctx.guard.blocked(d):
            return None
        try:
            for e in list_dir(d):
                app = e.name.lower().endswith(".app")
                if app:
                    names.add(fold(e.name))
                if e.is_symlink():
                    if not app:
                        return None  # it may be a folder of applications somewhere else
                    names.add(fold(os.path.basename(os.readlink(e.path))))
                elif not app and e.is_dir(follow_symlinks=False):
                    stack.append(e.path)
        except ReadError as e:
            if e.reason != "missing":
                return None
        except OSError:
            return None
    return names


def _installed(ctx: HostContext, browser: str) -> bool:
    """False only when its application is known, is not running, and every folder of applications, however deep, was looked
    at and does not have it."""
    app = _APPS.get(browser)
    if app is None:
        return True
    if not ctx.applications:
        ctx.applications.append(_applications(ctx))
    return ctx.applications[0] is None or fold(app) in ctx.applications[0]


def _strings(v) -> List[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _json(path: str):
    try:
        return loads(read_bytes(path, _JSON_MAX).decode("utf-8", "replace"))
    except ValueError as e:
        raise ReadError("malformed") from e


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def user_data_dirs(ctx: HostContext) -> Iterator[str]:
    """Chromium-style browsers, known or not: folders with a "Local State" file, up to three levels down."""
    stack = [(ctx.user(_APP_SUPPORT), 0)]
    while stack:
        d, depth = stack.pop()
        if ctx.guard.blocked(d):
            continue
        try:
            entries = list_dir(d)
        except ReadError:
            continue
        if depth and any(e.name == "Local State" and e.is_file(follow_symlinks=False) for e in entries):
            yield d
            continue
        if depth < 3:
            stack += [(e.path, depth + 1) for e in reversed(entries)
                      if e.is_dir(follow_symlinks=False) and not _SKIP_NAMES.match(e.name)]


def _name(manifest: dict, folder: str) -> str:
    name = manifest.get("name")
    name = name if isinstance(name, str) else ""
    m = re.match(r"^__MSG_(\w{1,80})__$", name)
    if not m:
        return name
    for loc in dict.fromkeys([str(manifest.get("default_locale") or "en"), "en", "en_US"]):
        if re.match(r"^[A-Za-z_]{2,8}$", loc):
            try:
                doc = _dict(_json(os.path.join(folder, "_locales", loc, "messages.json")))
            except ReadError:
                continue
            for k, v in doc.items():
                if isinstance(k, str) and k.lower() == m.group(1).lower() and isinstance(_dict(v).get("message"), str):
                    return v["message"]
    return name


def _permissions(manifest: dict, pref: dict) -> List[str]:
    out = _strings(manifest.get("permissions")) + _strings(manifest.get("host_permissions"))
    scripts = manifest.get("content_scripts")
    for cs in scripts if isinstance(scripts, list) else []:
        out += _strings(_dict(cs).get("matches"))
    active = _dict(pref.get("active_permissions"))
    out += _strings(active.get("api")) + _strings(active.get("explicit_host")) + _strings(active.get("scriptable_host"))
    return sorted(set(out))


def _reasons(perms: List[str], location: Optional[int], update_url: str, orphan: bool) -> List[Tuple[str, str]]:
    out = []
    broad = any(_BROAD.match(p) for p in perms)
    powerful = _POWERFUL & set(perms)
    off_store = location in _LOCATIONS or safe_url(update_url) not in _STORES
    if location in _LOCATIONS:
        out.append((_LOCATIONS[location], "medium"))
    elif off_store:
        out.append(("ext_not_store", "medium"))
    if orphan:
        out.append(("ext_orphan", "low"))
    if broad:
        out.append(("ext_broad", "high" if off_store else "low"))
    if powerful:
        out.append(("ext_powerful", "medium" if broad and (powerful & _SHARP) else "info"))
    return out


def _manifest(folder: str) -> dict:
    return _dict(_json(os.path.join(folder, "manifest.json")))


def _newest(ext_dir: str) -> Optional[str]:
    try:
        found = [e.path for e in list_dir(ext_dir) if e.is_dir(follow_symlinks=False)
                 and os.path.isfile(os.path.join(e.path, "manifest.json"))]
    except ReadError:
        return None
    return found[-1] if found else None


def _profile(ctx: HostContext, r: CheckResult, browser: str, profile: str, path: str) -> None:
    settings: Dict[str, dict] = {}
    for name in ("Preferences", "Secure Preferences"):
        p = os.path.join(path, name)
        try:
            doc = _dict(_dict(_dict(_json(p)).get("extensions")).get("settings"))
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("extension", p, e.reason))
                r.blind_paths.add(path)
            continue
        settings.update({k: v for k, v in doc.items() if isinstance(k, str) and isinstance(v, dict)})
    ext_root = os.path.join(path, "Extensions")
    try:
        on_disk = [e.name for e in list_dir(ext_root) if _EXT_ID.match(e.name)]
    except ReadError as e:
        on_disk = []
        if e.reason != "missing":
            r.unseen.append(("extension", ext_root, e.reason))
    for ext_id in sorted(set(settings) | set(on_disk)):
        guarded(r, "extension", os.path.join(ext_root, ext_id), _extension, ctx, r, "%s|%s" % (browser, profile), ext_root, ext_id,
                settings.get(ext_id), ext_id in on_disk)


def _extension(ctx: HostContext, r: CheckResult, where: str, ext_root: str, ext_id: str, known: Optional[dict], on_disk: bool) -> None:
    pref = known or {}
    location = pref.get("location") if isinstance(pref.get("location"), int) else None
    if location in _COMPONENT:
        return
    folder = pref.get("path") if isinstance(pref.get("path"), str) else ""
    folder = os.path.normpath(os.path.join(ext_root, folder)) if folder else (_newest(os.path.join(ext_root, ext_id)) or "")
    manifest = {}
    if folder and not ctx.guard.blocked(folder) and not ctx.guard.blocked(real_path(folder)):
        try:
            manifest = _manifest(folder)
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("extension", folder, e.reason))
    elif folder:
        r.unseen.append(("extension", folder, "protected"))
    manifest = manifest or _dict(pref.get("manifest"))
    if not manifest and not pref.get("state") and not on_disk:
        return  # a leftover of a removed extension
    perms = _permissions(manifest, pref)
    update = manifest.get("update_url") if isinstance(manifest.get("update_url"), str) else ""
    reasons = _reasons(perms, location, update, known is None)
    if any(sev != "info" for _, sev in reasons) and not _installed(ctx, where.split("|")[0]):
        # Nothing runs it while the browser is not there: still shown, one step milder.
        reasons = [(code, SEVERITIES[max(SEVERITIES.index(sev) - 1, 0)]) for code, sev in reasons] + [("browser_gone", "low")]
    r.entries.append(HostEntry(
        CHECK, "extension", "%s|%s" % (where, ext_id), worst_of(s for _, s in reasons), clean_text(_name(manifest, folder) or ext_id, 120),
        folder, digest(location, safe_url(update), *perms), tuple(x for x, _ in reasons),
        detail=(("browser", where.split("|")[0]), ("version", _version(manifest.get("version"))))))


def _version(v: object) -> str:
    return v if isinstance(v, str) and _VERSION.match(v) else ""


def _chromium(ctx: HostContext, r: CheckResult) -> None:
    base = ctx.user(_APP_SUPPORT)
    for data in user_data_dirs(ctx):
        browser = os.path.relpath(data, base)
        try:
            entries = list_dir(data)
        except ReadError as e:
            r.unseen.append(("extension", data, e.reason))
            continue
        for e in entries:
            if e.is_dir(follow_symlinks=False) and any(os.path.lexists(os.path.join(e.path, n))
                                                       for n in ("Secure Preferences", "Extensions")):
                guarded(r, "extension", e.path, _profile, ctx, r, browser, e.name, e.path)
        guarded(r, "native_host", data, _native_hosts, ctx, r, os.path.join(data, "NativeMessagingHosts"))


def _native_hosts(ctx: HostContext, r: CheckResult, d: str) -> None:
    try:
        files = [e for e in list_dir(d) if e.name.endswith(".json")]
    except ReadError as e:
        if e.reason != "missing":
            r.unseen.append(("native_host", d, e.reason))
        return
    for e in files:
        reasons: List[Tuple[str, str]] = []
        prog = ""
        try:
            prog = _dict(_json(e.path)).get("path")
            prog = real_path(prog) if isinstance(prog, str) and os.path.isabs(prog) else ""
            if prog and on_disk(ctx, r, "native_host", prog):
                reasons = program_reasons(ctx, prog)
                ctx.candidate(prog, "native_host")
            elif prog:
                reasons = [("missing_program", "low")]
        except ReadError as err:
            r.unseen.append(("native_host", e.path, err.reason))
        r.entries.append(HostEntry(CHECK, "native_host", ctx.show(e.path), worst_of(s for _, s in reasons), e.name[:-5], e.path,
                                   digest(prog), tuple(x for x, _ in reasons)))


def _firefox(ctx: HostContext, r: CheckResult) -> None:
    base = ctx.user(_APP_SUPPORT + "/Firefox/Profiles")
    try:
        profiles = [e for e in list_dir(base) if e.is_dir(follow_symlinks=False)]
    except ReadError as e:
        if e.reason != "missing":
            r.unseen.append(("extension", base, e.reason))
        return
    for prof in profiles:
        p = os.path.join(prof.path, "extensions.json")
        try:
            addons = _dict(_json(p)).get("addons")
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("extension", p, e.reason))
            continue
        for a in addons if isinstance(addons, list) else []:
            guarded(r, "extension", p, _addon, r, prof.name, p, _dict(a))


def _addon(r: CheckResult, profile: str, path: str, a: dict) -> None:
    if a.get("type") != "extension" or not str(a.get("location", "")).startswith("app-profile"):
        return
    up = _dict(a.get("userPermissions"))
    perms = sorted(set(_strings(up.get("permissions")) + _strings(up.get("origins"))))
    src = a.get("sourceURI") if isinstance(a.get("sourceURI"), str) else ""
    signed = a.get("signedState") if isinstance(a.get("signedState"), int) else 0
    elsewhere = bool(src) and safe_url(src) != "https://addons.mozilla.org"
    reasons = []
    if signed <= 0:
        reasons.append(("ext_unsigned", "medium"))
    if elsewhere:
        reasons.append(("ext_not_store", "low"))
    if any(_BROAD.match(x) for x in perms):
        reasons.append(("ext_broad", "high" if signed <= 0 or elsewhere else "low"))
    if _POWERFUL & set(perms):
        reasons.append(("ext_powerful", "info"))
    name, ext_id = _dict(a.get("defaultLocale")).get("name"), a.get("id") if isinstance(a.get("id"), str) else "?"
    r.entries.append(HostEntry(
        CHECK, "extension", "Firefox|%s|%s" % (profile, ext_id), worst_of(s for _, s in reasons),
        clean_text(name if isinstance(name, str) else ext_id, 120), path, digest(signed, safe_url(src), *perms),
        tuple(x for x, _ in reasons), detail=(("browser", "Firefox"), ("version", _version(a.get("version"))))))


def _safari(ctx: HostContext, r: CheckResult) -> None:
    for point in ("com.apple.Safari.web-extension", "com.apple.Safari.extension"):
        out = ctx.run(["/usr/bin/pluginkit", "-mA", "-p", point], timeout=30)
        if out.returncode != 0:
            r.unseen.append(("extension", "Safari", "command"))
            continue
        for m in re.finditer(r"^\s*[+\-!?=]?\s*([\w.-]+)\(", out.stdout or "", re.MULTILINE):
            r.entries.append(HostEntry(CHECK, "extension", "Safari||" + m.group(1), "info", m.group(1), "",
                                       detail=(("browser", "Safari"),)))


def _tcc(ctx: HostContext, r: CheckResult) -> None:
    rel = "Library/Application Support/com.apple.TCC/TCC.db"
    for p in (ctx.user(rel), ctx.sys("/" + rel)):
        try:
            with open(p, "rb") as f:
                f.read(16)
            db = sqlite3.connect("file:%s?mode=ro&immutable=1" % p.replace("?", "%3f").replace("#", "%23"), uri=True, timeout=5)
            try:
                rows = db.execute("SELECT service, client, auth_value FROM access").fetchall()
            finally:
                db.close()
        except FileNotFoundError:
            continue
        except (OSError, sqlite3.Error) as e:
            r.unseen.append(("privacy_grant", p, "needs_fda" if isinstance(e, OSError) else "malformed"))
            r.blind_kinds.add("privacy_grant")
            continue
        for service, client, auth in rows:
            if service in _TCC and auth == 2:
                r.entries.append(HostEntry(CHECK, "privacy_grant", "%s|%s" % (service, client), "info", clean_text(client, 120), "",
                                           detail=(("can", _TCC[service]),)))


def _declared(ctx: HostContext, r: CheckResult) -> None:
    for d in ctx.cfg.app_dirs:
        try:
            apps = [e for e in list_dir(d) if e.name.endswith(".app")]
        except ReadError as e:
            if e.reason != "missing":
                r.unseen.append(("privacy_declared", d, e.reason))
                blind(r, "privacy_declared", e.reason)
            continue
        for app in apps:
            try:
                info = _dict(plistlib.loads(read_bytes(os.path.join(app.path, "Contents", "Info.plist"), 5_000_000)))
            except Exception:  # noqa: BLE001 - an unreadable bundle is an inventory matter, not a permission
                continue
            caps = [name for key, name in _DECLARED if info.get(key)]
            if caps:
                bid = info.get("CFBundleIdentifier")
                r.entries.append(HostEntry(CHECK, "privacy_declared", bid if isinstance(bid, str) else app.name, "info", app.name,
                                           app.path, digest(*caps), detail=(("can_ask", ", ".join(caps)),)))


def check(ctx: HostContext, r: Optional[CheckResult] = None) -> CheckResult:
    r = CheckResult(CHECK) if r is None else r
    run_steps(r, [("extension", lambda: _chromium(ctx, r)), ("extension", lambda: _firefox(ctx, r)),
                  ("extension", lambda: _safari(ctx, r)), ("privacy_grant", lambda: _tcc(ctx, r)),
                  ("privacy_declared", lambda: _declared(ctx, r))])
    return r
