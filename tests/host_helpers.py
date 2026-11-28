"""A fake home and a fake system root in a temporary folder, and a fake of Apple's command line tools."""
import dataclasses
import json
import os
import plistlib
import shutil
import subprocess
import tempfile

from tests.helpers import NOW
from tests.test_config import REPO_CONFIG
from vulnwatch.config import HostConfig, load_config
from vulnwatch.host.context import HostContext, Process
from vulnwatch.store import Store

UID = os.getuid()
OLD = "2026-10-01T00:00:00.000Z"  # listed long enough ago to be certain
CODESIGN = "/usr/bin/codesign"


def done(rc=0, out="", err=""):
    return subprocess.CompletedProcess([], rc, out, err)


class FakeMac:
    """Answers like a healthy Mac. `sign` maps a path to apple, adhoc, invalid, untrusted, error or a Team ID."""

    def __init__(self):
        self.calls = []
        self.sign = {}
        self.loaded = set()
        self.plists = {}  # service -> the plist launchd loaded it from
        self.answers = {
            ("/usr/bin/csrutil", "status"): done(0, "System Integrity Protection status: enabled.\n"),
            ("/usr/sbin/spctl", "--status"): done(0, "assessments enabled\n"),
            ("/usr/bin/fdesetup", "status"): done(0, "FileVault is On.\n"),
            ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"): done(0, "Firewall is enabled. (State = 1)\n"),
            ("/usr/bin/xprotect", "version"): done(0, "Version: 5377 Installed: 2026-11-01 19:30:33 +0000\n"),
            ("/usr/bin/crontab", "-l"): done(1, "", "crontab: no crontab for someone\n"),
            ("/usr/bin/profiles", "list"): done(0, "There are no configuration profiles installed for user 'someone'\n"),
            ("/usr/bin/profiles", "status", "-type", "enrollment"): done(0, "Enrolled via DEP: No\nMDM enrollment: No\n"),
            ("/usr/bin/systemextensionsctl", "list"): done(0, "0 extension(s)\n"),
            ("/usr/bin/kmutil", "showloaded", "--list-only"): done(0, "Index Refs Address Size Wired Name (Version) UUID <Linked Against>\n"),
            ("/bin/launchctl", "print-disabled", "gui/%d" % UID): done(0, "\n\tdisabled services = {\n\t}\n"),
        }

    def __call__(self, argv, timeout, env=None):
        argv = list(argv)
        self.calls.append(argv)
        assert os.path.isabs(argv[0]) and timeout and timeout > 0, argv
        if tuple(argv) in self.answers:
            return self.answers[tuple(argv)]
        if argv[0] == CODESIGN:
            return self._codesign(argv)
        if argv[0] == "/bin/launchctl":
            return self._launchctl(argv)
        if argv[0] == "/usr/sbin/lsof":
            return done(1)
        if argv[0] == "/usr/bin/pluginkit":
            return done(0)
        return done(127)

    def _codesign(self, argv):
        path = argv[-1]
        who = self.sign.get(path, "unsigned")
        if who == "error":
            return done(124, "", "timeout")
        if who == "unsigned":
            plain = os.path.isdir(path) and not os.path.exists(os.path.join(path, "Contents", "Info.plist"))
            return done(1, "", "%s: %s\n" % (path, "bundle format unrecognized, invalid, or unsuitable" if plain else
                                             "code object is not signed at all"))
        if "-dv" in argv:
            sig = {"adhoc": "Signature=adhoc\nTeamIdentifier=not set\n", "apple": "Authority=Software Signing\nTeamIdentifier=not set\n",
                   "appstore": "Authority=Apple Mac OS Application Signing\nTeamIdentifier=ABCDE12345\n",
                   "untrusted": "Authority=Someone\nTeamIdentifier=not set\n", "invalid": "Authority=X\nTeamIdentifier=ABCDE12345\n"}
            return done(0, "", sig.get(who, "Authority=Developer ID\nTeamIdentifier=%s\n" % who))
        if who == "invalid":
            return done(1, "", "%s: invalid signature (code or signature have been modified)\n" % path)
        if "-R=anchor apple" in argv:
            return done(0 if who == "apple" else 3)
        if any(a.startswith("-R=anchor apple or") for a in argv):
            return done(0 if who in ("apple", "appstore") else 3)
        return done(0 if who not in ("adhoc", "untrusted") else 3)

    def _launchctl(self, argv):
        if argv[1] == "print":
            if argv[2] not in self.loaded:
                return done(113)
            return done(0, "%s = {\n\tactive count = 1\n\tpath = %s\n\ttype = LaunchAgent\n}\n" % (
                argv[2], self.plists.get(argv[2], "(submitted by x)")))
        if argv[1] == "bootout":
            if argv[2] in self.loaded:
                self.loaded.discard(argv[2])
                return done(0)
            return done(3)
        if argv[1] == "bootstrap":
            with open(argv[3], "rb") as f:
                service = argv[2] + "/" + plistlib.load(f)["Label"]
            self.loaded.add(service)
            self.plists[service] = argv[3]
            return done(0)
        return done(64)

    def ran(self, *prefix):
        return [c for c in self.calls if tuple(c[:len(prefix)]) == prefix]


class FakeHost:
    def __init__(self, quarantine=False):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.home = os.path.join(self.tmp, "home")
        self.root = os.path.join(self.tmp, "root")
        os.makedirs(self.home)
        os.makedirs(self.root)
        self.mac = FakeMac()
        self.procs = []
        state = os.path.join(self.home, "Library", "Application Support", "vulnwatch")
        logs = os.path.join(self.home, "Library", "Logs", "vulnwatch")
        os.makedirs(state)
        os.makedirs(logs)
        self.cfg = dataclasses.replace(
            load_config(REPO_CONFIG), state_dir=state, log_dir=logs, brew=None, npm_global=None, runtimes=(),
            app_dirs=(os.path.join(self.root, "Applications"),), lockfile_roots=(os.path.join(self.home, "Code"),),
            protected_dirs=(os.path.join(self.home, "Documents"),), host=HostConfig(quarantine=quarantine))
        self.store = Store(os.path.join(state, "state.db"))
        self.log = os.path.join(logs, "actions.jsonl")
        self.put("root/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
                 plistlib.dumps({"CFBundleShortVersionString": "5377"}))
        self.put("root/Library/Preferences/com.apple.SoftwareUpdate.plist",
                 plistlib.dumps({"ConfigDataInstall": True, "CriticalUpdateInstall": True}))

    def close(self):
        self.store.close()
        for dirpath, dirnames, _ in os.walk(self.tmp):
            for d in dirnames:
                p = os.path.join(dirpath, d)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def path(self, rel):
        return os.path.join(self.tmp, rel)

    def put(self, rel, data="", mode=0o644):
        p = self.path(rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if isinstance(data, (dict, list)):
            data = json.dumps(data, indent=1)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        os.chmod(p, mode)
        return p

    def agent(self, label, args, rel=None, **extra):
        return self.put(rel or "home/Library/LaunchAgents/%s.plist" % label,
                        plistlib.dumps(dict({"Label": label, "ProgramArguments": args}, **extra)))

    def load(self, label, plist):
        """The launch agent is running, loaded from this plist."""
        service = "gui/%d/%s" % (UID, label)
        self.mac.loaded.add(service)
        self.mac.plists[service] = plist

    def proc(self, path, pid=None, uid=UID):
        self.procs.append(Process(pid or 1000 + len(self.procs), uid, path))

    def ctx(self, now=NOW):
        return HostContext(cfg=self.cfg, run=self.mac, now=now, home=self.home, uid=UID, store=self.store,
                           actions_log=self.log, root=self.root, processes=lambda: list(self.procs))


def by_kind(result, kind):
    return [e for e in result.entries if e.kind == kind]


def alerts(result):
    return [e for e in result.entries if e.severity != "info"]
