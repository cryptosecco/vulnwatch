"""One file, many spellings: the data volume's other name, capitals, accents, inode paths."""
import hashlib
import os
import unicodedata
import unittest

from tests.host_helpers import CODESIGN, OLD, FakeHost, by_kind, done
from vulnwatch.host import autostart, processes
from vulnwatch.host.fs import Guard, ReadError, canonical, resolve
from vulnwatch.host.runner import run_host
from vulnwatch.host.sign import APPLE, Signer, forbidden_path, system_path
from vulnwatch.proc import Runner

DATA = "/System/Volumes/Data"


class SpellingTest(unittest.TestCase):
    def setUp(self):
        self.h = FakeHost(quarantine=True)
        self.guard = Guard(self.h.home, (self.h.path("home/Private"),))

    def tearDown(self):
        self.h.close()

    def test_canonical(self):
        p = self.h.put("home/bin/x", "x")
        self.assertEqual(canonical(DATA + p), p)
        self.assertEqual(canonical(DATA.lower() + p), p)
        self.assertEqual(canonical(DATA + p + "-missing/y"), p + "-missing/y")
        self.assertEqual(canonical(p), p)
        # Not the same file as /usr/bin/...: the name is left as it is, and nobody trusts it.
        self.assertEqual(canonical(DATA + "/usr/bin/ls"), DATA + "/usr/bin/ls")

    def test_the_data_volume_is_not_apple_s(self):
        p = self.h.put("home/bin/x", "#!/bin/sh\n", 0o755)
        for x in (DATA + p, DATA.lower() + p, DATA + "/usr/bin/evil", "/System/Volumes/Preboot/x", "/usr/bin/../local/x", "/System/../Users/x"):
            self.assertFalse(system_path(x), x)
        s = Signer(Runner())
        self.assertEqual(s.signature(DATA + p).state, "unsigned")
        self.assertFalse(s.is_apple(DATA + p))

    def test_system_folders_are_forbidden_however_they_are_written(self):
        for x in ("/System/x", "/SYSTEM/x", "/usr/bin/x", "/USR/Bin/x", "/library/apple/x", DATA + "/usr/bin/x", "/System/Volumes/Preboot/x",
                  "/.vol/1/2", "/sbin/x"):
            self.assertTrue(forbidden_path(x), x)
        for x in ("/usr/local/bin/x", "/USR/LOCAL/x", "/Library/LaunchAgents/x", "/Users/x"):
            self.assertFalse(forbidden_path(x), x)

    def test_protected_folders_however_they_are_written(self):
        os.makedirs(self.h.path("home/Documents/Privé"))
        os.makedirs(self.h.path("home/Private"))
        d = self.h.put("home/Documents/Privé/x", "x")
        ino = os.stat(self.h.path("home/Documents/Privé"))
        guard = Guard(self.h.home, (self.h.path("home/Private"),))
        for p in (d, d.replace("/Documents/", "/documents/"), d.replace("/Documents/", "/DOCUMENTS/"), DATA + d, DATA + d.replace("Doc", "dOC"),
                  self.h.path("home/bin/../Documents/x"), self.h.path("home/./Documents"), self.h.path("home//Documents/x"),
                  unicodedata.normalize("NFD", d), "/.vol/%d/%d/x" % (ino.st_dev, ino.st_ino), self.h.path("home/PRIVATE/y"),
                  "/volumes/Disk/x", self.h.path("home/library/containers/x")):
            self.assertTrue(guard.blocked(p), p)
            with self.assertRaises(ReadError) as cm:
                resolve(p, guard)
            self.assertEqual(cm.exception.reason, "protected", p)
        self.assertFalse(guard.blocked(self.h.path("home/DocumentsX/x")))
        self.assertFalse(guard.blocked(self.h.path("home/Code/Documents/x")))

    def test_protected_folder_that_does_not_exist_yet(self):
        guard = Guard(self.h.home, (self.h.path("home/Priv\u00e9"),))
        for p in ("home/Prive\u0301/x", "home/PRIV\u00c9/x"):
            self.assertTrue(guard.blocked(self.h.path(p)), p)

    def test_protected_folder_by_identity(self):
        os.makedirs(self.h.path("home/Documents"))
        os.symlink(self.h.path("home/Documents"), self.h.path("home/other-name"))
        guard = Guard(self.h.home, ())
        self.assertTrue(guard.blocked(self.h.path("home/other-name/x")))

    def agent(self, prog):
        return self.h.agent("com.apple.softwareupdated", [prog], rel="home/Library/LaunchAgents/com.apple.softwareupdated.plist")

    def test_launch_agent_through_the_other_name_of_the_volume(self):
        data = b"\xcf\xfa\xed\xfeharmless"
        p = self.h.put("home/.cache/agentd", data, 0o755)
        self.h.store.put_hash_file("eset", "c/samples.sha256", "a" * 40, [(hashlib.sha256(data).hexdigest(), "")], OLD)
        self.agent(DATA + p)
        s = run_host(self.h.ctx(), os.path.join(self.h.cfg.state_dir, "reports"), deep=False)[1]
        e = [x for x in s.entries if x.kind == "launch_agent"][0]
        self.assertEqual(e.severity, "high")
        self.assertTrue({"apple_name", "place_hidden", "sign_unsigned"} <= set(e.reasons))
        self.assertEqual([x.path for x in s.entries if x.kind == "known_malware"], [p])
        self.assertEqual([(a["status"], a["path"]) for a in s.actions], [("quarantined", p)])

    def test_process_through_the_other_name_of_the_volume(self):
        p = self.h.put("home/Downloads/x", b"\xcf\xfa\xed\xfe", 0o755)
        self.h.proc(DATA + p)
        e = by_kind(processes.check(self.h.ctx()), "process")[0]
        self.assertIn("place_downloads", e.reasons)

    def test_program_in_downloads_with_other_capitals(self):
        p = self.h.put("home/Downloads/x", b"\xcf\xfa\xed\xfe", 0o755)
        self.h.agent("com.x", [p.replace("/Downloads/", "/downloads/")])
        e = by_kind(autostart.check(self.h.ctx()), "launch_agent")[0]
        self.assertIn("place_downloads", e.reasons)


class HidingPlaceTest(unittest.TestCase):
    """What starts or runs from a folder vulnwatch does not enter cannot be judged: at least it must be looked at."""

    def setUp(self):
        self.h = FakeHost()

    def tearDown(self):
        self.h.close()

    def test_at_least_to_look_at(self):
        for rel in ("home/Documents/x", "home/Library/Containers/c/x", "home/Library/Application Support/vulnwatch/x"):
            p = self.h.put(rel, b"\xcf\xfa\xed\xfe", 0o755)
            self.h.agent("com.x", [p])
            self.h.procs.clear()
            self.h.proc(p)
            ctx = self.h.ctx()
            for e in by_kind(autostart.check(ctx), "launch_agent") + by_kind(processes.check(ctx), "process"):
                self.assertEqual((e.severity, "place_protected" in e.reasons), ("medium", True), rel)
        self.assertEqual([c for c in self.h.mac.calls if CODESIGN in c], [])


class AppStoreTest(unittest.TestCase):
    """What Apple signs for the App Store is signed by Apple too."""

    def test_requirement(self):
        self.assertIn("anchor apple or", APPLE)
        self.assertIn("1.2.840.113635.100.6.1.9", APPLE)
        seen = []

        def run(argv, timeout, env=None):
            seen.append(argv)
            return done(0 if argv[2] == "-R=" + APPLE else 3)
        self.assertTrue(Signer(run).is_apple("/Applications/X.app"))
        self.assertEqual(seen, [[CODESIGN, "--verify", "-R=" + APPLE, "/Applications/X.app"]])

    def test_codesign_accepts_the_requirement(self):
        s = Signer(Runner())
        self.assertTrue(Runner()([CODESIGN, "--verify", "-R=" + APPLE, "/bin/ls"], timeout=30).returncode == 0)
        h = FakeHost()
        try:
            self.assertFalse(s.is_apple(h.put("home/x", "#!/bin/sh\n", 0o755)))
        finally:
            h.close()


if __name__ == "__main__":
    unittest.main()
