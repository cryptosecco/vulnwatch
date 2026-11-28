import hashlib
import os
import plistlib
import unittest

from tests.host_helpers import CODESIGN, OLD, FakeHost, by_kind, done
from vulnwatch.host import deep

BAD = b"#!/bin/sh\necho harmless test file\n"


class DeepTest(unittest.TestCase):
    def setUp(self):
        self.h = FakeHost()
        self.h.store.put_hash_file("eset", "c/samples.sha256", "a" * 40, [(hashlib.sha256(BAD).hexdigest(), "")], OLD)

    def tearDown(self):
        self.h.close()

    def check(self):
        self.ctx = self.h.ctx()
        return deep.check(self.ctx)

    def test_hashes_everything_on_the_path(self):
        self.h.put("root/usr/bin/true", b"x", 0o755)
        t = self.h.put("root/usr/local/bin/tool", b"y", 0o755)
        bad = self.h.put("home/.local/bin/evil", BAD, 0o755)
        r, targets = self.check()
        self.assertEqual({e.key for e in by_kind(r, "executable")}, {"/usr/local/bin/tool", "~/.local/bin/evil"})
        self.assertEqual([e.fingerprint for e in by_kind(r, "executable") if e.path == t], [hashlib.sha256(b"y").hexdigest()[:16]])
        self.assertEqual([e.path for e in by_kind(r, "known_malware")], [bad])
        self.assertEqual([x.path for x in targets], [bad])

    def test_known_malware_in_a_system_folder_is_reported(self):
        p = self.h.put("root/usr/bin/evil", BAD, 0o755)
        r, _ = self.check()
        self.assertEqual([e.path for e in by_kind(r, "known_malware")], [p])

    def app(self, name, sign=None):
        a = self.h.path("root/Applications/%s.app" % name)
        self.h.put("root/Applications/%s.app/Contents/Info.plist" % name,
                   plistlib.dumps({"CFBundleIdentifier": "com." + name.lower(), "CFBundleExecutable": name}))
        self.h.put("root/Applications/%s.app/Contents/MacOS/%s" % (name, name), b"\xcf\xfa\xed\xfe" + name.encode(), 0o755)
        if sign:
            self.h.mac.sign[a] = sign
        return a

    def test_signatures_of_all_apps(self):
        self.app("Good", "ABCDE12345")
        self.app("Apple", "apple")
        self.app("Broken", "invalid")
        self.app("Plain")
        self.app("Adhoc", "adhoc")
        self.app("Own", "untrusted")
        r, _ = self.check()
        got = {e.name: (e.severity, e.reasons) for e in by_kind(r, "app_signature")}
        self.assertEqual(got, {"Good.app": ("info", ()), "Apple.app": ("info", ()), "Broken.app": ("high", ("sign_invalid",)),
                               "Plain.app": ("medium", ("sign_unsigned",)), "Adhoc.app": ("low", ("sign_adhoc",)),
                               "Own.app": ("medium", ("sign_untrusted",))})
        # The whole bundle is verified, resources included.
        full = [c for c in self.h.mac.ran(CODESIGN, "--verify") if c[-1].endswith("Good.app")]
        self.assertTrue(any("--ignore-resources" not in c for c in full))

    def test_change_of_developer_is_a_change(self):
        self.app("Good", "ABCDE12345")
        a = by_kind(self.check()[0], "app_signature")[0].fingerprint
        self.app("Good", "ZZZZZ99999")
        self.assertNotEqual(by_kind(self.check()[0], "app_signature")[0].fingerprint, a)

    def test_app_that_cannot_be_verified_is_not_clean(self):
        a = self.app("Slow", "error")
        r, _ = self.check()
        self.assertIn(("app_signature", a, "command"), r.unseen)
        self.assertEqual(by_kind(r, "app_signature"), [])

    def test_main_executable_of_apps_is_hashed(self):
        a = self.app("Evil", "ABCDE12345")
        p = self.h.put("root/Applications/Evil.app/Contents/MacOS/Evil", BAD, 0o755)
        r, targets = self.check()
        self.assertEqual([t.path for t in targets], [p])
        self.assertTrue(a)

    def test_budget_is_declared(self):
        for i in range(3):
            self.app("A%d" % i, "ABCDE12345")
        old, deep.BUDGET = deep.BUDGET, -1
        try:
            r, _ = self.check()
        finally:
            deep.BUDGET = old
        self.assertIn(("app_signature", "", "time"), r.unseen)
        self.assertIn("app_signature", r.blind_kinds)

    def test_missing_folders(self):
        r, targets = self.check()
        self.assertEqual((r.entries, targets), ([], []))
        self.assertFalse(os.path.exists(self.h.path("root/Applications")))
        self.assertEqual(done().returncode, 0)


if __name__ == "__main__":
    unittest.main()
