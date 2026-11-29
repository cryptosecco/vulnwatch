import hashlib
import os
import plistlib
import unittest
from unittest import mock

from tests.host_helpers import CODESIGN, OLD, FakeHost, by_kind, done
from vulnwatch.host import deep, limits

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

    def wrapper(self, name="Tool", sign="ABCDE12345", own="invalid", inside=()):
        """An application that is only a link to an executable kept elsewhere."""
        target = self.h.put("root/opt/homebrew/Cellar/%s/1/bin/%s" % (name, name), b"\xcf\xfa\xed\xfe", 0o755)
        self.h.mac.sign[target] = sign
        a = self.h.path("root/Applications/%s.app" % name)
        self.h.put("root/Applications/%s.app/Contents/Info.plist" % name, plistlib.dumps({"CFBundleExecutable": name}))
        os.makedirs(a + "/Contents/MacOS")
        os.symlink(target, a + "/Contents/MacOS/" + name)
        for rel in inside:
            self.h.put("root/Applications/%s.app/Contents/%s" % (name, rel), "x")
        self.h.mac.sign[a] = own
        return a, target

    def state(self, a):
        return [(e.severity, e.reasons) for e in by_kind(self.check()[0], "app_signature") if e.path == a]

    def test_a_wrapper_around_a_signed_program(self):
        for n, own in enumerate(("invalid", "unsigned", "untrusted", "adhoc", "error")):
            a, target = self.wrapper("W%d" % n, own=own)
            self.assertEqual(self.state(a), [("low", ("app_wrapper",))], own)
            e = [x for x in by_kind(self.check()[0], "app_signature") if x.path == a][0]
            self.assertEqual(dict(e.detail), {"team": "ABCDE12345", "target": self.ctx.show(target)})

    def test_a_wrapper_around_something_else_is_what_it_is(self):
        for n, (sign, inside) in enumerate((("unsigned", ()), ("adhoc", ()), ("invalid", ()), ("untrusted", ()), ("error", ()),
                                            ("ABCDE12345", ("MacOS/other",)), ("ABCDE12345", ("Resources/x.sh",)), ("ABCDE12345", ("Frameworks/y",)))):
            a, _ = self.wrapper("W%d" % n, sign=sign, inside=inside)
            self.assertEqual(self.state(a), [("high", ("sign_invalid",))], (sign, inside))

    def test_a_change_of_target_is_a_change(self):
        a, target = self.wrapper()
        one = [x.fingerprint for x in by_kind(self.check()[0], "app_signature") if x.path == a]
        self.h.mac.sign[target] = "ZZZZZ99999"
        two = [x.fingerprint for x in by_kind(self.check()[0], "app_signature") if x.path == a]
        other = self.h.put("root/opt/other/Tool", b"\xcf\xfa\xed\xfe", 0o755)
        self.h.mac.sign[other] = "ZZZZZ99999"
        os.unlink(a + "/Contents/MacOS/Tool")
        os.symlink(other, a + "/Contents/MacOS/Tool")
        three = [x.fingerprint for x in by_kind(self.check()[0], "app_signature") if x.path == a]
        self.assertEqual(len({one[0], two[0], three[0]}), 3)

    def test_a_link_inside_the_bundle_is_no_wrapper(self):
        a = self.h.path("root/Applications/In.app")
        self.h.put("root/Applications/In.app/Contents/Info.plist", plistlib.dumps({"CFBundleExecutable": "In"}))
        real = self.h.put("root/Applications/In.app/Contents/MacOS/real", b"\xcf\xfa\xed\xfe", 0o755)
        os.symlink("real", a + "/Contents/MacOS/In")
        self.h.mac.sign.update({a: "invalid", real: "ABCDE12345"})
        self.assertEqual(self.state(a), [("high", ("sign_invalid",))])

    def test_a_wrapper_into_a_protected_folder(self):
        a, target = self.wrapper()
        p = self.h.put("home/Documents/Tool", b"\xcf\xfa\xed\xfe", 0o755)
        self.h.mac.sign[p] = "ABCDE12345"
        os.unlink(a + "/Contents/MacOS/Tool")
        os.symlink(p, a + "/Contents/MacOS/Tool")
        self.assertEqual(self.state(a), [("high", ("sign_invalid",))])
        self.assertEqual([c for c in self.h.mac.calls if p in c], [])

    def test_a_big_application_has_the_time_it_needs(self):
        self.assertGreater(deep.APP_SECONDS, deep._APP_TIMEOUT + 4 * 30)
        a, _ = self.wrapper("Slow", own="ABCDE12345")
        seen = []
        real = limits.timed
        with mock.patch.object(limits, "timed", lambda seconds, fn, *args: seen.append(seconds) or real(seconds, fn, *args)):
            self.check()
        self.assertIn(deep.APP_SECONDS, seen)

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
