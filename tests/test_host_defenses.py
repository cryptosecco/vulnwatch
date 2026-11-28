import os
import plistlib
import unittest
from datetime import timedelta

from tests.helpers import NOW
from tests.host_helpers import FakeHost, done
from vulnwatch.host import defenses


class DefensesTest(unittest.TestCase):
    def setUp(self):
        self.h = FakeHost()

    def tearDown(self):
        self.h.close()

    def check(self, now=NOW):
        return defenses.check(self.h.ctx(now))

    def states(self, r):
        return {c: s for c, s, _ in r.status}

    def test_healthy_mac(self):
        r = self.check()
        self.assertEqual(r.entries, [])
        self.assertEqual(r.unseen, [])
        self.assertEqual(self.states(r), {"sip": "on", "gatekeeper": "on", "filevault": "on", "firewall": "on",
                                          "xprotect": "on", "xprotect_updates": "on"})
        self.assertIn("5377", [d for c, _, d in r.status if c == "xprotect"][0])

    def test_everything_off(self):
        a = self.h.mac.answers
        a[("/usr/bin/csrutil", "status")] = done(0, "System Integrity Protection status: disabled.\n")
        a[("/usr/sbin/spctl", "--status")] = done(1, "assessments disabled\n")
        a[("/usr/bin/fdesetup", "status")] = done(1, "FileVault is Off.\n")
        a[("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")] = done(0, "Firewall is disabled. (State = 0)\n")
        self.h.put("root/Library/Preferences/com.apple.SoftwareUpdate.plist", plistlib.dumps({"ConfigDataInstall": False}))
        r = self.check()
        self.assertEqual({e.key: e.severity for e in r.entries},
                         {"sip": "high", "gatekeeper": "high", "filevault": "medium", "firewall": "medium", "xprotect_updates": "high"})

    def test_partly_disabled_sip_is_not_on(self):
        self.h.mac.answers[("/usr/bin/csrutil", "status")] = done(
            0, "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tKext Signing: disabled\n")
        r = self.check()
        self.assertEqual([e.key for e in r.entries], ["sip"])

    def test_unknown_is_never_on(self):
        for argv in list(self.h.mac.answers):
            if argv[0] in ("/usr/bin/csrutil", "/usr/sbin/spctl", "/usr/bin/fdesetup", "/usr/bin/xprotect") or "socketfilterfw" in argv[0]:
                self.h.mac.answers[argv] = done(124, "", "timeout")
        os.remove(self.h.path("root/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"))
        os.remove(self.h.path("root/Library/Preferences/com.apple.SoftwareUpdate.plist"))
        r = self.check()
        self.assertEqual(self.states(r), {"sip": "unknown", "gatekeeper": "unknown", "filevault": "unknown", "firewall": "unknown",
                                          "xprotect": "unknown", "xprotect_updates": "unknown"})
        self.assertEqual({w for w, _, _ in r.unseen}, set(self.states(r)))

    def test_old_xprotect(self):
        r = self.check(NOW + timedelta(days=60))
        self.assertEqual([(e.key, e.severity) for e in r.entries], [("xprotect", "medium")])

    def test_xprotect_without_the_command_uses_the_bundle(self):
        del self.h.mac.answers[("/usr/bin/xprotect", "version")]
        p = self.h.path("root/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist")
        t = NOW.timestamp() - 86400
        os.utime(p, (t, t))
        self.assertEqual(self.states(self.check())["xprotect"], "on")


if __name__ == "__main__":
    unittest.main()
