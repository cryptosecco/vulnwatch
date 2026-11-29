import json
import os
import plistlib
import sqlite3
import unittest
from unittest import mock

from tests.host_helpers import FakeHost, by_kind, done
from vulnwatch.host import spyware

STORE = "https://clients2.google.com/service/update2/crx"
AS = "home/Library/Application Support/"
IDS = ["abcdefghijklmnopabcdefghijklmnop", "bcdefghijklmnopabcdefghijklmnopa", "cdefghijklmnopabcdefghijklmnopab"]


class SpywareTest(unittest.TestCase):
    def setUp(self):
        self.h = FakeHost()

    def tearDown(self):
        self.h.close()

    def check(self):
        self.ctx = self.h.ctx()
        return spyware.check(self.ctx)

    def browser(self, base="Google/Chrome", exts=(), profile="Default", installed=True):
        root = AS + base
        if installed:
            os.makedirs(self.h.path("root/Applications/Google Chrome.app"), exist_ok=True)
        self.h.put(root + "/Local State", "{}")
        settings = {}
        for ext_id, loc, manifest in exts:
            ver = manifest.get("version", "1.0")
            rel = "%s/%s_0" % (ext_id, ver)
            self.h.put("%s/%s/Extensions/%s/manifest.json" % (root, profile, rel), manifest)
            settings[ext_id] = {"location": loc, "from_webstore": manifest.get("update_url") == STORE, "path": rel, "state": 1}
        self.h.put("%s/%s/Secure Preferences" % (root, profile), {"extensions": {"settings": settings},
                                                                  "account_info": [{"email": "someone@example.invalid"}]})

    def ext(self, **kw):
        return dict({"name": "Good", "version": "1.0", "update_url": STORE, "permissions": ["storage"]}, **kw)

    def test_store_extension_with_small_permissions_is_information(self):
        self.browser(exts=[(IDS[0], 1, self.ext())])
        e = by_kind(self.check(), "extension")[0]
        self.assertEqual((e.severity, e.name, e.key), ("info", "Good", "Google/Chrome|Default|" + IDS[0]))

    def test_broad_permissions(self):
        self.browser(exts=[(IDS[0], 1, self.ext(host_permissions=["<all_urls>"], permissions=["cookies"])),
                           (IDS[1], 1, self.ext(permissions=["debugger", "*://*/*"])),
                           (IDS[2], 1, self.ext(content_scripts=[{"matches": ["https://*/*"]}]))])
        got = {e.key[-32:]: (e.severity, e.reasons) for e in by_kind(self.check(), "extension")}
        self.assertEqual(got[IDS[0]], ("low", ("ext_broad",)))
        self.assertEqual(got[IDS[1]], ("medium", ("ext_broad", "ext_powerful")))
        self.assertEqual(got[IDS[2]][1], ("ext_broad",))

    def test_not_from_the_store(self):
        self.browser(exts=[(IDS[0], 4, self.ext(update_url=None)), (IDS[1], 3, self.ext(update_url="https://evil.example/u.xml")),
                           (IDS[2], 7, self.ext(update_url="https://evil.example/u.xml", host_permissions=["<all_urls>"]))])
        got = {e.key[-32:]: e for e in by_kind(self.check(), "extension")}
        self.assertEqual(got[IDS[0]].severity, "medium")
        self.assertIn("ext_unpacked", got[IDS[0]].reasons)
        self.assertIn("ext_sideloaded", got[IDS[1]].reasons)
        self.assertEqual(got[IDS[2]].severity, "high")
        self.assertIn("ext_policy", got[IDS[2]].reasons)

    def test_browser_that_is_not_installed_any_more(self):
        self.browser(exts=[(IDS[0], 3, self.ext(permissions=["debugger"]))], installed=False)
        self.browser("SomeNewBrowser", exts=[(IDS[0], 3, self.ext(permissions=["debugger"]))], installed=False)  # nobody knows its application
        os.makedirs(self.h.path("root/Applications/Other.app"))
        got = {dict(e.detail)["browser"]: e for e in by_kind(self.check(), "extension")}
        gone, unknown = got["Google/Chrome"], got["SomeNewBrowser"]
        order = ("info", "low", "medium", "high")
        self.assertEqual(order.index(unknown.severity) - order.index(gone.severity), 1)
        self.assertEqual(set(gone.reasons) - set(unknown.reasons), {"browser_gone"})
        # Back, or in the owner's own Applications folder: as serious as before, and a change.
        for where in ("root/Applications/Google Chrome.app", "home/Applications/Google Chrome.app"):
            os.makedirs(self.h.path(where))
            e = {dict(x.detail)["browser"]: x for x in by_kind(self.check(), "extension")}["Google/Chrome"]
            self.assertEqual((e.severity, "browser_gone" in e.reasons), (unknown.severity, False), where)
            os.rmdir(self.h.path(where))

    def chrome(self):
        return by_kind(self.check(), "extension")[0]

    def test_a_browser_in_a_folder_of_its_own_is_there(self):
        self.browser(exts=[(IDS[0], 3, self.ext(permissions=["debugger"]))], installed=False)
        os.makedirs(self.h.path("root/Applications/Tools/Deep/Down/There"))
        gone = self.chrome()
        self.assertIn("browser_gone", gone.reasons)
        for where in ("root/Applications/Browsers/Google Chrome.app", "home/Applications/a/b/c/d/e/google chrome.app"):
            os.makedirs(self.h.path(where))
            e = self.chrome()
            self.assertEqual(("browser_gone" in e.reasons, e.severity), (False, "medium"), where)
            os.rmdir(self.h.path(where))
        # Not inside another application: that is not where a browser is.
        os.makedirs(self.h.path("root/Applications/Other.app/Contents/Google Chrome.app"))
        self.assertIn("browser_gone", self.chrome().reasons)

    def test_a_browser_that_is_running_is_there(self):
        self.browser(exts=[(IDS[0], 3, self.ext(permissions=["debugger"]))], installed=False)
        self.h.proc(self.h.path("home/Downloads/Google Chrome.app/Contents/MacOS/Google Chrome"))
        self.assertNotIn("browser_gone", self.chrome().reasons)

    def test_when_in_doubt_a_browser_is_there(self):
        self.browser(exts=[(IDS[0], 3, self.ext(permissions=["debugger"]))], installed=False)
        shut = self.h.path("root/Applications/Shut")
        os.makedirs(shut)
        self.assertIn("browser_gone", self.chrome().reasons)
        os.chmod(shut, 0)
        self.assertNotIn("browser_gone", self.chrome().reasons, "a folder that cannot be read")
        os.chmod(shut, 0o755)
        link = self.h.path("root/Applications/Games")
        os.symlink("/Volumes/Other/Games", link)
        self.assertNotIn("browser_gone", self.chrome().reasons, "a folder elsewhere")
        os.unlink(link)
        os.symlink("/Volumes/Other/Google Chrome.app", link + ".app")
        self.assertNotIn("browser_gone", self.chrome().reasons, "a link to the browser")
        os.unlink(link + ".app")
        os.symlink("/System/Other.app", link + ".app")
        self.assertIn("browser_gone", self.chrome().reasons, "a link to something else")
        with mock.patch.object(spyware, "_MAX_FOLDERS", 1):
            self.assertNotIn("browser_gone", self.chrome().reasons, "too many folders")
        with mock.patch.object(self.h, "procs", None):
            self.assertNotIn("browser_gone", self.chrome().reasons, "no list of what runs")

    def test_a_browser_is_not_called_gone_when_nobody_looked(self):
        self.browser(exts=[(IDS[0], 3, self.ext())], installed=False)
        d = self.h.path("root/Applications")
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0)
        try:
            self.assertNotIn("browser_gone", by_kind(self.check(), "extension")[0].reasons)
        finally:
            os.chmod(d, 0o755)

    def test_an_ordinary_extension_stays_information(self):
        self.browser(exts=[(IDS[0], 1, self.ext())], installed=False)
        self.assertEqual(by_kind(self.check(), "extension")[0].severity, "info")

    def test_built_in_components_are_skipped(self):
        self.browser(exts=[(IDS[0], 5, self.ext(update_url=None)), (IDS[1], 10, self.ext(update_url=None))])
        self.assertEqual(by_kind(self.check(), "extension"), [])

    def test_version_change_alone_is_not_a_change(self):
        self.browser(exts=[(IDS[0], 1, self.ext())])
        a = by_kind(self.check(), "extension")[0].fingerprint
        self.browser(exts=[(IDS[0], 1, self.ext(version="2.0"))])
        self.assertEqual(by_kind(self.check(), "extension")[0].fingerprint, a)
        self.browser(exts=[(IDS[0], 1, self.ext(version="3.0", permissions=["storage", "cookies"]))])
        self.assertNotEqual(by_kind(self.check(), "extension")[0].fingerprint, a)

    def test_localised_name_and_private_preferences(self):
        self.browser(exts=[(IDS[0], 1, self.ext(name="__MSG_appName__", default_locale="en"))])
        self.h.put(AS + "Google/Chrome/Default/Extensions/%s/1.0_0/_locales/en/messages.json" % IDS[0],
                   {"APPNAME": {"message": "Real name"}})
        r = self.check()
        self.assertEqual(by_kind(r, "extension")[0].name, "Real name")
        self.assertNotIn("someone@example.invalid", repr(r))

    def test_other_browsers_are_found_by_their_shape(self):
        self.browser("Arc/User Data", [(IDS[0], 1, self.ext())])
        self.browser("BraveSoftware/Brave-Browser", [(IDS[0], 1, self.ext())], profile="Profile 2")
        self.browser("Comet", [(IDS[0], 1, self.ext())])
        self.browser("SomeNew/Browser/User Data", [(IDS[0], 1, self.ext())])
        self.assertEqual(sorted(e.key.split("|")[0] for e in by_kind(self.check(), "extension")),
                         ["Arc/User Data", "BraveSoftware/Brave-Browser", "Comet", "SomeNew/Browser/User Data"])

    def test_extension_on_disk_but_missing_from_the_preferences(self):
        self.browser(exts=[])
        self.h.put(AS + "Google/Chrome/Default/Extensions/%s/1.0_0/manifest.json" % IDS[0], self.ext())
        self.assertIn("ext_orphan", by_kind(self.check(), "extension")[0].reasons)

    def test_unreadable_preferences_are_reported(self):
        self.browser(exts=[(IDS[0], 1, self.ext())])
        p = self.h.path(AS + "Google/Chrome/Default/Secure Preferences")
        os.chmod(p, 0)
        r = self.check()
        self.assertIn(("extension", p, "denied"), r.unseen)
        self.assertEqual(len(by_kind(r, "extension")), 1)

    def test_hostile_manifest_does_not_break_the_check(self):
        self.browser(exts=[(IDS[0], 1, self.ext(name=["x"], permissions={"a": 1}, content_scripts="no", host_permissions=[1, None]))])
        self.h.put(AS + "Arc/User Data/Local State", "{}")
        self.h.put(AS + "Arc/User Data/Default/Secure Preferences", "[1, 2")
        r = self.check()
        self.assertEqual(len(by_kind(r, "extension")), 1)
        self.assertTrue(any(w == "extension" for w, _, _ in r.unseen))

    def test_one_strange_extension_does_not_hide_the_others(self):
        bad = {"name": {"a": 1}, "version": [1], "update_url": 5, "permissions": 3, "content_scripts": [5, {"matches": 3}], "default_locale": ["x"]}
        self.browser(exts=[(IDS[0], 1, self.ext()), (IDS[1], 1, self.ext(host_permissions=["<all_urls>"]))])
        self.h.put(AS + "Google/Chrome/Default/Extensions/%s/9.0_0/manifest.json" % IDS[2], bad)
        r = self.check()
        self.assertEqual(len(by_kind(r, "extension")), 3)
        real = spyware._reasons

        def broken(perms, location, update, orphan):
            if not perms or "<all_urls>" not in perms:
                raise RuntimeError
            return real(perms, location, update, orphan)
        with mock.patch.object(spyware, "_reasons", broken):
            r = self.check()
        self.assertEqual([e.key[-32:] for e in by_kind(r, "extension")], [IDS[1]])
        self.assertFalse(r.blind)
        self.assertEqual(len([u for u in r.unseen if u[0] == "extension" and u[2] == "error"]), 2)

    def test_version_is_a_version(self):
        self.browser(exts=[(IDS[0], 1, self.ext(version="1 SEGRETO"))])
        self.assertEqual(dict(by_kind(self.check(), "extension")[0].detail)["version"], "")

    def test_firefox_with_strange_addons(self):
        self.h.put(AS + "Firefox/Profiles/x/extensions.json", {"addons": [
            5, None, {"type": "extension", "location": 5}, {"type": "extension", "location": "app-profile", "id": {"a": 1}, "userPermissions": [1],
                                                            "signedState": "x", "defaultLocale": []},
            {"id": "a@b", "type": "extension", "location": "app-profile", "signedState": 2}]})
        self.assertIn("a@b", {e.name for e in by_kind(self.check(), "extension")})

    def test_firefox(self):
        self.h.put(AS + "Firefox/Profiles/x.default/extensions.json", {"addons": [
            {"id": "a@b", "type": "extension", "location": "app-profile", "defaultLocale": {"name": "Addon"}, "signedState": 0,
             "sourceURI": "https://evil.example/a.xpi", "userPermissions": {"permissions": ["tabs"], "origins": ["<all_urls>"]}},
            {"id": "sys@mozilla", "type": "extension", "location": "app-system-defaults"},
            {"id": "t@x", "type": "theme", "location": "app-profile"}]})
        es = by_kind(self.check(), "extension")
        self.assertEqual([(e.name, e.severity) for e in es], [("Addon", "high")])

    def test_safari_through_pluginkit(self):
        self.h.mac.answers[("/usr/bin/pluginkit", "-mA", "-p", "com.apple.Safari.web-extension")] = done(
            0, "+    com.vendor.app.extension(1.2)\n     com.other.ext(3)\n")
        self.assertEqual(sorted(e.name for e in by_kind(self.check(), "extension")), ["com.other.ext", "com.vendor.app.extension"])

    def test_native_messaging_host(self):
        self.browser()
        prog = self.h.put("root/private/tmp/host", b"\xcf\xfa\xed\xfe", 0o755)
        self.h.put(AS + "Google/Chrome/NativeMessagingHosts/com.evil.json", {"name": "com.evil", "path": prog})
        e = by_kind(self.check(), "native_host")[0]
        self.assertEqual((e.name, e.severity), ("com.evil", "high"))
        self.assertIn(prog, self.ctx.candidates)

    def test_privacy_grants_not_readable_is_said(self):
        for rel in ("home/Library/Application Support/com.apple.TCC/TCC.db", "root/Library/Application Support/com.apple.TCC/TCC.db"):
            os.chmod(self.h.put(rel, "x"), 0)
        r = self.check()
        self.assertEqual(len([u for u in r.unseen if u[0] == "privacy_grant" and u[2] == "needs_fda"]), 2)
        self.assertIn("privacy_grant", r.blind_kinds)

    def test_privacy_grants_when_readable(self):
        p = self.h.path("home/Library/Application Support/com.apple.TCC/TCC.db")
        os.makedirs(os.path.dirname(p))
        db = sqlite3.connect(p)
        db.execute("CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER)")
        db.executemany("INSERT INTO access VALUES (?, ?, ?)", [
            ("kTCCServiceScreenCapture", "com.spy.app", 2), ("kTCCServiceListenEvent", "com.denied", 0),
            ("kTCCServiceAddressBook", "com.other", 2)])
        db.commit()
        db.close()
        self.assertEqual([(e.key, e.name) for e in by_kind(self.check(), "privacy_grant")],
                         [("kTCCServiceScreenCapture|com.spy.app", "com.spy.app")])

    def test_apps_that_declare_camera_or_microphone(self):
        self.h.put("root/Applications/Cam.app/Contents/Info.plist", plistlib.dumps(
            {"CFBundleIdentifier": "com.cam", "NSCameraUsageDescription": "x", "NSMicrophoneUsageDescription": "y"}))
        self.h.put("root/Applications/No.app/Contents/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.no"}))
        e = by_kind(self.check(), "privacy_declared")
        self.assertEqual([(x.key, dict(x.detail)["can_ask"], x.severity) for x in e], [("com.cam", "camera, microphone", "info")])

    def test_protected_folders_are_not_entered(self):
        self.h.put("home/Library/Containers/x/Local State", "{}")
        self.h.put(AS + "com.apple.thing/Local State", "{}")
        self.assertEqual(by_kind(self.check(), "extension"), [])
        json.dumps([list(u) for u in self.check().unseen])


if __name__ == "__main__":
    unittest.main()
