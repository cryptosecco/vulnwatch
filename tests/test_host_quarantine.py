import dataclasses
import hashlib
import json
import os
import shutil
import stat
import subprocess
import unittest
from datetime import timedelta
from unittest import mock

from tests.host_helpers import UID, FakeHost, done
from vulnwatch.host import quarantine as q
from vulnwatch.host.model import Target
from vulnwatch.host.sign import Signer
from vulnwatch.proc import Runner

BAD = b"#!/bin/sh\necho harmless test file\n"
SHA = hashlib.sha256(BAD).hexdigest()
EID = "0123456789ab"


class QuarantineCase(unittest.TestCase):
    def setUp(self):
        self.h = FakeHost(quarantine=True)
        self.ctx = self.h.ctx()

    def tearDown(self):
        self.h.close()

    def bad(self, rel="home/.local/bin/evil", mode=0o755):
        return self.h.put(rel, BAD, mode)

    def target(self, path, sha=SHA, eid=EID):
        return Target(eid, path, "known_malware", sha256=sha)

    def run_one(self, path, **kw):
        return q.run(self.ctx, [self.target(path, **kw)])[0]

    def assert_untouched(self, path, rec, why):
        self.assertEqual(rec["status"], "refused", rec)
        self.assertIn(why, rec["problems"])
        self.assertTrue(os.path.lexists(path))
        self.assertEqual(self.quarantined(), [])

    def quarantined(self):
        out = []
        for d, _, files in os.walk(os.path.join(self.h.cfg.state_dir, "quarantine")):
            if "item" in files or os.path.isdir(os.path.join(d, "item")):
                out.append(d)
        return out

    def log(self):
        with open(self.h.log) as f:
            return [json.loads(x) for x in f]


class MoveTest(QuarantineCase):
    def test_file_is_moved_without_permissions_and_logged(self):
        p = self.bad()
        rec = self.run_one(p)
        self.assertEqual((rec["status"], rec["path"], rec["sha256"], rec["id"]), ("quarantined", p, SHA, EID))
        self.assertFalse(os.path.lexists(p))
        d = self.quarantined()[0]
        self.assertEqual(d, os.path.join(self.h.cfg.state_dir, "quarantine", "2026-11-03", EID))
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(d, "item")).st_mode), 0)
        for x in (d, os.path.dirname(d), os.path.dirname(os.path.dirname(d))):
            self.assertEqual(stat.S_IMODE(os.lstat(x).st_mode), 0o700)
        self.assertEqual([(r["action"], r["status"], r["path"]) for r in self.log()], [("quarantine", "moving", p), ("quarantine", "quarantined", p)])

    def test_content_changed_since_the_match(self):
        p = self.bad()
        with open(p, "ab") as f:
            f.write(b"x")
        self.assert_untouched(p, self.run_one(p), "changed")

    def test_symlink_is_never_followed(self):
        real = self.bad("home/work/evil")
        p = self.h.path("home/link")
        os.symlink(real, p)
        self.assert_untouched(p, self.run_one(p), "symlink")
        self.assertTrue(os.path.isfile(real))

    def test_symlinked_folder_on_the_way(self):
        real = self.bad("home/work/evil")
        os.symlink(self.h.path("home/work"), self.h.path("home/dir"))
        p = self.h.path("home/dir/evil")
        self.assert_untouched(p, self.run_one(p), "symlink")
        self.assertTrue(os.path.isfile(real))

    def test_hard_links(self):
        p = self.bad()
        os.link(p, self.h.path("home/other-name"))
        self.assert_untouched(p, self.run_one(p), "hard_links")
        self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o755)

    def test_system_folders(self):
        for rel in ("root/System/Library/evil", "root/usr/bin/evil", "root/bin/evil", "root/sbin/evil", "root/Library/Apple/evil"):
            p = self.bad(rel)
            self.assert_untouched(p, self.run_one(p), "system")
        self.ctx.root = ""
        for p in ("/System/x", "/usr/bin/x", "/bin/x", "/Library/Apple/x"):
            self.assertIn("system", q.run(self.ctx, [self.target(p)])[0]["problems"])

    def test_signed_by_apple(self):
        p = self.bad()
        self.h.mac.sign[p] = "apple"
        self.assert_untouched(p, self.run_one(p), "apple")

    def test_inside_a_bundle_signed_by_apple(self):
        p = self.bad("root/Applications/Apple.app/Contents/Resources/evil")
        self.h.mac.sign[self.h.path("root/Applications/Apple.app")] = "apple"
        self.assert_untouched(p, self.run_one(p), "apple")

    def test_unknown_signature_is_treated_as_apple(self):
        p = self.bad()
        self.h.mac.sign[p] = "error"
        self.assert_untouched(p, self.run_one(p), "apple")
        self.h.mac.sign[p] = "invalid"
        self.assert_untouched(p, self.run_one(p), "apple")

    def test_a_real_apple_binary(self):
        p = self.h.path("home/.local/bin/ls")
        os.makedirs(os.path.dirname(p))
        shutil.copyfile("/bin/ls", p)
        os.chmod(p, 0o755)
        with open(p, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.ctx.signer = Signer(Runner())
        self.assert_untouched(p, self.run_one(p, sha=sha), "apple")

    def test_protected_by_flags(self):
        p = self.bad()
        os.chflags(p, stat.UF_IMMUTABLE)
        try:
            self.assert_untouched(p, self.run_one(p), "flags")
        finally:
            os.chflags(p, 0)

    def test_vulnwatch_own_files(self):
        p = self.bad("home/Library/Application Support/vulnwatch/x")
        self.assert_untouched(p, self.run_one(p), "own")

    def test_hostile_names(self):
        for rel in ("home/b/evil\nname", "home/b/-rf", "home/b/$(touch x)", "home/b/[a](http:x)`", "home/b/..evil"):
            p = self.bad(rel)
            eid = hashlib.sha256(rel.encode()).hexdigest()[:12]
            self.assertEqual(self.run_one(p, eid=eid)["status"], "quarantined", rel)
            self.assertEqual(q.restore(self.ctx, eid)["status"], "restored", rel)
            self.assertTrue(os.path.isfile(p))
        for p in ("relative/x", self.h.home + "/../x", ""):
            self.assertEqual(self.run_one(p)["status"], "refused")

    def test_swapped_between_the_check_and_the_move(self):
        p = self.bad()
        good = self.h.put("home/good", b"precious", 0o600)
        real = q._rename

        def swap(sfd, src, dfd, dst):
            if src == "evil":
                os.rename(p, p + ".bak")
                os.rename(good, p)
            return real(sfd, src, dfd, dst)
        with mock.patch.object(q, "_rename", swap):
            rec = self.run_one(p)
        self.assertEqual((rec["status"], rec["problems"]), ("refused", ["changed"]))
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"precious")
        self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o600)
        self.assertEqual(self.quarantined(), [])

    def test_rewritten_during_the_move(self):
        p = self.bad()
        real = q._rename

        def rewrite(sfd, src, dfd, dst):
            if src == "evil":
                with open(p, "r+b") as f:
                    f.write(b"X")
            return real(sfd, src, dfd, dst)
        with mock.patch.object(q, "_rename", rewrite):
            rec = self.run_one(p)
        self.assertEqual(rec["status"], "refused")
        self.assertTrue(os.path.isfile(p))

    def test_swapped_and_its_old_name_taken_again(self):
        p = self.bad()
        good = self.h.put("home/good", b"precious", 0o600)
        real = q._rename

        def swap(sfd, src, dfd, dst):
            if src == "evil":
                os.rename(p, p + ".bak")
                os.rename(good, p)
                real(sfd, src, dfd, dst)
                self.h.put("home/.local/bin/evil", b"third")
                return
            real(sfd, src, dfd, dst)
        with mock.patch.object(q, "_rename", swap):
            rec = self.run_one(p)
        self.assertEqual((rec["status"], rec["problems"]), ("failed", ["stuck"]))
        item = os.path.join(rec["where"], "item")
        with open(item, "rb") as f:  # nothing lost, nothing overwritten, permissions untouched
            self.assertEqual(f.read(), b"precious")
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"third")

    def test_failure_after_the_move_is_still_a_quarantine(self):
        p = self.bad()
        real, calls = q._write_meta, []

        def failing(qfd, meta):
            calls.append(meta["status"])
            if meta["status"] == "quarantined":
                raise OSError(28, "no space")
            return real(qfd, meta)
        with mock.patch.object(q, "_write_meta", failing):
            rec = self.run_one(p)
        self.assertEqual((rec["status"], rec["problems"]), ("quarantined", ["error"]))
        self.assertEqual(calls, ["moving", "quarantined"])
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")

    def test_other_volume_is_not_copied(self):
        p = self.bad()
        import errno
        with mock.patch.object(q, "_rename", side_effect=OSError(errno.EXDEV, "x")):
            self.assert_untouched(p, self.run_one(p), "other_volume")

    def test_no_permission_to_move(self):
        p = self.bad("home/locked/evil")
        os.chmod(os.path.dirname(p), 0o500)
        rec = self.run_one(p)
        self.assertEqual((rec["status"], rec["problems"]), ("failed", ["denied"]))
        self.assertTrue(os.path.isfile(p))

    def test_never_as_root(self):
        p = self.bad()
        with mock.patch.object(q.os, "geteuid", return_value=0):
            self.assert_untouched(p, self.run_one(p), "root")

    def test_ten_a_day_at_most(self):
        recs = q.run(self.ctx, [self.target(self.bad("home/m/evil%d" % i), eid="%012x" % i) for i in range(11)])
        self.assertEqual({(r["status"], r["problems"][0]) for r in recs}, {("refused", "too_many")})
        self.assertEqual(self.quarantined(), [])
        recs = q.run(self.ctx, [self.target(self.h.path("home/m/evil%d" % i), eid="%012x" % i) for i in range(10)])
        self.assertEqual({r["status"] for r in recs}, {"quarantined"})
        self.assertEqual(len(self.quarantined()), 10)

    def test_ten_a_day_over_all_the_runs(self):
        for i in range(8):
            self.assertEqual(self.run_one(self.bad("home/m/a%d" % i), eid="a%011x" % i)["status"], "quarantined")
        q.restore(self.ctx, "a%011x" % 0)  # putting one back does not make room
        more = [self.target(self.bad("home/m/b%d" % i), eid="b%011x" % i) for i in range(3)]
        self.assertEqual({r["problems"][0] for r in q.run(self.ctx, more)}, {"too_many"})
        self.assertEqual({r["status"] for r in q.run(self.ctx, more[:2])}, {"quarantined"})
        self.assertEqual(q.run(self.ctx, more[2:])[0]["problems"], ["too_many"])
        tomorrow = dataclasses.replace(self.ctx, now=self.ctx.now + timedelta(days=1))
        self.assertEqual(q.run(tomorrow, more[2:])[0]["status"], "quarantined")

    def test_only_the_service_of_that_plist_is_unloaded(self):
        for label in ("local.vulnwatch", "com.apple.Finder", "com.1password.agent"):
            p = self.bad()
            plist = self.h.agent(label, [p], rel="home/Library/LaunchAgents/zz.plist")
            self.ctx.agents = [(plist, label, p)]
            self.h.load(label, "/Library/LaunchAgents/%s.plist" % label)  # the real one, somebody else's
            rec = self.run_one(p)
            self.assertEqual((rec["status"], rec["problems"]), ("quarantined", ["not_its_service"]), label)
            self.assertEqual(self.h.mac.ran("/bin/launchctl", "bootout"), [])
            q.restore(self.ctx, EID)
            self.h.store._db.execute("DELETE FROM host_restored")

    def test_apple_s_labels_and_vulnwatch_s_own_are_never_unloaded(self):
        for label in ("local.vulnwatch", "LOCAL.vulnwatch", "com.apple.x", "com.apple.Finder"):
            p = self.bad()
            plist = self.h.agent(label, [p])
            self.ctx.agents = [(plist, label, p)]
            self.h.load(label, plist)
            self.assertEqual(self.run_one(p)["problems"], ["not_its_service"], label)
            self.assertEqual(self.h.mac.ran("/bin/launchctl", "bootout"), [])
            q.restore(self.ctx, EID)
            self.h.store._db.execute("DELETE FROM host_restored")

    def test_service_without_a_plist_is_not_unloaded(self):
        p = self.bad()
        plist = self.h.agent("com.evil.agent", [p])
        self.ctx.agents = [(plist, "com.evil.agent", p)]
        self.h.mac.loaded.add("gui/%d/com.evil.agent" % UID)
        self.assertEqual(self.run_one(p)["problems"], ["not_its_service"])

    def test_agent_is_loaded_again_if_the_move_fails(self):
        import errno
        prog = self.bad()
        plist = self.h.agent("com.evil.agent", [prog])
        self.ctx.agents.append((plist, "com.evil.agent", prog))
        self.h.load("com.evil.agent", plist)
        with mock.patch.object(q, "_rename", side_effect=OSError(errno.EXDEV, "x")):
            self.assert_untouched(prog, self.run_one(prog), "other_volume")
        self.assertEqual(self.h.mac.loaded, {"gui/%d/com.evil.agent" % UID})

    def test_nothing_moves_without_a_log(self):
        for spoil in (lambda: os.mkdir(self.h.log), lambda: (self.h.put("home/Library/Logs/vulnwatch/actions.jsonl"), os.chmod(self.h.log, 0o400)),
                      lambda: os.symlink(self.h.put("home/zshrc", "a\n"), self.h.log), lambda: os.mkfifo(self.h.log),
                      lambda: os.link(self.h.put("home/bashrc", "a\n"), self.h.log)):
            p = self.bad()
            spoil()
            self.assert_untouched(p, self.run_one(p), "log")
            os.rmdir(self.h.log) if os.path.isdir(self.h.log) else os.remove(self.h.log)
        for n in ("zshrc", "bashrc"):
            with open(self.h.path("home/" + n)) as f:
                self.assertEqual(f.read(), "a\n")

    def test_the_log_is_written_before_the_move(self):
        p = self.bad()
        real = q._rename

        def crash(sfd, src, dfd, dst):
            real(sfd, src, dfd, dst)
            raise KeyboardInterrupt
        with mock.patch.object(q, "_rename", crash):
            with self.assertRaises(KeyboardInterrupt):
                self.run_one(p)
        self.assertEqual([(r["action"], r["status"], r["path"]) for r in self.log()], [("quarantine", "moving", p)])

    def test_windows_program(self):
        p = self.h.put("home/x.exe", b"MZ harmless", 0o755)
        self.assert_untouched(p, self.run_one(p, sha=hashlib.sha256(b"MZ harmless").hexdigest()), "windows")

    def test_own_folders(self):
        os.makedirs(self.h.path("home/x"))
        for p in (q.INSTALL_ROOT + "/vulnwatch.py", self.h.log):
            rec = q.run(self.ctx, [self.target(p)])[0]
            self.assertEqual((rec["status"], rec["problems"]), ("refused", ["own"]), p)

    def test_quarantine_folder_of_somebody_else(self):
        p = self.bad()
        with mock.patch.object(q.os, "geteuid", return_value=UID + 1):
            self.assert_untouched(p, self.run_one(p), "own")

    def test_quarantine_folder_left_open(self):
        base = os.path.join(self.h.cfg.state_dir, "quarantine", "2026-11-03")
        os.makedirs(base)
        os.chmod(base, 0o755)
        os.chmod(os.path.dirname(base), 0o777)
        self.assertEqual(self.run_one(self.bad())["status"], "quarantined")
        self.assertEqual({stat.S_IMODE(os.stat(x).st_mode) for x in (base, os.path.dirname(base))}, {0o700})

    def test_quarantine_folder_that_is_a_link(self):
        os.makedirs(self.h.path("home/elsewhere"))
        os.symlink(self.h.path("home/elsewhere"), os.path.join(self.h.cfg.state_dir, "quarantine"))
        p = self.bad()
        self.assertEqual(self.run_one(p)["status"], "failed")
        self.assertTrue(os.path.isfile(p))
        self.assertEqual(os.listdir(self.h.path("home/elsewhere")), [])

    def test_stopped_halfway_and_found_the_day_after(self):
        """Killed after the move: the item is closed and listed. Killed before it: the agent is loaded again."""
        p = self.bad()
        real = q._rename

        def crash(sfd, src, dfd, dst):
            real(sfd, src, dfd, dst)
            raise KeyboardInterrupt
        with mock.patch.object(q, "_rename", crash):
            with self.assertRaises(KeyboardInterrupt):
                self.run_one(p)
        item = os.path.join(self.quarantined()[0], "item")
        self.assertEqual([x["status"] for x in q.listing(self.ctx)], ["moving"])
        self.assertNotEqual(stat.S_IMODE(os.lstat(item).st_mode), 0)
        q.recover(self.ctx)
        self.assertEqual(stat.S_IMODE(os.lstat(item).st_mode), 0)
        self.assertEqual([x["status"] for x in q.listing(self.ctx)], ["quarantined"])
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")

        self.h.store._db.execute("DELETE FROM host_restored")
        plist = self.h.agent("com.evil.agent", [p])
        self.ctx.agents.append((plist, "com.evil.agent", p))
        self.h.load("com.evil.agent", plist)
        with mock.patch.object(q, "_rename", side_effect=KeyboardInterrupt), mock.patch.object(q, "_discard"), mock.patch.object(q, "_load"):
            with self.assertRaises(KeyboardInterrupt):
                self.run_one(p)
        self.assertEqual(self.h.mac.loaded, set())
        q.recover(self.ctx)
        self.assertEqual(self.h.mac.loaded, {"gui/%d/com.evil.agent" % UID})
        self.assertTrue(os.path.isfile(p))
        self.assertEqual(q.listing(self.ctx), [])

    def test_launch_agent_is_unloaded_first(self):
        p = self.h.agent("com.evil.agent", ["/usr/bin/true"])
        with open(p, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.ctx.agents.append((p, "com.evil.agent", "/usr/bin/true"))
        self.h.load("com.evil.agent", p)
        rec = self.run_one(p, sha=sha)
        self.assertEqual(rec["status"], "quarantined")
        self.assertEqual(self.h.mac.ran("/bin/launchctl", "bootout"), [["/bin/launchctl", "bootout", "gui/%d/com.evil.agent" % UID]])
        self.assertEqual(self.h.mac.loaded, set())
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")
        self.assertEqual(self.h.mac.loaded, {"gui/%d/com.evil.agent" % UID})
        self.assertEqual(self.h.mac.ran("/bin/launchctl", "bootstrap"), [["/bin/launchctl", "bootstrap", "gui/%d" % UID, p]])

    def test_program_of_a_launch_agent(self):
        prog = self.bad()
        plist = self.h.agent("com.evil.agent", [prog])
        self.ctx.agents.append((plist, "com.evil.agent", prog))
        self.h.load("com.evil.agent", plist)
        self.assertEqual(self.run_one(prog)["status"], "quarantined")
        self.assertEqual(self.h.mac.loaded, set())
        self.assertTrue(os.path.isfile(plist))

    def test_agent_that_was_not_loaded_stays_so(self):
        prog = self.bad()
        plist = self.h.agent("com.evil.agent", [prog])
        self.ctx.agents.append((plist, "com.evil.agent", prog))
        self.run_one(prog)
        q.restore(self.ctx, EID)
        self.assertEqual(self.h.mac.ran("/bin/launchctl", "bootout") + self.h.mac.ran("/bin/launchctl", "bootstrap"), [])

    def test_hostile_label_never_reaches_launchctl(self):
        prog = self.bad()
        plist = self.h.agent("x", [prog])
        for label in ("../../system/com.apple.x", "a b", "-k", "a\nb", "x" * 300):
            self.ctx.agents = [(plist, label, prog)]
            rec = self.run_one(prog)
            self.assertIn("label", rec["problems"])
            q.restore(self.ctx, EID)
            self.h.store._db.execute("DELETE FROM host_restored")
        self.assertEqual(self.h.mac.ran("/bin/launchctl"), [])

    def test_failed_bootout_is_reported(self):
        prog = self.bad()
        plist = self.h.agent("com.evil.agent", [prog])
        self.ctx.agents.append((plist, "com.evil.agent", prog))
        self.h.load("com.evil.agent", plist)
        self.h.mac.answers[("/bin/launchctl", "bootout", "gui/%d/com.evil.agent" % UID)] = done(5)
        rec = self.run_one(prog)
        self.assertEqual((rec["status"], rec["problems"]), ("quarantined", ["bootout"]))

    def test_launch_daemon_needs_the_owner(self):
        prog = self.bad()
        plist = self.h.agent("com.evil.d", [prog], rel="root/Library/LaunchDaemons/com.evil.d.plist")
        self.ctx.agents.append((plist, "com.evil.d", prog))
        rec = self.run_one(prog)
        self.assertEqual((rec["status"], rec["problems"]), ("quarantined", ["daemon"]))


class RealCodesignTest(QuarantineCase):
    """The same decisions with Apple's own codesign on harmless files of ours."""

    def setUp(self):
        super().setUp()
        self.ctx.signer = Signer(Runner())

    def test_script(self):
        self.assertEqual(self.run_one(self.bad())["status"], "quarantined")

    def test_file_in_a_folder_that_only_looks_like_an_app(self):
        self.assertEqual(self.run_one(self.bad("home/Fake.app/Contents/MacOS/evil"))["status"], "quarantined")

    def test_npm_package_folder(self):
        d = self.h.path("home/npm/lib/node_modules/evil-pkg")
        self.h.put("home/npm/lib/node_modules/evil-pkg/package.json", {"name": "evil-pkg", "version": "1.2.3"})
        t = Target(EID, d, "malicious_package", package="evil-pkg", version="1.2.3", advisory="MAL-2026-1")
        self.assertEqual(q.run(self.ctx, [t])[0]["status"], "quarantined")
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")

    def test_apple_binary_that_was_changed_is_still_left_alone(self):
        p = self.h.path("home/ls")
        shutil.copyfile("/bin/ls", p)
        with open(p, "ab") as f:
            f.write(b"x")
        with open(p, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.assert_untouched(p, self.run_one(p, sha=sha), "apple")

    def test_apple_binary_inside_a_bundle(self):
        self.h.put("home/A.app/Contents/Info.plist", '<plist version="1.0"><dict><key>CFBundleExecutable</key><string>A</string></dict></plist>')
        p = self.h.path("home/A.app/Contents/MacOS/A")
        os.makedirs(os.path.dirname(p))
        shutil.copyfile("/bin/ls", p)
        with open(p, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.assert_untouched(p, self.run_one(p, sha=sha), "apple")


class RestoreTest(QuarantineCase):
    def snapshot(self, p):
        i = os.lstat(p)
        with open(p, "rb") as f:
            return f.read(), i.st_mode, i.st_uid, i.st_gid, i.st_mtime_ns, i.st_ino, i.st_flags

    def test_restore_puts_back_the_identical_file(self):
        for mode in (0o755, 0o600, 0o400, 0o4711 & 0o777):
            p = self.bad()
            subprocess.run(["/usr/bin/xattr", "-w", "user.test", "v", p], check=True)
            os.chmod(p, mode)
            os.utime(p, (1_600_000_000, 1_600_000_000))
            before = self.snapshot(p) if mode & 0o400 else None
            self.assertEqual(self.run_one(p)["status"], "quarantined")
            rec = q.restore(self.ctx, EID)
            self.assertEqual((rec["status"], rec["path"]), ("restored", p))
            self.assertEqual(self.snapshot(p), before)
            self.assertEqual(subprocess.run(["/usr/bin/xattr", "-p", "user.test", p], capture_output=True, text=True).stdout, "v\n")
            os.chmod(p, 0o755)
            os.remove(p)
            shutil.rmtree(os.path.join(self.h.cfg.state_dir, "quarantine"))
            self.h.store._db.execute("DELETE FROM host_restored")
        self.assertEqual([r["action"] for r in self.log()][:2], ["quarantine", "quarantine"])
        self.assertEqual(self.log()[2]["action"], "restore")

    def test_restored_file_is_not_moved_again(self):
        p = self.bad()
        self.run_one(p)
        q.restore(self.ctx, EID)
        self.assert_untouched(p, self.run_one(p), "restored_by_owner")
        # A different path with the same content is a new case.
        self.assertEqual(self.run_one(self.bad("home/again"), eid="b" * 12)["status"], "quarantined")

    def test_never_overwrites(self):
        p = self.bad()
        self.run_one(p)
        self.h.put("home/.local/bin/evil", b"new", 0o755)
        rec = q.restore(self.ctx, EID)
        self.assertEqual((rec["status"], rec["problems"]), ("refused", ["exists"]))
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"new")
        os.remove(p)
        os.symlink("/nowhere", p)
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["exists"])
        os.remove(p)
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")

    def test_name_taken_at_the_last_moment(self):
        p = self.bad()
        self.run_one(p)
        real = q._rename

        def race(sfd, src, dfd, dst):
            if dst == "evil":
                self.h.put("home/.local/bin/evil", b"new")
            return real(sfd, src, dfd, dst)
        with mock.patch.object(q, "_rename", race):
            self.assertEqual(q.restore(self.ctx, EID)["problems"], ["exists"])
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"new")
        item = os.path.join(self.quarantined()[0], "item")
        self.assertEqual(stat.S_IMODE(os.lstat(item).st_mode), 0)

    def test_folder_gone_or_replaced_by_a_link(self):
        p = self.bad("home/d/evil")
        self.run_one(p)
        os.rmdir(self.h.path("home/d"))
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["parent"])
        os.makedirs(self.h.path("home/elsewhere"))
        os.symlink(self.h.path("home/elsewhere"), self.h.path("home/d"))
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["parent"])
        self.assertEqual(os.listdir(self.h.path("home/elsewhere")), [])

    def test_tampered_quarantine(self):
        p = self.bad()
        self.run_one(p)
        item = os.path.join(self.quarantined()[0], "item")
        os.chmod(item, 0o600)
        with open(item, "wb") as f:
            f.write(b"other")
        os.chmod(item, 0)
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["changed"])
        self.assertFalse(os.path.lexists(p))
        self.assertEqual(stat.S_IMODE(os.lstat(item).st_mode), 0)

    def test_tampered_metadata(self):
        p = self.bad()
        self.run_one(p)
        meta = os.path.join(self.quarantined()[0], "meta.json")
        with open(meta) as f:
            doc = json.load(f)
        for path in ("/System/x", "relative", self.h.home + "/a/../b", 5, None, "/usr/bin/x"):
            with open(meta, "w") as f:
                json.dump(dict(doc, path=path), f)
            self.assertEqual(q.restore(self.ctx, EID)["status"], "refused", path)
        with open(meta, "w") as f:
            f.write("{")
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["unknown_id"])

    def test_tampered_metadata_cannot_load_another_agent(self):
        prog = self.bad()
        plist = self.h.agent("com.evil.agent", [prog])
        self.ctx.agents.append((plist, "com.evil.agent", prog))
        self.h.load("com.evil.agent", plist)
        self.run_one(prog)
        other = self.h.agent("com.other", ["/usr/bin/true"], rel="home/elsewhere/com.other.plist")
        meta = os.path.join(self.quarantined()[0], "meta.json")
        with open(meta) as f:
            doc = json.load(f)
        doc["agents"] = [{"plist": other, "label": "com.other", "unloaded": True}, "x", {"plist": 5, "unloaded": True}]
        with open(meta, "w") as f:
            json.dump(doc, f)
        rec = q.restore(self.ctx, EID)
        self.assertEqual((rec["status"], rec["problems"]), ("restored", ["bootstrap", "bootstrap"]))
        self.assertEqual(self.h.mac.loaded, set())

    def edit_meta(self, **change):
        meta = os.path.join(self.quarantined()[0], "meta.json")
        with open(meta) as f:
            doc = json.load(f)
        doc.update(change)
        with open(meta, "w") as f:
            json.dump(doc, f)

    def test_never_as_root(self):
        p = self.bad()
        self.run_one(p)
        with mock.patch.object(q.os, "geteuid", return_value=0):
            self.assertEqual(q.restore(self.ctx, EID)["problems"], ["root"])
        self.assertFalse(os.path.lexists(p))

    def test_another_item_in_its_place(self):
        p = self.bad()
        self.run_one(p)
        item = os.path.join(self.quarantined()[0], "item")
        os.rename(item, item + ".x")
        self.h.put("home/same", BAD)
        os.rename(self.h.path("home/same"), item)  # the same content, another file
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["changed"])
        os.remove(item)
        victim = self.h.put("home/victim", b"v", 0o644)
        os.symlink(victim, item)
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["changed"])
        self.assertEqual(stat.S_IMODE(os.lstat(victim).st_mode), 0o644)
        self.assertFalse(os.path.lexists(p))

    def test_wrong_type(self):
        p = self.bad()
        self.run_one(p)
        self.edit_meta(kind="package")
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["changed"])
        self.assertFalse(os.path.lexists(p))

    def test_link_swapped_in_during_the_restore(self):
        p = self.bad()
        self.run_one(p)
        item = os.path.join(self.quarantined()[0], "item")
        victim = self.h.put("home/victim", b"v", 0o644)
        real, done_ = os.chmod, []

        def swap(path, mode, **kw):
            if path == "item" and not done_:
                done_.append(1)
                os.rename(item, item + ".x")
                os.symlink(victim, item)
            return real(path, mode, **kw)
        with mock.patch.object(q.os, "chmod", swap):
            rec = q.restore(self.ctx, EID)
        self.assertNotEqual(rec["status"], "restored")
        self.assertEqual(stat.S_IMODE(os.lstat(victim).st_mode), 0o644)

    def test_bad_mode_in_the_note(self):
        p = self.bad()
        self.run_one(p)
        for mode in ("0755", -1, True, 0o20000, None, 1.5):
            self.edit_meta(mode=mode)
            self.assertEqual(q.restore(self.ctx, EID)["status"], "refused", mode)
        self.assertFalse(os.path.lexists(p))
        self.edit_meta(mode=0o6755)  # special bits are not given back
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")
        self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o755)

    def test_note_that_says_it_was_already_restored(self):
        p = self.bad()
        self.run_one(p)
        self.edit_meta(status="restored")
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["unknown_id"])
        self.assertFalse(os.path.lexists(p))

    def test_note_in_the_folder_of_another_id(self):
        p = self.bad()
        self.run_one(p)
        self.edit_meta(id="f" * 12)
        for eid in (EID, "f" * 12):
            self.assertEqual(q.restore(self.ctx, eid)["problems"], ["unknown_id"])

    def test_restore_works_without_a_log_and_says_so(self):
        p = self.bad()
        self.run_one(p)
        os.remove(self.h.log)
        os.mkdir(self.h.log)
        rec = q.restore(self.ctx, EID)
        self.assertEqual((rec["status"], rec["problems"]), ("restored", ["log"]))
        self.assertTrue(os.path.isfile(p))

    def test_unknown_or_hostile_id(self):
        for x in ("f" * 12, "../../etc", "", "0123456789AB", "0123456789ab/..", None):
            self.assertEqual(q.restore(self.ctx, x)["problems"], ["unknown_id"])

    def test_restoring_twice(self):
        self.run_one(self.bad())
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["unknown_id"])

    def test_same_id_twice_on_the_same_day(self):
        p = self.bad()
        self.run_one(p)
        self.bad()
        self.assertEqual(self.run_one(p)["status"], "quarantined")
        self.assertEqual(len(self.quarantined()), 2)
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")

    def test_listing(self):
        p = self.bad()
        self.run_one(p)
        self.assertEqual([(x["id"], x["path"], x["status"]) for x in q.listing(self.ctx)], [(EID, p, "quarantined")])


class PackageTest(QuarantineCase):
    def package(self, rel="home/npm/lib/node_modules/evil-pkg", version="1.2.3"):
        self.h.put(rel + "/package.json", {"name": "evil-pkg", "version": version})
        self.h.put(rel + "/lib/index.js", "x", 0o644)
        os.chmod(self.h.path(rel), 0o755)
        return self.h.path(rel)

    def target(self, path, **kw):
        return Target(EID, path, "malicious_package", package="evil-pkg", version="1.2.3", advisory="MAL-2026-1")

    def test_whole_folder_and_back(self):
        d = self.package()
        rec = self.run_one(d)
        self.assertEqual((rec["status"], rec["package"], rec["version"], rec["advisory"]), ("quarantined", "evil-pkg", "1.2.3", "MAL-2026-1"))
        self.assertFalse(os.path.lexists(d))
        item = os.path.join(self.quarantined()[0], "item")
        self.assertEqual(stat.S_IMODE(os.lstat(item).st_mode), 0)
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")
        self.assertEqual(stat.S_IMODE(os.lstat(d).st_mode), 0o755)
        with open(os.path.join(d, "lib", "index.js")) as f:
            self.assertEqual(f.read(), "x")

    def test_package_changed_in_quarantine(self):
        d = self.package()
        self.run_one(d)
        item = os.path.join(self.quarantined()[0], "item")
        for spoil in (lambda: self.write(item, "lib/index.js", "changed"), lambda: self.write(item, "lib/index.js", "y"), lambda: self.write(item, "new.js", "x"),
                      lambda: os.remove(os.path.join(item, "lib", "index.js")), lambda: os.symlink("/x", os.path.join(item, "l"))):
            os.chmod(item, 0o700)
            spoil()
            os.chmod(item, 0)
            self.assertEqual(q.restore(self.ctx, EID)["problems"], ["changed"])
            self.assertEqual(stat.S_IMODE(os.lstat(item).st_mode), 0)
            os.chmod(item, 0o700)
            for n in ("new.js", "l"):
                if os.path.lexists(os.path.join(item, n)):
                    os.remove(os.path.join(item, n))
            self.write(item, "lib/index.js", "x")
            os.chmod(item, 0)
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")

    def test_link_changed_in_quarantine(self):
        d = self.package()
        os.symlink("lib/index.js", os.path.join(d, "l"))
        self.run_one(d)
        item = os.path.join(self.quarantined()[0], "item")
        os.chmod(item, 0o700)
        os.remove(os.path.join(item, "l"))
        os.symlink("lib/other.js", os.path.join(item, "l"))  # as long as the first
        os.chmod(item, 0)
        self.assertEqual(q.restore(self.ctx, EID)["problems"], ["changed"])
        os.chmod(item, 0o700)
        os.remove(os.path.join(item, "l"))
        os.symlink("lib/index.js", os.path.join(item, "l"))
        os.chmod(item, 0)
        self.assertEqual(q.restore(self.ctx, EID)["status"], "restored")

    def write(self, item, rel, text):
        with open(os.path.join(item, rel), "w") as f:
            f.write(text)

    def test_package_on_another_volume(self):
        d = self.package()
        with mock.patch.object(q, "_same_volume", return_value=False):
            self.assert_untouched(d, self.run_one(d), "other_volume")

    def test_hard_linked_files_of_a_shared_store_keep_their_permissions(self):
        d = self.package()
        store = self.h.path("home/store-index.js")
        os.link(os.path.join(d, "lib", "index.js"), store)
        self.assertEqual(self.run_one(d)["status"], "quarantined")
        self.assertEqual(stat.S_IMODE(os.lstat(store).st_mode), 0o644)

    def test_agent_that_runs_a_program_of_the_package(self):
        d = self.package()
        prog = os.path.join(d, "lib", "index.js")
        plist = self.h.agent("com.evil.agent", [prog])
        self.ctx.agents.append((plist, "com.evil.agent", prog))
        self.h.load("com.evil.agent", plist)
        self.assertEqual(self.run_one(d)["status"], "quarantined")
        self.assertEqual(self.h.mac.loaded, set())

    def test_another_version_in_the_meantime(self):
        d = self.package(version="1.2.4")
        self.assert_untouched(d, self.run_one(d), "changed")

    def test_symlinked_package(self):
        d = self.package("home/work/evil-pkg")
        link = self.h.path("home/npm/lib/node_modules/evil-pkg")
        os.makedirs(os.path.dirname(link))
        os.symlink(d, link)
        self.assert_untouched(link, self.run_one(link), "symlink")

    def test_package_json_that_is_a_link(self):
        d = self.package()
        os.rename(os.path.join(d, "package.json"), self.h.path("home/p.json"))
        os.symlink(self.h.path("home/p.json"), os.path.join(d, "package.json"))
        self.assert_untouched(d, self.run_one(d), "changed")

    def test_only_inside_node_modules(self):
        d = self.package("home/Code/evil-pkg")
        self.assert_untouched(d, self.run_one(d), "not_a_package")


if __name__ == "__main__":
    unittest.main()
