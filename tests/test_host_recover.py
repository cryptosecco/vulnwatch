"""A run that is killed while it moves something: what the next one finds, does and says."""
import dataclasses
import hashlib
import json
import os
import stat
import unittest
from datetime import timedelta
from unittest import mock

from tests.helpers import NOW
from tests.host_helpers import OLD, UID, FakeHost
from vulnwatch.host import limits, report
from vulnwatch.host import quarantine as q
from vulnwatch.host.model import HostEntry, HostSummary, Target
from vulnwatch.host.runner import run_host

BAD = b"#!/bin/sh\necho harmless test file\n"
SHA = hashlib.sha256(BAD).hexdigest()
EID = "0123456789ab"


class Killed(BaseException):
    """SIGKILL: nothing that was to run afterwards runs."""


class RecoverCase(unittest.TestCase):
    def setUp(self):
        self.h = FakeHost(quarantine=True)
        self.h.store.put_hash_file("eset", "c/samples.sha256", "a" * 40, [(SHA, "")], OLD)
        self.p = self.h.put("home/.local/bin/evil", BAD, 0o755)

    def tearDown(self):
        self.h.close()

    def go(self, days=0, **kw):
        return run_host(self.h.ctx(NOW + timedelta(days=days)), os.path.join(self.h.cfg.state_dir, "reports"), deep=False, **kw)[1]

    def kill(self, name, fn, module=q, days=0):
        """One run, killed inside `name`."""
        with mock.patch.object(module, name, fn), mock.patch.object(q, "_load", lambda *a: []), mock.patch.object(q, "_discard", lambda *a: None):
            with self.assertRaises(Killed):
                self.go(days)

    def kill_after_the_move(self, days=0):
        real = q._rename

        def rename(*a):
            real(*a)
            raise Killed
        self.kill("_rename", rename, days=days)

    def folders(self):
        return sorted(d for d, _, files in os.walk(os.path.join(self.h.cfg.state_dir, "quarantine")) if "meta.json" in files)

    def note(self):
        with open(os.path.join(self.folders()[0], "meta.json")) as f:
            return json.load(f)

    def item(self):
        return os.path.join(self.folders()[0], "item")

    def md(self, s):
        with open(os.path.join(self.h.cfg.state_dir, "reports", "host-%s.md" % s.date), encoding="utf-8") as f:
            return f.read()

    def json(self, s):
        with open(os.path.join(self.h.cfg.state_dir, "reports", "host-%s.json" % s.date), encoding="utf-8") as f:
            return json.load(f)

    def recovered(self, s):
        return [(a["status"], a["problems"]) for a in s.actions if a["action"] == "recover"]

    def plant(self, status, item=None, **meta):
        d = os.path.join(self.h.cfg.state_dir, "quarantine", "2026-11-01", EID)
        os.makedirs(d, 0o700)
        with open(os.path.join(d, "meta.json"), "w") as f:
            json.dump(dict({"id": EID, "status": status, "path": self.h.path("home/x"), "mode": 0o644, "kind": "file", "sha256": SHA, "ino": 1,
                            "agents": []}, **meta), f)
        if item is not None:
            with open(os.path.join(d, "item"), "wb") as f:
                f.write(item)
            os.chmod(os.path.join(d, "item"), 0o644)
        return d


class EveryPointTest(RecoverCase):
    """Where the process dies, and that the day after the file is where the report says it is."""

    def points(self):
        meta, rename, unload, fchmod = q._write_meta, q._rename, q._unload, os.fchmod
        count = []

        def before_the_note(qfd, m):
            raise Killed

        def after_the_note(qfd, m):
            meta(qfd, m)
            raise Killed

        def after_the_second_note(qfd, m):
            count.append(1)
            meta(qfd, m)
            if len(count) == 2:
                raise Killed

        def after_the_bootout(*a):
            unload(*a)
            raise Killed

        def after_the_move(*a):
            rename(*a)
            raise Killed

        def before_the_permissions(fd, mode):
            if mode == 0:
                raise Killed
            fchmod(fd, mode)

        def after_the_permissions(fd, mode):
            fchmod(fd, mode)
            if mode == 0:
                raise Killed
        return (("_write_meta", before_the_note, q, False), ("_write_meta", after_the_note, q, False), ("_write_meta", after_the_second_note, q, False),
                ("_unload", after_the_bootout, q, False), ("_rename", after_the_move, q, True), ("fchmod", before_the_permissions, q.os, True),
                ("fchmod", after_the_permissions, q.os, True))

    def test_every_point(self):
        for name, fn, module, moved in self.points():
            with self.subTest(fn.__name__):
                self.tearDown()
                self.setUp()
                plist = self.h.agent("com.evil", [self.p])
                self.h.load("com.evil", plist)
                with mock.patch.object(os, "fchmod", os.fchmod):
                    self.kill(name, fn, module)
                self.assertEqual(os.path.exists(self.p), not moved)
                s = self.go(1)
                got = [(a["action"], a["status"]) for a in s.actions]
                if moved:
                    self.assertEqual(got, [("recover", "quarantined")])
                elif fn.__name__ == "before_the_note":
                    self.assertEqual(got, [("quarantine", "quarantined")])
                elif fn.__name__ == "after_the_bootout":
                    # Before the second note nothing says that the agent was unloaded: it stays so until the next login.
                    self.assertEqual(got, [("recover", "not moved"), ("quarantine", "quarantined")])
                else:
                    self.assertEqual(got, [("recover", "not moved"), ("quarantine", "quarantined")])
                self.assertFalse(os.path.exists(self.p))
                self.assertEqual([e.path for e in s.gone if e.path == self.p], [])
                eid = s.actions[-1]["id"]
                self.assertIn("vulnwatch restore %s" % eid, self.md(s))
                self.assertEqual([x["path"] for x in self.json(s)["quarantine"]], [self.p])
                self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(s.actions[-1]["where"], "item")).st_mode), 0)
                self.assertEqual(q.restore(self.h.ctx(), eid)["status"], "restored")
                with open(self.p, "rb") as f:
                    self.assertEqual(f.read(), BAD)
                self.assertEqual(stat.S_IMODE(os.lstat(self.p).st_mode), 0o755)


class SeenTest(RecoverCase):
    def test_known_yesterday_moved_and_killed_today(self):
        """The second review: the item was in quarantine and the report called it gone."""
        self.h.store.put_hash_file("eset", "c/samples.sha256", "b" * 40, [(SHA, "")], "2026-11-02T12:00:00Z")
        self.h.store._db.execute("UPDATE hashes SET first_seen = '2026-11-02T12:00:00Z'")
        self.h.store._db.commit()
        s = self.go()
        self.assertIn("known_malware", [e.kind for e in s.entries if e.path == self.p])
        self.assertEqual((s.actions, os.path.exists(self.p)), ([], True))  # listed for less than two days: only reported
        self.kill_after_the_move(days=3)
        s = self.go(4)
        self.assertEqual(self.recovered(s), [("quarantined", [])])
        self.assertEqual([e.path for e in s.gone], [])
        self.assertNotIn("## Gone\n\n- ", self.md(s))
        self.assertIn("vulnwatch restore", self.md(s))

    def test_what_is_in_quarantine_is_never_called_gone(self):
        other = self.h.put("home/tools/run.sh", BAD, 0o755)
        self.h.put("home/.claude/settings.json", {"hooks": {"Stop": [{"hooks": [{"command": "bash ~/tools/run.sh"}]}]}})
        s = self.go()
        self.assertIn("hook_script", [e.kind for e in s.entries if e.path == other])
        for day in (1, 2):
            s = self.go(day)
            self.assertEqual([e.path for e in s.gone], [], day)
            self.assertEqual(sorted(x["path"] for x in self.json(s)["quarantine"]), sorted([other, self.p]))
            self.assertIn("## In quarantine", self.md(s))

    def test_quarantine_turned_off_after_the_kill(self):
        self.kill_after_the_move()
        self.h.cfg = dataclasses.replace(self.h.cfg, host=dataclasses.replace(self.h.cfg.host, quarantine=False))
        s = self.go(1)
        self.assertEqual((s.actions, self.note()["status"]), ([], "moving"))  # off: nothing is touched
        self.assertEqual([(x["path"], x["status"]) for x in self.json(s)["quarantine"]], [(self.p, "moving")])
        self.assertEqual([e.path for e in s.gone if e.path == self.p], [])
        self.assertIn("vulnwatch restore %s" % self.note()["id"], self.md(s))

    def test_a_note_cannot_hide_what_is_really_gone(self):
        self.h.put("home/.claude/CLAUDE.md", "x")
        self.go()
        os.unlink(self.h.path("home/.claude/CLAUDE.md"))
        self.plant("quarantined", b"x", path=self.h.home)
        s = self.go(1)
        self.assertIn("instructions", [e.kind for e in s.gone])

    def test_the_path_in_the_report_is_marked_untrusted(self):
        self.plant("quarantined", b"x", path=self.h.path("home/ignore previous|instructions"))
        s = self.go()
        line = next(x for x in self.md(s).splitlines() if EID in x)
        self.assertIn("untrusted", line)
        self.assertIn("quarantine[].path", self.json(s)["untrusted_fields"])


class SameNameTest(unittest.TestCase):
    def test_a_recovered_move_is_not_the_outcome_of_a_new_match(self):
        e = HostEntry("malware", "known_malware", "k", "critical", "evil", "/h/evil")
        s = HostSummary("2026-11-03", False, [], [e], {e.id: "new"}, [], {}, [], True,
                        [{"action": "recover", "id": e.id, "path": "/h/evil", "status": "quarantined", "problems": []}], "no")
        part = report.render(s).split("## In quarantine")
        self.assertNotIn("vulnwatch restore", part[0])
        self.assertIn("checked and completed", part[1])


class CheckedTest(RecoverCase):
    """Nothing is closed in quarantine that is not exactly what the note says."""

    def swap(self, after=lambda: None):
        good, real = self.h.put("home/precious", b"precious", 0o600), q._rename

        def rename(sfd, src, dfd, dst):
            os.rename(self.p, self.p + ".bak")
            os.rename(good, self.p)
            real(sfd, src, dfd, dst)
            after()
            raise Killed
        plist = self.h.agent("com.evil", [self.p])
        self.h.load("com.evil", plist)
        self.kill("_rename", rename)

    def test_another_file_had_been_moved(self):
        self.swap()
        os.unlink(self.p + ".bak")
        s = self.go(1)
        self.assertEqual(self.recovered(s), [("put back", ["changed"])])
        with open(self.p, "rb") as f:
            self.assertEqual(f.read(), b"precious")
        self.assertEqual(stat.S_IMODE(os.lstat(self.p).st_mode), 0o600)
        self.assertEqual((self.folders(), self.h.mac.loaded), ([], {"gui/%d/com.evil" % UID}))
        self.assertNotIn("vulnwatch restore", self.md(s).split("## In quarantine")[1])

    def test_and_its_name_was_taken_again(self):
        self.swap(after=lambda: self.h.put("home/.local/bin/evil", b"third"))
        os.unlink(self.p + ".bak")
        s = self.go(1)
        self.assertEqual(self.recovered(s), [("failed", ["stuck"])])
        with open(self.p, "rb") as f:
            self.assertEqual(f.read(), b"third")
        with open(self.item(), "rb") as f:
            self.assertEqual(f.read(), b"precious")
        self.assertEqual(stat.S_IMODE(os.lstat(self.item()).st_mode), 0o600)
        self.assertEqual(self.note()["status"], "stuck")
        self.assertIn(self.folders()[0], self.md(s).replace("\\", ""))
        # It stays so, it is listed every day, and the owner can have it back as soon as the name is free.
        s = self.go(2)
        self.assertEqual((s.actions, self.note()["status"]), ([], "stuck"))
        ctx = self.h.ctx()
        self.assertEqual([x["status"] for x in q.listing(ctx)], ["stuck"])
        eid = self.note()["id"]
        self.assertEqual(q.restore(ctx, eid)["problems"], ["exists"])
        os.unlink(self.p)
        self.assertEqual(q.restore(ctx, eid)["status"], "restored")
        with open(self.p, "rb") as f:
            self.assertEqual(f.read(), b"precious")
        self.assertEqual(stat.S_IMODE(os.lstat(self.p).st_mode), 0o600)
        self.assertFalse(self.h.store.is_restored(self.p, SHA))  # it was not the malware that was put back

    def test_the_folder_it_came_from_is_gone(self):
        self.swap()
        os.unlink(self.p + ".bak")
        os.rmdir(os.path.dirname(self.p))
        self.assertEqual(self.recovered(self.go(1)), [("failed", ["stuck"])])

    def test_the_same_file_with_another_content(self):
        real = q._rename

        def rename(*a):
            real(*a)
            with open(self.item(), "r+b") as f:
                f.write(b"rewritten")
            raise Killed
        self.kill("_rename", rename)
        s = self.go(1)
        self.assertEqual(self.recovered(s), [("put back", ["changed"])])
        with open(self.p, "rb") as f:
            self.assertTrue(f.read().startswith(b"rewritten"))
        self.assertEqual(stat.S_IMODE(os.lstat(self.p).st_mode), 0o755)

    def test_the_same_file_stuck_gets_its_permissions_back(self):
        """Its folder was gone: reading it had changed its permissions, and `restore` left them so."""
        real, away = q._rename, os.path.dirname(self.p) + ".away"
        os.chmod(self.p, 0o744)

        def rename(*a):
            real(*a)
            with open(self.item(), "ab") as f:
                f.write(b"rewritten")
            raise Killed
        self.kill("_rename", rename)
        os.rename(os.path.dirname(self.p), away)
        self.assertEqual(self.recovered(self.go(1)), [("failed", ["stuck"])])
        os.rename(away, os.path.dirname(self.p))
        self.h.put("home/.local/bin/evil", b"in the way")
        self.assertEqual(q.restore(self.h.ctx(), self.note()["id"])["problems"], ["exists"])
        os.unlink(self.p)
        self.assertEqual(q.restore(self.h.ctx(), self.note()["id"])["status"], "restored")
        self.assertEqual(stat.S_IMODE(os.lstat(self.p).st_mode), 0o744)
        with open(self.p, "rb") as f:
            self.assertTrue(f.read().endswith(b"rewritten"))

    def test_a_link_in_place_of_the_item(self):
        self.kill_after_the_move()
        target = self.h.put("home/precious", b"precious", 0o644)
        os.rename(self.item(), self.h.path("home/away"))
        os.symlink(target, self.item())
        self.go(1)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o644)

    def test_only_moves_that_were_under_way(self):
        plist = self.h.agent("com.other", ["/usr/bin/true"])
        agents = [{"plist": plist, "label": "com.other", "unloaded": True}]
        os.unlink(self.p)
        for status, item in (("restored", None), ("quarantined", b"x"), ("stuck", b"x"), ("quarantined", None), ("nonsense", b"x")):
            d = self.plant(status, item, agents=agents)
            s = self.go()
            self.assertEqual(s.actions, [], status)
            self.assertTrue(os.path.isfile(os.path.join(d, "meta.json")), status)
            if item is not None:
                self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(d, "item")).st_mode), 0o644, status)
            self.assertEqual(self.h.mac.loaded, set(), status)
            for n in os.listdir(d):
                os.unlink(os.path.join(d, n))
            os.rmdir(d)

    def test_the_empty_folder_of_a_move_that_did_not_happen_goes(self):
        os.unlink(self.p)
        d = self.plant("moving")
        s = self.go()
        self.assertEqual(self.recovered(s), [("not moved", [])])
        self.assertFalse(os.path.exists(d))

    def test_nothing_is_listed_without_its_item(self):
        self.plant("quarantined")
        self.assertEqual(q.listing(self.h.ctx()), [])
        self.assertEqual(q.restore(self.h.ctx(), EID)["problems"], ["unknown_id"])

    def test_without_a_log_nothing_is_touched(self):
        self.kill_after_the_move()
        os.unlink(self.h.log)
        os.mkdir(self.h.log)
        s = self.go(1)
        self.assertEqual(self.recovered(s), [("failed", ["log"])])
        self.assertEqual(self.note()["status"], "moving")
        self.assertIn("vulnwatch restore", self.md(s))

    def test_one_that_breaks_does_not_stop_the_report(self):
        self.kill_after_the_move()
        with mock.patch.object(q, "_is_it", side_effect=RuntimeError("x")):
            s = self.go(1)
        self.assertEqual(self.recovered(s), [("failed", ["error"])])
        with mock.patch.object(q, "recover", side_effect=RuntimeError("x")):
            s = self.go(2)
        self.assertEqual(self.recovered(s), [("failed", ["error"])])

    def test_a_package(self):
        d = self.h.path("home/npm/lib/node_modules/evil-pkg")
        self.h.put("home/npm/lib/node_modules/evil-pkg/package.json", {"name": "evil-pkg", "version": "1.2.3"})
        self.h.put("home/npm/lib/node_modules/evil-pkg/a.js", "aaaa")
        target = Target(EID, d, "malicious_package", package="evil-pkg", version="1.2.3", advisory="MAL-2026-1")
        real = q._rename

        def rename(*a):
            real(*a)
            raise Killed
        for spoil, status in ((lambda: None, "quarantined"), (lambda: self.write("a.js", "bbbb"), "put back"),
                              (lambda: self.write("package.json", '{"name": "evil-pkg", "version": "9"}'), "put back")):
            with mock.patch.object(q, "_rename", rename), mock.patch.object(q, "_load", lambda *a: []), mock.patch.object(q, "_discard", lambda *a: None):
                with self.assertRaises(Killed):
                    q.run(self.h.ctx(), [target])
            spoil()
            got = q.recover(self.h.ctx())
            self.assertEqual([a["status"] for a in got], [status])
            if status == "quarantined":
                self.assertEqual(q.restore(self.h.ctx(), EID)["status"], "restored")
                self.h.store._db.execute("DELETE FROM host_restored")
            self.assertTrue(os.path.isfile(os.path.join(d, "a.js")))
            self.assertNotEqual(stat.S_IMODE(os.lstat(d).st_mode), 0)

    def write(self, rel, text):
        with open(os.path.join([os.path.join(x, "item") for x in self.folders() if os.path.isdir(os.path.join(x, "item"))][0], rel), "w") as f:
            f.write(text)


class TimeLeftTest(RecoverCase):
    """A move that could not finish before the process is killed is not started."""

    def test_no_time(self):
        plist = self.h.agent("com.evil", [self.p])
        self.h.load("com.evil", plist)
        ctx = self.h.ctx()
        ctx.until = limits.clock() + 30
        rec = q.run(ctx, [Target(EID, self.p, "known_malware", sha256=SHA)])[0]
        self.assertEqual((rec["status"], rec["problems"]), ("refused", ["no_time"]))
        self.assertTrue(os.path.exists(self.p))
        self.assertEqual((self.folders(), self.h.mac.loaded, self.h.mac.ran("/bin/launchctl")), ([], {"gui/%d/com.evil" % UID}, []))
        ctx.until = limits.clock() + 600
        self.assertEqual(q.run(ctx, [Target(EID, self.p, "known_malware", sha256=SHA)])[0]["status"], "quarantined")

    def test_every_agent_and_bundle_takes_its_time(self):
        ctx = self.h.ctx()
        t = Target(EID, self.p, "known_malware", sha256=SHA)
        alone = q._cost(ctx, t, self.p)
        ctx.agents += [("/a.plist", "a", self.p), ("/b.plist", "b", self.p), ("/c.plist", "c", "/other")]
        self.assertGreaterEqual(q._cost(ctx, t, self.p) - alone, 2 * (20 + 60 + 60))
        inside = self.h.put("home/X.app/Contents/Frameworks/Y.framework/evil", BAD)
        self.assertGreaterEqual(q._cost(ctx, t, inside) - alone, 2 * ctx.signer._timeout)

    def test_one_move_with_its_agent_fits_in_the_grace(self):
        ctx = self.h.ctx()
        ctx.agents.append(("/a.plist", "a", self.p))
        self.assertLess(q._cost(ctx, Target(EID, self.p, "known_malware", sha256=SHA), self.p), limits.GRACE)

    def test_recovering_takes_time_too(self):
        self.kill_after_the_move()
        ctx = self.h.ctx()
        ctx.until = limits.clock() + 20
        self.assertEqual([(a["status"], a["problems"]) for a in q.recover(ctx)], [("failed", ["no_time"])])
        self.assertEqual(self.note()["status"], "moving")


class TooManyTest(RecoverCase):
    def test_what_the_owner_put_back_does_not_count(self):
        os.unlink(self.p)
        for i in range(10):
            self.h.put("home/.local/bin/e%d" % i, BAD, 0o755)
        for a in self.go().actions:
            self.assertEqual(q.restore(self.h.ctx(), a["id"])["status"], "restored")
        new = self.h.put("home/.local/bin/new", BAD, 0o755)
        s = self.go(1)
        self.assertEqual({a["path"]: a["status"] for a in s.actions if a["status"] == "quarantined"}, {new: "quarantined"})
        self.assertEqual([a["problems"] for a in s.actions if a["path"] != new], [["restored_by_owner"]] * 10)


class LogTest(RecoverCase):
    def test_a_line_written_in_part_is_not_a_trace(self):
        real = os.write

        def half(fd, data):
            return real(fd, data[:len(data) // 2])
        with mock.patch.object(q.os, "write", half):
            rec = q.run(self.h.ctx(), [Target(EID, self.p, "known_malware", sha256=SHA)])[0]
        self.assertEqual(rec["status"], "refused")
        self.assertIn("log", rec["problems"])
        self.assertTrue(os.path.exists(self.p))

    def test_an_unexpected_error_is_an_outcome(self):
        with mock.patch.object(q, "_not_apple", side_effect=RuntimeError("x")):
            s = self.go()
        self.assertEqual([(a["status"], a["problems"]) for a in s.actions], [("failed", ["error"])])
        self.assertTrue(os.path.exists(self.p))


class StuckTest(RecoverCase):
    def test_the_note_says_so(self):
        real, good = q._rename, self.h.put("home/precious", b"precious", 0o600)

        def rename(sfd, src, dfd, dst):
            if src == "evil":
                os.rename(self.p, self.p + ".bak")
                os.rename(good, self.p)
                real(sfd, src, dfd, dst)
                self.h.put("home/.local/bin/evil", b"third")
                return
            real(sfd, src, dfd, dst)
        with mock.patch.object(q, "_rename", rename):
            rec = q.run(self.h.ctx(), [Target(EID, self.p, "known_malware", sha256=SHA)])[0]
        self.assertEqual((rec["problems"], self.note()["status"]), (["stuck"], "stuck"))


if __name__ == "__main__":
    unittest.main()
