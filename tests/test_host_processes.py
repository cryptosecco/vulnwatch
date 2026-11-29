import unittest

from tests.host_helpers import FakeHost, by_kind, done
from vulnwatch.host import processes

LSOF_L = ("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn")
LSOF_E = ("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn")


class ProcessesTest(unittest.TestCase):
    def setUp(self):
        self.h = FakeHost()
        # lsof answers 1 with nothing on stdout when there is nothing to list.
        self.h.mac.answers[LSOF_L] = done(1)
        self.h.mac.answers[LSOF_E] = done(1)

    def tearDown(self):
        self.h.close()

    def check(self):
        self.ctx = self.h.ctx()
        return processes.check(self.ctx)

    def prog(self, rel, sign=None):
        p = self.h.put(rel, b"\xcf\xfa\xed\xfe", 0o755)
        if sign:
            self.h.mac.sign[p] = sign
        return p

    def test_signed_and_system_processes_are_quiet(self):
        self.h.proc(self.prog("root/Applications/A.app/Contents/MacOS/A", "ABCDE12345"))
        self.h.proc(self.h.root + "/usr/libexec/logd", uid=0)
        self.assertEqual(self.check().entries, [])

    def test_unsigned_process_from_tmp_is_high(self):
        p = self.prog("root/private/tmp/.x/miner")
        self.h.proc(p)
        e = by_kind(self.check(), "process")[0]
        self.assertEqual(e.severity, "high")
        self.assertIn("place_temp", e.reasons)
        self.assertIn("sign_unsigned", e.reasons)
        self.assertIn(p, self.ctx.candidates)

    def test_adhoc_homebrew_is_information(self):
        self.h.proc(self.prog("root/opt/homebrew/Cellar/node/26.1.0/bin/node", "adhoc"))
        e = by_kind(self.check(), "process")[0]
        self.assertEqual((e.severity, e.key), ("info", "/opt/homebrew/Cellar/node/<v>/bin/node"))

    def test_signed_tool_in_a_hidden_folder_is_information(self):
        self.h.proc(self.prog("home/.local/share/tool/versions/2.1.3/tool", "ABCDE12345"))
        e = by_kind(self.check(), "process")[0]
        self.assertEqual(e.severity, "info")
        self.assertIn("place_hidden", e.reasons)

    def test_program_in_a_guarded_folder_is_not_opened(self):
        p = self.prog("home/Downloads/Evil.app/Contents/MacOS/Evil")
        self.h.proc(p)
        self.h.proc("/Volumes/Installer/Evil.app/Contents/MacOS/Evil")
        r = self.check()
        got = {e.path: (e.severity, e.reasons) for e in by_kind(r, "process")}
        self.assertEqual(got[p], ("high", ("place_downloads",)))
        self.assertEqual(got["/Volumes/Installer/Evil.app/Contents/MacOS/Evil"], ("medium", ("place_volume",)))
        self.assertIn(("process", p, "protected"), r.unseen)
        self.assertEqual(self.h.mac.calls[:0] + [c for c in self.h.mac.calls if "codesign" in c[0]], [])
        self.assertEqual(self.ctx.candidates, {})

    def test_same_program_twice_is_one_entry(self):
        p = self.prog("root/private/tmp/x")
        self.h.proc(p)
        self.h.proc(p)
        self.assertEqual(len(by_kind(self.check(), "process")), 1)

    def test_program_deleted_after_start(self):
        self.h.proc(self.h.path("home/bin/gone"))
        e = by_kind(self.check(), "process")[0]
        self.assertIn("missing_program", e.reasons)

    def test_process_without_a_path_is_reported(self):
        self.h.proc("")
        self.assertIn(("process", "", "no_path"), self.check().unseen)

    def test_listening_ports(self):
        p = self.prog("root/opt/homebrew/Cellar/x/1.0/bin/srv", "adhoc")
        self.h.proc(p, pid=77)
        self.h.mac.answers[LSOF_L] = done(0, "p77\ncsrv\nf9\nn*:7000\nf10\nn127.0.0.1:3000\nf11\nn[::1]:55321\np5\ncold\nf3\nn*:22\n")
        got = {(e.key, e.severity) for e in by_kind(self.check(), "listener")}
        base = "/opt/homebrew/Cellar/x/<v>/bin/srv"
        self.assertEqual(got, {(base + "|7000|all", "low"), (base + "|3000|local", "info"), (base + "|ephemeral|local", "info"),
                               ("old|22|all", "low")})

    def test_listener_of_a_suspicious_program_is_high(self):
        self.h.proc(self.prog("root/private/tmp/x"), pid=77)
        self.h.mac.answers[LSOF_L] = done(0, "p77\ncx\nf9\nn*:4444\n")
        self.assertEqual([e.severity for e in by_kind(self.check(), "listener")], ["high"])

    def test_unusual_connections(self):
        self.h.proc(self.prog("root/private/tmp/x"), pid=77)
        self.h.proc(self.prog("root/Applications/A.app/Contents/MacOS/A", "ABCDE12345"), pid=78)
        self.h.mac.answers[LSOF_E] = done(0, "p77\ncx\nf9\nn192.168.1.2:5000->203.0.113.9:443\np78\ncA\nf3\n"
                                             "n10.0.0.2:5001->203.0.113.8:443\nf4\nn10.0.0.2:5002->203.0.113.8:4444\n"
                                             "f5\nn127.0.0.1:1->127.0.0.1:4444\nf6\nn10.0.0.2:5003->192.168.1.9:4444\n")
        got = {(e.key, e.severity) for e in by_kind(self.check(), "connection")}
        self.assertEqual(got, {("/private/tmp/x|443", "high"), ("/Applications/A.app/Contents/MacOS/A|4444", "low")})

    def test_lsof_failure_is_reported(self):
        self.h.mac.answers[LSOF_L] = done(124, "", "timeout")
        r = self.check()
        self.assertIn(("listener", "", "command"), r.unseen)
        self.assertIn("listener", r.blind_kinds)

    def test_other_users_sockets_are_declared_unseen(self):
        self.assertIn(("other_users_sockets", "", "root_only"), self.check().unseen)


if __name__ == "__main__":
    unittest.main()
