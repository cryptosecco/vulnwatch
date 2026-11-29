import hashlib
import inspect
import os
import tempfile
import unittest
from datetime import timedelta

from tests.helpers import NOW, json_bytes
from vulnwatch.net import FakeTransport, Fetcher, FetchError, Response
from vulnwatch.sources import malhash
from vulnwatch.store import Store

API, RAW = "https://api.github.com/repos/", "https://raw.githubusercontent.com/"
COMMIT = "a" * 40
HOSTS = ("api.github.com", "raw.githubusercontent.com")


def sha(n):
    return hashlib.sha256(b"test sample %d" % n).hexdigest()


def blob(body):
    return hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()


def lines(a, b):
    return ("\n".join(sha(i) for i in range(a, b)) + "\n").encode()


class World:
    """The two lists as GitHub serves them, small enough for a test."""

    def __init__(self):
        self.files = {"eset": {"camp_a/samples.sha256": lines(0, 30), "camp b/x/samples.sha256": lines(30, 60),
                               "camp_a/samples.md5": b"x", "README.adoc": b"x"},
                      "signature-base": {"iocs/hash-iocs.txt": ("# c\n%s;Evil [x](http://x)\n%s;md5 only\n%s;Tool\n" % (
                          sha(100), "0" * 32, sha(101).upper())).encode(), "yara/a.yar": b"x"}}
        self.commit = {"eset": COMMIT, "signature-base": "b" * 40}
        self.truncated = False
        self.patch = {}

    def routes(self):
        out = {}
        for s in malhash.SOURCES:
            c = self.commit[s.name]
            out[API + s.repo + "/branches/" + s.branch] = Response(200, {}, json_bytes({"commit": {"sha": c}}))
            tree = [{"path": p, "type": "blob", "sha": blob(b), "size": len(b)} for p, b in self.files[s.name].items()]
            out[API + s.repo + "/git/trees/%s?recursive=1" % c] = Response(200, {}, json_bytes({"sha": c, "tree": tree, "truncated": self.truncated}))
            for p, b in self.files[s.name].items():
                out[RAW + s.repo + "/" + c + "/" + p.replace(" ", "%20")] = Response(200, {}, b)
        out.update(self.patch)
        return out


class MalhashTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self._tmp.name, "s.db"))
        self.w = World()
        self._min = {s.name: s.min_hashes for s in malhash.SOURCES}
        malhash.SOURCES = tuple(s._replace(min_hashes=1) for s in malhash.SOURCES)

    def tearDown(self):
        malhash.SOURCES = tuple(s._replace(min_hashes=self._min[s.name]) for s in malhash.SOURCES)
        self.store.close()
        self._tmp.cleanup()

    def sync(self):
        self.fx = Fetcher(FakeTransport(self.w.routes()), HOSTS, sleep=lambda s: None)
        return malhash.sync(self.fx, self.store, NOW)

    def test_downloads_whole_lists(self):
        st = self.sync()
        self.assertEqual((st.errors, st.failed), ([], 0))
        known = self.store.known_hashes()
        self.assertEqual(len(known), 62)
        self.assertEqual(known[sha(0)][0][:2], ("eset", "camp_a/samples.sha256"))
        self.assertEqual(known[sha(100)][0][0], "signature-base")
        self.assertIn(sha(101), known)  # upper case in the list
        self.assertTrue(malhash.certain("eset"))
        self.assertFalse(malhash.certain("signature-base"))
        self.assertFalse(malhash.certain("unknown"))

    def test_requests_never_depend_on_this_mac(self):
        self.assertEqual(set(inspect.signature(malhash.sync).parameters), {"fetcher", "store", "now", "fresh"})
        self.sync()
        self.assertEqual({u.split("/")[2] for u in self.fx.request_log}, set(HOSTS))

    def test_unchanged_lists_are_not_downloaded_again(self):
        self.sync()
        st = self.sync()
        self.assertEqual(len(self.fx.request_log), 2)
        self.assertEqual(st.errors, [])
        self.assertEqual(len(self.store.known_hashes()), 62)

    def test_only_changed_files_are_downloaded(self):
        self.sync()
        self.w.commit["eset"] = "c" * 40
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 28)
        self.sync()
        self.assertEqual([u for u in self.fx.request_log if u.startswith(RAW)], [RAW + "eset/malware-ioc/%s/camp_a/samples.sha256" % ("c" * 40)])
        self.assertEqual(len(self.store.known_hashes()), 60)

    def test_removed_upstream_is_removed_here(self):
        self.sync()
        self.w.commit["eset"] = "c" * 40
        self.w.files["eset"]["small/samples.sha256"] = lines(200, 203)
        self.sync()
        self.assertIn(sha(201), self.store.known_hashes())
        self.w.commit["eset"] = "d" * 40
        del self.w.files["eset"]["small/samples.sha256"]
        self.sync()
        self.assertNotIn(sha(201), self.store.known_hashes())

    def test_corrupted_file_is_refused_and_the_old_one_kept(self):
        self.sync()
        self.w.commit["eset"] = "c" * 40
        new = lines(0, 28)
        self.w.files["eset"]["camp_a/samples.sha256"] = new
        self.w.patch[RAW + "eset/malware-ioc/%s/camp_a/samples.sha256" % ("c" * 40)] = Response(200, {}, lines(500, 510))
        st = self.sync()
        self.assertTrue(st.errors)
        self.assertTrue(st.incomplete)
        self.assertIn(sha(29), self.store.known_hashes())
        self.assertNotIn(sha(505), self.store.known_hashes())
        self.w.patch = {}
        self.sync()  # tried again the next day
        self.assertNotIn(sha(29), self.store.known_hashes())

    def test_malformed_lines_refuse_the_whole_file(self):
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 5) + b"<html>error</html>\n"
        st = self.sync()
        self.assertTrue(st.errors)
        self.assertEqual(self.store.hash_count("eset"), 0)
        self.assertEqual(self.store.hash_count("signature-base"), 2)

    def test_list_that_shrinks_suddenly_is_not_trusted(self):
        self.w.files["eset"].update({"c%d/samples.sha256" % i: lines(1000 + i, 1001 + i) for i in range(10)})
        self.sync()
        n = len(self.store.known_hashes())
        self.w.commit["eset"] = "c" * 40
        self.w.files["eset"] = {"camp_a/samples.sha256": lines(0, 30)}
        st = self.sync()
        self.assertTrue(st.errors)
        self.assertEqual(len(self.store.known_hashes()), n)

    def test_hostile_tree(self):
        for tree in ([{"path": "../../x/samples.sha256", "type": "blob", "sha": "a" * 40, "size": 1}],
                     [{"path": "a/samples.sha256", "type": "blob", "sha": "zz", "size": 1}],
                     [{"path": "a/samples.sha256", "type": "blob", "sha": "a" * 40, "size": 10 ** 9}], "x", [1, None]):
            self.w.patch[API + "eset/malware-ioc/git/trees/%s?recursive=1" % COMMIT] = Response(
                200, {}, json_bytes({"tree": tree, "truncated": False}))
            st = self.sync()
            self.assertTrue(st.errors, tree)
            self.assertFalse(any(u.startswith(RAW + "eset") for u in self.fx.request_log), tree)

    def test_truncated_tree_is_refused(self):
        self.w.truncated = True
        self.assertTrue(self.sync().errors)
        self.assertEqual(self.store.known_hashes(), {})

    def test_emptied_files_do_not_empty_the_copy_in_use(self):
        self.sync()
        self.w.commit["eset"] = "c" * 40
        for p in ("camp_a/samples.sha256", "camp b/x/samples.sha256"):
            self.w.files["eset"][p] = b"# nothing here\n"
        for _ in range(2):  # the day after, too
            st = self.sync()
            self.assertTrue(st.errors)
            self.assertEqual(self.store.hash_count("eset"), 60)
            s = {x["name"]: x for x in malhash.status(self.store)}["eset"]
            self.assertEqual((s["held"], s["commit"]), (True, COMMIT))
        self.w.commit["eset"] = "d" * 40
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 30)
        self.w.files["eset"]["camp b/x/samples.sha256"] = lines(30, 60)
        self.assertEqual(self.sync().errors, [])
        self.assertFalse({x["name"]: x for x in malhash.status(self.store)}["eset"]["held"])

    def test_a_drop_of_more_than_a_tenth_is_held(self):
        self.sync()
        self.w.commit["eset"] = "c" * 40
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 23)
        self.assertTrue(self.sync().errors)
        self.assertEqual(self.store.hash_count("eset"), 60)
        self.w.commit["eset"] = "d" * 40
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 25)
        self.assertEqual(self.sync().errors, [])
        self.assertEqual(self.store.hash_count("eset"), 55)

    def test_the_minimum_is_checked_before_anything_is_written(self):
        malhash.SOURCES = tuple(s._replace(min_hashes=1000) for s in malhash.SOURCES)
        self.sync()
        self.assertEqual(self.store.known_hashes(), {})

    def test_one_failed_download_changes_nothing(self):
        self.w.files["eset"].update({"c%02d/samples.sha256" % i: lines(1000 + i, 1001 + i) for i in range(12)})
        for i in range(12):
            self.w.patch[RAW + "eset/malware-ioc/%s/c%02d/samples.sha256" % (COMMIT, i)] = FetchError("down")
        st = self.sync()
        self.assertTrue(st.incomplete)
        self.assertEqual(self.store.hash_count("eset"), 0)
        self.assertEqual(len([u for u in self.fx.request_log if "/c" in u and u.startswith(RAW) and "camp" not in u]), malhash._MAX_FAILURES)

    def test_day_a_hash_was_first_seen_is_kept(self):
        self.sync()
        first = {h: v[0][3] for h, v in self.store.known_hashes().items()}
        self.w.commit["eset"] = "c" * 40
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 31)
        self.w.files["eset"]["camp b/x/samples.sha256"] = lines(31, 60) + (sha(777) + "\n").encode()
        self.fx = Fetcher(FakeTransport(self.w.routes()), HOSTS, sleep=lambda s: None)
        malhash.sync(self.fx, self.store, NOW + timedelta(days=3))
        known = self.store.known_hashes()
        self.assertEqual(known[sha(30)][0][3], first[sha(30)])  # moved to another file, not new
        self.assertTrue(known[sha(777)][0][3] > first[sha(0)])

    def test_files_eset_itself_calls_clean_are_not_in_the_list(self):
        self.assertEqual(len(malhash._NOT_MALWARE), 15)
        clean = sorted(malhash._NOT_MALWARE)[0]
        self.w.files["eset"]["camp_a/samples.sha256"] = (clean + "\n").encode() + lines(0, 30)
        self.sync()
        self.assertNotIn(clean, self.store.known_hashes())

    def test_a_list_too_big_to_be_one(self):
        tree = [{"path": "c%d/samples.sha256" % i, "type": "blob", "sha": "a" * 40, "size": malhash._FILE_MAX} for i in range(20)]
        self.w.patch[API + "eset/malware-ioc/git/trees/%s?recursive=1" % COMMIT] = Response(200, {}, json_bytes({"tree": tree, "truncated": False}))
        self.assertTrue(self.sync().errors)
        self.assertFalse(any(u.startswith(RAW + "eset") for u in self.fx.request_log))

    def test_too_many_files(self):
        self.w.files["eset"] = {"c%d/samples.sha256" % i: b"" for i in range(malhash._FILES_MAX + 1)}
        self.assertTrue(self.sync().errors)
        self.assertFalse(any(u.startswith(RAW + "eset") for u in self.fx.request_log))

    def test_change_without_a_new_commit_is_noticed(self):
        self.sync()
        self.assertEqual([x["tampered"] for x in malhash.status(self.store)], [False, False])
        self.store._db.execute("DELETE FROM hashes WHERE sha256 = ?", (sha(0),))
        self.store._db.commit()
        s = {x["name"]: x for x in malhash.status(self.store)}
        self.assertEqual((s["eset"]["tampered"], s["eset"]["count"], s["eset"]["expected"]), (True, 59, 60))
        self.store._db.execute("INSERT INTO hashes (sha256, source, path, note, first_seen) VALUES (?, 'eset', 'x', '', 'x')", (sha(0)[:-1] + "0",))
        self.store._db.commit()  # same number, another hash
        self.assertTrue({x["name"]: x for x in malhash.status(self.store)}["eset"]["tampered"])
        self.assertNotEqual(s["eset"]["digest"], "")

    def test_everything_again_on_sundays_whatever_is_recorded_here(self):
        self.sync()
        # Somebody removed a hash and corrected the record that would have shown it.
        self.store._db.execute("DELETE FROM hashes WHERE sha256 = ?", (sha(0),))
        self.store._db.commit()
        self.store.set_cursor("malhash_digest_eset", self.store.hash_digest("eset"))
        self.store.set_cursor("malhash_count_eset", "59")
        self.sync()
        self.assertNotIn(sha(0), self.store.known_hashes())
        fx = Fetcher(FakeTransport(self.w.routes()), HOSTS, sleep=lambda s: None)
        self.assertEqual(malhash.sync(fx, self.store, NOW, fresh=True).errors, [])
        self.assertIn(sha(0), self.store.known_hashes())
        self.assertEqual(len([u for u in fx.request_log if u.startswith(RAW)]), 3)

    def test_a_tampered_list_is_downloaded_again(self):
        self.sync()
        self.store._db.execute("DELETE FROM hashes WHERE sha256 = ?", (sha(0),))
        self.store._db.commit()
        self.sync()
        self.assertIn(sha(0), self.store.known_hashes())

    # a drop the owner accepts
    def drop(self, n=20):
        self.sync()
        self.w.files["eset"] = {"camp_a/samples.sha256": lines(0, n)}
        self.w.commit["eset"] = "c" * 40
        return self.sync()

    def eset(self):
        return next(x for x in malhash.status(self.store) if x["name"] == "eset")

    def test_a_refused_drop_tells_its_number(self):
        self.drop()
        self.assertEqual((self.eset()["held"], self.eset()["held_count"], self.eset()["count"]), (True, 20, 60))

    def test_a_drop_is_accepted_by_its_number_and_only_then(self):
        self.drop()
        for name, n in (("eset", 19), ("eset", 60), ("eset", 0), ("eset", -20), ("signature-base", 20), ("nolist", 20), ("", 20)):
            self.assertFalse(malhash.accept(self.store, name, n), (name, n))
        self.sync()
        self.assertEqual(self.eset()["count"], 60)
        self.assertTrue(malhash.accept(self.store, "eset", 20))
        self.assertEqual(self.eset()["count"], 60)  # nothing changes until the next download
        st = self.sync()
        self.assertEqual((st.errors, self.eset()["count"], self.eset()["held"], self.eset()["held_count"]), ([], 20, False, 0))

    def test_what_was_accepted_is_a_number_not_a_blank_cheque(self):
        self.drop()
        malhash.accept(self.store, "eset", 20)
        self.w.files["eset"] = {"camp_a/samples.sha256": lines(0, 15)}
        self.w.commit["eset"] = "d" * 40
        self.assertTrue(self.sync().errors)
        self.assertEqual((self.eset()["count"], self.eset()["held_count"]), (60, 15))
        # A version a little smaller than the accepted one is the same list one commit later.
        malhash.accept(self.store, "eset", 15)
        self.w.files["eset"] = {"camp_a/samples.sha256": lines(0, 14)}
        self.w.commit["eset"] = "e" * 40
        self.assertEqual((self.sync().errors, self.eset()["count"]), ([], 14))

    def test_it_holds_once(self):
        self.drop()
        malhash.accept(self.store, "eset", 20)
        self.sync()
        self.w.files["eset"] = {"camp_a/samples.sha256": lines(0, 10)}
        self.w.commit["eset"] = "d" * 40
        self.assertTrue(self.sync().errors)
        self.assertEqual(self.eset()["count"], 20)

    def test_it_does_not_outlive_the_version_it_was_for(self):
        self.drop()
        malhash.accept(self.store, "eset", 20)
        self.sync()
        for n, commit, refused in ((60, "d", False), (20, "e", True)):
            self.w.files["eset"], self.w.commit["eset"] = {"camp_a/samples.sha256": lines(0, n)}, commit * 40
            self.assertEqual(bool(self.sync().errors), refused, n)
        self.assertEqual(self.eset()["count"], 60)

    def test_a_list_below_the_minimum_can_be_accepted_too(self):
        malhash.SOURCES = tuple(s._replace(min_hashes=50 if s.name == "eset" else 1) for s in malhash.SOURCES)
        self.drop()
        self.assertEqual(self.eset()["held_count"], 20)
        malhash.accept(self.store, "eset", 20)
        self.assertEqual((self.sync().errors, self.eset()["count"]), ([], 20))

    def test_an_acceptance_does_not_outlive_the_refusal(self):
        before = dict(self.w.files["eset"])
        self.drop()
        malhash.accept(self.store, "eset", 20)
        self.w.files["eset"], self.w.commit["eset"] = before, COMMIT  # put right upstream
        self.assertEqual(self.sync().errors, [])
        self.w.files["eset"], self.w.commit["eset"] = {"camp_a/samples.sha256": lines(0, 20)}, "d" * 40
        self.assertTrue(self.sync().errors)
        self.assertEqual(self.eset()["count"], 60)

    def test_accepting_without_a_refusal_does_nothing(self):
        self.sync()
        self.assertFalse(malhash.accept(self.store, "eset", 60))
        self.w.files["eset"] = {"camp_a/samples.sha256": lines(0, 20)}
        self.w.commit["eset"] = "c" * 40
        self.assertTrue(self.sync().errors)

    # what the numbers cover
    def test_the_day_a_hash_was_first_seen_is_covered_by_the_digest(self):
        """The second review: an older day skips the pause of 48 hours, and no number changed."""
        self.sync()
        before = self.eset()["digest"]
        self.store._db.execute("UPDATE hashes SET first_seen = '2020-01-01T00:00:00Z' WHERE sha256 = ?", (sha(3),))
        self.store._db.commit()
        self.assertNotEqual(self.eset()["digest"], before)
        self.assertTrue(self.eset()["tampered"])

    def test_a_tampered_list_starts_its_pause_again(self):
        self.sync()
        self.store._db.execute("UPDATE hashes SET first_seen = '2020-01-01T00:00:00Z'")
        self.store._db.commit()
        later = NOW + timedelta(days=5)
        malhash.sync(Fetcher(FakeTransport(self.w.routes()), HOSTS, sleep=lambda s: None), self.store, later)
        self.assertEqual({seen for rows in self.store.known_hashes().values() for src, _, _, seen in rows if src == "eset"}, {malhash.iso(later)})
        self.assertFalse(self.eset()["tampered"])

    def test_the_digest_does_not_change_by_itself(self):
        self.sync()
        before = self.eset()["digest"]
        for days, fresh in ((1, False), (2, True), (3, False)):
            malhash.sync(Fetcher(FakeTransport(self.w.routes()), HOSTS, sleep=lambda s: None), self.store, NOW + timedelta(days=days), fresh)
            self.assertEqual((self.eset()["digest"], self.eset()["tampered"]), (before, False))

    def test_interrupted_while_it_is_written(self):
        self.sync()
        before = (self.eset(), self.store.known_hashes())
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 31)
        self.w.commit["eset"] = "c" * 40
        real, calls = self.store._put_hash_file, []

        def put(*a):
            calls.append(1)
            if len(calls) == 2:
                raise KeyboardInterrupt
            real(*a)
        self.store._put_hash_file = put
        try:
            with self.assertRaises(KeyboardInterrupt):
                self.sync()
        finally:
            self.store._put_hash_file = real
        self.store.set_cursor("other", "x")  # whatever is written next must not complete half of it
        self.assertEqual((self.eset(), self.store.known_hashes()), before)

    def test_network_down_keeps_the_old_lists(self):
        self.sync()
        self.w.patch = {u: FetchError("down") for u in self.w.routes()}
        st = self.sync()
        self.assertEqual(st.failed, 2)
        self.assertEqual(len(self.store.known_hashes()), 62)

    def test_status_tells_age_and_version(self):
        self.sync()
        s = {x["name"]: x for x in malhash.status(self.store)}
        self.assertEqual((s["eset"]["count"], s["eset"]["commit"], s["eset"]["certain"]), (60, COMMIT, True))
        self.assertTrue(s["eset"]["updated"].startswith("2026-11-03"))
        self.assertIn("BSD", s["eset"]["licence"])

    def test_too_few_hashes_is_an_error(self):
        malhash.SOURCES = tuple(s._replace(min_hashes=1000) for s in malhash.SOURCES)
        self.assertTrue(self.sync().errors)

    def test_hash_of_an_empty_file_is_never_malware(self):
        self.w.files["eset"]["camp_a/samples.sha256"] = (hashlib.sha256(b"").hexdigest() + "\n" + sha(1) + "\n").encode()
        self.sync()
        self.assertNotIn(hashlib.sha256(b"").hexdigest(), self.store.known_hashes())


if __name__ == "__main__":
    unittest.main()
