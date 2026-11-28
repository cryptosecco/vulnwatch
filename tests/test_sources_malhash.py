import hashlib
import inspect
import os
import tempfile
import unittest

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
        self.assertEqual(set(inspect.signature(malhash.sync).parameters), {"fetcher", "store", "now"})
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
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 10)
        self.sync()
        self.assertEqual([u for u in self.fx.request_log if u.startswith(RAW)], [RAW + "eset/malware-ioc/%s/camp_a/samples.sha256" % ("c" * 40)])
        self.assertEqual(len(self.store.known_hashes()), 42)

    def test_removed_upstream_is_removed_here(self):
        self.sync()
        self.w.commit["eset"] = "c" * 40
        del self.w.files["eset"]["camp b/x/samples.sha256"]
        self.sync()
        self.assertNotIn(sha(40), self.store.known_hashes())

    def test_corrupted_file_is_refused_and_the_old_one_kept(self):
        self.sync()
        self.w.commit["eset"] = "c" * 40
        new = lines(0, 10)
        self.w.files["eset"]["camp_a/samples.sha256"] = new
        self.w.patch[RAW + "eset/malware-ioc/%s/camp_a/samples.sha256" % ("c" * 40)] = Response(200, {}, lines(500, 510))
        st = self.sync()
        self.assertTrue(st.errors)
        self.assertTrue(st.incomplete)
        self.assertIn(sha(25), self.store.known_hashes())
        self.assertNotIn(sha(505), self.store.known_hashes())
        self.w.patch = {}
        self.sync()  # tried again the next day
        self.assertNotIn(sha(25), self.store.known_hashes())

    def test_malformed_lines_refuse_the_whole_file(self):
        self.w.files["eset"]["camp_a/samples.sha256"] = lines(0, 5) + b"<html>error</html>\n"
        st = self.sync()
        self.assertTrue(st.errors)
        self.assertNotIn(sha(0), self.store.known_hashes())
        self.assertIn(sha(40), self.store.known_hashes())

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
