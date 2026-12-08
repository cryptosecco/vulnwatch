import dataclasses
import json
import os
import tempfile
import time
import unittest

from tests.host_helpers import FakeHost
from vulnwatch.host import common
from vulnwatch.host.fs import ReadError
from vulnwatch.host.baseline import diff, from_dict, still_ignored, to_base
from vulnwatch.host.model import CheckResult, HostEntry
from vulnwatch.store import Store


def e(key, kind="hook", fp="1", sev="info", path="/h/a", check="agents"):
    return HostEntry(check, kind, key, sev, key, path, fp)


def res(*entries, check="agents", **kw):
    return CheckResult(check, list(entries), **kw)


class DiffTest(unittest.TestCase):
    def base(self, *entries):
        return to_base(entries, {}, "2026-11-02")

    def statuses(self, d):
        return {x.key: d.status[x.id] for x in d.entries}

    def test_first_day_everything_is_new(self):
        d = diff([res(e("a"), e("b"))], None, [])
        self.assertEqual(self.statuses(d), {"a": "new", "b": "new"})
        self.assertEqual(d.gone, [])

    def test_only_differences(self):
        d = diff([res(e("a"), e("b", fp="2"), e("c"))], "2026-11-02", self.base(e("a"), e("b"), e("x")))
        self.assertEqual(self.statuses(d), {"a": "same", "b": "changed", "c": "new"})
        self.assertEqual([x.key for x in d.gone], ["x"])

    def test_worse_severity_is_a_change(self):
        d = diff([res(e("a", sev="high"))], "d", self.base(e("a", sev="low")))
        self.assertEqual(self.statuses(d), {"a": "changed"})
        self.assertEqual(self.statuses(diff([res(e("a", sev="low"))], "d", self.base(e("a", sev="high")))), {"a": "same"})

    def test_ids_are_stable_and_distinct(self):
        self.assertEqual(e("a").id, e("a", fp="9", sev="high").id)
        self.assertNotEqual(e("a").id, e("a", kind="mcp").id)

    def test_blind_kind_is_neither_gone_nor_forgotten(self):
        r = res()
        r.blind_kinds.add("hook")
        d = diff([r], "d", self.base(e("a"), e("m", kind="mcp")))
        self.assertEqual([x.key for x in d.gone], ["m"])
        self.assertEqual([x["key"] for x in to_base(d.entries, d.kept, "2026-11-03")], ["a"])

    def test_unseen_folder_protects_what_is_under_it(self):
        r = res()
        r.unseen.append(("hook", "/h/locked", "denied"))
        d = diff([r], "d", self.base(e("a", path="/h/locked/x"), e("b", path="/h/open/x")))
        self.assertEqual([x.key for x in d.gone], ["b"])

    def test_failed_check_keeps_its_entries(self):
        d = diff([res(error="boom")], "d", self.base(e("a"), e("p", check="shell")))
        self.assertEqual([x.key for x in d.gone], ["p"])

    def test_blind_check_keeps_all_its_entries(self):
        r = res()
        r.blind = True
        d = diff([r], "d", self.base(e("a"), e("m", kind="mcp"), e("p", check="shell")))
        self.assertEqual([x.key for x in d.gone], ["p"])
        self.assertEqual(len(d.kept), 2)

    def test_weekly_kinds_survive_the_week(self):
        base = self.base(e("x", kind="executable", check="deep"))
        self.assertEqual(diff([], "d", base).gone, [])
        self.assertEqual([x.key for x in diff([res(check="deep")], "d", base).gone], ["x"])

    def test_duplicates_keep_the_worst(self):
        d = diff([res(e("a", sev="low"), e("a", sev="high"))], None, [])
        self.assertEqual([x.severity for x in d.entries], ["high"])

    def test_round_trip_and_first_seen(self):
        x = HostEntry("c", "k", "key", "low", "n", "/p", "fp", ("r",), (1, 2), (("a", "b"),))
        doc = to_base([x], {}, "2026-11-02")[0]
        self.assertEqual(from_dict(doc), x)
        self.assertEqual(to_base([x], {x.id: doc}, "2026-11-09")[0]["first_seen"], "2026-11-02")

    def test_damaged_base_is_ignored_entry_by_entry(self):
        base = self.base(e("a")) + [5, {}, {"kind": 1}, None]
        self.assertEqual(self.statuses(diff([res(e("a"))], "d", base)), {"a": "same"})


class GuardedTest(unittest.TestCase):
    """One broken file: what was known about it, and about what is under it, stays in the baseline."""

    def test_what_a_broken_file_had_is_kept(self):
        def broken():
            raise TypeError("x")
        r = CheckResult("agents")
        self.assertIsNone(common.guarded(r, "hook", "/h/bad", broken))
        d = diff([r], "2026-11-02", to_base([e("a", path="/h/bad"), e("b", path="/h/bad/under"), e("c", path="/h/badly"), e("d", path="/h/other")], {}, "2026-11-02"))
        self.assertEqual({x.key for x in d.gone}, {"c", "d"})
        self.assertEqual(len(d.kept), 2)

    def test_so_is_a_slow_one_and_an_unreadable_one(self):
        def denied():
            raise ReadError("denied")
        for fn, args in ((time.sleep, (5,)), (denied, ())):
            r = CheckResult("agents")
            common.guarded(r, "hook", "/h/bad", fn, *args, seconds=0.05)
            d = diff([r], "2026-11-02", to_base([e("a", path="/h/bad")], {}, "2026-11-02"))
            self.assertEqual((d.gone, len(d.kept)), ([], 1))

    def test_a_missing_one_is_gone(self):
        def missing():
            raise ReadError("missing")
        r = CheckResult("agents")
        common.guarded(r, "hook", "/h/bad", missing)
        self.assertEqual(len(diff([r], "2026-11-02", to_base([e("a", path="/h/bad")], {}, "2026-11-02")).gone), 1)


class StateNumbersTest(unittest.TestCase):
    """What can silence an entry or let a file move is counted too, and has a number to keep outside this Mac."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.s = Store(os.path.join(self._tmp.name, "s.db"))

    def tearDown(self):
        self.s.close()
        self._tmp.cleanup()

    def test_ignored_and_restored(self):
        seen = [self.s.state_numbers()]
        self.assertEqual({k: v["count"] for k, v in seen[0].items()}, {"ignores": 0, "restored": 0})
        self.assertEqual(self.s.state_numbers(), seen[0])
        for change in (lambda: self.s.add_ignore("a" * 12, "why", "2026-01-01"), lambda: self.s.add_ignore("b" * 12, "why", "2026-01-01"),
                       lambda: self.s.add_ignore("b" * 12, "other", "2026-01-01"), lambda: self.s.add_restored("/p", "x", "2026-01-01"),
                       lambda: self.s.add_restored("/p", "y", "2026-01-01")):
            change()
            self.assertNotIn(self.s.state_numbers(), seen)
            seen.append(self.s.state_numbers())
        self.assertEqual({k: v["count"] for k, v in seen[-1].items()}, {"ignores": 2, "restored": 2})
        self.assertEqual({len(v["digest"]) for v in seen[-1].values()}, {16})

    def test_what_an_ignore_covers_is_counted_too(self):
        x = e("k", sev="high")
        self.s.save_host_base("2026-11-03", to_base([x], {}, "2026-11-03"))
        self.s.add_ignore(x.id, "why", "2026-01-01")
        self.assertEqual(self.s.host_ignores(), {x.id: ("1", "high", "why")})
        one = self.s.state_numbers()["ignores"]
        self.s._db.execute("UPDATE host_ignored SET doc = ?", (json.dumps(["other", "critical"]),))
        self.assertNotEqual(self.s.state_numbers()["ignores"]["digest"], one["digest"])
        for damaged in ("", "{", "3", "[1]", '["1", "high", "x"]', '["1", "loud"]'):
            self.s._db.execute("UPDATE host_ignored SET doc = ?", (damaged,))
            self.assertEqual(still_ignored([x], self.s.host_ignores()), {}, damaged)
        self.s.add_ignore(x.id, "why", "2026-01-01")
        self.assertEqual(still_ignored([x], self.s.host_ignores()), {x.id: "why"})
        self.s._db.execute("DELETE FROM ignores")
        self.assertEqual(self.s.host_ignores(), {})

    def test_the_base_that_counts_is_the_last_one_written(self):
        """A wrong clock left one dated in the future."""
        self.s.save_host_base("2099-01-01", to_base([e("k", fp="old")], {}, "2099-01-01"))
        self.s.save_host_base("2026-11-03", to_base([e("k", fp="now")], {}, "2026-11-03"))
        self.s.add_ignore(e("k").id, "why", "2026-01-01")
        self.assertEqual([v[0] for v in self.s.host_ignores().values()], ["now"])

    def test_an_id_the_check_does_not_know_covers_nothing(self):
        self.s.save_host_base("2026-11-03", to_base([e("k")], {}, "2026-11-03"))
        self.s.add_ignore("a" * 12, "a vulnerability", "2026-01-01")
        self.assertEqual((self.s.ignores(), self.s.host_ignores()), ({"a" * 12: "a vulnerability"}, {}))

    def test_order_does_not_matter(self):
        self.s.add_ignore("a", "1", "d")
        self.s.add_ignore("b", "2", "d")
        one = self.s.state_numbers()
        self.s._db.execute("DELETE FROM ignores")
        self.s.add_ignore("b", "2", "d")
        self.s.add_ignore("a", "1", "d")
        self.assertEqual(self.s.state_numbers(), one)

    def test_a_base_that_could_not_be_read_is_not_a_first_run(self):
        """Ignoring covers what the report showed together: with an older base unreadable it is not a first run."""
        one = dataclasses.replace(e("k1", sev="high"), group="g", later="low")
        two = dataclasses.replace(e("k2", sev="medium"), group="g", later="low")
        self.s.save_host_base("2026-11-01", to_base([e("x")], {}, "2026-11-01"))
        self.s.save_host_base("2026-11-02", to_base([one, two], {}, "2026-11-02"))
        self.s._db.execute("UPDATE host_base SET doc = '[{' WHERE date = '2026-11-01'")
        self.s._db.commit()
        self.s.add_ignore(one.id, "why", "2026-01-01")
        self.assertEqual(list(self.s.host_ignores()), [one.id])


class StoreBaseTest(unittest.TestCase):
    def test_same_day_runs_compare_with_the_day_before(self):
        h = FakeHost()
        try:
            s = h.store
            self.assertEqual(s.host_base("2026-11-03"), (None, [], "", None))
            s.save_host_base("2026-11-02", [{"id": "a"}])
            s.save_host_base("2026-11-03", [{"id": "b"}])
            s.save_host_base("2026-11-03", [{"id": "c"}])
            self.assertEqual(s.host_base("2026-11-03"), ("2026-11-02", [{"id": "a"}], s.base_sha256([{"id": "a"}]), None))
            self.assertEqual(s.host_base("2026-11-04")[:2], ("2026-11-03", [{"id": "c"}]))
            for i in range(1, 29):
                s.save_host_base("2026-12-%02d" % i, [])
            self.assertEqual(s._db.execute("SELECT COUNT(*) FROM host_base").fetchone()[0], 14)
            self.assertIsInstance(s, Store)
        finally:
            h.close()


if __name__ == "__main__":
    unittest.main()
