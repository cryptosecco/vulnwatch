import copy
import io
import json
import os
import tempfile
import unittest
import zipfile

from tests.helpers import NOW, load_fixture
from vulnwatch.model import advisory_from_dict, to_dict
from vulnwatch.net import FakeTransport, Fetcher, Response
from vulnwatch.sources import osv
from vulnwatch.store import Store


class WithdrawnTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self._tmp.name, "s.db"))
        self.rec = load_fixture("osv/record_mal.json")

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def zip(self, *records):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for r in records:
                z.writestr(r["id"] + ".json", json.dumps(r))
        return buf.getvalue()

    def refresh(self, *records):
        self.fx = Fetcher(FakeTransport({osv.OSV_BASE + "/npm/all.zip": Response(200, {}, self.zip(*records))}),
                          ("osv-vulnerabilities.storage.googleapis.com",), sleep=lambda s: None)
        return osv.refresh_malicious(self.fx, self.store, NOW, ("npm",), self._tmp.name, 10_000_000)

    def test_withdrawn_is_parsed_and_stored(self):
        adv = osv.parse_osv(self.rec)
        self.assertIs(adv.withdrawn, False)
        self.assertEqual(advisory_from_dict(json.loads(json.dumps(to_dict(adv)))), adv)
        self.assertIs(osv.parse_osv(dict(self.rec, withdrawn="2026-01-01T00:00:00Z")).withdrawn, True)

    def test_records_stored_before_this_feature_are_unknown(self):
        old = to_dict(osv.parse_osv(self.rec))
        del old["withdrawn"]
        self.assertIsNone(advisory_from_dict(old).withdrawn)

    def test_one_time_refresh_of_malicious_records(self):
        old = to_dict(osv.parse_osv(self.rec))
        del old["withdrawn"]
        self.store.put_advisory(advisory_from_dict(old), "x")
        self.store.set_cursor("osv_npm", "2026-01-01T00:00:00Z")
        other = copy.deepcopy(self.rec)
        other["id"] = "GHSA-aaaa-bbbb-cccc"
        st = self.refresh(dict(self.rec, withdrawn="2026-01-01T00:00:00Z"), other)
        self.assertEqual(st.errors, [])
        self.assertIs(self.store.get_advisory("osv", self.rec["id"]).withdrawn, True)
        self.assertFalse(self.store.has_advisory("osv", other["id"]))
        self.assertEqual(self.store.get_cursor("osv_npm"), "2026-01-01T00:00:00Z")
        self.refresh(self.rec)
        self.assertEqual(self.fx.request_log, [])

    def test_nothing_to_refresh_on_a_new_install(self):
        self.refresh(self.rec)
        self.assertEqual(self.fx.request_log, [])


if __name__ == "__main__":
    unittest.main()
