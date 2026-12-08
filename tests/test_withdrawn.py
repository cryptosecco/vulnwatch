"""A MAL record that OSV has withdrawn names nothing malicious: not in the report, not in the audit, not for quarantine."""
import json
import unittest

from tests.helpers import NOW
from tests.host_helpers import FakeHost, by_kind
from vulnwatch.host import malware
from vulnwatch.i18n import set_language
from vulnwatch.lanes import REASONS, classify
from vulnwatch.match import build_findings
from vulnwatch.model import Advisory, Affected, InventoryItem, finding_from_dict, to_dict
from vulnwatch.report import RunSummary, notification_text, render_markdown
from vulnwatch.runner import malicious_index

EVIL = InventoryItem("npm_global", "evil-pkg", "1.2.3", "npm", "npm_global", "/p")


def mal(id_="MAL-2026-1", withdrawn=False, versions=("1.2.3",), aliases=()):
    return Advisory(id_, tuple(aliases), "osv", "Malicious code in evil-pkg", "", None, None, False,
                    (Affected("npm", "evil-pkg", None, None, (), tuple(versions)),), None, None, True, withdrawn)


def found(*advisories, item=EVIL):
    return [classify(f, (), {}) for f in build_findings(advisories, [item], [], NOW)]


def summary(findings):
    return RunSummary(date="2026-11-03", findings=findings, audits={}, applied=[], shadow=[], errors=[],
                      sources_ok={"kev": True, "cvenow": True, "cverecord": True, "osv": True}, auto_enabled=False)


class MatchTest(unittest.TestCase):
    def test_a_live_record_is_malicious(self):
        (f,) = found(mal())
        self.assertEqual((f.malicious, f.withdrawn, f.lane), (True, False, "malicious"))

    def test_a_withdrawn_record_is_not(self):
        (f,) = found(mal(withdrawn=True))
        self.assertEqual((f.malicious, f.withdrawn, f.lane, f.reasons), (False, True, "withdrawn", ("advisory_withdrawn",)))
        self.assertIn("advisory_withdrawn", REASONS)

    def test_a_record_that_does_not_say_stays_malicious(self):
        # Stored before the mark was recorded: unknown is never a pass.
        (f,) = found(mal(withdrawn=None))
        self.assertEqual((f.malicious, f.withdrawn, f.lane), (True, False, "malicious"))

    def test_a_withdrawn_record_does_not_excuse_a_live_one(self):
        fs = found(mal("MAL-2026-1", withdrawn=True), mal("MAL-2026-2"))
        self.assertEqual({f.canonical_id: f.lane for f in fs}, {"MAL-2026-1": "withdrawn", "MAL-2026-2": "malicious"})
        fs = found(mal("MAL-2026-2"), mal("MAL-2026-1", withdrawn=True))
        self.assertEqual({f.canonical_id: f.lane for f in fs}, {"MAL-2026-1": "withdrawn", "MAL-2026-2": "malicious"})

    def test_under_the_same_id_the_live_one_counts(self):
        for pair in ((mal(withdrawn=True), mal()), (mal(), mal(withdrawn=True))):
            (f,) = found(*pair)
            self.assertEqual((f.malicious, f.withdrawn, f.lane), (True, False, "malicious"))

    def test_another_version_is_not_named_at_all(self):
        self.assertEqual(found(mal(withdrawn=True, versions=("9.9.9",))), [])

    def test_a_vulnerability_under_the_same_id_is_still_one(self):
        ghsa = Advisory("GHSA-aaaa-bbbb-cccc", (), "osv", "t", "", None, None, False,
                        (Affected("npm", "evil-pkg", None, None, (), ("1.2.3",)),), None, None, False, False)
        (f,) = found(mal(withdrawn=True, aliases=("GHSA-aaaa-bbbb-cccc",)), ghsa)
        self.assertEqual((f.malicious, f.withdrawn), (False, False))
        self.assertNotIn(f.lane, ("withdrawn", "malicious"))

    def test_it_is_kept_with_the_finding(self):
        (f,) = found(mal(withdrawn=True))
        doc = json.loads(json.dumps(to_dict(f)))
        self.assertEqual(finding_from_dict(doc), f)
        del doc["withdrawn"]  # saved by a version before this one
        self.assertIs(finding_from_dict(doc).withdrawn, False)

    def test_ignored_wins(self):
        (f,) = build_findings([mal(withdrawn=True)], [EVIL], [], NOW)
        self.assertEqual(classify(f, (), {f.id: "mine"}).lane, "ignored")


class ReportTest(unittest.TestCase):
    def setUp(self):
        set_language("en")

    def tearDown(self):
        set_language("en")

    def test_it_is_cited_as_withdrawn_and_counted_nowhere(self):
        fs = found(mal(withdrawn=True))
        md = render_markdown(summary(fs), NOW)
        self.assertIn(" 0 malicious ", md)
        self.assertIn("(0 vulnerabilities in total)", md)
        self.assertNotIn(fs[0].id, md.split("Malicious packages")[1].split("\n## ")[0])
        cited = md.split("## Withdrawn advisories")[1].split("\n## ")[0]
        self.assertIn(fs[0].id, cited)
        self.assertIn("MAL-2026-1", cited)
        self.assertIn("evil-pkg", cited)
        self.assertNotIn("vulnwatch apply", cited)
        self.assertEqual(notification_text(summary(fs)), "0 waiting for you · 0 applied · 0 malicious")

    def test_in_italian(self):
        set_language("it")
        self.assertIn("## Avvisi ritirati", render_markdown(summary(found(mal(withdrawn=True))), NOW))

    def test_no_section_when_there_is_none(self):
        self.assertNotIn("Withdrawn advisories", render_markdown(summary(found(mal())), NOW))

    def test_a_live_one_is_still_first(self):
        fs = found(mal("MAL-2026-1", withdrawn=True), mal("MAL-2026-2"))
        md = render_markdown(summary(fs), NOW)
        self.assertIn(" 1 malicious ", md)
        self.assertIn("(1 vulnerabilities in total)", md)
        self.assertEqual(notification_text(summary(fs)), "0 waiting for you · 0 applied · 1 malicious")


class HostTest(unittest.TestCase):
    """The audit before an upgrade, and what `vulnwatch host` may move."""

    def setUp(self):
        self.h = FakeHost(quarantine=True)

    def tearDown(self):
        self.h.close()

    def test_the_audit_does_not_hold_a_withdrawn_record_against_a_version(self):
        self.h.store.put_advisories([mal("MAL-2026-1", withdrawn=True, versions=("1.0.0",)), mal("MAL-2026-2", versions=("2.0.0",)),
                                     mal("MAL-2026-3", withdrawn=None, versions=("3.0.0",))], "x")
        self.assertEqual(malicious_index(self.h.store), {("evil-pkg", "2.0.0"), ("evil-pkg", "3.0.0")})

    def installed(self, record):
        """The package is there, from the registry, and the daily run has seen this record of it."""
        item = InventoryItem("npm_global", "evil-pkg", "1.2.3", "npm", "npm_global", self.h.path("home/npm"))
        self.h.store.put_advisory(record, "x")
        self.h.put("home/npm/lib/node_modules/evil-pkg/package.json", {"name": "evil-pkg", "version": "1.2.3"})
        self.h.put("home/npm/lib/node_modules/.package-lock.json", {"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/evil-pkg": {
            "version": "1.2.3", "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.2.3.tgz", "integrity": "sha512-abc"}}})
        run = self.h.store.start_run("x")
        self.h.store.save_findings(run, found(record, item=item), {})
        self.h.store.finish_run(run, "ok", {})
        r, targets = malware.check(self.h.ctx())
        return by_kind(r, "malicious_package"), targets

    def test_a_live_record_is_a_target(self):
        entries, targets = self.installed(mal())
        self.assertEqual([(e.severity, e.reasons) for e in entries], [("critical", ("exact_package",))])
        self.assertEqual([t.advisory for t in targets], ["MAL-2026-1"])

    def test_a_withdrawn_one_is_neither_reported_as_malware_nor_a_target(self):
        self.assertEqual(self.installed(mal(withdrawn=True)), ([], []))

    def test_one_that_does_not_say_is_reported_and_not_moved(self):
        entries, targets = self.installed(mal(withdrawn=None))
        self.assertEqual([(e.severity, e.reasons) for e in entries], [("high", ("not_certain",))])
        self.assertEqual(targets, [])


if __name__ == "__main__":
    unittest.main()
