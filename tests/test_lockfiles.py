import os
import shutil
import tempfile
import unittest

from tests.helpers import fixture_path
from vulnwatch.inventory import lockfiles as lf


def text(name):
    with open(fixture_path("lockfiles/" + name)) as f:
        return f.read()


class ParserTest(unittest.TestCase):
    def test_package_lock_v3(self):
        self.assertEqual(lf.parse_package_lock(text("package-lock-v3.json")),
                         [("lodash", "4.17.20"), ("@scope/pkg", "1.2.3"), ("lodash", "4.17.21")])

    def test_package_lock_v1(self):
        self.assertEqual(lf.parse_package_lock(text("package-lock-v1.json")),
                         [("lodash", "4.17.20"), ("minimist", "1.2.5")])

    def test_pnpm(self):
        self.assertEqual(lf.parse_pnpm_lock(text("pnpm-lock.yaml")),
                         [("@scope/pkg", "1.2.3"), ("lodash", "4.17.20"), ("react-dom", "18.2.0")])

    def test_yarn_classic(self):
        self.assertEqual(lf.parse_yarn_lock(text("yarn-classic.lock")),
                         [("@scope/pkg", "1.2.3"), ("lodash", "4.17.20")])

    def test_yarn_berry(self):
        self.assertEqual(lf.parse_yarn_lock(text("yarn-berry.lock")),
                         [("lodash", "4.17.20"), ("@scope/pkg", "1.2.3")])

    def test_bun(self):
        self.assertEqual(lf.parse_bun_lock(text("bun.lock")),
                         [("lodash", "4.17.20"), ("@scope/pkg", "1.2.3")])

    def test_requirements(self):
        self.assertEqual(lf.parse_requirements(text("requirements.txt")),
                         [("django", "4.2.1"), ("flask-login", "0.6.2")])

    def test_garbage_does_not_raise(self):
        self.assertEqual(lf.parse_package_lock("{not json"), [])
        self.assertEqual(lf.parse_bun_lock("garbage"), [])


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def put(self, rel, src="package-lock-v3.json"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        shutil.copy(fixture_path("lockfiles/" + src), path)
        return path

    def locations(self, items):
        return sorted({os.path.relpath(i.location, self.root) for i in items})

    def test_finds_and_skips(self):
        self.put("proj/package-lock.json")
        self.put("proj/node_modules/x/package-lock.json")
        self.put("a/b/c/d/package-lock.json")
        self.put("a/b/c/d/e/package-lock.json")
        self.put("py/requirements.txt", "requirements.txt")
        items = lf.scan([self.root], 4, [])
        self.assertEqual(self.locations(items),
                         ["a/b/c/d/package-lock.json", "proj/package-lock.json", "py/requirements.txt"])
        it = next(i for i in items if i.name == "django")
        self.assertEqual((it.kind, it.ecosystem, it.version), ("lockfile_pkg", "PyPI", "4.2.1"))
        self.assertTrue(all(i.ecosystem == "npm" for i in items if i.location.endswith("package-lock.json")))

    def test_dedup_per_file(self):
        self.put("proj/pnpm-lock.yaml", "pnpm-lock.yaml")
        items = lf.scan([self.root], 4, [])
        self.assertEqual(sorted(i.name for i in items), ["@scope/pkg", "lodash", "react-dom"])

    def test_symlinked_dir_not_followed(self):
        other = tempfile.mkdtemp()
        os.makedirs(os.path.join(other, "proj"))
        shutil.copy(fixture_path("lockfiles/package-lock-v3.json"), os.path.join(other, "proj", "package-lock.json"))
        os.symlink(os.path.join(other, "proj"), os.path.join(self.root, "link"))
        self.assertEqual(lf.scan([self.root], 4, []), [])

    def test_protected_never_read(self):
        self.put("Documents/proj/package-lock.json")
        self.put("Code/proj/package-lock.json")
        items = lf.scan([self.root], 4, [os.path.join(self.root, "Documents")])
        self.assertEqual(self.locations(items), ["Code/proj/package-lock.json"])

    def test_missing_root_ignored(self):
        self.assertEqual(lf.scan(["/nonexistent/root"], 4, []), [])

    def test_excluded_folder_keeps_its_subfolders(self):
        old = self.put("old/package-lock.json")
        self.put("old/requirements.txt", "requirements.txt")
        self.put("old/sub/package-lock.json")
        self.put("live/package-lock.json")
        skipped = []
        items = lf.scan([self.root], 4, [], [os.path.join(self.root, "old")], skipped)
        self.assertEqual(self.locations(items), ["live/package-lock.json", "old/sub/package-lock.json"])
        self.assertEqual(sorted(skipped), [old, os.path.join(self.root, "old", "requirements.txt")])

    def test_excluded_root_keeps_a_hidden_folder_listed_as_root(self):
        # Hidden folders are never searched below a root: one that holds live copies is a root of its own.
        self.put("package-lock.json")
        self.put("media/package-lock.json")
        self.put(".agent/worktrees/one/package-lock.json")
        self.put(".agent/worktrees/one/media/package-lock.json")
        nested = os.path.join(self.root, ".agent", "worktrees")
        skipped = []
        items = lf.scan([self.root, nested], 4, [], [self.root, os.path.join(self.root, "media")], skipped)
        self.assertEqual(self.locations(items),
                         [".agent/worktrees/one/media/package-lock.json", ".agent/worktrees/one/package-lock.json"])
        self.assertEqual(len(skipped), 2)

    def test_excluded_folder_is_the_folder_however_it_is_spelled(self):
        self.put("old/package-lock.json")
        other = tempfile.mkdtemp()
        os.symlink(os.path.join(self.root, "old"), os.path.join(other, "link"))
        for spelling in (os.path.join(other, "link"), os.path.join(self.root, "x", "..", "old") + "/"):
            os.makedirs(os.path.join(self.root, "x"), exist_ok=True)
            skipped = []
            self.assertEqual(lf.scan([self.root], 4, [], [spelling], skipped), [], spelling)
            self.assertEqual(len(skipped), 1, spelling)

    def test_exclusion_that_matches_nothing_hides_nothing(self):
        self.put("proj/package-lock.json")
        skipped = []
        items = lf.scan([self.root], 4, [], ["/nonexistent/old", os.path.join(self.root, "proj", "package-lock.json")], skipped)
        self.assertEqual(self.locations(items), ["proj/package-lock.json"])
        self.assertEqual(skipped, [])

    def test_without_exclusions_nothing_is_skipped(self):
        self.put("proj/package-lock.json")
        self.assertEqual(self.locations(lf.scan([self.root], 4, [])), ["proj/package-lock.json"])


if __name__ == "__main__":
    unittest.main()
