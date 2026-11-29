import os
import shutil
import unittest

from tests.test_install import install, make_repo


class PurgeTest(unittest.TestCase):
    def setUp(self):
        self.tmp, self.repo = make_repo()
        self.root = os.path.join(self.tmp, "root")
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.root)
        self.state = os.path.join(self.home, "Library", "Application Support", "vulnwatch")
        self.item = os.path.join(self.state, "quarantine", "2026-11-03", "0" * 12, "item")
        os.makedirs(os.path.dirname(self.item))
        self.dest = os.path.join(self.root, "usr", "local", "libexec", "vulnwatch")
        self.assertEqual(install(self.repo, self.root, self.home).returncode, 0)

    def tearDown(self):
        if os.path.lexists(self.item):
            os.chmod(self.item, 0o700)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def purge(self):
        return install(self.repo, self.root, self.home, "--uninstall", "--purge")

    def refused(self):
        r = self.purge()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("vulnwatch restore", r.stderr)
        self.assertTrue(os.path.lexists(self.item))
        self.assertTrue(os.path.isfile(os.path.join(self.dest, "vulnwatch.py")))  # still there to restore with

    def test_purge_refuses_to_delete_a_quarantined_file(self):
        with open(self.item, "w") as f:
            f.write("x")
        os.chmod(self.item, 0)
        self.refused()

    def test_purge_refuses_to_delete_a_quarantined_folder(self):
        os.makedirs(os.path.join(self.item, "lib"))
        os.chmod(self.item, 0)
        self.refused()

    def test_purge_with_an_empty_quarantine(self):
        self.assertEqual(self.purge().returncode, 0)
        self.assertFalse(os.path.exists(self.state))

    def test_uninstall_without_purge_keeps_the_quarantine(self):
        os.makedirs(self.item)
        r = install(self.repo, self.root, self.home, "--uninstall")
        self.assertEqual(r.returncode, 0)
        self.assertIn("still in quarantine", r.stderr)
        self.assertTrue(os.path.isdir(self.item))

    def test_uninstall_with_an_empty_quarantine_says_nothing(self):
        self.assertNotIn("quarantine", install(self.repo, self.root, self.home, "--uninstall").stderr)


if __name__ == "__main__":
    unittest.main()
