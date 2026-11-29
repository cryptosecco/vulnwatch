import json
import os
import tempfile
import unittest

from vulnwatch.config import ConfigError, HostConfig, load_config
from vulnwatch.setup import DEFAULTS

REPO_CONFIG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "config.example.json")


class HostConfigTest(unittest.TestCase):
    def _load(self, change):
        with open(REPO_CONFIG) as f:
            data = json.load(f)
        change(data)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "config.json")
            with open(p, "w") as f:
                json.dump(data, f)
            return load_config(p)

    def test_example_ships_with_quarantine_off(self):
        host = load_config(REPO_CONFIG).host
        self.assertTrue(host.enabled)
        self.assertIs(host.quarantine, False)
        self.assertIs(DEFAULTS["host"]["quarantine"], False)

    def test_config_written_before_this_feature_still_loads(self):
        cfg = self._load(lambda d: d.pop("host"))
        self.assertEqual(cfg.host, HostConfig())
        self.assertIs(cfg.host.quarantine, False)

    def test_partial_host_section_keeps_the_safe_defaults(self):
        cfg = self._load(lambda d: d.update(host={"enabled": False}))
        self.assertFalse(cfg.host.enabled)
        self.assertIs(cfg.host.quarantine, False)

    def test_paths_are_expanded(self):
        cfg = self._load(lambda d: d.update(host={"agent_paths": ["~/agents"], "bin_dirs": ["~/mybin"]}))
        home = os.path.expanduser("~")
        self.assertEqual(cfg.host.agent_paths, (home + "/agents",))
        self.assertEqual(cfg.host.bin_dirs, (home + "/mybin",))

    def test_wrong_types_are_rejected(self):
        for bad in ("on", {"quarantine": "yes"}, {"quarantine": 1}, {"enabled": None}, {"surprise": True},
                    {"agent_paths": "~/x"}, {"bin_dirs": [""]}, {"bin_dirs": [1]}, []):
            with self.assertRaises(ConfigError, msg=repr(bad)):
                self._load(lambda d, bad=bad: d.update(host=bad))


if __name__ == "__main__":
    unittest.main()
