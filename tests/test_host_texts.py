"""Every code the checks can produce has a text in both languages."""
import os
import re
import unittest

from vulnwatch.host import patterns, texts

HOST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vulnwatch", "host")


def source():
    out = ""
    for n in sorted(os.listdir(HOST)):
        if n.endswith(".py") and n != "texts.py":
            with open(os.path.join(HOST, n), encoding="utf-8") as f:
                out += f.read()
    return out


class TextsTest(unittest.TestCase):
    def setUp(self):
        self.src = source()

    def codes(self, rx):
        found = set(re.findall(rx, self.src))
        self.assertTrue(found, rx)
        return found

    def test_kinds(self):
        self.assertEqual(self.codes(r'HostEntry\(\s*CHECK, "(\w+)"') - set(texts.KINDS), set())
        self.assertEqual(self.codes(r'self\.entry\("(\w+)"') - set(texts.KINDS), set())

    def test_reasons(self):
        known = set(texts.REASONS)
        self.assertEqual((set(patterns._PATTERNS) | {"hidden_unicode"}) - known, set())
        self.assertEqual(self.codes(r'"((?:ext|git|mcp|sign)_[a-z_]+)"') - known
                         - {"git_hook", "git_hooks", "git_config", "mcp_servers"}, set())
        self.assertEqual({"place_" + p for p in ("temp", "downloads", "shared", "hidden")} - known, set())
        self.assertEqual(self.codes(r'[(\[,]\s*\("(\w+)", "(?:info|low|medium|high)"\)') - known, set())
        self.assertEqual({"hash_new", "hash_malware", "hash_windows", "hash_indicator", "list_changed"} - known, set())

    def test_not_examined(self):
        what = self.codes(r'unseen(?:\.append)?\(\(?"(\w+)"') | self.codes(r'blind\(r, "(\w+)"')
        self.assertEqual({w for w in what if not (w in texts.WHAT or w in texts.KINDS)}, set())
        why = self.codes(r'ReadError\("(\w+)"') | self.codes(r'unseen\.append\(\("\w+", [^()]*, "(\w+)"\)\)')
        self.assertEqual(why - set(texts.WHY), set())

    def test_problems(self):
        self.assertEqual((self.codes(r'Refused\("(\w+)"') | self.codes(r'problems\.append\("(\w+)"\)')) - set(texts.PROBLEMS), set())

    def test_checks(self):
        self.assertEqual(self.codes(r'(?m)^CHECK = "(\w+)"') - set(texts.CHECKS), set())

    def test_both_languages(self):
        for table in (texts.KINDS, texts.REASONS, texts.WHAT, texts.WHY, texts.PROBLEMS, texts.SEVERITY, texts.CHECKS, texts.DEFENSE_STATE):
            for code, (en, it) in table.items():
                self.assertTrue(en and it, code)
                self.assertNotIn("%", en + it, code)

    def test_unknown_code_is_shown_as_it_is(self):
        self.assertEqual(texts.text(texts.WHY, "new_code"), "new_code")


if __name__ == "__main__":
    unittest.main()
