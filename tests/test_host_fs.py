import os
import tempfile
import unittest
from unittest import mock

from vulnwatch.host.fs import Guard, ReadError, read_bytes, resolve, sha256_file, walk
from vulnwatch.host.redact import fingerprint_text, is_secret_name, redact, redact_argv, safe_url


class FsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = os.path.realpath(self._tmp.name)
        self.guard = Guard(self.home, (os.path.join(self.home, "Private"),))

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, data=b"x"):
        p = os.path.join(self.home, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def reason(self, fn, *a, **k):
        with self.assertRaises(ReadError) as cm:
            fn(*a, **k)
        return cm.exception.reason

    def test_reads_a_regular_file(self):
        self.assertEqual(read_bytes(self.write("a.txt", b"hello"), 100), b"hello")

    def test_refuses_symlinks_fifos_directories_and_big_files(self):
        real = self.write("a.txt", b"hello")
        link = os.path.join(self.home, "link")
        os.symlink(real, link)
        fifo = os.path.join(self.home, "fifo")
        os.mkfifo(fifo)
        self.assertEqual(self.reason(read_bytes, link, 100), "symlink")
        self.assertEqual(self.reason(read_bytes, fifo, 100), "not_regular")
        self.assertEqual(self.reason(read_bytes, self.home, 100), "not_regular")
        self.assertEqual(self.reason(read_bytes, real, 3), "too_big")
        self.assertEqual(self.reason(read_bytes, real + "x", 3), "missing")

    def test_unreadable_is_reported_as_denied(self):
        p = self.write("a.txt")
        os.chmod(p, 0)
        self.assertEqual(self.reason(read_bytes, p, 100), "denied")

    def test_secret_files_are_never_opened(self):
        for name in (".env", ".env.local", "id_ed25519", "auth.json", ".netrc", "server.pem", "private_tokens.txt",
                     ".credentials.json", "credentials", "my.keychain-db", ".npmrc"):
            p = self.write("s/" + name, b"TOPSECRET")
            self.assertTrue(is_secret_name(p), name)
            self.assertEqual(self.reason(read_bytes, p, 100), "secret", name)
            self.assertEqual(self.reason(sha256_file, p, 100), "secret", name)
        for name in ("id_ed25519.pub", "README.md", "settings.json", "environment.ts", "tokenizer.py"):
            self.assertFalse(is_secret_name(name), name)

    def test_a_folder_that_cannot_be_searched_is_not_empty(self):
        p = self.write("locked/a.txt")
        os.chmod(os.path.dirname(p), 0)
        try:
            self.assertEqual(self.reason(resolve, p, self.guard), "denied")
        finally:
            os.chmod(os.path.dirname(p), 0o700)
        self.assertEqual(self.reason(resolve, p + "-no", self.guard), "missing")
        for impossible in ("/x\0y", "/" + "a/" * 5000):
            self.assertEqual(self.reason(resolve, impossible, self.guard), "missing")

    def test_links_are_not_walked(self):
        self.write("w/a/x")
        os.symlink("..", os.path.join(self.home, "w/a/up"))
        os.symlink(os.path.join(self.home, "w"), os.path.join(self.home, "w/b"))
        got = [p for what, p in walk(os.path.join(self.home, "w"), self.guard, 50, 1000) if what == "file"]
        self.assertEqual(sorted(os.path.basename(p) for p in got), ["b", "up", "x"])  # links are files here: seen, not entered

    def test_cloud_files_are_not_downloaded(self):
        p = self.write("a.txt")
        with mock.patch("vulnwatch.host.fs._flags", lambda info: 0x40000000):
            self.assertEqual(self.reason(read_bytes, p, 100), "cloud")

    def test_a_program_cannot_hide_behind_the_name_of_a_credential(self):
        p = self.write("bin/my-token", b"#!/bin/sh\n")
        self.assertEqual(self.reason(sha256_file, p, 100), "secret")
        os.chmod(p, 0o755)
        self.assertEqual(len(sha256_file(p, 100)), 64)  # hashed like any program, its text still not read
        self.assertEqual(self.reason(read_bytes, p, 100), "secret")

    def test_resolve_follows_links_but_never_into_protected_folders(self):
        target = self.write("Private/CLAUDE.md")
        ok = self.write("dot/CLAUDE.md")
        a, b = os.path.join(self.home, "a.md"), os.path.join(self.home, "b.md")
        os.symlink(target, a)
        os.symlink(ok, b)
        self.assertEqual(self.reason(resolve, a, self.guard), "protected")
        self.assertEqual(resolve(b, self.guard), ok)

    def test_builtin_folders_that_make_macos_ask_for_permission(self):
        for rel in ("Documents/x", "Desktop", "Downloads/a.dmg", "Library/Mobile Documents/x", "Library/Containers/c",
                    "Library/Mail/V10", "Library/Messages/chat.db", "Pictures/p"):
            self.assertTrue(self.guard.blocked(os.path.join(self.home, rel)), rel)
        self.assertTrue(self.guard.blocked("/Volumes/Disk/x"))
        self.assertFalse(self.guard.blocked(os.path.join(self.home, "Library/LaunchAgents/a.plist")))
        self.assertFalse(self.guard.blocked(os.path.join(self.home, "DocumentsX")))


SECRET = "sk-live-0123456789abcdefghijKLMNOP"


class RedactTest(unittest.TestCase):
    def test_assigned_secrets_and_known_tokens_are_removed(self):
        for text in ("export OPENAI_API_KEY=%s" % SECRET, "password: %s" % SECRET, "Authorization: Bearer %s" % SECRET,
                     "curl -H 'x-api-key: %s'" % SECRET, "https://u:%s@host/path" % SECRET, "--token %s" % SECRET,
                     "ghp_0123456789abcdefghijABCDEFGHIJ012345 " + SECRET):
            self.assertNotIn(SECRET, redact(text), text)

    def test_argv_drops_values_after_secret_flags(self):
        out = redact_argv(["npx", "-y", "srv", "--api-key", SECRET, "--token=" + SECRET, "https://h/x?key=" + SECRET])
        self.assertNotIn(SECRET, " ".join(out))
        self.assertEqual(out[:3], ["npx", "-y", "srv"])

    def test_url_keeps_only_scheme_and_host(self):
        self.assertEqual(safe_url("https://user:%s@api.example.com:8443/p?token=%s#f" % (SECRET, SECRET)),
                         "https://api.example.com:8443")
        self.assertEqual(safe_url("not a url"), "")

    def test_fingerprint_changes_with_content_but_not_with_the_secret(self):
        a = fingerprint_text("alias x=y\nexport API_TOKEN=aaaaaaaaaaaaaaaa\n")
        b = fingerprint_text("alias x=y\nexport API_TOKEN=bbbbbbbbbbbbbbbb\n")
        c = fingerprint_text("alias x=z\nexport API_TOKEN=aaaaaaaaaaaaaaaa\n")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)


if __name__ == "__main__":
    unittest.main()
