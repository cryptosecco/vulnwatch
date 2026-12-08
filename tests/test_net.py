import http.client
import os
import socket
import ssl
import tempfile
import unittest
import urllib.error

from vulnwatch.net import _DOWNLOAD_DEADLINE, FakeTransport, Fetcher, FetchError, Response, UrllibTransport

A = "https://cve.now/a"
B = "https://f9gkulwameaj0boi.public.blob.vercel-storage.com/b"
HOSTS = ("cve.now", "f9gkulwameaj0boi.public.blob.vercel-storage.com")


def ok(body=b"ok"):
    return Response(200, {}, body)


def redirect(to, code=302):
    return Response(code, {"location": to}, b"")


class FetcherTest(unittest.TestCase):
    def make(self, routes, **kw):
        t = FakeTransport(routes)
        kw.setdefault("sleep", lambda s: None)
        return t, Fetcher(t, HOSTS, **kw)

    def test_rejects_http(self):
        t, f = self.make({})
        with self.assertRaises(FetchError):
            f.get("http://cve.now/x")
        self.assertEqual(f.request_log, [])
        self.assertEqual(t.opened, [])

    def test_rejects_unlisted_host(self):
        t, f = self.make({})
        with self.assertRaises(FetchError):
            f.get("https://evil.example/x")
        self.assertEqual(t.opened, [])

    def test_rejects_suffix_trick(self):
        t, f = self.make({})
        with self.assertRaises(FetchError):
            f.get("https://cve.now.evil.example/")
        self.assertEqual(t.opened, [])

    def test_rejects_userinfo_trick(self):
        t, f = self.make({})
        with self.assertRaises(FetchError):
            f.get("https://cve.now@evil.example/")
        self.assertEqual(t.opened, [])

    def test_follows_redirect_to_allowed(self):
        t, f = self.make({A: redirect(B), B: ok()})
        self.assertEqual(f.get(A), b"ok")
        self.assertEqual(f.request_log, [A, B])

    def test_rejects_redirect_to_unlisted(self):
        t, f = self.make({A: redirect("https://evil.example/x")})
        with self.assertRaises(FetchError):
            f.get(A)
        self.assertEqual(f.request_log, [A])

    def test_rejects_redirect_to_http(self):
        t, f = self.make({A: redirect("http://cve.now/x")})
        with self.assertRaises(FetchError):
            f.get(A)

    def test_redirect_limit(self):
        urls = ["https://cve.now/%d" % i for i in range(6)]
        routes = {urls[i]: redirect(urls[i + 1]) for i in range(5)}
        routes[urls[5]] = ok()
        t, f = self.make(routes)
        with self.assertRaises(FetchError):
            f.get(urls[0])

    def test_non_200_raises_with_status(self):
        t, f = self.make({A: Response(403, {}, b"")})
        with self.assertRaises(FetchError) as cm:
            f.get(A)
        self.assertEqual(cm.exception.status, 403)

    def test_missing_route_is_404(self):
        t, f = self.make({})
        with self.assertRaises(FetchError) as cm:
            f.get(A)
        self.assertEqual(cm.exception.status, 404)

    def test_transport_exception_propagates_as_fetch_error(self):
        t, f = self.make({A: FetchError("rete giù")})
        with self.assertRaises(FetchError):
            f.get(A)

    def test_size_limit(self):
        t, f = self.make({A: ok(b"x" * 11)})
        with self.assertRaises(FetchError):
            f.get(A, max_bytes=10)

    def test_get_json_invalid(self):
        t, f = self.make({A: ok(b"{")})
        with self.assertRaises(FetchError):
            f.get_json(A)

    def test_get_json_ok(self):
        t, f = self.make({A: ok(b'{"a": 1}')})
        self.assertEqual(f.get_json(A), {"a": 1})

    def test_user_agent_sent(self):
        t, f = self.make({A: ok()})
        f.get(A)
        self.assertEqual(t.opened_headers[0]["User-Agent"], "vulnwatch/0.1")

    def test_min_interval_same_host(self):
        slept = []
        t, f = self.make({A: ok(), A + "2": ok()}, sleep=slept.append, clock=lambda: 100.0)
        f.get(A)
        f.get(A + "2")
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 0.2)

    def test_host_interval_overrides_default(self):
        slept = []
        t, f = self.make({A: ok(), A + "2": ok(), B: ok()}, sleep=slept.append, clock=lambda: 100.0,
                         host_intervals={"cve.now": 2.0})
        f.get(A)
        f.get(A + "2")
        f.get(B)
        self.assertEqual(slept, [2.0])

    def test_download_writes_file_after_redirect(self):
        t, f = self.make({A: redirect(B), B: ok(b"zipdata")})
        dest = os.path.join(tempfile.mkdtemp(), "x.zip")
        n = f.download(A, dest, max_bytes=100)
        self.assertEqual(n, 7)
        with open(dest, "rb") as fh:
            self.assertEqual(fh.read(), b"zipdata")
        self.assertEqual(f.request_log, [A, B])

    def test_download_size_limit(self):
        t, f = self.make({A: ok(b"x" * 20)})
        dest = os.path.join(tempfile.mkdtemp(), "x.zip")
        with self.assertRaises(FetchError):
            f.download(A, dest, max_bytes=10)
        self.assertFalse(os.path.exists(dest))


def down(msg="timed out"):
    return FetchError(msg, transient=True)


class Time:
    """A clock that only the fetcher's own waits move."""

    def __init__(self):
        self.now, self.slept = 100.0, []

    def clock(self):
        return self.now

    def sleep(self, s):
        self.slept.append(s)
        self.now += s


class RetryTest(unittest.TestCase):
    def make(self, routes, **kw):
        self.time = Time()
        t = FakeTransport(routes)
        return t, Fetcher(t, HOSTS, sleep=self.time.sleep, clock=self.time.clock, min_interval=0.0, **kw)

    def test_a_timeout_is_tried_again(self):
        t, f = self.make({A: [down(), ok()]})
        self.assertEqual(f.get(A), b"ok")
        self.assertEqual(f.request_log, [A, A])
        self.assertEqual(self.time.slept, [2.0])

    def test_server_errors_and_rate_limits_are_tried_again(self):
        for status in (429, 500, 502, 503, 504, 520, 599):
            t, f = self.make({A: [Response(status, {}, b""), ok()]})
            self.assertEqual(f.get(A), b"ok", status)
            self.assertEqual(len(t.opened), 2, status)

    def test_other_statuses_are_not(self):
        for status in (400, 401, 403, 404, 410, 428, 430, 499, 600):
            t, f = self.make({A: [Response(status, {}, b""), ok()]})
            with self.assertRaises(FetchError) as cm:
                f.get(A)
            self.assertEqual((cm.exception.status, len(t.opened), self.time.slept), (status, 1, []))

    def test_what_will_not_pass_is_not_tried_again(self):
        t, f = self.make({A: [FetchError("no"), ok()], A + "big": [ok(b"x" * 11), ok()], A + "r": redirect("https://evil.example/x")})
        for url in (A, A + "big", A + "r", "https://evil.example/x", "http://cve.now/x"):
            n = len(t.opened)
            with self.assertRaises(FetchError):
                f.get(url, max_bytes=10)
            self.assertLessEqual(len(t.opened) - n, 1, url)
        self.assertEqual(self.time.slept, [])

    def test_it_gives_up_after_a_few_tries_each_after_a_longer_wait(self):
        t, f = self.make({A: Response(503, {}, b"")})
        with self.assertRaises(FetchError) as cm:
            f.get(A)
        self.assertEqual(cm.exception.status, 503)
        self.assertTrue(cm.exception.transient)
        self.assertEqual(f.request_log, [A] * 3)  # every try is in the log of the requests
        self.assertEqual(len(self.time.slept), 2)
        self.assertLess(self.time.slept[0], self.time.slept[1])
        self.assertIn("3", str(cm.exception))

    def test_the_number_of_tries_is_a_setting(self):
        t, f = self.make({A: Response(503, {}, b"")}, retries=0)
        with self.assertRaises(FetchError):
            f.get(A)
        self.assertEqual((len(t.opened), self.time.slept), (1, []))

    def test_invalid_json_is_asked_again(self):
        t, f = self.make({A: [ok(b'{"a": '), ok(b'{"a": 1}')]})
        self.assertEqual(f.get_json(A), {"a": 1})
        self.assertEqual(len(t.opened), 2)
        t, f = self.make({A: ok(b'{"a": ')})
        with self.assertRaises(FetchError):
            f.get_json(A)
        self.assertEqual(len(t.opened), 3)

    def test_a_download_is_tried_again(self):
        t, f = self.make({A: [down(), down(), ok(b"zipdata")]})
        dest = os.path.join(tempfile.mkdtemp(), "x.zip")
        self.assertEqual(f.download(A, dest, max_bytes=100), 7)
        self.assertEqual(len(t.opened), 3)

    def test_the_interval_of_the_host_still_holds(self):
        # The wait before a new try is never shorter than what the host is owed, and the tries after it keep the pace.
        t, f = self.make({A: [down(), down(), ok()], B: [down(), ok()]}, host_intervals={"cve.now": 5.0})
        f.get(A)
        self.assertEqual(self.time.slept, [2.0, 3.0, 8.0])
        self.time.slept.clear()
        f.get(B)
        self.assertEqual(self.time.slept, [2.0])

    def test_the_wait_the_server_asks_for_within_reason(self):
        for asked, waited in (("7", 7.0), ("1", 2.0), ("86400", 60.0), ("soon", 2.0), ("-5", 2.0), ("nan", 2.0)):
            t, f = self.make({A: [Response(429, {"retry-after": asked}, b""), ok()]})
            f.get(A)
            self.assertEqual(self.time.slept, [waited], asked)

    def test_a_host_that_is_down_is_not_asked_three_times_for_everything(self):
        urls = [A + str(n) for n in range(10)]
        t, f = self.make(dict({u: down() for u in urls}, **{B: [down(), ok()]}), retry_budget=4)
        for u in urls:
            with self.assertRaises(FetchError):
                f.get(u)
        self.assertEqual(len(t.opened), 10 + 4)
        self.assertEqual(f.get(B), b"ok")  # each host has its own

    def test_real_failures_of_the_network_are_the_passing_kind(self):
        class Resp:
            headers = {}
            status = 200

            def __init__(self, error):
                self.error = error

            def read(self, n):
                raise self.error

            def close(self):
                pass

        class Opener:
            def __init__(self, answer):
                self.answer = answer

            def open(self, req, timeout):
                if isinstance(self.answer, Exception):
                    raise self.answer
                return self.answer

        cut = http.client.IncompleteRead(b"half", 100)
        cases = [(socket.timeout("timed out"), True), (urllib.error.URLError(socket.timeout("handshake timed out")), True),
                 (ConnectionResetError("reset"), True), (Resp(cut), True), (Resp(socket.timeout("read timed out")), True),
                 (urllib.error.URLError(ssl.SSLCertVerificationError("bad certificate")), False), (ValueError("bad url"), False)]
        for answer, passing in cases:
            tr = UrllibTransport()
            tr._opener = Opener(answer)
            dest = os.path.join(tempfile.mkdtemp(), "x")
            for call in (lambda: tr.open(A, {}, 5, 100), lambda: tr.download(A, {}, 5, 100, dest)):
                with self.assertRaises(FetchError) as cm:
                    call()
                self.assertEqual(cm.exception.transient, passing, repr(answer))
            self.assertFalse(os.path.exists(dest))


class Trickle:
    """An answer that never ends, a byte at a time, each after `step` seconds of a clock of its own."""
    headers, status = {}, 200

    def __init__(self, step, cut_after=None):
        self.now, self.step, self.cut_after, self.opened = 0.0, step, cut_after, 0

    def open(self, req, timeout):
        self.opened += 1
        self.began = self.now
        return self

    def read(self, n):
        self.now += self.step
        if self.cut_after is not None and self.now - self.began > self.cut_after:
            raise ConnectionResetError("reset")
        return b"x"

    def close(self):
        pass

    def clock(self):
        return self.now

    def sleep(self, s):
        self.now += s


class TimeSpentTest(unittest.TestCase):
    """New tries must not multiply the time a slow host can take: no real second passes here."""

    def make(self, server, **kw):
        tr = UrllibTransport(clock=server.clock)
        tr._opener = server
        self.dest = os.path.join(tempfile.mkdtemp(), "x")
        return Fetcher(tr, HOSTS, sleep=server.sleep, clock=server.clock, min_interval=0.0, **kw)

    def test_a_download_past_its_time_is_not_started_again(self):
        server = Trickle(60.0)
        f = self.make(server)
        with self.assertRaises(FetchError) as cm:
            f.download(A, self.dest, 10 ** 9)
        self.assertFalse(cm.exception.transient)
        self.assertEqual(server.opened, 1)
        self.assertEqual(f.request_log, [A])
        self.assertLessEqual(server.now, _DOWNLOAD_DEADLINE + 2 * 60.0)  # one time limit, not three
        self.assertFalse(os.path.exists(self.dest))

    def test_an_answer_past_its_time_is_not_asked_again(self):
        for call in (lambda f: f.get(A), lambda f: f.get_json(A)):
            server = Trickle(10.0)
            f = self.make(server)
            with self.assertRaises(FetchError) as cm:
                call(f)
            self.assertFalse(cm.exception.transient)
            self.assertEqual(server.opened, 1)
            self.assertLessEqual(server.now, 120.0 + 2 * 10.0)

    def test_ten_answers_past_their_time_are_ten_requests(self):
        server = Trickle(10.0)
        f = self.make(server)
        for n in range(10):
            with self.assertRaises(FetchError):
                f.get(A + str(n))
        self.assertEqual(server.opened, 10)

    def test_tries_cut_short_of_their_time_have_a_time_of_their_own(self):
        """Cut a little before the time limit, every time: a passing failure, but the host has used up its extra time."""
        server = Trickle(60.0, cut_after=_DOWNLOAD_DEADLINE - 300.0)
        f = self.make(server)
        with self.assertRaises(FetchError) as cm:
            f.download(A, self.dest, 10 ** 9)
        self.assertTrue(cm.exception.transient)
        self.assertEqual(server.opened, 1)
        with self.assertRaises(FetchError):
            f.download(A + "2", self.dest, 10 ** 9)
        self.assertEqual(server.opened, 2)  # ... and for the rest of the run each request to it is made once

    def test_the_time_of_a_host_is_counted_over_all_its_requests(self):
        server = Trickle(1.0, cut_after=100.0)  # every try fails after 100 seconds
        f = self.make(server, retry_seconds=450.0)
        for n in range(4):
            with self.assertRaises(FetchError):
                f.get(A + str(n))
        # 101 + 2 + 101 + 8 + 101 for the first, then 101 + 2 + 101: over 450, and no more than one try for each after that
        self.assertEqual(server.opened, 3 + 2 + 1 + 1)
        before = server.opened
        with self.assertRaises(FetchError):
            f.get(B)
        self.assertEqual(server.opened - before, 3)  # another host has its own

    def test_quick_failures_are_tried_again_as_before(self):
        server = Trickle(1.0, cut_after=0.0)
        f = self.make(server)
        with self.assertRaises(FetchError):
            f.get(A)
        self.assertEqual(server.opened, 3)


class DeadlineTest(unittest.TestCase):
    def test_trickle_hits_deadline(self):
        from vulnwatch.net import read_limited

        class Slow:
            def read(self, n):
                return b"x"
        t = [0.0]

        def clock():
            t[0] += 10
            return t[0]
        with self.assertRaises(FetchError) as cm:
            read_limited(Slow(), 10 ** 6, 30.0, clock)
        self.assertFalse(cm.exception.transient)  # the time is up: asking again would spend it again

    def test_reads_until_eof_and_caps_size(self):
        from vulnwatch.net import read_limited

        class R:
            def __init__(self, parts):
                self.parts = list(parts)

            def read(self, n):
                return self.parts.pop(0) if self.parts else b""
        self.assertEqual(read_limited(R([b"ab", b"c"]), 100, 1e9, lambda: 0.0), b"abc")
        with self.assertRaises(FetchError):
            read_limited(R([b"x" * 11]), 10, 1e9, lambda: 0.0)


if __name__ == "__main__":
    unittest.main()
