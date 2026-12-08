"""The only way vulnwatch talks to the network: HTTPS, exact host allowlist, checked redirects, size caps.

A request that fails for a passing reason (a timeout, a connection cut, an answer cut short or not JSON, a 429, a 5xx)
is made again a few times, each after a longer wait and never sooner than the pace of its host allows. What is still
failing after that fails as it always did: the caller sees one error, and the source stays incomplete for the day.

New tries never multiply the time a slow host can take: an answer or a download that ran into its own time limit is not
asked for again, and the failed tries and the waits of one host have a number and a time they cannot go over."""
import http.client
import json
import math
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Union
from urllib.parse import urljoin, urlsplit

from .i18n import t

CAFILE = "/etc/ssl/cert.pem"
_REDIRECTS = {301, 302, 303, 307, 308}
_MAX_HOPS = 3
_CHUNK = 1 << 20
_DOWNLOAD_DEADLINE = 1800.0
_BACKOFF = 4.0     # each wait before a new try is this many times the one before
_MAX_WAIT = 60.0   # however long the server asks to wait


class FetchError(Exception):
    """`transient`: the same request may well succeed in a moment. `retry_after`: seconds the server asked to wait."""

    def __init__(self, msg: str, status: Optional[int] = None, transient: bool = False, retry_after: Optional[float] = None):
        super().__init__(msg)
        self.status = status
        self.transient = transient
        self.retry_after = retry_after


def _passing(e: BaseException) -> bool:
    """A failure of the network that says nothing about the next try. A certificate that does not verify is not one."""
    reason = getattr(e, "reason", None)
    return not isinstance(e, ssl.SSLCertVerificationError) and not isinstance(reason, ssl.SSLCertVerificationError)


@dataclass
class Response:
    status: int
    headers: Dict[str, str]
    body: bytes


def read_limited(resp, max_bytes: int, deadline: float, clock: Callable[[], float] = time.monotonic) -> bytes:
    """Read a body with a size cap AND a wall-clock deadline (a server trickling bytes cannot stall the job)."""
    parts, total = [], 0
    while True:
        if clock() > deadline:
            # Not a passing failure: a new try would spend the whole time again on a server that trickles.
            raise FetchError(t("maximum read time exceeded", "tempo massimo di lettura superato"))
        chunk = resp.read(min(_CHUNK, max_bytes + 1 - total))
        if not chunk:
            return b"".join(parts)
        total += len(chunk)
        if total > max_bytes:
            raise FetchError(t("response over the limit of %d bytes", "risposta oltre il limite di %d byte") % max_bytes)
        parts.append(chunk)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibTransport:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        ctx = ssl.create_default_context(cafile=CAFILE)
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)

    def _open(self, url, headers, timeout):
        req = urllib.request.Request(url, headers=headers)
        try:
            resp = self._opener.open(req, timeout=timeout)
            status = resp.status
        except urllib.error.HTTPError as e:
            resp, status = e, e.code
        except (urllib.error.URLError, OSError) as e:
            raise FetchError(t("network error: %s", "errore di rete: %s") % e, transient=_passing(e)) from e
        except (http.client.HTTPException, ValueError) as e:
            raise FetchError(t("network error: %s", "errore di rete: %s") % e, transient=isinstance(e, http.client.HTTPException)) from e
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return resp, status, hdrs

    @staticmethod
    def _too_big(hdrs, max_bytes):
        cl = hdrs.get("content-length")
        return cl is not None and cl.isdigit() and int(cl) > max_bytes

    def open(self, url, headers, timeout, max_bytes) -> Response:
        resp, status, hdrs = self._open(url, headers, timeout)
        try:
            if status != 200:
                return Response(status, hdrs, b"")
            if self._too_big(hdrs, max_bytes):
                raise FetchError(t("response over the limit of %d bytes", "risposta oltre il limite di %d byte") % max_bytes)
            body = read_limited(resp, max_bytes, self._clock() + max(4 * timeout, 120.0), self._clock)
            return Response(status, hdrs, body)
        except (OSError, http.client.HTTPException) as e:  # IncompleteRead: the answer was cut short
            raise FetchError(t("read error: %s", "errore di lettura: %s") % e, transient=True) from e
        finally:
            resp.close()

    def download(self, url, headers, timeout, max_bytes, dest_path) -> Response:
        resp, status, hdrs = self._open(url, headers, timeout)
        try:
            if status != 200:
                return Response(status, hdrs, b"")
            if self._too_big(hdrs, max_bytes):
                raise FetchError(t("download over the limit of %d bytes", "download oltre il limite di %d byte") % max_bytes)
            total = 0
            deadline = self._clock() + _DOWNLOAD_DEADLINE
            try:
                with open(dest_path, "wb") as out:
                    while True:
                        if self._clock() > deadline:  # as in read_limited: not a passing failure
                            raise FetchError(t("maximum download time exceeded", "tempo massimo di download superato"))
                        chunk = resp.read(_CHUNK)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise FetchError(t("download over the limit of %d bytes",
                                               "download oltre il limite di %d byte") % max_bytes)
                        out.write(chunk)
            except (FetchError, OSError, http.client.HTTPException):
                if os.path.exists(dest_path):
                    os.remove(dest_path)
                raise
            return Response(status, hdrs, b"")
        except (OSError, http.client.HTTPException) as e:
            raise FetchError(t("download error: %s", "errore di download: %s") % e, transient=True) from e
        finally:
            resp.close()


class FakeTransport:
    """Test double: routes map URL -> Response or Exception, or a list of them: one for each request, then the last one
    again. Unknown URL -> 404."""

    def __init__(self, routes: Dict[str, Union[Response, Exception]]):
        self.routes = dict(routes)
        self.opened: List[str] = []
        self.opened_headers: List[Dict[str, str]] = []

    def _route(self, url, headers):
        self.opened.append(url)
        self.opened_headers.append(dict(headers))
        r = self.routes.get(url)
        if isinstance(r, list):
            r = r.pop(0) if len(r) > 1 else r[0]
        if r is None:
            return Response(404, {}, b"")
        if isinstance(r, Exception):
            raise r
        return r

    def open(self, url, headers, timeout, max_bytes) -> Response:
        r = self._route(url, headers)
        if r.status == 200 and len(r.body) > max_bytes:
            raise FetchError(t("response over the limit of %d bytes", "risposta oltre il limite di %d byte") % max_bytes)
        return r

    def download(self, url, headers, timeout, max_bytes, dest_path) -> Response:
        r = self._route(url, headers)
        if r.status != 200:
            return Response(r.status, r.headers, b"")
        if len(r.body) > max_bytes:
            raise FetchError(t("download over the limit of %d bytes", "download oltre il limite di %d byte") % max_bytes)
        with open(dest_path, "wb") as out:
            out.write(r.body)
        return Response(200, r.headers, b"")


@dataclass
class Fetcher:
    transport: Any
    allowed_hosts: Iterable[str]
    user_agent: str = "vulnwatch/0.1"
    timeout: float = 30.0
    max_bytes: int = 50_000_000
    min_interval: float = 0.2
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    request_log: List[str] = field(default_factory=list)
    host_intervals: Optional[Dict[str, float]] = None
    retries: int = 2            # more tries of a request that failed for a passing reason
    retry_wait: float = 2.0     # seconds before the first of them
    retry_budget: int = 12      # of them for one host, while this fetcher lives: a host that is down is not asked
    #                             three times for each of a thousand entries
    retry_seconds: float = 600.0  # of failed tries and of waits for one host, after which it gets no more of them: a
    #                             host that fails slowly cannot have three times the time of each request

    def __post_init__(self):
        self.allowed_hosts = frozenset(h.lower() for h in self.allowed_hosts)
        self.host_intervals = {h.lower(): float(s) for h, s in (self.host_intervals or {}).items()}
        self._last: Dict[str, float] = {}
        self._retried: Dict[str, int] = {}
        self._spent: Dict[str, float] = {}

    def _validate(self, url: str) -> str:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as e:
            raise FetchError(t("invalid URL: %s", "URL non valido: %s") % e) from e
        if parts.scheme != "https":
            raise FetchError(t("only https is allowed", "solo https è consentito"))
        if parts.username is not None or parts.password is not None:
            raise FetchError(t("credentials in the URL are not allowed", "credenziali nell'URL non consentite"))
        if port not in (None, 443):
            raise FetchError(t("port not allowed", "porta non consentita"))
        host = (parts.hostname or "").lower()
        if host not in self.allowed_hosts:
            raise FetchError(t("host not allowed: %s", "host non consentito: %s") % host)
        return host

    def _pace(self, host: str) -> None:
        last = self._last.get(host)
        now = self.clock()
        interval = self.host_intervals.get(host, self.min_interval)
        if last is not None and now - last < interval:
            self.sleep(interval - (now - last))
        self._last[host] = self.clock()

    def _request(self, url, max_bytes, headers, dest=None) -> Response:
        hops = 0
        while True:
            host = self._validate(url)
            self._pace(host)
            self.request_log.append(url)
            h = {"User-Agent": self.user_agent}
            h.update(headers or {})
            if dest is None:
                resp = self.transport.open(url, h, self.timeout, max_bytes)
            else:
                resp = self.transport.download(url, h, self.timeout, max_bytes, dest)
            if resp.status in _REDIRECTS:
                loc = resp.headers.get("location")
                if not loc:
                    raise FetchError(t("redirect without a destination", "redirect senza destinazione"), resp.status)
                hops += 1
                if hops > _MAX_HOPS:
                    raise FetchError(t("too many redirects", "troppi redirect"), resp.status)
                url = urljoin(url, loc)
                continue
            if resp.status != 200:
                raise FetchError(t("HTTP status %d", "stato HTTP %d") % resp.status, resp.status, resp.status == 429 or 500 <= resp.status <= 599,
                                 _seconds(resp.headers.get("retry-after")))
            return resp

    def _retrying(self, url: str, once: Callable[[], Any]) -> Any:
        """`once`, and again while it fails for a passing reason, as many times as allowed. Every try is a request like
        any other: validated, paced with its host and written in the log."""
        tries = 0
        while True:
            began = self.clock()
            try:
                return once()
            except FetchError as e:
                host = (urlsplit(url).hostname or "").lower() if e.transient else ""
                if e.transient:
                    self._spent[host] = self._spent.get(host, 0.0) + max(0.0, self.clock() - began)
                if not e.transient or tries >= self.retries or self._retried.get(host, 0) >= self.retry_budget \
                        or self._spent[host] >= self.retry_seconds:
                    if tries:
                        e.args = (t("%s (%d tries)", "%s (%d tentativi)") % (e, tries + 1),)
                    raise
                self._retried[host] = self._retried.get(host, 0) + 1
                wait = self.retry_wait * _BACKOFF ** tries
                wait = min(max(wait, e.retry_after or 0.0), max(wait, _MAX_WAIT))
                tries += 1
                self._spent[host] += wait
                self.sleep(wait)

    def get(self, url: str, max_bytes: Optional[int] = None, headers: Optional[Dict[str, str]] = None) -> bytes:
        return self._retrying(url, lambda: self._request(url, max_bytes or self.max_bytes, headers).body)

    def get_json(self, url: str, max_bytes: Optional[int] = None, headers: Optional[Dict[str, str]] = None) -> Any:
        def once() -> Any:
            body = self._request(url, max_bytes or self.max_bytes, headers).body
            try:
                return json.loads(body)
            except ValueError as e:  # more often an answer cut short than a source that writes it wrong
                raise FetchError(t("invalid JSON from %s", "JSON non valido da %s") % url, transient=True) from e
        return self._retrying(url, once)

    def download(self, url: str, dest_path: str, max_bytes: int) -> int:
        self._retrying(url, lambda: self._request(url, max_bytes, None, dest=dest_path))
        return os.path.getsize(dest_path)


def _seconds(value: Optional[str]) -> Optional[float]:
    """Retry-After as a number of seconds; a date, or anything else, is not followed."""
    try:
        n = float(value) if value is not None else -1.0
    except ValueError:
        return None
    return n if math.isfinite(n) and n >= 0 else None
