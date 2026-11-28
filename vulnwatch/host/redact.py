"""Secrets are counted by path and permissions: their content is never read, reported or stored."""
import hashlib
import os
import re
from typing import List, Sequence
from urllib.parse import urlsplit

_WORD = r"(?:key|token|secret|passw(?:or)?d|passphrase|pwd|credential|auth)"
_SECRET_NAMES = re.compile(
    r"^(?:\.env(?:\..*)?|\.envrc|id_[a-z0-9_-]+|identity|\.?auth\.json|\.?credentials?(?:\.(?:json|txt|ya?ml|toml|ini|csv|env|xml|db))?|"
    r"\.git-credentials|client_secret.*\.json|.*service[-_]?account.*\.json|"
    r"\.netrc|_netrc|\.npmrc|\.pypirc|\.pgpass|\.vault-token|"
    r"(?:.*[._-])?(?:tokens?|secrets?|credentials?|passwords?)(?:\.(?:txt|json|ya?ml|toml|ini|env|csv))?|"
    r".*\.(?:pem|key|p8|p12|pfx|jks|keystore|kdbx|keychain|keychain-db|ppk))$", re.IGNORECASE)
_SECRET_PATHS = ("/.docker/config.json", "/.kube/config", "/gh/hosts.yml", "/.aws/credentials",
                 "/application_default_credentials.json")
_GONE = "[redacted]"
_RULES = (
    # Every repetition is bounded: hostile files must not make this slow.
    (re.compile(r"(://)[^/\s:@]{1,200}:[^/\s@]{1,500}@"), r"\1" + _GONE + "@"),
    (re.compile(r"([?&][^=&?\s\"']{1,100}=)[^&\s\"']+"), r"\1" + _GONE),
    (re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?)(?:(?:bearer|basic|token)\s+)?[^\s\"']+"), r"\1" + _GONE),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9+/=._~-]{8,}"), r"\1 " + _GONE),
    (re.compile(r"(?i)(?<![\w.-])([\w.-]{0,80}?%s[\w.-]{0,80}[\"']?[ \t]{0,20}[:=][ \t]{0,20}[\"']?)[^\s\"']+" % _WORD), r"\1" + _GONE),
    (re.compile(r"(?i)(?<![\w-])(--?[\w-]{0,60}?(?:%s|pass)[\w-]{0,60}[= ][ ]{0,20}[\"']?)[^\s\"']+" % _WORD), r"\1" + _GONE),
    (re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}|\b(?:gh[pousr]|github_pat|glpat|xox[abeprs]|npm|hf|shpat)[-_][A-Za-z0-9_-]{16,}"
                r"|\bAKIA[0-9A-Z]{12,}|\bAIza[0-9A-Za-z_-]{20,}"
                r"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_.-]{1,8000}"), _GONE),
)
# Variables that make programs load code or send their traffic elsewhere.
LOADER_VARS = re.compile(
    r"^(?:[A-Z][A-Z0-9_]*_(?:BASE_URL|API_BASE|API_URL|ENDPOINT)|(?:HTTPS?|ALL)_PROXY|NODE_OPTIONS|NODE_TLS_REJECT_UNAUTHORIZED|"
    r"NODE_EXTRA_CA_CERTS|DYLD_\w+|LD_PRELOAD|BASH_ENV|ENV|GIT_SSH_COMMAND|PYTHONSTARTUP|PERL5OPT|RUBYOPT)$")
_FLAG = re.compile(r"(?i)^--?[\w-]*(?:%s|pass)[\w-]*$" % _WORD)


def is_secret_name(path: str) -> bool:
    """True for files that usually hold credentials: their content is off limits, whatever is inside."""
    if _SECRET_NAMES.match(os.path.basename(path)):
        return not path.endswith(".pub")
    return path.lower().endswith(_SECRET_PATHS)


def redact(text: str) -> str:
    for rx, rep in _RULES:
        text = rx.sub(rep, text)
    return text


def redact_argv(argv: Sequence[str]) -> List[str]:
    out, hide = [], False
    for a in argv:
        if hide:
            out.append(_GONE)
            hide = False
            continue
        out.append(redact(a))
        hide = bool(_FLAG.match(a))
    return out


def safe_url(url: str) -> str:
    """Scheme, host and port only: the rest of a URL (user, path, query) may carry secrets."""
    try:
        p = urlsplit(url)
        if p.scheme not in ("http", "https", "ws", "wss") or not p.hostname:
            return ""
        return "%s://%s%s" % (p.scheme, p.hostname, ":%d" % p.port if p.port else "")
    except ValueError:
        return ""


def digest(*parts: object) -> str:
    return hashlib.sha256("\0".join(str(p) for p in parts).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def fingerprint_text(text: str) -> str:
    """Identity of a text file with the secrets taken out first, so no stored value depends on them."""
    return digest(redact(text))
