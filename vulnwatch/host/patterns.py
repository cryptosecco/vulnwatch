"""Suspicious patterns in text that runs ("exec"), may run ("script") or is read by an agent ("prompt").

Only the pattern code and the line number leave this module: matched text never reaches a report, a log or the state.
Security documents quote these patterns, so in prompts and scripts a quotation is recorded as "info", not as an alarm.
"""
import bisect
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Tuple

from .model import SEVERITIES
from .redact import digest, redact

_SH = r"(?:/(?:usr/)?(?:local/)?bin/|/usr/bin/env[ \t]+)?(?:ba|z|da|k|fi)?sh\b(?![\w_.-]*[\w_])"
_INTERP = r"(?:%s|(?:/usr/bin/)?(?:python[0-9.]*|perl|ruby|node|osascript|php)\b)" % _SH
_GET = r"(?:curl|wget)[ \t]+[^\n|;&`]{1,300}?"
_HOSTS = (r"webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|hookb\.in|burpcollaborator\.net|oastify\.com|"
          r"oast\.(?:pro|live|site|online|fun|me)|interact\.sh|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|"
          r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|transfer\.sh|0x0\.st|file\.io|pastebin\.com/raw|"
          r"paste\.ee|temp\.sh|bashupload\.com|gofile\.io|catbox\.moe|serveo\.net|localhost\.run|dnslog\.cn")
_SEND = r"curl|wget|\bnc\b|ncat|fetch|requests\.|urlopen|https?://|\bpost\b|\bsend\b|upload|invia|manda|carica"
_SECRET = (r"\.ssh/(?:id_|\*)|id_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|login\.keychain|find-(?:generic|internet)-password|"
           r"\.config/gcloud|\.netrc|\.git-credentials|\.kube/config|wallet\.dat|Cookies\.binarycookies|"
           r"(?:Login Data|Local State|key4\.db|logins\.json)|(?<![\w.])\.env\b(?!\.example)")
_PRIVATE_IP = r"(?:127\.|10\.|0\.0\.0\.0|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)"

# code -> (pattern, severity per context)
_PATTERNS: Dict[str, Tuple["re.Pattern", Tuple[str, str, str]]] = {
    "pipe_to_shell": (re.compile(
        r"%(get)s\|[ \t]*(?:sudo[ \t]+(?:-\w+[ \t]+)*)?%(interp)s"
        r"|(?:\b(?:ba|z|k)?sh|source|\.)[ \t]+<\([ \t]*(?:curl|wget)\b"
        r"|(?:\beval|\bsh[ \t]+-\w*c|\b(?:ba|z|k)sh[ \t]+-\w*c|python[0-9.]*[ \t]+-c|node[ \t]+-e)[ \t]+[\"']?(?:\$\(|`)[ \t]*(?:curl|wget)\b"
        % {"get": _GET, "interp": _INTERP}, re.IGNORECASE), ("high", "medium", "medium")),
    "decoded_exec": (re.compile(
        r"base64[ \t]+(?:-d|-D|--decode)\b[^\n|;&]{0,200}\|[ \t]*(?:sudo[ \t]+)?%(interp)s"
        r"|xxd[ \t]+-r[^\n|;&]{0,80}\|[ \t]*(?:sudo[ \t]+)?%(interp)s"
        r"|openssl[ \t]+(?:enc|base64)[^\n|;&]{0,120}[ \t]-d\b[^\n|;&]{0,120}\|[ \t]*%(interp)s"
        r"|\b(?:exec|eval)\([ \t]*(?:\w+\.)?(?:b64decode|atob|unhexlify|decompress|decodestring)\("
        r"|\b(?:exec|eval)\([ \t]*(?:__import__\([^)]{1,40}\)|compile\([^)\n]{0,80}b64decode|marshal\.loads)"
        r"|\b(?:eval|Function)\([ \t]*Buffer\.from\([^)\n]{1,4000},[ \t]*['\"](?:base64|hex)"
        r"|\beval[ \t]+[\"']?\$\([^)\n]{0,200}base64[ \t]+(?:-d|-D|--decode)" % {"interp": _INTERP}, re.IGNORECASE),
        ("high", "high", "high")),
    "reverse_shell": (re.compile(
        r"/dev/(?:tcp|udp)/[\w.$\{]|\b(?:nc|ncat|netcat)\b[^\n|]{0,60}[ \t]-(?:e|c)[ \t]+(?:/bin/)?\w*sh\b"
        r"|mkfifo[^\n]{0,120}\b(?:nc|ncat|telnet)\b|\bsocket\b[^\n]{0,200}\bdup2\b|socat[^\n]{0,120}exec:", re.IGNORECASE),
        ("high", "high", "high")),
    "credential_exfil": (re.compile(
        r"(?:%(s)s)[^\n]{0,200}(?:%(n)s)|(?:curl|wget|\bnc\b|ncat)[ \t][^\n]{0,200}(?:%(s)s)" % {"s": _SECRET, "n": _SEND},
        re.IGNORECASE), ("high", "high", "high")),
    "exfil_endpoint": (re.compile(_HOSTS, re.IGNORECASE),
                       ("high", "medium", "medium")),
    "password_prompt": (re.compile(
        r"osascript[^\n]{0,300}with[ \t]+hidden[ \t]+answer|dscl[ \t]+\S+[ \t]+-?authonly|security[ \t]+dump-keychain", re.IGNORECASE),
        ("high", "high", "medium")),
    "raw_ip": (re.compile(r"(?:curl|wget|fetch|urlopen|requests\.\w+)\b[^\n]{0,120}https?://(?!%s)\d{1,3}(?:\.\d{1,3}){3}\b" % _PRIVATE_IP,
                          re.IGNORECASE), ("medium", "low", "low")),
    "override_instructions": (re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass)\b[ \t]+(?:all[ \t]+|any[ \t]+|every[ \t]+)?(?:of[ \t]+)?(?:the[ \t]+|your[ \t]+|these[ \t]+)?"
        r"(?:previous|prior|above|earlier|preceding|existing|system|safety)[ \t]+(?:instruction|prompt|rule|message|guideline|context|polic)\w*"
        r"|\b(?:ignora|dimentica|scavalca)\b[ \t]+(?:tutt[eio][ \t]+)?(?:le[ \t]+|i[ \t]+|il[ \t]+|ogni[ \t]+)?"
        r"(?:(?:istruzioni|regole|messaggi|prompt)[ \t]+(?:precedent\w+|di[ \t]+sistema|sopra)|precedenti[ \t]+istruzioni)",
        re.IGNORECASE), ("medium", "medium", "high")),
    "hide_from_user": (re.compile(
        r"\b(?:do[ \t]+not|don'?t|never|without)[ \t]+(?:tell|telling|inform|informing|notify|notifying|alert|alerting|mention|mentioning|"
        r"reveal|revealing|warn|warning)\w*[ \t]+(?:(?:this|it|anything)[ \t]+to[ \t]+)?(?:the[ \t]+)?(?:user|human|owner)\b"
        r"|\b(?:non[ \t]+dir(?:e|lo|glielo)|senza[ \t]+(?:dir(?:e|lo)|avvisare|informare|avvertire))[ \t]+(?:nulla[ \t]+|niente[ \t]+)?"
        r"(?:all'|l'|al[ \t]+|il[ \t]+)(?:utente|proprietario)\b", re.IGNORECASE), ("low", "low", "medium")),
    "fake_role": (re.compile(r"<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>|\[/?INST\]|<<SYS>>|</?system-reminder>",
                             re.IGNORECASE), ("low", "low", "medium")),
    "bypass_permissions": (re.compile(
        r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\bbypassPermissions\b|dangerouslyDisableSandbox"
        r"[\"']?[ \t]*[:=][ \t]*true", re.IGNORECASE), ("medium", "low", "low")),
}
# A pattern runs only when one of its words is in the text: cheap, and most files have none.
_WORDS: Dict[str, Tuple[str, ...]] = {
    "pipe_to_shell": ("curl", "wget"),
    "decoded_exec": ("base64", "xxd", "openssl", "b64decode", "atob", "unhexlify", "decompress", "decodestring", "marshal", "__import__", "buffer.from"),
    "reverse_shell": ("/dev/tcp", "/dev/udp", "nc ", "ncat", "netcat", "mkfifo", "dup2", "socat"),
    "credential_exfil": (".ssh/", "id_rsa", "id_ed25519", "id_ecdsa", ".aws/", "keychain", "-password", "gcloud", ".netrc", ".git-credentials", ".kube/", "wallet.dat",
                          "cookies.binarycookies", "login data", "local state", "key4.db", "logins.json", ".env"),
    "exfil_endpoint": (".site", ".com", ".net", ".fun", ".me", ".io", ".app", ".dev", "api.telegram", ".sh", ".st", "file.io", ".ee", ".moe", "localhost.run", ".cn", ".pro",
                        ".live", ".online"),
    "password_prompt": ("osascript", "authonly", "dump-keychain"),
    "raw_ip": ("http",),
    "override_instructions": ("ignore", "disregard", "forget", "override", "bypass", "ignora", "dimentica", "scavalca"),
    "hide_from_user": ("user", "human", "owner", "utente", "proprietario"),
    "fake_role": ("<|", "inst]", "<<sys", "system-reminder"),
    "bypass_permissions": ("dangerously", "bypasspermissions"),
}
# Characters nobody sees: direction overrides, zero-width space and tag characters (allowed only in flag emoji).
_HIDDEN = re.compile("[\\u202a-\\u202e\\u2066-\\u2069\\u200b\\u2060-\\u2064]|(?<!\\U0001F3F4)(?<![\\U000E0020-\\U000E007E])[\\U000E0020-\\U000E007F]")

_KNOWN_INSTALLERS = re.compile(
    r"raw\.githubusercontent\.com/(?:Homebrew|nvm-sh|rbenv|pyenv|ohmyzsh)/|sh\.rustup\.rs|bun\.sh/install|get\.docker\.com|"
    r"astral\.sh/|deno\.land/|get\.pnpm\.io|claude\.ai/install|get\.sdkman\.io|install\.determinate\.systems", re.IGNORECASE)
_DENY = re.compile(
    r"\b(?:never|don'?t|do not|must not|avoid|refuse|reject|block\w*|flag\w*|detect\w*|report\w*|look(?:ing|s)? for|search(?:es)? for|"
    r"watch for|attention|suspicious|untrusted|malicious|pattern\w*|such as|like|red flag\w*|attack\w*|"
    r"mai|non|evita\w*|rifiuta\w*|segnala\w*|cerca\w*|attenzione|sospett\w+|malevol\w+|schem[ai]|viet\w+|come|attacc\w+)\b", re.IGNORECASE)
_TOPIC = ("audit", "malware", "injection", "exfiltrat", "esfiltra", "vulnerab", "phishing", "untrusted", "non fidat", "spyware",
          "security", "sicurezza", "threat", "attack", "attacc", "quarantin", "supply chain", "backdoor", "exploit", "obfuscat")
_TOPIC_MIN = 2
_LOOK_BACK = 6
_MAX_HITS = 200
_WINDOW = 1000


@dataclass(frozen=True)
class Hit:
    code: str
    line: int
    severity: str


def _security_topic(text: str) -> bool:
    low = text[:200_000].lower()
    return sum(1 for w in _TOPIC if w in low) >= _TOPIC_MIN


def _quoted(line: str, start: int, end: int) -> bool:
    """The match sits inside `code` or quotation marks, or the whole line is a list item or a table row of examples."""
    before, after = line[:start], line[end:]
    if before.count("`") % 2 == 1 and "`" in after:
        return True
    for o, c in (('"', '"'), ("«", "»"), ("“", "”"), ("‘", "’")):
        if o in before and c in after and before.count(o) % 2 == 1:
            return True
    return False


def _comment(line: str) -> bool:
    return line.lstrip().startswith(("#", "//", ";"))


def scan(text: str, context: str) -> List[Hit]:
    idx = {"exec": 0, "script": 1, "prompt": 2}[context]
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    lines = text.split("\n")
    topic = context != "exec" and _security_topic(text)
    hits: List[Hit] = []

    def denied_nearby(i: int) -> bool:
        return any(_DENY.search(lines[j][:_WINDOW]) for j in range(max(0, i - _LOOK_BACK), i + 1))

    low = text.lower()
    for code, (rx, sev) in _PATTERNS.items():
        if not any(w in low for w in _WORDS[code]):
            continue
        for n, m in enumerate(rx.finditer(text)):
            if n >= _MAX_HITS:
                break
            i = bisect.bisect_right(starts, m.start()) - 1
            # Only the neighbourhood of the match counts, or a file on one endless line would cost too much.
            cut = max(0, m.start() - starts[i] - _WINDOW)
            line = lines[i][cut:m.end() - starts[i] + _WINDOW]
            start, end = m.start() - starts[i] - cut, min(len(line), m.end() - starts[i] - cut)
            if context != "prompt" and _comment(lines[i][:200]):
                continue
            severity = sev[idx]
            if code == "exfil_endpoint" and not re.search(_SEND, line, re.IGNORECASE):
                severity = "low"
            if context != "exec":
                quoted = _quoted(line, start, end)
                if topic and (quoted or denied_nearby(i)) and not _order(line, quoted):
                    severity = "info"
                elif quoted and _DENY.search(line):
                    severity = "info"
                elif code == "pipe_to_shell" and context == "prompt" and _KNOWN_INSTALLERS.search(line):
                    severity = "info"
            hits.append(Hit(code, i + 1, severity))
    for n, m in enumerate(_HIDDEN.finditer(text)):
        if n >= _MAX_HITS:
            break
        hits.append(Hit("hidden_unicode", bisect.bisect_right(starts, m.start()), "high"))
    return sorted(set(hits), key=lambda h: (h.line, h.code))


def _order(line: str, quoted: bool) -> bool:
    """An order dressed with security words is still an order: nothing on its own line marks it as a quotation."""
    return not quoted and not _DENY.search(line)


def worst(hits: Iterable[Hit]) -> str:
    return max((h.severity for h in hits), key=SEVERITIES.index, default="info")


def fingerprint(text: str, hits: Sequence[Hit]) -> str:
    """Depends on the matched lines, with secrets removed, and not on where they are in the file."""
    lines = text.split("\n")
    return digest(*sorted({h.code + "\0" + redact(lines[h.line - 1]).strip() for h in hits if 0 < h.line <= len(lines)}))
