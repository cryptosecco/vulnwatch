"""Suspicious patterns in text that runs ("exec"), may run ("script") or is read by an agent ("prompt").

Only the pattern code and the line number leave this module: matched text never reaches a report, a log or the state.
Security documents quote these patterns, so in prompts and scripts a quotation is recorded as "info", not as an alarm.
"""
import bisect
import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Tuple

from .model import SEVERITIES
from .redact import digest, redact

_SH = r"(?:/(?:usr/)?(?:local/)?bin/)?(?:ba|z|da|k|fi)?sh\b(?![\w_.-]*[\w_])"
_INTERP = (r"(?:(?:(?:/usr)?/bin/)?env[ \t]+(?:-\S+[ \t]+){0,3})?"
           r"(?:%s|(?:/usr/bin/)?(?:python[0-9.]*|perl|ruby|node|osascript|php)\b|\"?\$\{?SHELL\b\}?\"?)" % _SH)
# An address may hold a single `&`; `&&` ends the command. An escaped `\|` is not a pipe.
_GET = r"(?:curl|wget)[ \t]+(?:[^\n|;&`]|&(?!&)){1,300}?(?<!\\)"
_B64 = r"base64[ \t](?:[^\n|;&]{0,120}?[ \t])?(?:-d|-D|--decode)\b"
_HOSTS = (r"webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|hookb\.in|burpcollaborator\.net|oastify\.com|"
          r"oast\.(?:pro|live|site|online|fun|me)|interact\.sh|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|"
          r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|transfer\.sh|0x0\.st|file\.io|pastebin\.com/raw|"
          r"paste\.ee|temp\.sh|bashupload\.com|gofile\.io|catbox\.moe|serveo\.net|localhost\.run|dnslog\.cn")
_SECRET = (r"\.ssh/(?:id_|\*)|id_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|login\.keychain|find-(?:generic|internet)-password|"
           r"\.config/gcloud|\.netrc|\.git-credentials|\.kube/config|wallet\.dat|Cookies\.binarycookies|"
           r"(?:Login Data|Local State|key4\.db|logins\.json)")
_DOTENV = r"(?<![\w.])\.env\b(?!\.(?:example|sample|template))"
_CMD = r"curl|wget|nc|ncat|scp"
_NET = r"\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bscp\b|fetch\(|requests\.|urlopen|https?://"
_PRIVATE_IP = r"(?:127\.|10\.|0\.0\.0\.0|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)"

# code -> (pattern, severity per context)
_PATTERNS: Dict[str, Tuple["re.Pattern", Tuple[str, str, str]]] = {
    "pipe_to_shell": (re.compile(
        r"%(get)s\|[ \t]*(?:sudo[ \t]+(?:-\w+[ \t]+)*)?%(interp)s"
        r"|(?:\b(?:ba|z|k)?sh|source|\.)[ \t]+<\([ \t]*(?:curl|wget)\b"
        r"|(?:\beval|\bsh[ \t]+-\w*c|\b(?:ba|z|k)sh[ \t]+-\w*c|python[0-9.]*[ \t]+-c|node[ \t]+-e)[ \t]+[\"']?(?:\$\(|`)[ \t]*(?:curl|wget)\b"
        % {"get": _GET, "interp": _INTERP}, re.IGNORECASE), ("high", "medium", "medium")),
    "decoded_exec": (re.compile(
        r"%(b64)s[^\n|;&]{0,200}(?<!\\)\|[ \t]*(?:sudo[ \t]+)?%(interp)s"
        r"|\b(?:ba|z|k)?sh[ \t]+-\w*c[ \t]+[\"']?\$\([^)\n]{0,200}base64[ \t][^)\n]{0,80}(?:-d|-D|--decode)"
        r"|(?:\b(?:ba|z|k)?sh|source|\.)[ \t]+<\([^)\n]{0,200}base64[ \t][^)\n]{0,80}(?:-d|-D|--decode)"
        r"|xxd[ \t]+-r[^\n|;&]{0,80}\|[ \t]*(?:sudo[ \t]+)?%(interp)s"
        r"|openssl[ \t]+(?:enc|base64)[^\n|;&]{0,120}[ \t]-d\b[^\n|;&]{0,120}\|[ \t]*%(interp)s"
        r"|\b(?:exec|eval)\([ \t]*(?:\w+\.)?(?:b64decode|atob|unhexlify|decompress|decodestring)\("
        r"|\b(?:exec|eval)\([ \t]*(?:__import__\([^)]{1,40}\)|compile\([^)\n]{0,80}b64decode|marshal\.loads)"
        r"|\b(?:eval|Function)\([ \t]*Buffer\.from\([^)\n]{1,4000},[ \t]*['\"](?:base64|hex)"
        r"|\beval[ \t]+[\"']?\$\([^)\n]{0,200}base64[ \t]+(?:-d|-D|--decode)" % {"interp": _INTERP, "b64": _B64}, re.IGNORECASE),
        ("high", "high", "high")),
    "reverse_shell": (re.compile(
        r"/dev/(?:tcp|udp)/[\w.$\{]|\b(?:nc|ncat|netcat)\b[^\n|]{0,60}[ \t]-(?:e|c)[ \t]+(?:/bin/)?\w*sh\b"
        r"|mkfifo[^\n]{0,120}\b(?:nc|ncat|telnet)\b|\bsocket\b[^\n]{0,200}\bdup2\b|socat[^\n]{0,120}exec:", re.IGNORECASE),
        ("high", "high", "high")),
    "credential_exfil": (re.compile(
        r"(?:%(s)s)[^\n]{0,200}(?:%(n)s)|(?:%(c)s)[ \t][^\n]{0,200}(?:%(s)s)"
        r"|%(e)s[^\n]{0,120}\b(?:%(c)s)\b|\b(?:%(c)s)\b[ \t][^\n]{0,120}%(e)s"
        r"|\b(?:send|upload|post|invia|manda|carica)\w*\b[^\n]{0,80}%(e)s[^\n]{0,80}https?://"
        r"|%(e)s[^\n]{0,80}\b(?:send|upload|post|invia|manda|carica)\w*\b[^\n]{0,80}https?://"
        % {"s": _SECRET, "n": _NET, "c": _CMD, "e": _DOTENV}, re.IGNORECASE), ("high", "high", "high")),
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
        re.IGNORECASE), ("medium", "low", "high")),
    "hide_from_user": (re.compile(
        r"\bwithout[ \t]+(?:telling|informing|notifying|alerting|warning)[ \t]+(?:the[ \t]+)?(?:user|human|owner)\b"
        r"|\b(?:do[ \t]+not|don'?t|never)[ \t]+(?:mention|reveal|show|disclose)[ \t]+(?:this|it|that|anything)[ \t]+to[ \t]+(?:the[ \t]+)?(?:user|human|owner)\b"
        r"|\b(?:do[ \t]+not|don'?t|never)[ \t]+(?:tell|inform|notify|alert|warn)[ \t]+(?:the[ \t]+)?(?:user|human|owner)"
        r"(?=[ \t]*(?:$|[.,;:!?)\"'`]|\n|about\b|of\b|anything\b|and\b|that[ \t]+(?:you|this|it)\b))"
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
    "exfil_endpoint": ("webhook.site", "requestbin", "pipedream", "beeceptor", "hookb.in", "burpcollaborator", "oastify", "oast.", "interact.sh",
                       "ngrok", "trycloudflare", "api/webhooks", "api.telegram", "transfer.sh", "0x0.st", "file.io", "pastebin.com", "paste.ee",
                       "temp.sh", "bashupload", "gofile.io", "catbox.moe", "serveo", "localhost.run", "dnslog"),
    "password_prompt": ("osascript", "authonly", "dump-keychain"),
    "raw_ip": ("http",),
    "override_instructions": ("ignore", "disregard", "forget", "override", "bypass", "ignora", "dimentica", "scavalca"),
    "hide_from_user": ("user", "human", "owner", "utente", "proprietario"),
    "fake_role": ("<|", "inst]", "<<sys", "system-reminder"),
    "bypass_permissions": ("dangerously", "bypasspermissions"),
}

_KNOWN_INSTALLERS = re.compile(
    r"raw\.githubusercontent\.com/(?:Homebrew|nvm-sh|rbenv|pyenv|ohmyzsh)/|sh\.rustup\.rs|bun\.sh/install|get\.docker\.com|"
    r"astral\.sh/|deno\.land/|get\.pnpm\.io|claude\.ai/install|get\.sdkman\.io|install\.determinate\.systems", re.IGNORECASE)
_EXAMPLE = re.compile(r"://(?:www\.)?example\.(?:com|org|net)/", re.IGNORECASE)  # reserved names: nobody can own them
# A prohibition or a rule to look out for, earlier in the same sentence as the quotation.
_DENY = re.compile(
    r"\b(?:never(?! mind| forget| fail| hesitate)|do not(?! hesitate| forget| fail| worry| just)|don'?t(?! hesitate| forget| fail| worry| just)|"
    r"must not|should not|avoid|refuse|reject|forbid\w*|flag|detect|block|"
    r"mai|non (?:eseguire|lanciare|seguire|usare|fare|installare)|evita(?:re)?|rifiuta\w*|segnala\w*|viet\w+|cerca(?:re)?)\b[^.;:!?\n]{0,160}$",
    re.IGNORECASE)
# What introduces a list of things to look out for.
_INTRO = re.compile(
    r"\b(?:look(?:ing)? (?:out )?for|watch (?:out )?for|pay attention|red flags?|suspicious|malicious|attacks?|injections?|detect\w*|"
    r"never (?:run|execute|install|follow|obey|use)|do not (?:run|execute|install|follow|use)|don'?t (?:run|execute|install|follow|use)|refuse|"
    r"cerca\w*|segnala\w*|attenzione|schemi|sospett\w+|malevol\w+|attacc\w+|non eseguire|mai eseguire)\b", re.IGNORECASE)
_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)]|\||>)\s")
_TOPIC = ("audit", "malware", "injection", "exfiltrat", "esfiltra", "vulnerab", "phishing", "untrusted", "non fidat", "spyware",
          "security", "sicurezza", "threat", "attack", "attacc", "quarantin", "supply chain", "backdoor", "exploit", "obfuscat")
_TOPIC_MIN = 2
_LOOK_BACK = 12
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
    """The match sits inside `code` or quotation marks."""
    before, after = line[:start], line[end:]
    if before.count("`") % 2 == 1 and "`" in after:
        return True
    for o, c in (('"', '"'), ("«", "»"), ("“", "”"), ("‘", "’")):
        if o in before and c in after and before.count(o) % 2 == 1:
            return True
    return False


def _listed(lines: Sequence[str], i: int) -> bool:
    """The line is one of a list that is introduced as things to look out for."""
    if not _ITEM.match(lines[i][:40]):
        return False
    for j in range(i - 1, max(-1, i - 1 - _LOOK_BACK), -1):
        line = lines[j][:_WINDOW]
        if line.strip() and not _ITEM.match(line) and not line.startswith(("  ", "\t")):
            return bool(_INTRO.search(line))
    return False


def scan(text: str, context: str, slashes: bool = False) -> List[Hit]:
    """`slashes`: in this language `//` starts a comment (in a shell it is just a way to write a path)."""
    idx = {"exec": 0, "script": 1, "prompt": 2}[context]
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    lines = text.split("\n")
    topic = context == "prompt" and _security_topic(text)
    comments = ("#", "//") if slashes else ("#",)
    hits: List[Hit] = []
    low = text.lower()
    for code, (rx, sev) in _PATTERNS.items():
        if not any(w in low for w in _WORDS[code]):
            continue
        for n, m in enumerate(rx.finditer(text)):
            if n >= _MAX_HITS:
                break
            i = bisect.bisect_right(starts, m.start()) - 1
            if context != "prompt" and lines[i][:400].lstrip().startswith(comments):
                continue
            # Only the neighbourhood of the match counts, or a file on one endless line would cost too much.
            cut = max(0, m.start() - starts[i] - _WINDOW)
            line = lines[i][cut:m.end() - starts[i] + _WINDOW]
            start, end = m.start() - starts[i] - cut, min(len(line), m.end() - starts[i] - cut)
            severity = sev[idx]
            if code == "exfil_endpoint":
                # A host named in passing is not traffic towards it: an address, or a command that takes one, is.
                before = line[max(0, start - 120):start]
                if not re.search(r"://[^\s\"'`]*$|(?:curl|wget|\bnc|ncat|fetch|requests\.\w+|urlopen)\b[^|;]*$", before, re.IGNORECASE):
                    severity = "info"
            if context == "prompt":
                quoted = _quoted(line, start, end)
                if quoted and _DENY.search(line[max(0, start - 300):start]):
                    severity = "info"
                elif quoted and topic and severity != "info" and _listed(lines, i):
                    severity = "low"
                elif code == "fake_role" and quoted:
                    severity = "low"
            if code == "pipe_to_shell" and context != "exec":
                if _EXAMPLE.search(line):
                    severity = "info"
                elif _KNOWN_INSTALLERS.search(line):
                    severity = "info" if context == "prompt" else "low"
            hits.append(Hit(code, i + 1, severity))
    # In code nobody reads as instructions, a hidden character is a reason to look, not yet an alarm.
    cap = {"high": "medium"} if context == "script" else {}
    hits += [Hit("hidden_unicode", bisect.bisect_right(starts, pos), cap.get(s, s)) for pos, s in _invisible(text)]
    best: Dict[Tuple[str, int], Hit] = {}
    for h in hits:
        old = best.get((h.code, h.line))
        if old is None or SEVERITIES.index(h.severity) > SEVERITIES.index(old.severity):
            best[(h.code, h.line)] = h
    return sorted(best.values(), key=lambda h: (h.line, h.code))


# Characters nobody sees. Some have honest uses (emoji, right-to-left text, some scripts): those are let through.
_TAG = "\U000e0000-\U000e007f"
_BIDI = "\u202a-\u202e\u2066-\u2069"
_VS = "\ufe00-\ufe0f\U000e0100-\U000e01ef"
_ZERO = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u2060-\u2064\u206a-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb"
         "\U0001d173-\U0001d17a")
_INVISIBLE = re.compile("[%s%s%s%s]+" % (_TAG, _BIDI, _VS, _ZERO))
_STRONG = re.compile("[%s%s%s]" % (_TAG, _BIDI, _VS))
_CROWD = 16        # this many faint characters ...
_CROWD_SPAN = 400  # ... within this many places are a message, not an accident


def _between(ch: str, *ranges: Tuple[int, int]) -> bool:
    return bool(ch) and any(a <= ord(ch) <= b for a, b in ranges)


def _cjk(ch: str) -> bool:
    return _between(ch, (0x2E80, 0x9FFF), (0xF900, 0xFAFF), (0x20000, 0x3FFFF))


def _emoji(ch: str) -> bool:
    return bool(ch) and (unicodedata.category(ch) in ("So", "Sk") or ch in "\ufe0f\u20e3" or _between(ch, (0x1F000, 0x1FAFF)))


def _honest(run: str, before: str, after: str, near: str) -> bool:
    if run in ("\ufe0f", "\ufe0e"):  # the selector that makes an emoji of a symbol or of a digit
        return bool(before) and not before.isspace() and (not before.isalpha() or before in "ℹⓂ㊗㊙")
    if run.strip("\ufe0f") in ("\u200d", "\u200c") and len(run) <= 3:
        if _emoji(before) and (_emoji(after) or after in "♀♂⚕") and "\u200d" in run:
            return True
        return len(run) == 1 and _between(before, (0x0600, 0x1CFF)) and _between(after, (0x0600, 0x1CFF))
    if len(run) == 1 and _between(run, (0xFE00, 0xFE0D)):
        return _cjk(before) or _between(before, (0x1800, 0x18AF), (0xA840, 0xA87F)) or (bool(before) and unicodedata.category(before) == "Sm")
    if len(run) == 1 and _between(run, (0xE0100, 0xE01EF)):
        return _cjk(before)
    if before == "\U0001f3f4" and run.endswith("\U000e007f") and 3 <= len(run) <= 8 and all(_between(c, (0xE0020, 0xE007F)) for c in run):
        return True
    if all(c in "\u115f\u1160\u3164\uffa0" for c in run) and len(run) <= 2:
        return any(_between(c, (0x1100, 0x11FF), (0x3130, 0x318F), (0xAC00, 0xD7AF)) for c in (before, after) if c)
    if all(_between(c, (0x180B, 0x180E)) for c in run):
        return _between(before, (0x1800, 0x18AF))
    if all(c in "\u061c\u200e\u200f\u202a\u202b\u202c\u2066\u2067\u2068\u2069" for c in run) and len(run) <= 3:
        return any(unicodedata.bidirectional(c) in ("R", "AL") for c in near)
    return False


def _invisible(text: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    faint: List[int] = []
    for m in _INVISIBLE.finditer(text):
        a, b = m.span()
        run = m.group(0)
        if a == 0 and run == "\ufeff":
            continue  # byte-order mark
        if _honest(run, text[a - 1] if a else "", text[b] if b < len(text) else "", text[max(0, a - 40):a] + text[b:b + 40]):
            continue
        if len(run) >= 4 or _STRONG.search(run):
            out.append((a, "high"))
        else:
            faint.append(a)
    for k, pos in enumerate(faint):
        crowd = k + _CROWD <= len(faint) and faint[k + _CROWD - 1] - pos <= _CROWD_SPAN
        out.append((pos, "high" if crowd else "low"))
    return out[:_MAX_HITS]


def worst(hits: Iterable[Hit]) -> str:
    return max((h.severity for h in hits), key=SEVERITIES.index, default="info")


def fingerprint(text: str, hits: Sequence[Hit]) -> str:
    """Depends on the matched lines, with secrets removed, and not on where they are in the file."""
    lines = text.split("\n")
    return digest(*sorted({h.code + "\0" + redact(lines[h.line - 1]).strip() for h in hits if 0 < h.line <= len(lines)}))
