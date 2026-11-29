"""Neutralize external (untrusted) text before it reaches a report or a terminal."""
import re
import unicodedata

_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_SPACE = re.compile(r"\s+")
_DROP = {"Cc", "Cf", "Co", "Cs"}
_LOOKALIKE = "\u115f\u1160\u3164\uffa0\u2800\u034f"  # letters and symbols that look like nothing
_HTTP = re.compile(r"(?i)\bhttp")


def clean_text(value: object, max_len: int = 500) -> str:
    if value is None:
        return ""
    s = value if isinstance(value, str) else str(value)
    s = _ANSI_OSC.sub("", s)
    s = _ANSI_CSI.sub("", s)
    out = []
    for ch in s:
        if ch in "\t\n":
            out.append(" ")
        elif unicodedata.category(ch) not in _DROP:
            out.append(ch)
    s = _SPACE.sub(" ", "".join(out)).strip()
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return s


def defang(value: object, max_len: int = 500) -> str:
    """Text that cannot become a link, a code fence or a table cell."""
    s = clean_text(value, max_len).replace("`", "'").replace("|", "/")
    return _HTTP.sub("hxxp", s).replace("://", "[:]//").replace("](", "] (")


def inert(value: object, max_len: int = 200) -> str:
    """The same, as a Markdown code span."""
    s = defang(value, max_len)
    return "`%s`" % s if s else "`-`"


def visible_path(value: object) -> str:
    """A path as it is, with every character that could deceive written as \\u{…}: nothing is dropped or replaced,
    so it cannot be mistaken for another file, and it cannot break out of a code span."""
    out = []
    # Composed and decomposed accents are the same name on disk.
    for ch in unicodedata.normalize("NFC", value if isinstance(value, str) else str(value)):
        if ch in "`\\" or unicodedata.category(ch)[0] in "CZ" and ch != " " or unicodedata.category(ch) == "Mn" or ch in _LOOKALIKE:
            out.append("\\u{%x}" % ord(ch))
        else:
            out.append(ch)
    s = "".join(out)
    return s.replace("://", ":\\u{2f}/").replace("](", "]\\u{28}")
