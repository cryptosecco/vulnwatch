"""Which scripts does a command line run? Enough of the shell to follow hooks, launch agents, cron and startup files."""
import os
import re
import shlex
from typing import Dict, List, NamedTuple, Optional, Sequence

SCRIPT_EXT = (".sh", ".bash", ".zsh", ".fish", ".command", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".rb", ".pl", ".php",
              ".applescript", ".scpt", ".lua", ".awk")
SHELLS = re.compile(r"^(?:ba|z|da|k|c|tc|fi)?sh$")
INTERPRETERS = re.compile(r"^(?:(?:ba|z|da|k|c|tc|fi)?sh|python[0-9.]*|node|ruby|perl|osascript|php|bun|deno|tsx|ts-node|lua|source|\.)$")
_WRAPPERS = {"env", "sudo", "nohup", "exec", "command", "time", "nice", "caffeinate", "timeout", "gtimeout", "xargs", "builtin", "doas",
             "npx", "bunx", "uvx", "pnpm", "yarn", "uv", "stdbuf", "arch", "setsid"}
_KEYWORDS = {"if", "then", "else", "elif", "fi", "while", "until", "do", "done", "for", "case", "esac", "{", "}", "!", "[", "[[", "]", "]]",
             "test", "function", "in"}
_OPERATOR = re.compile(r"^[|&;()]+$")
_ASSIGN = re.compile(r"^[A-Za-z_]\w*\+?=")
_RUN_WORDS = {"run", "exec", "x", "dlx", "tool"}
_MAX = 20_000
_MAX_SCRIPTS = 50
_MAX_SEGMENTS = 500


class Script(NamedTuple):
    token: str            # as it was written: it may hold anything, it is never shown
    path: Optional[str]   # None: it runs, but where it is cannot be told
    guess: bool = False   # reached through the default value of a variable nobody here knows


class _Value(NamedTuple):
    text: str
    guess: bool = False


_NAME = re.compile(r"[A-Za-z_]\w*")
_MAX_VALUES = 8
_MAX_NEST = 5
Known = Dict[str, List[Optional[_Value]]]  # None among the values: it may also hold something that cannot be told


def _closing(token: str, k: int) -> int:
    """The end of a ${...} whose content starts at k, or -1."""
    depth = 1
    while k < len(token):
        if token.startswith("${", k):
            depth += 1
            k += 1
        elif token[k] == "}":
            depth -= 1
            if not depth:
                return k
        k += 1
    return -1


def _expand(token: str, known: Known, nest: int = 0) -> List[Optional[_Value]]:
    """Everything a word may become: several values when a variable was given several. None: something that cannot be told."""
    if nest > _MAX_NEST or len(token) > 4096 or token.count("$") > 20:
        return [None]
    if token == "~" or token.startswith("~/"):
        token = "$HOME" + token[1:]
    out: List[Optional[_Value]] = [_Value("")]

    def join(values: Sequence[Optional[_Value]]) -> None:
        joined = [None if a is None or b is None or len(a.text) + len(b.text) > 4096 else _Value(a.text + b.text, a.guess or b.guess)
                  for a in out for b in values]
        out[:] = list(dict.fromkeys(joined))[:_MAX_VALUES] + ([None] if len(set(joined)) > _MAX_VALUES else [])

    k = 0
    while k < len(token):
        ch = token[k]
        if ch == "`":
            return [None]
        if ch != "$":
            end = k
            while end < len(token) and token[end] not in "$`":
                end += 1
            join([_Value(token[k:end])])
            k = end
        elif token.startswith("${", k):
            end = _closing(token, k + 2)
            m = _NAME.match(token, k + 2)
            if end < 0 or not m or m.end() > end:
                return [None]
            join(_parameter(m.group(0), token[m.end():end], known, nest))
            k = end + 1
        else:
            m = _NAME.match(token, k + 1)
            if not m:
                return [None]
            join(known.get(m.group(0)) or [None])
            k = m.end()
    return out


def _parameter(name: str, rest: str, known: Known, nest: int) -> List[Optional[_Value]]:
    values = known.get(name)
    op = rest[1:2] if rest.startswith(":") else rest[:1]
    word = rest[2:] if rest.startswith(":") else rest[1:]
    if not rest:
        return values or [None]
    if op in ("-", "="):
        return values or [v and v._replace(guess=True) for v in _expand(word, known, nest + 1)]
    if op == "?":
        return values or [None]
    if op == "+":
        return _expand(word, known, nest + 1) if values else [_Value("")] + [v and v._replace(guess=True) for v in _expand(word, known, nest + 1)]
    return [None]


def expand(token: str, variables: Dict[str, str]) -> Optional[str]:
    """The one value of a word, when it can only have one."""
    values = _expand(token, {k: [_Value(v)] for k, v in variables.items()})
    return values[0].text if len(values) == 1 and values[0] is not None else None


def _one_line(command: str) -> str:
    """Comments out, line ends as separators, as the shell sees them outside quotes."""
    out, quote, k = [], "", 0
    while k < len(command):
        ch = command[k]
        if ch == "\\" and quote != "'" and k + 1 < len(command):
            out.append(" " if command[k + 1] == "\n" else command[k:k + 2])
            k += 2
            continue
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (k == 0 or command[k - 1] in " \t\n;|&("):
            end = command.find("\n", k)
            if end < 0:
                break
            k = end
            continue
        elif ch == "\n":
            ch = " ; "
        out.append(ch)
        k += 1
    return "".join(out)


def _words(command: str) -> List[str]:
    command = _one_line(command[:_MAX])
    lex = shlex.shlex(command, posix=True, punctuation_chars="|&;()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:
        return command.split()


def _segments(command: str) -> List[List[str]]:
    out: List[List[str]] = [[]]
    for w in _words(command):
        if _OPERATOR.match(w):
            out.append([])
        else:
            out[-1].append(w)
    return [s for s in out if s]


def _looks_like_path(word: str) -> bool:
    return "/" in word and "://" not in word


class _Reader:
    def __init__(self, variables: Dict[str, str], base: Optional[str]):
        self.known: Known = {k: [_Value(v)] for k, v in variables.items()}
        self.base = base
        self.found: List[Script] = []
        self.cut = False

    def result(self) -> List[Script]:
        """What was cut is not resolved: a command too long or too deep must not hide a script."""
        return self.found + ([Script("", None)] if self.cut else [])

    def add(self, token: str, program: bool = False) -> None:
        for v in _expand(token, self.known):
            if v is not None and (not v.text or program and "/" not in v.text):
                continue  # nothing, or a command of the PATH
            p = v.text if v else None
            if p is not None and not os.path.isabs(p):
                p = os.path.join(self.base, p) if self.base else None
            s = Script(token, os.path.normpath(p) if p else None, bool(v and v.guess))
            if s in self.found:
                continue
            if len(self.found) >= _MAX_SCRIPTS:
                self.cut = True
                return
            self.found.append(s)

    def assign(self, word: str) -> None:
        """Every value a variable is given counts: which branch runs cannot be told."""
        name, _, value = word.partition("=")
        values = self.known.setdefault(name.rstrip("+"), [])
        for v in _expand(value, self.known):
            if v not in values:
                values.append(v)
        if len(values) > _MAX_VALUES:
            values[_MAX_VALUES:] = [None]

    def command(self, command: str, depth: int = 0) -> None:
        segments = _segments(command)
        self.cut = self.cut or len(command) > _MAX or len(segments) > _MAX_SEGMENTS
        for words in segments[:_MAX_SEGMENTS]:
            self.segment(words, depth)

    def segment(self, words: Sequence[str], depth: int) -> None:
        words = list(words)
        stdin = ""
        plain: List[str] = []
        k = 0
        while k < len(words):  # redirections: their target is not an argument, but `< script` is one to an interpreter
            if set(words[k]) <= {"<", ">"} or re.match(r"^\d?[<>]+$", words[k]):
                if words[k] == "<" and k + 1 < len(words):
                    stdin = words[k + 1]
                k += 2
                continue
            plain.append(words[k])
            k += 1
        words = plain
        while words:
            w = words[0]
            name = os.path.basename(w)
            if w in _KEYWORDS or _ASSIGN.match(w) or w.startswith("-") and len(plain) > len(words):
                if _ASSIGN.match(w):
                    self.assign(w)
                if w == "for" and len(words) > 1:
                    self.known[words[1]] = [None]
                if w in ("[", "[[", "test", "for", "case", "function", "in"):
                    return
                words = words[1:]
            elif name in _WRAPPERS:
                words = words[1:]
                while words and (words[0].startswith("-") or _ASSIGN.match(words[0]) or re.match(r"^\d+[smh]?$", words[0]) or words[0] in _RUN_WORDS):
                    words = words[1:]
                if words and name in ("npx", "bunx", "uvx", "pnpm", "yarn", "uv") and not INTERPRETERS.match(os.path.basename(words[0])):
                    if not words[0].endswith(SCRIPT_EXT):
                        return
                    self.add(words[0])
                    words = words[1:]
                    break
            else:
                break
        if not words:
            return
        prog, args = words[0], words[1:]
        name = os.path.basename(prog)
        if name in ("export", "local", "declare", "typeset", "readonly"):
            for w in args:
                if _ASSIGN.match(w):
                    self.assign(w)
            return
        if name in ("read", "mapfile", "readarray"):
            for w in args:
                if _NAME.fullmatch(w):
                    self.known.setdefault(w, []).append(None)
            return
        if name == "cd" and args:
            values = _expand(args[0], self.known)
            p = values[0].text if len(values) == 1 and values[0] is not None else None
            self.base = os.path.join(self.base or "", p) if p and (os.path.isabs(p) or self.base) else None
            return
        if INTERPRETERS.match(name):
            self.interpreter(name, args, stdin, depth)
        elif _looks_like_path(prog) or prog.startswith("$"):
            self.add(prog, program=True)
        # Code given on the line is not the name of a script (a shell's was read above); a script given to it as an argument is.
        code = {k + 1 for k, a in enumerate(args) if INTERPRETERS.match(name) and re.match(r"^-\w*[ce]$", a)}
        for k, a in enumerate(args):
            if k not in code and a.endswith(SCRIPT_EXT) and _looks_like_path(a) and not a.startswith("-") and name not in ("curl", "wget", "echo", "git", "grep", "cp", "rm"):
                self.add(a)

    def interpreter(self, name: str, args: Sequence[str], stdin: str, depth: int) -> None:
        shell = bool(SHELLS.match(name))
        k = 0
        while k < len(args):
            a = args[k]
            if shell and re.match(r"^-\w*c$", a):
                if k + 1 < len(args) and depth < 3:
                    self.command(args[k + 1], depth + 1)
                elif k + 1 < len(args):
                    self.cut = True
                return
            if not shell and a in ("-c", "-e", "-p", "--eval", "--print", "-m", "-E"):
                return
            if a in ("-W", "-X", "-r", "--require", "--import", "-I", "-o", "--loader"):
                if a in ("-r", "--require", "--import") and k + 1 < len(args) and _looks_like_path(args[k + 1]):
                    self.add(args[k + 1])
                k += 2
                continue
            if a.startswith("-") or a in _RUN_WORDS:
                k += 1
                continue
            if a:
                self.add(a)
            return
        if stdin:
            self.add(stdin)


def scripts(command: str, variables: Dict[str, str], base: Optional[str]) -> List[Script]:
    """Scripts and programs given by path in a command line. `base`: the folder relative paths start from, if known."""
    r = _Reader(variables, base)
    r.command(command)
    return r.result()


def scripts_of(argv: Sequence[str], variables: Dict[str, str], base: Optional[str]) -> List[Script]:
    """The same for a command already split in words."""
    r = _Reader(variables, base)
    r.cut = len(argv) > 2000
    r.segment(list(argv)[:2000], 0)
    return r.result()
