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
_ASSIGN = re.compile(r"^[A-Za-z_]\w*=")
_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)(?::-[^}]*)?\}|([A-Za-z_]\w*))")
_RUN_WORDS = {"run", "exec", "x", "dlx", "tool"}
_MAX = 20_000
_MAX_SCRIPTS = 50


class Script(NamedTuple):
    token: str            # as it was written: it may hold anything, it is never shown
    path: Optional[str]   # None: it runs, but where it is cannot be told


def expand(token: str, variables: Dict[str, str]) -> Optional[str]:
    if token.startswith("~/") or token == "~":
        token = "$HOME" + token[1:]
    out = _VAR.sub(lambda m: variables.get(m.group(1) or m.group(2), "\0"), token)
    return None if "\0" in out or "$" in out or "`" in out else out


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
        self.variables, self.base = variables, base
        self.found: List[Script] = []

    def add(self, token: str) -> None:
        p = expand(token, self.variables)
        if p is not None and not os.path.isabs(p):
            p = os.path.join(self.base, p) if self.base else None
        s = Script(token, os.path.normpath(p) if p else None)
        if s not in self.found and len(self.found) < _MAX_SCRIPTS:
            self.found.append(s)

    def command(self, command: str, depth: int = 0) -> None:
        for words in _segments(command)[:500]:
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
        if name == "cd" and args:
            p = expand(args[0], self.variables)
            self.base = os.path.join(self.base or "", p) if p and (os.path.isabs(p) or self.base) else None
            return
        if INTERPRETERS.match(name):
            self.interpreter(name, args, stdin, depth)
        elif _looks_like_path(prog) or prog.startswith("$"):
            self.add(prog)
        for a in args:
            if a.endswith(SCRIPT_EXT) and _looks_like_path(a) and not a.startswith("-") and name not in ("curl", "wget", "echo", "git", "grep", "cp", "rm"):
                self.add(a)

    def interpreter(self, name: str, args: Sequence[str], stdin: str, depth: int) -> None:
        shell = bool(SHELLS.match(name))
        k = 0
        while k < len(args):
            a = args[k]
            if shell and re.match(r"^-\w*c$", a):
                if k + 1 < len(args) and depth < 3:
                    self.command(args[k + 1], depth + 1)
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
    return r.found


def scripts_of(argv: Sequence[str], variables: Dict[str, str], base: Optional[str]) -> List[Script]:
    """The same for a command already split in words."""
    r = _Reader(variables, base)
    r.segment(list(argv)[:2000], 0)
    return r.found
