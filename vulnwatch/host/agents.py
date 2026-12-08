"""The agents' environment: what agents read as instructions, what runs by itself around them, what they connect to.

Finds and reports, never fixes. Values of env blocks and headers are not read into anything; transcripts are not opened.
Every file is judged on its own: a broken one is listed as not examined and does not hide the others.
"""
import glob
import json
import os
import re
import stat as st
from typing import Callable, Dict, List, Optional, Tuple

from . import limits
from .commands import SCRIPT_EXT, scripts, scripts_of
from .common import program_reasons, run_steps, worst_of
from .context import HostContext
from .fs import TEXT_MAX, ReadError, exists, fold, list_dir, loads, read_text, real_path, resolve, sha256_file, under, walk
from .model import CheckResult, HostEntry
from .patterns import scan
from .redact import LOADER_VARS, digest, fingerprint_text, is_secret_name, redact, redact_argv, safe_url
from .runs import Runs, text_hits

CHECK = "agents"
MAX_FILES = 40_000
MAX_COMMANDS = 300  # hooks, and servers, followed in one file
_UNIT_DEPTH = 20
_BLOB_MAX = 20_000_000
_JSON_MAX = 2_000_000
_CLAUDE_JSON_MAX = 20_000_000  # ~/.claude.json holds the history of every project
_SKIP_DIRS = ("node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build", ".next", "target", "Pods", "vendor", "DerivedData")
# Inside a skill or a plugin everything counts, build folders included; of these, names and sizes.
_SKIP_IN_UNIT = ("node_modules", ".git", "__pycache__", ".venv", "venv")
_SKIPPED_FILES = 5000
_HOMES = (".claude", ".grok", ".gemini", ".cursor", ".agents", ".config/claude", ".config/opencode", ".windsurf")
_PROJECT_HOMES = (".claude", ".grok", ".gemini", ".cursor", ".agents", ".opencode")
_INSTRUCTIONS = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", "GEMINI.md", "SOUL.md", "MEMORY.md",
                 "instructions.md", ".cursorrules", ".windsurfrules")
_PROJECT_INSTRUCTIONS = {fold(n) for n in _INSTRUCTIONS if n not in ("instructions.md", "MEMORY.md")}
_INSTRUCTION_DIRS = ("commands", "agents", "rules", "output-styles", "prompts")
_MEMORY_DIRS = ("memory", "memories")
_CONFIGS = ("settings.json", "settings.local.json", "hooks.json", ".mcp.json", "mcp.json", "mcp_servers.json", "opencode.json",
            "config.toml", "requirements.toml", "managed_config.toml")
_MCP_ONLY = (".claude.json",)
_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "statusLine", "subagentStatusLine",
            "fileSuggestion", "notify")
_TEXT_EXT = (".md", ".mdc", ".mdx", ".txt", ".rules")
_CONFIG_EXT = (".json", ".toml", ".yaml", ".yml")
_RUNNERS = re.compile(r"^(?:npx|bunx|uvx|pipx|pnpx|pnpm|yarn|bun|uv)$")
_PATH_IN_COMMAND = re.compile(r"(?:~|\$HOME|\$\{HOME\})?/[^\s\"'|;&<>()$`]+")
_PINNED = re.compile(r"(?:@|==)v?\d[\w.+-]*$")
_PUBLIC_IP_URL = re.compile(r"^[a-z]+://\d{1,3}(?:\.\d{1,3}){3}(?::|$)")
_LOCAL_URL = re.compile(r"^[a-z]+://(?:localhost|127\.|\[::1\]|10\.|192\.168\.)")
_WORD = re.compile(r"^[A-Za-z0-9_.+@-]{1,64}$")
_EVENT = re.compile(r"^[A-Za-z_]{1,40}$")
_SECRET_HOME = (".netrc", ".npmrc", ".pypirc", ".git-credentials", ".aws/credentials", ".config/gh/hosts.yml", ".docker/config.json",
                ".kube/config", ".grok/auth.json", ".claude/.credentials.json", ".gemini/oauth_creds.json")
_SAMPLE = re.compile(r"\.(?:example|sample|template|dist|defaults?)$", re.IGNORECASE)
_GIT_KEYS = {("core", "hookspath"): ("git_hooks_path", "low"), ("core", "fsmonitor"): ("git_fsmonitor", "medium"),
             ("core", "sshcommand"): ("git_ssh_command", "low"), ("core", "pager"): ("git_runs_program", "info"),
             ("core", "editor"): ("git_runs_program", "info"), ("core", "askpass"): ("git_runs_program", "low"),
             ("core", "gitproxy"): ("git_runs_program", "low"), ("sequence", "editor"): ("git_runs_program", "info"),
             ("gpg", "program"): ("git_runs_program", "low"), ("diff", "external"): ("git_runs_program", "low"),
             ("diff", "command"): ("git_runs_program", "low"), ("diff", "textconv"): ("git_runs_program", "low"),
             ("merge", "driver"): ("git_runs_program", "low"), ("difftool", "cmd"): ("git_runs_program", "info"),
             ("mergetool", "cmd"): ("git_runs_program", "info"), ("uploadpack", "packobjectshook"): ("git_runs_program", "medium"),
             ("remote", "uploadpack"): ("git_runs_program", "low"), ("remote", "receivepack"): ("git_runs_program", "low")}


def program_name(argv: List[str]) -> str:
    """The name of the program in a command: never what follows it, which may hold secrets."""
    for word in (argv[0].split() if argv else []):
        if "=" in word:
            continue
        name = os.path.basename(word)
        return name if _WORD.match(name) and redact(name) == name else "?"
    return "?"


class _Agents:
    def __init__(self, ctx: HostContext, r: CheckResult):
        self.ctx, self.r = ctx, r
        self.done: Dict[object, Optional[str]] = {}
        self.secrets: set = set()
        self.left = MAX_FILES
        self.examined: Dict[Tuple[str, str], int] = {}
        self.git_configs = 0
        self.unresolved: Dict[str, set] = {}
        self.runs = Runs(ctx, r, CHECK)

    # plumbing
    def unseen(self, kind: str, path: str, reason: str) -> None:
        if reason != "missing":
            self.r.unseen.append((kind, path, reason))

    def each(self, kind: str, path: str, fn: Callable, *args) -> None:
        """One file or folder at a time: what breaks on it stays there."""
        try:
            fn(*args)
        except ReadError as e:
            self.unseen(kind, path, e.reason)
            if e.reason == "time":
                self.unfollowed()
        except Exception:  # noqa: BLE001
            self.unseen(kind, path, "error")
            self.r.blind_paths.add(path)
            self.unfollowed()

    def unfollowed(self) -> None:
        """What a file runs is elsewhere and was not looked at: neither the scripts nor what was found in them are gone."""
        self.r.blind_kinds |= {"hook_script", "text_pattern"}

    def spend(self) -> bool:
        self.left -= 1
        if self.left == -1:
            self.unseen("agents", "", "limit")
            self.r.blind = True
        return self.left >= 0

    def entry(self, kind, key, severity="info", name="", path="", fp="", reasons=(), lines=(), detail=(), group="", later="", slot="") -> None:
        self.r.entries.append(HostEntry(CHECK, kind, key, severity, name, path, fp, tuple(reasons), tuple(lines), tuple(detail), group, later,
                                        slot=slot, twin=self.ctx.twin(key, path)))

    def children(self, kind: str, d: str) -> List[os.DirEntry]:
        try:
            return list_dir(resolve(d, self.ctx.guard))
        except ReadError as e:
            self.unseen(kind, d, e.reason)
            return []

    def there(self, kind: str, path: str) -> bool:
        try:
            return exists(path)
        except ReadError as e:
            self.unseen(kind, path, e.reason)
            return False

    # text
    def text(self, kind: str, path: str, context: str, record: bool = False) -> Optional[str]:
        """Scan one file once; returns its fingerprint."""
        try:
            real = resolve(path, self.ctx.guard)
            if is_secret_name(real):
                self.secret(real)
                return None
            if os.path.isdir(real):
                return None
            if real in self.done:
                return self.done[real]
            if not self.spend():
                return None
            text = read_text(real)
            self.done[real] = None
            return limits.timed(limits.FILE, self._text, kind, path, real, text, context, record)
        except ReadError as e:
            self.unseen(kind, path, e.reason)
            return None

    def _text(self, kind: str, path: str, real: str, text: str, context: str, record: bool) -> str:
        fp = self.done[real] = fingerprint_text(text)
        if record:
            self.entry(kind, self.ctx.show(real), "info", os.path.basename(path), real, fp)
        if real not in self.runs.done:  # a script that runs by itself has been judged already, and more severely
            text_hits(self.ctx, self.r, CHECK, real, text, context, False)
        return fp

    def instructions(self, path: str, kind: str = "instructions") -> None:
        if self.there(kind, path):
            self.each(kind, path, self.text, kind, path, "prompt", True)

    def instruction_dir(self, d: str, kind: str = "instructions") -> None:
        if not self.there(kind, d):
            return
        try:
            real = resolve(d, self.ctx.guard)
        except ReadError as e:
            return self.unseen(kind, d, e.reason)
        for what, p in walk(real, self.ctx.guard, 5, 5000, _SKIP_DIRS):
            if what != "file":
                self.unseen(kind, p, what)
            elif p.endswith(_TEXT_EXT):
                self.instructions(p, kind)

    def unit(self, kind: str, path: str, key: str, name: str) -> None:
        """A folder that counts as one thing (a skill, a plugin, a set of tools): scanned whole, one fingerprint."""
        real = resolve(path, self.ctx.guard)
        if not os.path.isdir(real):
            if path.endswith(_TEXT_EXT):
                self.instructions(path)
            elif path.endswith(SCRIPT_EXT):
                self.script(path)
            return
        if real in self.done:
            return
        self.done[real] = None
        parts, skipped = [], []
        for what, p in walk(real, self.ctx.guard, _UNIT_DEPTH, MAX_FILES, (), leaves=_SKIP_IN_UNIT):
            if what == "leaf":
                skipped.append(p)
            elif what != "file":
                self.unseen(kind, p, what)
            else:
                fp: List[Optional[str]] = [None]

                def one(p=p, fp=fp) -> None:
                    fp[0] = self.unit_file(kind, p)
                self.each(kind, p, one)
                parts.append(os.path.relpath(p, real) + "\0" + (fp[0] or ""))
        for d in skipped:
            parts.append(os.path.relpath(d, real) + "\0" + self.outline(d))
        if any(os.path.basename(d) not in (".git", "__pycache__") for d in skipped):
            self.unseen(kind, real, "skipped")
        self.entry(kind, key, "info", name, real, digest(*sorted(parts)))

    def outline(self, d: str) -> str:
        """Names and sizes under a folder of dependencies: enough to notice that something changed."""
        if os.path.basename(d) in (".git", "__pycache__"):
            return ""
        rows = []
        for what, p in walk(d, self.ctx.guard, 12, _SKIPPED_FILES, ()):
            try:
                rows.append("%s %d" % (os.path.relpath(p, d), os.lstat(p).st_size) if what == "file" else "%s %s" % (what, os.path.relpath(p, d)))
            except OSError:
                rows.append(p)
        return digest(*sorted(rows))

    def unit_file(self, kind: str, p: str) -> Optional[str]:
        if is_secret_name(p):
            self.secret(p)
            return None
        low = p.lower()
        if low.endswith(_TEXT_EXT):
            return self.text(kind, p, "prompt")
        if low.endswith(SCRIPT_EXT):
            return self.script(p)
        if low.endswith(_CONFIG_EXT) and os.path.lexists(p) and os.lstat(p).st_size <= TEXT_MAX:
            if os.path.basename(p) in _CONFIGS or os.path.basename(p) == "plugin.json":
                self.config(p, record=False)
            return self.text(kind, p, "script")
        info = os.lstat(p)
        if st.S_ISLNK(info.st_mode):
            return "link " + digest(os.readlink(p))
        if not st.S_ISREG(info.st_mode):
            raise ReadError("not_regular")
        if info.st_mode & 0o111:
            self.ctx.candidate(p, kind)
            if not os.path.splitext(p)[1]:
                return self.text(kind, p, "script")
        return sha256_file(p, _BLOB_MAX)[:16] if info.st_size <= _BLOB_MAX else str(info.st_size)

    def script(self, path: str) -> Optional[str]:
        self.ctx.candidate(path, "script")
        return self.text("script", path, "script")

    # configuration
    def place(self, path: str, project: str = "") -> Tuple[Dict[str, str], Optional[str]]:
        """Variables and starting folder of the commands in a configuration file, as far as they can be known."""
        d = os.path.dirname(path)
        base: Optional[str] = None
        variables = {"HOME": self.ctx.home}
        up, name = os.path.dirname(d), os.path.basename(d)
        if project and os.path.isabs(project):
            base = project
        elif name in _PROJECT_HOMES and up != self.ctx.home:
            base = up
        elif name in ("hooks", ".claude-plugin", ".cursor-plugin") and not under(d, os.path.join(self.ctx.home, ".grok", "hooks")):
            variables.update({v: up for v in ("CLAUDE_PLUGIN_ROOT", "CURSOR_PLUGIN_ROOT", "GROK_PLUGIN_ROOT")})
        elif os.path.basename(path) in (".mcp.json", "mcp.json") and d != self.ctx.home and name not in _PROJECT_HOMES:
            base = d
            variables["CLAUDE_PLUGIN_ROOT"] = d
        if base:
            variables.update({v: base for v in ("CLAUDE_PROJECT_DIR", "GROK_PROJECT_DIR", "GEMINI_PROJECT_DIR", "CURSOR_PROJECT_DIR", "PWD")})
        variables["CLAUDE_CONFIG_DIR"] = d
        return variables, base

    def follow(self, path: str, what: str, find: Callable) -> Tuple[List[Tuple[str, str]], str]:
        """Reasons, and which scripts. Whatever goes wrong with them, the entry that runs them is still written.

        What cannot be resolved is one entry for the whole file: there may be dozens, and all alike."""
        try:
            found = find()
            reasons = self.runs.all("hook_script", path, found)
        except Exception:  # noqa: BLE001
            self.unseen("hook_script", path, "error")
            return [("unread_script", "medium")], ""
        if any(s.path is None and s.token for s in found):
            self.unresolved.setdefault(path, set()).add(what)
        which = digest(*sorted({s.path or "" for s in found}))
        if any(s.path is None and not s.token for s in found):
            return reasons, which  # cut: nobody writes commands that long, and the entry itself says so
        return [x for x in reasons if x[0] != "unresolved_script"], which

    def tell_unresolved(self, path: str) -> None:
        what = self.unresolved.pop(path, None)
        if what:
            fp = digest(*sorted(what))
            self.entry("unresolved", self.ctx.show(path), "medium", os.path.basename(path), path, fp, ("unresolved_script",), (),
                       (("count", str(len(what))),), group=fp, later="low")

    def command(self, path: str, raw: str, event: str, matcher: str, command: str) -> None:
        """One command an agent runs by itself. Its text stays here: only codes, the file and the line go out."""
        reasons = [(h.code, h.severity) for h in scan(command, "exec")]
        for token in _PATH_IN_COMMAND.findall(command)[:10]:
            p = self.ctx.home + token[token.index("/"):] if token.startswith(("~", "$")) else token
            place = self.ctx.suspicious_place(p)
            if not under(p, self.ctx.home) and place in ("temp", "shared", "downloads"):
                reasons.append(("place_" + place, "high"))
        variables, base = self.place(path)
        what = digest(redact(command))
        more, which = self.follow(path, what, lambda: scripts(command, variables, base))
        reasons += more
        # Names are shown: an event is a plain word, whatever else is written there is not.
        name = event if _EVENT.match(event) else "?"
        # The command is part of the key, so that one more is one more and not all of them changed. Another one in the
        # place of this one, under the same event and matcher of the same file, is this one changed: the slot says so.
        # It keeps the id of the one that went, so the command is the fingerprint too: what was ignored was that one.
        slot = "%s|%s|%s" % (self.ctx.show(path), name, digest(redact(matcher)))
        codes = tuple(dict.fromkeys(x for x, _ in reasons))
        self.entry("hook", "%s|%s" % (slot, what), worst_of(s for _, s in reasons), name, path, what, codes, _line(raw, command),
                   group=digest(name, redact(matcher), what, which, *codes), slot=slot)

    def hooks(self, path: str, raw: str, event: str, matcher: str, node) -> None:
        if isinstance(node, dict):
            m = node.get("matcher") if isinstance(node.get("matcher"), str) else matcher
            if isinstance(node.get("command"), str):
                if not self.room("hook", path):
                    return
                self.each("hook", path, limits.timed, limits.PROGRAM, self.command, path, raw, event, m, node["command"])
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    self.hooks(path, raw, event or str(k), m, v)
        elif isinstance(node, list):
            for v in node:
                self.hooks(path, raw, event, matcher, v)
                if self.examined.get(("hook", path), 0) > MAX_COMMANDS:
                    return

    def room(self, kind: str, path: str) -> bool:
        """So many commands in one file are examined; a file with more is itself worth a look."""
        n = self.examined[(kind, path)] = self.examined.get((kind, path), 0) + 1
        if n == MAX_COMMANDS + 1:
            self.unseen(kind, path, "limit")
            self.r.blind_paths.add(path)
            self.unfollowed()
            self.entry("setting", "%s|too_many_commands" % self.ctx.show(path), "medium", os.path.basename(path), path, "", ("too_many_commands",))
        return n <= MAX_COMMANDS

    def mcp(self, path: str, raw: str, scope: str, servers) -> None:
        for name, s in servers.items() if isinstance(servers, dict) else ():
            if isinstance(s, dict) and isinstance(name, str):
                if not self.room("mcp", path):
                    return
                self.each("mcp", path, limits.timed, limits.PROGRAM, self.server, path, raw, scope, name, s)

    def server(self, path: str, raw: str, scope: str, name: str, s: dict) -> None:
        cmd = s.get("command")
        argv = [x for x in cmd if isinstance(x, str)] if isinstance(cmd, list) else [cmd] if isinstance(cmd, str) else []
        argv += [a for a in s.get("args") if isinstance(a, str)] if isinstance(s.get("args"), list) else []
        url = s.get("url") or s.get("httpUrl") or s.get("serverUrl")
        origin = safe_url(url) if isinstance(url, str) else ""
        reasons = [(h.code, h.severity) for h in scan(" ".join(argv), "exec")]
        if argv:
            variables, base = self.place(path, scope)
            reasons += self.follow(path, digest(scope, name, *redact_argv(argv)), lambda: scripts(argv[0], variables, base) if len(argv[0].split()) > 1
                                   else scripts_of(argv, variables, base))[0]
            if os.path.isabs(argv[0]) and not self.ctx.guard.blocked(argv[0]) and os.path.isfile(argv[0]):
                reasons += program_reasons(self.ctx, real_path(argv[0]))
            if _RUNNERS.match(os.path.basename(argv[0])):
                pkg = next((a for a in argv[1:] if not a.startswith("-") and a not in ("run", "exec", "dlx", "x", "tool")), "")
                if pkg and not _PINNED.search(pkg) and not os.path.isabs(pkg):
                    reasons.append(("mcp_unpinned", "info"))
        if origin.startswith("http://") and not _LOCAL_URL.match(origin):
            reasons.append(("mcp_plain_http", "medium"))
        if _PUBLIC_IP_URL.match(origin) and not _LOCAL_URL.match(origin):
            reasons.append(("raw_ip", "medium"))
        names = [sorted(map(str, s[k])) if isinstance(s.get(k), dict) else [] for k in ("env", "headers", "environment")]
        self.entry("mcp", "%s|%s|%s" % (self.ctx.show(path), scope, name), worst_of(x for _, x in reasons), name, path,
                   digest(*redact_argv(argv), "|", origin, names), dict.fromkeys(x for x, _ in reasons), _line(raw, name),
                   (("where", origin or program_name(argv)), ("transport", "remote" if origin else "local")))

    def settings(self, path: str, raw: str, doc: dict) -> None:
        flags: List[Tuple[str, str, str]] = []
        env = doc.get("env")
        names = [k for k in env if isinstance(k, str) and LOADER_VARS.match(k)] if isinstance(env, dict) else []
        if names:
            flags.append(("env_redirect", "medium", ", ".join(sorted(names))))
        perms = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
        if perms.get("defaultMode") == "bypassPermissions" or doc.get("approval_policy") == "never" \
                or doc.get("sandbox_mode") == "danger-full-access":
            flags.append(("bypass_permissions", "medium", ""))
        allow = perms.get("allow") if isinstance(perms.get("allow"), list) else []
        if any(a in ("*", "Bash", "Bash(*)", "Bash(*:*)") for a in allow if isinstance(a, str)):
            flags.append(("broad_allow", "low", ""))
        if isinstance(doc.get("sandbox"), dict) and doc["sandbox"].get("enabled") is False:
            flags.append(("sandbox_off", "low", ""))
        if doc.get("enableAllProjectMcpServers") is True:
            flags.append(("mcp_all_projects", "low", ""))
        for code, severity, what in flags:
            self.entry("setting", "%s|%s" % (self.ctx.show(path), code), severity, os.path.basename(path), path, digest(what), (code,),
                       (), (("names", what),) if what else ())
        for key in _HELPERS:
            v = doc.get(key)
            v = v.get("command") if isinstance(v, dict) else " ".join(x for x in v if isinstance(x, str)) if isinstance(v, list) else v
            if isinstance(v, str) and v:
                self.each("hook", path, self.command, path, raw, key, "", v)

    def config(self, path: str, mcp_only: bool = False, record: bool = True) -> None:
        if self.there("config", path):
            self.each("config", path, self._config, path, mcp_only, record)

    def _config(self, path: str, mcp_only: bool, record: bool) -> None:
        real = resolve(path, self.ctx.guard)
        if ("config", real) in self.done or not self.spend():
            return
        raw = read_text(real, _CLAUDE_JSON_MAX if mcp_only else _JSON_MAX)
        self.done[("config", real)] = None
        try:
            doc, shape = limits.timed(limits.FILE, _understand, real, raw, not mcp_only)
        except ValueError:
            # What it said yesterday is not gone: it cannot be read.
            self.unfollowed()
            self.unseen("config", real, "malformed")
            return
        if not isinstance(doc, dict):
            return
        for key in ("mcpServers", "mcp_servers", "mcp", "servers"):
            node = doc.get(key)
            if key == "mcp" and isinstance(node, dict) and isinstance(node.get("servers"), dict):
                node = node["servers"]
            self.mcp(real, raw, "", node)
        projects = doc.get("projects")
        for proj, node in projects.items() if isinstance(projects, dict) else ():
            if isinstance(node, dict):
                self.mcp(real, raw, str(proj), node.get("mcpServers"))
        if not mcp_only:
            self.hooks(real, raw, "", "", doc.get("hooks"))
            self.settings(real, raw, doc)
        self.tell_unresolved(real)
        if record and not mcp_only:
            self.entry("config", self.ctx.show(real), "info", os.path.basename(path), real, shape)

    # places
    def home(self, h: str, project: bool = False) -> None:
        if not self.there("agents", h):
            return
        try:
            real = resolve(h, self.ctx.guard)
            if os.path.isdir(real):
                list_dir(real)
        except ReadError as e:
            return self.unseen("agents", h, e.reason)
        if ("home", real) in self.done or not os.path.isdir(real):
            return
        self.done[("home", real)] = None
        for name in _CONFIGS:
            self.config(os.path.join(real, name))
        for name in _MCP_ONLY:
            self.config(os.path.join(real, name), mcp_only=True)
        for name in _INSTRUCTIONS:
            self.instructions(os.path.join(real, name))
        for name in _INSTRUCTION_DIRS:
            self.instruction_dir(os.path.join(real, name))
        for name in _MEMORY_DIRS:
            self.instruction_dir(os.path.join(real, name), "agent_memory")
        for e in self.children("hook", os.path.join(real, "hooks")):
            if e.name.endswith(".json"):
                self.config(e.path)
        for name, kind in (("hooks", "hook_dir"), ("tools", "tools"), ("scripts", "tools")):
            d = os.path.join(real, name)
            if os.path.isdir(d):
                self.each(kind, d, self.unit, kind, d, self.ctx.show(d), name)
        for e in self.children("skill", os.path.join(real, "skills")):
            if e.name not in (".git", ".DS_Store"):
                p = os.path.join(real, "skills", e.name)
                self.each("skill", p, self.unit, "skill", e.path, self.ctx.show(p), e.name)
        self.plugins(os.path.join(real, "plugins", "cache"), 2)
        self.plugins(os.path.join(real, "installed-plugins"), 1)
        if os.path.basename(real) == ".gemini":
            self.plugins(os.path.join(real, "extensions"), 1)
        if not project:
            for e in self.children("instructions", os.path.join(real, "projects")):
                if e.is_dir(follow_symlinks=False):
                    self.instruction_dir(os.path.join(e.path, "memory"), "agent_memory")

    def configured(self, pattern: str) -> None:
        """A place of the owner's own (config: host.agent_paths, globs allowed): a folder of an agent, or a single file."""
        for p in sorted(glob.glob(pattern)):
            self.each("agents", p, self.one_place, p)

    def one_place(self, p: str) -> None:
        resolve(p, self.ctx.guard)
        if os.path.isfile(p):
            if p.endswith((".json", ".toml")):
                self.config(p)
            elif p.endswith(_TEXT_EXT):
                self.instructions(p)
            else:
                self.runs.one("hook_script", p)
            return
        self.home(p)
        for name in _PROJECT_HOMES:
            self.home(os.path.join(p, name), project=True)
        for e in self.children("agents", p):
            if not e.is_file(follow_symlinks=False):
                continue
            if is_secret_name(e.path):
                self.secret(e.path)
            elif e.name.lower().endswith(SCRIPT_EXT):
                self.runs.one("hook_script", e.path)
            elif e.name.endswith((".json", ".toml")) and e.stat(follow_symlinks=False).st_size <= _JSON_MAX:
                self.config(e.path, record=False)

    def plugins(self, base: str, levels: int) -> None:
        for e in self.children("plugin_dir", base):
            if not e.is_dir() or e.name.startswith((".", "temp_")):
                continue
            if levels > 1:
                self.plugins(e.path, levels - 1)
            else:
                self.each("plugin_dir", e.path, self.unit, "plugin_dir", e.path, self.ctx.show(e.path), e.name)

    # git
    def repo(self, d: str) -> None:
        git = os.path.join(d, ".git")
        if os.path.isfile(git) and not os.path.islink(git):  # a worktree or a submodule: the real folder is elsewhere
            m = re.match(r"gitdir:\s*(.+)", read_text(git, 10_000))
            if not m:
                return
            git = os.path.normpath(os.path.join(d, m.group(1).strip()))
            common = os.path.join(git, "commondir")
            if os.path.isfile(common):
                git = os.path.normpath(os.path.join(git, read_text(common, 10_000).strip()))
        for h in (os.path.join(git, "hooks"), os.path.join(d, ".husky"), os.path.join(d, ".githooks")):
            self.each("git_hook", h, self.git_hooks, h)
        self.each("git_config", os.path.join(git, "config"), limits.timed, limits.PROGRAM, self.git_config, os.path.join(git, "config"), d)
        self.submodules(os.path.join(git, "modules"), d, 0)

    def submodules(self, folder: str, d: str, depth: int) -> None:
        if depth > 6 or not os.path.isdir(folder):
            return
        for e in self.children("git_hook", folder):
            if e.is_dir(follow_symlinks=False):
                if os.path.lexists(os.path.join(e.path, "HEAD")):
                    self.each("git_hook", e.path, self.git_hooks, os.path.join(e.path, "hooks"))
                    self.each("git_config", e.path, limits.timed, limits.PROGRAM, self.git_config, os.path.join(e.path, "config"), d)
                    self.submodules(os.path.join(e.path, "modules"), d, depth + 1)
                else:
                    self.submodules(e.path, d, depth + 1)
                    if e.name == "hooks":
                        self.each("git_hook", e.path, self.git_hooks, e.path)

    def git_hooks(self, folder: str) -> None:
        real = resolve(folder, self.ctx.guard)
        if not os.path.isdir(real) or ("git_hooks", real) in self.done:
            return
        self.done[("git_hooks", real)] = None
        for e in self.children("git_hook", real):
            if e.is_file(follow_symlinks=False) and not e.name.endswith((".sample", ".md")) and not e.name.startswith("."):
                self.each("git_hook", e.path, limits.timed, limits.FILE, self.git_hook, e.path)

    def git_hook(self, path: str) -> None:
        if is_secret_name(path):
            return self.secret(path)
        self.ctx.candidate(path, "git_hook")
        text = read_text(path)
        self.done[path] = fingerprint_text(text)
        hs = scan(text, "exec")
        reasons = [(h.code, h.severity) for h in hs]
        if "\0" in text[:512]:
            reasons.append(("binary_hook", "medium"))
        self.entry("git_hook", self.ctx.show(path), worst_of(s for _, s in reasons), os.path.basename(path), path, fingerprint_text(text),
                   dict.fromkeys(x for x, _ in reasons), tuple(h.line for h in hs)[:20])

    def git_config(self, path: str, base: str = "", depth: int = 0) -> None:
        if not exists(path):
            return
        real = resolve(path, self.ctx.guard)
        if ("git_config", real, base) in self.done:
            return
        self.git_configs += 1
        if depth > 5 or self.git_configs > 5000:
            raise ReadError("limit")
        self.done[("git_config", real, base)] = None
        section = ""
        for n, line in enumerate(read_text(real).splitlines(), 1):
            m = re.match(r'^\s*\[\s*([\w.-]+)(?:\s+"[^"]*")?\s*\]', line)
            if m:
                section = m.group(1).lower()
                line = line[m.end():]
            kv = re.match(r"^\s*([\w-]+)\s*=\s*(.*)$", line)
            if kv:
                self.git_value(real, base, depth, section, kv.group(1).lower(), _git_value(kv.group(2)), n)

    def git_value(self, path: str, base: str, depth: int, section: str, key: str, value: str, n: int) -> None:
        if section in ("include", "includeif") and key == "path":
            target = self.ctx.home + value[1:] if value.startswith("~/") else os.path.join(os.path.dirname(path), value)
            self.each("git_config", target, self.git_config, os.path.normpath(target), base, depth + 1)
            return
        code, severity = _GIT_KEYS.get((section, key), ("", ""))
        if section.startswith("gpg") and key == "program":
            code, severity = "git_runs_program", "low"
        if key == "fsmonitor" and value.lower() in ("true", "false", ""):
            return
        if section == "filter" and key in ("clean", "smudge", "process") and not value.startswith("git-lfs"):
            code, severity = "git_filter", "low"
        if section in ("alias", "credential") and value.startswith("!"):
            code, severity = ("git_shell_alias" if section == "alias" else "git_credential_command"), "info"
        if code == "git_hooks_path" and (base or value.startswith(("~/", "/"))):
            folder = os.path.normpath(os.path.join(base, self.ctx.home + value[1:] if value.startswith("~/") else value))
            self.each("git_hook", folder, self.git_hooks, folder)
        if not code:
            return
        reasons = [(code, severity)] + [(h.code, h.severity) for h in scan(value, "exec")]
        if code != "git_hooks_path":
            found = scripts(value.lstrip("!"), {"HOME": self.ctx.home}, base or None)
            reasons += self.runs.all("hook_script", path, [s for s in found if s.path and os.path.isfile(s.path)])
            reasons += [("place_" + p, "high") for s in found if s.path for p in [self.ctx.suspicious_place(s.path)] if p in ("temp", "shared", "downloads")]
        self.entry("git_config", "%s|%s.%s|%s" % (self.ctx.show(path), section, key, digest(redact(value))), worst_of(s for _, s in reasons),
                   "%s.%s" % (section, key), path, "", dict.fromkeys(x for x, _ in reasons), (n,))

    def project(self, root: str) -> None:
        max_depth = self.ctx.cfg.lockfile_max_depth
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            if self.ctx.guard.blocked(real_path(d)):
                self.unseen("agents", d, "protected")
                continue
            for e in self.children("agents", d):
                self.each("agents", e.path, self.project_entry, e, d, depth, max_depth, stack)

    def project_entry(self, e: os.DirEntry, d: str, depth: int, max_depth: int, stack: list) -> None:
        if fold(e.name) in _PROJECT_INSTRUCTIONS:
            self.instructions(e.path)
        elif e.name == ".mcp.json":
            self.config(e.path)
        elif e.name in _PROJECT_HOMES:
            self.home(e.path, project=True)
        elif e.name in (".git", ".husky", ".githooks"):
            if ("repo", d) not in self.done:
                self.done[("repo", d)] = None
                self.repo(d)
        elif e.name == ".github":
            self.instructions(os.path.join(e.path, "copilot-instructions.md"))
        elif e.name == ".vscode":
            limits.timed(limits.FILE, self.editor_tasks, os.path.join(e.path, "tasks.json"))
        elif e.is_file(follow_symlinks=False) and is_secret_name(e.path):
            self.secret(e.path)
        elif e.is_dir(follow_symlinks=False) and not e.name.startswith(".") and e.name not in _SKIP_DIRS and depth < max_depth:
            stack.append((e.path, depth + 1))

    def editor_tasks(self, path: str) -> None:
        text = read_text(path)
        if "folderOpen" in text:
            hs = scan(text, "exec")
            self.entry("auto_task", self.ctx.show(path), worst_of(["low"] + [h.severity for h in hs]), "tasks.json", path,
                       fingerprint_text(text), dict.fromkeys(["runs_on_open"] + [h.code for h in hs]), tuple(h.line for h in hs)[:20])

    # secrets: path and permissions only
    def secret(self, path: str) -> None:
        if path in self.secrets or _SAMPLE.search(path):
            return
        try:
            info = os.lstat(path)
        except OSError:
            return
        if not st.S_ISREG(info.st_mode):
            return
        self.secrets.add(path)
        loose = bool(info.st_mode & 0o077)
        name = os.path.basename(path).lower()
        severity = "info"
        if loose and not name.startswith((".env", ".npmrc")):
            severity = "low" if name.endswith((".pem", ".key", ".json", ".txt", ".yml", ".yaml", ".toml", ".csv")) else "medium"
        mode = "%04o" % st.S_IMODE(info.st_mode)
        self.entry("secret", self.ctx.show(path), severity, os.path.basename(path), path, mode, ("loose_mode",) if loose else (),
                   (), (("mode", mode),))

    def home_secrets(self) -> None:
        for rel in _SECRET_HOME:
            self.secret(self.ctx.user(rel))
        for e in self.children("secret", self.ctx.user(".ssh")):
            if is_secret_name(e.path):
                self.secret(e.path)


def _git_value(value: str) -> str:
    """Without the comment at its end and the quotes around it."""
    out, quoted, k = [], False, 0
    while k < len(value) and len(out) < 4000:
        ch = value[k]
        if ch == "\\" and k + 1 < len(value):
            out.append(value[k + 1])
            k += 2
            continue
        if ch == '"':
            quoted = not quoted
        elif ch in "#;" and not quoted:
            break
        else:
            out.append(ch)
        k += 1
    return "".join(out).strip()


def _line(raw: str, text: str) -> Tuple[int, ...]:
    for needle in (json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1], text[:40]):
        i = raw.find(needle) if needle else -1
        if i >= 0:
            return (raw.count("\n", 0, i) + 1,)
    return ()


# A string always ends, at the end of the file at the latest: nothing is tried twice.
_JSON_TOKEN = re.compile(r'"(?:\\.|[^"\\])*(?:"|\\?\Z)|//[^\n]*|/\*|,(?=[ \t\r\n]{0,200}[}\]])', re.DOTALL)


def no_comments(raw: str) -> str:
    """JSON with comments and trailing commas, as editors accept it. Plain JSON goes through untouched. One pass."""
    try:
        loads(raw)
        return raw
    except ValueError:
        pass
    raw = _drop(raw, True)
    return _drop(raw, False)


def _drop(raw: str, comments: bool) -> str:
    out, pos = [], 0
    while True:
        m = _JSON_TOKEN.search(raw, pos)
        if m is None:
            out.append(raw[pos:])
            return "".join(out)
        tok = m.group(0)
        keep = tok.startswith('"') or (tok == ",") == comments
        out.append(raw[pos:m.end()] if keep else raw[pos:m.start()])
        pos = m.end()
        if tok == "/*" and comments:
            end = raw.find("*/", pos)
            if end < 0:
                return "".join(out)
            pos = end + 2


def _shape(o, key: str = ""):
    """The configuration with every env and header value, and everything that looks like a secret, taken out."""
    if isinstance(o, dict):
        if key in ("env", "headers", "environment", "oauthAccount"):
            return sorted(map(str, o))
        return {str(k): _shape(v, str(k)) for k, v in o.items()}
    if isinstance(o, list):
        return [_shape(v) for v in o]
    if isinstance(o, str):
        return redact("%s=%s" % (key, o) if key else o)
    return o


def _understand(path: str, raw: str, whole: bool = True) -> Tuple[object, str]:
    """What a configuration says and, if the `whole` of it counts, its fingerprint."""
    if path.endswith(".toml"):
        return parse_toml(raw), fingerprint_text(raw)
    doc = loads(no_comments(raw))
    return doc, digest(json.dumps(_shape(doc), sort_keys=True)) if whole else ""


_TOML_KEY = r"(?:\"[^\"]*\"|'[^']*'|[\w-]+)"
_TOML_SECTION = re.compile(r"^\s*\[\[?\s*(%s(?:\s*\.\s*%s)*)\s*\]\]?\s*(?:#.*)?$" % (_TOML_KEY, _TOML_KEY))
_TOML_KV = re.compile(r"^\s*(%s(?:\s*\.\s*%s)*)\s*=\s*(.*)$" % (_TOML_KEY, _TOML_KEY))
_TOML_STR = re.compile(r"\"((?:\\.|[^\"\\])*)(?:\"|\\?$)|'([^']*)(?:'|$)")
_TOML_PAIR = re.compile(r"(?<![\w-])(%s)[ \t]{0,50}=[ \t]{0,50}(\"(?:\\.|[^\"\\])*(?:\"|\\?$)|'[^']*(?:'|$))" % _TOML_KEY)


def _toml_value(v: str):
    v = v.strip()
    if v.startswith("["):
        return [_toml_str(m) for m in _TOML_STR.finditer(v)]
    m = _TOML_STR.match(v)
    if m:
        return _toml_str(m)
    if v.startswith("{"):
        return {k.strip("\"'"): _toml_str(m) for k, m in
                ((x.group(1), _TOML_STR.match(x.group(2))) for x in _TOML_PAIR.finditer(v))
                if m}
    return {"true": True, "false": False}.get(v.split("#")[0].strip(), v)


def _toml_str(m) -> str:
    if m.group(1) is None:
        return m.group(2)
    try:
        return json.loads('"%s"' % m.group(1))
    except ValueError:
        return m.group(1)


def parse_toml(text: str) -> dict:
    """Enough TOML for agents' settings: sections, strings, flat arrays and inline tables. Anything else stays text."""
    root: dict = {}
    cur = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if line.lstrip().startswith("#"):
            continue
        sec = _TOML_SECTION.match(line)
        if sec:
            cur = root
            for part in re.findall(_TOML_KEY, sec.group(1)):
                nxt = cur.setdefault(part.strip("\"'"), {})
                cur = nxt if isinstance(nxt, dict) else {}
            if line.lstrip().startswith("[["):
                # Arrays of tables: every element is kept, under its own number.
                cur = cur.setdefault("#%d" % i, {})
            continue
        kv = _TOML_KV.match(line)
        if not kv:
            continue
        value = kv.group(2)
        if value.lstrip().startswith("["):
            parts, open_, size = [value], value.count("[") - value.count("]"), len(value)
            while open_ > 0 and i < len(lines) and len(parts) < 500 and size < 100_000:
                parts.append(lines[i])
                open_ += lines[i].count("[") - lines[i].count("]")
                size += len(lines[i])
                i += 1
            value = " ".join(parts)
        names = [p.strip("\"'") for p in re.findall(_TOML_KEY, kv.group(1))]
        target = cur
        for part in names[:-1]:
            nxt = target.setdefault(part, {})
            target = nxt if isinstance(nxt, dict) else {}
        target[names[-1]] = _toml_value(value)
    return root


def check(ctx: HostContext, r: Optional[CheckResult] = None) -> CheckResult:
    r = CheckResult(CHECK) if r is None else r
    a = _Agents(ctx, r)

    def homes() -> None:
        for rel in _HOMES:
            a.home(ctx.user(rel))
        a.config(ctx.user(".claude.json"), mcp_only=True)
        a.config(ctx.user(".mcp.json"))
        for name in ("CLAUDE.md", "AGENTS.md", "GEMINI.md"):
            a.instructions(ctx.user(name))
        a.config(ctx.user("Library/Application Support/Claude/claude_desktop_config.json"))

    def configured() -> None:
        for pattern in ctx.cfg.host.agent_paths:
            a.configured(pattern)

    def projects() -> None:
        for root in ctx.cfg.lockfile_roots:
            if os.path.isdir(root) and not os.path.islink(root):
                a.project(root)

    def git() -> None:
        for rel in (".gitconfig", ".config/git/config"):
            a.each("git_config", ctx.user(rel), limits.timed, limits.PROGRAM, a.git_config, ctx.user(rel))

    run_steps(r, [("agents", homes), ("agents", configured), ("agents", projects), ("git_config", git), ("secret", a.home_secrets)])
    return r
