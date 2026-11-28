"""The agents' environment: what agents read as instructions, what runs by itself around them, what they connect to.

Finds and reports, never fixes. Values of env blocks and headers are not read into anything; transcripts are not opened.
"""
import glob
import json
import os
import re
import stat as st
from typing import Dict, List, Optional, Tuple

from .common import program_reasons, run_steps, worst_of
from .context import HostContext
from .fs import TEXT_MAX, ReadError, list_dir, open_regular, read_text, resolve, sha256_file, under, walk
from .model import CheckResult, HostEntry
from .patterns import fingerprint, scan
from .redact import digest, fingerprint_text, is_secret_name, redact, redact_argv, safe_url
from .sign import system_path

CHECK = "agents"
MAX_FILES = 40_000
_UNIT_DEPTH = 8
_BLOB_MAX = 20_000_000
_JSON_MAX = 20_000_000
_SKIP_DIRS = ("node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build", ".next", "target", "Pods", "vendor", "DerivedData")
_HOMES = (".claude", ".grok", ".gemini", ".cursor", ".agents", ".config/claude", ".config/opencode", ".windsurf")
_PROJECT_HOMES = (".claude", ".grok", ".gemini", ".cursor", ".agents", ".opencode")
_INSTRUCTIONS = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", "GEMINI.md", "SOUL.md", "MEMORY.md",
                 "instructions.md", ".cursorrules", ".windsurfrules")
_INSTRUCTION_DIRS = ("commands", "agents", "rules", "output-styles", "prompts")
_MEMORY_DIRS = ("memory", "memories")
_CONFIGS = ("settings.json", "settings.local.json", "hooks.json", ".mcp.json", "mcp.json", "mcp_servers.json", "opencode.json",
            "config.toml", "requirements.toml", "managed_config.toml")
_MCP_ONLY = (".claude.json",)
_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "statusLine", "subagentStatusLine",
            "fileSuggestion", "notify")
_TEXT_EXT = (".md", ".mdc", ".mdx", ".txt", ".rules")
_SCRIPT_EXT = (".sh", ".bash", ".zsh", ".fish", ".command", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".rb", ".pl", ".php",
               ".applescript", ".scpt")
_CONFIG_EXT = (".json", ".toml", ".yaml", ".yml")
_ENV_REDIRECT = re.compile(
    r"^(?:[A-Z][A-Z0-9_]*_(?:BASE_URL|API_BASE|API_URL|ENDPOINT)|(?:HTTPS?|ALL)_PROXY|NODE_OPTIONS|"
    r"NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS|DYLD_\w+|LD_PRELOAD|BASH_ENV|GIT_SSH_COMMAND|PYTHONSTARTUP|PERL5OPT|RUBYOPT)$")
_RUNNERS = re.compile(r"^(?:npx|bunx|uvx|pipx|pnpx|pnpm|yarn|bun|uv)$")
_PATH_IN_COMMAND = re.compile(r"(?:~|\$HOME|\$\{HOME\})?/[^\s\"'|;&<>()$`]+")
_PINNED = re.compile(r"(?:@|==)v?\d[\w.+-]*$")
_PUBLIC_IP_URL = re.compile(r"^[a-z]+://\d{1,3}(?:\.\d{1,3}){3}(?::|$)")
_LOCAL_URL = re.compile(r"^[a-z]+://(?:localhost|127\.|\[::1\]|10\.|192\.168\.)")
_SECRET_HOME = (".netrc", ".npmrc", ".pypirc", ".git-credentials", ".aws/credentials", ".config/gh/hosts.yml", ".docker/config.json",
                ".kube/config", ".grok/auth.json", ".claude/.credentials.json", ".gemini/oauth_creds.json")
_SAMPLE = re.compile(r"\.(?:example|sample|template|dist|defaults?)$", re.IGNORECASE)
_BUMP = {"low": "medium", "medium": "high"}
_GIT_KEYS = {("core", "hookspath"): ("git_hooks_path", "low"), ("core", "fsmonitor"): ("git_fsmonitor", "medium"),
             ("core", "sshcommand"): ("git_ssh_command", "low")}


class _Agents:
    def __init__(self, ctx: HostContext, r: CheckResult):
        self.ctx, self.r = ctx, r
        self.done: Dict[object, Optional[str]] = {}
        self.secrets: set = set()
        self.left = MAX_FILES

    # plumbing
    def unseen(self, kind: str, path: str, reason: str) -> None:
        if reason != "missing" and (kind, path, reason) not in self.r.unseen:
            self.r.unseen.append((kind, path, reason))

    def spend(self) -> bool:
        self.left -= 1
        if self.left == -1:
            self.unseen("agents", "", "limit")
        return self.left >= 0

    def entry(self, kind, key, severity="info", name="", path="", fp="", reasons=(), lines=(), detail=()) -> None:
        self.r.entries.append(HostEntry(CHECK, kind, key, severity, name, path, fp, tuple(reasons), tuple(lines), tuple(detail)))

    def children(self, kind: str, d: str) -> List[os.DirEntry]:
        try:
            return list_dir(resolve(d, self.ctx.guard))
        except ReadError as e:
            self.unseen(kind, d, e.reason)
            return []

    # text
    def hits(self, path: str, text: str, context: str, auto: bool) -> None:
        found: Dict[str, List] = {}
        for h in scan(text, context):
            found.setdefault(h.code, []).append(h)
        for code, hs in sorted(found.items()):
            severity = worst_of(h.severity for h in hs)
            self.entry("text_pattern", "%s|%s" % (self.ctx.show(path), code), _BUMP.get(severity, severity) if auto else severity,
                       os.path.basename(path), path, fingerprint(text, hs), (code,), tuple(h.line for h in hs)[:20])

    def text(self, kind: str, path: str, context: str, auto: bool = False, record: bool = False) -> Optional[str]:
        """Scan one file once; returns its fingerprint. `auto` is for scripts that run without anyone asking."""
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
        except ReadError as e:
            self.unseen(kind, path, e.reason)
            return None
        fp = self.done[real] = fingerprint_text(text)
        if record:
            self.entry(kind, self.ctx.show(real), "info", os.path.basename(path), real, fp)
        self.hits(real, text, context, auto)
        return fp

    def instructions(self, path: str, kind: str = "instructions") -> None:
        if os.path.lexists(path):
            self.text(kind, path, "prompt", record=True)

    def instruction_dir(self, d: str, kind: str = "instructions") -> None:
        if not os.path.lexists(d):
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

    def unit(self, kind: str, path: str, key: str, name: str, auto: bool = False) -> None:
        """A folder that counts as one thing (a skill, a plugin, a set of tools): scanned whole, one fingerprint."""
        try:
            real = resolve(path, self.ctx.guard)
        except ReadError as e:
            return self.unseen(kind, path, e.reason)
        if not os.path.isdir(real):
            if path.endswith(_TEXT_EXT):
                self.instructions(path)
            elif path.endswith(_SCRIPT_EXT):
                self.script(path, auto)
            return
        if real in self.done:
            return
        self.done[real] = None
        parts = []
        for what, p in walk(real, self.ctx.guard, _UNIT_DEPTH, MAX_FILES, _SKIP_DIRS):
            if what != "file":
                self.unseen(kind, p, what)
                continue
            fp = self.unit_file(kind, p, auto)
            parts.append(os.path.relpath(p, real) + "\0" + (fp or ""))
        self.entry(kind, key, "info", name, real, digest(*sorted(parts)))

    def unit_file(self, kind: str, p: str, auto: bool) -> Optional[str]:
        if is_secret_name(p):
            self.secret(p)
            return None
        low = p.lower()
        if low.endswith(_TEXT_EXT):
            return self.text(kind, p, "prompt")
        if low.endswith(_SCRIPT_EXT):
            return self.script(p, auto)
        if low.endswith(_CONFIG_EXT) and os.path.lexists(p) and os.lstat(p).st_size <= TEXT_MAX:
            if os.path.basename(p) in _CONFIGS or os.path.basename(p) == "plugin.json":
                self.config(p, record=False)
            return self.text(kind, p, "script")
        try:
            info = os.lstat(p)
            if st.S_ISLNK(info.st_mode):
                return None
            if info.st_mode & 0o111:
                self.ctx.candidate(p, kind)
                if not os.path.splitext(p)[1]:
                    return self.text(kind, p, "script", auto)
            return sha256_file(p, _BLOB_MAX)[:16] if info.st_size <= _BLOB_MAX else str(info.st_size)
        except (OSError, ReadError) as e:
            self.unseen(kind, p, getattr(e, "reason", "error"))
            return None

    def script(self, path: str, auto: bool) -> Optional[str]:
        self.ctx.candidate(path, "script")
        return self.text("script", path, "script", auto)

    # configuration
    def command(self, path: str, raw: str, event: str, matcher: str, command: str) -> None:
        """One command an agent runs by itself. Its text stays here: only codes, the file and the line go out."""
        reasons = [(h.code, h.severity) for h in scan(command, "exec")]
        for token in _PATH_IN_COMMAND.findall(command)[:10]:
            p = self.ctx.home + token[token.index("/"):] if token.startswith(("~", "$")) else token
            if not under(p, self.ctx.home) and self.ctx.suspicious_place(p) in ("temp", "shared", "downloads"):
                reasons.append(("place_" + self.ctx.suspicious_place(p), "high"))
            if not system_path(p, self.ctx.root) and (p.lower().endswith(_SCRIPT_EXT) or not os.path.splitext(p)[1]):
                self.referenced(p)
        key = "%s|%s|%s|%s" % (self.ctx.show(path), event, matcher, digest(redact(command)))
        self.entry("hook", key, worst_of(s for _, s in reasons), event, path, "", dict.fromkeys(x for x, _ in reasons),
                   _line(raw, command))

    def referenced(self, p: str) -> None:
        """A script named by a hook or by an MCP server: it runs without anyone asking."""
        try:
            real = resolve(p, self.ctx.guard)
            if os.path.isdir(real):
                return
            if is_secret_name(real):
                return self.secret(real)
            fd = open_regular(real, 1 << 40)
            try:
                binary = b"\0" in os.read(fd, 512)
            finally:
                os.close(fd)
        except (OSError, ReadError) as e:
            return self.unseen("hook_script", p, getattr(e, "reason", "error"))
        self.ctx.candidate(real, "hook")
        if not binary:  # of a binary only the hash is compared
            self.text("hook_script", real, "script", auto=True, record=True)

    def hooks(self, path: str, raw: str, event: str, matcher: str, node) -> None:
        if isinstance(node, dict):
            m = node.get("matcher") if isinstance(node.get("matcher"), str) else matcher
            if isinstance(node.get("command"), str):
                self.command(path, raw, event, m, node["command"])
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    self.hooks(path, raw, event or str(k), m, v)
        elif isinstance(node, list):
            for v in node:
                self.hooks(path, raw, event, matcher, v)

    def mcp(self, path: str, raw: str, scope: str, servers) -> None:
        for name, s in servers.items() if isinstance(servers, dict) else ():
            if not isinstance(s, dict) or not isinstance(name, str):
                continue
            cmd = s.get("command")
            argv = [x for x in cmd if isinstance(x, str)] if isinstance(cmd, list) else [cmd] if isinstance(cmd, str) else []
            argv += [a for a in s.get("args") if isinstance(a, str)] if isinstance(s.get("args"), list) else []
            url = s.get("url") or s.get("httpUrl") or s.get("serverUrl")
            origin = safe_url(url) if isinstance(url, str) else ""
            reasons = [(h.code, h.severity) for h in scan(" ".join(argv), "exec")]
            if argv:
                if os.path.isabs(argv[0]) and not self.ctx.guard.blocked(argv[0]) and os.path.isfile(argv[0]):
                    real = os.path.realpath(argv[0])
                    reasons += program_reasons(self.ctx, real)
                    self.ctx.candidate(real, "mcp")
                for a in argv[1:]:
                    if os.path.isabs(a) and a.lower().endswith(_SCRIPT_EXT):
                        self.referenced(a)
                if _RUNNERS.match(os.path.basename(argv[0])):
                    pkg = next((a for a in argv[1:] if not a.startswith("-") and a not in ("run", "exec", "dlx", "x", "tool")), "")
                    if pkg and not _PINNED.search(pkg) and not os.path.isabs(pkg):
                        reasons.append(("mcp_unpinned", "info"))
            if origin.startswith("http://") and not _LOCAL_URL.match(origin):
                reasons.append(("mcp_plain_http", "medium"))
            if _PUBLIC_IP_URL.match(origin) and not _LOCAL_URL.match(origin):
                reasons.append(("raw_ip", "medium"))
            names = [sorted(map(str, s[k])) if isinstance(s.get(k), dict) else [] for k in ("env", "headers", "environment")]
            where = origin or (os.path.basename(argv[0]) if argv else "?")
            self.entry("mcp", "%s|%s|%s" % (self.ctx.show(path), scope, name), worst_of(x for _, x in reasons), name, path,
                       digest(*redact_argv(argv), "|", origin, names), dict.fromkeys(x for x, _ in reasons), _line(raw, name),
                       (("where", where), ("transport", "remote" if origin else "local")))

    def settings(self, path: str, raw: str, doc: dict) -> None:
        flags: List[Tuple[str, str, str]] = []
        env = doc.get("env")
        names = [k for k in env if isinstance(k, str) and _ENV_REDIRECT.match(k)] if isinstance(env, dict) else []
        if names:
            flags.append(("env_redirect", "medium", ", ".join(sorted(names))))
        perms = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
        if perms.get("defaultMode") == "bypassPermissions" or doc.get("approval_policy") == "never" \
                or doc.get("sandbox_mode") == "danger-full-access":
            flags.append(("bypass_permissions", "medium", ""))
        allow = perms.get("allow") if isinstance(perms.get("allow"), list) else []
        if any(a in ("*", "Bash", "Bash(*)", "Bash(*:*)") for a in allow):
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
                self.command(path, raw, key, "", v)

    def config(self, path: str, mcp_only: bool = False, record: bool = True) -> None:
        if not os.path.lexists(path):
            return
        try:
            real = resolve(path, self.ctx.guard)
            if ("config", real) in self.done or not self.spend():
                return
            raw = read_text(real, _JSON_MAX)
        except ReadError as e:
            return self.unseen("config", path, e.reason)
        self.done[("config", real)] = None
        if real.endswith(".toml"):
            doc, shape = parse_toml(raw), fingerprint_text(raw)
        else:
            try:
                doc = json.loads(_no_comments(raw))
            except (ValueError, RecursionError):
                doc = None
            if not isinstance(doc, dict):
                if doc is None:
                    self.unseen("config", real, "malformed")
                return
            shape = digest(json.dumps(_shape(doc), sort_keys=True))
        for key in ("mcpServers", "mcp_servers", "mcp", "servers"):
            node = doc.get(key)
            if key == "mcp" and isinstance(node, dict) and isinstance(node.get("servers"), dict):
                node = node["servers"]
            self.mcp(real, raw, "", node)
        projects = doc.get("projects")
        for proj, node in projects.items() if isinstance(projects, dict) else ():
            if isinstance(node, dict):
                self.mcp(real, raw, str(proj), node.get("mcpServers"))
        if mcp_only:
            return
        self.hooks(real, raw, "", "", doc.get("hooks"))
        self.settings(real, raw, doc)
        if record:
            self.entry("config", self.ctx.show(real), "info", os.path.basename(path), real, shape)

    # places
    def home(self, h: str, project: bool = False) -> None:
        if not os.path.lexists(h):
            return
        try:
            real = resolve(h, self.ctx.guard)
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
        hooks = os.path.join(real, "hooks")
        for e in self.children("hook", hooks):
            if e.name.endswith(".json"):
                self.config(e.path)
        for name, kind, auto in (("hooks", "hook_dir", True), ("tools", "tools", False), ("scripts", "tools", False)):
            d = os.path.join(real, name)
            if os.path.isdir(d):
                self.unit(kind, d, self.ctx.show(d), name, auto)
        for e in self.children("skill", os.path.join(real, "skills")):
            if not e.name.startswith(".") or e.name == ".system":
                self.unit("skill", e.path, self.ctx.show(os.path.join(real, "skills", e.name)), e.name)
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
            if os.path.isfile(p):
                if p.endswith((".json", ".toml")):
                    self.config(p)
                elif p.endswith(_TEXT_EXT):
                    self.instructions(p)
                else:
                    self.referenced(p)
                continue
            self.home(p)
            for name in _PROJECT_HOMES:
                self.home(os.path.join(p, name), project=True)
            for e in self.children("agents", p):
                if not e.is_file(follow_symlinks=False):
                    continue
                if is_secret_name(e.path):
                    self.secret(e.path)
                elif e.name.lower().endswith(_SCRIPT_EXT):
                    self.referenced(e.path)

    def plugins(self, base: str, levels: int) -> None:
        for e in self.children("plugin_dir", base):
            if not e.is_dir() or e.name.startswith((".", "temp_")):
                continue
            if levels > 1:
                self.plugins(e.path, levels - 1)
            else:
                self.unit("plugin_dir", e.path, self.ctx.show(e.path), e.name)

    def repo(self, d: str) -> None:
        git = os.path.join(d, ".git")
        for h in (os.path.join(git, "hooks"), os.path.join(d, ".husky"), os.path.join(d, ".githooks")):
            self.git_hooks(h)
        self.git_config(os.path.join(git, "config"), d)

    def git_hooks(self, folder: str) -> None:
        try:
            real = resolve(folder, self.ctx.guard)
        except ReadError as e:
            return self.unseen("git_hook", folder, e.reason)
        if not os.path.isdir(real) or ("git_hooks", real) in self.done:
            return
        self.done[("git_hooks", real)] = None
        for e in self.children("git_hook", real):
            if e.is_file(follow_symlinks=False) and not e.name.endswith((".sample", ".md")) and not e.name.startswith("."):
                self.git_hook(e.path)

    def git_hook(self, path: str) -> None:
        if is_secret_name(path):
            return self.secret(path)
        self.ctx.candidate(path, "git_hook")
        try:
            text = read_text(path)
        except ReadError as e:
            return self.unseen("git_hook", path, e.reason)
        self.done[path] = fingerprint_text(text)
        hs = scan(text, "exec")
        reasons = [(h.code, h.severity) for h in hs]
        if "\0" in text[:512]:
            reasons = [("binary_hook", "medium")]
        self.entry("git_hook", self.ctx.show(path), worst_of(s for _, s in reasons), os.path.basename(path), path, fingerprint_text(text),
                   dict.fromkeys(x for x, _ in reasons), tuple(h.line for h in hs)[:20])

    def git_config(self, path: str, base: str = "") -> None:
        if not os.path.lexists(path):
            return
        try:
            real = resolve(path, self.ctx.guard)
            text = read_text(real)
        except ReadError as e:
            return self.unseen("git_config", path, e.reason)
        section = ""
        for n, line in enumerate(text.splitlines(), 1):
            m = re.match(r'^\s*\[\s*([\w.-]+)(?:\s+"[^"]*")?\s*\]', line)
            if m:
                section = m.group(1).lower()
                line = line[m.end():]
            kv = re.match(r"^\s*([\w-]+)\s*=\s*(.*)$", line)
            if not kv:
                continue
            key, value = kv.group(1).lower(), kv.group(2).strip().strip('"')
            code, severity = _GIT_KEYS.get((section, key), ("", ""))
            if key == "fsmonitor" and value.lower() in ("true", "false", ""):
                continue
            if section == "filter" and key in ("clean", "smudge", "process") and not value.startswith("git-lfs"):
                code, severity = "git_filter", "low"
            if section in ("alias", "credential") and value.startswith("!"):
                code, severity = ("git_shell_alias" if section == "alias" else "git_credential_command"), "info"
            if code == "git_hooks_path" and (base or value.startswith(("~/", "/"))):
                self.git_hooks(os.path.join(base, self.ctx.home + value[1:] if value.startswith("~/") else value))
            if code:
                severity = worst_of([severity] + [h.severity for h in scan(value, "exec")])
                self.entry("git_config", "%s|%s.%s|%s" % (self.ctx.show(real), section, key, digest(redact(value))), severity,
                           "%s.%s" % (section, key), real, "", (code,), (n,))

    def project(self, root: str) -> None:
        max_depth = self.ctx.cfg.lockfile_max_depth
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            if self.ctx.guard.blocked(os.path.realpath(d)):
                self.unseen("agents", d, "protected")
                continue
            entries = self.children("agents", d)
            for e in entries:
                if e.name in _INSTRUCTIONS and e.name not in ("instructions.md", "MEMORY.md"):
                    self.instructions(e.path)
                elif e.name in (".mcp.json",):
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
                    self.editor_tasks(os.path.join(e.path, "tasks.json"))
                elif e.is_file(follow_symlinks=False) and is_secret_name(e.path):
                    self.secret(e.path)
                elif (e.is_dir(follow_symlinks=False) and not e.name.startswith(".") and e.name not in _SKIP_DIRS
                      and depth < max_depth):
                    stack.append((e.path, depth + 1))

    def editor_tasks(self, path: str) -> None:
        try:
            text = read_text(path)
        except ReadError as e:
            return self.unseen("auto_task", path, e.reason)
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


def _line(raw: str, text: str) -> Tuple[int, ...]:
    for needle in (json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1], text[:40]):
        i = raw.find(needle) if needle else -1
        if i >= 0:
            return (raw.count("\n", 0, i) + 1,)
    return ()


def _no_comments(raw: str) -> str:
    """JSON with // comments and trailing commas, as editors accept it. Plain JSON goes through untouched."""
    try:
        json.loads(raw)
        return raw
    except ValueError:
        raw = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", raw, flags=re.DOTALL)
        return re.sub(r",(\s*[}\]])", r"\1", raw)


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


_TOML_KEY = r"(?:\"[^\"]*\"|'[^']*'|[\w-]+)"
_TOML_SECTION = re.compile(r"^\s*\[\[?\s*(%s(?:\s*\.\s*%s)*)\s*\]\]?\s*(?:#.*)?$" % (_TOML_KEY, _TOML_KEY))
_TOML_KV = re.compile(r"^\s*(%s(?:\s*\.\s*%s)*)\s*=\s*(.*)$" % (_TOML_KEY, _TOML_KEY))
_TOML_STR = re.compile(r"\"((?:\\.|[^\"\\])*)\"|'([^']*)'")


def _toml_value(v: str):
    v = v.strip()
    if v.startswith("["):
        return [_toml_str(m) for m in _TOML_STR.finditer(v)]
    m = _TOML_STR.match(v)
    if m:
        return _toml_str(m)
    if v.startswith("{"):
        return {k.strip("\"'"): _toml_str(m) for k, m in
                ((x.group(1), _TOML_STR.match(x.group(2))) for x in re.finditer(r"(%s)\s*=\s*(\"(?:\\.|[^\"\\])*\"|'[^']*')" % _TOML_KEY, v))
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
        while value.lstrip().startswith("[") and value.count("[") > value.count("]") and i < len(lines):
            value += " " + lines[i]
            i += 1
        parts = [p.strip("\"'") for p in re.findall(_TOML_KEY, kv.group(1))]
        target = cur
        for part in parts[:-1]:
            nxt = target.setdefault(part, {})
            target = nxt if isinstance(nxt, dict) else {}
        target[parts[-1]] = _toml_value(value)
    return root


def check(ctx: HostContext) -> CheckResult:
    r = CheckResult(CHECK)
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
            a.git_config(ctx.user(rel))

    run_steps(r, [("agents", homes), ("agents", configured), ("agents", projects), ("git_config", git), ("secret", a.home_secrets)])
    return r
