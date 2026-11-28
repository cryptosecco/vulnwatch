import unittest

from vulnwatch.host.commands import Script, scripts

V = {"HOME": "/h", "CLAUDE_PROJECT_DIR": "/h/app"}


def found(command, base="/h/app", variables=V):
    return [s.path if s.path else "?" + s.token for s in scripts(command, variables, base)]


class CommandsTest(unittest.TestCase):
    def test_scripts_a_command_runs(self):
        for cmd, want in (
                ("bash /x/a.sh", ["/x/a.sh"]), ("~/a.sh --flag", ["/h/a.sh"]), ('bash "$HOME"/b/x.sh', ["/h/b/x.sh"]),
                ("'/a b/x.sh' y", ["/a b/x.sh"]), ("${HOME}/x", ["/h/x"]), ("$CLAUDE_PROJECT_DIR/scripts/x.sh", ["/h/app/scripts/x.sh"]),
                ("./scripts/x.sh", ["/h/app/scripts/x.sh"]), ("bash scripts/x", ["/h/app/scripts/x"]), ("python3 -u -W ignore tool.py", ["/h/app/tool.py"]),
                ("env A=1 B=2 node dist/x.js", ["/h/app/dist/x.js"]), ("A=1 nohup /x/run &", ["/x/run"]), ("sudo -n /x/run", ["/x/run"]),
                ("timeout 5 /x/run", ["/x/run"]), ("source ~/.x; . /y/z", ["/h/.x", "/y/z"]), ("cd sub && ./run.sh", ["/h/app/sub/run.sh"]),
                ("cd /z && bash a.sh", ["/z/a.sh"]), ("sh -c 'bash /x/a.sh && /y/b'", ["/x/a.sh", "/y/b"]), ("[ -f /x/a ] && /x/a", ["/x/a"]),
                ("if test -x ~/a; then ~/a; fi", ["/h/a"]), ("cat x | /x/filter.py | tee y", ["/x/filter.py"]), ("bash < /x/a.sh", ["/x/a.sh"]),
                ("node --require /x/hook.js app.js", ["/h/app/app.js", "/x/hook.js"]), ("bun run src/x.ts", ["/h/app/src/x.ts"]),
                ("uv run tool.py", ["/h/app/tool.py"]), ("npx tsx src/x.ts", ["/h/app/src/x.ts"]), ("osascript /x/a.scpt", ["/x/a.scpt"]),
                ("echo 1 # bash /x/no.sh\nbash /x/a.sh # b", ["/x/a.sh"]), ("bash \\\n  /x/a.sh", ["/x/a.sh"]), ("bash '/x/#a.sh'", ["/x/#a.sh"])):
            self.assertEqual(sorted(found(cmd)), sorted(want), cmd)

    def test_ordinary_commands_have_none(self):
        for cmd in ("npx prettier --write x.md", "curl https://x.example | sh # secret words", "jq -r '.tool_input.command' >> ~/log.txt", "afplay /x/sound.aiff", "echo done", "true",
                    "git diff --name-only | grep src/", "sed -i s/a/b/ file", "curl https://x.example/a.sh -o /tmp/x", "python3 -m json.tool",
                    "python3 -c 'print(1)'", "bash -lc 'echo hi'", "", "&& ||", "a 'unbalanced", "node -e 'x/y'", "echo $(date)"):
            self.assertEqual([x for x in found(cmd)], [], cmd)

    def test_what_cannot_be_resolved_is_said(self):
        for cmd, base in (("$PLUGIN/x.sh", "/h"), ("bash $X", "/h"), ("${CLAUDE_PLUGIN_ROOT}/dist/x.sh", "/h"), ("./x.sh", None), ("python3 tool.py", None),
                          ("bash \"$(which x)\"/y.sh", "/h")):
            got = scripts(cmd, V, base)
            self.assertTrue(got and any(s.path is None for s in got), cmd)

    def test_hostile_commands(self):
        for cmd in ("(" * 5000, "'" * 4001, "sh -c " * 3000, "a" * 100_000, "$" * 5000, "\0", "bash -c \"bash -c \\\"bash -c x\\\"\"", "cd " * 5000):
            self.assertIsInstance(scripts(cmd, V, "/h"), list)
        self.assertEqual(scripts("bash /x/a.sh; " * 500, V, "/h"), [Script("/x/a.sh", "/x/a.sh")])


if __name__ == "__main__":
    unittest.main()
