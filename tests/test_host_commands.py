import unittest

from tests.timing import SOON, assert_linear, repeated
from vulnwatch.host import limits
from vulnwatch.host.commands import Script, scripts, scripts_of

V = {"HOME": "/h", "CLAUDE_PROJECT_DIR": "/h/app"}


def found(command, base="/h/app", variables=V):
    return [s.path if s.path else "?" + s.token for s in scripts(command, variables, base)]


class CommandsTest(unittest.TestCase):
    def test_a_script_given_to_code_on_the_line(self):
        for code in ("import runpy, sys; runpy.run_path(sys.argv[1])", "require(process.argv[1])", "print('/x/y.py')"):
            for line in ("python3 -c \"%s\" ~/x.py", "node -e \"%s\" ~/x.py", "ruby -e \"%s\" ~/x.py a b", "perl -e \"%s\" a ~/x.py",
                         "python3 -u -c \"%s\" ~/x.py", "env A=1 python3 -c \"%s\" ~/x.py"):
                self.assertEqual(found(line % code), ["/h/x.py"], line % code)
        self.assertIn("/h/x.sh", found("sh -c '\"$0\"' ~/x.sh"))
        self.assertEqual(found("bash -c 'cd /a && ./b.sh' _ ~/x.sh"), ["/a/b.sh", "/h/x.sh"])
        # The code itself is not the name of a script, whatever it ends with.
        for line in ("python3 -c 'import a; a.run(\"/x/y\") # .py'", "bash -c 'cd /a && echo ./b.sh'", "node -e 'x(\"/a/b\")//.js'", "perl -e 'print /a.sh'"):
            self.assertEqual(found(line), [], line)

    def test_scripts_a_command_runs(self):
        for cmd, want in (
                ("bash /x/a.sh", ["/x/a.sh"]), ("~/a.sh --flag", ["/h/a.sh"]), ('bash "$HOME"/b/x.sh', ["/h/b/x.sh"]),
                ("'/a b/x.sh' y", ["/a b/x.sh"]), ("${HOME}/x", ["/h/x"]), ("$CLAUDE_PROJECT_DIR/scripts/x.sh", ["/h/app/scripts/x.sh"]),
                ("./scripts/x.sh", ["/h/app/scripts/x.sh"]), ("bash scripts/x", ["/h/app/scripts/x"]), ("python3 -u -W ignore tool.py", ["/h/app/tool.py"]),
                ("env A=1 B=2 node dist/x.js", ["/h/app/dist/x.js"]), ("A=1 nohup /x/run &", ["/x/run"]), ("sudo -n /x/run", ["/x/run"]),
                ("timeout 5 /x/run", ["/x/run"]), ("source ~/.x; . /y/z", ["/h/.x", "/y/z"]), ("cd sub && ./run.sh", ["/h/app/sub/run.sh"]),
                ("cd /z && bash a.sh", ["/z/a.sh"]), ("sh -c 'bash /x/a.sh && /y/b'", ["/x/a.sh", "/y/b"]), ("bash -c 'source ~/h.sh'", ["/h/h.sh"]), ("[ -f /x/a ] && /x/a", ["/x/a"]),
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

    def test_default_values_are_followed_and_said(self):
        for cmd, want in (("${HOME-}/a.sh", "/h/a.sh"), ("${HOME:-/x}/a.sh", "/h/a.sh"), ('/bin/sh "${HOME-}/b/x.sh"', "/h/b/x.sh"), ('"${HOME:?no home}/a"', "/h/a")):
            got = [s for s in scripts(cmd, V, "/h/app") if s.path != "/bin/sh"]
            self.assertEqual([(s.path, s.guess) for s in got], [(want, False)], cmd)
        for cmd, want in (("${TOOL_HOME:-$HOME/.tool}/run", "/h/.tool/run"), ("bash ${A-${B:-/z}}/x.sh", "/z/x.sh"), ("${X:=~/y}/r.sh", "/h/y/r.sh"),
                          ("${X:-/opt/tool/bin/run} hook", "/opt/tool/bin/run"), ("${X-}/bin/run", "/bin/run"), ("bash ${X:-a.sh}", "/h/app/a.sh")):
            got = scripts(cmd, V, "/h/app")
            self.assertEqual([(s.path, s.guess) for s in got], [(want, True)], cmd)
        # A default that is a command of the PATH is a command of the PATH.
        self.assertEqual(scripts("${EDITOR_BIN:-mycommand} hook", V, "/h"), [])
        self.assertEqual(scripts("${X:+--flag} y", V, "/h"), [])

    def test_variables_of_the_command_itself(self):
        for cmd, want in (("c='/A b/X.app/Contents/x'; [ -x \"$c\" ] && \"$c\" hook", ["/A b/X.app/Contents/x"]), ("export D=/x; bash $D/a.sh", ["/x/a.sh"]),
                          ("c=/a; [ -x \"$c\" ] || c=/b; $c hook", ["/a", "/b"]), ("A=/x B=$A/y; ${B}/r", ["/x/y/r"]), ("c=${C:-/d/run}; \"$c\"", ["/d/run"]),
                          ("HOME=/evil; ~/x", ["/evil/x", "/h/x"]), ("sh -c 'c=/x/run; $c'", ["/x/run"]), ("c=/x/one; c=/x/two; \"$c\"", ["/x/one", "/x/two"])):
            self.assertEqual(sorted(s.path or "?" for s in scripts(cmd, V, "/h/app")), sorted(want), cmd)
        for cmd in ("c=$(which x); $c", "c=`which x`; bash $c", "c=/x; c=$(which y); $c", "$c", "read c; $c", "for c in /a /b; do $c; done", "${c%/*}/x", "${c#x}/y", "$1", "bash $@"):
            self.assertIn(None, [s.path for s in scripts(cmd, V, "/h/app")], cmd)
        self.assertIn("/x", [s.path for s in scripts("c=/x; c=$(which y); $c", V, "/h/app")])

    def test_what_is_cut_is_not_resolved(self):
        """The second review: past these limits a script was ignored in silence."""
        for cmd in ("true; " * 4000 + "bash /x/a.sh", "true " + "a" * 25_000 + "; bash /x/a.sh", "true; " * 501 + "bash /x/a.sh",
                    "".join("bash /x/%d.sh; " % i for i in range(60)), "sh -c \"sh -c 'sh -c \\\"sh -c /x/a.sh\\\"'\""):
            self.assertIn(None, [s.path for s in scripts(cmd, V, "/h")], cmd[:40])
        self.assertIn(None, [s.path for s in scripts_of(["node"] + ["-x"] * 3000 + ["/x/a.js"], V, "/h")])
        for cmd in ("true; " * 400 + "bash /x/a.sh", "".join("bash /x/%d.sh; " % i for i in range(50))):
            self.assertNotIn(None, [s.path for s in scripts(cmd, V, "/h")], cmd[:40])

    def test_hostile_expansions(self):
        for cmd in ("${" * 5000, "${A:-" * 3000, "${A:-}" * 3000, "a=$a$a; " * 400 + "$a", "a=/x; " + "a=$a$a; " * 100 + "$a", "$" + "{" * 100 + "}" * 100,
                    "; ".join("a=/%d" % i for i in range(400)) + "; b=$a$a$a; $b$b$b", "${A:-${A:-${A:-" * 500 + "}" * 1500):
            with limits.limit(SOON):
                self.assertLess(len(scripts(cmd, V, "/h")), 60)
        for head, unit, tail in (("", "${", ""), ("", "${A:-", ""), ("", "${A:-}", ""), ("", "a=$a$a; ", "$a"), ("a=/x; ", "a=$a$a; ", "$a"), ("", "a=/x$a; ", "$a$a")):
            assert_linear(self, lambda cmd: scripts(cmd, V, "/h"), repeated(head, unit, tail), 16_000, repr(head + unit))

    def test_hostile_commands(self):
        for cmd in ("(" * 5000, "'" * 4001, "sh -c " * 3000, "a" * 100_000, "$" * 5000, "\0", "bash -c \"bash -c \\\"bash -c x\\\"\"", "cd " * 5000):
            self.assertIsInstance(scripts(cmd, V, "/h"), list)
        self.assertEqual(scripts("bash /x/a.sh; " * 500, V, "/h"), [Script("/x/a.sh", "/x/a.sh")])


if __name__ == "__main__":
    unittest.main()
