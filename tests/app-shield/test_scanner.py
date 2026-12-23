"""Tests for scripts/scan_app.py.

Run:  python3 -m unittest discover -s tests/app-shield -v
"""
import json
import os
import shutil
import tempfile
import unittest

import common as c

VULN = os.path.join(c.DEMO, "vulnerable")
FIXED = os.path.join(c.DEMO, "fixed")

# Rules that need git or a provider key format are tested with fixtures that
# are built at test time (see GeneratedFixtureTests).
RUNTIME_ONLY = {"SEC001", "FILE001", "FILE002", "HIST001", "HIST002"}


def rule_ids():
    rc, out, _ = c.run_py(c.SCANNER, ["--list-rules"])
    assert rc == 0
    ids = [line.split()[0] for line in out.split("\n\n")[0].splitlines() if line.strip()]
    return set(ids)


class DemoTests(unittest.TestCase):
    def test_finds_every_planted_flaw_and_nothing_else(self):
        expected = c.markers(VULN, "plant") | c.extras("vulnerable")
        rc, data, _, _ = c.scan(VULN)
        self.assertEqual(rc, 1)
        got = c.triples(data)
        self.assertEqual(sorted(expected - got), [], "planted flaws that were missed")
        self.assertEqual(sorted(got - expected), [], "findings that are not planted")
        self.assertGreaterEqual(len(expected), 30)

    def test_fixed_twin_is_clean(self):
        rc, data, _, _ = c.scan(FIXED)
        self.assertEqual(data["findings"], [])
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(data["summary"]["files_scanned"], 12)

    def test_every_tree_rule_has_a_plant_and_a_near_miss(self):
        tree_rules = rule_ids() - RUNTIME_ONLY
        planted = {r for r, _, _ in c.markers(VULN, "plant") | c.extras("vulnerable")}
        near = {r for r, _, _ in c.markers(FIXED, "near-miss") | c.extras("fixed_near_miss")}
        self.assertEqual(tree_rules - planted, set(), "rules with no planted flaw")
        self.assertEqual(tree_rules - near, set(), "rules with no near-miss in the fixed twin")

    def test_negative_control_a_disabled_rule_loses_its_plants(self):
        """If a rule stops working, the exact-match test above must fail."""
        expected = c.markers(VULN, "plant") | c.extras("vulnerable")
        for rule in sorted({r for r, _, _ in expected}):
            with self.subTest(rule=rule):
                _, data, _, _ = c.scan(VULN, "--disable", rule)
                got = c.triples(data)
                lost = {t for t in expected if t[0] == rule}
                self.assertTrue(lost)
                self.assertEqual(got & lost, set())
                self.assertEqual(expected - got, lost)

    def test_negative_control_a_flaw_added_to_the_twin_is_found(self):
        """Zero findings on the twin is real: one injected flaw changes it."""
        injections = [
            ("src/lib/config.ts", 'export const LEGACY = "http://old.shield-demo.invalid/v0";\n', "NET001"),
            ("server/index.js", 'app.post("/admin/wipe", async (req, res) => res.json({}));\n', "API001"),
            ("worker/service.py", 'def q(db, name):\n    return db.execute("SELECT id FROM t WHERE n = \'%s\'" % name)\n', "SQL001"),
        ]
        for rel, text, rule in injections:
            with self.subTest(rule=rule):
                tmp = tempfile.mkdtemp(prefix="shield-twin-")
                try:
                    tree = os.path.join(tmp, "tree")
                    shutil.copytree(FIXED, tree)
                    with open(os.path.join(tree, rel), "a", encoding="utf-8") as fh:
                        fh.write(text)
                    _, data, _, _ = c.scan(tree)
                    self.assertEqual([f["rule"] for f in data["findings"]], [rule])
                finally:
                    shutil.rmtree(tmp)

    def test_output_never_contains_a_matched_value(self):
        for extra in ([], ["--json"]):
            rc, out, _ = c.run_py(c.SCANNER, [VULN] + extra)
            self.assertNotIn("fixture-only", out)
            self.assertNotIn("not-a-real-value", out)

    def test_json_shape_and_exit_codes(self):
        rc, data, _, _ = c.scan(VULN)
        self.assertEqual(set(data), {"tool", "version", "mode", "summary", "findings", "sensitive_files", "limits"})
        for f in data["findings"]:
            self.assertTrue({"rule", "severity", "file", "line", "title", "reference"} <= set(f))
            self.assertIn(f["severity"], ("low", "medium", "high", "critical"))
        self.assertTrue(data["limits"])
        self.assertEqual(c.scan(VULN, "--fail-on", "critical")[0], 1)
        self.assertEqual(c.scan(VULN, "--fail-on", "critical", "--disable", "SEC004")[0], 0)
        self.assertEqual(c.run_py(c.SCANNER, [os.path.join(c.DEMO, "no-such-folder")])[0], 2)
        self.assertEqual(c.run_py(c.SCANNER, [VULN, "--disable", "NOPE999"])[0], 2)
        self.assertEqual(c.run_py(c.SCANNER, [])[0], 2)
        rc, data, _, _ = c.scan(VULN, "--min-severity", "critical")
        self.assertEqual({f["rule"] for f in data["findings"]}, {"SEC004"})

    def test_text_output_has_file_line_and_zero_finding_warning(self):
        _, out, _ = c.run_py(c.SCANNER, [VULN])
        self.assertIn("src/lib/config.ts:3", out)
        _, out, _ = c.run_py(c.SCANNER, [FIXED])
        self.assertIn("Zero findings is not proof", out)

    def test_reference_files_named_by_rules_exist(self):
        rc, data, _, _ = c.scan(VULN)
        for f in data["findings"]:
            self.assertTrue(os.path.isfile(os.path.join(c.SKILL, f["reference"])), f["reference"])


class GeneratedFixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shield-gen-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_provider_key_formats_are_found_and_not_printed(self):
        keys = c.fake_keys()
        names = sorted(keys)
        body = "".join('export const v%d = "%s";\n' % (i, keys[n]) for i, n in enumerate(names))
        c.write(self.tmp, "src/keys.ts", body)
        rc, data, out, _ = c.scan(self.tmp)
        self.assertEqual(rc, 1)
        got = {(f["kind"], f["line"]) for f in data["findings"] if f["rule"] == "SEC001"}
        self.assertEqual(got, {(n, i + 1) for i, n in enumerate(names)})
        self.assertEqual({f["rule"] for f in data["findings"]}, {"SEC001"})
        for value in keys.values():
            self.assertNotIn(value, out)
        rc2, text, _ = c.run_py(c.SCANNER, [self.tmp])
        for value in keys.values():
            self.assertNotIn(value, text)

    def test_public_keys_are_allow_listed(self):
        pub = c.public_keys()
        body = "".join('export const apiKey%d = "%s";\n' % (i, v) for i, v in enumerate(pub.values()))
        c.write(self.tmp, "src/public.ts", body)
        rc, data, _, _ = c.scan(self.tmp)
        self.assertEqual(data["findings"], [])
        self.assertEqual(rc, 0)

    def test_public_prefix_option(self):
        c.write(self.tmp, "src/k.ts", 'export const mapsApiKey = "custom_0a1b2c3d4e5f6a7b";\n')
        _, data, _, _ = c.scan(self.tmp)
        self.assertEqual([f["rule"] for f in data["findings"]], ["SEC002"])
        _, data, _, _ = c.scan(self.tmp, "--public-prefix", "custom_")
        self.assertEqual(data["findings"], [])

    def test_auth_hint_option(self):
        c.write(self.tmp, "src/app/api/items+api.ts",
                "import { guardCaller } from '../../guard';\n"
                "export async function POST(request: Request) {\n"
                "  const who = await guardCaller(request);\n"
                "  return Response.json({ who });\n}\n")
        _, data, _, _ = c.scan(self.tmp)
        self.assertEqual([(f["rule"], f["line"]) for f in data["findings"]], [("API001", 2)])
        _, data, _, _ = c.scan(self.tmp, "--auth-hint", "guardCaller")
        self.assertEqual(data["findings"], [])

    def test_session_storage_behind_a_conditional_is_still_found(self):
        c.write(self.tmp, "src/lib/client.ts",
                "import AsyncStorage from '@react-native-async-storage/async-storage';\n"
                "import { createClient } from '@supabase/supabase-js';\n"
                "export const db = createClient<Schema>(URL, KEY, { auth: {\n"
                "  storage: isServer ? memoryStorage : AsyncStorage,\n"
                "  persistSession: true } });\n")
        _, data, _, _ = c.scan(self.tmp)
        self.assertEqual([(f["rule"], f["line"]) for f in data["findings"]], [("STO002", 4)])
        c.write(self.tmp, "src/lib/client.ts",
                "import { createClient } from '@supabase/supabase-js';\n"
                "export const db = createClient(URL, KEY, { auth: {\n"
                "  storage: isServer ? memoryStorage : secureAdapter,\n"
                "  persistSession: true } });\n")
        _, data, _, _ = c.scan(self.tmp)
        self.assertEqual(data["findings"], [])

    def test_comments_and_placeholders_are_not_reported(self):
        c.write(self.tmp, "src/a.ts",
                '// const OLD = "http://old.shield-demo.invalid";\n'
                '/* console.log("t", accessToken); */\n'
                'export const API_SECRET = "<your-secret-here-0000>";\n'
                'export const apiKeyHeader = "x-custom-header-name";\n'
                'console.log("token refreshed", tokenCount);\n'
                'const ns = `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`;\n')
        _, data, _, _ = c.scan(self.tmp)
        self.assertEqual(data["findings"], [])

    def test_test_folders_are_skipped_unless_asked(self):
        c.write(self.tmp, "tests/helper.ts", 'export const U = "http://plain.shield-demo.invalid";\n')
        _, data, _, _ = c.scan(self.tmp)
        self.assertEqual(data["findings"], [])
        _, data, _, _ = c.scan(self.tmp, "--include-tests")
        self.assertEqual([f["rule"] for f in data["findings"]], ["NET001"])

    def test_credential_files_are_never_opened(self):
        key = c.fake_keys()["stripe_live_secret_key"]
        c.write(self.tmp, ".env", "PAYMENTS_KEY=%s\n" % key)
        c.write(self.tmp, ".env.example", "PAYMENTS_KEY=\n")
        c.write(self.tmp, "secrets/token.txt", key + "\n")
        c.write(self.tmp, "secrets/more/other.json", "{}\n")
        c.write(self.tmp, "certs/server.pem", c.fake_keys()["private_key_block"] + "\n")
        c.write(self.tmp, "src/ok.ts", "export const one = 1;\n")
        rc, data, out, _ = c.scan(self.tmp)
        self.assertEqual(data["findings"], [], "no git repo: files are listed, not judged")
        listed = {(s["path"], s["kind"], s["git_tracked"]) for s in data["sensitive_files"]}
        self.assertEqual(listed, {(".env", "env_file", "unknown"), (".env.example", "env_template", "unknown"),
                                  ("secrets/", "secrets_dir", "unknown"), ("certs/server.pem", "key_material", "unknown")})
        self.assertEqual([s["files"] for s in data["sensitive_files"] if s["kind"] == "secrets_dir"], [2])
        self.assertNotIn(key, out)

        c.git(self.tmp, "init", "-q")
        _, data, _, _ = c.scan(self.tmp)
        self.assertEqual(sorted((f["rule"], f["file"]) for f in data["findings"]),
                         [("FILE002", ".env"), ("FILE002", "certs/server.pem"), ("FILE002", "secrets/")])

        c.write(self.tmp, ".gitignore", ".env\nsecrets/\n*.pem\n")
        rc, data, _, _ = c.scan(self.tmp)
        self.assertEqual(data["findings"], [])
        self.assertTrue(all(s.get("git_ignored") for s in data["sensitive_files"] if s["kind"] != "env_template"))

        c.git(self.tmp, "add", "-f", ".env", "secrets/token.txt")
        rc, data, out, _ = c.scan(self.tmp)
        self.assertEqual(sorted((f["rule"], f["file"]) for f in data["findings"]),
                         [("FILE001", ".env"), ("FILE001", "secrets/")])
        self.assertEqual(rc, 1)
        self.assertNotIn(key, out)

    def test_git_history_scan(self):
        key = c.fake_keys()["github_token"]
        c.git(self.tmp, "init", "-q")
        c.write(self.tmp, "src/conf.ts", 'export const T = "%s";\n' % key)
        c.write(self.tmp, ".env", "X=%s\n" % key)
        c.git(self.tmp, "add", "-f", "src/conf.ts", ".env")
        c.git(self.tmp, "commit", "-q", "-m", "add config")
        c.write(self.tmp, "src/conf.ts", "export const T = process.env.T;\n")
        c.git(self.tmp, "rm", "-q", "--cached", ".env")
        os.remove(os.path.join(self.tmp, ".env"))
        c.git(self.tmp, "add", "src/conf.ts")
        c.git(self.tmp, "commit", "-q", "-m", "remove secrets")

        rc, data, _, _ = c.scan(self.tmp)
        self.assertEqual(data["findings"], [], "the working tree is clean")
        rc, data, out, _ = c.scan(self.tmp, "--git-history")
        got = sorted((f["rule"], f["file"], f.get("kind")) for f in data["findings"])
        self.assertEqual(got, [("HIST001", "src/conf.ts", "github_token"), ("HIST002", ".env", "env_file")])
        self.assertTrue(data["summary"]["git_history_scanned"])
        self.assertTrue(all(f.get("commit") for f in data["findings"]))
        self.assertNotIn(key, out)
        self.assertEqual(rc, 1)

    def test_single_file_bundle_mode(self):
        key = c.fake_keys()["stripe_live_secret_key"]
        blob = "var a=1;" * 500 + 'var k="%s";' % key + "var b=2;" * 500
        path = c.write(self.tmp, "main.jsbundle", blob)
        rc, data, out, _ = c.scan(path)
        self.assertEqual(rc, 1)
        self.assertEqual([(f["rule"], f["kind"], f["line"], f["col"]) for f in data["findings"]],
                         [("SEC001", "stripe_live_secret_key", 1, 4008)])
        self.assertNotIn(key, out)
        # the same content inside a tree is treated as minified: secret formats only
        tree = os.path.join(self.tmp, "tree")
        c.write(tree, "dist-app/main.min.js", blob + 'var u="http://plain.shield-demo.invalid";')
        _, data, _, _ = c.scan(tree)
        self.assertEqual([f["rule"] for f in data["findings"]], ["SEC001"])


if __name__ == "__main__":
    unittest.main()
