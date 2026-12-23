"""Shared helpers for the app-shield tests. Standard library only."""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SKILL = os.path.join(REPO, "skills", "app-shield")
SCRIPTS = os.path.join(SKILL, "scripts")
DEMO = os.path.join(REPO, "examples", "app-shield-demo")
SCANNER = os.path.join(SCRIPTS, "scan_app.py")
PROBE = os.path.join(SCRIPTS, "probe_open_routes.py")

MARK = re.compile(r"(?://|#)\s*(plant|near-miss):([A-Z0-9]+)")


def run_py(script, args, cwd=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run([sys.executable, "-B", script] + list(args), cwd=cwd, env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    return p.returncode, p.stdout, p.stderr


def scan(path, *args):
    rc, out, err = run_py(SCANNER, [path, "--json"] + list(args))
    data = json.loads(out) if out.strip().startswith("{") else None
    return rc, data, out, err


def triples(data):
    return {(f["rule"], f["file"], f["line"]) for f in data["findings"]}


def markers(tree, kind):
    """(rule, file, line) for every `plant:` or `near-miss:` marker in a tree."""
    found = set()
    for dirpath, _, files in os.walk(tree):
        for name in files:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, tree).replace(os.sep, "/")
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    lines = fh.read().split("\n")
            except (UnicodeDecodeError, OSError):
                continue
            for i, line in enumerate(lines, 1):
                for m in MARK.finditer(line):
                    if m.group(1) == kind:
                        found.add((m.group(2), rel, i))
    return found


def extras(key):
    with open(os.path.join(DEMO, "expected-extra.json"), "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {(e["rule"], e["file"], e["line"]) for e in data.get(key, [])}


def git(cwd, *args):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
    base = ["git", "-c", "user.name=shield-test", "-c", "user.email=shield-test@example.invalid",
            "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"]
    p = subprocess.run(base + list(args), cwd=cwd, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True)
    if p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), p.stderr))
    return p.stdout


def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


# Fake keys in provider formats. They are assembled here, at test time, so
# that no file in the repository contains a string in a real key format.
def fake_keys():
    import base64

    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    filler = "Zz9" * 12
    return {
        "aws_access_key_id": "AK" + "IA" + "TESTFIXTURE00000",
        "stripe_live_secret_key": "sk" + "_live_" + "0Fixture0" * 3,
        "stripe_test_secret_key": "sk" + "_test_" + "0Fixture0" * 3,
        "github_token": "gh" + "p_" + "0Fixture0" * 4,
        "slack_token": "xo" + "xb-" + "000000000000-fixturefixture",
        "supabase_secret_key": "sb" + "_secret_" + "0Fixture0" * 3,
        "anthropic_api_key": "sk" + "-ant-" + "0Fixture0" * 4,
        "openai_style_api_key": "sk" + "-proj-" + "0Fixture0" * 4,
        "private_key_block": "-----BEGIN " + "PRIVATE KEY-----",
        "service_role_jwt": ".".join([b64({"alg": "HS256", "typ": "JWT"}),
                                      b64({"role": "service_role", "iss": "fixture"}), filler]),
    }


def public_keys():
    import base64

    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return {
        "anon_jwt": ".".join([b64({"alg": "HS256", "typ": "JWT"}),
                              b64({"role": "anon", "iss": "fixture"}), "Zz9" * 12]),
        "stripe_publishable": "pk" + "_live_" + "0Fixture0" * 3,
        "db_publishable": "sb" + "_publishable_" + "0Fixture0" * 3,
        "billing_sdk": "appl_" + "0Fixture0" * 3,
    }
