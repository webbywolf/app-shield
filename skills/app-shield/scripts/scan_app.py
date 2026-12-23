#!/usr/bin/env python3
"""app-shield static scanner.

Scans a React Native / Expo / Node / Python repository for common security
holes. Python 3.8+, standard library only. It makes no network request.
It reads files and may call read-only `git` commands (ls-files, check-ignore,
and `log -p` when --git-history is given).

It never prints a matched secret value. A finding carries the rule, the
severity, file:line and the kind of secret only.

Files that usually hold credentials (.env*, secrets/, key files) are never
opened. The scanner reports that they exist and whether git tracks them.

Exit codes:
  0  no finding at or above --fail-on
  1  at least one finding at or above --fail-on
  2  usage error or unreadable target

This is a pattern scanner. It is not a proof. See LIMITS (--list-rules) and
references/scanner-rules.md for the false-positive and false-negative limits
of each rule.
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys

VERSION = "0.1.0"

SEVERITIES = ["low", "medium", "high", "critical"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}

JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
PY_EXT = {".py"}
CFG_EXT = {".json", ".xml", ".plist", ".yml", ".yaml", ".toml", ".sh",
           ".gradle", ".properties", ".html", ".kts", ".cfg", ".ini", ".conf"}

SKIP_DIRS = {
    "node_modules", ".git", "Pods", "build", "dist", ".expo", ".next",
    "DerivedData", "vendor", ".venv", "venv", "__pycache__", "coverage",
    ".gradle", ".turbo", ".cache", "out", ".idea", ".vscode", "site-packages",
    ".mypy_cache", ".pytest_cache", "web-build", ".vercel", ".wrangler",
    ".husky", ".yarn",
}
TEST_DIRS = {"__tests__", "tests", "test", "__mocks__", "fixtures", "e2e",
             "spec", "__fixtures__"}
TEST_FILE = re.compile(r"(\.|_)(test|spec)\.[a-z]+$|^test_.*\.py$|_test\.py$")
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml",
              "bun.lockb", "Podfile.lock", "poetry.lock", "Cargo.lock"}
SECRET_DIRS = {"secrets", ".secrets"}

DEFAULT_MAX_BYTES = 1_000_000
BIG_FILE_CAP = 60_000_000
LONG_LINE = 2000

# --------------------------------------------------------------------------
# Rule catalogue
# --------------------------------------------------------------------------

RULES = {
    "SEC001": ("critical", "Secret key in a known provider format",
               "references/secrets.md"),
    "SEC002": ("high", "Hard-coded value in a secret-named variable",
               "references/secrets.md"),
    "SEC003": ("high", "Secret-named variable with a public bundle prefix",
               "references/secrets.md"),
    "SEC004": ("critical", "Service-role or admin key referenced in client code",
               "references/secrets.md"),
    "FILE001": ("high", "Credential file is tracked by git",
                "references/secrets.md"),
    "FILE002": ("medium", "Credential file is not ignored by git",
                "references/secrets.md"),
    "HIST001": ("critical", "Secret key format found in git history",
                "references/secrets.md"),
    "HIST002": ("high", "Credential file appears in git history",
                "references/secrets.md"),
    "STO001": ("high", "Token or credential written to unencrypted storage",
               "references/auth-sessions.md"),
    "STO002": ("medium", "Auth session persisted through AsyncStorage",
               "references/auth-sessions.md"),
    "API001": ("high", "API route with no visible authentication check",
               "references/api.md"),
    "ENT001": ("high", "Entitlement or usage limit decided on the client",
               "references/server-trust.md"),
    "ENT002": ("high", "Server reads an entitlement flag from the request",
               "references/server-trust.md"),
    "LOG001": ("medium", "Token or credential written to a log",
               "references/api.md"),
    "NET001": ("medium", "Cleartext http:// URL",
               "references/device-release.md"),
    "NET002": ("high", "Cleartext traffic allowed app-wide",
               "references/device-release.md"),
    "NET003": ("high", "TLS certificate verification disabled",
               "references/device-release.md"),
    "WEB001": ("high", "Dangerous WebView setting",
               "references/device-release.md"),
    "SQL001": ("high", "SQL built by string concatenation or interpolation",
               "references/api.md"),
    "SQL002": ("medium", "Query filter string built from a variable",
               "references/api.md"),
    "COR001": ("medium", "Permissive CORS",
               "references/api.md"),
    "REL001": ("high", "Debug switch left on",
               "references/device-release.md"),
    "LLM001": ("medium", "Variable text interpolated into a system prompt",
               "references/llm.md"),
}

LIMITS = [
    "Pattern scanner: it reads text, it does not follow data flow or imports.",
    "API001 only sees auth inside the route file. A wrapper with an unknown "
    "name is reported; pass --auth-hint NAME. A route that mentions an auth "
    "word but does not enforce it is missed.",
    "ENT001/ENT002 match flag names. A flag used only for display is reported; "
    "a flag with an unusual name is missed.",
    "SEC002 needs a secret-like name and a value with letters and digits. "
    "Secrets under neutral names, split strings and encoded values are missed.",
    "SQL001 reports interpolation of non-constant expressions. Interpolated "
    "placeholder lists and allow-listed column names are reported too.",
    "LOG001 looks at identifier names inside a log call, not at values.",
    "Comments are blanked before most rules. Regex literals that contain "
    "quote characters can confuse comment and string stripping.",
    "Files above --max-file-bytes and minified files get secret-format "
    "rules only.",
    "Credential files (.env*, secrets/, keys) are never opened; their "
    "content is not checked.",
    "A clean run does not prove the app is safe. Run the positive control "
    "(the demo project) to see that the scanner works in your environment.",
]

# --------------------------------------------------------------------------
# Secret formats. Regexes only: no example key is stored in this file.
# --------------------------------------------------------------------------

SECRET_FORMATS = [
    ("aws_access_key_id", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("stripe_live_secret_key", "critical", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("stripe_test_secret_key", "medium", re.compile(r"\b[sr]k_test_[0-9A-Za-z]{16,}\b")),
    ("stripe_webhook_secret", "high", re.compile(r"\bwhsec_[0-9A-Za-z]{24,}\b")),
    ("github_token", "critical", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("github_fine_grained_token", "critical", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{50,}\b")),
    ("slack_token", "critical", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")),
    ("supabase_secret_key", "critical", re.compile(r"\bsb_secret_[0-9A-Za-z_-]{20,}")),
    ("anthropic_api_key", "critical", re.compile(r"\bsk-ant-[0-9A-Za-z_-]{24,}")),
    ("openai_style_api_key", "critical", re.compile(r"\bsk-(?:proj-)?[0-9A-Za-z_-]{32,}")),
    ("sendgrid_api_key", "critical", re.compile(r"\bSG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{30,}")),
    ("google_api_key", "medium", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private_key_block", "critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY")),
]
JWT_RE = re.compile(r"\beyJ[0-9A-Za-z_-]{8,}\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}")

# Prefixes of keys that providers document as safe in an app bundle.
PUBLIC_PREFIXES = ["pk_live_", "pk_test_", "sb_publishable_", "appl_", "goog_",
                   "amzn_", "phc_"]
PUBLIC_NAME = re.compile(r"(?i)public|publishable|anon")

SECRET_NAME = (r"(?:secret|passwd|password|api[_-]?key|apikey|private[_-]?key|"
               r"access[_-]?token|auth[_-]?token|bearer[_-]?token|service[_-]?role|"
               r"client[_-]?secret|signing[_-]?key|encryption[_-]?key|credential)")
ASSIGN_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_])
    ['"]?(?P<name>[A-Za-z_][A-Za-z0-9_.-]*""" + SECRET_NAME + r"""[A-Za-z0-9_]*)['"]?
    \s*(?::[^=\n'"`]{0,40})?          # optional type annotation
    \s*(?:=(?!=)|:)\s*
    (?P<q>['"`])(?P<value>[^'"`\n]{12,})(?P=q)
    """)
PLACEHOLDER = re.compile(
    r"(?i)change[-_ ]?me|your[-_ ]|xxxx|placeholder|<[^>]+>|\$\{|\{\{|example|"
    r"redacted|not[-_ ]?set|todo|^\*+$|^\.+$|^process\.env|^os\.environ")
PUBLIC_ENV_SECRET = re.compile(
    r"\b(?:EXPO_PUBLIC|NEXT_PUBLIC|REACT_APP|VITE|PUBLIC)_[A-Z0-9_]*"
    r"(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|ADMIN_KEY)[A-Z0-9_]*")

# --------------------------------------------------------------------------
# Auth hints for API001
# --------------------------------------------------------------------------

AUTH_HINTS = [
    r"getUser\s*\(", r"requireAuth", r"requireUser", r"requireSession",
    r"requireAdmin", r"authenticate\w*\s*\(", r"withAuth", r"verifyToken",
    r"verifyJwt", r"jwtVerify", r"jwt\.verify", r"jwt\.decode\s*\(",
    r"verifyIdToken", r"getSession\s*\(", r"getServerSession",
    r"\bauth\s*\(\s*\)", r"currentUser\s*\(", r"authorization", r"\bbearer\b",
    r"x-api-key", r"api[_-]?key", r"verifySignature", r"verifyWebhook",
    r"timingSafeEqual", r"constructEvent", r"x-[a-z-]*signature", r"\bhmac\b",
    r"cron[_-]?secret", r"isAuthenticated", r"ensureAuth", r"checkAuth",
    r"assertAuth", r"passport\.authenticate", r"login_required",
    r"\bDepends\s*\(", r"HTTPBearer", r"compare_digest", r"get_current_user",
]
PUBLIC_ROUTE_NAMES = {"health", "healthz", "ping", "status", "version",
                      "favicon", "robots", "ready", "live", "livez", "readyz"}
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}

ENT_FLAG = (r"(?:isPremium|is_premium|isPro|is_pro|premium|isSubscribed|"
            r"is_subscribed|subscribed|entitled|hasEntitlement|has_entitlement|"
            r"isAdmin|is_admin|isPaid|is_paid|credits|unlimited|dailyLimit|"
            r"daily_limit|scanLimit|scan_limit|rewardAmount|reward_amount|"
            r"hasPro|has_pro|proUser|pro_user)")
ENT_STORAGE_KEY = (r"(?i)premium|is_?pro(?![a-z])|pro_?(user|status|active)|"
                   r"subscri|entitle|unlocked|is_?paid|credits?(?![a-z])|"
                   r"daily_?(limit|count|scans|usage|quota)|"
                   r"scan_?(count|limit|quota)|usage_?count|"
                   r"free_?(scans|uses|quota)|quota|trial_?(used|end|start)|"
                   r"referral_?reward")

CLEARTEXT_OK_HOST = re.compile(
    r"(?i)^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|"
    r"192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|\[?::1\]?|"
    r".*\.local|.*\.localhost|.*\.test|.*\.internal|.*\.svc|"
    r"www\.w3\.org|schemas\.android\.com|schemas\.microsoft\.com|"
    r"www\.apple\.com|json-schema\.org|xmlns\..*|ns\.adobe\.com|purl\.org|"
    r"schemas\.xmlsoap\.org|schemas\.openxmlformats\.org|www\.sitemaps\.org|www\.opengis\.net|xml\.org|maven\.apache\.org|"
    r"example\.(com|org|net)|.*\.example\.(com|org|net)|"
    r"www\.gnu\.org|creativecommons\.org|www\.apache\.org|opensource\.org)$")

SQL_KW = re.compile(
    r"(?is)\b(select\s+(?:\*|[\w\s.,()\"*]+?)\s+from\s|insert\s+into\s|"
    r"update\s+[\w.\"]+\s+set\s|delete\s+from\s)")

LOG_SENSITIVE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([A-Za-z0-9_.$?]*"
    r"(?:token|jwt|passw(?:or)?d|secret|api_?key|credential|authorization|cookie)"
    r"[A-Za-z0-9_]*)")
LOG_BENIGN = re.compile(
    r"(?i)count|usage|used|limit|length|budget|max|min|num|total|cost|expir|"
    r"valid|exist|has[A-Z_]|^has|^is|\.is|missing|error|type|name|kind|status|"
    r"present|ttl|age$|refreshed|refreshing|tokeniz|"
    r"(input|output|prompt|completion)_?tokens|cookie_?(banner|consent)")
LOG_WHOLE = re.compile(
    r"(?<![\w])(?:[\w.]+\.)?session(?![\w.?(])|"
    r"\b(?:req|request)\.headers(?![\w.\[?])")


# --------------------------------------------------------------------------
# Text helpers
# --------------------------------------------------------------------------

def strip_comments(text, lang):
    """Blank out comments. Keeps length and newlines so offsets stay valid."""
    out = []
    i, n = 0, len(text)
    if lang == "py":
        quote = None
        while i < n:
            c = text[i]
            if quote:
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if text.startswith(quote, i):
                    out.append(text[i + 1:i + len(quote)])
                    i += len(quote)
                    quote = None
                    continue
                if c == "\n" and len(quote) == 1:
                    quote = None
                i += 1
                continue
            if c in "'\"":
                quote = text[i:i + 3] if text[i:i + 3] in ("'''", '"""') else c
                out.append(quote)
                i += len(quote)
                continue
            if c == "#":
                j = text.find("\n", i)
                j = n if j == -1 else j
                out.append(" " * (j - i))
                i = j
                continue
            out.append(c)
            i += 1
        return "".join(out)
    if lang in ("js",):
        quote = None
        while i < n:
            c = text[i]
            if quote:
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == quote or (c == "\n" and quote != "`"):
                    quote = None
                i += 1
                continue
            if c in "'\"`":
                quote = c
                out.append(c)
                i += 1
                continue
            if c == "/" and i + 1 < n and text[i + 1] == "/":
                j = text.find("\n", i)
                j = n if j == -1 else j
                out.append(" " * (j - i))
                i = j
                continue
            if c == "/" and i + 1 < n and text[i + 1] == "*":
                j = text.find("*/", i + 2)
                j = n if j == -1 else j + 2
                out.append("".join(ch if ch == "\n" else " " for ch in text[i:j]))
                i = j
                continue
            out.append(c)
            i += 1
        return "".join(out)
    # config files: blank full-line comments only
    lines = []
    for ln in text.split("\n"):
        s = ln.lstrip()
        if s.startswith("#") or s.startswith("//") or s.startswith("<!--"):
            lines.append(" " * len(ln))
        else:
            lines.append(ln)
    return "\n".join(lines)


def strip_strings(s, lang):
    """Drop string contents; keep ${...} of templates and {...} of f-strings."""
    out = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in "'\"`":
            is_f = lang == "py" and i > 0 and s[i - 1] in "fF"
            keep_open = "${" if c == "`" else ("{" if is_f else None)
            q = c
            if lang == "py" and s[i:i + 3] in ("'''", '"""'):
                q = s[i:i + 3]
            i += len(q)
            while i < n and not s.startswith(q, i):
                if s[i] == "\\":
                    i += 2
                    continue
                if keep_open and s.startswith(keep_open, i):
                    depth = 1
                    i += len(keep_open)
                    out.append(" ")
                    while i < n and depth:
                        if s[i] == "{":
                            depth += 1
                        elif s[i] == "}":
                            depth -= 1
                            if not depth:
                                break
                        out.append(s[i])
                        i += 1
                    out.append(" ")
                i += 1
            i += len(q)
            out.append(" ")
            continue
        out.append(c)
        i += 1
    return "".join(out)


def call_args(code, start, limit=800):
    """Text between the '(' at or after start and its matching ')'."""
    i = code.find("(", start)
    if i == -1:
        return ""
    depth, j, quote = 0, i, None
    end = min(len(code), i + limit)
    while j < end:
        c = code[j]
        if quote:
            if c == "\\":
                j += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return code[i + 1:j]
        j += 1
    return code[i + 1:end]


def jwt_role(token):
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        data = json.loads(base64.urlsafe_b64decode(part.encode()))
        return data.get("role") if isinstance(data, dict) else None
    except Exception:
        return None


def only_constants(exprs):
    """True when every interpolated expression is an UPPER_SNAKE constant."""
    exprs = [e.strip() for e in exprs]
    return bool(exprs) and all(re.fullmatch(r"[A-Z][A-Z0-9_]*", e) for e in exprs)


class Ctx(object):
    def __init__(self, rel, text, opts):
        self.rel = rel
        self.name = os.path.basename(rel)
        self.ext = os.path.splitext(rel)[1].lower()
        self.text = text
        self.opts = opts
        self.lang = "js" if self.ext in JS_EXT else "py" if self.ext in PY_EXT else "cfg"
        self.code = strip_comments(text, self.lang)
        self._starts = [0]
        for m in re.finditer("\n", text):
            self._starts.append(m.end())
        slashed = "/" + rel.replace(os.sep, "/")
        self.slashed = slashed
        self.route_kind = self._route_kind()
        srv_path = re.search(
            r"/(server|backend|functions|workers?|jobs|scripts|tools|cron|"
            r"supabase|migrations|lambda|edge|bin)/", slashed) is not None
        srv_import = re.search(
            r"""(?:from|require\()\s*['"](?:express|fastify|hono|koa|pg|postgres|"""
            r"""next/server|node:[\w/]+|fs|http|https|child_process|@hono/[\w-]+)['"]""",
            self.code) is not None
        if self.lang == "py":
            self.is_server = True
        elif self.lang == "js":
            self.is_server = bool(self.route_kind) or srv_path or srv_import
        else:
            self.is_server = False
        self.is_client = (
            self.lang == "js" and not self.is_server and (
                self.ext in (".tsx", ".jsx") or re.search(
                    r"""from\s+['"](?:react-native|react|expo(?:-[\w-]+)?|@react-native[\w/-]*)['"]""",
                    self.code) is not None))

    def _route_kind(self):
        if self.lang != "js":
            return None
        if "+api." in self.name:
            return "file"
        if re.fullmatch(r"route\.(ts|js|tsx|jsx|mjs)", self.name) and "/app/" in self.slashed:
            return "file"
        if "/pages/api/" in self.slashed:
            return "pages"
        if "/supabase/functions/" in self.slashed and self.name.startswith("index."):
            return "edge"
        return None

    def pos(self, idx):
        lo, hi = 0, len(self._starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._starts[mid] <= idx:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1, idx - self._starts[lo] + 1


# --------------------------------------------------------------------------
# Rules. Each yields (rule, index_in_text, extras_dict)
# --------------------------------------------------------------------------

def rule_secret_formats(ctx):
    hits = set()
    for kind, sev, rx in SECRET_FORMATS:
        for m in rx.finditer(ctx.text):
            if kind == "openai_style_api_key" and ctx.text[m.start():m.start() + 7] == "sk-ant-":
                continue
            hits.add(ctx.pos(m.start())[0])
            yield "SEC001", m.start(), {"kind": kind, "severity": sev}
    for m in JWT_RE.finditer(ctx.text):
        role = jwt_role(m.group(0))
        if role == "anon":
            continue
        hits.add(ctx.pos(m.start())[0])
        if role == "service_role":
            yield "SEC001", m.start(), {"kind": "service_role_jwt", "severity": "critical"}
        else:
            yield "SEC001", m.start(), {"kind": "hardcoded_jwt", "severity": "medium"}
    ctx.secret_lines = hits


def rule_secret_assign(ctx):
    prefixes = PUBLIC_PREFIXES + list(ctx.opts.public_prefix or [])
    for m in ASSIGN_RE.finditer(ctx.text):
        name, value = m.group("name"), m.group("value")
        if PUBLIC_NAME.search(name) or PLACEHOLDER.search(value):
            continue
        if re.search(r"\s", value) or value.startswith(("http://", "https://", "/", "./", "@")):
            continue
        if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            continue
        if any(value.startswith(p) for p in prefixes):
            continue
        if JWT_RE.match(value) and jwt_role(value) == "anon":
            continue
        if re.fullmatch(r"[A-Za-z_][\w.]*", value) and "_" not in value and "." in value:
            continue  # looks like a property path, not a value
        if ctx.pos(m.start("value"))[0] in getattr(ctx, "secret_lines", ()):
            continue
        yield "SEC002", m.start("value"), {"kind": "secret_named_literal"}


def rule_public_env_secret(ctx):
    seen = set()
    for m in PUBLIC_ENV_SECRET.finditer(ctx.code):
        line = ctx.pos(m.start())[0]
        if line in seen:
            continue
        seen.add(line)
        yield "SEC003", m.start(), {"kind": "public_prefixed_secret_name"}


def rule_service_role_client(ctx):
    if not ctx.is_client:
        return
    for m in re.finditer(r"(?i)service[_-]?role|SUPABASE_SECRET_KEY|admin[_-]?api[_-]?key", ctx.code):
        yield "SEC004", m.start(), {"kind": "admin_key_reference"}
        return


def rule_storage(ctx):
    if ctx.lang != "js":
        return
    for m in re.finditer(r"\b(?:AsyncStorage|localStorage|sessionStorage)\s*\.\s*(?:setItem|multiSet|mergeItem)\s*\(", ctx.code):
        args = call_args(ctx.code, m.start())
        if re.search(ENT_STORAGE_KEY, args.split(",")[0]):
            continue
        if re.search(r"(?i)token|jwt|passw|secret|credential|refresh|session|api_?key|\bauth", args):
            yield "STO001", m.start(), {}
    if re.search(r"\bcreateClient\s*(?:<[^>\n]*>)?\s*\(", ctx.code):
        for m in re.finditer(r"\bstorage\s*:\s*[^,\n}]*\bAsyncStorage\b", ctx.code):
            yield "STO002", m.start(), {}


def auth_regex(opts):
    parts = list(AUTH_HINTS) + [re.escape(h) for h in (opts.auth_hint or [])]
    return re.compile("(?i)" + "|".join(parts))


def rule_routes(ctx):
    auth = auth_regex(ctx.opts)
    code = ctx.code
    if ctx.route_kind in ("file", "pages", "edge"):
        stem = ctx.name.split("+")[0].split(".")[0].lower()
        if stem in PUBLIC_ROUTE_NAMES:
            return
        handlers = []
        if ctx.route_kind == "file":
            for m in re.finditer(
                    r"(?m)^[ \t]*export\s+(?:async\s+)?(?:function\s+|const\s+)"
                    r"(GET|POST|PUT|PATCH|DELETE)\b", code):
                handlers.append((m.start(), m.group(1)))
        elif ctx.route_kind == "pages":
            for m in re.finditer(r"(?m)^[ \t]*export\s+default\b", code):
                handlers.append((m.start(), "POST"))
        else:
            for m in re.finditer(r"\b(?:Deno\.serve|serve)\s*\(", code):
                handlers.append((m.start(), "POST"))
        if handlers and not auth.search(code):
            mut = [h for h in handlers if h[1] in MUTATING]
            idx, method = (mut or handlers)[0]
            yield "API001", idx, {
                "severity": "high" if mut else "medium",
                "kind": "file_route:" + "/".join(sorted({h[1] for h in handlers}))}
        return
    if ctx.lang == "js":
        regs = list(re.finditer(
            r"""(?m)\b(?:app|router|server|api|routes?)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*['"`](/[^'"`]*)['"`]\s*,""",
            code))
        # A client HTTP call such as api.get("/x") is not a route registration.
        if not regs or ctx.is_client or not re.search(
                r"\bexpress\s*\(|\bRouter\s*\(|new\s+Hono\b|\bfastify\s*\(|new\s+Koa\b|createServer\s*\(|new\s+Elysia\b",
                code):
            return
        guards = [m.start() for m in re.finditer(
            r"\b(?:app|router|server|api)\s*\.\s*use\s*\(", code)
            if auth.search(call_args(code, m.start()))]
        for k, m in enumerate(regs):
            method, path = m.group(1).upper(), m.group(2)
            first = path.strip("/").split("/")[0].lower()
            if first in PUBLIC_ROUTE_NAMES or path.startswith("/.well-known"):
                continue
            if any(g < m.start() for g in guards):
                continue
            end = regs[k + 1].start() if k + 1 < len(regs) else len(code)
            block = code[m.start():min(end, m.start() + 2500)]
            if auth.search(block):
                continue
            yield "API001", m.start(), {
                "severity": "high" if method in MUTATING or method == "ALL" else "medium",
                "kind": "registered_route:" + method}
        return
    if ctx.lang == "py":
        lines = code.split("\n")
        offs = ctx._starts
        for i, ln in enumerate(lines):
            m = re.match(r"\s*@(\w+)\.(get|post|put|patch|delete|route|api_route)\(\s*['\"](/[^'\"]*)['\"]", ln)
            d = re.match(r"\s*def\s+do_(GET|POST|PUT|PATCH|DELETE)\s*\(", ln)
            if not m and not d:
                continue
            if m:
                first = m.group(3).strip("/").split("/")[0].lower()
                if first in PUBLIC_ROUTE_NAMES:
                    continue
                method = m.group(2).upper()
                if method in ("ROUTE", "API_ROUTE"):
                    method = "POST" if re.search(r"POST|PUT|PATCH|DELETE", ln) else "GET"
            else:
                method = d.group(1)
            indent = len(ln) - len(ln.lstrip())
            j, seen_def = i + 1, bool(d)
            while j < len(lines) and j < i + 80:
                nxt = lines[j]
                if nxt.strip():
                    ind = len(nxt) - len(nxt.lstrip())
                    if seen_def and ind <= indent:
                        break
                    if re.match(r"\s*(async\s+)?def\s", nxt):
                        seen_def = True
                j += 1
            block = "\n".join(lines[max(0, i - 3):j])
            if auth.search(block):
                continue
            yield "API001", offs[i], {
                "severity": "high" if method in MUTATING else "medium",
                "kind": "python_route:" + method}


def rule_entitlement(ctx):
    code = ctx.code
    if ctx.lang == "js" and not ctx.is_server:
        for m in re.finditer(
                r"\b(?:AsyncStorage|localStorage|SecureStore|storage|mmkv|MMKV)\s*\.\s*"
                r"(?:getItem|setItem|getItemAsync|setItemAsync|getString|getBoolean|getNumber|set)\s*\(\s*"
                r"(['\"`])([^'\"`]*)\1", code):
            if re.search(ENT_STORAGE_KEY, m.group(2)):
                yield "ENT001", m.start(), {"kind": "local_entitlement_state"}
        if ctx.is_client:
            for m in re.finditer(
                    r"\.(?:update|upsert)\(\s*\{[^}]{0,300}?\b(?:is_premium|is_pro|premium|"
                    r"credits|subscription_status|is_admin|entitlement|daily_limit|"
                    r"scan_limit|plan|tier|role)\b\s*:", code, re.S):
                yield "ENT001", m.start(), {"kind": "client_writes_entitlement_column"}
    if ctx.lang == "js" and ctx.is_server:
        src = r"(?:body|payload|input|data|json|params|query|req\.body|req\.query|request\.body)"
        for m in re.finditer(r"\b" + src + r"\s*(?:\?\.|\.)\s*" + ENT_FLAG + r"\b", code):
            yield "ENT002", m.start(), {"kind": "request_flag"}
        for m in re.finditer(
                r"(?:const|let|var)\s*\{[^}]*\b" + ENT_FLAG + r"\b[^}]*\}\s*=\s*(?:await\s+)?"
                r"(?:\(\s*await\s+)?(?:req|request|body|payload|c\.req)\b", code):
            yield "ENT002", m.start(), {"kind": "request_flag"}
    if ctx.lang == "py":
        for m in re.finditer(
                r"\b(?:data|body|payload|request\.json|request\.form|request\.args|params)\s*"
                r"(?:\.get\(|\[)\s*['\"]" + ENT_FLAG + r"['\"]", code):
            yield "ENT002", m.start(), {"kind": "request_flag"}


def rule_logging(ctx):
    if ctx.lang == "js":
        rx = re.compile(r"\bconsole\s*\.\s*(?:log|info|debug|warn|error|trace)\s*\(")
    elif ctx.lang == "py":
        rx = re.compile(r"\b(?:print|logging\.\w+|logger\.\w+|log\.(?:info|debug|warning|error|exception))\s*\(")
    else:
        return
    for m in rx.finditer(ctx.code):
        args = strip_strings(call_args(ctx.code, m.start()), ctx.lang)
        hit = False
        for s in LOG_SENSITIVE.finditer(args):
            ident = s.group(1)
            before = args[max(0, s.start() - 9):s.start()]
            if LOG_BENIGN.search(ident) or re.search(r"(!!|typeof\s+|Boolean\(|bool\(|len\()\s*$", before):
                continue
            hit = True
            break
        if not hit and LOG_WHOLE.search(args):
            hit = True
        if hit:
            yield "LOG001", m.start(), {"severity": "high" if ctx.is_server else "medium"}


def rule_network(ctx):
    code = ctx.code
    for m in re.finditer(r"\bhttp://([A-Za-z0-9.\-\[\]:_]+)", code):
        host = m.group(1)
        host = host.split("]")[0] + "]" if host.startswith("[") else host.split(":")[0]
        host = host.rstrip(".")
        if not host or CLEARTEXT_OK_HOST.match(host):
            continue
        yield "NET001", m.start(), {}
    for m in re.finditer(r"""usesCleartextTraffic['"]?\s*[:=]\s*['"]?true""", code):
        yield "NET002", m.start(), {"kind": "usesCleartextTraffic"}
    for m in re.finditer(r"<base-config[^>]*cleartextTrafficPermitted\s*=\s*\"true\"", code):
        yield "NET002", m.start(), {"kind": "base-config cleartext"}
    for m in re.finditer(r"""NSAllowsArbitraryLoads['"]?\s*(?::\s*true|</key>\s*<true\s*/>)""", code):
        yield "NET002", m.start(), {"kind": "NSAllowsArbitraryLoads"}
    for m in re.finditer(
            r"""rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['"\]]*\s*=\s*['"]?0|"""
            r"""\bverify\s*=\s*False\b|_create_unverified_context|\bCERT_NONE\b|check_hostname\s*=\s*False""",
            code):
        yield "NET003", m.start(), {}


def rule_webview(ctx):
    if ctx.lang != "js" or "<WebView" not in ctx.code:
        return
    checks = [
        (r"originWhitelist\s*=\s*\{\s*\[\s*['\"]\*['\"]", "high", "originWhitelist *"),
        (r"\ballowUniversalAccessFromFileURLs\b(?!\s*=\s*\{\s*false)", "high", "allowUniversalAccessFromFileURLs"),
        (r"\ballowFileAccessFromFileURLs\b(?!\s*=\s*\{\s*false)", "high", "allowFileAccessFromFileURLs"),
        (r"mixedContentMode\s*=\s*\{?\s*['\"]always['\"]", "medium", "mixedContentMode always"),
        (r"\ballowFileAccess\b(?!\s*=\s*\{\s*false)", "medium", "allowFileAccess"),
    ]
    for rx, sev, kind in checks:
        for m in re.finditer(rx, ctx.code):
            yield "WEB001", m.start(), {"severity": sev, "kind": kind}


def rule_sql(ctx):
    code = ctx.code
    if ctx.lang == "js":
        for m in re.finditer(r"`(?:\\.|[^`\\])*`", code, re.S):
            body = m.group(0)
            exprs = re.findall(r"\$\{([^}]*)\}", body)
            if not exprs:
                continue
            before = code[max(0, m.start() - 12):m.start()]
            if SQL_KW.search(body):
                if re.search(r"(?i)\bsql\s*$", before):
                    continue  # tagged template: the tag parameterises
                if only_constants(exprs):
                    continue
                yield "SQL001", m.start(), {}
            elif re.search(r"\.(?:or|filter)\(\s*$", before):
                yield "SQL002", m.start(), {}
        for m in re.finditer(r"""(['"])(?:(?!\1).)*\1\s*\+\s*[A-Za-z_(]|[A-Za-z_)\]]\s*\+\s*(['"])(?:(?!\2).)*\2""", code):
            ls = code.rfind("\n", 0, m.start()) + 1
            le = code.find("\n", m.end())
            line = code[ls:le if le != -1 else len(code)]
            lits = " ".join(re.findall(r"""['"]([^'"]*)['"]""", line))
            if SQL_KW.search(lits + " "):
                yield "SQL001", ls + (len(line) - len(line.lstrip())), {}
    elif ctx.lang == "py":
        for m in re.finditer(r"""\b[fF][rR]?("{3}.*?"{3}|'{3}.*?'{3}|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')""", code, re.S):
            body = m.group(1)
            exprs = re.findall(r"(?<!\{)\{([^{}]+)\}(?!\})", body)
            if exprs and SQL_KW.search(body) and not only_constants(exprs):
                yield "SQL001", m.start(), {}
        for m in re.finditer(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')\s*(?:%\s*[\w(]|\.format\(|\+\s*[A-Za-z_])""", code):
            if SQL_KW.search(m.group(1)[1:-1] + " "):
                yield "SQL001", m.start(), {}


def rule_cors(ctx):
    code = ctx.code
    creds = re.search(r"(?i)Allow-Credentials['\"]?\s*[,:]\s*['\"]?true|\bcredentials\s*:\s*true|allow_credentials\s*=\s*True|supports_credentials\s*=\s*True", code)
    pats = [
        r"""Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]""",
        r"""Access-Control-Allow-Origin['"]?\s*[,:]\s*(?:req|request)\.headers""",
        r"\bcors\(\s*\)",
        r"""\borigin\s*:\s*(?:true\b|['"]\*['"])""",
        r"""allow_origins\s*=\s*\[\s*['"]\*['"]""",
        r"\bCORS\(\s*\w+\s*\)",
    ]
    for p in pats:
        for m in re.finditer(p, code):
            reflect = "headers" in m.group(0)
            yield "COR001", m.start(), {
                "severity": "high" if (creds or reflect) else "medium",
                "kind": "reflected origin" if reflect else "wildcard origin"}


def rule_release(ctx):
    for m in re.finditer(r"""android:debuggable\s*=\s*"true\"""", ctx.code):
        yield "REL001", m.start(), {"kind": "android:debuggable"}
    if ctx.lang == "py":
        for m in re.finditer(r"\.run\([^)\n]*\bdebug\s*=\s*True", ctx.code):
            yield "REL001", m.start(), {"kind": "server debug mode"}


def rule_llm(ctx):
    code = ctx.code
    if ctx.lang == "js":
        pats = [
            r"""role['"]?\s*:\s*['"]system['"]\s*,\s*['"]?content['"]?\s*:\s*(`(?:\\.|[^`\\])*`)""",
            r"""\bsystem(?:Prompt|Instruction)?['"]?\s*:\s*(`(?:\\.|[^`\\])*`)""",
        ]
        for p in pats:
            for m in re.finditer(p, code, re.S):
                exprs = re.findall(r"\$\{([^}]*)\}", m.group(1))
                if exprs and not only_constants(exprs):
                    yield "LLM001", m.start(), {}
        for m in re.finditer(r"""role['"]?\s*:\s*['"]system['"]\s*,\s*['"]?content['"]?\s*:\s*['"][^'"\n]*['"]\s*\+\s*[A-Za-z_]""", code):
            yield "LLM001", m.start(), {}
    elif ctx.lang == "py":
        pats = [
            r"""['"]role['"]\s*:\s*['"]system['"]\s*,\s*['"]content['"]\s*:\s*[fF]("{3}.*?"{3}|"[^"\n]*"|'[^'\n]*')""",
            r"""\bsystem(?:_prompt)?\s*=\s*[fF]("{3}.*?"{3}|"[^"\n]*"|'[^'\n]*')""",
        ]
        for p in pats:
            for m in re.finditer(p, code, re.S):
                exprs = re.findall(r"(?<!\{)\{([^{}]+)\}(?!\})", m.group(1))
                if exprs and not only_constants(exprs):
                    yield "LLM001", m.start(), {}


FULL_RULES = [rule_secret_formats, rule_secret_assign, rule_public_env_secret,
              rule_service_role_client, rule_storage, rule_routes,
              rule_entitlement, rule_logging, rule_network, rule_webview,
              rule_sql, rule_cors, rule_release, rule_llm]
SECRET_ONLY_RULES = [rule_secret_formats]


# --------------------------------------------------------------------------
# Sensitive files and git
# --------------------------------------------------------------------------

def sensitive_kind(name):
    low = name.lower()
    if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
        if re.search(r"\.(example|sample|template|dist|defaults?)$", low):
            return "env_template"
        return "env_file"
    if low == "debug.keystore":
        return None
    if re.search(r"\.(pem|key|p12|p8|pfx|jks|keystore|mobileprovision)$", low):
        return "key_material"
    if re.match(r"id_(rsa|dsa|ecdsa|ed25519)$", low):
        return "key_material"
    if (low in ("credentials.json", "credentials.yml", "credentials.yaml")
            or re.match(r"(service[-_]?account|client_secret).*\.json$", low)
            or re.search(r"serviceaccount.*\.json$|-adminsdk-.*\.json$", low)):
        return "credential_file"
    if low in ("google-services.json", "googleservice-info.plist"):
        return "firebase_config"
    if low in (".npmrc", ".netrc", ".pypirc"):
        return "tool_config"
    return None


STRICT_KINDS = {"env_file", "key_material", "credential_file", "secrets_dir"}


def git(root, *args, **kw):
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    try:
        p = subprocess.run(["git", "-C", root] + list(args), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           input=kw.get("input"), timeout=kw.get("timeout", 60))
        return p.returncode, p.stdout
    except Exception:
        return 127, b""


def git_tracked(root):
    rc, _ = git(root, "rev-parse", "--is-inside-work-tree")
    if rc != 0:
        return None
    rc, out = git(root, "ls-files", "-z")
    if rc != 0:
        return None
    return set(p for p in out.decode("utf-8", "replace").split("\0") if p)


def git_ignored(root, rel):
    rc, _ = git(root, "check-ignore", "-q", "--", rel)
    return True if rc == 0 else False if rc == 1 else None


# --------------------------------------------------------------------------
# Walk and scan
# --------------------------------------------------------------------------

def make_finding(rule, rel, line, col, extra):
    sev, title, ref = RULES[rule]
    f = {"rule": rule, "severity": extra.get("severity", sev), "file": rel,
         "line": line, "title": title, "reference": ref}
    if col is not None:
        f["col"] = col
    if extra.get("kind"):
        f["kind"] = extra["kind"]
    if extra.get("commit"):
        f["commit"] = extra["commit"]
    return f


def scan_text(rel, text, opts, rules, with_col=False):
    ctx = Ctx(rel, text, opts)
    seen, out = set(), []
    for fn in rules:
        for rule, idx, extra in fn(ctx):
            if rule in opts.disabled:
                continue
            line, col = ctx.pos(idx)
            key = (rule, line, extra.get("kind") if rule in ("SEC001", "WEB001") else None)
            if key in seen:
                continue
            seen.add(key)
            out.append(make_finding(rule, rel, line, col if with_col else None, extra))
    return out


def read_text(path, cap):
    with open(path, "rb") as fh:
        data = fh.read(cap)
    if b"\0" in data[:4096] and not path.endswith((".hbc", ".bundle", ".jsbundle")):
        return None
    return data.decode("utf-8", "replace")


def scan_single_file(path, opts):
    """A single file (for example a built bundle): secret formats only."""
    with open(path, "rb") as fh:
        text = fh.read(BIG_FILE_CAP).decode("latin-1")
    return scan_text(os.path.basename(path), text, opts, SECRET_ONLY_RULES, with_col=True)


def scan_tree(root, opts):
    findings, sensitive, scanned = [], [], 0
    tracked = git_tracked(root)

    def tracked_state(rel, is_dir=False):
        if tracked is None:
            return "unknown"
        if is_dir:
            return any(t.startswith(rel + "/") for t in tracked)
        return rel in tracked

    def note_sensitive(rel, kind, is_dir=False, count=None):
        state = tracked_state(rel, is_dir)
        entry = {"path": rel + ("/" if is_dir else ""), "kind": kind, "git_tracked": state}
        if count is not None:
            entry["files"] = count
        if state is False:
            entry["git_ignored"] = git_ignored(root, rel)
        sensitive.append(entry)
        if kind in STRICT_KINDS:
            if state is True and "FILE001" not in opts.disabled:
                findings.append(make_finding("FILE001", entry["path"], 0, None, {"kind": kind}))
            elif state is False and entry.get("git_ignored") is False and "FILE002" not in opts.disabled:
                findings.append(make_finding("FILE002", entry["path"], 0, None, {"kind": kind}))

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        reldir = os.path.relpath(dirpath, root)
        reldir = "" if reldir == "." else reldir.replace(os.sep, "/")
        keep = []
        for d in sorted(dirnames):
            rel = (reldir + "/" + d) if reldir else d
            if d in SECRET_DIRS:
                count = sum(len(fs) for _, _, fs in os.walk(os.path.join(dirpath, d)))
                note_sensitive(rel, "secrets_dir", is_dir=True, count=count)
                continue
            if d in SKIP_DIRS or os.path.islink(os.path.join(dirpath, d)):
                continue
            if d in TEST_DIRS and not opts.include_tests:
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            rel = (reldir + "/" + name) if reldir else name
            path = os.path.join(dirpath, name)
            kind = sensitive_kind(name)
            if kind:
                note_sensitive(rel, kind)
                continue
            if name in SKIP_FILES or os.path.islink(path):
                continue
            if TEST_FILE.search(name) and not opts.include_tests:
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in JS_EXT and ext not in PY_EXT and ext not in CFG_EXT and ext != ".map":
                continue
            try:
                size = os.path.getsize(path)
                if size > BIG_FILE_CAP:
                    continue
                text = read_text(path, BIG_FILE_CAP)
            except OSError:
                continue
            if text is None:
                continue
            scanned += 1
            minified = ext == ".map" or name.endswith(".min.js") or (
                text and max((len(l) for l in text.split("\n", 400)[:400]), default=0) > LONG_LINE
                and text.count("\n") < len(text) / 400)
            if size > opts.max_file_bytes or minified:
                findings.extend(scan_text(rel, text, opts, SECRET_ONLY_RULES, with_col=True))
            else:
                findings.extend(scan_text(rel, text, opts, FULL_RULES))
    return findings, sensitive, scanned


def scan_history(root, opts):
    """Secret formats in every line ever added. Reads `git log -p`."""
    out = []
    if git_tracked(root) is None:
        return out, False
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    cmd = ["git", "-C", root, "log", "--all", "-p", "-U0", "--no-color",
           "--no-ext-diff", "--no-textconv", "-n", str(opts.history_max_commits)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    commit, path, skip, seen = "", "", False, set()
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        if line.startswith("commit "):
            commit = line[7:19]
            continue
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
            base = os.path.basename(path)
            kind = sensitive_kind(base) if path else None
            in_secret_dir = any(p in SECRET_DIRS for p in path.split("/")[:-1])
            skip = bool(kind) or in_secret_dir
            kind = "secrets_dir" if in_secret_dir else kind
            if path and kind in STRICT_KINDS and ("HIST002", path) not in seen \
                    and "HIST002" not in opts.disabled:
                seen.add(("HIST002", path))
                out.append(make_finding("HIST002", path, 0, None, {"kind": kind, "commit": commit}))
            continue
        if skip or not path or not line.startswith("+") or line.startswith("+++"):
            continue
        if "HIST001" in opts.disabled:
            continue
        body = line[1:]
        kinds = [(k, s) for k, s, rx in SECRET_FORMATS if rx.search(body)]
        for m in JWT_RE.finditer(body):
            role = jwt_role(m.group(0))
            if role == "service_role":
                kinds.append(("service_role_jwt", "critical"))
        for kind, sev in kinds:
            key = ("HIST001", path, kind)
            if key in seen:
                continue
            seen.add(key)
            out.append(make_finding("HIST001", path, 0, None,
                                    {"kind": kind, "severity": sev, "commit": commit}))
    proc.wait()
    return out, True


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="scan_app.py",
        description="Static security scanner for React Native / Expo / Node / "
                    "Python repositories. Reads files only. Never prints a "
                    "secret value.")
    p.add_argument("path", nargs="?", help="repository folder, or one file "
                   "(a built bundle) for a secrets-only scan")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="hide findings below this level (default: low)")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high",
                   help="exit 1 when a finding at or above this level exists "
                        "(default: high)")
    p.add_argument("--auth-hint", action="append", metavar="NAME",
                   help="name of your own auth helper or middleware; a route "
                        "that mentions it counts as authenticated (repeatable)")
    p.add_argument("--public-prefix", action="append", metavar="PREFIX",
                   help="extra key prefix that is public by design (repeatable)")
    p.add_argument("--disable", action="append", default=[], metavar="RULE",
                   help="turn a rule off (repeatable)")
    p.add_argument("--include-tests", action="store_true",
                   help="also scan test folders and test files")
    p.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_BYTES,
                   help="larger files get secret-format rules only")
    p.add_argument("--git-history", action="store_true",
                   help="also search added lines of past commits for secret "
                        "formats (read-only `git log -p`)")
    p.add_argument("--history-max-commits", type=int, default=5000)
    p.add_argument("--list-rules", action="store_true",
                   help="print the rules and the stated limits, then exit")
    return p


def main(argv=None):
    parser = build_parser()
    opts = parser.parse_args(argv)
    opts.disabled = set(opts.disable)
    unknown = opts.disabled - set(RULES)
    if unknown:
        print("unknown rule: " + ", ".join(sorted(unknown)), file=sys.stderr)
        return 2
    if opts.list_rules:
        for rid in sorted(RULES):
            sev, title, ref = RULES[rid]
            print("%-8s %-9s %s  (%s)" % (rid, sev, title, ref))
        print("\nLimits:")
        for l in LIMITS:
            print("- " + l)
        return 0
    if not opts.path:
        parser.print_usage(sys.stderr)
        return 2
    if not os.path.exists(opts.path):
        print("not found: " + opts.path, file=sys.stderr)
        return 2

    sensitive, scanned, history_ran = [], 0, False
    if os.path.isfile(opts.path):
        try:
            findings = scan_single_file(opts.path, opts)
        except OSError as exc:
            print("cannot read: %s" % exc, file=sys.stderr)
            return 2
        scanned, mode = 1, "single-file (secret formats only)"
    else:
        findings, sensitive, scanned = scan_tree(opts.path, opts)
        mode = "tree"
        if opts.git_history:
            more, history_ran = scan_history(opts.path, opts)
            findings.extend(more)

    findings = [f for f in findings if RANK[f["severity"]] >= RANK[opts.min_severity]]
    findings.sort(key=lambda f: (-RANK[f["severity"]], f["file"], f["line"], f["rule"]))
    by_sev = {s: 0 for s in SEVERITIES}
    for f in findings:
        by_sev[f["severity"]] += 1
    failing = any(RANK[f["severity"]] >= RANK[opts.fail_on] for f in findings)

    if opts.json:
        json.dump({
            "tool": "app-shield-scan", "version": VERSION, "mode": mode,
            "summary": {"files_scanned": scanned, "findings": len(findings),
                        "by_severity": by_sev, "git_history_scanned": history_ran,
                        "fail_on": opts.fail_on, "failed": failing},
            "findings": findings, "sensitive_files": sensitive, "limits": LIMITS,
        }, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for f in findings:
            loc = f["file"] + (":%d" % f["line"] if f["line"] else "")
            if "col" in f:
                loc += ":%d" % f["col"]
            extra = " [%s]" % f["kind"] if f.get("kind") else ""
            extra += " (commit %s)" % f["commit"] if f.get("commit") else ""
            print("%-8s %-8s %s  %s%s" % (f["severity"].upper(), f["rule"], loc, f["title"], extra))
        if sensitive:
            print("\nCredential-type files (not opened):")
            for s in sensitive:
                state = {True: "TRACKED by git", False: "not tracked", "unknown": "git state unknown"}[s["git_tracked"]]
                if s.get("git_ignored") is False:
                    state += ", NOT ignored"
                elif s.get("git_ignored"):
                    state += ", ignored"
                n = " (%d files)" % s["files"] if "files" in s else ""
                print("  %-16s %s%s  %s" % (s["kind"], s["path"], n, state))
        print("\n%d files scanned, %d findings (critical %d, high %d, medium %d, low %d)."
              % (scanned, len(findings), by_sev["critical"], by_sev["high"],
                 by_sev["medium"], by_sev["low"]))
        if not findings:
            print("Zero findings is not proof. Run the scanner on the demo "
                  "project to confirm it still detects planted flaws.")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
