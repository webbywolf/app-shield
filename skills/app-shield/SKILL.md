---
name: app-shield
description: Defensive security review and hardening for a mobile app and its backend. Use when a developer asks to audit, harden or pen-test THEIR OWN React Native / Expo app (or native iOS / Android app) with a REST API, Postgres row-level security (for example Supabase), object storage, push, in-app purchases or an LLM feature. Covers secrets in bundles, token storage, deep links, server-side entitlement checks, webhook verification, RLS proofs, IDOR, rate limits, prompt injection, WebView and release settings. Ships a static scanner, Postgres audit SQL, a two-user isolation test and an unauthenticated-route probe, plus a finding report format.
license: MIT
compatibility: Scripts need Python 3.8+ (standard library only). The SQL needs PostgreSQL and psql or a SQL editor. git is optional.
metadata:
  author: Webbywolf
  version: "0.1.0"
---

# app-shield

A method to find and close security holes in a mobile app and its backend.
It is for the developer's own system. It is defensive.

## Ground rules

1. Work only on code, databases and hosts the developer owns. Ask when
   ownership is unclear. Never scan or probe anything else.
2. Never print, copy or commit a secret value. Report file, line and kind.
3. Do not open credential files (`.env*`, `secrets/`, key files) unless the
   developer asks. The scanner lists them without opening them.
4. Exploit tests run on a local or staging stack with test accounts. Never
   read real users' data to prove a point. Never run a destructive test.
5. A tool finding is a lead. Read the code before you call it a finding.
6. A clean tool run is not proof. Show a positive control first.
7. Do not change production settings, rotate keys or deploy without the
   developer's explicit go-ahead. Say what you would do and wait.
8. Write "unverified" for anything you did not check.

## The core idea

The app is in the attacker's hands. Everything in the bundle is readable.
Everything the app sends can be forged. So every secret, every permission
check, every limit and every entitlement must live on the server or in the
database. Most findings are one sentence: "the server trusted the client."

## Workflow

### Step 1: Scope and inventory

Write down, before any tool runs:

- repositories and the commit under review;
- the stack: app framework, API host, database, auth provider, storage,
  billing provider, push, LLM provider;
- every API route, edge function, RPC function, webhook and cron endpoint;
- every exposed table, view and bucket;
- every third-party SDK and outbound host;
- what is out of scope.

### Step 2: Positive control

Prove that the tools work here before you trust their silence. The demo is in
the skill's repository (`examples/`), not in the skill folder: clone
github.com/webbywolf/app-shield if only the skill folder is installed.

```sh
python3 scripts/scan_app.py <skill-repo>/examples/app-shield-demo/vulnerable   # must list findings
python3 scripts/scan_app.py <skill-repo>/examples/app-shield-demo/fixed        # must list none
```

### Step 3: Static scan

```sh
python3 scripts/scan_app.py <repo> --auth-hint <yourAuthHelper> [--json]
python3 scripts/scan_app.py <repo> --git-history        # key formats in past commits
python3 scripts/scan_app.py <exported-bundle-file>      # what actually ships
```

Read `references/scanner-rules.md` for each rule's false positives and
misses. Sort results into: confirmed, not a problem (with the reason), needs
a run-time test.

### Step 4: Review the eight areas

Work through each area. Read the reference when you reach it. Each one has
the checks, copy-ready fixes and the way to prove a fix.

| # | Area | Key question | Reference |
|---|---|---|---|
| 1 | Secrets | Is any key in the bundle that the provider does not call public? | `references/secrets.md` |
| 2 | Auth and sessions | Where do tokens live, and do logout, deletion and links behave? | `references/auth-sessions.md` |
| 3 | Server trust | Does the server decide every paid feature, limit and reward? | `references/server-trust.md` |
| 4 | Database | Can user A, or nobody at all, read or write user B's rows? | `references/database.md` |
| 5 | API | Does every route know its caller and check the object? | `references/api.md` |
| 6 | LLM features | What can a fully steered model see and do? | `references/llm.md` |
| 7 | Device and release | What do the release build and its updates allow? | `references/device-release.md` |
| 8 | Report | Is every finding backed by evidence and every fix by proof? | `references/report-format.md` |

### Step 5: Run-time proofs (own system only)

Database, as an admin role on a local or staging copy:

```sh
psql "$OWN_DB_URL" -X -A -F '|' -f scripts/rls_audit.sql
psql "$OWN_DB_URL" -X -v ON_ERROR_STOP=1 -f scripts/rls_isolation_test.sql
```

`rls_audit.sql` is one read-only SELECT: tables without RLS, `USING (true)`
policies, definer functions without a fixed search_path, grants to anonymous
roles, owner-rights views. Edit the `cfg` arrays first.
`rls_isolation_test.sql` is a template: it acts as user A and as an anonymous
caller against user B's row, records eleven checks and rolls back. Copy it per
table and edit the CONFIG block. `storage_audit.sql` lists bucket settings
(not run by the tests; see the file header).

API, against a stack the developer owns:

```sh
python3 scripts/probe_open_routes.py --base-url http://127.0.0.1:8081 \
  --routes-file routes.txt --i-own-this-system
```

It sends GET, HEAD or OPTIONS without credentials and lists the routes that
answer 2xx. It has no write methods. Mark intended public routes with
`public ` in the routes file. Check write routes with two-account tests.

Then the manual tests that no script replaces:

- two test accounts: A requests B's object on every id-taking route;
- a free account calls every paid route directly, with forged flags;
- a webhook with a bad signature, an old timestamp, and a duplicate;
- parallel requests against every limit and every code redemption;
- the hostile prompt set from `references/llm.md`;
- the hostile deep links from `references/auth-sessions.md`.

### Step 6: Fix

- Fix the cause, not the instance. One open route usually means the default
  is "open". Make the default "closed" and list the exceptions.
- When one flaw is found, search the whole codebase and schema for the same
  pattern before you move on.
- Smallest change that closes the hole. Keep unrelated refactors out.
- Leaked secret: rotate first, then clean up (`references/secrets.md`).

### Step 7: Prove and report

For each fix, a test that failed before and passes after, kept in CI. Then
write the report in the format of `references/report-format.md`: findings by
real impact, then "reported by tools but not a real problem", "checked and
fine" and "not verified".

## Severity in one line each

- Critical: anyone reads or changes other users' data at scale, takes over
  accounts or spends your money without limit.
- High: a normal user reaches another user's data or paid features easily.
- Medium: needs a precondition, or leaks limited data.
- Low: hardening.

The scanner's severity is a default. The report's severity is decided after
reading the code.

## Scripts

| Script | Purpose | Network |
|---|---|---|
| `scripts/scan_app.py` | Static scan of a React Native / Expo / Node / Python repo, a bundle file, or git history. Text or JSON. Exit 0 / 1 / 2 | None |
| `scripts/rls_audit.sql` | Read-only catalogue audit for Postgres | Your database |
| `scripts/rls_isolation_test.sql` | Two-user and anonymous isolation test, rolled back | Your database |
| `scripts/storage_audit.sql` | Bucket and object-policy listing (unverified) | Your database |
| `scripts/probe_open_routes.py` | Unauthenticated GET / HEAD / OPTIONS probe of your routes | Only the base URL you pass |

## What this skill does not do

- It does not test native binaries, cryptography implementations or
  infrastructure (cloud IAM, network, hosts).
- It does not replace a professional penetration test for an app that handles
  money, health data or children's data.
- The scanner finds patterns. Logic flaws need the manual tests in Step 5.

Sources and the list of unverified statements: `references/sources.md`.
