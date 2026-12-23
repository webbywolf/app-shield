# app-shield

An agent skill for a defensive security review of your own mobile app and its
backend: find the holes, fix the cause, and prove each fix.

It is plain Markdown plus small scripts with no dependencies. It works with
Claude Code and any other agent that reads the `SKILL.md` format. It fits a
React Native or Expo app (or a native iOS or Android app) with a REST API and
a Postgres or Supabase database.

## The idea

The app is in the attacker's hands. Everything in the bundle can be read and
everything the app sends can be forged. So every secret, permission check,
limit and entitlement has to live on the server or in the database. Most
findings are one sentence: "the server trusted the client."

## For your own system only

- The skill tells the agent to work only on code, databases and hosts you own,
  and to ask when ownership is unclear.
- The route probe sends `GET`, `HEAD` and `OPTIONS` only, never follows
  redirects, and refuses to run without `--i-own-this-system`.
- The scanner never prints a secret value and never opens an `.env` file.
- Run-time tests belong on a local or staging stack with test accounts.

## What it covers

| Area | Key question |
|---|---|
| Secrets | Is any key in the bundle that the provider does not call public? |
| Auth and sessions | Where do tokens live, and do logout, deletion and links behave? |
| Server trust | Does the server decide every paid feature, limit and reward? |
| Database | Can user A, or nobody at all, read or write user B's rows? |
| API | Does every route know its caller and check the object? |
| LLM features | What can a fully steered model see and do? |
| Device and release | What do the release build and its updates allow? |
| Report | Is every finding backed by evidence and every fix by proof? |

## Install

```sh
git clone https://github.com/webbywolf/app-shield.git
cp -r app-shield/skills/app-shield ~/.claude/skills/
```

Then ask: "audit my app's security with app-shield".

## Use the scripts directly

```sh
# 1. prove the scanner works: findings on the vulnerable demo, none on the fixed one
python3 skills/app-shield/scripts/scan_app.py examples/app-shield-demo/vulnerable
python3 skills/app-shield/scripts/scan_app.py examples/app-shield-demo/fixed

# 2. scan your project, its git history, or an exported bundle
python3 skills/app-shield/scripts/scan_app.py path/to/your/project --auth-hint yourAuthHelper
python3 skills/app-shield/scripts/scan_app.py path/to/your/project --git-history
```

| Script | Purpose | Network |
|---|---|---|
| `scan_app.py` | Static scan of a repo, a bundle file or git history. Text or JSON | None |
| `rls_audit.sql` | Read-only catalogue audit: tables without row-level security, `USING (true)` policies, definer functions without a fixed search path, grants to anonymous roles | Your database |
| `rls_isolation_test.sql` | Acts as user A and as an anonymous caller against user B's row, records eleven checks, rolls back | Your database |
| `storage_audit.sql` | Bucket and object-policy listing | Your database |
| `probe_open_routes.py` | Unauthenticated probe of your own routes | Only the base URL you pass |

A clean run is not proof of a secure app. The skill asks for a positive control
before any result is trusted, and keeps tool findings apart from confirmed ones.

## Tests

```sh
python3 -B -m unittest discover -s tests/app-shield
```

45 tests. The SQL tests start a throwaway local PostgreSQL (`initdb`) and skip
when it is not installed.

## What has not been verified

- `storage_audit.sql` was not executed.
- The SQL was run on PostgreSQL 14; one view fix needs version 15 or later.
- Statements the authors could not confirm against documentation are listed
  as "unverified" in `skills/app-shield/references/sources.md`.

## Limits

It does not test native binaries, cryptography implementations or cloud
infrastructure. It does not replace a professional penetration test for an app
that handles money, health data or children's data.

## Related

- [app-feel](https://github.com/webbywolf/app-feel): mobile screens that feel finished.
- [store-ready](https://github.com/webbywolf/store-ready): store listings and screenshot sets.

## Licence

MIT. See [LICENSE](LICENSE).
