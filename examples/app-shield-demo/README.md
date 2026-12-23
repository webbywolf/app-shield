# app-shield demo project

An invented app, "shield-demo", in two copies:

- `vulnerable/` has planted security flaws.
- `fixed/` is the same project with each flaw closed.

It exists so that the scanner and the SQL scripts can be seen to work. It is
the positive control for a clean run on a real project.

Nothing here is real. Hosts end in `.invalid`, which can never resolve. Every
"secret" is the literal text `fixture-only-...-not-a-real-value`. No file
contains a string in a secret key format; the tests build those at run time.
The fixed app holds one made-up key with a public SDK prefix (`appl_`), which
is the kind of key a bundle may carry.

## Try it

```sh
python3 skills/app-shield/scripts/scan_app.py examples/app-shield-demo/vulnerable
python3 skills/app-shield/scripts/scan_app.py examples/app-shield-demo/fixed
```

Expected: 37 findings in `vulnerable/` (exit code 1), none in `fixed/` (exit
code 0).

## Where the flaws are

In `vulnerable/`, a comment `plant:RULE` marks each planted line. In `fixed/`,
a comment `near-miss:RULE` marks code that looks close to a flaw and must not
be reported. `expected-extra.json` lists the plants in JSON and XML files,
which cannot carry a comment.

| File | Planted |
|---|---|
| `app.json` | secret in app config, cleartext allowed on iOS |
| `android/.../AndroidManifest.xml` | debuggable build, cleartext allowed |
| `src/lib/config.ts` | hard-coded secret, secret under a public prefix, `http://` API |
| `src/lib/session.ts` | token in AsyncStorage, session persisted unencrypted, token in the log |
| `src/lib/adminClient.tsx` | admin key referenced in app code |
| `src/screens/PaywallScreen.tsx` | paid state decided on the device |
| `src/screens/HelpScreen.tsx` | WebView that trusts every origin |
| `src/app/api/orders+api.ts` | no caller check, client flag trusted, SQL by interpolation, wildcard CORS |
| `src/app/api/search+api.ts` | no caller check, filter string from input |
| `src/app/api/assistant+api.ts` | fetched text inside the system prompt |
| `server/index.js` | open CORS, admin route without a check, TLS check off, headers in the log |
| `worker/service.py` | the same classes in Python |
| `db/schema.sql` | table without RLS, `USING (true)` policy, unsafe definer function, owner-rights view |

## The database half

`db/schema.sql` expects the roles `anon` and `authenticated` and a function
`auth.uid()`. The tests create stand-ins for them on a throwaway local
PostgreSQL (`tests/app-shield/pg_standins.sql`), load each schema, and run
`rls_audit.sql` and `rls_isolation_test.sql` against it.
