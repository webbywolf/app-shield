# Scanner rules and limits

`scripts/scan_app.py` is a pattern scanner. It reads text. It does not follow
imports or data flow. A finding is a lead to verify by reading the code. A
clean run is not proof.

## Use

```sh
python3 scripts/scan_app.py <repo>                    # text report
python3 scripts/scan_app.py <repo> --json             # machine-readable
python3 scripts/scan_app.py <repo> --auth-hint requireCaller --auth-hint withSession
python3 scripts/scan_app.py <repo> --git-history      # key formats in past commits
python3 scripts/scan_app.py <bundle-file>             # one file: key formats only
python3 scripts/scan_app.py --list-rules
```

Options: `--min-severity`, `--fail-on` (default high), `--disable RULE`,
`--public-prefix PREFIX`, `--include-tests`, `--max-file-bytes`,
`--history-max-commits`.

Exit codes: 0 no finding at or above `--fail-on`; 1 at least one; 2 usage
error or unreadable target.

Output never contains a matched value. A finding has: rule, severity, file,
line (and column for key formats in minified files), title, kind, reference.

## What it skips

- Folders: `node_modules`, `.git`, `Pods`, `build`, `dist`, `.expo`, `.next`,
  `vendor`, virtual environments, caches.
- Test folders and test files, unless `--include-tests`.
- Lock files and binary files.
- Credential files are never opened: `.env*`, anything under `secrets/`, key
  and certificate files, service-account files, keystores. They are listed
  under "Credential-type files" with their git state. FILE001 fires when git
  tracks one. FILE002 fires when git neither tracks nor ignores one.
- Files above `--max-file-bytes` and minified files get the key-format rule
  only.

## Rules

| Rule | Default | What it matches | Known false positives | Known misses |
|---|---|---|---|---|
| SEC001 | critical | Provider key formats: cloud access key ids, payment secret keys, code-host tokens, chat tokens, database secret keys, model-provider keys, mail keys, private-key blocks, JWTs whose payload says `service_role` | Documentation samples in a provider format; a non-anon JWT that is a test token (reported medium) | Formats not in the list; keys split across strings; encoded keys |
| SEC002 | high | A name containing secret, password, api key, token, private key, client secret and similar, assigned a literal of 12+ characters with letters and digits | Test data; a non-secret id stored under a key-like name; a public key from a provider whose prefix is not in the allow-list (use `--public-prefix`) | Secrets under neutral names; values without digits |
| SEC003 | high | A variable with a public bundle prefix (`EXPO_PUBLIC_`, `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`) whose name says secret, service role, private key, password or admin key | A badly named public value | A secret under a public prefix with a neutral name |
| SEC004 | critical | Service-role or admin-key names in a file that looks like app code (React or React Native imports, `.tsx`) | A comment-free mention in a type or a label | Client code that does not import React |
| FILE001 | high | A credential file tracked by git | A tracked file that holds only public values | Credential files with unusual names |
| FILE002 | medium | A credential file neither tracked nor ignored | | |
| HIST001 | critical | SEC001 formats in lines added by past commits (`--git-history`) | Same as SEC001 | Commits beyond `--history-max-commits`; unreachable objects |
| HIST002 | high | A credential file path in a past commit | | |
| STO001 | high | `AsyncStorage` / `localStorage` writes whose key or value names a token, password, session or secret | A key such as `auth.onboardingSeen` | Other storage libraries; wrappers |
| STO002 | medium | `storage: AsyncStorage` in a file that creates an auth client | An encrypted wrapper that happens to be named AsyncStorage | Custom adapters that write unencrypted |
| API001 | high (medium for GET-only) | A file route (`+api`, `route`, `pages/api`), an edge function, a registered Express-style route, or a Python route with no auth word in reach | Auth in an imported wrapper with a name the scanner does not know (use `--auth-hint`); routes that are public by design; global middleware in another file | A route that mentions an auth word but does not enforce it; a routing table built from data |
| ENT001 | high | Device storage keys that name premium, subscription, credits, quota, daily limit and similar; client code that updates such a column | A cached copy used only for display | Flags with other names; state kept in memory |
| ENT002 | high | Server code that reads `isPremium`, `isAdmin`, `credits` and similar from the request body, query or payload | A field the server only echoes or logs; an admin tool that sets the flag for another user after its own auth check | Other flag names; prices and amounts taken from the client |
| LOG001 | medium (high in server code) | Log calls whose arguments, outside string literals, include an identifier that names a token, password, secret, key, cookie or authorization, a whole `session`, or whole request headers | A boolean or a count with a token-like name | Logging through a wrapper; whole objects that contain tokens |
| NET001 | medium | `http://` URLs to hosts that are not local, private or XML namespaces | A URL that is only displayed or matched, never requested | URLs assembled at run time |
| NET002 | high | `usesCleartextTraffic` true, a base-config that permits cleartext, `NSAllowsArbitraryLoads` true | A debug-only manifest | Per-domain exceptions for hosts that should be TLS |
| NET003 | high | Certificate verification switched off in Node or Python | A test helper outside test folders | Custom trust managers in native code |
| WEB001 | high / medium | `originWhitelist` with `*`, universal or file access from file URLs, `allowFileAccess`, `mixedContentMode="always"` | A WebView that only shows a bundled local file | Unsafe `onMessage` handlers; unchecked `source` URLs |
| SQL001 | high | SQL keywords in a template literal, f-string, `%` format or `+` concatenation with a non-constant expression | Interpolated placeholder lists, allow-listed column names, SQL built for display | Query builders used unsafely; SQL assembled over several statements |
| SQL002 | medium | A template literal with interpolation passed to `.or(` / `.filter(` of a REST query builder | A value that was validated just above | Other builder methods |
| COR001 | medium (high with credentials or a reflected origin) | Wildcard or reflected `Access-Control-Allow-Origin`, `cors()` with no options, `origin: true` | A public read-only API where a wildcard is intended | CORS set at a proxy or platform level |
| REL001 | high | `android:debuggable="true"`; Python server `run(debug=True)` | A debug-only manifest | Other debug switches |
| LLM001 | medium | A system prompt built from a template with a non-constant expression | A server constant with a lower-case name | Prompts built over several statements; injection through tool results |

## How the scanner decides "server" and "client"

- Server: Python files; route files; files under `server/`, `backend/`,
  `functions/`, `workers/`, `jobs/`, `scripts/`, `supabase/`; files that
  import a server framework or a Node built-in.
- Client: other JavaScript or TypeScript files that import React, React
  Native or Expo packages, or end in `.tsx` / `.jsx`.
- ENT002 runs on server files. SEC004 and the column-write half of ENT001 run
  on client files.

## Working with the results

1. Run the demo first: `examples/app-shield-demo/vulnerable` must produce
   findings and `fixed` must produce none. That is the positive control.
2. Run it on the repository. Pass your auth helper names.
3. Read every critical and high finding in the code. Decide: confirmed, not a
   problem (write why), or needs a run-time test.
4. Do not tune the rules until the list is short. A rule you disable can no
   longer warn you.
5. The scanner does not replace the database audit, the two-user test or the
   route probe. Those test the running system.
