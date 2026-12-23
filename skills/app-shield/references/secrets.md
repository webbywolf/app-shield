# Secrets

Scanner rules: SEC001, SEC002, SEC003, SEC004, FILE001, FILE002, HIST001, HIST002.

## The one rule

Everything that ships inside the app is public. A user can unpack the bundle
and read every string in it. Obfuscation and Hermes bytecode slow a reader
down. They do not hide a string.

So a key belongs in the app only when its provider says it is safe there, and
only when the server side enforces the real limits.

## What may be in the bundle

| Kind | In the app? | What must back it up |
|---|---|---|
| Database publishable key, or the older "anon" key | Yes | Row-level security on every exposed table |
| Billing SDK public key | Yes | Entitlements checked on the server |
| Payment publishable key | Yes | Prices and amounts set on the server |
| Analytics project key | Yes | Nothing sensitive in event properties |
| Push sender id, app ids, OAuth client id (public client, PKCE) | Yes | Redirect allow-list at the provider |
| Map / platform API key | Yes, restricted | Restrict it to your bundle id / package and to the APIs you use |
| Database secret key or "service role" key | Never | It bypasses row-level security |
| Billing provider secret key | Never | It can grant entitlements |
| Payment secret key, webhook signing secret | Never | |
| LLM provider key | Never | Call the model from your server |
| OAuth client secret, JWT signing secret | Never | |
| Push provider server key, mail provider key, storage access keys | Never | |

Facts checked in the documentation (see sources.md):

- Expo inlines every `EXPO_PUBLIC_` variable into the JavaScript bundle. The
  Expo documentation says not to put secrets in them.
- Supabase: the publishable key (`sb_publishable_...`) and the legacy `anon`
  key are designed for client apps. The secret key (`sb_secret_...`) and the
  legacy `service_role` key bypass row-level security and must stay on a
  server.
- The billing provider checked (RevenueCat) separates public SDK keys from
  secret keys (`sk_` prefix) and says never to embed a secret key in an app.

A variable named `EXPO_PUBLIC_..._SECRET` is a contradiction. Rule SEC003
reports it.

## Where to look

1. Source. Run `scripts/scan_app.py <repo>`. SEC001 matches known key formats.
   SEC002 matches a secret-like name with a literal value.
2. Config that is compiled in: `app.json`, `app.config.js` (`extra`),
   `eas.json` (`env`), `Info.plist`, `AndroidManifest.xml`, `strings.xml`,
   `gradle.properties`.
3. The built bundle. Source can be clean while the bundle is not, because a
   build-time variable was inlined. Export and scan the result:

   ```sh
   npx expo export --platform ios --output-dir /tmp/shield-export
   python3 scripts/scan_app.py /tmp/shield-export/_expo/static/js/ios/<bundle-file>
   ```

   A single file is scanned for key formats only. For a store binary, unzip
   the `.ipa` or `.apk` and scan `main.jsbundle` / `index.android.bundle`.
   Also search the bundle for the names of your server-only variables.
   (The export path layout is unverified for your Expo SDK version; list the
   output folder.)
4. Git history. A deleted secret is still in history.
   `python3 scripts/scan_app.py <repo> --git-history` reads `git log -p` and
   reports key formats in added lines, and credential files that were ever
   committed. It reports file and commit, never the value.
5. Credential files. The scanner never opens `.env*`, `secrets/`, key files or
   service-account files. It lists them and says whether git tracks or ignores
   them (FILE001, FILE002).
6. Places a scanner cannot see: CI variables, build service secrets, crash
   reports, analytics events, screenshots in tickets, chat logs.

## Env handling

- Keep one `.env.example` with names and no values. Ignore every other `.env*`.
- Server secrets live in the host's secret store, not in the repository.
- In a monorepo, keep app env files and server env files apart. A shared file
  is how a server key gets a public prefix.
- Build services: store server secrets with the most restrictive visibility
  the service offers. Variables that the app code reads are public whatever
  the setting says.
- Never log the environment. Never return it from a debug route.

## If a secret leaked: rotation steps

A leaked secret is compromised from the moment it was pushed or shipped.
Deleting the line does not undo that.

1. Rotate first. Create a new key at the provider.
2. Deploy the new key to the server. Confirm that the server works.
3. Revoke the old key. Do not leave both alive "for a while" unless the
   provider offers a timed overlap and you set a short one.
4. Read the provider's logs for use of the old key since the leak date.
5. Remove the secret from the working tree. Decide about history: rewriting
   history is optional once the key is dead, and it breaks clones.
6. If the secret shipped in an app version, the old key must be dead even
   though old app versions still hold it. Those versions lose the feature when
   you revoke. Ship a version that makes the call through your server first
   when you can afford the wait; when the key is being abused, revoke now.
7. Write down what leaked, for how long, and what the logs showed.

## Fix pattern: move the call to the server

```ts
// Before (in the app): the key ships to every user.
// const res = await fetch(PROVIDER_URL, { headers: { Authorization: `Bearer ${PROVIDER_KEY}` } });

// After (in the app): the app calls your API with the user's session.
const res = await fetch(`${API_BASE}/assistant`, {
  method: "POST",
  headers: { Authorization: `Bearer ${session.access_token}` },
  body: JSON.stringify({ question }),
});

// On the server: authenticate, apply limits, then call the provider.
// const key = process.env.PROVIDER_KEY;   // never a public-prefixed variable
```

## How to prove the fix

- The scanner reports no SEC rule on the repository and on the exported bundle.
- `grep -c` for the old key's first eight characters in the exported bundle
  returns 0. Run the same grep for a string you know is in the bundle, so that
  a zero is meaningful.
- The old key is rejected by the provider (one request, expect 401).
