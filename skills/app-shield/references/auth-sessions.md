# Auth and sessions

Scanner rules: STO001, STO002, LOG001. MASVS groups: STORAGE, AUTH, PLATFORM.

## Token storage on the device

| Store | Encrypted at rest | Use for |
|---|---|---|
| AsyncStorage, MMKV without a key, plain files, SharedPreferences, UserDefaults | No | Settings, caches, UI state |
| Keychain (iOS), Keystore-backed storage (Android), `expo-secure-store` | Yes | Refresh tokens, session, API tokens |

Checked facts: the React Native documentation calls AsyncStorage unencrypted
and says not to use it for tokens. `expo-secure-store` keeps values in the
iOS keychain and Android Keystore-backed storage.

Things to know about `expo-secure-store` (checked):

- Values above about 2048 bytes can be rejected on some iOS versions. A full
  session object can be larger than that.
- On iOS the keychain entry can survive an uninstall. Clear stale sessions on
  first launch (keep a "first run" flag in ordinary storage).
- `keychainAccessible` defaults to `WHEN_UNLOCKED`. Use
  `WHEN_UNLOCKED_THIS_DEVICE_ONLY` when a token must not move to a new device
  with a backup.
- `requireAuthentication` ties a value to biometrics. The value is lost when
  the user changes biometric enrolment.

### Fix: session in secure storage

Small tokens: store them directly.

```ts
import * as SecureStore from "expo-secure-store";

const secureAdapter = {
  getItem: (key: string) => SecureStore.getItemAsync(key),
  setItem: (key: string, value: string) =>
    SecureStore.setItemAsync(key, value, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    }),
  removeItem: (key: string) => SecureStore.deleteItemAsync(key),
};
// createClient(url, publishableKey, { auth: { storage: secureAdapter, persistSession: true } })
```

Large sessions: keep a random 256-bit key in secure storage, encrypt the
session with it (AES-GCM or the library your auth vendor documents), and put
only the ciphertext in AsyncStorage. STO002 reports a session persisted
straight through AsyncStorage. It is medium, not high: the app sandbox still
protects the file on a non-rooted device, and device backups and rooted
devices are the exposure.

## Refresh, logout, deletion

- Access tokens are short-lived. Refresh tokens rotate: each use returns a new
  one and the old one stops working. Reuse of an old refresh token revokes the
  session family. (Check that your auth provider does this; unverified here.)
- Logout must do three things: revoke the session on the server, delete the
  tokens from secure storage, and clear cached user data and the push token
  binding. A logout that only clears local state leaves a live refresh token.
- Test it: copy the refresh token, log out, then try to use the copy. It must
  fail.
- Password change and "log out everywhere" revoke all refresh tokens.
- Account deletion. Apple guideline 5.1.1(v) requires that an app with account
  creation lets the user start deletion inside the app. Google Play requires
  an in-app path and a web link. Both checked. Deletion must remove the
  account record and personal data, cancel or explain subscriptions, revoke
  Sign in with Apple tokens when that login is used, and delete stored files.
  The delete route needs a fresh authentication and must act only on the
  caller's own id, taken from the token.

## Deep links and universal links

Checked fact: custom URL schemes have no registry. Another app can register
your scheme and receive the link.

Rules:

1. Never put a token, code or password in a custom-scheme link.
2. Use universal links (iOS) and verified App Links (Android) for anything
   that carries authority: magic links, password reset, OAuth redirects where
   the provider allows https redirects. They need the association files
   `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json`.
3. Treat every link parameter as untrusted input. A link is something an
   attacker can make a victim tap.
4. A link may navigate. A link must not perform an action. "Open the redeem
   screen with this code filled in" is fine. "Redeem this code" needs a
   confirmation tap.
5. Open redirect: do not navigate to, or load in a WebView, a URL taken from a
   link parameter. Use an allow-list.

```ts
const ALLOWED_PATHS = new Set(["/item", "/invite", "/reset"]);
const ALLOWED_WEB_HOSTS = new Set(["app.example.com"]);

export function safeRoute(raw: string): string | null {
  let url: URL;
  try { url = new URL(raw); } catch { return null; }
  if (url.protocol === "https:" && !ALLOWED_WEB_HOSTS.has(url.host)) return null;
  if (!ALLOWED_PATHS.has(url.pathname)) return null;
  return url.pathname + url.search;       // parameters are validated again by the screen
}
```

Test: craft links with a foreign host, with `//evil.example` in a `next`
parameter, with `javascript:` and with an over-long id. Each must end on a
safe screen.

## OAuth redirect handling

- Use the authorization code flow with PKCE. Checked: the Expo guide
  recommends it and calls the implicit flow legacy.
- No client secret in the app. A mobile app is a public client.
- Register exact redirect URIs at the provider. No wildcards.
- Check `state` on return. Reject a response whose `state` you did not send.
- Exchange the code once. Keep the tokens in secure storage.
- Use the system browser session (ASWebAuthenticationSession, Custom Tabs),
  not an embedded WebView. `expo-web-browser` and `expo-auth-session` do this.
- With a custom-scheme redirect, PKCE is what stops an app that hijacks the
  scheme from using the stolen code. Without PKCE the flow is open.

## How to prove the fixes

- On a debug build, list ordinary storage and confirm no token is in it.
- Log out, then replay the old refresh token against the auth endpoint: 4xx.
- Delete a test account, then query for its rows and files: none.
- Run the hostile deep links above.
