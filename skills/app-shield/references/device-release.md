# Device and release

Scanner rules: NET001, NET002, NET003, WEB001, REL001. MASVS groups (checked):
STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM, CODE, RESILIENCE, PRIVACY.

## Debug flags

- Release builds must not be debuggable. `android:debuggable="true"` in a
  release manifest is a finding (REL001). Stores reject debuggable apps, but a
  side-loaded or enterprise build has no such gate.
- Dev menus, mock logins, "skip paywall" switches and staging pickers must be
  compiled out of release builds, not hidden. Search for `__DEV__` and check
  what the false branch still allows.
- A hidden gesture or secret code that unlocks a feature is a client-side
  entitlement (see server-trust.md).
- Release logging: strip or silence `console.*` in production bundles. On
  Android, logs are readable over adb on a debuggable device.
- Server: no debug mode, no interactive error pages, no open API explorer in
  production.

## Cleartext traffic

Checked (Android network security configuration): cleartext is permitted by
default up to API level 27 and refused by default from API level 28. A
manifest or config can switch it back on.

- Do not set `usesCleartextTraffic="true"` or a base-config with
  `cleartextTrafficPermitted="true"` (NET002). If one legacy host needs it,
  add a `domain-config` for that host only.
- iOS App Transport Security blocks plain HTTP by default.
  `NSAllowsArbitraryLoads` switches that off for the whole app (NET002). Use a
  per-domain exception instead. (ATS details are unverified here: the Apple
  page could not be read on the check date.)
- Every `http://` URL in the app is a finding unless it points at a local
  development host (NET001).
- Never disable certificate checks (NET003): no `rejectUnauthorized: false`,
  no `verify=False`, no trust-all manager. "Only in dev" code ships.
- Use `debug-overrides` in the Android config for a debugging proxy CA. It
  applies only when the build is debuggable.

Certificate pinning: it protects against a rogue or user-installed CA. It
also breaks the app when the certificate rotates and the pin does not. Pin
only with a backup pin and a tested rotation plan. For most apps, correct TLS
without pinning is the right level.

## WebView settings

Checked (react-native-webview reference): `javaScriptEnabled` defaults to
true; `allowFileAccess`, `allowFileAccessFromFileURLs` and
`allowUniversalAccessFromFileURLs` default to false; `mixedContentMode`
defaults to `never`.

- `originWhitelist={["*"]}` lets the WebView navigate anywhere. List your
  origins.
- Do not enable the file-access switches for remote content.
- Do not load a URL that came from a deep link, a push payload or an API
  field without an allow-list check.
- `onShouldStartLoadWithRequest`: allow your origins, send everything else to
  the system browser.
- `onMessage` is an entry point from web content into the app. Check the
  sender's URL and validate the message. Never expose a token or a native
  capability to page script.
- `injectedJavaScript` built from variables is script injection into the page.
- Do OAuth in the system browser session, not in a WebView.

```tsx
<WebView
  source={{ uri: HELP_URL }}
  originWhitelist={["https://help.example.com"]}
  onShouldStartLoadWithRequest={(req) => req.url.startsWith("https://help.example.com/")}
  allowFileAccess={false}
  mixedContentMode="never"
/>
```

## Screenshots of sensitive screens

Checked (expo-screen-capture): `preventScreenCaptureAsync()` uses
`FLAG_SECURE` on Android, which also blanks the recent-apps preview. On iOS,
`enableAppSwitcherProtectionAsync()` blurs the app-switcher snapshot.

- Use it on screens with credentials, recovery codes, payment data, private
  documents. Not app-wide: it frustrates users and support.
- iOS cannot reliably block a user screenshot. Design for that: mask secrets
  by default, reveal on tap.
- Keep secrets out of notifications and out of the clipboard, or set a
  clipboard expiry where the platform supports it.

## Jailbreak and root claims: what they can and cannot do

Detection checks in the app run on a device the attacker controls. They can
be patched out or hooked. So:

- Can do: raise the cost for casual abuse, feed a risk score, satisfy a
  compliance checkbox, warn an honest user that the device is unsafe.
- Cannot do: protect a secret in the app, enforce a paywall, stop a
  determined attacker, replace any server-side check.
- Never write "the app is protected by root detection" as a mitigation for a
  server-trust finding.

Platform attestation (Play Integrity, App Attest) is stronger because the
verdict is verified on your server. Use it as one signal for abuse-prone
routes (sign-up, free-tier limits). Expect bypasses and false verdicts; do
not lock paying users out on it alone. (Unverified here: read the current
platform documentation before you rely on a specific guarantee.)

## Over-the-air update safety

Checked (Expo documentation): an update can replace JavaScript and assets but
not native code; the runtime version decides which builds accept an update;
`expo-updates` supports end-to-end code signing, verified on the device.

- An over-the-air channel is remote code execution into every installed app.
  Protect the publishing credentials like production deploy keys: few people,
  hardware-backed 2FA, tokens scoped to CI.
- Turn on update code signing. Keep the private key out of the repository and
  out of general CI variables.
- Bump the runtime version whenever native code changes, so an update cannot
  land on a build that lacks its native side.
- Publish to a staging channel first. Roll out in steps. Know how to roll
  back and test that.
- Keep updates inside the store rules: fixes and content, not a new purpose.
- Review an update like a release: the same scanner run, the same checks.

## Dependency and supply-chain checks

- Commit the lockfile. Install in CI with the frozen-lockfile command.
- Run the package manager's audit and read the high and critical results.
  Fix or record a reason for each.
- New dependency checklist: who publishes it, how many maintainers, when it
  last changed, does it have install scripts, does the name look like a typo
  of a popular package.
- Disable install scripts where you can; allow them per package.
- Native modules and config plugins run at build time with full access. Read
  them.
- Pin CI actions and base images by digest or exact version.
- Keep the build secrets away from pull-request builds from forks.
- Remove SDKs you no longer use. Each one is code and data flow you ship.

## Store privacy declarations must match real data flows

1. Build the data-flow list from the code, not from memory: every SDK and
   every outbound host, what data goes there, whether it is linked to the
   user, and why.
2. Find the hosts: search the bundle for URLs, and watch the app's traffic
   through a proxy on a debug build while you use every feature.
3. Compare with the App Store privacy details and the Play Data safety form.
   Typical gaps: an analytics SDK added later, crash reports with user ids,
   text sent to an LLM provider, a device id used for limits, photos sent to a
   recognition service.
4. Permissions: request only what a feature uses, at the moment it is used.
   Remove permissions that a removed feature left behind.
5. Tracking prompts and consent must come before the SDK that tracks starts.
6. Account deletion must exist in the app and, for Play, on the web (checked;
   see auth-sessions.md).
7. Repeat this at every release that adds or updates an SDK.

(Unverified here: the exact wording and categories of the two store forms.
Read the current store pages when you fill them in.)

## Notes for native iOS and Android code

- iOS: keychain items with a `ThisDeviceOnly` accessibility class for tokens;
  no secrets in `Info.plist` or `UserDefaults`; universal links over custom
  schemes; validate every `openURL` input.
- Android: `android:exported="false"` on every component that other apps need
  not start; validate intent extras; `allowBackup="false"` or backup rules
  that exclude token files; verified App Links; no secrets in `BuildConfig`
  or `strings.xml`.
- Both: the same server-trust rules apply. Native code is no harder to read
  for an attacker who wants to.

## How to prove the fixes

- Scanner: no NET, WEB or REL finding. The demo project is the positive
  control.
- Inspect the release artefact, not the source: unzip the build and read the
  merged manifest and the final `Info.plist`.
- Traffic check through a proxy: no plain HTTP request, no unknown host.
- Try the deep links and WebView URLs from the hostile list in
  auth-sessions.md.
