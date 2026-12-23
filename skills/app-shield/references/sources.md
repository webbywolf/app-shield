# Sources and check status

Facts in the references were checked against public documentation on
2026-12-22 (UTC). Wording in this skill is original. Documentation changes:
check again before you rely on a version-specific detail.

## Checked on 2026-12-22 (UTC)

| Topic | Source |
|---|---|
| `EXPO_PUBLIC_` variables are inlined and readable | https://docs.expo.dev/guides/environment-variables/ and https://docs.expo.dev/eas/environment-variables/manage/ |
| SecureStore: platform stores, size note, persistence, options | https://docs.expo.dev/versions/latest/sdk/securestore/ |
| Updates: runtime versions, code signing | https://docs.expo.dev/eas-update/runtime-versions/ and https://docs.expo.dev/eas-update/code-signing/ |
| Screen capture: FLAG_SECURE, app-switcher blur | https://docs.expo.dev/versions/latest/sdk/screen-capture/ |
| OAuth in Expo: PKCE, implicit flow legacy, scheme | https://docs.expo.dev/guides/authentication/ |
| Android App Links association file | https://docs.expo.dev/linking/android-app-links/ |
| AsyncStorage unencrypted; URL schemes have no registry; PKCE; pinning | https://reactnative.dev/docs/security |
| WebView prop defaults | https://github.com/react-native-webview/react-native-webview/blob/master/docs/Reference.md |
| Publishable and secret keys, legacy anon and service_role, role mapping, grants before RLS | https://supabase.com/docs/guides/getting-started/api-keys and https://supabase.com/docs/guides/database/secure-data |
| RLS policies, `security_invoker` views, definer functions with empty search_path | https://supabase.com/docs/guides/database/postgres/row-level-security |
| Testing policies with a role switch and `request.jwt.claims` | https://supabase.com/docs/guides/local-development/testing/overview |
| Storage object policies | https://supabase.com/docs/guides/storage/schema/helper-functions |
| RLS semantics: owner bypass, FORCE, default deny, USING / WITH CHECK, permissive / restrictive, TRUNCATE and REFERENCES, constraint checks | https://www.postgresql.org/docs/current/ddl-rowsecurity.html |
| SECURITY DEFINER safety, default EXECUTE to PUBLIC | https://www.postgresql.org/docs/current/sql-createfunction.html |
| MASVS control groups | https://mas.owasp.org/MASVS/ |
| API Security Top 10 2023 | https://owasp.org/API-Security/editions/2023/en/0x11-t10/ |
| Top 10 for LLM Applications 2025 | https://genai.owasp.org/llm-top-10/ |
| Android cleartext defaults, debug-overrides, pin sets | https://developer.android.com/privacy-and-security/security-config |
| Apple account deletion, guideline 5.1.1(v) | https://developer.apple.com/support/offering-account-deletion-in-your-app/ |
| Google Play account deletion | https://support.google.com/googleplay/android-developer/answer/13327111 |
| Billing provider key types (public SDK key, `sk_` secret key) | https://www.revenuecat.com/docs/projects/authentication |
| Billing webhook: authorization header, retries, duplicates | https://www.revenuecat.com/docs/integrations/webhooks |
| Payment webhook: signature header, raw body, 5-minute tolerance, duplicates | https://docs.stripe.com/webhooks |
| Agent Skills format | https://agentskills.io/specification |

## Unverified (stated from general knowledge, not checked on that date)

- iOS App Transport Security details. The Apple page returned no readable
  text.
- Prefixes of billing SDK public keys (`appl_`, `goog_`, `amzn_`) and the
  analytics key prefix `phc_` in the scanner's allow-list.
- Refresh-token rotation and reuse detection of any specific auth provider.
- Play Integrity and App Attest guarantees.
- The categories and wording of the App Store privacy details and the Play
  Data safety form, beyond account deletion.
- Store server notifications for purchases (formats, signing).
- The folder layout of `expo export` output.
- `scripts/storage_audit.sql` and its column names: not executed.
- `security_invoker` views: the SQL tests ran on PostgreSQL 14, which does
  not support the option.
- Whether a hosted platform lets every role use temporary objects. The
  isolation test does not depend on it.
- Package-manager audit and provenance features.
