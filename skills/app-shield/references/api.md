# API

Scanner rules: API001, SQL001, SQL002, COR001, LOG001. Probe:
`scripts/probe_open_routes.py`.

OWASP API Security Top 10 2023 (checked): API1 Broken Object Level
Authorization, API2 Broken Authentication, API3 Broken Object Property Level
Authorization, API4 Unrestricted Resource Consumption, API5 Broken Function
Level Authorization, API6 Unrestricted Access to Sensitive Business Flows,
API7 Server Side Request Forgery, API8 Security Misconfiguration, API9
Improper Inventory Management, API10 Unsafe Consumption of APIs.

## 1. Build the route inventory first (API9)

List every route: file routes, registered routes, edge functions, RPC
functions, webhooks, cron endpoints, admin tools, old versions that still
deploy. For each one write: who may call it, how it knows the caller, which
objects it touches. A route nobody remembers is the one without a check.

## 2. Authentication on every route (API2)

- Default deny. A route is public only when it is on a written list.
- Verify the token on the server: signature, expiry, issuer, audience. Decoding
  a JWT without verifying it is not authentication.
- Take the user id from the verified token. Never from the body, the query or
  a header the client sets.
- One shared helper, called first in every handler:

```ts
export async function requireUser(request: Request) {
  const header = request.headers.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) throw new HttpError(401, "unauthenticated");
  const { data, error } = await authClient.auth.getUser(token);   // server-side verification
  if (error || !data.user) throw new HttpError(401, "unauthenticated");
  return data.user;
}
```

API001 reports a route file with no visible auth call. Tell the scanner the
name of your helper with `--auth-hint`. Then prove the result at run time:
start the API locally and run the probe with your route list. Every route
that is not marked `public` must answer 401 or 403 without credentials.

## 3. Object-level authorisation (API1, IDOR)

Being logged in is not the same as being allowed to touch this object.
For every id in a path, query or body, the query must also bind the owner:

```ts
// Wrong: any signed-in user reads any order.
// select * from orders where id = $1
const { rows } = await pool.query(
  "select * from orders where id = $1 and owner_id = $2", [orderId, user.id]);
if (rows.length === 0) return json({ error: "not_found" }, 404);   // 404, not 403: do not confirm existence
```

Test: with user A's token, request user B's object id on every route that
takes an id, for read, update and delete. Sequential ids make this trivial to
exploit; random ids only make it slower.

## 4. Property-level authorisation (API3)

- Mass assignment: never pass the request body to an update. Pick the allowed
  fields by name.
- Excess data: never return a whole row. Select the fields the screen needs.
  The app hiding a field is not protection.

```ts
const Input = { displayName: "string", avatarUrl: "string" } as const;   // allow-list
const patch = pick(body, Object.keys(Input));                             // role, plan, credits never pass
```

## 5. Function-level authorisation (API5): admin routes

- Admin routes check an admin role from the database or from a server-signed
  claim, on every request.
- "The admin screen is hidden in the app" is not a check.
- Keep admin routes on a separate path prefix or host, so that a rule at the
  edge can add a second gate.
- Internal and cron routes need a secret header compared in constant time, or
  network-level restriction. A guessable path is not a secret.

## 6. Input validation

- Validate type, length, range and format at the edge of every route. Reject
  unknown fields.
- SQL: bound parameters only. SQL001 reports interpolation and concatenation.
  Identifiers (table and column names) cannot be bound: map user input to an
  allow-list of names.
- Filter strings for a REST query builder are a grammar too. SQL002 reports a
  filter built from a variable; pass the value through the builder's value
  argument instead.
- URLs supplied by users (webhooks, "import from link", image fetch): this is
  SSRF (API7). Resolve the host, refuse private, loopback and link-local
  ranges, refuse redirects to them, and fetch with a timeout and a size cap.
- File uploads: check size and type on the server, generate the stored name,
  never serve user uploads from the API's own origin as HTML.

## 7. Rate limits and abuse limits (API4, API6)

- Limit by account and by IP. Limit harder on: login, sign-up, password
  reset, code redeem, OTP verify, anything that sends mail, SMS or push, and
  anything that costs money per call.
- Cap body size and request time. Cap array lengths inside the body.
- Pagination: a maximum page size enforced on the server. `limit=100000` must
  not be honoured. Prefer cursors to large offsets.
- Expensive search and export routes get their own budget.
- Return 429 with `Retry-After`.

```ts
const limit = Math.min(Math.max(Number(q.limit) || 20, 1), 100);
```

## 8. Error messages that leak (API8)

- The client gets a stable code and a short message. Stack traces, SQL text,
  file paths and upstream responses stay in the server log.
- Same answer for "no such user" and "wrong password".
- Same answer and same timing class for "not found" and "not yours".
- Turn off framework debug pages in production (rule REL001 for the common
  Python switch).

## 9. CORS

CORS is a browser rule. It does not protect an API from a script, a phone app
or curl. It matters when a browser holds credentials for your API.

- With cookie auth: never reflect the Origin header and never combine a
  wildcard with credentials. Use an exact allow-list.
- With bearer tokens kept in memory: a wildcard is low risk, but an allow-list
  is still the tidy default.
- COR001 reports wildcards and reflected origins. It is high when the same
  file also enables credentials.

## 10. Webhooks

Inbound webhooks are unauthenticated public routes until you verify them.
See server-trust.md for signature, replay and idempotency. Outbound webhooks
you send: sign them, and treat the target URL as an SSRF risk.

## 11. Logging without personal data or tokens

- Never log: authorization headers, cookies, tokens, passwords, full request
  bodies, payment data, precise location, message content.
- Log: request id, route, status, duration, user id (an internal id, not an
  email address).
- Redact at one place, in the logger, by key name.
- LOG001 reports log calls whose arguments have token-like names. It is high
  in server code, where logs are stored and shared, and medium in app code.
- Crash and analytics SDKs are logs too. Scrub before send.

```ts
const REDACT = /^(authorization|cookie|set-cookie|password|token|access_token|refresh_token|secret|api[-_]?key)$/i;
export const scrub = (o: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(o).map(([k, v]) => [k, REDACT.test(k) ? "[redacted]" : v]));
```

## 12. Unsafe consumption of other APIs (API10)

Data from a partner API, a scraped page or a model is input. Validate it,
bound it and escape it like user input.

## How to prove the fixes

- Probe: zero OPEN routes outside the public list. Add a route you know is
  open to the list first, so that a zero means something.
- Two-account tests for every id-taking route (read, update, delete).
- A request with extra fields (`role`, `plan`) leaves those columns unchanged.
- 200 requests in a minute to a limited route return 429 before the end.
- A forced error returns a code and no stack trace.
