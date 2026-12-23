# Server trust

Scanner rules: ENT001, ENT002. OWASP API Top 10 2023: API1, API3, API5, API6.

## The rule

The app is a remote control that the attacker also holds. Any value the app
sends can be changed. Any check the app performs can be skipped. A paid
feature, a limit or a reward is real only when the server decides it.

Ask of every gate: "If I call the API with curl and skip the app, what stops
me?" If the answer is "the app would not show the button", it is a finding.

## What must be decided on the server

| Thing | Server-side source of truth | Client may |
|---|---|---|
| Paid features | Entitlement row written by a verified webhook, or a live call to the billing provider | Cache it for display |
| Daily or monthly limits | Counter in the database, updated in the same transaction as the work | Show the remaining count |
| Prices, discounts | Price table on the server | Send a product id, never an amount |
| Promo codes | Code table with status, expiry, per-user and global caps | Send the code |
| Referral rewards | Reward granted when the referred account meets a server-side condition | Send the referral code once |
| Roles, admin | Role in the database or in a token the server signed | Nothing |
| Trial state | Server record keyed by account and by store transaction | Nothing |

ENT002 reports a server route that reads flags such as `isPremium`, `isAdmin`
or `credits` from the request. ENT001 reports entitlement or usage state kept
in device storage, and client code that writes an entitlement column.

## Fix: entitlement check on the server

```ts
export async function POST(request: Request) {
  const user = await requireUser(request);             // identity from the verified token
  const ent = await getEntitlement(user.id);           // server-side row
  if (!ent.active) return json({ error: "upgrade_required" }, 402);
  // ... do the paid work
}
```

## Fix: a limit that cannot be raced

Checking the counter and then incrementing it in two statements lets parallel
requests pass together. Do it in one statement.

```sql
-- One row per user and day. The update succeeds only while under the limit.
insert into usage_daily (user_id, day, used)
values ($1, current_date, 1)
on conflict (user_id, day)
do update set used = usage_daily.used + 1
where usage_daily.used < $2          -- $2 = the limit, read on the server
returning used;
-- No row returned: the limit is reached. Return 429.
```

Test it with 20 parallel requests at a limit of 5. Exactly 5 may succeed.

Limits keyed only by a device id or an install id are reset by reinstalling.
Key them by account. For anonymous use, accept that the limit is soft, or
require an attested device (see device-release.md).

## Promo codes and referrals

- Codes are random, at least 10 characters from a large alphabet. A short or
  sequential code can be enumerated.
- Redeem in one transaction: lock the code row, check status, expiry, the
  per-user cap and the global cap, write the redemption, grant the benefit.
- A unique constraint on (code_id, user_id) is the real per-user cap.
- Rate-limit the redeem route by account and by IP.
- Return the same error for "unknown code" and "expired code" when codes are
  valuable.
- Referral: no self-referral. Grant the reward on a milestone that costs
  something (first purchase, verified email plus activity), not on sign-up.
  Cap rewards per referrer and per period. Fake-account farming is the normal
  attack (API6: unrestricted access to sensitive business flows).

## Purchases: receipts and webhooks

The app saying "the purchase succeeded" proves nothing. Trust one of:

1. A webhook from the store or the billing provider that your server
   authenticated.
2. A server-to-server call to the store or provider API that returns the
   customer's current state.

Webhook checklist:

- Authenticate every delivery. Verify the signature over the raw request
  body with a constant-time compare, or compare the shared authorization
  header the provider lets you set. Checked: Stripe signs with HMAC-SHA256 in
  the `Stripe-Signature` header over timestamp and raw body. RevenueCat sends
  an authorization header value that you configure and tells you to verify it
  on every notification.
- Replay protection. Reject a signed timestamp outside a short tolerance.
  Checked: Stripe's libraries default to 5 minutes. A tolerance of 0 switches
  the check off in those libraries.
- Idempotency. Providers deliver at least once. Store the event id with a
  unique constraint and skip an id you have seen.
- Order. Events can arrive out of order. Do not let an old event overwrite a
  newer state. Fetch the current state from the provider, or compare the
  event time with the stored one.
- Answer 2xx fast and do the work after, or the provider retries.
- Bind the purchase to the account: the app user id inside the event must be
  one your server issued. A user must not be able to attach someone else's
  transaction, and one store transaction must not unlock two accounts unless
  you intend that.
- Handle refund, revocation, expiry and billing-retry events, not only the
  purchase.
- Sandbox events must not grant production entitlements.

```ts
// Generic HMAC webhook check. Read the provider's documentation for the exact
// header and signed string; the shape is the same.
import crypto from "node:crypto";

export async function POST(request: Request) {
  const raw = Buffer.from(await request.arrayBuffer());          // raw body, not parsed JSON
  const ts = request.headers.get("x-webhook-timestamp") ?? "";
  const sig = request.headers.get("x-webhook-signature") ?? "";
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return new Response(null, { status: 400 });
  const expected = crypto.createHmac("sha256", process.env.WEBHOOK_SIGNING_SECRET!)
    .update(`${ts}.`).update(raw).digest("hex");
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return new Response(null, { status: 401 });

  const event = JSON.parse(raw.toString("utf8"));
  const fresh = await db.query(
    "insert into webhook_events (id) values ($1) on conflict do nothing returning id", [event.id]);
  if (fresh.rowCount === 0) return new Response(null, { status: 200 });   // duplicate
  await applyEvent(event);
  return new Response(null, { status: 200 });
}
```

## Idempotency for client requests

A retried request must not charge, grant or send twice.

- The client sends an `Idempotency-Key` (a UUID per user action).
- The server stores (user id, key, result) under a unique constraint and
  returns the stored result for a repeat.
- Scope the key to the user. A key alone must not return another user's result.

## How to prove the fixes

- Call the paid route with a free account's token and with flags such as
  `"isPremium": true` in the body. Expect 402 or 403.
- Send a webhook with a wrong signature (401), with a valid signature and an
  old timestamp (400), and the same valid event twice (one effect).
- Run the parallel limit test.
- Redeem one code twice in parallel from one account: one success.
