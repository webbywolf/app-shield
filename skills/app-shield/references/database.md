# Database: row-level security and how to prove it

Scripts: `scripts/rls_audit.sql`, `scripts/rls_isolation_test.sql`,
`scripts/storage_audit.sql`. OWASP API Top 10 2023: API1, API3, API8.

When the app talks to Postgres through an auto-generated API with a public
key, row-level security (RLS) is the only thing between one user and
everybody's rows. A missing policy is a full data leak with no exploit needed.

## Facts to hold on to (checked in the PostgreSQL and Supabase documentation)

- RLS is off until you enable it per table. With RLS on and no policy, nobody
  but the owner and bypass roles sees a row.
- Superusers and roles with `BYPASSRLS` always bypass RLS. The table owner
  bypasses it too, unless the table has `FORCE ROW LEVEL SECURITY`.
- `USING` filters the rows a command can see or touch. `WITH CHECK` validates
  the new row of an INSERT or UPDATE. A policy with only `USING` reuses it as
  the check.
- Permissive policies are OR-ed together. One loose policy cancels ten strict
  ones. Restrictive policies (`AS RESTRICTIVE`) are AND-ed on top.
- Grants are checked before RLS. A missing grant gives "permission denied"; a
  policy that matches nothing gives an empty result.
- `TRUNCATE` and `REFERENCES` are not subject to row security. Unique and
  foreign-key checks bypass it too, so a constraint error can reveal that a
  value exists.
- Supabase maps the publishable key to the role `anon` (no session) or
  `authenticated` (signed-in user). The secret key maps to `service_role`,
  which has `BYPASSRLS`.
- A view runs with its owner's rights unless it is created
  `with (security_invoker = true)` (PostgreSQL 15 and later). An owner-rights
  view over a protected table leaks that table.
- A new function is executable by `PUBLIC` by default. A `SECURITY DEFINER`
  function runs as its owner and needs a fixed `search_path`.

## Policy patterns

Own rows:

```sql
alter table public.notes enable row level security;

create policy notes_select_own on public.notes for select to authenticated
  using ((select auth.uid()) = user_id);
create policy notes_insert_own on public.notes for insert to authenticated
  with check ((select auth.uid()) = user_id);
create policy notes_update_own on public.notes for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);   -- stops handing a row to someone else
create policy notes_delete_own on public.notes for delete to authenticated
  using ((select auth.uid()) = user_id);
```

Rules for writing policies:

- One policy per command. `for all` hides which command is open.
- Always name the role with `to`. A policy without `to` applies to everyone,
  the anonymous role included.
- Every UPDATE policy needs `with check`, or think hard about why not.
- Never write `using (true)` for anything but data that is public by design,
  and then only `for select`.
- Do not trust user-editable token claims in a policy. Use claims that only
  the server can set.
- Policies that join other tables should call a small `security definer`
  helper in a schema the API does not expose (see below).

Columns the user must not write (paid flag, role, credits). RLS works on rows,
not columns. Three ways, strongest first:

```sql
-- 1. Keep them in another table that clients cannot write at all.
-- 2. Column grants: clients may update listed columns only.
revoke update on public.profiles from authenticated;
grant update (display_name, avatar_url) on public.profiles to authenticated;
-- 3. A trigger that rejects a change of the protected column by a client role.
```

Public catalogue data: `for select to anon, authenticated using (true)` is
correct for it. The audit reports it as medium so that you confirm it is
intended.

## Security-definer functions

```sql
create schema if not exists private;          -- not in the API's exposed schemas

create function private.grant_premium(target uuid) returns void
language sql security definer
set search_path = ''                           -- every name inside is schema-qualified
as $$ update public.profiles set is_premium = true where id = target $$;

revoke all on function private.grant_premium(uuid) from public;
```

- A definer function in an exposed schema is a public RPC endpoint. Whatever
  it does, anyone can ask for. Inside it, check `auth.uid()` yourself, because
  RLS does not apply to its queries.
- Never take a user id as a parameter when you mean "the caller". Read it from
  the session.
- Revoke the default `PUBLIC` execute in the same transaction that creates the
  function.

## Views

```sql
-- PostgreSQL 15 or later (UNVERIFIED on 15+: the skill's tests ran on 14,
-- which rejects this option).
create view public.my_notes with (security_invoker = true) as
  select id, body from public.notes;
```

On older versions, keep views out of exposed schemas, or revoke client access
to them. Materialized views have no RLS at all.

## Service-role key handling

- It lives only on the server, in the host's secret store.
- Use it for jobs that must cross users: webhooks, cron, admin tools.
- For a request made on behalf of a user, prefer a client created with the
  user's own token, so RLS still applies. With the service key, RLS is off and
  every `where user_id = ...` is yours to get right.
- Never build a service-key query from an id that came in the request without
  checking that the caller owns it (see api.md, object-level authorisation).

## Storage buckets

- A public bucket serves every object to anyone who knows or guesses the
  path. Use it only for public assets.
- Private bucket: policies on the objects table that name the bucket and tie
  the object to the caller, for example a path that starts with the user id.
- Set a file size limit and allowed MIME types per bucket.
- Do not build object paths from user-supplied names. Generate them.
- Hand out signed URLs with short lifetimes for private reads.
- `scripts/storage_audit.sql` lists buckets and object policies (unverified:
  not run by the tests).

## Prove it: the audit

`scripts/rls_audit.sql` is one read-only SELECT. Edit the three arrays at the
top (exposed schemas, anonymous roles, user roles) and run it as an admin role
on your own database. It returns `check_id | severity | object | detail`.
The check ids are listed at the top of the file. Treat critical and high rows
as findings. Read every medium row and decide. An empty result needs a
positive control: break something in a scratch schema and see it appear.

## Prove it: the two-user test

`scripts/rls_isolation_test.sql` creates one row for user A and one for user
B, then acts as A and as an anonymous caller, and records eleven checks:

- A can read its own row (positive control: the test can see anything at all);
- A cannot read, update or delete B's row, cannot insert a row owned by B,
  and cannot hand its own row to B;
- the anonymous caller cannot read, update, delete or insert;
- B's row is unchanged at the end.

A blocked UPDATE or DELETE under RLS changes zero rows and raises no error.
The test counts rows; it does not wait for an exception. Each write attempt
runs in a sub-transaction that is always undone, and the script ends with
ROLLBACK. Copy the file once per table and edit the CONFIG block. Run it in CI
against a local database built from your migrations.

Also test through the real API with two real test accounts and the public
key. That covers grants, exposed schemas and RPC functions as deployed.

## Safe migrations

- Enable RLS in the same migration that creates the table. A table that is
  live for one deploy without RLS is exposed for that time.
- Enabling RLS on a live table with no policy takes the feature down. Ship
  the policies in the same transaction.
- Do not disable RLS "for a moment" to run a backfill. Use a privileged role.
- Review default privileges: what does a new table grant to client roles?
- Run the audit and the isolation tests after every migration, in CI.
- Dropping a column or table: stop reading it first, deploy, then drop.
- Keep migrations in version control. Do not edit production in a console
  without writing the change down as a migration.
