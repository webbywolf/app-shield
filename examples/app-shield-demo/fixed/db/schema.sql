-- Fixed twin of the demo schema.
-- It expects the roles anon and authenticated and the function auth.uid().

create schema if not exists private;

-- Fix 1: row-level security on, one policy per command, owner checks on read and write.
create table public.notes (
  id      bigint generated always as identity primary key,
  user_id uuid not null,
  body    text not null
);
alter table public.notes enable row level security;
create policy notes_select_own on public.notes for select to authenticated
  using ((select auth.uid()) = user_id);
create policy notes_insert_own on public.notes for insert to authenticated
  with check ((select auth.uid()) = user_id);
create policy notes_update_own on public.notes for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy notes_delete_own on public.notes for delete to authenticated
  using ((select auth.uid()) = user_id);
grant select, insert, update, delete on public.notes to authenticated;

-- Fix 2: a user reads and edits the own profile row; the paid flag is not writable by clients.
create table public.profiles (
  id           uuid primary key,
  display_name text,
  is_premium   boolean not null default false
);
alter table public.profiles enable row level security;
create policy profiles_select_own on public.profiles for select to authenticated
  using ((select auth.uid()) = id);
create policy profiles_update_own on public.profiles for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);
grant select on public.profiles to authenticated;
grant update (display_name) on public.profiles to authenticated;

-- Fix 3: the privileged function lives outside the exposed schema, pins search_path,
-- and is not executable by client roles. The server calls it after it verified a purchase.
create function private.grant_premium(target uuid) returns void
language sql security definer
set search_path = ''
as $$ update public.profiles set is_premium = true where id = target $$;
revoke all on function private.grant_premium(uuid) from public;

-- Fix 4: no owner-rights view in the exposed schema. On Postgres 15 or later a view
-- can be kept with `with (security_invoker = true)`; see skills/app-shield/references/database.md.
