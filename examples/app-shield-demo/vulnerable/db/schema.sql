-- Demo fixture: a schema with four planted database flaws.
-- It expects the roles anon and authenticated and the function auth.uid().

-- Flaw 1: row-level security is never enabled, and client roles hold full grants.
create table public.notes (
  id      bigint generated always as identity primary key,
  user_id uuid not null,
  body    text not null
);
grant select, insert, update, delete on public.notes to anon, authenticated;

-- Flaw 2: row-level security is on, but the only policy lets everyone do everything.
create table public.profiles (
  id           uuid primary key,
  display_name text,
  is_premium   boolean not null default false
);
alter table public.profiles enable row level security;
create policy profiles_all on public.profiles for all using (true) with check (true);
grant select, insert, update, delete on public.profiles to anon, authenticated;

-- Flaw 3: a security-definer function with no fixed search_path, callable by everyone.
create function public.grant_premium(target uuid) returns void
language sql security definer
as $$ update public.profiles set is_premium = true where id = target $$;

-- Flaw 4: a view that runs with its owner's rights and is readable by anon.
create view public.profile_directory as
  select id, display_name, is_premium from public.profiles;
grant select on public.profile_directory to anon;
