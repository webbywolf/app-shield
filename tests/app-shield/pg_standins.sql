-- Stand-ins for the roles and the helper function that a hosted Postgres
-- platform with row-level security provides. Used only by the throwaway
-- test cluster. Plain PostgreSQL has none of these.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then
    create role anon nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then
    create role authenticated nologin;
  end if;
end
$$;
create schema auth;
create function auth.uid() returns uuid
language sql stable
as $$
  select nullif(
    coalesce(
      nullif(current_setting('request.jwt.claims', true), '')::json ->> 'sub',
      nullif(current_setting('request.jwt.claim.sub', true), '')
    ), '')::uuid
$$;
grant usage on schema auth to anon, authenticated;
grant execute on function auth.uid() to anon, authenticated;
grant usage on schema public to anon, authenticated;
