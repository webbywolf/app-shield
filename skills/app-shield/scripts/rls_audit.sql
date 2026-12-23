-- app-shield: Postgres access audit (read-only; one SELECT, no writes).
--
-- Lists, for the schemas your API exposes:
--   RLS001  tables without row-level security
--   RLS002  tables with row-level security and no policy (deny-all; info)
--   RLS003  policies whose condition is simply `true`
--   RLS004  policies that apply to every role (no TO clause)
--   FUN001  SECURITY DEFINER functions without a fixed search_path
--   FUN002  SECURITY DEFINER functions that client roles may execute
--   GRA001  write grants held by the anonymous role on a table with RLS
--   GRA002  TRUNCATE granted to a client role (row-level security does not cover TRUNCATE)
--   VIEW001 views readable by client roles that do not run as the caller
--   VIEW002 materialized views readable by client roles (no row-level security on them)
--
-- How to run:
--   psql "$YOUR_OWN_DATABASE_URL" -X -A -F '|' -f rls_audit.sql
--   or paste it into the SQL editor of your own project.
-- Run it as a role that can read the catalogs (the owner or an admin role).
-- Edit the three arrays in `cfg` to match your project before you run it.
--
-- Tested on PostgreSQL 14. The security_invoker check reads pg_class.reloptions;
-- on version 14 no view can carry that option, so every client-readable view is reported.
--
-- An empty result is not proof. Create one table without RLS in a scratch schema,
-- add the schema to `cfg`, and confirm RLS001 appears.

WITH cfg AS (
  SELECT
    ARRAY['public']::text[]        AS schemas,     -- schemas exposed through your API
    ARRAY['anon']::text[]          AS anon_roles,  -- roles used WITHOUT a signed-in user
    ARRAY['authenticated']::text[] AS user_roles   -- roles used WITH a signed-in user
),
roles AS (
  SELECT r.rolname::text AS role, true AS is_anon
  FROM pg_roles r, cfg WHERE r.rolname::text = ANY (cfg.anon_roles)
  UNION ALL
  SELECT r.rolname::text, false
  FROM pg_roles r, cfg WHERE r.rolname::text = ANY (cfg.user_roles)
  UNION ALL
  SELECT 'public', true            -- the PUBLIC pseudo-role: everyone
),
rels AS (
  SELECT c.oid, n.nspname, c.relname, c.relkind, c.relrowsecurity,
         c.relforcerowsecurity, c.reloptions,
         format('%I.%I', n.nspname, c.relname) AS obj
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace, cfg
  WHERE n.nspname = ANY (cfg.schemas) AND c.relkind IN ('r', 'p', 'v', 'm')
),
privs AS (
  SELECT rels.oid, roles.role, roles.is_anon, p.priv
  FROM rels
  CROSS JOIN roles
  CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) AS p(priv)
  WHERE has_table_privilege(roles.role, rels.oid, p.priv)
),
priv_sum AS (
  SELECT oid,
         string_agg(role || ':' || priv, ', ' ORDER BY role, priv) AS grants,
         string_agg(role || ':' || priv, ', ' ORDER BY role, priv)
           FILTER (WHERE is_anon AND priv IN ('INSERT', 'UPDATE', 'DELETE')) AS anon_writes,
         string_agg(role || ':' || priv, ', ' ORDER BY role, priv)
           FILTER (WHERE priv = 'TRUNCATE') AS truncates,
         bool_or(priv = 'SELECT') AS can_select
  FROM privs GROUP BY oid
),
policy_count AS (
  SELECT polrelid AS oid, count(*) AS n FROM pg_policy GROUP BY polrelid
),
findings AS (
  -- RLS001
  SELECT 'RLS001' AS check_id,
         CASE WHEN ps.grants IS NOT NULL THEN 'critical' ELSE 'medium' END AS severity,
         r.obj AS object,
         'row-level security is OFF; client grants: ' || coalesce(ps.grants, 'none') AS detail
  FROM rels r LEFT JOIN priv_sum ps USING (oid)
  WHERE r.relkind IN ('r', 'p') AND NOT r.relrowsecurity

  UNION ALL
  -- RLS002
  SELECT 'RLS002', 'info', r.obj,
         'row-level security is on with no policy: only the owner and bypass roles can use it'
  FROM rels r LEFT JOIN policy_count pc USING (oid)
  WHERE r.relkind IN ('r', 'p') AND r.relrowsecurity AND coalesce(pc.n, 0) = 0

  UNION ALL
  -- RLS003
  SELECT 'RLS003',
         CASE WHEN p.cmd = 'SELECT' THEN 'medium' ELSE 'high' END,
         format('%I.%I policy %I', p.schemaname, p.tablename, p.policyname),
         format('%s policy for {%s}: USING (%s) WITH CHECK (%s)', p.cmd,
                array_to_string(p.roles, ','), coalesce(p.qual, '-'), coalesce(p.with_check, '-'))
  FROM pg_policies p, cfg
  WHERE p.schemaname = ANY (cfg.schemas)
    AND p.permissive = 'PERMISSIVE'
    AND (lower(btrim(p.qual, '() ')) = 'true'
         OR lower(btrim(p.with_check, '() ')) = 'true')

  UNION ALL
  -- RLS004
  SELECT 'RLS004', 'low',
         format('%I.%I policy %I', p.schemaname, p.tablename, p.policyname),
         'policy has no TO clause, so it also applies to the anonymous role'
  FROM pg_policies p, cfg
  WHERE p.schemaname = ANY (cfg.schemas) AND p.roles = ARRAY['public']::name[]
    AND NOT (lower(btrim(coalesce(p.qual, ''), '() ')) = 'true'
             OR lower(btrim(coalesce(p.with_check, ''), '() ')) = 'true')

  UNION ALL
  -- FUN001
  SELECT 'FUN001', 'high',
         format('%I.%I(%s)', n.nspname, f.proname, pg_get_function_identity_arguments(f.oid)),
         'SECURITY DEFINER without a fixed search_path'
  FROM pg_proc f JOIN pg_namespace n ON n.oid = f.pronamespace, cfg
  WHERE n.nspname = ANY (cfg.schemas) AND f.prosecdef
    AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(f.proconfig, ARRAY[]::text[])) AS c(setting)
                    WHERE c.setting LIKE 'search_path=%')

  UNION ALL
  -- FUN002
  SELECT 'FUN002', 'high',
         format('%I.%I(%s)', n.nspname, f.proname, pg_get_function_identity_arguments(f.oid)),
         'SECURITY DEFINER and executable by: ' || string_agg(roles.role, ', ' ORDER BY roles.role)
  FROM pg_proc f JOIN pg_namespace n ON n.oid = f.pronamespace
  CROSS JOIN roles, cfg
  WHERE n.nspname = ANY (cfg.schemas) AND f.prosecdef
    AND has_function_privilege(roles.role, f.oid, 'EXECUTE')
  GROUP BY n.nspname, f.proname, f.oid

  UNION ALL
  -- GRA001
  SELECT 'GRA001', 'low', r.obj,
         'anonymous role holds write grants (row-level security is the only gate): ' || ps.anon_writes
  FROM rels r JOIN priv_sum ps USING (oid)
  WHERE r.relkind IN ('r', 'p') AND r.relrowsecurity AND ps.anon_writes IS NOT NULL

  UNION ALL
  -- GRA002
  SELECT 'GRA002', 'medium', r.obj,
         'TRUNCATE is granted and is not filtered by row-level security: ' || ps.truncates
  FROM rels r JOIN priv_sum ps USING (oid)
  WHERE r.relkind IN ('r', 'p') AND ps.truncates IS NOT NULL

  UNION ALL
  -- VIEW001
  SELECT 'VIEW001', 'high', r.obj,
         'view runs with its owner''s rights (no security_invoker) and is readable by: ' || ps.grants
  FROM rels r JOIN priv_sum ps USING (oid)
  WHERE r.relkind = 'v' AND ps.can_select
    AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(r.reloptions, ARRAY[]::text[])) AS o(opt)
                    WHERE lower(o.opt) IN ('security_invoker=true', 'security_invoker=on', 'security_invoker=1'))

  UNION ALL
  -- VIEW002
  SELECT 'VIEW002', 'high', r.obj,
         'materialized view is readable by client roles and has no row-level security: ' || ps.grants
  FROM rels r JOIN priv_sum ps USING (oid)
  WHERE r.relkind = 'm' AND ps.can_select
)
SELECT check_id, severity, object, detail
FROM findings
ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], severity), check_id, object;
