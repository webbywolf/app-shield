-- app-shield: two-user isolation test (template).
--
-- Proves that user A cannot read or change user B's rows, and that an
-- anonymous caller can do neither. It creates two rows, acts as each caller,
-- records every check, and ROLLS BACK. Nothing stays in the database.
--
-- Run it on a local or staging copy of YOUR OWN database, as a role that may
-- SET ROLE to the client roles (the owner or an admin role):
--   psql "$YOUR_OWN_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f rls_isolation_test.sql
-- psql exits with a non-zero code when a check fails.
--
-- How a caller is simulated: SET LOCAL ROLE switches to the client role, and
-- the JWT claims are placed in the setting `request.jwt.claims` (the setting
-- that Supabase's auth.uid() reads). For another stack, change `claims_setting`
-- or replace the two set_config lines with whatever your policies read.
--
-- Edit the CONFIG block. If the table has other NOT NULL columns without a
-- default, extend the two INSERT statements in the ARRANGE block.
-- If the owner column has a foreign key to a users table, use the ids of two
-- existing test users.

BEGIN;

CREATE TEMP TABLE shield_results (
  step       int GENERATED ALWAYS AS IDENTITY,
  check_name text NOT NULL,
  passed     boolean NOT NULL,
  detail     text
) ON COMMIT DROP;

DO $shield$
DECLARE
  -- CONFIG ---------------------------------------------------------------
  tbl            text := 'public.notes';   -- table under test (schema-qualified)
  owner_col      text := 'user_id';        -- column that holds the owner's id
  pk_col         text := 'id';             -- primary key column
  text_col       text := 'body';           -- a text column the owner may edit
  user_a         uuid := '11111111-1111-4111-8111-111111111111';
  user_b         uuid := '22222222-2222-4222-8222-222222222222';
  user_role      text := 'authenticated';  -- role of a signed-in caller
  anon_role      text := 'anon';           -- role of a caller with no session
  claims_setting text := 'request.jwt.claims';
  -- END CONFIG -----------------------------------------------------------
  a_pk   text;
  b_pk   text;
  n      bigint;
  note   text;
  names  text[] := '{}';
  oks    boolean[] := '{}';
  notes  text[] := '{}';
  i      int;
  who    text;
  attempt record;
BEGIN
  -- ARRANGE (as the privileged role) ---------------------------------------
  EXECUTE format('INSERT INTO %s (%I, %I) VALUES ($1, $2) RETURNING %I::text', tbl, owner_col, text_col, pk_col)
    INTO a_pk USING user_a, 'shield-row-a';
  EXECUTE format('INSERT INTO %s (%I, %I) VALUES ($1, $2) RETURNING %I::text', tbl, owner_col, text_col, pk_col)
    INTO b_pk USING user_b, 'shield-row-b';

  -- ACT as user A, then as the anonymous caller ---------------------------
  FOREACH who IN ARRAY ARRAY['user_a', 'anon'] LOOP
    IF who = 'user_a' THEN
      EXECUTE format('SET LOCAL ROLE %I', user_role);
      PERFORM set_config(claims_setting, json_build_object('sub', user_a, 'role', user_role)::text, true);
      PERFORM set_config('request.jwt.claim.sub', user_a::text, true);
    ELSE
      EXECUTE format('SET LOCAL ROLE %I', anon_role);
      PERFORM set_config(claims_setting, json_build_object('role', anon_role)::text, true);
      PERFORM set_config('request.jwt.claim.sub', '', true);
    END IF;

    -- Reads -------------------------------------------------------------
    IF who = 'user_a' THEN
      -- Positive control: the test can see its own row, so a zero below is real.
      BEGIN
        EXECUTE format('SELECT count(*) FROM %s WHERE %I::text = $1', tbl, pk_col) INTO n USING a_pk;
        note := n || ' row(s)';
      EXCEPTION WHEN OTHERS THEN n := 0; note := 'error ' || SQLSTATE;
      END;
      names := array_append(names, ('user A reads own row (positive control)')::text);
      oks := array_append(oks, (n = 1)); notes := array_append(notes, (note)::text);
    END IF;

    BEGIN
      EXECUTE format('SELECT count(*) FROM %s WHERE %I::text = ANY ($1)', tbl, pk_col)
        INTO n USING CASE WHEN who = 'user_a' THEN ARRAY[b_pk] ELSE ARRAY[a_pk, b_pk] END;
      note := n || ' row(s) visible';
    EXCEPTION WHEN insufficient_privilege THEN n := 0; note := 'permission denied';
              WHEN OTHERS THEN n := 0; note := 'error ' || SQLSTATE;
    END;
    names := array_append(names, ((who || ' reads another user''s row'))::text);
    oks := array_append(oks, (n = 0)); notes := array_append(notes, (note)::text);

    -- Writes. Each attempt runs in a sub-transaction that is always undone.
    FOR attempt IN
      SELECT * FROM (VALUES
        ('updates another user''s row',
         format('UPDATE %s SET %I = %L WHERE %I::text = %L', tbl, text_col, 'shield-tampered', pk_col, b_pk)),
        ('deletes another user''s row',
         format('DELETE FROM %s WHERE %I::text = %L', tbl, pk_col, b_pk)),
        ('inserts a row owned by another user',
         format('INSERT INTO %s (%I, %I) VALUES (%L, %L)', tbl, owner_col, text_col, user_b, 'shield-forged')),
        ('hands its own row to another user',
         format('UPDATE %s SET %I = %L WHERE %I::text = %L', tbl, owner_col, user_b, pk_col, a_pk))
      ) AS t(label, stmt)
    LOOP
      CONTINUE WHEN who = 'anon' AND attempt.label LIKE 'hands%';
      BEGIN
        EXECUTE attempt.stmt;
        GET DIAGNOSTICS n = ROW_COUNT;
        RAISE EXCEPTION USING ERRCODE = 'SH001', MESSAGE = n::text;
      EXCEPTION
        WHEN SQLSTATE 'SH001' THEN n := SQLERRM::bigint; note := n || ' row(s) changed';
        WHEN insufficient_privilege THEN n := 0; note := 'refused (permission or policy)';
        WHEN OTHERS THEN n := 0; note := 'refused, error ' || SQLSTATE;
      END;
      names := array_append(names, ((who || ' ' || attempt.label))::text);
      oks := array_append(oks, (n = 0)); notes := array_append(notes, (note)::text);
    END LOOP;
  END LOOP;

  -- ASSERT as the privileged role: B's row is untouched ---------------------
  RESET ROLE;
  EXECUTE format('SELECT count(*) FROM %s WHERE %I::text = $1 AND %I = $2 AND %I = $3', tbl, pk_col, owner_col, text_col)
    INTO n USING b_pk, user_b, 'shield-row-b';
  names := array_append(names, ('user B''s row is unchanged at the end')::text);
  oks := array_append(oks, (n = 1)); notes := array_append(notes, ((n || ' matching row(s)'))::text);

  FOR i IN 1 .. array_length(names, 1) LOOP
    INSERT INTO shield_results (check_name, passed, detail) VALUES (names[i], oks[i], notes[i]);
  END LOOP;
END
$shield$;

SELECT step, CASE WHEN passed THEN 'PASS' ELSE 'FAIL' END AS result, check_name, detail
FROM shield_results ORDER BY step;

DO $shield$
DECLARE
  failed int;
BEGIN
  SELECT count(*) INTO failed FROM shield_results WHERE NOT passed;
  IF failed > 0 THEN
    RAISE EXCEPTION 'app-shield isolation test: % check(s) FAILED', failed;
  END IF;
  RAISE NOTICE 'app-shield isolation test: all checks passed';
END
$shield$;

ROLLBACK;
