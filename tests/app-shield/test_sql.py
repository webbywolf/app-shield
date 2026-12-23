"""Tests for the SQL scripts, on a throwaway local PostgreSQL cluster.

The cluster lives in a temporary folder, listens on a Unix socket only and is
removed afterwards. No existing database is contacted. When no local
PostgreSQL binaries are found, these tests are skipped and say so.
"""
import os
import unittest

import common as c
import pg_harness as pg

BIN = pg.find_bin()
AUDIT = os.path.join(c.SCRIPTS, "rls_audit.sql")
ISOLATION = os.path.join(c.SCRIPTS, "rls_isolation_test.sql")
STANDINS = os.path.join(c.HERE, "pg_standins.sql")
USER_A = "11111111-1111-4111-8111-111111111111"


def rows(result):
    return [tuple(line.split("|")) for line in result.stdout.splitlines() if line.count("|") >= 3]


def as_user(sql, role="authenticated", sub=USER_A):
    claims = '{"sub":"%s","role":"%s"}' % (sub, role) if sub else '{"role":"%s"}' % role
    return ("begin; set local role %s; select set_config('request.jwt.claims', '%s', true); %s; rollback;"
            % (role, claims, sql))


@unittest.skipIf(BIN is None, "no local PostgreSQL binaries found (initdb, pg_ctl, psql): SQL tests NOT run")
class SqlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cluster = pg.Cluster(BIN).start()
        try:
            for db, tree in (("vuln", "vulnerable"), ("fixed", "fixed"), ("mutated", "fixed")):
                cls.cluster.createdb(db)
                for f in (STANDINS, os.path.join(c.DEMO, tree, "db", "schema.sql")):
                    r = cls.cluster.psql(db, file=f)
                    if r.returncode != 0:
                        raise RuntimeError(r.stderr)
        except Exception:
            cls.cluster.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        root = cls.cluster.root
        cls.cluster.stop()
        assert not os.path.exists(root), "temporary cluster folder was not removed"

    def test_cluster_is_local_and_socket_only(self):
        self.assertEqual(self.cluster.psql("postgres", sql="show listen_addresses").stdout.strip(), "")
        self.assertTrue(self.cluster.psql("postgres", sql="show unix_socket_directories").stdout.strip()
                        .startswith(self.cluster.root))

    def test_audit_lists_every_planted_database_flaw(self):
        r = self.cluster.psql("vuln", file=AUDIT)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = {(row[0], row[1], row[2]) for row in rows(r)}
        self.assertEqual(got, {
            ("RLS001", "critical", "public.notes"),
            ("RLS003", "high", "public.profiles policy profiles_all"),
            ("FUN001", "high", "public.grant_premium(target uuid)"),
            ("FUN002", "high", "public.grant_premium(target uuid)"),
            ("VIEW001", "high", "public.profile_directory"),
            ("GRA001", "low", "public.profiles"),
        })
        detail = {row[0]: row[3] for row in rows(r)}
        self.assertIn("anon:SELECT", detail["RLS001"])
        self.assertIn("USING (true)", detail["RLS003"])
        self.assertIn("anon", detail["FUN002"])

    def test_audit_is_empty_on_the_fixed_schema(self):
        r = self.cluster.psql("fixed", file=AUDIT)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(rows(r), [])

    def test_negative_control_audit_sees_a_regression_in_the_fixed_schema(self):
        """An empty audit result is real: break one thing and it shows up."""
        db = "mutated"
        self.assertEqual(rows(self.cluster.psql(db, file=AUDIT)), [])
        steps = [
            ("alter table public.notes disable row level security", "RLS001"),
            ("create policy leak on public.profiles for select using (true)", "RLS003"),
            ("create function public.f() returns int language sql security definer as 'select 1'", "FUN001"),
            ("grant truncate on public.notes to authenticated", "GRA002"),
            ("create materialized view public.mv as select id from public.profiles; grant select on public.mv to anon", "VIEW002"),
            ("create table public.locked (id int); alter table public.locked enable row level security", "RLS002"),
            ("create policy open_to_all on public.locked for select using (id > 0)", "RLS004"),
        ]
        for sql, check in steps:
            with self.subTest(check=check):
                self.assertEqual(self.cluster.psql(db, sql=sql).returncode, 0)
                ids = {row[0] for row in rows(self.cluster.psql(db, file=AUDIT))}
                self.assertIn(check, ids)

    def test_isolation_template_fails_on_the_flawed_schema(self):
        r = self.cluster.psql("vuln", file=ISOLATION)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("9 check(s) FAILED", r.stderr)
        res = {row[2]: row[1] for row in rows(r)}
        self.assertEqual(res["user A reads own row (positive control)"], "PASS")
        for name in ("user_a reads another user's row", "user_a updates another user's row",
                     "user_a deletes another user's row", "user_a inserts a row owned by another user",
                     "user_a hands its own row to another user", "anon reads another user's row",
                     "anon updates another user's row", "anon deletes another user's row",
                     "anon inserts a row owned by another user"):
            self.assertEqual(res[name], "FAIL", name)

    def test_isolation_template_passes_on_the_fixed_schema(self):
        r = self.cluster.psql("fixed", file=ISOLATION)
        self.assertEqual(r.returncode, 0, r.stderr)
        res = rows(r)
        self.assertEqual(len(res), 11)
        self.assertEqual({row[1] for row in res}, {"PASS"})
        self.assertIn("all checks passed", r.stderr)

    def test_isolation_template_leaves_nothing_behind(self):
        for db in ("vuln", "fixed"):
            self.cluster.psql(db, file=ISOLATION)
            self.assertEqual(self.cluster.psql(db, sql="select count(*) from public.notes").stdout.strip(), "0")

    def test_paid_flag_cannot_be_set_by_the_client_after_the_fix(self):
        seed = "insert into public.profiles (id, display_name) values ('%s', 'a')" % USER_A
        attack = as_user("update public.profiles set is_premium = true where id = '%s' returning is_premium" % USER_A)
        for db in ("vuln", "fixed"):
            self.assertEqual(self.cluster.psql(db, sql=seed).returncode, 0)
        r = self.cluster.psql("vuln", script=attack)
        self.assertEqual(r.returncode, 0)
        self.assertIn("t", r.stdout.split())
        r = self.cluster.psql("fixed", script=attack)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("permission denied", r.stderr)
        # the owner may still edit the harmless column
        ok = as_user("update public.profiles set display_name = 'b' where id = '%s' returning display_name" % USER_A)
        r = self.cluster.psql("fixed", script=ok)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("b", r.stdout.split())

    def test_definer_function_is_closed_to_client_roles_after_the_fix(self):
        q = "select has_function_privilege('anon', '%s.grant_premium(uuid)', 'execute')"
        self.assertEqual(self.cluster.psql("vuln", sql=q % "public").stdout.strip(), "t")
        self.assertEqual(self.cluster.psql("fixed", sql=q % "private").stdout.strip(), "f")
        call = as_user("select public.grant_premium('%s')" % USER_A, role="anon", sub=None)
        self.assertEqual(self.cluster.psql("vuln", script=call).returncode, 0)


if __name__ == "__main__":
    unittest.main()
