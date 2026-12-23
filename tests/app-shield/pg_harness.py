"""Throwaway PostgreSQL cluster for the app-shield tests.

It runs initdb in a temporary folder, listens on a Unix socket only (no TCP),
and removes everything afterwards. It never connects to an existing database:
every psql call names the temporary socket folder and port explicitly, and
PG* / DATABASE_URL variables are removed from the environment.
"""
import glob
import os
import shutil
import subprocess
import tempfile

PORT = "54817"


def find_bin():
    candidates = []
    env = os.environ.get("APP_SHIELD_PG_BIN")
    if env:
        candidates.append(env)
    candidates += sorted(glob.glob("/opt/homebrew/opt/postgresql@*/bin"), reverse=True)
    candidates += sorted(glob.glob("/usr/local/opt/postgresql@*/bin"), reverse=True)
    candidates += sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True)
    for name in ("initdb",):
        found = shutil.which(name)
        if found:
            candidates.append(os.path.dirname(found))
    for c in candidates:
        if all(os.path.exists(os.path.join(c, b)) for b in ("initdb", "pg_ctl", "psql")):
            return c
    return None


def clean_env():
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PG") and k not in ("DATABASE_URL", "SUPABASE_DB_URL")}
    env["LC_ALL"] = "C"
    return env


class Cluster(object):
    def __init__(self, bindir):
        self.bin = bindir
        self.root = tempfile.mkdtemp(prefix="shd")
        if len(self.root) > 60:  # Unix socket paths are short
            shutil.rmtree(self.root, ignore_errors=True)
            self.root = tempfile.mkdtemp(prefix="shd", dir="/tmp")
        self.data = os.path.join(self.root, "data")
        self.sock = os.path.join(self.root, "s")
        os.mkdir(self.sock)
        self.env = clean_env()
        self.started = False

    def _run(self, args, **kw):
        return subprocess.run(args, env=self.env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True, **kw)

    def start(self):
        r = self._run([os.path.join(self.bin, "initdb"), "-D", self.data, "-U", "shield_admin",
                       "-A", "trust", "-E", "UTF8", "--no-locale", "--no-sync"])
        if r.returncode != 0:
            raise RuntimeError("initdb failed: " + r.stderr[-400:])
        opts = "-c listen_addresses='' -c unix_socket_directories='%s' -p %s -c fsync=off" % (self.sock, PORT)
        r = self._run([os.path.join(self.bin, "pg_ctl"), "-D", self.data, "-o", opts, "-w",
                       "-l", os.path.join(self.root, "log"), "start"])
        if r.returncode != 0:
            raise RuntimeError("pg_ctl start failed: " + r.stderr[-400:])
        self.started = True
        return self

    def version(self):
        return self.psql("postgres", sql="show server_version").stdout.strip()

    def createdb(self, name):
        r = self.psql("postgres", sql='create database "%s"' % name)
        if r.returncode != 0:
            raise RuntimeError(r.stderr)

    def psql(self, db, sql=None, file=None, script=None, extra=()):
        """sql: one statement (-c). file: a script file. script: script text on stdin."""
        args = [os.path.join(self.bin, "psql"), "-X", "-h", self.sock, "-p", PORT,
                "-U", "shield_admin", "-d", db, "-v", "ON_ERROR_STOP=1", "-A", "-t", "-F", "|"]
        args += list(extra)
        if sql is not None:
            args += ["-c", sql]
        if file is not None:
            args += ["-f", file]
        if script is not None:
            return self._run(args + ["-f", "-"], input=script)
        return self._run(args)

    def stop(self):
        try:
            if self.started:
                self._run([os.path.join(self.bin, "pg_ctl"), "-D", self.data, "-m", "immediate", "-w", "stop"])
        finally:
            shutil.rmtree(self.root, ignore_errors=True)
