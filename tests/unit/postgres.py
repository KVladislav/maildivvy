"""A throwaway PostgreSQL for the unit tier: the real schema, the real roles and grants.

One cluster per test session: `initdb` in a temporary directory, the server started on
a unix socket in that directory and on no TCP port, every role the install creates made
the way it makes them (`maildivvy_owner`, the consumers with a login and a password,
the two daemons' roles `NOLOGIN`), and the schema applied by the product's own applier
(`maildivvy.lib.schema.apply`), connected as the owner through `lib/db.py` from a
`db.conf` and a passfile, as the machine connects. That database is the template; each
test gets a fresh copy of it, and the copy is dropped after the test. The server goes with
its session; one whose session was killed goes when the next session starts its own.

A test then connects the way a program does, as its consumer (`Database.etc` is a
`/etc/maildivvy` of its own), so a grant the schema forgot fails here in seconds.

Where PostgreSQL's server programs or the driver cannot be found, every test that asks
for the database is skipped, saying which one is missing. The driver is the one the
machine runs: the virtual environment's if it has one, else the distribution's
`python3-psycopg2`, loaded alone, without the rest of the distribution's packages.
"""

import glob
import importlib.util
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

from maildivvy.lib import schema

# the install's own list of what a role's sessions run with
ROLE_VARS = (Path(__file__).resolve().parents[2] / "ansible" / "roles" / "postgresql" / "vars"
             / "main.yml")
DB_NAME = "maildivvy"
OWNER = "maildivvy_owner"
# consumer -> role, as the install's postgresql role creates them, each with a login
CONSUMERS = {"pipeline": "maildivvy_pipeline", "senthook": "maildivvy_senthook",
             "milter": "maildivvy_milter", "admin": "maildivvy_admin",
             "health": "maildivvy_health"}
# made NOLOGIN by the install until the daemon's own step
DAEMON_ROLES = ("maildivvy_dovecot", "maildivvy_postfix")
SUPERUSER = "postgres"
DISTRIBUTION_PACKAGES = Path("/usr/lib/python3/dist-packages")


class Unavailable(Exception):
    """PostgreSQL or its driver is not here: the message says which, for the skip."""


def server_programs():
    """The directory holding `initdb`, `pg_ctl` and `postgres`, or Unavailable.

    Debian keeps them out of PATH, under `/usr/lib/postgresql/<major>/bin`, which
    `pg_config --bindir` names when the dev package is there. The newest major wins.
    """
    found = []
    if os.environ.get("MAILDIVVY_PG_BINDIR"):
        found.append(os.environ["MAILDIVVY_PG_BINDIR"])
    if shutil.which("pg_config"):
        said = subprocess.run(["pg_config", "--bindir"], capture_output=True, text=True,
                              check=False)
        if said.returncode == 0:
            found.append(said.stdout.strip())
    found += sorted(glob.glob("/usr/lib/postgresql/*/bin"),
                    key=lambda path: int(Path(path).parent.name)
                    if Path(path).parent.name.isdigit() else 0, reverse=True)
    on_path = shutil.which("initdb")
    if on_path:
        found.append(str(Path(on_path).parent))
    for directory in found:
        if all((Path(directory) / name).is_file() for name in ("initdb", "pg_ctl", "postgres")):
            return Path(directory)
    raise Unavailable("PostgreSQL's server programs (initdb, pg_ctl) were not found; "
                      "install the postgresql package, or name their directory in "
                      "MAILDIVVY_PG_BINDIR, to run the tests that need a database")


def driver():
    """psycopg2: the environment's own, else the distribution's, else Unavailable."""
    try:
        import psycopg2
        return psycopg2
    except ImportError:
        pass
    package = DISTRIBUTION_PACKAGES / "psycopg2"
    if (package / "__init__.py").is_file():
        spec = importlib.util.spec_from_file_location(
            "psycopg2", package / "__init__.py", submodule_search_locations=[str(package)])
        module = importlib.util.module_from_spec(spec)
        sys.modules["psycopg2"] = module
        try:
            spec.loader.exec_module(module)
        except ImportError:
            del sys.modules["psycopg2"]
        else:
            return module
    raise Unavailable("the PostgreSQL driver psycopg2 is not installed (pip install "
                      "psycopg2, or the distribution's python3-psycopg2), so the tests "
                      "that need a database cannot connect")


def run(argv, **kwargs):
    done = subprocess.run([str(part) for part in argv], capture_output=True, text=True,
                          check=False, **kwargs)
    if done.returncode != 0:
        raise RuntimeError(f"{argv[0]} failed ({done.returncode}): {done.stderr or done.stdout}")
    return done


def write_consumer(etc, consumer, role, password, socket, dbname):
    """`/etc/maildivvy/<consumer>/`: `db.conf` with no password, and its `pgpass` 0600."""
    directory = etc / consumer
    directory.mkdir(parents=True, exist_ok=True)
    passfile = directory / "pgpass"
    passfile.write_text(f"*:*:*:{role}:{password}\n")
    passfile.chmod(0o600)
    conf = directory / "db.conf"
    conf.write_text(f"dbname={dbname}\nuser={role}\npassfile={passfile}\nhost={socket}\n")
    conf.chmod(0o640)


# ⛔ The server's zone is as far from UTC as there is (14 hours), and not the machine's: a day
# cut in it, or a moment printed in it, is another one than in UTC, where every screen and
# range is. A test that fails here and passes in UTC has found such a cut.
ZONE = "Pacific/Kiritimati"


PREFIX = "maildivvy-pg-"   # of every cluster's directory
SESSION = "session"        # in it, the pid of the test session that started the server


def answers(root):
    """Whether a server listens on the socket in `root`."""
    with socket.socket(socket.AF_UNIX) as client:
        try:
            client.connect(str(root / ".s.PGSQL.5432"))
        except OSError:
            return False
    return True


def clear_abandoned(programs):
    """Stop and remove this user's servers whose test session is gone.

    A session killed outright (the machine out of memory, an app that restarts) stops
    nothing, and its server went on for days. ⛔ Only a directory that names its session is
    judged, and the server in it is stopped only while it answers on its own socket: the pid
    a dead server leaves in its data may be another program's by now."""
    for root in Path(tempfile.gettempdir()).glob(PREFIX + "*"):
        try:
            if root.is_symlink() or root.stat().st_uid != os.getuid():
                continue
            os.kill(int((root / SESSION).read_text()), 0)
        except ProcessLookupError:
            if answers(root):
                subprocess.run([str(programs / "pg_ctl"), "-D", str(root / "data"), "-m", "immediate",
                                "-w", "stop"], capture_output=True, check=False)
            shutil.rmtree(root, ignore_errors=True)
        except (OSError, ValueError):
            continue   # it names none: being made at this moment, or by an older checkout


class Cluster:
    """The session's server. `database()` hands each test a fresh copy of the schema."""

    def __init__(self):
        self.psycopg2 = driver()
        self.bin = server_programs()
        self.root = Path(tempfile.mkdtemp(prefix=PREFIX))
        (self.root / SESSION).write_text(str(os.getpid()))
        self.data = self.root / "data"
        self.passwords = {role: secrets.token_hex(16)
                          for role in (SUPERUSER, OWNER, *CONSUMERS.values())}
        self.copies = 0
        self.started = False

    def start(self):
        clear_abandoned(self.bin)
        pwfile = self.root / "superuser"
        pwfile.write_text(self.passwords[SUPERUSER] + "\n")
        pwfile.chmod(0o600)
        run([self.bin / "initdb", "-D", self.data, "-U", SUPERUSER, "-A", "scram-sha-256",
             "--pwfile", pwfile, "-E", "UTF8", "--locale", "C.UTF-8", "--no-instructions"])
        # a unix socket in the private directory and no TCP port; durability is not
        # what these tests are about, so the server does not wait on the disk.
        # SCRAM stays the method the machine uses, at one iteration: every request
        # opens a connection, and the key stretching is not what these tests are about
        options = (f"-c listen_addresses='' -c unix_socket_directories='{self.root}' "
                   "-c fsync=off -c synchronous_commit=off -c full_page_writes=off "
                   f"-c scram_iterations=1 -c timezone={ZONE}")
        run([self.bin / "pg_ctl", "-D", self.data, "-l", self.root / "server.log",
             "-o", options, "-w", "start"])
        self.started = True
        with self.superuser("postgres") as conn, conn.cursor() as cursor:
            # the install's roles, as its postgresql role creates them
            for role in (OWNER, *CONSUMERS.values()):
                cursor.execute(f"CREATE ROLE {role} LOGIN PASSWORD %s", (self.passwords[role],))
            for role in DAEMON_ROLES:
                cursor.execute(f"CREATE ROLE {role} NOLOGIN")
            for made in yaml.safe_load(ROLE_VARS.read_text())["maildivvy_db_role_settings"]:
                cursor.execute(f"ALTER ROLE {made['role']} SET {made['name']} = %s",
                               (made["value"],))
            cursor.execute(f"CREATE DATABASE {DB_NAME} OWNER {OWNER}")
        # the schema, applied by the product's applier as the owner, as the install does
        etc = self.root / "etc"
        write_consumer(etc, "owner", OWNER, self.passwords[OWNER], self.root, DB_NAME)
        from maildivvy.lib import db
        conn = db.connect("owner", etc=etc)
        try:
            schema.apply(conn)
        finally:
            conn.close()
        with self.superuser(DB_NAME) as conn, conn.cursor() as cursor:
            cursor.execute("SELECT check_grants()")
            assert cursor.fetchone()[0] is True
        return self

    def superuser(self, dbname):
        conn = self.psycopg2.connect(host=str(self.root), dbname=dbname, user=SUPERUSER,
                                     password=self.passwords[SUPERUSER])
        conn.autocommit = True
        return Closing(conn)

    def database(self, etc):
        """A fresh copy of the schema, and `etc` holding every consumer's files for it."""
        self.copies += 1
        name = f"test_{self.copies}"
        with self.superuser("postgres") as conn, conn.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE {name} TEMPLATE {DB_NAME} OWNER {OWNER} "
                           "STRATEGY FILE_COPY")
            # a database's own privileges are not copied from its template: the schema's
            # revoke of TEMPORARY is made again, and every grant read back as the schema does
            cursor.execute(f"REVOKE TEMPORARY ON DATABASE {name} FROM PUBLIC")
        with self.superuser(name) as conn, conn.cursor() as cursor:
            cursor.execute("SELECT check_grants()")
        write_consumer(etc, "owner", OWNER, self.passwords[OWNER], self.root, name)
        for consumer, role in CONSUMERS.items():
            write_consumer(etc, consumer, role, self.passwords[role], self.root, name)
        return Database(self, name, etc)

    def database_at(self, etc, last):
        """A database as a release whose last migration is `last` left it, for a migration
        after it to be applied to. The files are run as they are, without the applier, which
        ends by asking for the grants of today's schema."""
        self.copies += 1
        name = f"test_{self.copies}"
        with self.superuser("postgres") as conn, conn.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE {name} OWNER {OWNER}")
        write_consumer(etc, "owner", OWNER, self.passwords[OWNER], self.root, name)
        for consumer, role in CONSUMERS.items():
            write_consumer(etc, consumer, role, self.passwords[role], self.root, name)
        made = Database(self, name, etc)
        conn = made.connect("owner")
        try:
            with conn.cursor() as cursor:
                cursor.execute(schema.VERSION_TABLE)
                for migration in schema.migrations():
                    if migration.version <= last:
                        cursor.execute(migration.path.read_text())
                        cursor.execute("INSERT INTO schema_version (version, name) VALUES (%s, %s)",
                                       (migration.version, migration.name))
            conn.commit()
        finally:
            conn.close()
        return made

    def drop(self, name):
        with self.superuser("postgres") as conn, conn.cursor() as cursor:
            cursor.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")

    def stop(self):
        if self.started:
            subprocess.run([str(self.bin / "pg_ctl"), "-D", str(self.data), "-m", "immediate",
                            "-w", "stop"], capture_output=True, check=False)
        shutil.rmtree(self.root, ignore_errors=True)


class Closing:
    """A connection as a context manager that closes it (psycopg2's only ends a
    transaction)."""

    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        return self.conn

    def __exit__(self, *_):
        self.conn.close()


class Database:
    """One test's database. `sql` runs as the superuser, to set a scene or read it back;
    the code under test connects as its consumer through `etc`."""

    def __init__(self, cluster, name, etc):
        self.cluster, self.name, self.etc = cluster, name, Path(etc)
        self.psycopg2 = cluster.psycopg2
        self.conn = None

    def sql(self, statement, parameters=()):
        """Rows of one statement run as the superuser (an empty list when it returns none),
        committed at once."""
        if self.conn is None:
            self.conn = self.cluster.superuser(self.name).conn
        with self.conn.cursor() as cursor:
            cursor.execute(statement, parameters)
            return cursor.fetchall() if cursor.description else []

    def logged(self, act):
        """(the answer, what PostgreSQL wrote to its own log) while `act` ran."""
        log = self.cluster.root / "server.log"
        before = log.stat().st_size
        answer = act()
        return answer, log.read_bytes()[before:].decode()

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def one(self, statement, parameters=()):
        rows = self.sql(statement, parameters)
        return rows[0] if rows else None

    def value(self, statement, parameters=()):
        row = self.one(statement, parameters)
        return row[0] if row else None

    def left(self, external_id, assignments, parameters=()):
        """What the runs of an external mailbox left on its run row, which the schema made."""
        self.sql(f"UPDATE external_mailbox_run SET {assignments} WHERE external_mailbox_id = %s",
                 (*parameters, external_id))

    def snapshot(self, external_id, assignments="status = 'asked'", parameters=()):
        """The mailbox's snapshot row, made when there is none, as its slices left it."""
        self.sql("INSERT INTO external_mailbox_snapshot (external_mailbox_id) VALUES (%s) "
                 "ON CONFLICT DO NOTHING", (external_id,))
        self.sql(f"UPDATE external_mailbox_snapshot SET {assignments} "
                 "WHERE external_mailbox_id = %s", (*parameters, external_id))

    def waits_for_a_lock(self, conn, seconds=10):
        """Whether what runs on `conn`, in another thread, comes to wait for another's lock."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.value("SELECT cardinality(pg_blocking_pids(%s)) > 0", (conn.info.backend_pid,)):
                return True
            time.sleep(0.02)
        return False

    def keeps_another_waiting(self, conn, seconds=10):
        """Whether another connection, of a program under test, comes to wait for `conn`'s lock."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.value("SELECT count(*) FROM pg_stat_activity "
                          "WHERE %s = ANY (pg_blocking_pids(pid))", (conn.info.backend_pid,)):
                return True
            time.sleep(0.02)
        return False

    def connect(self, consumer):
        """A connection as `consumer`, made by the product's own `db.connect`."""
        from maildivvy.lib import db
        return db.connect(consumer, etc=self.etc)
