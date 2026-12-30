"""The one way a program of ours connects to the database.

A program names the consumer it is; the connection is made from that consumer's
`db.conf` and the passfile it names, and from nothing else. No
other module calls the driver's connect or spells a connection string; a unit test
scans the programs for it.

The passfile is checked before libpq sees it: libpq ignores a passfile with any group
or other access without naming it, and reports only `no password supplied`.
A password from the environment (`PGPASSWORD`, or a service file through `PGSERVICE`)
is refused, so the named passfile is the only source.
"""

import os
import re
import stat
from pathlib import Path

from maildivvy.lib.config import ETC, ConfigError, db_conf_path, read_db_conf

ENVIRONMENT_SOURCES = ("PGPASSWORD", "PGSERVICE")


def conninfo(consumer, etc=ETC):
    """The keyword arguments for the driver's connect, from the consumer's db.conf."""
    return read_db_conf(db_conf_path(consumer, etc))


def check_passfile(path):
    path = Path(path)
    try:
        mode = path.stat().st_mode
    except OSError as err:
        raise ConfigError(f"passfile {path}: {err.strerror}") from None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(
            f"passfile {path} has group or other access ({stat.S_IMODE(mode):04o}); "
            "libpq would ignore it. It must be 0600, owned by its reader")


# db.conf's keys as libpq's own programs read them from the environment.
LIBPQ_VARIABLES = {"dbname": "PGDATABASE", "user": "PGUSER", "passfile": "PGPASSFILE",
                   "host": "PGHOST", "port": "PGPORT", "sslmode": "PGSSLMODE",
                   "connect_timeout": "PGCONNECT_TIMEOUT", "application_name": "PGAPPNAME"}


def refuse_environment_password(environment):
    for variable in ENVIRONMENT_SOURCES:
        if variable in environment:
            raise ConfigError(
                f"{variable} is set in the environment; refusing, the password comes "
                "only from the passfile db.conf names")


def libpq_environment(consumer, etc=ETC, base=None):
    """The environment for one of libpq's own programs (pg_dump, pg_restore), from the
    consumer's `db.conf` and from nothing else.

    Every `PG*` variable of `base` is dropped, so a caller's `PGHOST` or `PGUSER` can
    never point the program at another server or role; the rest of `base` is kept.
    """
    base = os.environ if base is None else base
    refuse_environment_password(base)
    info = read_db_conf(db_conf_path(consumer, etc))
    check_passfile(info["passfile"])
    environment = {name: value for name, value in base.items() if not name.startswith("PG")}
    environment.update({LIBPQ_VARIABLES[key]: value for key, value in info.items()})
    return environment


def said(err):
    """A failure in one line a log may keep: a database's error by its message, its SQLSTATE
    and the constraint it broke, any other by its text; each after its type.

    ⛔ NEVER A DATABASE ERROR'S WHOLE TEXT: its DETAIL quotes the row ("Failing row
    contains ..."), and a message's row holds its sender and its subject. Which message it was
    is for the caller to say, by its folder and UID or by its file.
    """
    text, code = str(err), getattr(err, "pgcode", None)
    if code:   # none means the connection's own failure, whose text quotes nothing
        diag = getattr(err, "diag", None)
        broke = getattr(diag, "constraint_name", None)
        text = (f"{getattr(diag, 'message_primary', None) or 'refused by the database'} "
                f"(SQLSTATE {code}{f', constraint {broke}' if broke else ''})")
    return " ".join(f"{type(err).__name__}: {text}".split())


def connect(consumer, etc=ETC, autocommit=False, settings=None):
    return connect_at(db_conf_path(consumer, etc), autocommit=autocommit, settings=settings)


# A setting's name and value as `settings` takes them: a word, and a word or a duration,
# so the startup options libpq sends need no quoting.
SETTING = re.compile(r"[a-z_]+")
SETTING_VALUE = re.compile(r"[A-Za-z0-9_.]+")


# ⛔ Every connection of ours reads and cuts days in UTC, whatever the server's zone, which is
# the machine's: a day a person types is the one the screens print, and the screen
# that counts and the pipeline that delivers cut it at the same moment.
ALWAYS = {"timezone": "UTC"}


def startup_options(settings):
    """libpq's `options` for server settings made at connection start.

    A setting given here holds for the whole session: a transaction rolled back does not
    take it away, as it would a `SET` sent on a connection that is not in autocommit.
    """
    for name, value in settings.items():
        if not SETTING.fullmatch(name) or not SETTING_VALUE.fullmatch(str(value)):
            raise ValueError(f"not a setting this helper sends: {name}={value!r}")
    return " ".join(f"-c {name}={value}" for name, value in settings.items())


def connect_at(path, autocommit=False, settings=None):
    """A connection made from one named `db.conf`, and from nothing else.

    A program whose unit points it explicitly at its own file connects this way:
    without the explicit path a milter running as its own user
    would fall back on another consumer's file, which it cannot read, and every
    submission would be deferred while its own files read exactly as expected.
    """
    refuse_environment_password(os.environ)
    info = read_db_conf(path)
    check_passfile(info["passfile"])

    import psycopg2

    conn = psycopg2.connect(**info, options=startup_options({**ALWAYS, **(settings or {})}))
    conn.autocommit = autocommit
    return conn
