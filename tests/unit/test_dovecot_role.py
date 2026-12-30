"""The Dovecot role's limits, read before any machine is asked."""

import re
from pathlib import Path

import yaml


ROLE = Path(__file__).resolve().parents[2] / "ansible" / "roles" / "dovecot"
PEOPLE = 100               # docs/architecture.md, "Scale and shape"
CONNECTIONS_A_PERSON = 4
# Dovecot 2.4.2's defaults (src/master/master-settings.c, src/imap/imap-settings.c)
CLIENT_LIMIT, PROCESS_LIMIT, IMAP_PROCESSES = 1000, 100, 1024


def test_the_login_processes_hold_the_stated_scale_and_fit_dovecots_other_limits():
    """Every IMAP connection is TLS and holds a login process for its life. anvil and auth
    keep a connection to each, and Dovecot counts imap-urlauth-login's processes too."""
    values = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())
    sessions = values["maildivvy_dovecot_sessions"]
    assert sessions >= PEOPLE * CONNECTIONS_A_PERSON
    assert sessions + PROCESS_LIMIT + 3 <= CLIENT_LIMIT and sessions <= IMAP_PROCESSES
    master = (ROLE / "templates" / "10-master.conf.j2").read_text()
    login = re.search(r"^service imap-login \{\n(.*?)^\}", master, re.MULTILINE | re.DOTALL)[1]
    login = re.sub(r"^ *#.*\n", "", login, flags=re.MULTILINE)
    assert re.findall(r"^  process_limit = (.*)$", login, re.MULTILINE) == ["{{ maildivvy_dovecot_sessions }}"]
    # high-security mode: no process ever holds two people's connections
    assert "client_limit" not in login and "restart_request_count" not in login
    # and the step reads it back from the effective configuration
    assert "service/imap-login/process_limit" in values["maildivvy_dovecot_expected"]
