"""Install step 11's pure parts: the rspamd image's pin, the compose
project that must publish nothing, the override tree, and the one value that is both
the scanner's top band and a domain's threshold ceiling.

The running container, its socket and its scores are proved on the test VM.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from maildivvy.lib import scan

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "ansible" / "roles" / "rspamd"
SCHEMA = ROOT / "schema" / "0001_initial.sql"
ANSIBLE_PLAYBOOK = Path(sys.executable).with_name("ansible-playbook")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def defaults():
    """The role's own variables: what an operator may override, and the paths it fixes."""
    values = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    for name, value in yaml.safe_load((ROLE / "vars" / "main.yml").read_text()).items():
        values[name] = value
    values["maildivvy_rspamd_image"] = (f"{values['maildivvy_rspamd_repository']}"
                                        f"@{values['maildivvy_rspamd_digest']}")
    return values


def render(name, **changes):
    """One of the role's templates, with the role's own variables."""
    env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), undefined=StrictUndefined,
                      keep_trailing_newline=True)
    return env.get_template(name).render({**defaults(), **changes})


def compose(**changes):
    return yaml.safe_load(render("compose.yml.j2", **changes))


def service(**changes):
    return compose(**changes)["services"]["rspamd"]


def tasks():
    return yaml.safe_load((ROLE / "tasks" / "main.yml").read_text())


def task_text():
    return (ROLE / "tasks" / "main.yml").read_text()


# --- the pin -------------------------------------------------------------


def test_the_image_is_pinned_by_a_digest_and_the_tag_it_was_read_from_is_beside_it():
    d = defaults()
    assert DIGEST.match(d["maildivvy_rspamd_digest"])
    assert d["maildivvy_rspamd_repository"] == "docker.io/rspamd/rspamd"
    assert re.match(r"^\d+\.\d+\.\d+$", str(d["maildivvy_rspamd_tag"]))
    # the pin, not the tag, is what the runtime is given: a tag moves, a digest does not
    env = render("env.j2")
    assert env.strip().endswith(f"{d['maildivvy_rspamd_repository']}@{d['maildivvy_rspamd_digest']}")
    assert str(d["maildivvy_rspamd_tag"]) not in env.split("RSPAMD_IMAGE=")[1]


FAKE_DOCKER = """#!/bin/sh
echo "$*" >> "$DOCKER_LOG"
case "$*" in
    "image ls --all --quiet --no-trunc") printf 'sha256:i%s\\n' 1 2 3 4 5 1 ;;
    "image inspect --format "*" sha256:i1 sha256:i2 sha256:i3 sha256:i4 sha256:i5") cat "$DOCKER_DIGESTS" ;;
    "image rm "*oldest) echo "image is being used by running container 1" >&2; exit 1 ;;
    "image rm "*) ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
esac
"""


@pytest.mark.skipif(not ANSIBLE_PLAYBOOK.exists(), reason="no ansible-playbook beside this python")
@pytest.mark.parametrize("replaced, removed", [
    ("docker.io/rspamd/rspamd@sha256:before", ["rspamd/rspamd@sha256:oldest", "rspamd/rspamd@sha256:older"]),
    ("docker.io/rspamd/rspamd@sha256:pin", None),      # a run that repins nothing asks nothing
    (None, None),                                      # nor does a first install
])
def test_a_repin_removes_the_scanners_older_images_but_the_one_it_replaced(tmp_path, replaced, removed):
    """Every repin left the image before it on PostgreSQL's disk. The one just replaced is
    what the way back to the release before starts, so it stays; no other image is touched,
    and one that is still in use stops nothing."""
    ours = [t for t in tasks() if t["name"].startswith(("Read the digests of the images", "Remove the scanner's images"))]
    assert tasks()[-2:] == ours      # the last of the step, after its proof
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "docker").write_text(FAKE_DOCKER)
    (tmp_path / "bin" / "docker").chmod(0o755)
    (tmp_path / "log").write_text("")
    (tmp_path / "digests").write_text("".join(f"{image}\n" for image in (
        "rspamd/rspamd@sha256:pin", "rspamd/rspamd@sha256:before", "rspamd/rspamd@sha256:oldest", "",
        "rspamd/rspamd@sha256:older", "someone/rspamd@sha256:other", "rspamd/rspamd-extra@sha256:other")))
    pinned = {"maildivvy_rspamd_repository": "docker.io/rspamd/rspamd",
              "maildivvy_rspamd_image": "docker.io/rspamd/rspamd@sha256:pin",
              "maildivvy_rspamd_replaced": {"rc": 0 if replaced else 1, "stdout": replaced or ""}}
    (tmp_path / "play.yml").write_text(yaml.safe_dump(
        [{"hosts": "localhost", "gather_facts": False, "vars": pinned, "tasks": ours}]))
    done = subprocess.run(
        [str(ANSIBLE_PLAYBOOK), "-i", "localhost,", "-c", "local", "play.yml"], cwd=tmp_path, text=True,
        capture_output=True, env={"PATH": f"{tmp_path}/bin:{os.environ['PATH']}", "HOME": str(tmp_path),
                                  "DOCKER_LOG": f"{tmp_path}/log", "DOCKER_DIGESTS": f"{tmp_path}/digests",
                                  "ANSIBLE_CONFIG": str(ROOT / "ansible" / "ansible.cfg")})
    assert done.returncode == 0, done.stdout + done.stderr
    asked = (tmp_path / "log").read_text().splitlines()
    assert [line.removeprefix("image rm ") for line in asked if line.startswith("image rm")] == (removed or [])
    assert bool(asked) == bool(removed)


def test_an_unset_image_variable_is_a_refusal_rather_than_a_silent_latest():
    image = service()["image"]
    assert image.startswith("${RSPAMD_IMAGE:?") and image.endswith("}")


def test_the_pin_is_recorded_where_health_reads_whether_a_newer_release_is_due():
    d = defaults()
    record = yaml.safe_load(render("scanner.json.j2"))  # JSON is YAML here
    assert record == {"repository": d["maildivvy_rspamd_repository"], "tag": str(d["maildivvy_rspamd_tag"]),
                      "digest": d["maildivvy_rspamd_digest"]}
    # no timestamp and no reading that moves: a re-run of the step changes nothing.
    # It lives beside certificate.json, outside the scanner's own 0750 directory, which
    # health does not enter.
    assert d["maildivvy_rspamd_record"] == "/etc/maildivvy/scanner.json"


def test_the_host_group_names_the_pinned_images_own_gid():
    programs = (ROOT / "ansible" / "roles" / "programs" / "tasks" / "main.yml").read_text()
    # one definition, this role's default, which the programs role's group reads
    assert defaults()["maildivvy_rspamd_gid"] == 11333
    assert 'gid: "{{ maildivvy_rspamd_gid }}"' in programs
    # and the step reads that number out of the image, so a repin that moved it stops
    assert "The pinned image's gid is the one the host group names" in task_text()


# --- what the container may not do -------------------------------------


def test_the_project_publishes_no_container_port_and_takes_no_host_networking():
    rspamd = service()
    assert "ports" not in rspamd and "network_mode" not in rspamd and "expose" not in rspamd
    # ⚠️ The check is on the file too, and not only on the parsed keys: a comment that
    # names the key puts the key in the file, so the words stay out of the template.
    raw = render("compose.yml.j2")
    assert "ports:" not in raw and "network_mode" not in raw and "host" not in raw


def test_the_images_own_healthcheck_is_disabled_because_it_probes_a_port_nothing_binds():
    assert service()["healthcheck"] == {"disable": True}


def test_the_container_drops_every_capability_and_can_gain_none():
    """The runtime's default capabilities were kept, and no-new-privileges was off."""
    rspamd = service()
    assert rspamd["cap_drop"] == ["ALL"]
    assert rspamd["security_opt"] == ["no-new-privileges:true"]
    assert "cap_add" not in rspamd and "privileged" not in rspamd


def test_the_container_is_read_only_with_tmp_on_tmpfs_and_a_state_directory_of_its_own():
    rspamd = service()
    assert rspamd["read_only"] is True
    assert rspamd["tmpfs"] == ["/tmp"]
    state = defaults()["maildivvy_rspamd_state"]
    assert f"{state}:/var/lib/rspamd" in rspamd["volumes"]
    # the host directory is the image's own uid's, or rspamd cannot write it
    made = next(t for t in tasks() if t["name"].startswith("Make the state directory"))
    assert made["ansible.builtin.file"]["owner"] == "{{ maildivvy_rspamd_gid }}"


def test_the_scanners_log_leaves_the_container_for_the_hosts_journal():
    logging = service()["logging"]
    assert logging["driver"] == "journald"
    assert logging["options"]["tag"] == defaults()["maildivvy_rspamd_log_tag"]
    # rspamd writes to its own stdout, which is what the driver forwards
    assert 'type = "console";' in render("local.d/logging.inc.j2")


# --- the override tree and the rule beside it -------------------------------


def test_the_override_tree_is_mounted_read_only_and_nothing_is_mounted_under_it():
    mounts = [v.split(":") for v in service()["volumes"]]
    tree = defaults()["maildivvy_rspamd_dir"] + "/local.d"
    assert [f"{tree}", "/etc/rspamd/local.d", "ro"] in mounts
    # a second mount inside it fails `mkdirat …: read-only file system`
    assert [m for m in mounts if m[1].startswith("/etc/rspamd/local.d/")] == []


def test_the_mounted_tree_is_the_image_gids_to_read_and_nobodys_else():
    """⚠️ A bind mount source keeps its own permissions inside the container: `0750
    root:root` reads as `Permission denied` there, rspamd falls back to its built-in
    defaults - `*:11333`, `reject = 15`, every module on - and says nothing about it."""
    written = next(t for t in tasks() if t["name"].startswith("Write the project"))["ansible.builtin.template"]
    assert written["group"] == "{{ maildivvy_rspamd_group }}" and written["mode"] == "0640"
    tree = next(t for t in tasks() if t["name"].startswith("The override tree"))["ansible.builtin.file"]
    assert tree["group"] == "{{ maildivvy_rspamd_group }}" and tree["mode"] == "0750"
    assert defaults()["maildivvy_rspamd_group"] == "maildivvy-rspamd"


def test_the_sender_rule_is_mounted_at_the_one_path_rspamd_loads_outside_the_tree():
    mounts = [v.split(":") for v in service()["volumes"]]
    rule = defaults()["maildivvy_rspamd_dir"] + "/rspamd.local.lua"
    assert [rule, "/etc/rspamd/rspamd.local.lua", "ro"] in mounts
    # ⛔ A missing mount is silent: the image starts clean and scores every message
    # against the provider's POP3 server. The step reads the container's mounts back.
    assert "Mounts" in task_text()


# --- the workers ------------------------------------------------------------


def test_the_normal_worker_binds_one_unix_socket_by_the_images_user_name():
    bind = render("local.d/worker-normal.inc.j2")
    assert 'bind_socket = "/run/rspamd/rspamd.sock mode=0660 owner=_rspamd group=_rspamd";' in bind
    # ⚠️ names, never numbers: a numeric id is not resolved, and rspamd restart-loops
    assert "owner=11333" not in bind and "group=11333" not in bind
    assert "*:" not in bind  # no TCP listener of any kind on the normal worker


def test_the_controller_and_the_milter_proxy_workers_run_no_copies():
    assert "count = 0;" in render("local.d/worker-controller.inc.j2")
    # measured 2026-09-20: with the proxy left at its default the container listens on
    # *:11332 and warns that the worker accepts privileged file inputs on a
    # non-loopback listener. Off, the container's namespace has no rspamd listener.
    assert "count = 0;" in render("local.d/worker-proxy.inc.j2")


# --- the bands, and the one value they share with the schema ----


def test_the_reject_band_is_kept_at_a_score_nothing_reaches_rather_than_removed():
    actions = render("local.d/actions.conf.j2")
    assert f"reject = {defaults()['maildivvy_rspamd_reject_score']};" in actions
    assert "add_header = 6;" in actions  # the bands stay as they are; nothing files by them


def test_the_threshold_ceiling_and_the_scanners_top_band_are_one_value():
    """The two cannot drift: the scanner's top score is the ceiling of every threshold."""
    bound = re.search(r"spam_threshold\s+numeric\(6,2\).*?BETWEEN\s+1\.00\s+AND\s+(\d+\.\d\d)",
                      SCHEMA.read_text(), re.S)
    assert bound, "the schema's spam_threshold CHECK was not found"
    assert float(bound.group(1)) == float(scan.TOP_SCORE)
    assert float(defaults()["maildivvy_rspamd_reject_score"]) == float(scan.TOP_SCORE)
    assert str(scan.TOP_SCORE) == "150.00"  # what the interface shows and the journal carries


# --- what is off, and said to be off by name ---------------------------


def test_the_superseded_module_is_turned_off_by_name_in_its_own_file():
    relay = render("local.d/external_relay.conf.j2")
    assert "enabled = false;" in relay
    # the file states the decision where the next reader looks for it, and the step
    # reads it back as a module disabled explicitly, never as an absence
    assert "Modules disabled" in task_text() and "'external_relay' in disabled" in task_text()


def test_bayes_stays_off_while_no_redis_backend_is_given():
    assert "enabled = false;" in render("local.d/classifier-bayes.conf.j2")


def test_dnsbls_are_off_until_a_resolver_that_answers_them_is_chosen():
    assert defaults()["maildivvy_rspamd_rbls"] is False
    assert "enabled = false;" in render("local.d/rbl.conf.j2")
    assert "enabled = false;" not in render("local.d/rbl.conf.j2", maildivvy_rspamd_rbls=True)
    # turning them on is refused while the machine's resolver answers a clean address:
    # through a forwarding resolver every list reads "listed" (127.255.255.254)
    assert "maildivvy_rspamd_rbl_clean_probe" in task_text()
    gate = next(t for t in tasks() if t["name"].startswith("Refuse DNSBLs"))
    assert gate["when"] == ["maildivvy_rspamd_rbls | bool", "not maildivvy_mail_stopped | default(false)"]


def test_each_module_that_would_call_out_is_off_by_name_in_its_own_file_and_read_back():
    d = defaults()
    off = d["maildivvy_rspamd_call_outs_off"]
    assert sorted(off) == ["fuzzy_check", "mx_check", "rspamd_update", "url_redirector"]
    written = {f["dest"] for f in d["maildivvy_rspamd_files"]}
    for name in off:
        assert f"local.d/{name}.conf" in written  # a file the step writes, never one it removes
        # the module's own switch, at the top level of its file, not inside a block
        assert "\nenabled = false;\n" in "\n" + render(f"local.d/{name}.conf.j2")
    # the step reads each one back from the running daemon as disabled explicitly
    readback = next(t for t in tasks() if t["name"].startswith("The socket is the only listener"))
    assert "maildivvy_rspamd_call_outs_off | reject('in', disabled_names) | list == []" \
        in readback["ansible.builtin.assert"]["that"]
    assert "Modules disabled .explicitly." in readback["vars"]["disabled"]


def test_the_public_fuzzy_rule_is_off_by_its_own_name_as_well_as_the_module():
    fuzzy = render("local.d/fuzzy_check.conf.j2")
    # the stock rule's name, so turning the module back on for a storage of our own does
    # not bring the public rule with it
    rule = fuzzy.split('rule "rspamd.com" {', 1)[1].split("}", 1)[0]
    assert rule.strip() == "enabled = false;"


# --- the sender pin ----------------------------------------------------


def test_no_provider_is_pinned_until_its_chain_has_been_read():
    assert defaults()["maildivvy_rspamd_provider_hosts"] == {}
    rule = render("rspamd.local.lua.j2")
    assert "] = TRUST_LOGIN" not in rule and "] = JUDGE_PROVIDER" not in rule
    # and a policy is one of exactly two, per provider host, never a global default
    listed = render("rspamd.local.lua.j2", maildivvy_rspamd_provider_hosts={
        "mx.example.net": "trust_login", "mail.example.org": "judge_provider"})
    assert "['mx.example.net'] = TRUST_LOGIN" in listed
    assert "['mail.example.org'] = JUDGE_PROVIDER" in listed
    refusal = next(t for t in tasks() if t["name"].startswith("Every provider host"))
    assert "trust_login" in str(refusal) and "judge_provider" in str(refusal)


def test_the_rule_reads_the_provider_header_top_down_and_takes_the_address_from_its_text():
    rule = render("rspamd.local.lua.j2")
    assert "task:get_header_full('Received')" in rule
    # by the host the header names after `by`, and never by the hop's position
    assert "%sby%s+" in rule
    assert "PROVIDER_HOSTS[by:lower()]" in rule
    # the literal comes out of the header's text, not out of rspamd's parsed table
    assert "task:get_received_headers" not in rule
    body = rule.split("local function pin_sender", 1)[1]
    keep_looking = body.split("if literal then", 1)[0]
    assert "return" not in keep_looking  # a provider header with no address: keep looking below it
    # the address is the connection's, never the HELO's, which the sender chose: read by a
    # function of the text alone, and a header with no other stops the rule
    assert "connection_address(written)" in keep_looking and "written:match('%[" not in body
    assert "return false" in body.split("elseif senders_word then", 1)[1].split("\n      end\n", 1)[0]
    # the hostname is the connection's name and the HELO the sender's word, never one for the
    # other, and neither is made up when the header does not say
    pinned = [line.strip() for line in body.splitlines()]
    for given, setter in (("name", "task:set_hostname(name)"), ("helo", "task:set_helo(helo)")):
        assert pinned[pinned.index(setter) - 1] == f"if {given} then"
    # a submission is not a delivery, and what one means is per provider
    assert "local submission = text:match" in rule
    assert "policy == JUDGE_PROVIDER" in rule and "task:set_user(" in rule
    assert "sender not pinned" in rule  # a provider that is not listed says so in the log


# --- Docker itself ----------------------------------------------------------


def test_the_container_is_named_project_service_number():
    d = defaults()
    assert compose()["name"] == d["maildivvy_rspamd_project"]
    assert d["maildivvy_rspamd_container"] == f"{d['maildivvy_rspamd_project']}-rspamd-1"


def test_the_runtime_comes_from_the_distribution_and_is_read_for_a_tcp_api():
    assert defaults()["maildivvy_docker_packages"] == ["docker.io", "docker-compose-v2"]
    assert "2375" in task_text() and "2376" in task_text()


@pytest.mark.parametrize("name", ["compose.yml.j2", "env.j2", "scanner.json.j2", "rspamd.local.lua.j2",
                                  "local.d/actions.conf.j2", "local.d/worker-normal.inc.j2"])
def test_every_template_renders_with_the_roles_own_defaults(name):
    assert render(name).strip()
