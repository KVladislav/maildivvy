#!/usr/bin/python
"""Install step 3: what ufw must be told so that its rules are exactly the install's.

Changes nothing. It reads ufw's own rule files (`/etc/ufw/user.rules`,
`user6.rules`, each rule's `### tuple ###` line), `/etc/ufw/ufw.conf` and
`/etc/default/ufw`, and returns the `ufw` commands that add the missing rules, SSH
first, and delete the ones the settings no longer name. A rule of a
shape the install never writes (an application profile, a route) is refused rather
than guessed at, and so is a rule file that is cut short. The role runs the commands under
the self-reverting timer.

The mail ports are not this step's: step 19 opens them to anywhere on IPv4 once
the ban is proved. Those rules, exactly as step 19 writes them, are kept - never deleted,
never added here - and the kernel is expected to hold them, so a re-run of step 3 over a
published machine neither closes the ports nor publishes an unproved one. The IPv6 rule an
earlier step 19 wrote beside each is deleted like any rule the settings do not name: the
machine serves IPv4 only.
"""

import ipaddress
import re

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: maildivvy_ufw
short_description: Plan the ufw commands that make its rules exactly the install's
options:
  admin_networks: {type: list, elements: str, required: true}
  ports: {type: list, elements: int, required: true}
  published: {type: list, elements: int, default: []}
"""

RULE_FILES = ("/etc/ufw/user.rules", "/etc/ufw/user6.rules")
TUPLE = "### tuple ### "
ANY = {4: "0.0.0.0/0", 6: "::/0"}


def parse_tuples(text):
    """ufw's rules as tuples (action, proto, dport, dst, sport, src[, apps], direction), comment dropped."""
    rules = []
    for line in text.splitlines():
        if line.startswith(TUPLE):
            fields = [f for f in line[len(TUPLE):].split() if not f.startswith("comment=")]
            rules.append(tuple(fields))
    return rules


def cut_short(text):
    """ufw copies a rule file over the old one in place, and `COMMIT` is its last line: a run
    killed inside that copy leaves a file without it, which loads nothing and lost rules."""
    return text.rstrip().rpartition("\n")[2] != "COMMIT"


def desired(admin_networks, ports):
    """Every port allowed from every administrator network only, in port order (22 first)."""
    return [("allow", "tcp", str(port), ANY[ipaddress.ip_network(net).version], "any", net, "in")
            for port in ports for net in admin_networks]


CHAINS = {4: "ufw-user-input", 6: "ufw6-user-input"}


def published_rules(current, ports):
    """The rules step 19 writes to publish `ports` (tcp from anywhere on IPv4) that are
    in `current`: kept by this step, in the order ufw lists them."""
    theirs = {("allow", "tcp", str(port), ANY[4], "any", ANY[4], "in") for port in ports}
    return [rule for rule in current if rule in theirs]


def kernel_rules(admin_networks, ports, published=()):
    """What ufw's input chains must hold for those rules and the kept publication rules, per
    IP family, as `iptables -S` lines."""
    rules = {4: [], 6: []}
    for port in ports:
        for net in admin_networks:
            family = ipaddress.ip_network(net).version
            rules[family].append(f"-A {CHAINS[family]} -s {net} -p tcp --dport {port} -j ACCEPT")
    for rule in published:
        family = 4 if rule[3] == ANY[4] else 6
        rules[family].append(f"-A {CHAINS[family]} -p tcp --dport {rule[2]} -j ACCEPT")
    return rules


def _argv(rule, delete=False):
    action, proto, dport, dst, _sport, src, _direction = rule
    argv = ["ufw", *(["delete"] if delete else []), action]
    if proto != "any":
        argv += ["proto", proto]
    return argv + ["from", src, "to", "any" if dst in ANY.values() else dst, "port", dport]


def _expressible(rule):
    return len(rule) == 7 and rule[6] == "in" and rule[4] == "any" and rule[2] != "any"


def _network(field):
    try:
        return ipaddress.ip_network(field, strict=False)
    except ValueError:
        return field


def _key(rule):
    """A rule with its destination and source parsed: ufw writes a network in its own spelling
    (no host mask, a prefix for a dotted mask, IPv6 rewritten), the settings in theirs."""
    return tuple(_network(f) if i in (3, 5) else f for i, f in enumerate(rule))


def plan(current, wanted, kept=()):
    """(argv lists to add, argv lists to delete, errors) turning `current` into `wanted`, with
    the `kept` rules left as they are."""
    have, want, keep = ({_key(r) for r in rules} for rules in (current, wanted, kept))
    add = [_argv(rule) for rule in wanted if _key(rule) not in have]
    delete, errors = [], []
    for rule in current:
        if _key(rule) in want or _key(rule) in keep:
            continue
        if _expressible(rule):
            delete.append(_argv(rule, delete=True))
        else:
            errors.append(f"ufw has a rule this install does not write and will not guess how to remove: "
                          f"{' '.join(rule)}; remove it by hand")
    return add, delete, errors


def enabled(ufw_conf):
    return re.search(r"^ENABLED=yes\s*$", ufw_conf, re.MULTILINE) is not None


def input_policy(default_ufw):
    found = re.search(r'^DEFAULT_INPUT_POLICY="?(\w+)"?\s*$', default_ufw, re.MULTILINE)
    return found.group(1) if found else None


def _read(path):
    with open(path) as f:
        return f.read()


def main():
    module = AnsibleModule(
        argument_spec={"admin_networks": {"type": "list", "elements": "str", "required": True},
                       "ports": {"type": "list", "elements": "int", "required": True},
                       "published": {"type": "list", "elements": "int", "default": []}},
        supports_check_mode=True,
    )
    files = {path: _read(path) for path in RULE_FILES}
    broken = [path for path, text in files.items() if cut_short(text)]
    if broken:
        module.fail_json(msg=f"{' and '.join(broken)} cut short, as a run killed while ufw wrote it leaves it. "
                             f"Nothing was changed. If maildivvy-firewall-revert.timer is armed, it puts the "
                             f"rules from before that run back five minutes after the last run: wait for it. "
                             f"If not, copy user.rules and user6.rules from /etc/ufw/maildivvy-saved/ to "
                             f"/etc/ufw/. Then run this again")
    current = [rule for text in files.values() for rule in parse_tuples(text)]
    kept = published_rules(current, module.params["published"])
    add, delete, errors = plan(current, desired(module.params["admin_networks"], module.params["ports"]), kept)
    if errors:
        module.fail_json(msg="\n".join(errors), errors=errors)
    is_enabled = enabled(_read("/etc/ufw/ufw.conf"))
    policy = input_policy(_read("/etc/default/ufw"))
    kernel = kernel_rules(module.params["admin_networks"], module.params["ports"], kept)
    module.exit_json(changed=False, add=add, delete=delete, enabled=is_enabled, input_policy=policy,
                     kernel4=kernel[4], kernel6=kernel[6], published=[list(r) for r in kept],
                     in_place=not add and not delete and is_enabled and policy == "DROP")


if __name__ == "__main__":
    main()
