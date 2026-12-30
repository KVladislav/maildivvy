#!/usr/bin/python
"""Is a container network inside the range the container firewall block matches?

Changes nothing. The block (roles/docker_block) knows containers by `maildivvy_container_pool`
alone, and the runtime gives a network a subnet from pools of its own. A network outside
the range is one the block never matches, while the kernel's chain still reads exactly as
it was written: the block is present and guards nothing.
"""

import ipaddress
import json

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: maildivvy_container_network
short_description: Refuse a container network outside the range the firewall block matches
options:
  network: {type: str, required: true}
  pool: {type: str, required: true}
  required: {type: bool, default: true}
"""


def subnets(inspected):
    """The subnets `docker network inspect` prints for one network."""
    return [config["Subnet"] for network in json.loads(inspected)
            for config in network["IPAM"]["Config"] or [] if config.get("Subnet")]


def outside(found, pool):
    """Those of `found` the block does not match whole; an IPv6 one never, the block being IPv4's."""
    pool = ipaddress.ip_network(pool)
    networks = [ipaddress.ip_network(subnet, strict=False) for subnet in found]
    return [str(n) for n in networks if n.version != pool.version or not n.subnet_of(pool)]


def main():
    module = AnsibleModule(argument_spec={"network": {"type": "str", "required": True},
                                          "pool": {"type": "str", "required": True},
                                          "required": {"type": "bool", "default": True}},
                           supports_check_mode=True)
    network, pool = module.params["network"], module.params["pool"]
    docker = module.get_bin_path("docker")
    rc, out, err = module.run_command([docker, "network", "inspect", network]) if docker else (1, "", "no docker")
    found = subnets(out) if rc == 0 else []
    if module.params["required"] and not found:
        module.fail_json(msg=f"the subnet of the container network {network} could not be read: {err.strip()}")
    missed = outside(found, pool)
    if missed:
        module.fail_json(msg=(
            f"the container network {network} is {', '.join(missed)}, outside maildivvy_container_pool "
            f"{pool}, so the container firewall block matches none of its traffic. Set "
            "maildivvy_container_pool to a range that holds it and no administrator network, and run again"))
    module.exit_json(changed=False, subnets=found)


if __name__ == "__main__":
    main()
