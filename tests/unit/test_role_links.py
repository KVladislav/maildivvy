"""No task of the install follows a link that another user could have put there.

The roles run as root. A directory a role hands to another user - the mail store is the mail
owner's, who parses all mail from outside - is that user's to change: an entry of it can be
replaced by a link to anywhere, and `file` follows one by default, giving root's own
directory to that user. What a role makes inside such a directory is held to refuse a link.
"""

from pathlib import Path, PurePosixPath

import pytest
import yaml
from jinja2 import ChainableUndefined, Environment


ROLES = Path(__file__).resolve().parents[2] / "ansible" / "roles"
# whether each module follows a link at its path when the task does not say (ansible-doc)
FOLLOWS = {"file": True, "copy": False, "template": False}


def flat(tasks):
    for task in tasks or []:
        yield task
        for part in ("block", "rescue", "always"):
            yield from flat(task.get(part))


def written_by_the_roles():
    """(role, task name, module, its arguments, path) of each file, copy and template task,
    once for each item of a loop over a role's variable. A path only a run knows (a scratch
    directory's, a setting's with no default) lies in no directory a role hands over."""
    env = Environment(undefined=ChainableUndefined)
    env.filters["dirname"] = lambda path: str(PurePosixPath(path).parent)
    env.filters["basename"] = lambda path: PurePosixPath(str(path)).name
    env.filters["regex_replace"] = lambda value, *_: value
    # import_role shows every role's variables to the whole play
    values = {}
    for path in sorted(ROLES.glob("*/defaults/main.yml")) + sorted(ROLES.glob("*/vars/main.yml")):
        values.update(yaml.safe_load(path.read_text()) or {})

    def render(value, **more):
        for _ in range(4):   # the variables name one another
            value = env.from_string(str(value)).render({**values, **more})
        return value

    for source in sorted(ROLES.glob("*/tasks/*.yml")):
        for task in flat(yaml.safe_load(source.read_text())):
            for module in FOLLOWS:
                args = task.get(f"ansible.builtin.{module}")
                if args is None:
                    continue
                loop = task.get("loop", [None])
                if isinstance(loop, str):
                    loop = env.compile_expression(loop.strip().removeprefix("{{").removesuffix("}}"))(**values)
                for item in loop or [None]:
                    path = render(args.get("path") or args.get("dest"), item=item)
                    if path.startswith("/"):
                        yield (source.parts[-3], task.get("name"), module,
                               {**args, "owner": render(args.get("owner", "root"), item=item)},
                               PurePosixPath(path))


@pytest.mark.filterwarnings("ignore:.*invalid escape sequence:DeprecationWarning")   # a role's '\\.j2$'
def test_nothing_the_install_makes_inside_another_users_directory_follows_a_link():
    written = list(written_by_the_roles())
    others = {path for _, _, module, args, path in written
              if module == "file" and args.get("state") == "directory" and args["owner"] != "root"}
    # the control: the reading finds the mail owner's directories, looped ones included
    assert {PurePosixPath(path) for path in ("/srv/maildivvy/store", "/srv/maildivvy/index",
                                             "/var/lib/maildivvy/fetch")} <= others
    inside = [(role, name, str(path), args.get("follow", FOLLOWS[module]))
              for role, name, module, args, path in written if others & set(path.parents)]
    assert {path for _, _, path, _ in inside} >= {"/srv/maildivvy/store/_snapshots",
                                                  "/srv/maildivvy/store/_imports"}
    assert [task for task in inside if task[3] is not False] == []
