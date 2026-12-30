"""The scanners' upstream releases, for the update signals, asked at most every
few hours.

- ClamAV: the TXT record `current.cvd.clamav.net`, the one freshclam itself reads
  (`maildivvy.lib.scan.current_cvd`); it names the release ClamAV recommends.
- rspamd: the image registry's tags for the pinned repository, the newest patch release
  on the pinned line.

⛔ The timer runs every five minutes and nobody should ask a registry that often, so the
last answer is kept in `/var/lib/maildivvy/health/upstream.json` with the moment it was
read, and asked again once it is older than `upstream_refresh_hours`. An answer that
cannot be read is UNKNOWN, never "nothing newer", and a kept answer is used only
while it is fresh. One that could not be read is kept too, for an hour: a registry that
refuses for being asked too often goes on refusing while every run asks it again.

The same file keeps the moment a newer ClamAV was first seen, since the design bounds how long
upstream may have been newer, not whether it is.
"""

import datetime
import http.client
import json
import re
import urllib.request
from pathlib import Path

from maildivvy.health.probe import Unreadable
from maildivvy.lib import scan
from maildivvy.lib.files import replace_whole

REGISTRY = "https://hub.docker.com/v2/repositories/{repository}/tags?page_size=100&name={line}."
RELEASE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
UNREAD_HOURS = 1   # how long an upstream that could not be read is left alone


def load(path):
    try:
        found = json.loads(Path(path).read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {}   # a cache that cannot be read is asked for again, never trusted
    return found if isinstance(found, dict) else {}


def save(path, record):
    replace_whole(path, json.dumps(record, indent=2, sort_keys=True) + "\n")


def fresh(entry, now, hours):
    try:
        read_at = datetime.datetime.fromisoformat(entry["read_at"])
    except (KeyError, TypeError, ValueError):
        return False
    return datetime.timedelta(0) <= now - read_at <= datetime.timedelta(hours=hours)


def cached(path, key, now, hours, ask):
    """`ask()`'s answer, or the kept one while it is fresh. `ask` raises Unreadable, and so
    does this while the last one is not an hour old."""
    record = load(path)
    entry = record.get(key)
    if isinstance(entry, dict):
        if "answer" in entry and fresh(entry, now, hours):
            return entry["answer"], record
        if "error" in entry and fresh(entry, now, min(hours, UNREAD_HOURS)):
            raise Unreadable(f"{entry['error']} (asked at {entry['read_at'][:16]}, and again an hour later)")
    try:
        answer = ask()
    except Unreadable as unread:
        keep(path, record, key, {"read_at": now.isoformat(), "error": str(unread)})
        raise
    keep(path, record, key, {"read_at": now.isoformat(), "answer": answer})
    return answer, record


def keep(path, record, key, entry):
    record[key] = entry
    try:
        save(path, record)
    except OSError:
        pass   # a cache that cannot be written only means asking again next run


def clamav_release():
    found = scan.current_cvd()
    if found is None:
        raise Unreadable(f"the TXT record {scan.CURRENT_CVD} could not be read")
    return found.engine


def newest_patch(names, tag):
    """The newest `X.Y.Z` among `names` on the line of `tag` (`X.Y`), or None."""
    pinned = RELEASE.match(tag)
    if not pinned:
        raise Unreadable(f"the pinned tag {tag!r} is not a release X.Y.Z")
    same_line = [tuple(int(p) for p in m.groups()) for m in map(RELEASE.match, names)
                 if m and m.group(1) == pinned.group(1) and m.group(2) == pinned.group(2)]
    if not same_line:
        return None
    return ".".join(map(str, max(same_line)))


def rspamd_tags(repository, tag, timeout=20):
    """The registry's release tags on the pinned line."""
    name = repository.removeprefix("docker.io/")
    line = ".".join(tag.split(".")[:2])
    url = REGISTRY.format(repository=name, line=line)
    try:
        with urllib.request.urlopen(url, timeout=timeout) as answer:
            data = json.load(answer)
    except (OSError, http.client.HTTPException, ValueError) as err:
        raise Unreadable(f"the registry {url.split('/v2/')[0]} could not be read: {err}") from None
    try:
        return [result["name"] for result in data["results"]]
    except (KeyError, TypeError):
        raise Unreadable("the registry's answer holds no list of tags") from None
