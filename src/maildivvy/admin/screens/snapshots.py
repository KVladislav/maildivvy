"""The snapshot of every folder on an IMAP mailbox's page, and its discard's page.

The section's markup and the reading it is drawn from (`snapshot_of`), which `external.py`
puts on every row it reads. The two acts, a snapshot asked for and its discard, are routes
of `external.py`: they read the mailbox's row and answer a refusal with its page. This
module imports nothing of that one; the discard's page takes its way back, `way`, from
`external.STATE_BOX`, as every page of the section does.
"""

from maildivvy.admin.screens import common
from maildivvy.fetch import snapshot

# The section on an IMAP mailbox's page, and its row in the danger zone. `row.snapshot` is
# `snapshot_of`'s reading: the state, the badge, what the moments say, the store path, and
# why a snapshot cannot be asked for now. Where the snapshot stands - folders taken of the
# total, messages, bytes, what was left out - is the last slice's own sentence, the row's
# detail: the interface cannot read the snapshot's manifest, which is the mail owner's.
SNAPSHOT = """{%- from "common.SHAPES" import csrf, flash, refused, zone_row %}
{#- nothing bounds what a snapshot downloads in a day: the rule, beside the button -#}
{%- set daily_cap %}Nothing here limits what a snapshot downloads in a day. Some providers cap
what an account may download over IMAP in a day and lock the account past the cap, its web
sign-in included, for up to a day: this mailbox's collection and its owner's own mail programs
are refused too. At such a provider, ask for a snapshot only of a mailbox whose copy stays well
under the day's cap, counting the second copy of each message in All Mail.{% endset -%}
{%- macro snapshot_box(row, refusal) -%}
{%- set taken = row.snapshot -%}
{#- a refused request is said here even on a POP3 mailbox's page, which has no section -#}
{%- if taken.shown or refusal %}
<section class="box"><div class="box-head"><h2>Snapshot of every folder</h2><span class="badge {{ taken.tone }}">\
{%- if taken.icon %}<svg class="icon {{ taken.tone }}"><use href="#i-{{ taken.icon }}"/></svg> {% endif -%}
{{ taken.words }}</span></div>
<div class="box-body">
{{ refused(refusal) }}
<p>A read-only copy of every folder at the provider into the store, for an import to read later:
the INBOX up to where collection stands and every other folder up to its last message, when the
snapshot starts. Nothing at the provider changes, and nothing in the copy reaches anyone until it
is imported. Its own timer takes it in slices, so a large mailbox takes many.</p>
{%- if taken.state is none %}
{%- if refusal %}
{%- elif taken.refusal %}
<p class="muted">{{ taken.refusal }}</p>
{%- else %}
{{ flash('attn', 'alert', daily_cap) }}
<form class="btn-row" method="post" action="{{ url_for('external_snapshot', external_id=row.id) }}">{{ csrf() }}\
<button class="btn" type="submit">Take a snapshot of every folder</button></form>
{%- endif %}
{%- else %}
<p>{{ taken.when }}</p>
{%- if taken.path %}
{%- if row.snapshot_detail %}
<p>The last slice said: {{ row.snapshot_detail }}.</p>
{%- endif %}
<p>In the store at <code>{{ taken.path }}</code>: a Maildir++ tree and its manifest, which the
operator's copy of the store carries and no dump does.</p>
{%- endif %}
{%- if taken.ended %}
<p class="muted">Nothing takes it up again: discard it below to ask for another.</p>
{%- endif %}
{%- endif %}
</div></section>
{%- endif %}
{%- endmacro -%}
{#- the discard's row, above the deletion's: a link to its confirmation page, or the request
    waiting -#}
{%- macro discard_row(row) -%}
{%- set sentence %}Discard the snapshot: its copy in the store goes, and nothing at the provider
changes.{% endset -%}
{%- set about %}A slice that is running is let finish first, up to its ten minutes.{% endset -%}
{%- set control -%}
{%- if row.discarding %}<span class="muted">waiting for the pipeline</span>
{%- else %}<a class="btn btn-danger" href="{{ url_for('discard_snapshot', external_id=row.id) }}">\
Discard the snapshot&hellip;</a>{% endif -%}
{%- endset -%}
{{ zone_row(sentence, about, control) }}
{%- endmacro -%}
"""

DISCARD_PAGE = """{% extends "app.SHELL" %}
{%- from "common.SHAPES" import cancel, csrf, refused %}
{%- from "external.STATE_BOX" import way %}
{%- set heading %}Discard the snapshot of <code>{{ row.address }}</code>?{% endset %}
{%- set lede %}What goes is the copy of the provider's folders in the store. Nothing at the
provider changes, and a snapshot asked for afterwards starts again from nothing.{% endset %}
{%- set crumbs %}{{ way() }} / <a href="{{ url_for('external_mailbox', external_id=row.id) }}">\
<code>{{ row.address }}</code></a> / Discard the snapshot{% endset %}{% block body %}
<div class="stack narrow">
{%- if refusal %}
{{ refused(refusal) }}
{%- else %}
<section class="danger-zone"><div class="box-head"><h2>What goes</h2></div><div class="box-body">
<p>{{ row.snapshot.when }}</p>
{%- if row.snapshot.path %}
{%- if row.snapshot_detail %}
<p>The last slice said: {{ row.snapshot_detail }}.</p>
{%- endif %}
<p>All of <code>{{ row.snapshot.path }}</code> is removed. A slice that is running is let
finish first, up to its ten minutes.</p>
{%- endif %}
<form class="form-foot" method="post" action="{{ url_for('discard_snapshot', external_id=row.id) }}">{{ csrf() }}
  <button class="btn btn-danger-solid" type="submit">Discard the snapshot</button>
</form>
</div></section>
{%- endif %}
{{ cancel(url_for('external_mailbox', external_id=row.id)) }}
</div>{% endblock %}"""


# --- what the section reads -------------------------------------------------------------------

# The section's states, as its badge says them: the word, its voice and its icon. They are
# the row's own closed list (`snapshot.STATUSES`), which a unit test holds these to, and
# None for no snapshot, which has no row.
SNAPSHOT_STATES = {
    None: ("none", "off", None),
    snapshot.ASKED: ("asked", "attn", "clock"),
    snapshot.PENDING: ("under way", "attn", "clock"),
    snapshot.RUNNING: ("a slice running", "attn", "clock"),
    snapshot.PAUSED: ("paused", "attn", "alert"),
    snapshot.DONE: ("done", "ok", "check"),
    snapshot.FAILED: ("failed", "bad", "alert"),
}
# asked for, or under way: a second request is the same one, already asked
UNDER_WAY = (snapshot.ASKED, snapshot.PENDING, snapshot.RUNNING, snapshot.PAUSED)

SNAPSHOT_NOT_IMAP = ("A snapshot is taken of a mailbox collected over IMAP only: POP3 cannot "
                     "list a mailbox's folders.")
SNAPSHOT_WHILE_DISABLED = "A snapshot is taken of an enabled mailbox only: enable it first."
SNAPSHOT_NO_MARK = ("This mailbox has no starting point in the provider's INBOX, which is where a "
                    "snapshot takes the INBOX up to: disable and enable it again first.")
SNAPSHOT_DISCARDING = ("The snapshot's discard is waiting for the pipeline: ask for another once "
                       "it is done.")
SNAPSHOT_THERE = "There is a snapshot already: discard it below before asking for another."
NO_SNAPSHOT = "There is no snapshot to discard, and none is asked for."


def snapshot_refusal(row):
    """Why a snapshot cannot be asked for now, or None: the one check the section and the
    act both read. A snapshot asked for or under way is not refused: it is already asked."""
    if row["protocol"] != "imap":
        return SNAPSHOT_NOT_IMAP
    if row["state"] != "active":
        return SNAPSHOT_WHILE_DISABLED
    if row["imap_uidvalidity"] is None:
        return SNAPSHOT_NO_MARK
    if row["discarding"]:
        return SNAPSHOT_DISCARDING
    if row["snapshot_status"] in snapshot.ENDED:
        return SNAPSHOT_THERE
    return None


def snapshot_when(row, state):
    """The section's sentence of moments for a snapshot asked for or begun."""
    moment = common.moment
    if state == snapshot.ASKED:
        return f"Asked {moment(row['snapshot_asked_at'])}: its first slice starts it."
    started = f"Started {moment(row['snapshot_started_at'])}"
    if state == snapshot.PENDING:
        return f"{started}; the next slice goes on from where the last one stopped."
    if state == snapshot.RUNNING:
        return f"{started}; a slice is taking it now."
    if state == snapshot.PAUSED:
        since = (f" since {moment(row['snapshot_paused_since'])}"
                 if row["snapshot_paused_since"] else "")
        return f"{started}; paused{since}, and every slice tries again."
    if state == snapshot.DONE:
        return f"{started}; done {moment(row['snapshot_finished_at'])}."
    return f"{started}; failed {moment(row['snapshot_finished_at'])}."


def snapshot_of(row):
    """What the snapshot section and the discard say of a row. The section is drawn
    for an IMAP mailbox, and for any other that still holds a snapshot, which a protocol
    changed while disabled leaves behind until it is discarded."""
    state = row["snapshot_status"]
    words, tone, icon = SNAPSHOT_STATES[state]
    # done, but without what the provider refused to send through every slice that asked
    # again, or without folders it left out or that were gone there: a copy to discard and
    # ask for again, or to import as it is
    missing = [f"{row['snapshot_refused']} not copied"] if row["snapshot_refused"] else []
    for folders, what in ((row["snapshot_left_out"], "left out"),
                          (row["snapshot_gone"], "gone at the provider")):
        if folders:
            missing.append(f"{folders} folder{'' if folders == 1 else 's'} {what}")
    if state == snapshot.DONE and missing:
        words, tone, icon = ", ".join(["done", *missing]), "attn", "alert"
    begun = state not in (None, snapshot.ASKED)
    return {"shown": row["protocol"] == "imap" or state is not None, "state": state,
            "words": words, "tone": tone, "icon": icon,
            "when": snapshot_when(row, state) if state is not None else None,
            "path": str(snapshot.home(row["id"])) if begun else None,
            "ended": state in snapshot.ENDED, "discard": state is not None,
            "refusal": snapshot_refusal(row)}
