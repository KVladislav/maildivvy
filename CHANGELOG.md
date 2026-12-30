# Changelog

Every release of Maildivvy, newest first. Versions follow [Semantic Versioning](https://semver.org/);
in 0.x, a minor version may change settings or behaviour, and says how here.

## Unreleased

## 0.6.0 - 2026-12-30

### Changed

- **Before you upgrade.** Each line names the entry below that says why:
  - choose the hour, since mail stops ("This upgrade stops mail");
  - change your store copy if it is the guide's example ("If your store copy is"), and if its
    command writes a variable in braces, look where the copies went (Fixed, "A `${name}`");
  - move a DNS credential that is a file under `/root`, `/home` or a temporary directory ("The
    certificate's daily renewal");
  - take out of the settings file an administrator network listed twice, and a line break at
    the end of a value (Fixed, "An administrator network").
- **After you upgrade:**
  - change your own queries of the database ("The database is restructured"), alert rules that
    name an external mailbox ("The Prometheus metrics"), and scripts that read the fetch's exit
    code ("One failed fetch") or its timer ("A backup, a restore and an upgrade no longer");
  - remove the pin of an SMTP server that is a shared host ("If you pinned");
  - discard and ask again for a snapshot whose folder health names, if you did not delete that
    folder (Fixed, "A snapshot no longer takes");
  - remove `/root/.ansible/tmp` if an installer was ever killed (Fixed, "The installer no longer
    writes");
  - search PostgreSQL's log if saving a provider's password ever gave an error page (Security,
    "A provider password could be left");
  - tell health if you patch the machine another way than by Ubuntu's own upgrades ("Health
    warns when").
- **This upgrade stops mail while it runs, so choose the hour.** An upgrade that changes the
  database now stops everything that reads it: Dovecot, Postfix, the milter, the interface and
  health. Everything that may wait for you or for another server is done first, with mail still
  working; for this release that includes building the POP3 client, mpop, once more. Once mail
  is stopped the upgrade waits for no certificate authority and no signature server; the
  community virus signatures are refreshed by their timer afterwards. On a machine with 2 CPUs
  and 4 GiB the upgrade from 0.5.0 took about seven minutes; reading was away for a little
  over one of them, sending for two and a half and the interface for nearly three. A large
  archive adds to that: the subjects already recorded are read once more, about half a minute
  for 300,000 messages. The packages the later steps need are downloaded before mail is
  stopped. Mail clients say they cannot connect and keep what they were sending, the interface
  answers 502, and incoming mail waits at the providers. A release with no database change
  stops nothing, as before.
- An upgrade that fails before the database changed starts again what it stopped, and the
  version you had runs as before, with what the new version's steps before the stop put in
  place: the firewall's rules, the certificate's renewal and the POP3 client. One that fails
  after it starts nothing, says what is stopped, and is finished by running the same installer
  again: until then people may be without mail. Restarting the machine meanwhile does not start
  the stopped programs, which may be the old version's, on the new database; health is among
  them, so only the installer's own lines report the failure. If the power fails while mail is
  stopped, mail stays off after the restart until you run the installer again. The
  administration guide's § 5 says what to do in each case.
- **If your store copy is the administration guide's example, change it.** People's mail
  programs stay connected while a backup runs, and a message read or moved during the copy
  made `tar` exit 1: the command then stopped before it copied the backup's own directory,
  and an upgrade stopped on it. The new example accepts that exit and no higher one. The
  guide says what such a copy can miss, and how to take a still one.
- **If you pinned an SMTP server's certificate because its provider is a shared host,
  remove that pin after the upgrade.** The machine now asks such a server for its
  certificate by name and gets another one than you pinned, so mail through it would wait.
  The right certificate needs no pin.
- **Up to 400 IMAP connections are held at once, where the limit was 100.** A mail program
  opens several, so about 25 people could fill it, and the next connection was dropped for
  whoever it was. Each open connection takes about 4 MB: a hundred people with four each need
  about 1.6 GB on top of the 4 GiB the product needs. Health's new `dovecot/sessions` line
  warns at 320 and fails at 400, which the guide's alert rules page you for.
- **A search can no longer stop mail by filling the index disk.** Part of that disk is now kept
  free for mail: 1 GiB, or a tenth of a disk smaller than 10 GiB. A search whose index would
  not fit is stopped, its unfinished index removed, and mail goes on. Searches of that one
  folder then fail until you allow them again, or delete the folder: health's new `search room`
  check fails from then on, which pages you too, and names the folder and the command. Make
  room first. A new service, `maildivvy-index-guard`, does this, and an index disk that is
  already full mends when the upgrade starts it. The same service removes the search index of a
  folder deleted in a mail program, which used to stay on the disk for good.
- A mailbox's search index is built in about half the room it needed, and is about 40 %
  larger once built: 4.7 KB a message where it was 3.3. The indexes you have stay as they
  are.
- The installer refuses a `maildivvy_container_pool` that does not hold the network Docker
  gave the spam scanner, and names both. The container firewall block matched nothing
  then. The default range is right unless your own network is inside `172.16.0.0/12`.
- The certificate's daily renewal runs in a sandbox, as the other services do, and reads its
  DNS credentials without being able to change them. lego, the third party's program that asks
  for the certificate, can write nothing but its own store and start nothing outside the
  sandbox; what it renewed is published, and the daemons reload, in a step of its own after
  it. A DNS credential
  that is the path of a file must be readable there: step 5 refuses one under `/root`, `/home`,
  `/run/user`, `/tmp` or `/var/tmp`, or one only another account may read. Keep it in
  `/etc/lego/`, owned by root.
- **The guide's restore stops collection, Dovecot and `maildivvy-index-guard` before it empties
  the store**, and starts them once the restore has said it is done. Before, mail collected
  in between went into the store being replaced, and mail programs signed in again at once.
- All of a release's migrations are applied in one transaction, with the grants read back in
  it: an upgrade that brought two and failed in the second used to leave the first applied,
  a database neither version was written for. A lock that a query of yours or a backup run
  by hand holds on a table fails the upgrade after 10 seconds, with nothing changed.
- The database is restructured, by migrations 0015 and 0016. The others are small: 0014 and
  0017 end a person's open sessions when they are blocked or given a new password, 0018 adds a
  column for the submission milter, and 0019 reads the subjects already recorded once more. If
  you query it yourself: a sent message's `message.state` is `sent` instead of `delivered`;
  `message.archive_uid` is gone, a message being found by its file's name, `archive_base`; and
  what each fetch and password check left on an external mailbox has moved from
  `external_mailbox` to `external_mailbox_run`, and its snapshot to
  `external_mailbox_snapshot`. No setting changes, and every row is carried over, except the
  dates of a snapshot you had discarded. Migration 0015 stops, with nothing changed, when the
  fan-out has not named a message of the archive yet, and says which domain and what to run.
- **The Prometheus metrics name an external mailbox by its id, not by its address.** Its
  `check` label in `maildivvy_check_state` is now `external mailbox <id>`, the number in the
  address of its page in the interface: the addresses went to whatever store you send the
  metrics to, and stayed there. An alert rule or a dashboard that names an address needs the
  id instead, and what the store already holds stays there until you delete it.
  `maildivvy-health`'s text and `health.json` still name the address.
- rspamd is repinned to 4.3.5 from 4.3.2, by digest, with its tag. It decodes parts it used
  to pass over (a comment or a parameter after the transfer encoding, a boundary in another
  case), so its rules now see what a reader is shown; reads the sender's address past
  nested comments; and scores a link hidden behind a guessed charset (`CHARSET_HIDDEN_URL`).
  It reads a 7z archive's list of files as 7-Zip does, so a sender can no longer hide their
  names, and scans what a signed message holds even when it does not know the certificate.
  Responsive messages and Gmail's links to maps no longer score as hidden text or
  zero-width links. A tiny 7z attachment can no longer hang a worker for good, nor a crafted
  charset crash one, and a message that hangs its workers twice is answered without a scan
  for a day. ClamAV, which reads each message on its own, is not part of this.
- lego is repinned to 5.10.3 from 5.9.0, by version and the sha256 of both architectures.
  When one of the two public resolvers fails, it no longer hides the other's answer. When a
  renewal is due, and the kind of key it asks for, are unchanged.
- The journal is read a page at a time: **Older rows** goes past the newest 500, with the
  filter kept.
- Two administrators can no longer undo each other's change to an external mailbox or to a
  domain's spam policy without seeing it. A save from a page opened before the other's is
  refused, says what changed, and shows the form with both.
- Days are UTC everywhere, as every time on the screens is. On a machine in another zone
  the journal's filter and a top-up's range were cut at the machine's midnight, so a row
  or a message near it was under the day before or after.
- Requests no longer wait for a long top-up. A deletion, a release or a new mailbox asked
  for while one is under way is done within a few minutes, before the top-ups, and each
  run still links at least one batch of the oldest. `store/request queue` in health names
  the top-up being linked and how many messages so far, and warns only about a request not
  begun for over an hour.
- `maildivvy-import` prints one more line in its totals, `# duplicate of this run`: how
  many files were left out because another file of the same run has their Message-ID,
  though the bytes differ. Read it on a `--dry-run` before the first import; the
  administration guide says what to do. The `# held before` line is absent when a run
  stops before it could count them.
- An import stops, with exit 75, for a transfer of a mailbox in its domain, as it does for
  a deletion. Run it again afterwards.
- Collection, snapshots, the fan-out, the run that performs requests and the submission
  milter each have a memory limit (1.5 GiB, 512 MiB, 2 GiB, 1600 MiB, 1 GiB), so a hostile
  message cannot take the memory of ClamAV or the database. A spam message too large or too
  intricate to read within 256 MiB is marked in its Subject alone. The report on such a
  message, when it is withheld, names its sender and subject and says its attachments are
  not listed.
- A message over 256 MiB in a mailbox collected over POP3 is no longer downloaded. It stays
  at the provider, which Maildivvy never asks to delete it, and the messages after it are
  collected. Health warns of it for seven days and the mailbox's page says it, with its
  size.
- The installer reads the distribution's package lists at every run.
- Health warns when the distribution's unattended security updates are missing, turned
  off, or have not succeeded for three days (`security_updates_days`). If you patch the
  machine another way, put `security_updates_elsewhere=1` in `/etc/maildivvy/health.conf`.
  A new machine warns until its first daily run.
- One failed fetch of an external mailbox is a WARN that names its cause, and a FAIL only
  when the next one fails too. Every failed mailbox is a line in the fetch unit's journal.
  A run in which only mailboxes failed exits 69, where it exited 1: a script or an alert
  of yours that reads the code needs it.
- A pause of collection left behind for more than six hours is a FAIL, `collection/pause`,
  that names what ends it (`pause_hours`). It read as a WARN for as long as nobody looked,
  with no mail collected. One whose backup or upgrade still runs is not reported so,
  however long it takes.
- The guides say how large an import has been proved: an archive of 500,000 messages in
  everything, one of a million in part. Beyond that, try it on a test machine first.
- A backup, a restore and an upgrade no longer stop the timers of collection, fan-out and
  snapshots. While one of them works those services refuse to start, and go on with the
  next period of their timers. A script of yours that reads `systemctl is-active
  maildivvy-fetch.timer` to learn of a pause should look for
  `/var/lib/maildivvy/backup/paused.json` or `/etc/maildivvy/upgrade-paused.json` instead.
  A timer you stopped yourself stays stopped through all three.
- A machine with many domains spends about half as much on each minute's look for new mail.
- New mail in a large archive no longer has Dovecot write that archive's whole list of
  messages to disk again every minute some arrives: 55 MB each time in an archive of 500,000
  messages, 10 MB in one of 100,000.
- The guides say what a store copy with `rsync -H` takes, that a message file which still
  begins with an mbox `From ` line is refused by the import, and that `--scan` refuses some
  old spam as infected.
- An installation or an upgrade holds the distribution's own automatic upgrades until it
  ends, and first waits up to half an hour for one already running. One that started in the
  middle restarted the database under a step and failed the installation.
- A run from a control machine that you interrupt, or that loses the machine, keeps others
  out for up to six hours. The next run is refused with the command that ends this:
  `sudo systemctl stop maildivvy-install-hold.service`, on the mail machine.
- The way back from a failed upgrade now stops the mail programs with
  `systemctl disable --now`. Stopped only, they could make the old release's installer fail
  when the certificate was due for renewal, and a restart during the restore started them.
- A backup, a restore and an upgrade wait for a collection or a fan-out you started by hand,
  and for the file an import has in hand, before they begin; the journal names the process.
  One started by hand while they work does nothing and says so. An import stops with exit 75
  there, as before.
- The archive's listing and the moderation queue show a Subject as it reads. One in
  Cyrillic, or with a single accented letter, was shown as `=?UTF-8?B?...?=`, and the
  listing's search could not find it by a word of it. The upgrade reads the subjects already
  recorded; a few stay as they were, those in a charset the database does not know (some
  Japanese mail) among them.

### Fixed

- A POP3 mailbox is no longer collected a second time because of one odd answer from its
  provider. When the provider refused to list its message identifiers, the whole mailbox was
  filed again at every fetch, every three minutes, for everybody in the domain; now nothing
  is collected until it answers, and the fetch screen says *command UIDL failed*. When it
  showed an empty or partial mailbox once, as during a move or a restore there, everything it
  had hidden was filed again afterwards; what was collected is now remembered until its
  deletion window has passed. The upgrade builds the POP3 client once more for this.
- A message is no longer skipped, and later deleted at a POP3 provider, after two refusals an
  hour apart with the provider away in between. It takes the hour and ten refusals, as it
  already did over IMAP, and past the hour the fetch screen names the runs still to come.
- A password guesser on port 993 is banned however they end the connection. Resetting it, or
  sending one more command after the wrong password, had Dovecot word its log line in a way
  the ban did not read. The installer's proof and health's `ban/filter` now try both.
- A provider password typed for one server is no longer saved for another. When somebody
  else moved the mailbox to a new server while the settings page was open, the password was
  stored for the new server and sent to it; the save is now refused and says what changed.
- A POP3 server that repeats the password in its refusal no longer puts it on the fetch
  screen, in the backups and in the journal.
- One message can no longer stop the mail of every domain. A From header that is one long
  group of addresses took minutes to read, a megabyte of it about six, and any sender can
  write one: the pass that hands new mail to people reached its hour, was stopped with
  nothing recorded, and began again at the same message, for every domain. A From over 16 KB
  is now recorded as no address, and one in a message being sent is refused.
- A message is no longer missing from the ledger because an incoming one carried the same
  Message-ID and its file had been removed from the archive by hand: the incoming row was
  taken for the sent message's own.
- Giving a person mail from the archive no longer fails as a whole because one message's
  file is gone from it. The rest are delivered, and the result says how many are missing and
  names up to ten of them.
- One message can no longer stop its domain's fan-out. A message with about 8 KB of
  headers and a quote or a tab at the right place has Dovecot 2.4.2 cut `doveadm fetch`'s
  answer for it however it is asked for, and any sender can write one: the pass failed that
  domain every minute, with nothing behind the message delivered, and refused to record it
  by hand. Its headers are now read from its own file. The same message, withheld, refused
  every message withheld in that domain after it, and no longer does. A stopped domain
  resumes on the first pass after the upgrade.
- Nobody can have the machine ban an address of their choice any more. Dovecot logs a
  failed login's name as the client sent it, and the ban's filter took the address from the
  first `rip=` after it: five failed logins under a name holding `>, rip=<address>` banned
  that address on every port, a provider's or a colleague's, while the caller's own
  failures were not counted. The filter now takes the address the server wrote, the last on
  the line, and a name holding a `>` no longer keeps its caller from being banned. The
  installer's proof of the ban and health's `ban/filter` both try such a name.
- A POP3 provider that answers in a charset other than UTF-8 no longer stops collection for
  every mailbox. One refusal worded in cp1251 ended the run in a traceback with nothing
  written on that mailbox, so it was the first of every run after and no other was
  collected until a person disabled it. Such an answer is now read with its unreadable
  bytes marked, by the collection, the search for a stuck message and the password check
  alike, and any other fault of one POP3 mailbox's run is recorded on that mailbox while the
  rest are collected, as an IMAP mailbox's already was.
- One message can no longer stop its mailbox by being slow to read. The delivery filter
  parses a message to mark it as spam or to report it as withheld, with a parser that is
  quadratic on some headers: one `Content-Type` of 30,000 semicolons took it 24 s, and a
  longer one outlasted the run, was killed there and was asked for again at every run
  after, with nothing behind it collected and no skip. The parse now has a bound of 30 s,
  after which the message is filed with its Subject marked and no notice in its text, or
  reported with nothing quoted from it; the filter as a whole has one of 550 s, after which
  the message is refused and the ordinary hour and skip apply.
- Blocking a person, or setting a new password, ends the mail sessions they already have
  open. Dovecot asks for both at the login alone, so a client connected before the act, a
  stolen phone's or a dismissed employee's, went on reading, writing and receiving for as
  long as it stayed. The pipeline now ends those sessions at its next run, within about a
  minute, and a domain archive's when its password is replaced; the page of the person or
  of the archive says so and shows a failure. Migration 0014 adds the request kind, and drops two indexes nothing
  read.
- A message dated in the last hours of the year 9999 no longer makes a domain's archive
  listing an error page. Any sender could write such a date; it is read as none, and so is
  one stored already.
- A `${name}` in the operator's store copy command is its shell's again. systemd replaced it
  from its own environment first, so a copy into `/copies/${day}/` was written to
  `/copies//` and the backup marked as copied. `$name` without braces always worked. If your
  command uses braces, look where the copies went.
- The skip of a stuck message no longer loses a healthy one on a POP3 mailbox collected anew
  from a new server. A message the old server's list held was taken for already collected,
  so where that one was stuck the next in line was recorded as skipped in its place: never
  delivered, and deleted at the provider after the window.
- One mailbox's own failure no longer stops an upgrade. A provider that refuses an expired
  password, or a message queued for a day, was a FAIL at the health step; once a migration
  had been applied, every later run stopped there too, with collection paused for every
  domain and nothing able to clear it. During an upgrade such readings are now WARNs, which
  the installer prints. So is a message that fan-out moved past and nobody has recorded yet:
  record it once the upgrade is over.
- The nightly backup no longer starts collection in the middle of a backup run by hand. It
  was refused, as it should be, and on its way out started the timers the other run had
  stopped: the store copy going on could then hold mail its dump does not, which a restore
  collects a second time. The installer, ending an upgrade, did the same.
- A restore run again after one that did not complete, and failing early itself (a full
  disk, a database that is down), no longer starts collection on what the first one left:
  one run's fetch state beside a database that may not be that run's. Collection stays
  stopped until a restore completes, as the guide says.
- Health judges a certificate's days left by its own lifetime. Let's Encrypt issues 64-day
  certificates from 10 February 2027 and 45-day ones from 16 February 2028; the fixed 21
  days would have called a renewal late that was not due yet. A 90-day certificate reads as
  before, and `certificate_warn_days` and `certificate_fail_days` in
  `/etc/maildivvy/health.conf` still set the bounds in days.
- A `maildivvy-health` run by hand beside the timer's no longer fails with every check read,
  and cannot leave half of its report in the other's place: each run writes a file of its
  own before it replaces the report.
- A sent message imported with `maildivvy-import` is no longer lost when the connection to
  the database dies while its rows are being committed. The import took the message's files
  back though the database might have kept the rows, and the next run then called the
  message a duplicate and left it out. In doubt the files now stay, and the next run
  settles it.
- A message collected over IMAP is no longer filed cut short when a collection run started
  by hand is killed while handing it over. The part was delivered beside the whole message
  that the next run brought.
- A sender can no longer choose the address its mail is judged from, where a provider is
  listed in `maildivvy_rspamd_provider_hosts` (the list is empty by default). The scanner
  took the first address in brackets of the provider's `Received` header, and many servers
  write there first what the sender called itself: a name of `[<address>]` had SPF and DMARC
  judged for an address of the forged domain's own. The rule now takes the address the
  provider's server read from the connection, and none when the header holds no other.
- What an administrator searches the archive for, a sender or a subject, is no longer kept
  in the proxy's access log or in the interface's journal. Lines already written stay until
  the logs rotate, fourteen days for the proxy's. The proxy's error log still keeps a search
  made while the interface does not answer: nginx has no setting for that.
- The installer no longer follows a symbolic link put in the place of the mail store's
  `_snapshots` or `_imports` directory. The store belongs to the user that reads all mail
  from outside, and root would have given that user whatever the link pointed at. The step
  now stops at such a link and leaves its target alone.
- A health helper that failed no longer stays in `systemctl --failed` until somebody resets
  it, one more at every run while the cause lasts. The journal keeps each failure.
- A session of the interface ends for good when its person is blocked, loses the
  administrator's flag or gets a new password. Undone within fifteen minutes, the change
  used to bring the old sessions back, a copied cookie's too. Signing in again, or being
  sent to the sign-in page, also ends the session before it.
- An external mailbox whose password was cleared by a new server or certificate pin no
  longer reads "accepted" from the check of the old one, nor from a check still under way
  when it was cleared.
- A change saved on a person, a domain or an external mailbox somebody else had just deleted
  is no longer shown and journaled as saved.
- An odd cookie, a NUL in a repeated field and the date 9999-12-31 no longer give an error
  page.
- Mail that people had deleted no longer comes back while their domain's fan-out is
  failing. One message that could not be delivered made every run repeat all those before
  it, once a minute, and each repeat put back what had been deleted since. What was
  delivered before the failure now stays done, and the next run starts at the message that
  failed or could not be read.
- A transfer whose last step failed no longer leaves the mail with one person and the
  mailbox with another: the directories are put back.
- A mail process killed in the middle of a transfer or a release no longer leaves files where
  the database does not say they are: a mailbox under its new owner, or a virus report out of
  people's folders. The next run, a minute later, puts them back, and the request's reason in
  the journal says so. Ask for it again.
- Releasing a withheld message no longer looks at every file of everyone in the domain,
  and one that fails no longer loses the report people had received.
- Deleting an external mailbox no longer holds back new mail for every domain while its
  files are removed, a snapshot of any size included; and a deletion that fails no longer
  makes the next collection fetch the whole mailbox again.
- A message that two people of a domain sent with the same Message-ID is recorded for
  both. The second one's had no copy in the archive and no row.
- Health now counts a sent message that got no archive name because the program that
  files it was killed, for memory for example, ended on a fault or could not be started.
  It counted only the failures that program reported itself.
- An import of sent mail interrupted while finishing an earlier run now exits 75, "run it
  again", instead of 1.
- A notice that a provider refused a message is no longer lost when the delivery agent is
  slow or is killed. Postfix keeps it and tries again; in rare cases the notice arrives
  twice.
- A message on which the delivery filter was killed, for its memory for example, no longer
  blocks its mailbox for good. After the usual hour it is skipped and the mail behind it
  arrives.
- A message that takes longer to download than a whole collection run, over POP3 or IMAP, or
  inside which a POP3 provider's connection ends every time, no longer blocks its mailbox
  for good. It is skipped after an hour and at least ten such runs; a mailbox that is merely
  slow to catch up is not affected.
- Collection reads as held for the antivirus until the antivirus answers, and no longer. A
  run that found no new mail, or filed mail without the antivirus, used to end the hold, and
  the time after which mail is delivered without a scan began afresh.
- An IMAP server with an unusual greeting gives the password check an error with its
  words, and a snapshot of it pauses and goes on later instead of failing for good.
- **A snapshot no longer takes a provider's passing fault for deleted folders.** When the
  provider could not reach some folders for a moment, the snapshot dropped them for good and
  ended `done`, and health said nothing. Such a folder is now asked for again by later runs,
  and counts as deleted only after about an hour in a row, and health warns of a snapshot
  with such a folder. A snapshot you already have may lack folders so, and health warns of
  it after the upgrade: if you did not delete the folder its mailbox's page names, discard
  the snapshot and ask for it again before you close the old account.
- A power loss just after a POP3 run no longer brings back an older list of collected
  messages.
- A spam message with a damaged base64 text part keeps its text as it arrived and is
  marked in its Subject alone.
- A renewed certificate that could not be published, or that a service did not reload, is
  tried again every day until it is in use. Before, it was tried once, and the machine
  went on serving the old one until it expired.
- An installation no longer stops on a renewal that succeeded but whose lines the journal
  did not have yet.
- Mail through a provider that chooses its certificate by the server's name, as shared
  hosting does, is no longer held back with `Server certificate not verified`.
- A machine whose mail disk is missing or broken now starts and can be reached over SSH.
  Nothing writes to the empty directory meanwhile: Dovecot, collection, fan-out and the
  backup's store copy wait for the disk, and health names it. Attach the disk and restart.
- The installer no longer writes the break-glass password and the DNS credentials to
  `/root/.ansible/tmp` while a step runs. The file was root's alone and removed after the
  step, but an installer that was killed left it. If one ever was, remove that directory.
- An installation no longer fails with `404 Not Found` for a package that a security
  update replaced within the last hour.
- An administrator network listed twice is refused by name at the start, and so is a
  setting with a line break at its end.
- An installer killed while it changed the firewall, and run again, no longer has a moment
  in which unproved rules have nothing to put the old ones back.
- A new version of the spam scanner removes the images of older ones, keeping the one
  before it for the way back.
- For a provider listed in `maildivvy_rspamd_provider_hosts`, the spam scanner no longer
  takes the name a sender gives itself for the name of its address.
- The backup and health's root helper can no longer reach the machine's devices or change
  kernel settings.
- A database that stops while mail is being delivered is reported in a line for each
  domain instead of a traceback, and the line before it names the message the run stopped
  at.
- An installer told to stop (Ctrl-C, `kill`, a closed terminal unless it was started with
  `nohup`) ends the step it is in, within two minutes, before it starts collection again.
  The step used to go on running by itself, with mail being collected beside it.
- A second installer started beside a running one is refused, naming the first. It used to
  run, and could take away the first one's records. A run from a control machine is refused
  beside an installer too, and an installer beside such a run.
- The backup a failed upgrade keeps as its way back can be restored on a machine whose
  first installation never finished. The restore refused it because no version was
  recorded.
- "Collect anew" for a POP3 mailbox collects everything again even at a server and login
  the mailbox had before. The list kept from that time was found again, and the messages
  on it were passed over.
- A message whose Message-ID imitates a scanner's error no longer holds health at FAIL,
  nor stops an upgrade. Any sender could write one.
- The spam scanner restarted within two seconds of a start with a broken setting no longer
  keeps that start's error in health's report until the next restart. That stopped an
  upgrade too.
- One unreadable letter no longer leaves health's search check UNKNOWN, which stopped an
  upgrade. Letters in any script are used, and a WARN says when none could be.
- A health run behind a database lock ends in seconds, with the checks it could not read
  UNKNOWN.
- A provider's or a relay's words can no longer write lines of their own into health's
  report.
- The ban's filter is checked against the line the installed Dovecot really wrote, so an
  update of Dovecot that words a failed login another way is seen.
- A backup stopped during its store copy is now the one its status names, with the copy
  `not finished`, and health warns about it. A backup dated in the future is a warning
  too.
- A power cut no longer loses the installer's settings or the record of a pause, nor brings
  back the record of a pause that has ended.
- The guides say who can read the store copy's command and the health report, and that old
  copies of the store are yours to remove.
- A backup that was killed while your store copy ran left the copy going with collection
  switched on again, so the copy could hold mail its backup did not know. The copy is now
  stopped first.
- A spam message could arrive without its mark: one whose Subject is written `Subject :`,
  or that carries a carriage return inside a header, was marked where no mail program
  looks.
- A message you sent is linked to the archive's copy whatever its Message-ID holds. One
  that began with a dash, or held a broken character, was not found.
- The archive's listing keeps the first 998 characters of a Subject, and no sender's
  address longer than 320: a megabyte in either went into the database and onto the page
  whole. The message itself is unchanged.
- *Deliver one message* refuses the number of a sent message on the form. It was accepted,
  and the request then failed.
- A sent message whose Message-ID is longer than 128 KiB reaches the archive like any other.
- When the POP3 client is killed, for its memory for example, the fetch screen says so and
  names the signal. It read as a passing error of the provider, with no reason given.
- A POP3 server that puts more than one space before a message's identifier no longer has
  the wrong message skipped when one cannot be collected.
- An IMAP server that colours its refusal of a password is reported as a refused password,
  not as a server error.
- A message whose Date names an impossible time zone (`-1900` is common in spam) keeps its
  date, sender and subject in the interface. They were left out.
- An archive whose database rows were lost is recorded again a part at a time. One of a
  million messages would have needed more memory than a small machine has, every minute
  again.
- A message file moved out of an archive and back is no longer reported as skipped, with a
  command that could not record it.
- A message sent with a From address that is not plain ASCII is refused at once, with the
  address in the reason. It was answered *try again later*, which no later try could change.
- A POP3 mailbox whose provider lists a message under an identifier POP3 does not allow says
  so, and what ends it. Nothing is collected from it meanwhile, and the fetch screen showed
  only *invalid reply to command UIDL*. The administration guide has a section on it.
- A spam or withheld message with megabytes of very short header lines no longer takes the
  delivery filter gigabytes of memory.
- Checking a message a person sends takes a third of the memory it did, about its own size.
- An installer, a backup or a restore started with `nohup` goes on when its session drops.
  It used to stop.
- A backup taken while the machine's clock ran ahead no longer counts as the newest once the
  clock is right. It was kept in place of a real one and named as the one to restore from.
  It is now the first to be removed, the backup says so, and you can still restore it by its
  name.
- An installation or an upgrade no longer stops at its health step because Docker Hub could
  not be asked for a newer spam scanner, or DNS for ClamAV's current release. It says so and
  goes on.
- Health no longer fails right after a long backup or upgrade for mail that was not
  collected while it worked.
- An installation stopped while it changed the container firewall block, and run again with
  another setting, keeps the file from before both to go back to.
- An installation stopped while it changed the firewall, and run again at once with the same
  settings, could have the old rules put back in the middle of the second run, which then
  failed. The second run now has the whole five minutes to prove the new ones.
- An installer killed at the moment it added or removed a firewall rule could leave the rule
  in the firewall's file and not in force, or the reverse. Every later installation or
  upgrade then stopped at step 3 until the machine was restarted. The next run now puts the
  rules in force, and a run that finds them wrong leaves the timer to restore the old ones.
- An installer killed between writing a configuration and restarting its program is finished by
  the next run for PostgreSQL, ClamAV and fail2ban too, as it already was for the others. The
  next run could pass while the ban or the virus scanner still ran on its old configuration, or
  while PostgreSQL still let in who its new access rules refuse; with PostgreSQL's listen
  addresses left like that, every later run failed at step 6.
- A request the interface cannot parse is answered with an error, where it left a traceback
  in the log.
- Messages with very large headers could take the machine's memory when new mail was handed
  out, or recorded by hand with `maildivvy-pass --uid`. They are now read a bounded amount
  at a time. Of a message with more than 16 MiB of headers only the first 16 are read, so
  the interface may show it without a sender or subject. A sent message with tens of
  megabytes of headers got no name in the domain archive, and does now.
- A message you sent could be missing from the domain archive, with nothing in health to say
  so, when the machine was slow: after 10 seconds the mail server stopped the program that
  adds it, for any message with an attachment. It is no longer stopped. The mail program
  waits until it is done, as it already did for a small message.
- Releasing a withheld message could leave its report beside it in a person's mailbox, when
  their mail program was opening the folder at that moment.
- The line that says Dovecot numbered an archive's folder again is written once the fan-out
  has recorded it. A run that failed said it at every try, and health counted each.
- A top-up whose mailbox was deleted meanwhile no longer says to ask for it again.
- A batch of a mailbox's top-up or connection that fails while the person's mail client is
  connected is undone in seconds. In a mailbox of many thousands of messages it could take
  hours, and new mail of every domain waited for it.
- Health's `link classes` check warns about a store put back without its hard links, where
  every message takes its size again for each person who has it. It could only pass or say
  that it did not know, and it did not know either on a machine where every message had
  reached somebody.
- The installation guide says which packages come from Ubuntu's `universe` (fail2ban, Docker and
  part of Dovecot among them), where security updates are promised only with Ubuntu Pro.
- The guide says what break-glass is for: the day no administrator can sign in. It said that
  break-glass works when the accounts table cannot be used, and it does not: every page
  needs a working database.
- An address of thousands of characters for a new external mailbox is refused in the form, and
  a page's number or query that cannot be read is answered as no such page or a bad request.
  Each was an error page and a traceback in the journal, the last two for anybody who could
  open the sign-in page.
- A page opened while PostgreSQL is restarted answers with the interface's own error page.
  It was one line of plain text, without the headers every answer carries.
- A person added under the login of a deleted one no longer shows when the old one became an
  administrator or was blocked, and by whom.
- A request that was complete when the fan-out was killed, by a restart for example, is no
  longer reported as failed: the next run marks it done, with what it did. And an external
  mailbox whose deletion was cut off keeps its list of collected messages, so its mail is
  not fetched a second time.
- A message can no longer be stored cut short when its delivery is interrupted, by a restart
  of the machine or by a lack of memory. The archive could keep the first part of it as if it
  were the whole; now it has all of a message or none of it, and the next fetch brings one it
  does not have.
- The fetch screen says that a provider refused the password, or that an IMAP mailbox has to
  be disabled and enabled again, also while mail is held for the antivirus. It named only
  the hold, and the mail did not come when the antivirus was back.
- A long subject or sender's address no longer pushes the release button out of the window
  in the withheld list, nor squeezes the subjects in the archive's listing. In a narrow
  window the journal's details and the fetch screen's status keep a readable width.
- The interface fits a phone's window. Every page scrolled sideways when the health badge
  gave the report's age beside the sign-out button: on a phone the badge now shows the state
  alone. The button that deletes a person was cut off at the window's edge.
- A long path or provider's answer is read whole in the interface. The overview cut off the
  end of such a line, and a mailbox's page or a table became as wide as the word.
- A backup or a restore run by hand cleans up after itself when its terminal closes. A closing
  terminal tells it to stop two or three times within milliseconds, and the second cut the
  clean-up off: a store copy went on beside collection, or a restore that had restored nothing
  kept collection stopped and could lose the lists of what was collected.
- An external mailbox that somebody disables stays disabled. When another administrator had
  just asked to enable it, *Disabled.* was said, and the mailbox was enabled a moment later all
  the same: mail was collected from it and deleted at the provider past its window. The enable
  is now refused, and says who disabled the mailbox.
- The report on a withheld message no longer reaches people after the message itself was
  released. It could when the fan-out recorded the two at different runs and the release came
  in between: everybody was told that a message they have is withheld.
- An import refuses a path of its manifest that goes through a symbolic link to a directory.
  It took such a file from outside the source, and on the store's own disk it would have moved
  it out of its place. A linked file, and a linked directory met without a manifest, were
  always refused.
- A restore refuses a run whose files were damaged after it was taken, before it changes
  anything. A copy of a run that came back with its `fetch.tar` cut short could be restored
  as whole, with part of the fetch state missing: the mail of the mailboxes left out was
  collected and stored a second time. A run's `manifest.json` now holds the SHA-256 of both
  its files; a run taken by 0.5.0 or older is checked by the number of entries it recorded.
- A mailbox under which the collection was killed no longer keeps the others from being
  collected. Every run begins with the mailbox collected longest ago, and one that killed the
  run stayed that one until somebody disabled it. It now goes to the end of the line; the
  slices of the snapshots do the same.
- An IMAP server that answers with crafted flags can no longer keep the collection busy past
  the run's deadline: reading them took time by the square of their length, over an hour for
  the longest answer accepted. A message sent as one long quoted string takes no more memory
  than a few times its size.
- An IMAP server that adds a response nobody asked for to each of its answers can no longer
  make the collection grow until its memory bound ends it: what one command left is dropped
  before the next.
- Deleting a mailbox while a fan-out runs no longer costs the message in hand its subject,
  sender and date, or the domain's other people the message. The run stops at that message
  and the next one, a minute later, takes it again without the deleted mailbox.
- A message whose Message-ID holds a character the database's driver cannot encode is
  recorded with that character replaced. It was skipped, and the command the skip named
  failed as well.
- An administrator who signs in while their new password is being saved stays signed in. They
  were signed out at their first page.
- The password check of a POP3 server that accepts the connection and says nothing ends with
  "timed out after 300 s" on the mailbox, and the program that asked is ended with it. It
  ended with no verdict, and the program went on waiting.
- Ctrl-C on `maildivvy-fetch` run by hand ends mpop too, once it has finished the message in
  hand, and only then the command. mpop went on collecting, with nobody holding the mailbox
  for it.
- Health asks an upstream that could not be read again after an hour, not at every run, so a
  registry that refuses for being asked too often is left alone. `antivirus/upstream release`
  counts its days from the first release this machine is behind: each further release began
  the count again, and the reading stayed at WARN.
- Running the installer again no longer passes over a store copy that failed or never ended:
  the backup's step takes one more run, and fails while the command does. A command that had
  never worked passed on the second run, and the first external mailbox could be enabled.
- An installation that cannot store the break-glass password says why. It said "censored".
- The installer fails every time while the script that files sent mail compiles with a
  warning, which names a wrong setting. It failed once, and the next run passed with the fault
  in place.

### Security

- **A provider password could be left in PostgreSQL's log in clear** when saving it failed
  inside the database: a full disk, a stop of the server. So could what an archive search
  looked for, when it ran out of time. The interface's statements are no longer logged.
  What is there already stays until it is rotated: if saving a password ever gave you an
  error page, search `/var/log/postgresql/` for it, or change it at the provider.
- A message's sender and subject are no longer kept in PostgreSQL's log, nor in the
  journal, when recording it fails. A log names a message by its domain, folder and UID (a
  sent one by its person and file, an imported one by its path) and the error by its code.
  What an older log holds stays until it is rotated.
- The sign-in no longer tells which logins are administrators'. After a hundred failing
  logins from one address, only an administrator's was answered with "too many attempts".
- The interface can no longer read the hash of an archive's password, which no screen
  shows.
- **A new password also stops a mail client that is already signed in for sending.** One
  connected on 465 since before the change could go on sending as that person for as long
  as it kept the connection busy. Its next message is now refused, and it is disconnected
  and has to sign in with the new password. Migration 0018 adds a column to a view; no row
  changes.
- A message whose headers hold bytes that are not UTF-8 is handed to the antivirus exactly
  as it is sent. Such a byte was replaced by a question mark, which could break the
  boundary between a message's parts.
- When the milter cannot reach the database, the mail client is told to try again later
  and nothing more. The refusal used to carry the database driver's own words, with the
  server and the role.

## 0.5.0 - 2026-12-09

### Changed

- rspamd is repinned to 4.3.2 from 4.3.1, by digest, with its tag. Scoring is unchanged
  but for fewer `PDF_SUSPICIOUS` hits on font names with escaped characters and a DKIM
  body-hash fix for bodies ending in spaces; its one new rule (BSNREP) is off by default.
  It fixes a memory-safety defect in its HTTP parser, refuses ambiguous HTTP framing,
  which the delivery filter's request never has, and restarts a worker that stops
  answering its heartbeats.
- lego is repinned to 5.9.0 from 5.7.0, by version and the sha256 of both architectures.
  It changes nothing Maildivvy uses but the default key type, now EC384: the certificate
  program names EC256, the key every installation was issued, so a renewal keeps it.

### Fixed

- A new host or login on a POP3 mailbox no longer delivers the provider's whole mailbox
  again without warning. The fetcher keeps its list of what it collected under the host
  and login, so under a new one the next fetch took every message the provider held (all
  of it for a mailbox kept at the provider) and filed each for every person of the domain
  a second time. Once a POP3 mailbox has been collected, its servers and settings forms now
  ask whether it is the same mailbox at a new server name, which carries the list to the
  new host and login before the next fetch, or one to collect anew. A stuck message can
  also be skipped again after such a change: a skip refused while the fetcher's state held
  the old server's list beside the new one. Migration 0013 adds the request kind.
- An upgrade no longer stops at its health step on a failure the release it installs
  fixes. While an upgrade runs, the fetch, the fan-out pass and the requests wait, so the
  last run of each that health reads is the replaced release's: a pass that had been
  failing on what the new release fixes stopped the installer there, and it had to be
  run a second time. Such a run now reads WARN, is printed and the upgrade goes on; the
  next run, on the new release, is read as before.

## 0.4.2 - 2026-11-24

### Fixed

- A domain's fan-out no longer stops for good when Dovecot cuts its answer short. Dovecot
  2.4.2 can end `doveadm fetch`'s JSON in the middle of a header, exit 0 and log nothing,
  when a character it escapes (a tab ending a Subject, measured) falls on its output
  buffer's edge. Where that falls depends on everything printed before it, so the pass,
  which asks for every message above its cursor, was cut the same way every minute and
  recorded nothing more for that domain, neither imported nor newly collected mail, while
  the other domains went on. A cut answer to a fetch by UID is now fetched again in
  halves until every part reads whole; only one message cut on its own still fails the
  domain, as before. A stuck domain resumes on the first pass after the upgrade.

## 0.4.1 - 2026-11-23

### Fixed

- Health's search check no longer fails on a healthy index when the newest archived
  message is HTML. It searched for a word read from the message as stored, which could
  be one that only its markup or a MIME header holds, and the index rightly holds the
  message's text alone; the installer's health step stopped on that FAIL, so an install
  or upgrade on such a machine could not finish. The word is now read from the message's
  text as the index holds it: its plain and HTML parts decoded, the HTML as text. A
  machine whose upgrade stopped there is upgraded by running this release's installer.
- rspamd is repinned to 4.3.1 from 4.3.0, by digest, with its tag. Upstream's release
  changes scoring: one DKIM signature that cannot be verified no longer hides the
  others, SPF reads a malformed domain as none rather than a DNS failure (a spoofed
  sender then meets the domain's DMARC reject policy), and a link showing the sender's
  own authenticated domain scores as PHISHING_OWN_DOMAIN. It also makes forked workers
  draw their own random numbers, fixes crashes in its Lua network and timer code, and
  parses time intervals strictly; Maildivvy's configuration has none, and no dynamic
  configuration, which moves to a new mechanism in this release.
- lego is repinned to 5.7.0 from 5.6.0, by version and sha256 for each architecture,
  checked against the release's checksums file. Upstream's release adds DNS providers,
  manages ACME server errors and nonce retries better, and spreads the renewal point a
  little around a third of the certificate's lifetime; the commands Maildivvy runs and
  deSEC's credential names are unchanged.

## 0.4.0 - 2026-11-22

### Changed

- The archive's messages are recorded by their file's name, which never changes, and no
  longer by the number Dovecot gives them in a folder. A folder Dovecot numbers again
  (its `dovecot-uidlist` lost or replaced, after a restore of the store for one) is
  repaired by the next fan-out on its own: nothing stops, health's fan-out check reads
  a WARN naming what was matched again, and `maildivvy-pass --renumber` is removed. Top-ups
  and other requests find a message's file without asking Dovecot, and health's ledger
  checks read the archive's directories instead of listing every folder through Dovecot.
- Upgrading: the messages already recorded are given their file's name by the first
  fan-out of each folder after the upgrade, while the folder's numbering still holds. A
  folder Dovecot had already numbered again before the upgrade stops with a line naming
  the way back: back to 0.3.1 as the upgrade prints it, `maildivvy-pass --renumber` there,
  then this upgrade again. The upgrade adds a database migration.

## 0.3.2 - 2026-11-23

### Fixed

- The fix to health's search check and the repins of rspamd (4.3.1) and lego (5.7.0)
  that 0.4.1 carries, for machines on 0.3: a machine whose upgrade to 0.3.1 stopped at
  the installer's health step on that FAIL is upgraded by running 0.3.2's installer,
  and then to 0.4.1.

## 0.3.1 - 2026-11-21

### Fixed

- The IMAP client's unit tests pass on Python 3.14.10, whose `imaplib` reads the
  server's capabilities from its greeting and no longer asks for them with
  `CAPABILITY`. Nothing Maildivvy sends a provider changed: every IMAP test passes with
  both the older and the newer `imaplib`. 0.3.0 was tagged but not released, as its
  tests failed on that Python; everything listed under 0.3.0 below ships in 0.3.1.

## 0.3.0 - 2026-11-21

### Added

- An external mailbox can be collected over IMAP as well as POP3: the add form's
  **Protocol** chooses, and the server's fields are named by it. Over IMAP, Maildivvy
  only reads: it changes nothing at the provider. Every folder is opened read-only, every
  message read without marking it as read, nothing deleted, moved or flagged, so an IMAP
  mailbox always keeps its mail there. Its INBOX is collected from where it stood when the
  mailbox was enabled; disabling it keeps that starting point, so enabling it again
  collects what arrived meanwhile. A new host, login or protocol, or a provider that
  numbers its INBOX afresh, makes the next enabling start from where the INBOX then
  stands. A new IMAP host or login on an enabled mailbox, or a renumbered INBOX, stops its
  collection with the cause `mark` until the mailbox is disabled and enabled again. The
  protocol changes only while the mailbox is disabled.
- A snapshot of every folder of an IMAP mailbox, asked for on its page: a read-only copy
  into the store, under `/srv/maildivvy/store/_snapshots`, for an import of existing mail
  to read later. A new timer, `maildivvy-snapshot.timer`, takes it in slices every ten
  minutes; it pauses before the store reaches health's warn level, which its slices read
  as `vmail` from `/etc/maildivvy/health.conf` when you have one: that file must be
  readable by `vmail` too (`0644` does), or every slice pauses. A message the provider
  refuses to send is asked for again for about an hour once every folder is taken; a
  snapshot that ends without some reads *done, N not copied*, and one that left folders
  out *done, N folders left out*. Health warns for a snapshot failed, paused for longer
  than a day, done without messages the provider refused or folders it left out, or not
  advancing. A backup and an upgrade pause it with collection, waiting up to about an
  hour for a run of slices to end, and the store copy carries it; no dump does. The
  administration guide's new § 6 says how it runs and how to discard one.
- The upgrade applies a new migration, for the protocol, the IMAP mailbox's starting
  point and the snapshot, and starts the new timer at its end.
- `maildivvy-import` files mail kept elsewhere into the machine from a directory of whole
  message files: `incoming` into a domain archive, `sent` into a person's Sent and the
  archive's. Each message is deduplicated by its Message-ID, renamed from
  `/srv/maildivvy/store/_imports` (a new directory the upgrade makes) or copied from
  elsewhere, and given a line in a result file; `--dry-run` writes nothing, `--scan` asks
  ClamAV. People get the history with a top-up, as read mail. A run stops and is run
  again for a backup or an upgrade, the free-space reserve, a deletion or PostgreSQL
  restarting under it, and repeats nothing. The administration guide's new § 7 says how to stage, run and follow it.
- A migration adds the moment a message was imported beside the moment it arrived.

### Changed

- An IMAP mailbox's messages over 50 MiB are no longer downloaded: Maildivvy asks each
  message's size first, skips one over 50 MiB (the antivirus's scan limit and the largest
  message the machine sends), and goes on with the rest. The message stays at the
  provider, where you can read it; the journal names it with its size, and health warns
  and the mailbox's page says so for a week (migration 0011). Before, such a
  message was downloaded whole, and one that could not be filed was downloaded again on
  every run, which could pass a provider's daily download limit.
- A person's login may be typed in capitals: **Add person**, the sign-in page and
  `maildivvy-import sent --login` take `Ivan` as `ivan`, as mail clients already did.
  Before, the form refused a capital and the sign-in page did not find the person.
- Dovecot's indexer may take 1 GB of memory instead of 256 MB: under the old bound it could
  not index an archive of half a million messages, and every search of it failed.
- Dovecot's IMAP process may take 1 GB of memory instead of 256 MB: under the old bound,
  opening a domain archive's INBOX of about 360,000 imported messages ran out of memory
  once new mail had reached it, and every later opening failed the same way.
- The fan-out's run takes no new request from the administration interface's queue after
  two minutes; what is left waits for the next run, a minute later, so a queue of large
  top-ups no longer holds everyone's new mail back for hours.
- A top-up and the connect of a new mailbox link in batches of 10,000 messages, each kept
  as soon as it is done. After two minutes of them the request goes back in the queue, in
  its place, and the next run delivers new mail before it goes on, so one large top-up
  no longer holds everyone's new mail back for its whole length, and its size is no
  longer bounded by the hour a run may take. The journal shows how many messages it has
  linked so far. A top-up that fails says how many were linked before it; asked again, it
  goes on from there.
- The add form's provider port box starts empty, for a POP3 mailbox too: left empty, the
  port is the protocol's own, 995 for POP3 and 993 for IMAP. Changing a saved mailbox's
  protocol does not change its port: set it under **Provider servers**.
- The installation setting `maildivvy_postfix_inet_protocols` is withdrawn: the machine serves
  IPv4 alone, as every other listener already did, and `all` stopped the install at Postfix's
  step. An `install.yml` that still carries the line is refused at the first step, naming it;
  remove the line and run the installer again.
- rspamd no longer sends fuzzy hashes of every message it scores to rspamd.com: the
  image's `rspamd.com` fuzzy rule is off, with the modules that would follow a message's
  links (`url_redirector`), probe its sender's mail server (`mx_check`) or fetch rules
  while running (`rspamd_update`). Each is off by name, and the install reads every one
  back from the running scanner. The public feed added little since its full lists became
  paid; no `FUZZY_*` symbol is scored any more. The installation guide's outbound access
  now names what rspamd still reaches: its lists at `maps.rspamd.com` and the ASN lookup
  at `asn.rspamd.com`.

### Security

- The `postfix` and `www-data` accounts are no longer members of `ssl-cert`, the group that
  can read the certificate's private key. Postfix and nginx read the key as root before
  they drop privileges, so the membership gave every mail and web worker process read
  access to the key for nothing. The upgrade takes both accounts out of the group and
  restarts the two daemons; the key keeps its mode, `0640 root:ssl-cert`.
- The certificate is served from `/etc/maildivvy/tls/<name>.crt`, no longer from
  `/etc/ssl/certs/`, where every `update-ca-certificates` run (any `ca-certificates`
  upgrade) gave a self-signed certificate a hash link and so made it a trusted root of the
  machine's default trust store. The upgrade moves the certificate unchanged and removes
  the old file and its link; the key stays in `/etc/ssl/private/`. Copy the certificate
  for the outside probe's `--cafile` from the new path.
- The backup's unit and health's store reader may open unix sockets only: neither opens
  a network socket of its own.
- An authenticated login can no longer deliver into a mailbox on the machine itself: a
  message to `root@[127.0.0.1]`, or to any user at one of the machine's own addresses,
  was delivered by Postfix's local transport to `/var/mail` on the system disk, past the
  per-sender check that refuses everything else. Postfix's local and virtual transports
  are now refused like its default one, so such a recipient is refused at RCPT. The two
  mailbox limits that only let those transports start are removed on upgrade. Root's own
  mail, cron's output included, was already refused and still is.
- A provider password could be written to the system journal. Adding an external mailbox
  whose address or POP3 login held a C1 control character (U+0080 to U+009F) passed the
  form, failed the database's check, and the interface logged PostgreSQL's error, whose
  detail quoted the whole row, password included; the page was an error page. The form
  now refuses those characters beside the field, the password is written by a statement
  of its own once the row is saved, and the interface logs a database error by its code
  and constraint alone, never its text. A form a database check still refuses says
  "Not saved" with a sentence instead of an error page. If such an address was ever
  typed, the password may be in the `maildivvy-admin` unit's journal: change it at the
  provider.

### Fixed

- lego is repinned to 5.6.0 from 5.4.1, by version and sha256 for each architecture,
  checked against the release's checksums file. Upstream's 5.5.0 and 5.6.0 add DNS
  providers and fix several (among them punycode domains on renewal, and a log flag
  that a configuration file overrode); the commands Maildivvy runs are unchanged.
- rspamd is repinned to 4.3.0 from 4.2.3, by digest, with its tag. Upstream's release
  changes scoring: SPF is evaluated in the order of its terms, DKIM refuses signatures
  with duplicated tags, `l=0` or keys under 1024 bits, URL mismatches score apart from
  phishing, mail without a Date header no longer matches the past-date rules, and new
  symbols report truncated or unreadable archives and documents. It also fixes a
  header without a colon or an empty Deliver-To aborting a worker, and an empty MIME
  part stopping the scan of the parts after it. Its notes rename none of the settings
  Maildivvy writes; a message's score may differ slightly from 4.2.3's.
- A fault of the delivery filter itself, such as a size in `clamd.conf` it cannot read or
  a delivery agent that is not installed, no longer counts against the message in hand,
  which after an hour was skipped in every mailbox. The filter now tries a message of its
  own: when that fails too, collection holds as for a store that cannot take mail, the
  mail waits at the provider, and health's `store hold` is FAIL with the fault in its line.
- IMAP collection: a login refused with `BAD`, `[ALERT]` or any code other than
  `[AUTHENTICATIONFAILED]` or `[EXPIRED]` is recorded as the provider's error, not as a
  refused password, and a `BAD`'s words, which may repeat the password, are not kept. A
  NUL in a provider's answer no longer stops collection of every mailbox after it. A date
  or a folder delimiter Maildivvy cannot read no longer stops a mailbox on every run. A
  provider that numbers its INBOX lower without a new UIDVALIDITY stops collection with
  the cause `mark` instead of collecting nothing, silently.
- An IMAP mailbox held because the store cannot take mail no longer downloads its next
  message on every run: the provider is asked again once the store could take it. A
  frozen IMAP mailbox is tried once an hour instead of every run.
- A pause of collection, fan-out and the snapshots holds whoever starts their timers. A
  reboot inside a backup's, a restore's or a failed upgrade's pause, a re-run of the
  installer during the nightly store copy, or a start by hand no longer runs a fetch, a
  pass or a slice: the units refuse to start while the pause is recorded, and the
  installer's re-run leaves the timers to the backup or restore that holds them. Health
  reads a timer running under a recorded pause as WARN, and a backup's pause left with no
  backup running names itself. An installer whose SSH session drops outside `tmux` no
  longer leaves collection paused for good when it had applied no migration.
- A backup run now records the release and the schema that took it, and a restore
  refuses a run whose schema is not the installed programs' unless the same release took
  it, saying which release to install first. Runs from before this release record
  neither and are restored with a warning. The printed way back from a failed upgrade
  now also stops a timer the older release does not have.
- A request under which PostgreSQL restarted, or its connection was ended, no longer
  leaves the names it had made in people's mailboxes with no delivery row, nor stays
  `running` until the next run: the names are taken back and the reason is written on a
  second connection. When the connection is lost inside a commit, no name is taken back
  until the request's row has been read for whether that commit is there.
- Deleting a mailbox, a person or a domain while somebody is logged in no longer leaves
  directories behind. A mail client logged in without a folder open carried on after the
  deletion, and its next command made the mailbox's maildir and both its index
  directories again, owned by no row; the next mailbox made for that person in that
  domain would have inherited them. A deletion now deletes its rows and commits, which
  stops anybody logging in again; then it ends every session of those logins, waits for
  them to go, and only then removes the directories. If that last step fails, the request
  fails saying the rows are deleted and what is left, and every later run of the pass
  removes what is left and ends the request done. Deleting a domain no longer removes any
  file before all its rows are deleted. Health's `store` subsystem has a new check,
  `directories`, that warns of every mailbox or domain directory no row holds.
- An archive folder whose index was lost no longer has its messages read by their old
  numbers. Dovecot numbers such a folder's messages again: with both index directories
  gone, from 1 and closing any gap left by a message removed by hand, so a number could
  name another message's file and a release, a deliver-one or a top-up linked the wrong
  message; with only the uidlist directory (`ctl/`) gone, above the old numbers, and the
  pass then read the whole folder as new mail and gave everybody every message again. The
  pass now keeps each folder's UIDVALIDITY and checks it, and that the last number it
  read is still there, before it reads the folder; a folder that fails either links
  nothing, its domain's pass fails naming it, and health's `store/fan-out` names it.
  `maildivvy-pass --only <domain> --folder <folder> --renumber`, run as the mail owner,
  gives the folder's ledger rows their new numbers and lets the pass carry on. The
  administration guide's store copy now says to leave the index out whole or copy it whole,
  and what to run after a restore onto a machine rebuilt from nothing. The upgrade applies
  one database migration, `schema/0007_the_archives_uidvalidity_beside_the_cursor.sql`.
- A store that cannot take mail no longer costs each external mailbox a message. A full
  or read-only store, a folder the mail owner may not write, or Dovecot not answering
  made the delivery fail, and the fetch counted that against the message in hand: after
  an hour it skipped it, recorded as collected but never stored, and the provider deleted
  it after the deletion window. When a delivery fails, the delivery filter now asks
  whether the store could take any message at all; if not, it exits 73, the message
  stays at the provider, and collection holds with the cause `store` until a delivery
  succeeds. The fetch screen says so, and health's `store` subsystem reads FAIL (its new
  check `store hold`) while any mailbox is held. A delivery agent that does not answer
  within its bound no longer stops the filter with a traceback. The upgrade applies one
  database migration, `schema/0006_a_store_that_cannot_take_mail_is_a_fetch_cause.sql`.
- An installation or upgrade stopped between writing Dovecot's, Postfix's, rspamd's or
  nginx's configuration and restarting the daemon left it on its old configuration, and
  every later run proved the files and restarted nothing. Each of the four is now
  restarted whenever its configuration is newer than its last start (for Postfix, its last
  reload), so the next run finishes what the stopped one left. nginx is restarted rather
  than reloaded when its site changes. Dovecot's configuration is checked in a copy before
  it replaces the live files, and the interface's check that nothing listens on port 80 now
  reads every address, IPv6 included.
- The sidebar's count of withheld messages no longer reads the whole message ledger on
  every page of the administration interface, which grew slower with every message kept:
  an index answers it. A password change is now stamped at the moment
  it is written, not when its transaction began. The upgrade applies one database
  migration, `schema/0004_withheld_count_and_password_stamp.sql`.
- Every administration interface session is signed out once by this upgrade: the session
  cookie and the forms' token are now signed under keys of their own, so a token a page
  carries is never a valid cookie. Sign in again after upgrading.
- Opening a link to the interface from another site no longer signs the browser out.
  The browser withholds the session cookie on such a link and the sign-in page answers,
  as before, but it no longer deletes a cookie the request did not carry.
- Stopping the interface lets the requests it is answering finish, then removes its
  socket. It used to cut them off: systemd stops a service with SIGTERM, and only an
  interrupt from the keyboard ended the server cleanly.
- A sign-in made while a password change was being saved could open a session with the
  old password that the change did not end. The sign-in now waits for the change and
  reads the new password.
- Every time the interface prints is in UTC, with the date and the zone said, such as
  `2026-09-30 14:58 UTC`. Some places printed the database's own spelling, with seconds
  and an offset, and some only an hour of an unsaid day.
- The interface's content security policy now forbids every script, frame and loaded
  resource besides its own inlined stylesheet, where it used to forbid framing alone.
- The interface no longer waits without end on `openssl` while checking or making a
  password: after five seconds the sign-in is refused or the save fails.
- Setting or changing a provider certificate pin now clears the stored provider password,
  as changing a host always has, so the password is never presented to a certificate
  someone else pinned. Type the password again after saving a new pin; removing a pin
  keeps it. A provider that replaces a pinned certificate now costs the password as well
  as the new pin. The database clears it, as it does on a host change, so it holds for
  every writer and for two saves at once; the upgrade applies one database migration,
  `schema/0005_a_new_pin_clears_the_password_for_every_writer.sql`.
- A provider certificate pin no longer lets one external mailbox's password go to a
  certificate another mailbox pinned. Postfix applies a pin to the SMTP server, not the
  mailbox, so a pin set on one mailbox used to be accepted for every mailbox sending
  through the same host and port. A pin now holds there only while every one of those
  mailboxes names the same fingerprint; while they differ, or some name none, mail to that
  server waits in the queue and no password is sent. If several of your mailboxes share a
  pinned SMTP server, give each of them the same pin. The upgrade applies one database
  migration, `schema/0003_a_shared_smtp_pin_needs_every_sender.sql`.
- An external mailbox whose SMTP pin differs from another sending mailbox's at the same
  host and port, or that has none where the other has one, now says so beside its SMTP
  pin field and on the list, naming the other mailboxes. Before, nothing on screen said
  that mail to that server had stopped, until health reported the queue's age.
- A password is at most 256 bytes: 256 plain letters and digits, 128 Cyrillic letters.
  A longer one used to be accepted and hashed from its first 256 bytes only, so the
  interface signed in with it while every mail client was refused. The interface, the
  sign-in and the installer's `breakglass_password` now refuse it. An account whose
  password was set longer than that before this release no longer signs in anywhere:
  set its password again. A longer `breakglass_password` stops the installer until it
  is shortened.
- The journal writes a login as itself where the row carries one: a transfer's recipient,
  a new mailbox's login, and a POP3 or SMTP login before and after. A login such as
  `ivan_petrov_01`, which mixes lower case, digits and an underscore, used to be written
  as `<withheld>` like a password. Rows written before this release keep `<withheld>`.
- An upgrade started while the daily backup ran joined that backup, whose end started
  collection and fan-out again: the migrations and the installation steps then ran with
  fetches and passes going. The installer now waits for a running backup to finish,
  pauses collection itself and takes a backup of its own, and stops before any change
  if collection is running again after it. A backup run while an upgrade's pause is
  recorded starts nothing.
- After a restore that may have committed and left collection stopped, the next daily
  backup dumped the database the restore may not have reached as the newest run and
  started collection again. It now refuses, as does its unit's resume, and names the
  restore to run again; the restore, completed, lets it run.
- A fetch is read from mpop's own lines only. A traced fetch's message text, or the delivery
  filter's complaint about a message, that contained mpop's words "no messages" or "returned exit
  status" could make a fetch that retrieved mail read as having found none, or a
  refused message read as the antivirus hold.
- A transfer makes its renamed directories durable before it records the new holder, so
  a power loss right after it cannot leave the mailbox's files with the old holder while
  the database names the new one.

## 0.2.1 - 2026-10-22

Checked in full after its release, on 2026-11-14: the installation on both disk layouts,
a stranger's installation by the guide and the upgrade from the first version, which its
release had not run, all passed.

### Fixed

- rspamd is repinned to 4.2.3, by digest, with its tag. Upstream's release fixes crashes
  and leaks and changes how HTML, URLs and ARC seals are read, so a message can score
  differently than under 4.2.2. With the DNS blocklists turned on, a blocklist rule now
  scores once per matched value.

## 0.2.0 - 2026-10-20

### Added

- An external mailbox may have an SMTP login of its own. Left empty, the relay logs in
  with the POP3 login, or with the address when the POP3 login is empty or holds a colon
  (a `recent:` login).
- An external mailbox may keep its mail at the provider: nothing is deleted there,
  whatever the deletion window.
- A provider certificate that cannot be verified can be pinned by its SHA-256
  fingerprint, for the POP3 server and the SMTP server each on its own. A pinned server
  is trusted by that certificate alone. An SMTP pin holds for every external mailbox
  sending through the same host and port.
- `maildivvy_postfix_message_size_limit`, a Postfix role default that
  `/etc/maildivvy/install.yml` may set: the largest message submission accepts.

### Changed

- ⚠️ The relay logs in with an external mailbox's POP3 login where one is set, no longer
  always with the address. A provider that accepts only the address for SMTP stops
  relaying such a mailbox's mail until its SMTP login is set to the address.
- Submission accepts a message up to 50 MiB (52428800 bytes), as much as the antivirus
  scans. It was Postfix's default of 10240000 bytes.
- The upgrade applies one database migration, `schema/0002_provider_login_keep_and_pins.sql`.
  It upgrades a 0.1 release; a machine from before 0.1.0 is upgraded with a 0.1 release
  first, and the installer refuses this one there until it is.

## 0.1.3 - 2026-10-11

### Fixed

- rspamd is repinned to 4.2.2, by digest, with its tag. Upstream's release fixes
  memory-safety bugs and changes some rules (cryptocurrency addresses, hidden text in
  HTML tables, obfuscated links), so a message can score differently than under 4.2.1.

## 0.1.2 - 2026-10-02

### Changed

- The administration interface takes its designed look: every screen, the sign-in page
  and not-found now use one design system, with one blue, a word beside every colour and
  red only for a worded state, a danger zone or a refusal. No route, form field, status
  or act changes. What reads differently: an external mailbox's Enable and Disable
  buttons are a state switch whose word is the state (*enabled*, *disabled*), still
  named Enable or Disable for a screen reader; the Health screen is one box per
  subsystem, without the table's column words; a deletion page states "Messages removed:
  0" as a sentence; the delete and remove pages carry the way back as crumbs; the
  administrator mark is a lock icon beside its word; a deletion page's Cancel link
  carries a back arrow; and what the sign-in page says is a coloured notice.
- Health's colours follow the design: PASS is green, WARN amber, FAIL red and UNKNOWN
  grey, each always with its word. The top bar's health badge stays solid red whenever
  the report fails or is missing; everywhere else a FAIL, and the Health screen's
  no-report notice, is a soft red with its word rather than a solid one.
- The administration guide's upgrade section now says the whole of an upgrade in order:
  read the release's notes, get and verify the release, run its installer, and check the
  machine afterwards.

### Fixed

- The installation no longer stops when a newer rspamd is released than the one the
  version pins. Health's `spam/repin` FAIL is printed with the warnings at the health
  step and the run goes on; every other FAIL still stops it. Health on the installed
  machine still reads FAIL for it, which says to repin. Before, every installation
  failed at the health step from the hour upstream released a newer patch.
- rspamd is repinned to 4.2.1, by digest, with its tag.
- The ClamAV step's read of the community signatures accepts a database freshclam has
  updated incrementally (`main.cld` in place of `main.cvd`), and no longer counts
  freshclam's own `.sign` files as community signatures. Before, a re-run could stop
  there once the main database had been updated that way.

## 0.1.1 - 2026-09-30

### Added

- The administration interface shows health's report: a Health screen lists every
  subsystem and check with the report's time and age, and the overview lists every FAIL
  subsystem and a report that is stale or cannot be read. The screen only reads the
  report file; a stale or missing report is shown as such, never as fine. Every
  signed-in page's top bar shows health's whole state and the report's age, and each
  state has a colour of its own beside its word.

### Changed

- `/etc/maildivvy/health.conf`, when you have one, must now also be readable by
  `maildivvy-admin` (it holds no secret; `0644` does), or the interface shows the report
  as unjudged. If you made one, run `sudo chmod 0644 /etc/maildivvy/health.conf`.

### Fixed

- The installer's screen now ends step 19 with `PUBLISHED: NOW PROVE IT FROM OUTSIDE.`,
  as the installation guide says. Before, that text was only in the log.
- The outside probe no longer reports INVALID when your public address's 443 belongs
  to another service, such as a router forwarding it to another machine. Publication
  then stayed UNKNOWN for good. Now the probe fails 443 only when it answers as this
  machine: with its certificate, or with Maildivvy's sign-in page behind another
  certificate or none. Any other answer passes as another service, as long as 993 and
  465 proved the machine in the same run. Run the new probe from `tools/outside-probe/`
  and record its result (administration guide, the outside probe).
- The first certificate issuance no longer waits up to an hour, or fails, because a
  public resolver was asked before the DNS provider had published the challenge record.
  lego now waits for the record at the zone's own nameservers only (lego's
  `--dns.propagation.disable-rns`). The installation guide says what to do if an
  issuance still fails: wait up to an hour, then run the installer again.
- The installation guide runs `sudo apt-get update` before `sudo apt install minisign`.
  On a fresh machine the package was not found without it.

## 0.1.0 - 2026-09-28

### Added

- The first public release: collection from provider mailboxes, scanning, fan-out to the
  people of each domain, sending through the provider, the administration interface,
  health and backup, installed by nineteen proved steps on one Ubuntu 26.04 machine.
- Public documentation: installation and administration guides, and the architecture.
