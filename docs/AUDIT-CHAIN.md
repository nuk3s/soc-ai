# Audit chain breaks

Every audit record carries a `seq`, the `hash` of the previous record, and the record's own
`hash` over the record content. That is the tamper evidence. An edit to the record of a
decision makes the recomputation fail. Verify the chain by hand at any time:

```bash
soc-ai audit verify              # the newest 7 days
soc-ai audit verify --days 30    # the newest 30 days
soc-ai audit verify --all        # the whole index
```

The plain command verifies the records of the newest 7 days. A window verifies the links
inside the window. It does not verify the link to the record before the window. Use `--all`
to verify the whole index. A large index takes minutes.

Exit code 0 means the chain is intact. Exit code 1 means a break: a record was altered,
deleted or reordered. Exit code 2 means the check could not run, because the index was
unreachable or half-read. Never read exit code 2 as either verdict. Exit code 3 means
duplicate positions only. Two writers appended at the same time, and no record was altered.

The same check also runs on a schedule. The scheduled check runs daily over the last 7
days by default. `AUDIT_VERIFY_SCHEDULE_ENABLED`, `AUDIT_VERIFY_SCHEDULE_INTERVAL_HOURS` and
`AUDIT_VERIFY_DAYS` control the schedule. A break reaches the operator in 3 ways: an audit
record, the notification webhook and a standing entry on the bell in the console. The
webhook fires only if a webhook is configured.

## Grid outage after a start

After a start, soc-ai reads the head of the chain before it writes the first record. A grid
that does not answer that read gets a second read after a short pause. If the second read
fails too, soc-ai does not write the record. It does not start a new chain at position 0,
because a new chain has no link to the records before it.

The audit trail is fail closed. During the outage, soc-ai stops each acknowledge,
escalate-to-case and add-comment. The result of the action says that soc-ai could not write
the audit record and that nothing changed in Security Onion. The Audit trail row on the
Status page states that soc-ai cannot write the audit trail. soc-ai keeps the record of a
read in its store and logs a warning. See [Records that wait](#records-that-wait).

The outage ends with no step by the operator. The next write reads the head again. When the
grid answers, the record links to the newest record before the outage. A 404 answer means
that no audit index exists yet. Only that answer starts the chain at position 0.

An ES identity with no read privilege on the audit index gets the same stop on each action. The
row `audit chain head` of `soc-ai doctor` sends the same read. The row is FAIL when the read
privilege is missing, and its hint names the grant script.

## Records that wait

When the grid does not take the audit record of a read, a triage, an account action or a
result, the record waits in the store of soc-ai. The Audit trail row on the Status page states
the number of records that wait. With `AUDIT_FAIL_CLOSED=false`, the record of an acknowledge,
an escalation or a comment waits too.

soc-ai looks for waiting records each 30 seconds. It writes them in the order of the actions,
and it stops at the first record that the grid does not take. A late record has these marks:

- `timestamp` is the time of the late write.
- `payload.late` is `true`.
- `payload.first_tried_at` is the time of the action.
- `payload.outbox_id` is the id of the waiting record.

A write with no answer can be in the index. Before a late write, soc-ai reads the position of the
first write and compares the hash. So the index holds the record one time.

An action that fail-closed stops leaves no waiting record, because the action did not run. When
the write of its intent got no answer, the intent can be in the index. soc-ai then adds a result
with `ok: false` and `sent: false` after it.

A delete and a decision have no intent record. Examples are `hunt_deleted`,
`investigation_deleted`, `campaign_closed` and `rule_decision_made`. soc-ai writes the one record
before the action. When that write gets no answer, soc-ai stops the action, and the record can
be in the index. No second record then says that the action did not run. Compare such a record
with the state in the console.

soc-ai loses a record in these cases, and the Audit trail row counts it:

- 20,000 records wait already.
- The store does not take the record. One cause is another write that holds the SQLite store for
  more than 5 seconds.
- The grid refuses the record itself with a 400 or a 413 answer. The shard limit is no such refusal.

A waiting record is not in the chain yet. A person with write access to the store can change it
before soc-ai writes it, and the chain check does not show that change.

The waiting records are in the backup of the store. After a restart or a restore, soc-ai searches
the index for each waiting record before it writes the record. A record that is in the index does
not go again. When the search fails, the record waits. The command line and the MCP server keep no waiting records.

A stop of soc-ai during a write to Security Onion can still leave an intent with no result.

## Types of break

"The chain is broken" covers several different facts. Each fact calls for a different
response. The verdict names which one:

| Type | Meaning |
| --- | --- |
| `duplicate_seq` | Two or more records claim the same position. |
| `missing_seq` | A position in the run is absent. Someone deleted a record, or the record never landed. |
| `orphan_head` | The oldest record found does not start a chain. Everything before that record is gone. |
| `relinked` | A record points at a predecessor that is not the previous record. |
| `content_altered` | A record no longer matches the record's own hash. Someone changed the content of the record. |

`content_altered` means that someone edited a decision record. Each of the other types
can have an innocent cause. `duplicate_seq` usually does.

## Scale of a break

Every channel reports the first position that failed and the scale of the break. The
scale has these parts:

- the count of sequence numbers that more than one record claims
- the count of extra records at each of those positions
- the largest count of writers at one position
- the count of records that no longer match the hash stored on each record
- the timestamps of the oldest and the newest records involved

One collision and an afternoon of forks are different situations. The newest affected
timestamp shows whether the damage is historical. If that timestamp
predates the fix, nothing has forked since.

## Concurrency fork or alteration

Two writers that append at the same moment leave two records at one position. Each record
is internally sound, because every field still hashes to the hash stored on the record.
An edit fails that test. The verdict reports the difference:

- *"N records claim sequence S. Each record still matches its own hash, so the records were
  not altered. The cause is two writers that continued the chain from the same point"*. This
  verdict reports concurrency.
- *"N records claim sequence S. M of them no longer match their own hash, so the content was
  altered after it was written"*. This verdict reports that something rewrote a record.

To inspect the records by hand, list the duplicated positions in the index:

```
POST /soc-ai-audit-*/_search
{"size": 0,
 "query": {"bool": {"filter": [{"exists": {"field": "seq"}},
                               {"range": {"timestamp": {"gte": "now-7d"}}}]}},
 "aggs": {"dups": {"terms": {"field": "seq", "size": 200, "min_doc_count": 2}}}}
```

Then fetch the records at one of those positions. Compare the `timestamp`, `session_id`
and `prev_hash` of those records. A shared `prev_hash` and two different sessions
seconds apart is the fork. One record rewritten in place is an alteration.

## The 2026-09 fork

A deployment that runs soc-ai from before the fix can carry duplicated positions. The
cause is a defect in the allocation of the chain head. The head lived in memory behind a
per-process lock, so a second writer could continue the chain from the same point. The
second writer was one of these:

- the logger of the nightly quality alarm
- a `soc-ai` command that cron ran beside the server
- a write whose acknowledgement never arrived

Each record involved is sound, and two writers claimed the position. soc-ai now claims the
sequence from Elasticsearch, so this fork cannot happen again. The records already
written stay unchanged.

One check confirms this break. Every copy of every duplicated position still matches the
hash stored on that copy. On the first deployment with this break, the check held for
all 41 duplicated positions. Some positions carried 3 or 4 records. No record showed an alteration.

### Response to a past fork

**Recommended: change nothing in the index. Let the damage age out of the daily check.**

The scheduled verification reads a window. The window is 7 days by default. After the fix
is deployed, no writer can create a new duplicate. The damaged stretch then ages out of the
window, and the daily check goes green automatically. soc-ai edits nothing and suppresses
nothing. Until the stretch ages out, every run reports the break.

That report is the true state, and soc-ai does not suppress that report. A standing break
states that nobody can trust the record. A suppressed check would read as a
resolved break.

The full-index scan reports the historical break forever. That is correct, because the
trail carries damage. The verdict names the type of damage and the epoch that
holds the damage. The verdict also reports whether anything *after* the damage verified.
"Historical damage, current epoch sound" and "the current epoch is broken" then read
differently.

Before the damage ages out of the window, record a fingerprint of the damage. Keep the
fingerprint outside the audit index. The fingerprint holds the duplicated positions. For
each position the fingerprint holds the `timestamp`, the `session_id` and the `hash` of
every copy. With that written fingerprint, the operator can show later that a new
duplicate is new.

**Rejected: an acknowledgement that stops the verification from reporting the break.** An
acknowledgement store is a switch that turns a tamper alarm off. The audit subsystem must
not have such a switch. A loosely keyed acknowledgement would
also cover damage that has not happened yet. The windowed schedule reaches the same
practical outcome, and that schedule needs no switch.

### Dismissal of the bell entry

The bell entry is separate from the reporting, and the bell entry can be dismissed. The
old entry used the moment of detection as the key. Every run created a new entry, so
nobody could clear the entry. The result was a danger notification every morning until
the damage aged out.

A dismissal covers one finding. The identity of a finding has three parts:

- the types of break present
- the timestamp of the newest record involved in any of those types
- the count of records that no longer match the hash stored on each record

A dismissed historical fork stays dismissed
while the fork is unchanged. Anything that breaks afterwards moves the newest timestamp. An
edited record adds a type that was not there. A second edited record moves the count.

Each of those changes is a different identity, and a new identity arrives undismissed.
The duplicate counts are not part of the identity. A rolling window drops old records daily, so an
identity that held the counts would re-raise the entry every morning.

A finding that includes an altered record offers no dismiss control, and "Clear
all" skips that finding. The reporting does not change in either case. The audit record
and the webhook fire on every run while the chain does not verify.

**Rejected: a fresh epoch that puts a boundary after the damage.** The method works. A
new genesis record ends the damaged epoch, and everything after that record verifies.
The method needs a command whose effect is "make the verification stop complaining". That command is
also a switch that turns the tamper alarm off. A restart already starts an epoch if soc-ai
cannot recover the head.
 Nothing else may ask for one.

**Never: delete or edit the duplicate records.** After the removal of one copy, the
recomputation still fails at that position. The removal also destroys the evidence of
what happened. The audit index is append-only by intent. Treat the audit index that way
even if the contents of the index are inconvenient.
