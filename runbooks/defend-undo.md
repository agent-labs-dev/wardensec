# defend-undo — an action Warden started is still in force and the verifier will not end it

Every Defend act is small, reversible and ends by itself: at the end of its time box the verifier reads the target,
runs the inverse of each step it took, newest first, and writes `reverted` in the undo ledger. This page is for when
that did not happen.

The codes that send you here, on the verifier's pager mail, the `/defend` page and the run's report:

| Code | What it claims |
|---|---|
| `DEFEND_REVERT_HELD` (high) | someone changed the target after Warden did, so the verifier will not write over it. The action page offers "revert anyway" as a fresh critical action |
| `DEFEND_REVERT_STUCK` (critical) | an item is still in force 60 minutes after its box ended: an inverse failed, the target was unreadable, or the trail was throttled. The mail says whether the verifier is still trying or has stopped; once it has stopped, the remaining undo is a person's |
| the `/defend` tile says **Revert overdue** | an action is more than ten minutes past its end and the verifier has not undone it |
| `DEFEND_VERIFIER_SILENT` (critical) | the verifier stopped checking in. Nothing new is acted on, and nothing in force is undone, until it is back |

## Standalone IAM actions during an upgrade

The install service updates the verifier first and waits for its stack to settle before it replaces the session
cutoff writer in a member account. The verifier checks that writer's qualified aliases before it starts a session
cutoff. While the upgrade runs, an unresolved session cutoff stays in place, and recovery goes on once the writer
confirms it is compatible. The recovery writer checks that the inline policy is gone before the verifier removes the
tag that keeps the action waiting.

After a lost reply, treat the effect as unknown until it is verified. Use the ledger's remaining step and signed
principal ID for the read-only checks below. IAM identity checks and name-based writes are separate requests.

## Read first (read-only, always)

1. `warden verify --defend` from a terminal, using the hub account's auditor role (`wardensec-auditor` by default). It walks the undo
   ledger from its first entry, re-verifies every signature against the approvers at the time, and prints each action with
   what it changed and how far its undo got. Exit 0 only when all of it holds. If it does not verify, stop here and go
   to [`defend-ledger`](defend-ledger.md): an undo printed from a ledger that does not hold is not one to run.
2. The action's page, `/defend/a/<act12>`, for its timeline. The mail's twelve-character act id is the same one.
3. If the verifier is only late (`DEFEND_VERIFIER_SILENT` with no stuck item), let it come back: [`R-missed-run`](R-missed-run.md)
   covers the schedule and the dead-man. A late revert is still a revert.

## Decide

- **Held**, because someone else changed the target: find out who. If the change was yours or expected, sign
  "revert anyway" on the action page; the verifier undoes only Warden's own part. If it was not, treat the target as
  compromised and leave the containment in place until you know.
- **Stuck**, or the verifier is gone for longer than you can wait: print the remaining undo.

## Do

1. `warden defend undo --print <act12>`. It prints the remaining undo as plain AWS commands, newest step first,
   built from the prior state the verifier recorded under the hold. It reads the ledger and nothing else, writes
   nothing, and Warden never runs these lines itself.
2. Before each line, check the target still carries Warden's change: the hold tag `wardensec:isolated` or
   `wardensec-held` with the action id as its value, the DenyAll policy or the DenyAllBoundary. A line whose change is
   already gone has nothing to undo; skip it.
3. Run each line with credentials in the account named above it. A step the printer could not express says so
   (`# not printed: ...`) with the reason: do that step by hand from the action page's "How it is undone".
4. Record the action ID and the commands you ran. Tell the other approvers and attach the independent readback of
   the target's current state. Preserve this evidence with the action's ledger record.

Nothing on this page can make a containment last longer or start a new one. Those take an approver's signature on the
console.
