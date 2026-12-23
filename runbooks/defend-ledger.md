# defend-ledger — the Defend undo ledger does not verify

The undo ledger is the verifier's hash chain of everything Defend decided and did, under `defend/ledger/` in the state
bucket: one write-once entry per step, each holding the hash of the one before. The Watchdog and the run's anchor keep
copies of its head. When the chain does not hold, the verifier stops: no new act, no firing, until a person looks.

The codes that send you here:

| Code | What it claims |
|---|---|
| `DEFEND_LEDGER_BROKEN` (critical) | an entry's hash, its link or its sequence does not hold, or the head names a place the chain does not reach. The ledger the verifier reads may be the broken one instead: the code is the same |
| `DEFEND_LEDGER_TAMPERED` (critical) | a Defend object has a delete marker or a second version. Object Lock and the bucket policy refuse both; one exists anyway |
| `DEFEND_ANCHOR_ROLLBACK` (critical) | the ledger's head no longer extends the head the verifier recorded with its last act |

## Read first (read-only, always)

1. `warden verify --defend`. It names the first sequence number where the chain breaks, or says the ledger was
   tampered with, and prints every action up to there with its signatures checked again against the approvers at that
   entry's signed-record anchor. A signature that does not verify is named by act and position.
2. `warden authority verify`, for the ledger's own state. A Defend act is checked against the approvers
   that ledger gave at the time, so a broken ledger leaves Defend's signatures uncheckable.
3. The bucket's versions of the named key, with your own read: `aws s3api list-object-versions --bucket <state bucket>
   --prefix wardensec/<install id>/defend/ledger/`. Who wrote the extra version is in CloudTrail's data events.

## Decide

- A **second version or a delete marker** is a write the bucket should have refused. Treat the hub account as
  compromised: [`SELF-revoke`](SELF-revoke.md) for the order of taking Warden back, and keep everything as found.
  Nothing on this page deletes or rewrites a ledger object, and nothing should.
- A **break inside the chain** with no extra version is a verifier fault or a write from outside its role. Keep the
  objects; the verifier stays stopped, which is the safe state. Acts already in force still end on their boxes only
  if the verifier runs: if it cannot, undo them by hand with [`defend-undo`](defend-undo.md), checking each line
  against live state, because a ledger that does not verify is not a record to trust for priors.
- A **signature that does not verify** against the approvers at its anchor means an action was accepted that the approvers
  of the time did not sign as recorded. Freeze the approver's passkey it names ([`R-freeze`](R-freeze.md)), then undo
  the action.

## Do

Report what `verify --defend` printed, as text, to every approver. Restarting Defend after a break is a signed
`defend.resume` by the approvers, after the cause is known; there is no command that clears the alarm.
