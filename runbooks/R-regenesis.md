# R-regenesis — a recovery claim on the ledger

The recovery commitment flow is unavailable in this release. If every approver passkey is lost,
[ask the account administrator to remove Warden and reinstall it](R-new-generation.md). The authority ledger
stays locked for ten years. See [what stays after removal](R-new-generation.md).

The kernel judges recovery claims that appear on the ledger. Its minimum lock for a claim is 7 days. Treat a claim you did not expect as a security incident.

## The codes

| Code | What it claims |
|---|---|
| `AUTHORITY_RECOVERY_PENDING` (critical) | start-over claim verified and is waiting out its lock |
| `AUTHORITY_RECOVERY_REFUSED` (critical) | a claim was refused: wrong code, a code already used, a broken ceremony |
| `AUTHORITY_RECOVERY_VETOED` (critical) | an approver vetoed a claim; its code is burned |
| `AUTHORITY_RECOVERED` (high) | a claim took effect: a new epoch, every earlier key revoked |

## Read first

The Ledger page names the claim's position, its new approver's display name (fenced, as text a stranger chose) and when
it would take effect. `warden authority show` prints the same from your own read, and
`warden authority export --out <file>` keeps every object version as evidence before anything else happens.

A claim needs the recovery code, whose commitment the chain signed (`recovery.set`, or at the first signature) and the hub role's
`wardensec:recovery-commitment` tag carries. Read the tag with `aws iam list-role-tags --role-name
Wardensec-Hub-ReadOnly`, and CloudTrail's `TagRole` events on that role for who set it.

## Decide

- **An approver still holds a live passkey.** Any live approver may sign a `veto` of the claim, frozen or not. It is
  restraint, it floats, and it can never be countermanded. Open the claim on the Ledger page and sign the veto.
- **Nobody holds a key, and the claim is yours.** It takes effect after its lock (7 to 30 days, as signed), at the
  first clean fold after that. A stray, an extra version or a delete marker written inside the window voids it
  ([`R-authority-stray`](R-authority-stray.md)): a recovery during which somebody tampered with the ledger starts
  again.
- **Nobody holds a key and there is no valid claim.** Preserve the ledger and ask the account administrator to
  [remove Warden and reinstall it](R-new-generation.md). Signed records stay locked for ten years. See [what stays after removal](R-new-generation.md).

After a veto, `AUTHORITY_RECOVERY_VETOED` stays until the account owner clears the hub's recovery-commitment tag.

## When a claim takes effect

Epoch n + 1 begins with the claim as its root. Every earlier passkey is revoked, every earlier approver removed, the new
approver confirmed, quorums back at their floors, every waiting record void and every freeze ended. Defend is paused,
and resuming it waits a 1-hour solo lock. With `carry: "policy"` the allowlists, settings and live quiet decisions
(each to its own expiry) survive; with `"none"` everything starts from the defaults.
