# R-lost-key — an approver lost a passkey, or every passkey

An approver is a person whose passkey signs Warden's decisions. A lost passkey is not an outage: Warden keeps
watching whatever happens to the keys, and a lost key signs nothing until somebody holding it uses it. What is at
stake is the next decision, and whether a key you cannot find is in somebody else's hands.

Open the console's **Approvers** page first. It shows every approver, each passkey with its state and key class, and the
doors open to you now; the **Recover** page shows the same doors with their waits. Both read the ledger and write
nothing. From a terminal, `warden authority show` prints the same roster when run as `wardensec-auditor` in the hub account.

## Decide

Find your row. The first column is the recover page's own words.

| Situation | Path | Wait |
|---|---|---|
| Lost one passkey, and you hold a spare | sign `credential.revoke` of the lost passkey with the spare, on the Approvers page | none: revoking your own key is restraint |
| A copy of your passkey is in a thief's hands, and you hold a spare | the same `credential.revoke`, now. Whoever revokes first keeps the approver, so do it before anything else | none |
| You cannot find a passkey and do not know yet whether it is lost or taken | freeze it first, decide later: [`R-freeze`](R-freeze.md) | none |
| You lost every passkey, and other approvers remain | the others sign `keeper.remove` for you with reason `lost_keys`; then they invite you again, you accept with a new passkey, and they confirm you | Depends on how many approvers remain (see below) |
| Every approver passkey is lost | the account administrator [removes Warden and reinstalls it](R-new-generation.md) | removal and reinstall. Signed records stay locked for ten years. See [what stays after removal](R-new-generation.md). |

<!-- console:PASSKEY_RECOVERY -->
Use a spare passkey to revoke the lost one. If another approver still has a passkey, they can arrange removal and invite you again. If every approver passkey is lost, follow [the reinstallation procedure](R-new-generation.md). Open the runbook in your installed console to read the recorded recovery wait.
<!-- /console:PASSKEY_RECOVERY -->

If a recovery claim appears on the ledger, check it against [the recovery event procedure](R-regenesis.md).

## Removing an approver who lost every key

`keeper.remove` is a root change. The approver being removed is left out of both the count and the quorum, so the
remaining approvers sign it: with three approvers, the other two; with two, the remaining one alone, who then waits the
solo lock. A removal that leaves a single approver waits 24 hours, and for 7 days afterwards the kinds that would have
wanted two approvers are unavailable. That is deliberate: a quiet takeover of a two-approver environment looks exactly like this,
and the wait is the time in which the removed approver can notice and act.

When the removed approver comes back, they are invited, accept with a new passkey and are confirmed. A confirm that
brings the environment back from one approver to two waits 1 hour.

## Then

- Enrol a spare. The Approvers page offers it to every approver holding a single live passkey. A synced passkey in a
  password manager is a spare as good as any; a hardware key is a stronger option, never a requirement.
- A passkey you revoked can never be enrolled again, by you or anybody: its credential id is kept by the ledger.
- If a revoke you did not sign shows on the Ledger page, somebody else holds one of your keys. Freeze what is left
  ([`R-freeze`](R-freeze.md)) and treat the laptop or the password manager that held it as compromised.
