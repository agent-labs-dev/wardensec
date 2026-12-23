# R-freeze — stop a passkey signing, at once

A freeze (`credential.freeze`) stops a passkey from signing anything but restraint, immediately and without a quorum.
Reach for it when a key may be in the wrong hands and you do not yet know: a laptop left in a taxi, a password manager
you think was opened, a ledger line you did not sign.

The codes that send you here, all on the run's report and the console's Ledger page:

| Code | What it claims |
|---|---|
| `KEEPER_KEY_FROZEN` (high) | a passkey is frozen. If you did not freeze it, the signer on the Ledger page did |
| `KEEPER_KEY_CLONED` (critical) | a device-bound passkey's signature counter went backwards: two copies of one key exist. A synced passkey's counter is allowed to fall and is never called cloned |
| `KEEPER_SIGNING_BURST` (high) | one approver signed five unlocked actions inside ten minutes. You, or a script driving an unlocked password manager |
| `KEEPER_KEY_CLASS_CHANGED` (high) | a passkey's recorded class changed between ceremonies |
| `KEEPER_KEY_DISTRUST_PENDING` (medium) | a distrust of a key class or model is waiting out its lock |

## What a freeze is

- **Your own key**: restraint. One touch, no wait, nobody can undo it but time or a revoke.
- **Another approver's key**: a stand-down, because it lowers the environment's defense. Any other approver may countermand it
  within 24 hours ([`R-standdown`](R-standdown.md)); the approver who froze cannot.
- A freeze lapses 72 hours after it was written, unless it is lifted earlier by a countermand. The lapse is read on the
  early clock, so a clock forged forward cannot end it sooner.
- One approver may freeze a given passkey at most once in 7 days, so a poisoned laptop cannot keep another approver frozen.
- The reason is one of `lost`, `stolen` or `suspect`.

A frozen passkey may still sign exactly what takes power away: `credential.revoke` of itself, `revoke` of a quieting
decision, `withdraw`, `license.install` and a `veto` of a recovery claim. It cannot use power, and cannot stand
anything down.

A frozen passkey still counts as an approver. Freezing the other approver of a two-approver environment never turns it into a
one-approver environment with a solo lock; the two-approver kinds wait until the freeze ends.

## Do

1. On the console's **Approvers** page, pick the passkey and **Freeze**, with its reason. Sign with any key you hold.
2. Read the Ledger page for what the key signed since you last trusted it. `withdraw` anything of yours still waiting
   (**Cancel all waiting** on the Approvers page does all of it), and `veto` what another approver did not mean.
3. Within the 72 hours, decide. Found it, and it never left your hands: let the freeze lapse. Not found, or it did
   leave: `credential.revoke`, which is final, then enrol a new passkey ([`R-lost-key`](R-lost-key.md)).

If the console itself is what you distrust and your key can sign a raw challenge outside a browser (a security key
with its command-line tool), the bench signs the same records from your own machine:
`warden authority sign-offline <body>` prints what the key must sign and `warden authority submit <record>`
hands it to the ledger writer. A passkey kept in a password manager signs only on the signing page: with one, have an AWS
administrator put the console back with the adopted release (`warden refresh`) before you sign. See [the security-model page](https://wardensec.ai/docs/security-model).
