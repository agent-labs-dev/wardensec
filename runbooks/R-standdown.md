# R-standdown — somebody stood something down, and you were not asked

A stand-down lowers the install's own active defense. It takes one approver and takes effect at once, because stopping
must never wait. The five kinds are:

| Kind | What it stood down |
|---|---|
| `defend.pause` | Defend stops acting |
| `defend.order_end` | a signed standing order ends |
| `veto` of another approver's waiting record | that record will never take effect |
| `credential.freeze` of another approver's passkey | that passkey signs only restraint ([`R-freeze`](R-freeze.md)) |
| `cluster.unenrol` | a cluster's in-cluster reader is unenrolled |

The console's **Ledger** page lists every stand-down with its signer, its time and whether it can still be
countermanded. `KEEPER_SIGNING_BURST` pages when one approver signs five unlocked actions inside ten minutes, stand-downs
included.

## The remedy: a countermand

Any other approver may sign one `countermand` within 24 hours of the stand-down, including an approver confirmed after it.
The approver who stood down may not. A countermand restores what the stand-down ended: Defend resumes, the order is live
again if before its end, a vetoed record's lock restarts (at the later of its original time and one hour after the
countermand), a freeze lifts, and an unenrolled cluster is enrolled again.

It is refused, with one of these words, when:

| Word | Why |
|---|---|
| `not_a_standdown` | the record named is not a stand-down |
| `own_standdown` | you signed the stand-down yourself |
| `cosigned` | a second approver cosigned the stand-down, so two people meant it |
| `already_countermanded` | somebody countermanded it already; each stand-down is countermanded at most once |
| `repeat_not_countermandable` | the same stand-down, signed again after a countermand: restraint wins ties |
| `window_closed` | the 24 hours have passed |

## Defend stand-downs lapse

A `defend.pause` signed by one approver lapses after 60 minutes unless a second approver cosigns it, so one key can stop
future action for exactly one hour and raises a notice. With one approver there is nobody to cosign, so time takes that place:
the pause becomes durable after a 60-minute solo lock, and its author may withdraw it inside that hour. One approver may
sign at most two stand-downs in a row on the same subject in 24 hours. A pause never undoes a step already taken; undo
always works.

## Decide

- **You know who signed and why.** Nothing to do; the ledger keeps the record.
- **You do not, and it hurts the environment now.** Countermand it from the Approvers page, then talk to the signer.
- **It keeps happening.** An approver who repeats a stand-down is answered by freezing their passkey in the same minute:
  a frozen key never signs a stand-down ([`R-freeze`](R-freeze.md)). Freezing another approver is itself a stand-down
  they, or a third approver, may countermand, which is why the 7-day freeze limit exists.
