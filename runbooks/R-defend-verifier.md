# R-defend-verifier — the verifier raised an alarm about its own acts

These codes come from the verifier itself: it pages on `wardensec-pager` and writes the event to its echo group
`/wardensec/ledger-defend`. Each names the action by its id. The undo ledger in the state bucket is the record of what
happened; nothing here asks you to trust a page's text over it.

Read first, always: `warden verify --defend`. It checks the chain, prints every action with its signatures checked and
its life (applied, read back, confirmed, undone), and names the first place it breaks.

## `DEFEND_DEVIATION`

CloudTrail shows a call under the action's single-use key that its plan did not contain. The verifier put the action back at
once and paused.

1. Read the action in `warden verify --defend` and the CloudTrail events under the key the finding names.
2. Treat the extra write as someone else's: put it back with your own tooling, then read who can change the verifier
   ([`R-defend-path`](R-defend-path.md)) before you resume Defend with a signed record.

## `DEFEND_REVERT_STUCK`

An undo can stall for an hour after expiry or for minutes after a failed plan step. One case needs immediate review.
If the network or metadata still differs after 30 seconds of checks, Defend stops the undo and keeps the instance in Standby.
Restore the recorded instance settings before signing a new undo or returning the instance to service manually.

The mail tells you what happened.

- **The undo failed.** The verifier stopped trying; the remaining inverse is yours.
- **The undo is late.** The verifier could not start it, or could not check that it is safe to run, and is still trying. If
  the check is what fails, it stops after ten more minutes and a second mail says the undo failed.
- **An interface is left.** The host is gone, but a network interface it had is still in the isolation group, or could not
  be read. The verifier does not change it, because it may have a new owner. Delete it, or give it the groups it needs and
  remove its `wardensec:isolated` tag; the verifier then closes the item by itself.

1. `warden defend undo --print` prints the exact inverse for the action ([`defend-undo`](defend-undo.md)). Run it with your own session.
2. Find out why the verifier could not: a failing call in its log group, a target it cannot read, a throttled trail.

## `DEFEND_HOLD_UNDONE`

A live containment was undone. The mail says whether the verifier put it back:

- **UNDONE.** Someone outside the identities Defend never fights undid it, and the verifier put it back.
- **ALERT.** Part of it is not back, and it needs you. For an isolated host: an interface was attached after the isolation, the
  security group that isolates it was opened or replaced, or a step was undone that the verifier may not write again. The
  verifier changes only what an approver signed. It puts each item back three times, then stops writing to it and pages for
  each part it finds undone after that.
- **ALERT, not checked.** The verifier could not read the hold for ten minutes. Find what it cannot read in its log group: a
  throttled call or a denied one. It pages again only after a full read succeeds and a new stretch begins.

1. Read CloudTrail for the target around the time in the finding: who undid it, and from where.
2. If it was a colleague who meant it, end the action with a signed undo instead of fighting it. If nobody did, treat it as
   the attacker the containment was for.
3. For an attached interface, detach it or give it only the `wardensec-isolation` group. For an opened group, remove every
   rule from it. Every host isolated in that VPC sits in it, so check them all.

## `DEFEND_FENCE_MISMATCH`

A session cutoff policy Defend wrote read back, or showed in CloudTrail, as something other than the document it rendered. The
verifier deleted it and paused Defend.

1. Read the policy's versions and the CloudTrail events that wrote it.
2. A difference nobody can account for is a write under Defend's name: check who can change the verifier
   ([`R-defend-path`](R-defend-path.md)) before you resume.

## `DEFEND_POLICY_TAMPERED`

In an account held by re-assertion, the default version of a policy a live action holds with (Wardensec-Defend-DenyAll,
Wardensec-Defend-DenyAllBoundary or Wardensec-Defend-Perimeter) is not the document the member-defend template renders.
The action may not contain its principal. The verifier pages once and stops re-asserting that item; it never writes a
policy version.

1. Read the policy's versions and the CloudTrail events that created or set them, and who made them.
2. Set the template's version as the default again, or update the member-defend stack, under the deploy role, then
   delete the foreign version. Until then, treat the contained principal as free.

## `DEFEND_LEDGER_BROKEN`

A ledger Defend depends on does not hold: the verifier could not fold the ledger (degraded, or no first signature),
or the undo ledger's chain and its echo disagree. It refuses every new act. Renewals still run, so nothing in force
ends early.

1. Run `warden authority verify` and `warden verify --defend`, and fix what the first one to fail names
   ([`defend-ledger`](defend-ledger.md) walks the undo ledger's case).

## `DEFEND_ANCHOR_ROLLBACK`

The ledger the verifier reads now is older than the one its last act recorded. Someone may be serving it an
old copy to bring back an approver who was removed.

1. Run `warden authority verify` and compare its head with the anchor in the newest Defend entry
   ([`defend-ledger`](defend-ledger.md)).
2. Look for a restored or replaced state bucket object in CloudTrail before anything else.

## `DEFEND_REVERT_HELD`

An action's time ran out, and someone else changed the target since Defend acted, in a way putting it back would overwrite.
The verifier writes nothing over a change it did not make.

1. Look at the target and its CloudTrail events since the action. Decide whether the change stays.
2. To put Defend's part back anyway, sign "revert anyway" on the action page: it is a fresh critical action.

## `DEFEND_PAUSED`

Defend is paused, by an approver, after a deviation, or after tamper. It takes no new act until an approver resumes it.

1. The pause says who paused it. A pause after a deviation or tamper: read that code's section first.
2. When you are satisfied, open [Settings, Defend](/settings#s-defend) and sign **Resume**. After the verifier's own pause
   it takes effect at once with two approvers, and with one approver after the wait the page names (4 hours by default).
3. If the page says a new wrong write was found, that finding voided the Resume you signed. Read it, then sign Resume
   again.

While Defend is paused:

- An approved action that has made no change yet makes none. If the pause outlasts its ten-minute start window it ends
  unchanged, and a mail says to sign it again. If its first call went out and no answer came back, the verifier checks
  whether that call changed anything, does not send it again while the pause stands, and undoes it when the window ends.
- An action that has already changed something finishes its remaining steps, and every undo still runs. A block already
  in force is put back when someone else removes it, until it expires or its order is cancelled.
- No standing order judges an event, whoever paused Defend. An event an order watches for is recorded as discarded, and
  a `DEFEND_PAUSED` page says how many. After you resume, read what those orders watch for the time of the pause: no
  order acts on it later, even if AWS delivers it again.

## A Defend upgrade that has not finished

When upgrading from v0.1.0 to v0.1.1 with live holds, finish the Defend stack update promptly. After you sign the
adoption, the v0.1.0 verifier stops confirming, renewing and undoing holds. A hold can stay in place past its expiry
until the new verifier runs.

From v0.1.1 onward, the running verifier confirms, renews and undoes live holds between adoption and the end of the
upgrade. It starts nothing new.

- A hold someone else undoes in that time is put back only when the upgrade finishes. The verifier pages once for each
  one. Finish the upgrade, or contain the target yourself.
- Standing orders judge nothing in that time, and their queue keeps an event for one hour. An event older than that is
  lost and never fires its order. The verifier pages once when 45 minutes have passed with an order in force.

1. Finish the upgrade: run the command the upgrade session printed.
2. Read what the standing orders watch since the release was adopted, and contain by hand what they would have.

## `defend.fence.outside`

A log line, not a page: someone other than the fence writer attached or detached a Warden fence policy on a target Defend
fences. Defend does not pause for it, because anyone with that permission could then pause Defend.

1. Read the target's `AttachRolePolicy`, `AttachUserPolicy`, `DetachRolePolicy` and `DetachUserPolicy` events in CloudTrail
   and find who made them.

## `DEFEND_CONFIRM_FAILED`

Three confirmations of an action carried the wrong words, so the held part of the action was voided.

1. Ask the approver who signed whether they confirmed. If not, someone else holds their mail or their passkey.

## `DEFEND_ORDER_HELD`

A standing order matched an event and held it for an approver instead of acting, for the reason the held page names.

1. Open the held firing on `/defend` and read the event it names.
2. Act on it with a signed action if it is what the order is for; otherwise let it go.

## `NIGHT_WATCH_FIRED`

Night watch acted on a firing, or held it for an approver. The page said how many keys, users, roles or console passwords
were frozen or held, the minute they were made, and why their maker looked unusual. It names no identity.

1. Open the Defend page: the firing's acts are there, each with Undo now, and the plan to contain the principal that
   made them waits for a signature.
2. If it was a job you expected, undo the freeze and add its principal to the order's automation list with a signed
   order. If not, sign the plan for the principal that made them.
3. At the window's end the morning report lists every action of the night; Undo all drafts one critical undo per action
   still in force, which with one approver waits 30 minutes before it runs.

## `DEFEND_VERIFIER_DRIFT`

The verifier's or the signer's function runs code that is not the adopted release's. Defend's write path is someone
else's until it is put back.

1. Pause Defend with a signed record.
2. Compare each function's `CodeSha256` with what `warden --root-sha256=<root-sha256> verify --to <release> <bundle>` prints for the release, and redeploy the release.
3. Check who can change those functions (`DEFEND_PATH_CHANGED`) before you resume.

## `DEFEND_LEDGER_TAMPERED`

A Defend record under `defend/` or `console/defend/` was deleted or overwritten, so Defend paused: it takes no new action
until approvers resume it. Reverts still run on schedule.

1. Read the state bucket's versions under `defend/` around the pause, and who wrote them.
2. When you know who it was and the bucket policy is as released, resume with a signed record.

## `DEFEND_UNDONE`

Someone outside Warden undid a live Defend act's effect, and the action ended there.

1. Read the CloudTrail events on the action's target around the finding's time.
2. A colleague: ask them to end acts with a signed undo instead. Nobody you know: treat it as the attacker and action
   again with a signed action.

## `DEFEND_PROPOSAL_FALSE`

The scanner proposed a standing order firing that CloudTrail's own copy of the event does not bear out. Nothing was done.

1. Treat the scanner as untrusted until you know why: compare its image with the release.

## `DEFEND_FIRING_CONTRADICTED`

CloudTrail's own record of a standing order's trigger does not match the copy the order fired on.

1. Open the order's firings on `/defend`, and undo the actions of that firing if they were not wanted.
2. Find out who can write the order queues: only EventBridge should.

<!-- hosting:eks -->
## `DEFEND_K8S_GUARD_DRIFT`

Defend's Kubernetes guard is missing or changed, or the RBAC it relies on was widened. Defend does nothing new in that
cluster and checks its live actions every scheduled check.

1. Re-apply the release's chart and compare the guard's objects with it.
<!-- /hosting:eks -->


## `DEFEND_CAP_HIT`

A cap held a standing order's firing (the night's budget, a target already held by another act, the live-item limit) or
refused a manual act (the hour's or day's act count, the blast cap).

1. Open `/defend`: the held firing or the refused act says which. Act on what still matters with a signed action.

<!-- hosting:eks -->
## `DEFEND_TARGET_GONE_EARLY`

A pod Defend held was deleted before its act ended. The action ends as moot.

1. Find out who deleted it: a pod an attacker can recreate is not contained by deleting it.
<!-- /hosting:eks -->


## `DEFEND_TRAIL_THROTTLED`

The verifier's CloudTrail lookups are throttled, so confirmations and the slow path wait. The fast path is unaffected.

1. Find who spends the account's `LookupEvents` quota; confirmations catch up once it frees.

## `DEFEND_TRAIL_BACKLOG`

Defend's trail queue holds more than a scheduled check takes, and events past their age bound were dropped with a ledger line.

1. Read the queue's age and the verifier's errors; a verifier that is failing does not drain it.

## `DEFEND_UNLICENSED`

Defend is on, but the licence in force no longer covers it: new acts and firings are refused, live actions may be renewed
for 72 hours, and reverts run on schedule. The watch itself never stops.

1. Install a licence that covers Defend, or turn Defend off with a signed record.
