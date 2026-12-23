# R-defend-audit — what Defend did does not match what it recorded, or the verifier went quiet

The scanner audits Defend every run from three reads: the undo ledger in the state bucket (`defend/ledger/`, checked as
a chain), the verifier's echo group `/wardensec/ledger-defend` (its healthy scheduled scans), and CloudTrail for the sessions of
Defend's roles. Control C10 holds the ledger and the trail to each other; control C11 holds the verifier to its scheduled scans and
its acts to their expiries. A read that was refused is a coverage gap, never a pass.

Read first, always: `warden verify --defend`. It checks the chain, prints every action with its signatures checked, and
names the first place it breaks.

## `DEFEND_UNLEDGERED_WRITE`

A Defend role's session wrote to the environment under an access key no ledger entry holds. The verifier records every call's
single-use credential before it makes the call, so a write under any other key was never the verifier's.

1. The finding's subject is the access key id. Read CloudTrail for every event under it: what was written, and where.
2. Treat it as someone acting with Defend's role. Check the role's trust (`R-defend-selfcheck`, `DEFEND_DRIFT`) and who
   can change the verifier ([`R-defend-path`](R-defend-path.md)). Put back what was written with your own tooling.

## `DEFEND_UNCONFIRMED`

The ledger says a call succeeded more than an hour ago, and the trail read that covers it shows no write under its key.
CloudTrail can lag; a write that never happened means the ledger and the environment disagree.

1. `warden verify --defend` and find the action by the key id in the finding.
2. Look at the target yourself: is it contained as the ledger says? If not, the containment did not happen; if it is,
   read why the trail did not show it (a trail that stopped is its own finding).

## `DEFEND_IDENTITY_SPOOFED`

An event wore Defend's source identity (`wd-defend-*`) under a session whose issuer is not one of Defend's roles. Anyone
whose role trust allows `sts:SetSourceIdentity` can wear that string; Warden recognizes its own sessions by issuer.

1. The subject is the event id. Read the event: the issuer named in it is the role that wore the identity.
2. Narrow that role's trust so it cannot set source identity, and find who assumed it.

## `DEFEND_VERIFIER_SILENT`

Defend is on and the verifier has written no healthy scan in the last ten minutes. A scheduled scan is healthy only after the
verifier read its ledger head, assumed a Defend role in observe mode and wrote its hourly probe, so silence means it
cannot act, whatever its own logs say.

1. The Lambda `wardensec-defend` in the hub: its last invocations, errors and throttles, and its EventBridge schedule.
2. The echo group `/wardensec/ledger-defend`: the newest `tick` line names the checks that failed.
3. Until it scheduled scans again, nothing is reverted on time: watch the live actions (`DEFEND_REVERT_OVERDUE`) yourself.

## `DEFEND_REVERT_OVERDUE`

A live action is more than ten minutes past its expiry and still in force. Every action is time-boxed; this one was not put
back.

1. `warden defend undo --print` for the action named in the finding prints the exact commands that put it back.
2. Run them with your own session, then see why the verifier did not (`DEFEND_VERIFIER_SILENT` usually stands beside
   this one).

## `DEFEND_VERDICT_SPLIT`

The scanner judged an accepted act's request again, from the copy the undo ledger holds, with the verifier's own checks
and the approver set the ledger gave at the entry's anchor, and it does not accept what the verifier accepted.
The finding's `why` says which part: the action hash is not the request's (`binding`), the request names another instance
or hub (`schema`), the action was decided before (`replay`), a signature does not verify under a key the approvers held
(`signature`), or the entry claims an incident suggested its target, which this build never does (`suggestion`).

1. Treat the verifier as replaced or lying until shown otherwise. Run `warden verify --defend` and find the action by
   the id in the finding's subject: it prints the signatures checked against the approvers at the anchor.
2. Look at the action's targets yourself and put back anything still in force with `warden defend undo --print`.
3. Compare the verifier's code with the release (`DEFEND_DRIFT`, [`R-defend-path`](R-defend-path.md)) before you let
   it act again: pause Defend with a signed record if you cannot.

## `DEFEND_WITNESS_CAPPED`

Night watch's second trigger, LR-04's mint fan-out, is re-proved from the verifier's own copies of each successful
assume (`AssumeRole`, `AssumeRoleWithWebIdentity`, `AssumeRoleWithSAML`) and mint (`CreateUser`, `CreateRole`,
`CreateAccessKey`, `CreateLoginProfile`), kept under `defend/intake/bodies/`. Those copies passed their cap: one
minute's object passed 8 MiB, or a trigger's hour of look-back held more than 20,000 of them. The verifier raises this
itself, from the intake (a page naming the minute's index object) or from a night watch decision; the scanner never
does. While it stands, night watch cannot prove a fan-out and holds every such trigger: nothing is frozen on its word.

1. The Lambda `wardensec-defend-intake` in the hub: the `defend.intake.finished` lines with `bodies_capped` above
   zero, and the record the page names, give the minutes that were capped.
2. Read CloudTrail for those minutes and group the successful assume and mint calls by caller. A flood of real
   assumes from one principal is a way to blind night watch, so treat an unknown caller as the incident.
3. Until Defend's fan-out witness proves triggers again, watch new users, roles and access keys yourself.

## `PLAN_ATTACKER_CHURN`

A signed response plan's step ran over something that changed after the attack began: a change an actor in the case
made, or one nobody can attribute yet (a policy granting `iam:PassRole` on the deploy role, an instance attached to an
Auto Scaling group, an identity the attacker made with a name like Warden's, or one it deleted and made again under
the same name). Defend decides protection only from what you signed and a step's class from the facts when the attack
began, so the step was done as you signed. The verifier raises this itself at apply; the scanner never does. The page
names the plan, the step, each change, who made it, when, and its CloudTrail event id.

1. Open the case and its plan in the console: the step reads "This changed after the attack began; it was done as you
   signed" with what changed.
2. Look up each event id in CloudTrail. A change the case's actors made is part of the incident: remove it (the planted
   policy, the Auto Scaling attachment, the recreated identity) once the case is contained.
3. A change marked "by someone not yet known" may be a colleague's: confirm who made it before you undo it.
