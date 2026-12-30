# R-defend-selfcheck — Defend's own resources did not prove out this run

On every full scan the scanner proves what it can of Defend with read-only calls: IAM's authorization details, EC2's
instances and network interfaces, the organization path of every member account in hold mode `organisation`, and the
trust policy of each Defend role. The management account is left out of the organization path reads, even when its
hold mode is `organisation`. Nothing here is undone by Warden: each code names something in your environment that a
person decides about. A read that was refused is a coverage gap on the board, never a pass. The hourly log run does
not repeat these reads across your accounts.

<!-- hosting:eks -->
On EKS a full scan also reads the access entries of every cluster in the scan's plan. It reads Kubernetes objects only in
the cluster Warden runs in. Objects in your other clusters are recorded as not read.
<!-- /hosting:eks -->

The finding's subject is the resource's recorded identifier or a fixed
word. Names are never shown: whoever created the object chose its name.

## Defend deployment refused

For a first deployment, `warden defend on` shows the two passkey approvals. After the network approval, Defend stays off. Run `warden defend on` again to review the AWS-assigned values and sign the activation. If you leave the preparation unfinished, run `warden defend on` to finish or `warden uninstall` to remove Warden and the prepared resources. Once the approval expires, that approval cannot activate Defend.

Open [Install](/install#health) for the refusal and the time the install service read the deployment.
Watch can continue during a refusal.

- `GATE_PARAM_NOT_READ` with a control-plane subnet or route-table limit: ask your AWS administrator to use
  Warden's own network or a cluster within the limit in the refusal. Then run `warden defend on`.
- If CloudFormation rolled back the first create, read its earliest failed resource event. Resolve that cause
  before reinstalling. Use `warden uninstall` for signed removal before you reinstall. Signed records stay locked for ten years. See [what stays after removal](R-new-generation.md).

## `DEFEND_RESIDUE`

Defend is off in the ledger, yet something of Defend exists: a `Wardensec-Defend-*` role or policy, an instance or interface tagged `wardensec:isolated`, or a principal tagged `wardensec-held` or `wardensec-key-held`.

<!-- hosting:eks -->
On EKS it can also be an access entry for a Defend role, the `wardensec-defend` ClusterRole, or a workload or node carrying a Defend marker.
<!-- /hosting:eks -->


1. Read the finding's `kind` and subject, then look at that object with your own read-only session.
2. A Defend stack left after `defend.disable`: delete the stack with the deploy role. A containment tag left behind: an
   act was not put back. Run `warden verify --defend` and `warden defend undo --print` for the action that wrote
   it, and apply the printed undo yourself.
3. Nobody can say where it came from: treat it as someone preparing to wear Defend's name, and keep it as found while
   you read CloudTrail for its creator.

## `DEFEND_DEPLOYING`

Defend is signed on and the stacks that build it are still being created: a role `wardensec-member-defend` creates
(`Wardensec-Defend-Act`, or `Wardensec-Defend-K8s` where a Defend cluster is) is not there yet, or the verifier has not
written its first healthy report. The facts count the roles still waiting (`roles_waiting`) and say whether the verifier
is (`verifier_waiting`). While this code is open those absences are not raised as `DEFEND_DRIFT` or
`DEFEND_VERIFIER_SILENT`; a role that is there and trusts more than the verifier, and every other check, still raise as
always.

It holds for at most two hours from the moment Defend's deployment began, as AWS recorded it: a `defend.enable` taking
effect, or for genesis's choice the time IAM created the hub's `Wardensec-Defend-Verifier` role (the first role A17's
stack creates after the readback); before that role exists, the hub's own `Wardensec-Hub-ReadOnly` role dates the
install. A verifier that has written a healthy report since that moment and then stopped is `DEFEND_VERIFIER_SILENT` at
once, never held. The hourly change check reads the roles and the verifier again and clears the code once they stand.
Past the two hours an absent role is `DEFEND_DRIFT` at the next change check, and a silent verifier is
`DEFEND_VERIFIER_SILENT` again.

The bound comes from those dates and from absence, not from the stacks' states (the run cannot read
`DescribeStacks`): inside two hours of a `defend.enable`, including one on an install whose stacks already stand, a
Defend role someone deletes reads as this code (notice) rather than `DEFEND_DRIFT` (pager) until the window ends, and
deleting and re-creating `Wardensec-Defend-Verifier` restarts it. Both changes are CloudTrail events your own trail
holds.

1. `warden --root-sha256=<root-sha256> setup plan --to <release>`: A17, A17b and A17c should read done. A step still waiting is the deployment; finish it.
2. Nothing waiting and the code still open: read the `wardensec-defend` and `wardensec-member-defend` stacks' events
   with your own read-only session, and the verifier's log group for its reports.

## `DEFEND_DRIFT`

A Defend role trusts something other than the verifier (`trust:Wardensec-Defend-Act` or `trust:Wardensec-Defend-K8s`),
or a fingerprinted Defend resource differs from the adopted release. Only the verifier may assume Defend's roles.

1. `aws iam get-role --role-name <the role>` in the account named, and compare its trust policy with the release's
   template (`wardensec-member-defend.yaml`).
2. CloudTrail `UpdateAssumeRolePolicy` on that role names who changed it.
3. Put the template back with the deploy role (update the stack). A change nobody owns is an intruder holding a way into
   Defend's write path: follow [`R-defend-path`](R-defend-path.md) as well.

## `DEFEND_GUARD_ABSENT`

An account in hold mode `organisation` does not carry both of Defend's guard policies (Defend-Hold and the STS resource
control policy) on its path from the account to the root. The verifier refuses every action there (`guard_absent`).

1. `aws organizations list-parents --child-id <account>` up to the root, and `list-policies-for-target` at each level.
2. Attach the policies the hold field names, through the organization hand-off (A15), not by hand.

## `PROTECTION_SQUATTED`

Something whose name, tag or label begins with `wardensec` is not in the signed protected set. Defend does not act on
it, and neither should you on its word: a squatter wants to be mistaken for Warden.

1. Look the subject up by its id. Warden's own principals carry the fixed names of the release's templates.
2. If it is yours and should be protected, sign a `defend.settings` that adds its id. Otherwise remove it.

<!-- hosting:eks -->
## `DEFEND_BREAKGLASS_UNSIGNED`

An EKS access entry maps a principal to a Kubernetes username or group beginning with `wardensec`, and that principal is
neither the cluster account's `Wardensec-Defend-K8s` role nor a break-glass identity the approvers signed. The
entries the install service's stack writes for itself in the cluster's account (`Wardensec-Gate-Kube` as `wardensec-gate`,
`Wardensec-Gate-Retire-Kube` as `wardensec-retire`, `Wardensec-Installer` as `wardensec-installer`, each with its own
group) are Warden's and are not raised when principal, username and groups all match the template. This check does
not read an entry's access policies: a cluster-wide policy added to one of those entries is not raised here, so read
them in step 1 (`aws eks list-associated-access-policies`); the template gives `AmazonEKSClusterAdminPolicy` only to
`Wardensec-Gate-Kube`, and only while the install bootstraps. The install service stack's break-glass entries (group
`wardensec-breakglass`, from the install's `BreakglassPrincipals`) pass only when the same ARN is signed in
`defend.settings` `breakglass`; an install-time break-glass you keep must be signed there too.

1. `aws eks list-access-entries --cluster-name <cluster>` and `describe-access-entry` for each, in the cluster's account.
2. A break-glass identity you meant to add: sign it in `defend.settings`. Anything else: delete the access entry.
<!-- /hosting:eks -->


## `GATE_SNS_SUBSCRIPTION_DECLINED`

Amazon SNS rejected the install service's request to subscribe an address to the Defend confirmation or Pager topic. Check the SNS topic policy and the install service's subscription permissions in the installation account and Region. After correcting the cause, sign a fresh plan. For an active installation, turn Defend off and back on in Settings and sign the replacement plan on the retained stacks. Gate keeps the declined approval stopped.

## `DEFEND_CONFIRM_UNSUBSCRIBED`

Defend is on, and the topic that carries a second reading's four words (`wardensec-defend-confirm`) holds no confirmed
email subscription, so every dry run and every action that waits for those words waits for a mail that never comes.
The facts count the subscriptions still waiting for their confirmation (`pending`). With one waiting, AWS has mailed
the approver's confirmation address a subscription confirmation: paste its unopened link into
`warden alerts confirm` with your own AWS session, then sign the action again. The first
approver gets a second such mail for the pager topic (Defend's results and Warden's alarms): confirm it the same
way; the command says which topic each link confirmed. With none, the install service could not prove any approver's
confirmation address: its newest run's refusals name the channel. In Settings › Alerts add the address and make it
the approver's confirmation address. The code clears at the next check once a subscription is confirmed.

## IAM creator history

T1 and T2 filter for a caller Warden has not seen do it before the past 24 hours. The IAM creation record reaches
back 30 days. A caller whose first recorded creation was less than a day ago can have a brand-new, unused credential
deactivated or quarantined until an approver releases it. A caller with an observed creation older than a day waits
for a person, including a caller that was taken over and used to make a credential more than a day earlier.
An earlier creation missing from AWS event history can also leave a caller unseen. A user renamed or moved to
another IAM path can appear under a different caller identity.

When a CloudFormation stack makes a user, role, administrator grant or console sign-in for a caller Warden has not
seen do it before, the standing order holds it for a person. The fresh-key order (T1) still acts on access keys a
stack makes. If a new stack role creates access keys, add that role to the order's exclusions first.

The creator-history alarm and the console report generation health. Firing mail records the generation number
and its hash.

Creator-history sizing uses a virtual clock with a minute between wakes and 50 ms per CloudTrail or S3 operation.
At 100 accounts, including busy days, builds took 41.22 to 50.11 minutes and averaged 158.4 PUTs and locked object
versions per account per day, with a maximum of 180. At US East S3 Standard rates, the simulated monthly request
cost was about $0.028 per account, before storage, compute, retries and live firings.

A history slice has 16 seconds and a limit of 12 pages, up to 600 events of one creation kind per account per
day under the assumed timings. Throttles or slower responses can reduce what fits. The publisher role can still
write a false generation if it is compromised. The bucket enforces create-only writes for slices and generations,
and a conditional update for pointers. Current hash slices remain available for later generations to reuse.


Standing orders share 60 activations an hour by default, with six slots reserved for caller orders. Each
fresh-key and fresh-identity order allows up to 30 activations an hour, 10 targets per activation and 30 live
targets. One activation can cover several targets. Across all standing orders, at most 40 targets can be held
at once in one account by default. Defend records matches beyond a limit and holds them for a person.

At these defaults, Defend contained all 25 required unused targets in each of four simulated runs per shape
and acted on no harmless targets. From creation to verified denial, the simulated range and median were
71–271 seconds and 172.5 seconds for shape A, and 71–283 seconds and 188.5 seconds for shape B.

In a separate simulated burst of 50 new keys and 50 new users in one account, all unused, the 40-target
account limit filled. Defend contained 40 targets and held the other 60 for a person.
