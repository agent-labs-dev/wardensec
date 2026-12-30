<!-- hosting:eks -->
# R-move-instance — moving Warden: another cluster, another hub account

Two different moves hide behind one sentence. Decide which one you are doing before you touch anything, because one of
them keeps every decision you have ever recorded and the other cannot. Start by looking at what exists:
[Install, Footprint](/install#footprint) lists every resource the install runs, by place, and
[Install, Health](/install#health) says which pieces are working today.

| Move | What survives | What it costs |
|---|---|---|
| **A new home cluster, same hub account** | everything written down: the state bucket, the run chain, every signed decision, the console endpoint | the cluster-derived values re-read by the install service, a new Pod Identity association, and the new NAT address in the hub, member and organization policies |
| **A new hub account** | nothing written down. New bucket, new chain, first run in `BOOTSTRAP` | the above, plus every step from the operator roles down, plus the old bucket billing under COMPLIANCE lock until its last retain-until date passes |

Every step that touches AWS is an AWS administrator's step. Commands are folded under **Expert commands** notes; set once
per shell `R=<home region>`, `ACCT=<hub account>`, `CLUSTER=<the new cluster>`.

## Five facts that decide both moves

Each is enforced in code, so none of them is negotiable at 03:00.

1. **The bucket name is derived from the account.** `state.bucket` must match `^wardensec-state-([0-9]{12})-([a-z2-7]{8})$`,
   which includes the account and the `-<InstallId>` the hub stack adds because the bucket outlives an
   uninstall. The console's edge ARNs must name that same account: "the console endpoint lives in the hub account". A new hub
   account is therefore a new bucket, a new chain, and a first run that reports `BOOTSTRAP` and re-posts every standing
   finding as NEW. That is the expected shape, not a defect.
2. **The namespace is fixed.** The chart deploys into `wardensec`, the config's `namespace` names it, and the pod's downward-API
   namespace is compared with it at boot; a mismatch is exit 65 `NAMESPACE_MISMATCH` before any network call. `instance_id` is the
   install id and is not compared. Keep the chart's namespace and this never comes up.
3. **Exactly one cluster is `mode: resident`.** The cluster register refuses a second at boot, and once discovery has
   answered, a `resident` entry that does not name the cluster the pod is actually running in is exit 65 as well. The
   install service renders that entry, so moving home means the install service re-renders it (step 4 of Move 1). The cluster you
   leave does not drop out of coverage: it reverts to `aws` observation and stays counted, which is the whole point of
   the register. [Settings, Watching](/settings#watching) shows it in the clusters row with its Seen column.
4. **The signing hostname is what every decision is signed for.** Changing it requires launching the console endpoint stack with
   `SigningHostnameChange=discard-every-decision`, and every decision ever recorded stops applying, for good. Neither
   move needs it if you keep the domain. If you cannot keep the domain, read the section "Move 2: a new hub account" below to the
   end before you start: this is the only irreversible thing here.
5. **One instance per account, so there is no overlap window.** The ledger group is one log group per account and the
   dead-man's filter carries no instance dimension, so a second instance posting into the same account keeps the first
   one's alarm green. You cannot run old and new side by side to cut over. Pause, then move, then resume.

---

## Move 1: a new home cluster, same hub account

Nothing about the evidence changes. What changes is every value derived from a cluster or a VPC, and those fail closed in
different places: some at boot, some at the first post, one only under load.

### 1. Survey, read-only

[Install, Footprint](/install#footprint) and [Install, Health](/install#health) show the old home. In the new cluster
nothing named `wardensec` should exist yet.

<details>
<summary>Expert commands: the new cluster and its associations</summary>

```sh
aws eks describe-cluster --name "$CLUSTER" --region "$R" --query 'cluster.{v:version,vpc:resourcesVpcConfig}'
kubectl config current-context
kubectl get ns wardensec        # expect NotFound in the new cluster
aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --region "$R"
```

</details>

### 2. Cluster prerequisites, in the new cluster

The install guide on wardensec.ai lists them whole. Three of its gates fail closed: a CNI that does not enforce
NetworkPolicy, no dedicated node group (`node-group=wardensec` with the `dedicated=wardensec` taint), no Pod Identity
agent, and none of them is something you discover late in a friendly way. The console additionally needs the AWS Load
Balancer Controller, because its target group binding lives in this cluster. [Install, AWS
checks](/install#checks) asks the read-only checks function about the guided steps, among them that the cluster accepts
access entries.

### 3. Pause, then name the new cluster

1. An approver pauses watching: [Settings, Watching](/settings#watching), Schedule, *Pause for…*. A signed pause says who
   and until when, so the dead-man stays truthful while nothing runs (fact 5).
2. An administrator changes the install's `cluster` answer and runs setup again: `warden --root-sha256=<root-sha256> setup answers --to <release> --set
   cluster=<name>`, then `warden --root-sha256=<root-sha256> setup --to <release>`. Setup reads the environment and offers the steps whose stacks name a cluster
   (the hub stack's `ClusterName`, the watched account StackSet's `HubClusterName`, the console endpoint stack's `ClusterName`); each is
   approved with `warden --root-sha256=<root-sha256> setup do --to <release> --step <id> --plan-sha <hash> --yes`, with the plan shown first. Every one of these re-sends the
   parameters the stack already runs; none of them is applied by editing a stack from memory.
3. Delete the old Pod Identity association explicitly rather than trusting the update to do it. Cached credentials live
   up to six hours on a node, which is why this is explicit.

<details>
<summary>Expert commands: the old association</summary>

```sh
aws eks list-pod-identity-associations --cluster-name <old cluster> --namespace wardensec --region "$R"
aws eks delete-pod-identity-association --cluster-name <old cluster> --association-id <id> --region "$R"   # WRITES
```

</details>

### 4. The values the install service re-reads

The install service derives every value that depends on a cluster or a VPC from the stacks' outputs and the endpoints, and
writes none of them from memory. These are the ones a new cluster or a new VPC moves, so they are what to check if a
run fails after the move:

| Value | Why it moves |
|---|---|
| the cluster's Kubernetes minor, its GitOps namespace and service account | a different cluster and a different controller install |
| the control-plane addresses the sink's TokenReview NetworkPolicy pins | stale pins are a 500 on every post |
| the endpoint interface addresses and the S3 prefix-list address | new endpoints, new addresses |
| the proxy's `NO_PROXY` list | derived from the endpoint hosts |
| the hub stack's `VpcId`, `EndpointSubnetIds`, `RouteTableIds`, `EndpointIngressCidr` | stack parameters |
| the console endpoint stack's `ClusterSecurityGroupId`, `EdgeSubnetCidrs`, `EdgeAvailabilityZones`, `InternetGatewayId`, `ControllerRoleArn` | stack parameters |

When any of them is stale, `warden refresh` (an administrator) re-applies the effective state through the install service.

### 5. Update the NAT address

A new VPC almost always means a new egress address. It appears as `NatEgressCidrs` on the hub stack, `NatEgressCidrs` on
the watched account StackSet, and `NatEgressCidrs` on `wardensec-org` (`<NAT_EIP>` in `infra/org/scp-wardensec-guard.json`). Miss
the SCP and every AWS call is denied with no `vpcEndpointId` in the trail; miss a watched account and that account alone goes
`FAILED(AccessDenied)` and reports `COVERAGE_GAP` ([`R-01`](R-01.md)). `<VPCE_IDS>` in the same document moves with the
endpoints.

### 6. Resume and prove it

An approver resumes watching ([Settings, Watching](/settings#watching)). Then ask for one run: **Run a scan now** on
[Runs](/runs). Do not leave the old instance running "just in case": fact 5. Treat the next posted digest, whose footer
carries the image digest and the run's own ledger record, as the proof. Until a run has posted from the new cluster, the
move is applied and unproven.

### 7. Afterwards

The old cluster is still in coverage as an `aws`-observed cluster. Remove its `wardensec-*` namespaces and pointer
Applications by stopping the work first, as [Install, Uninstall](/install#uninstall) orders it for the side you are
leaving; everything in AWS stays, because it is the same account.

---

## Move 2: a new hub account

Everything above, plus a new environment side, and one thing you cannot carry.

**What cannot come with you.** The state bucket's name is the old account's; the chain, the manifests and the
Object-Locked evidence stay where they are and stay billed until the last retain-until date passes. Nothing reads across
the two: there is no import, and there is deliberately no way to continue a chain in a new bucket. The old bucket's
analyst role keeps it readable for as long as you keep the account.

1. **The environment, again, in the new account**: the install guide on wardensec.ai from the operator roles down, which is
   the same walk (`warden --root-sha256=<root-sha256> setup --to <release>`) against the new account: a fresh `ExternalId`, VPC endpoints, `wardensec-hub`,
   `wardensec-hub-global`, the watched account StackSet (every watched account trust names the new `HubAccountId`, so every watched account is
   updated, not just the new one), the SCP and RCP with the new `<STATE_BUCKET>`, `<NAT_EIP>` and `<VPCE_IDS>`, and the
   pager subscription confirmed.
2. **The secrets are per install, in the hub account**: [`SELF-revoke`](SELF-revoke.md), "What Warden holds", lists
   each one and who puts it there. The install service writes the staged alert values again once approvers sign them.
3. **The console endpoint moves with the account**, because the config refuses an edge ARN whose account is not the state
   bucket's. Relaunch `wardensec-address` and `wardensec-edge` in the new account. Keep the domain and the signing
   hostname is unchanged, but the decisions signed under it are anchored in the old bucket's ledger and do not follow, so
   in practice the new instance starts with no decisions either way. If you also change the signing hostname,
   `SigningHostnameChange=discard-every-decision` is the parameter that says so out loud.
4. **Expect a `BOOTSTRAP` first run** with every standing finding as NEW. The exceptions list is empty
   ([Settings, Exceptions](/settings#exceptions)), the known-good lists are empty, and the dead-man is unproven until you
   have proved it ([`R-upkeep`](R-upkeep.md), "The first week").
5. **Then uninstall the old side** in the order [Install, Uninstall](/install#uninstall) gives
   (`warden footprint --uninstall-plan` prints it without doing anything): the organization policies detached
   **before** anything they protect, and the deploy role deleted last. The state bucket will not delete; that is the
   design, and `warden footprint --after-uninstall` says what to expect.

---

## Reinstalling into an account that has run Warden

A reinstall draws a fresh `InstallId` so new bucket names do not collide with earlier ones.
Earlier signed records stay locked for ten years from each write. Check
[what stays after removal](R-new-generation.md) before approving another install.

- The stack retains `StateBucket` and `AuthorityBucket`. Findings keep their chosen retention period and
  the signed records bucket keeps its own deadlines. S3 Object Lock in COMPLIANCE mode prevents
  deletion even by the account root before each deadline. Check all versions and legal holds.
- The stack retains `LedgerLogGroup` for the signed removal plan to delete. Review `LedgerKey` and its
  alias for other uses once the log group is gone. The S3 buckets use separate encryption.
- The base stack retains the keys and aliases. The administrator removes the `SecretsKey` alias and
  schedules key deletion. Check its waiting period in KMS.

Read the account before creating anything. The check below names every
resource the two hub stacks would create and which of those names AWS already has (exit 0 every name is free, 1 at least
one is taken, 3 a name could not be read, which is not a clean bill of health).

<details>
<summary>Expert commands: read the account's names before a reinstall</summary>

```sh
npm run check:names -- --install-id <id> --region "$R" --vpc <vpc>
```

Add `--set <Parameter>=<value>` for each parameter you will launch with that is not the template's default, so a name
behind a condition you are turning off is not counted against you.

</details>

| | What it costs | What you keep |
|---|---|---|
| **A new `InstallId`** | nothing for the survivors: they keep their names and serve out their retention beside the new ones. A fixed name that is still taken (an uninstall that did not finish) must be deleted first | nothing from the old install. The new bucket starts empty, the first run reports `BOOTSTRAP` and re-posts every standing finding as NEW |
| **Delete the leftovers first** | possible for everything except the Object-Locked bucket and a secret inside its recovery window | nothing |
| **Keep the old state bucket** | the same `InstallId` as before, and one import before the rest of the stack exists | the ledger, every run's evidence and the decision chain |

## Keeping the old state bucket

The bucket is the only thing worth carrying across, and it is the only thing that cannot be deleted. Import it into the
new stack rather than letting a second bucket be created beside it.

**`wardensec-hub.yaml` has no existing-bucket parameter, so the import only holds while the new stack's parameters
render the name the old bucket already has.** `StateBucket.BucketName` is `wardensec-state-<account>-<InstallId>`: one
install per environment, and the bucket outlives an uninstall, so its name carries the install's id. The second half of the
import is an update with the full template: if those parameters render a different name from `$OLD_BUCKET`,
CloudFormation treats a changed `AWS::S3::Bucket.BucketName` as a **replacement**. `UpdateReplacePolicy: Retain` then
keeps the old bucket; it does not keep `StateBucket` attached to it, so the stack ends up pointing at a new, empty
bucket while the ledger, every run's evidence and the decision chain sit in the retained one, undeletable until its
Object Lock retention passes. Nothing fails; you find out at the first run, when it reports `BOOTSTRAP` and re-posts
every standing finding as NEW.

So there is exactly one shape this works in: **the parameters must render `$OLD_BUCKET`**.

| The surviving bucket | The new hub's parameters | |
|---|---|---|
| `wardensec-state-<account>-<install id>` | the **same** `InstallId` that built it | a reinstall over its own retained bucket. Signed records stay locked for ten years. See [what stays after removal](R-new-generation.md). |

Carrying an old bucket into an install with a *different* `InstallId` is not supported: a reinstall that draws a new id
creates its own bucket beside the old one, and you read the old ledger where it is. Signed records stay locked
for ten years. See [what stays after removal](R-new-generation.md).

1. Decide the `InstallId` the new hub will use (the one in `$OLD_BUCKET`'s name, to keep it), and check what the
   surviving bucket is.
2. Create the stack as an **import** rather than a create, with a template that carries the bucket alone, then add
   everything around it with the full template and setup's parameters.
3. Confirm the stack still holds **that** bucket, not a new one beside it: the stack's `StateBucketName` output
   must equal $OLD_BUCKET, and the lock survived the import (an imported bucket keeps its own configuration rather
   than the template's `StateRetentionDays`). An output that is **not** `$OLD_BUCKET` means the update replaced the bucket: the
   parameters rendered a different name, the old bucket was retained rather than kept attached, and the new one is
   empty. Nothing is lost, since the old bucket and its ledger are still there, but the stack points at the wrong one;
   re-run the update with the parameters that render `$OLD_BUCKET`.
4. Run setup again so the install service renders `state.bucket` and the ledger group from the stack's outputs. The scanner
   verifies versioning and Object Lock at boot and fails the run loudly if either is missing, so a wrong answer here is
   loud rather than silent.

<details>
<summary>Expert commands: the import, the update and the confirmation</summary>

The import template holds `StateBucket` alone (the same logical id the full template uses), with `BucketName` set to
`$OLD_BUCKET` and **`DeletionPolicy: Retain`**, which CloudFormation requires on every resource in an import.

```sh
aws s3api head-bucket --bucket $OLD_BUCKET --query BucketRegion --output text
aws s3api get-object-lock-configuration --bucket $OLD_BUCKET
aws cloudformation create-change-set --stack-name wardensec-hub --change-set-name wardensec-hub-import \
  --change-set-type IMPORT \
  --template-url https://$STAGING_BUCKET.s3.$R.amazonaws.com/wardensec-hub-import.yaml \
  --resources-to-import '[{"ResourceType":"AWS::S3::Bucket","LogicalResourceId":"StateBucket","ResourceIdentifier":{"BucketName":"'$OLD_BUCKET'"}}]' \
  --capabilities CAPABILITY_NAMED_IAM --region $R
aws cloudformation wait change-set-create-complete --stack-name wardensec-hub --change-set-name wardensec-hub-import --region $R
aws cloudformation execute-change-set --stack-name wardensec-hub --change-set-name wardensec-hub-import --region $R
aws cloudformation wait stack-import-complete --stack-name wardensec-hub --region $R
```

`--change-set-name` is required on **both** calls. An import change set may carry only the resources being imported,
which is why this is two steps: the stack now holds the bucket and nothing else. The second half updates it with the
full template, under setup's parameters with `InstallId` the id in `$OLD_BUCKET`'s name (it has no default, so it
must be passed). Then:

```sh
aws cloudformation describe-stacks --stack-name wardensec-hub --region $R \
  --query 'Stacks[0].Outputs[?OutputKey==`StateBucketName`].OutputValue' --output text   # must equal $OLD_BUCKET
aws s3api get-object-lock-configuration --bucket $OLD_BUCKET --query 'ObjectLockConfiguration.Rule.DefaultRetention'
```

</details>

---

## What this never restores

- A decision signed for a signing hostname you discarded. The scanner verifies every signature against the configured
  hostname, offline, and a discarded one can never be honored again.
- A chain across two buckets. Each bucket's history is its own, and nothing in this build reads across two: the new
  instance's first record is a first signature, not a continuation.
- The old dead-man's memory. A new account's alarm starts with no history, so prove it fires ([`R-upkeep`](R-upkeep.md),
  "Prove the dead-man alarm fires") rather than assuming the silence means health.
<!-- /hosting:eks -->
