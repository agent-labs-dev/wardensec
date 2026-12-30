# R-deploy-calls — a StackSet call, an assumption of the StackSets administration role, or a stack call paged

Three rules on the hub's trail bus page **at the call**, wherever in the estate's enabled Regions it was made, about
the three ways around the install gate into what Warden deploys. Each page names only its rule and carries no caller
or account detail: CloudTrail holds the caller, the call, the StackSet or stack and the Region. No page says that the
call was expected: a rule cannot tell an administrator from somebody holding the administrator's access. Whether the
call was one of the acts below is yours to establish.

Read before you touch anything. Every step below until the last is read-only.

## `Warden: watch-stacksets` (`wardensec-watch-stacksets`)

What it means: somebody other than the install gate made one of the eight StackSet calls (CreateStackSet,
UpdateStackSet, DeleteStackSet, CreateStackInstances, UpdateStackInstances, DeleteStackInstances,
ImportStacksToStackSet, StopStackSetOperation) in the hub account, on a StackSet of any name. What is true of every call it matches:

> The applier can update admitted member instances under an approver-signed plan. An account administrator can enroll or remove member instances. Check the call against the signed plan or the administrator approval.

A StackSet's instance calls carry no administration role, and a StackSet made before the install with the default
administration role reaches every held account just the same, so a StackSet you run yourself from the hub account pages
too.

Next step: read the call's own record, in each enabled Region, starting with the hub's.

```sh
aws cloudtrail lookup-events --region <region> --max-results 20 \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=cloudformation.amazonaws.com
```

If the caller cannot be matched to an approved deployment or an administrator operation, treat the caller's access as lost and follow [`SELF-revoke`](SELF-revoke.md).

## `Warden: watch-stackset-admin-role` (`wardensec-watch-stackset-admin-role`)

What it means: somebody other than CloudFormation StackSets assumed the hub account's
`AWSCloudFormationStackSetAdministrationRole`. In the held accounts the resource control policy lets only that role
become `AWSCloudFormationStackSetExecutionRole`, so its session reaches every held account. What is true of every call it matches:

> Only CloudFormation StackSets assumes this role; anyone else who does can act as AWSCloudFormationStackSetExecutionRole in every held account.

A change to the role itself (its trust, its policies, its boundary, its tags, its deletion) pages through
`wardensec-watch-iam-roles` in the global Region, like a change to `Wardensec-Deploy`.

Next step: list what that session did, in each enabled Region, starting with the hub's.

```sh
aws cloudtrail lookup-events --region <region> --max-results 50 \
  --lookup-attributes AttributeKey=Username,AttributeValue=<the session name after the role in the caller>
```

No Warden act assumes this role. Treat the caller's access as lost: [`SELF-revoke`](SELF-revoke.md).

## `Warden: watch-iam-service-roles` and `watch-iam-boundaries` (`wardensec-watch-iam-service-roles`, `wardensec-watch-iam-boundaries`)

What it means: somebody other than CloudFormation acting as `Wardensec-Deploy` changed what one of Warden's service
roles may do. The first rule covers the roles themselves: the install service (`Wardensec-Gate`), the approved setup
(`Wardensec-Applier`), Defend's roles and the rest. The second covers their permission boundaries and policies. An
administrator's own update of a base stack pages too.

Next step: read the call in the global Region, where IAM records it.

```sh
aws cloudtrail lookup-events --region us-east-1 --max-results 50 \
  --lookup-attributes AttributeKey=ResourceName,AttributeValue=<the role's name or the policy's ARN>
```

Compare the role with the stack that made it: its trust, its policies and its boundary. If nobody approved the change,
do not start another deployment, and treat the caller's access as lost: [`SELF-revoke`](SELF-revoke.md).

## `Warden: watch-stack-calls` (`wardensec-watch-stack-calls`)

What it means: somebody other than the install gate and retire made a stack call on a `wardensec-` stack of the hub
account: CreateStack, UpdateStack, CreateChangeSet, ExecuteChangeSet, DeleteStack, ContinueUpdateRollback,
CancelUpdateStack, RollbackStack, SetStackPolicy, a CreateStackRefactor naming such a stack, or UpdateTerminationProtection turning
protection off; or executed one of the gate's change sets (`wd-gate-*`) by its ARN, whatever stack name the call
carried; or executed any stack refactor in the hub account. Whoever may operate a `wardensec-` stack acts as its
service role, which is why the call pages before it finishes. What is true of every call it matches:

> The approved setup session applies initial stacks before founding. After founding, the applier verifies the approver-signed deployment. The account administrator owns the administrator stacks and uses the administrator removal procedure when needed.

The same list, with where each act's call is made:

| The act | The stack | Where the call comes from |
|---|---|---|
| a signed `wardensec-base` value, or A06c's `NodeRoleArn` | `wardensec-base` | the step on Install › Parameters; A06c's card |
| A06c's recovery | `wardensec-gate` | the administrator's door (`warden --root-sha256=<root-sha256> setup --to <release>`, act A06c) |
| the front door's switch or removal | `wardensec-edge`, `wardensec-address` | `warden edge stop`, `start` or `remove`; [`R-console-edge`](R-console-edge.md) |
| the flow-log sensor | `wardensec-flowlogs`, in the flow-log bucket's Region | [`R-flowlogs`](R-flowlogs.md) |
<!-- hosting:eks -->
| a retained state bucket imported into a new hub | `wardensec-hub` | [`R-move-instance`](R-move-instance.md) |
<!-- /hosting:eks -->
| a stack an act left failed | the failed `wardensec-` stack | the delete-stack command the install screen or the act's refusal prints |
| `warden uninstall` | every `wardensec-` stack, protection turned off first | the uninstall plan |

Setup turning termination protection **on** after an act does not page: it removes no fence.

Next step: read the call's own record, in each enabled Region, starting with the hub's.

```sh
aws cloudtrail lookup-events --region <region> --max-results 20 \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=cloudformation.amazonaws.com
```

If the call is none of the acts above, treat the caller's access as lost: [`SELF-revoke`](SELF-revoke.md). For a stack
in the hub's Region, the stack watcher (`wardensec-watch-stacks`) pages again when the stack's operation ends.

## First-install paging and Notice replay

| Resource | Owner and operation |
| --- | --- |
| The regional Pager topic, topic policy and first subscription | The administrator’s approved setup session applies the Gate stack. That stack owns all three resources. Hub alarm rules target the same topic. |
| Notice in the home Region and Pager in the global Region | Guided setup and standalone approved steps read every subscription page on the exact topic for that step and check the approved addresses. |
| The installed regional Pager | The applier reads the exact topic before an approved Gate or Hub update can remove a recipient. Gate uses the measurement role for its previews. |
| The first-Notice bucket and bucket policy | The Hub stack creates the bucket. The scanner reads and conditionally writes the exact encrypted replay object. It checks Notice subscribers before publishing replay to the Notice topic. |
| Removal of the first-Notice bucket | The account administrator removes the exact account and installation bucket. The uninstall inventory identifies the bucket by its exact name and ownership. |

The resource and subscriber checks run within the existing setup approvals. Inspect a held notification count in Settings › Alerts and verify any message receipt in the inbox.

## Who can recover each stack

<!-- console:STACK_EXECUTION -->
Open this runbook in your installed console for the execution and recovery roles for your hosting mode. For account administrator recovery, see [Administrator removal](../docs/operations.md#administrator-removal).
<!-- /console:STACK_EXECUTION -->
