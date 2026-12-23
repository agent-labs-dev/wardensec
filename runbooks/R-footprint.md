# R-footprint — the install's footprint drifted from what its release declares

Every full scheduled check builds the install inventory: every resource the adopted release's templates and chart declare, and
every object Defend recorded making, matched against what is live (each stack's resources, every Kubernetes object
carrying the label `wardensec.ai/install-id`, and a search for both tags `wardensec:install` and `wardensec:install-id` in each account and
region). The inventory is written once per run to `footprint/<run_id>.json` and shown on the console's Footprint
section and by `warden footprint`. A place that could not be read is listed as not read; nothing there is called
missing.

| Code | What it claims |
|---|---|
| `FOOTPRINT_UNEXPECTED` | Something carries the install's tag or label, or sits in a Warden stack, that nothing declares. |
| `FOOTPRINT_MISSING` | A resource the adopted release declares is not where its stack or cluster says it should be. |

Every step below is **read-only**. Warden never deletes or changes what it finds here.

## `FOOTPRINT_UNEXPECTED`

**What it claims.** An object carries Warden's install tag or label, or sits in one of its stacks, and neither the
adopted release nor the Defend ledger declares it. Medium; **high** when it is an IAM role, user, group, policy or
identity provider, because a principal that wears the install's tag is how an intruder hides in Warden's name.

**What you see.** The finding names the kind, the account and region (or the cluster) and how many. The objects
themselves are on the Footprint section under drift, with their names shown as environment text: the name is whatever the
object's maker chose, never Warden's own word for it.

**Is it real.** Look at the object with your own read access. For an IAM role:

```sh
aws iam get-role --role-name "<the name the Footprint section shows>"
aws iam list-role-tags --role-name "<the name>"
```

Ask who created it: CloudTrail's `CreateRole` (or `CreateUser`, `CreatePolicy`, `TagRole`) event for that name names
the caller. [The stack execution table](R-deploy-calls.md) distinguishes the stacks that use the deploy role from administrator and StackSet stacks. Anything else that wears the tag
was put there by someone.

**What to do.** If you cannot account for it, treat it as an intrusion: open a case, and remove the tag or the object
yourself once you have recorded what it was. If it is a release resource that a newer template added before the adopted
release caught up, adopt the release; the drift clears on the next full scheduled check.

## `FOOTPRINT_MISSING`

**What it claims.** A resource the adopted release declares was read for and is not there: its stack has no such
logical id, or the cluster has no such labeled object. Medium. The existing self-drift checks keep their own codes for
the resources they watch.

**Is it real.** List the stack's resources, or the labeled objects, with your own access:

```sh
aws cloudformation list-stack-resources --stack-name "<the stack the Footprint section names>"
<!-- hosting:eks -->
kubectl get all,networkpolicy,configmap,serviceaccount -A -l wardensec.ai/install-id=<install id>
<!-- /hosting:eks -->
```

**What to do.** A stack that lost a resource is repaired by the install service: run `warden --root-sha256=<root-sha256> upgrade --to <release> --plan` to see the change
that puts it back, then apply it through the install service. A missing Kubernetes object comes back with the next chart apply.
If you did not remove it, find out who did before you put it back.
