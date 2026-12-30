# R-footprint — the install's footprint drifted from what its release declares

Every full scheduled check builds the install inventory from two reads in each account and Region it covers. It lists the
resources CloudFormation records for each Warden stack, and compares them with the resources the release's templates
declare. It also searches for the tags `wardensec:install` and `wardensec:install-id`, and compares what it finds with
those stack resources. The inventory is written once per run to `footprint/<run_id>.json` and shown on the console's
Footprint section and by `warden footprint`. A place that could not be read is listed as not read; nothing there is called
missing.

The check starts from the stacks that exist. It does not report a whole stack that is gone, a declared resource that
CloudFormation does not list, or a resource deleted outside CloudFormation that its stack still lists as present. It does
not read the objects Defend recorded making.

<!-- hosting:eks -->
On EKS it does not read Kubernetes objects or compare them with the release's chart.
<!-- /hosting:eks -->

| Code | What it claims |
|---|---|
| `FOOTPRINT_UNEXPECTED` | Something carries the install's tag, or sits in a Warden stack, that the release's templates do not declare. |
| `FOOTPRINT_MISSING` | The release declares a resource that its stack now lists as deleted. |

Every step below is **read-only**. Warden never deletes or changes what it finds here.

## `FOOTPRINT_UNEXPECTED`

**What it claims.** A resource sits in a Warden stack and the release's templates do not declare it, or it carries
Warden's install tag and matches no declared stack resource. Medium; **high** when it is an IAM role, user, group, policy or
identity provider, because a principal that wears the install's tag is how an intruder hides in Warden's name.

**What you see.** The finding names the kind, the place and how many. The objects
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

**What it claims.** CloudFormation lists a resource the release declares with the status `DELETE_COMPLETE`: it is
gone from the stack. Medium. The existing self-drift checks keep their own codes for the resources they watch.

**Is it real.** List the stack's resources and their status with your own access:

```sh
aws cloudformation list-stack-resources --stack-name "<the stack the Footprint section names>"
```

**What to do.** A stack that lost a resource is repaired by the install service: run `warden --root-sha256=<root-sha256> upgrade --to <release> --plan` to see the change
that puts it back, then apply it through the install service.

If you did not remove it, find out who did before you put it back.
