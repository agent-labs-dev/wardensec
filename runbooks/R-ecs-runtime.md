<!-- hosting:ecs -->
# R-ecs-runtime — somebody changed, started or entered Warden's ECS tasks, used its ECS roles, or scheduled one

Only on an install that runs on ECS (Fargate). Four rules in the hub's region page here. ECS has no admission control
so these four read AWS's record of ECS and EventBridge Scheduler changes (CloudTrail) in place
of the cluster alarms. They watch the hub's Region only; Warden's ECS roles serve no task in any other Region. Each
page says what changed in one fixed sentence and carries no caller or account detail: CloudTrail holds the caller, the call, the
cluster and the task definition family. Whether the call was meant is yours to establish: a rule cannot tell an
administrator from somebody holding the administrator's access.

Every command below until the last section is read-only. Set once per shell: `R=<home region>`.

## `Warden: an ECS workload setting changed` (`wardensec-watch-ecs`)

What it means: somebody other than the install service and the scan schedule did one of these to Warden's runtime.

- Registered, deregistered or deleted a task definition in one of the five families `wardensec-scanner`,
  `wardensec-lane`, `wardensec-preview`, `wardensec-console` or `wardensec-egress`.
- Created, updated or deleted a service, or ran, started, stopped or opened a shell in a task (`ExecuteCommand`), in the
  ECS cluster `wardensec`.
- Started a task of one of those five families in any cluster.

The install service changes Warden's tasks and services only as `Wardensec-Deploy`, and the scan schedule starts the
scanner as `Wardensec-Ecs-Schedule`. Neither pages, and nor does ECS's own scheduler replacing a task of a service. What is true of every call it matches:

> Warden changes its own task definitions, services and tasks only through the install service, and starts its scanner only on its own schedule; neither pages. A task of Warden's runs with its read access to your accounts, so this call needs an explanation: read its own record first. An account administrator can still start a changed task before this page arrives.

The last sentence is the limit of hosting on ECS: nothing refuses a changed task before it starts. The install service
checks every task definition it registers against the signed release, and every hour it reads the cluster back
against the stack, but an administrator's own call is caught afterwards, by this page.

## `Warden: a task definition used a protected execution role` (`wardensec-watch-ecs-roles`)

What it means: one of the ECS execution roles, `Wardensec-Ecs-Exec`, `Wardensec-Ecs-Exec-Worker` or `Wardensec-Ecs-Exec-Scanner`, is named
somewhere other than Warden's own task definitions, or a task of Warden's is started somewhere other than its cluster.

- A task definition outside the `wardensec-` families names one of these roles as its task role or execution role.
- A `RunTask` or `StartTask` overrides a task's role to one of them.
- A `RunTask`, `StartTask`, `CreateService` or `UpdateService` uses a Warden task definition in a cluster other than
  `wardensec`.

These roles trust every task of this account in this Region, not only the cluster (the form AWS's own
documentation gives for an execution role), so this page is the guard on them. `Wardensec-Ecs-Exec-Worker` can inject fingerprint keys.
`Wardensec-Ecs-Exec-Scanner` can also inject the staged push destinations and signing key. This rule pages whoever makes the call, the install service included, because Warden's own
tasks never do any of these. What is true of every call it matches:

> The roles Wardensec-Ecs-Exec, Wardensec-Ecs-Exec-Worker and Wardensec-Ecs-Exec-Scanner trust every task of this account in this Region, so only Warden's own task definitions, in their wardensec- families and in the cluster wardensec, may use them. A task that uses Wardensec-Ecs-Exec-Scanner is given the scanner's secret: read the call's own record first.

## `Warden: an ECS schedule changed` (`wardensec-watch-ecs-schedule`)

What it means: somebody other than the install service made, changed or deleted a schedule in Warden's schedule group
`wardensec-ecs`, or made, deleted or tagged the group itself. Warden's schedule role `Wardensec-Ecs-Schedule` trusts
every schedule in that group, and it may start the scanner's task with the scanner's roles, so a schedule somebody else
put there runs as Warden's own and the first rule above does not page on what it starts. The install service is the
only one that changes that group, as `Wardensec-Deploy`.

Read the schedules the group holds; Warden's own is `wardensec-scanner` alone:

```sh
aws scheduler list-schedules --region $R --group-name wardensec-ecs
```

Any other schedule there: treat the scanner's secret as read, as below.

## `Warden: an ECS task ran with overrides` (`wardensec-watch-ecs-overrides`)

What it means: a task of Warden's, in the cluster `wardensec` or of one of its `wardensec-` families, was started with
its command, environment or roles overridden. Warden never overrides its own tasks, not even from its schedule, so this
pages whoever made the call, the schedule role and the install service included. Such a task runs something other than
the signed release with Warden's read access, and the scanner's with its secret: treat the secret as read.

## First read

The call's own record, in the hub's Region. `<source>` is `ecs.amazonaws.com`, or `scheduler.amazonaws.com` for a
schedule page.

```sh
aws cloudtrail lookup-events --region $R --max-results 20 \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=<source>
```

Then what the cluster is running now, and which task definition each service runs:

```sh
aws ecs describe-services --region $R --cluster wardensec \
  --services wardensec-console wardensec-egress wardensec-lane \
  --query 'services[].[serviceName,taskDefinition,runningCount,desiredCount]' --output table
aws ecs list-tasks --region $R --cluster wardensec --desired-status RUNNING
```

A task definition the install service did not register has a later revision than the one the stack names. The install
service's hourly check reports it as `ECS tasks on runtime: drift: ...`.

## Decide

- **The caller is somebody you know and the change was planned.** It still did not go through the install service.
  Put the runtime back by re-applying the stack (below), and file why it was changed by hand.
- **A shell was opened in a task (`ExecuteCommand`).** ECS Exec is off on Warden's services and on its scheduled scan,
  so the call fails unless the caller also turned it on: look for an `UpdateService` or a `RunTask` just before it.
- **A task definition outside Warden's families names `Wardensec-Ecs-Exec-Scanner` or `Wardensec-Ecs-Exec-Worker`, a Warden task runs in another
  cluster, a schedule somebody else made sits in `wardensec-ecs`, or a Warden task ran with an override.** Treat the scanner's secret as read. If scanner execution was involved, rotate the staged destinations and signing key too. Rotate the fingerprint keys as [`SELF-revoke`](SELF-revoke.md) says, and take away the
  caller's access.
- **The caller is not somebody you know.** Treat the account as entered: [`SELF-revoke`](SELF-revoke.md) gives the
  order of what to take away.

## Fix

Before the first signature, the smallest reversible step is to run the install step again, which plans the stack
against the signed release and puts the services back on the registered revision:

```sh
warden --root-sha256=<root-sha256> setup do --to <release> --step A11e --plan-sha <hash> --yes
```

After the first signature, use `warden refresh` to ask the install service to reconcile `wardensec-ecs` with
the adopted release. Release adoption and [rollback](R-upkeep.md) can also update the stack. The footprint size
is fixed at founding. Confirm that each service runs the task definition named by the stack.

Stopping a task you did not start, or removing a service or a task definition somebody else made, is a change to your
cluster: make it yourself, once you have read the record above. Warden does not do it for you.
<!-- /hosting:ecs -->
