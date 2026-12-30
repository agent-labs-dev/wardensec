# R-missed-run — the run did not happen, or the run failed

The `wardensec-deadman` alarm pages after 25 hours with no finished full scan on the default daily schedule.
CloudWatch measures complete hourly periods. On a new install, only periods starting at or after the hub was created count. Check Home for the first full scan's
deadline and Runs for what happened. A failed digest also leads here.

The dead-man counts runs, not notifications: it fires the same way whether a Slack channel or mail is configured or the
console is the only reader, and it is the one signal that still speaks when the deployment itself is what broke,
whatever applied it. A heartbeat coupled to a transport nobody configured would be in ALARM for ever. So
`wardensec-deadman` firing while the channel is quiet usually means nothing ran. A run that finished and reached nobody
is a different page: the push step raises `REPORT_UNDELIVERED` for a target that has received nothing for 24 hours,
and [`R-obs-notify`](R-obs-notify.md) is where that is read.

Nothing in this page grades the environment. The thing to hold on to while you work: a quiet board is not a clean environment.
Until a run finishes, the last digest and the last board describe an environment as it was, and nobody knows what it is now.

## First read, in this order

1. **[Runs](/runs).** The newest rows say whether a run started, finished, or stopped without finishing. A run that died
   is listed as `stopped`, and the next run that finishes files `RUN_STOPPED` naming it ([`R-01`](R-01.md)).
2. **[Settings, Watching](/settings#watching), Schedule.** If watching is paused it says "Paused by <approver> until
   <time>", and the dead-man and the digest say the same instead of going quiet.
3. **[Install, Health](/install#health).** Read the scanner and schedule status and the next action.

Three answers, and each one sends you somewhere different.

| What you see | What it means | Go to |
|---|---|---|
| Watching is paused by an approver | the alarm did its job; a signed pause ends on its own date | **Paused or suspended** |
| Install says the schedule is suspended and no signed setting paused it | somebody changed the scanner outside the ledger | **Paused or suspended** |
| Runs shows a run that started and failed | the run starts and dies | **The run fails** |
| Runs shows nothing new, and nothing is paused | the schedule is not firing | **Nothing is being scheduled** |
| Runs shows finished runs, but a channel or the mail received nothing | the run worked, the delivery did not | [`R-obs-notify`](R-obs-notify.md) |

<!-- hosting:eks -->
<details>
<summary>Expert commands: the alarms, the schedule and the newest jobs</summary>

Set once per shell: `R=<home region>`, `NS=wardensec`, `ID=<InstallId>`, `G="/wardensec/ledger/$ID"`. Everything here is read-only.

```sh
aws cloudwatch describe-alarms --region "$R" --alarm-names wardensec-deadman \
  --query 'MetricAlarms[].{Name:AlarmName,State:StateValue,Since:StateUpdatedTimestamp,Why:StateReason}'
kubectl -n "$NS" get cronjob wardensec -o custom-columns=\
'NAME:.metadata.name,SUSPEND:.spec.suspend,SCHEDULE:.spec.schedule,LAST:.status.lastScheduleTime,ACTIVE:.status.active'
kubectl -n "$NS" get jobs --sort-by=.metadata.creationTimestamp | tail -5
```

`SUSPEND: true` is the pause or somebody's change; `LAST` recent with failing Jobs is a run that dies; `LAST` old or
empty with no Jobs is a schedule that does not fire.

</details>
<!-- /hosting:eks -->
<!-- hosting:ecs -->
<details>
<summary>Expert commands: the alarm, scan schedule and tasks</summary>

In the Warden Region, open the `wardensec-deadman` alarm to read its state, the `wardensec-scanner` schedule in Amazon EventBridge Scheduler, and recent stopped tasks in the `wardensec` Amazon ECS cluster.

```sh
aws ecs list-tasks --cluster wardensec --desired-status STOPPED
aws logs tail /wardensec/ecs/scanner --since 2h
```

</details>
<!-- /hosting:ecs -->


## Paused or suspended

An approver's pause is a signed setting: [Settings, Watching](/settings#watching), Schedule, *Pause for…* (one hour to
seven days). It ends on the date it was signed with, and **Resume** ends it sooner.
If an approver paused watching on purpose, the alarm did its job and the digest says who and until when.

<!-- hosting:eks -->
If the scan CronJob is suspended and **no signed setting paused it**, that is a change nobody can account for. Do not
resume it before you know who changed it: read [the Ledger](/ledger) and the cluster's audit log, and treat it as
[`SELF-revoke`](SELF-revoke.md) if it was not you. Once you know, an AWS administrator runs `warden refresh`: it
re-applies the effective state through the install service, and the next scan moves `lastScheduleTime`. The same command
undoes a hand edit of the CronJob, which the install service reverts within seconds anyway.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
If no signed pause exists, compare the `wardensec-scanner` schedule with [the Ledger](/ledger) and read the schedule's change events in CloudTrail. If the change is recognized, use the install service to restore the signed setting.
<!-- /hosting:ecs -->


## Nothing is being scheduled

<!-- hosting:eks -->
In order of how often it is the answer: the dedicated node group has no schedulable node (the pods carry
`nodeSelector: node-group=wardensec` and tolerate `dedicated=wardensec:NoSchedule`, so an empty or cordoned group
means nothing runs and nothing says why); the namespace quota is full because a previous Job's pods were never
collected; `startingDeadlineSeconds` passed while the controller was down, so the run was skipped rather than queued; or
`concurrencyPolicy: Forbid` is holding a new run behind one that never finished. [Install, Health](/install#health)
names the node group row. Delete a stuck Job only in the Warden namespace.

<details>
<summary>Expert commands: the CronJob's events, the quota and the nodes</summary>

```sh
kubectl -n "$NS" describe cronjob wardensec | sed -n '/Events/,$p'
kubectl -n "$NS" get resourcequota -o yaml | grep -A6 'status:'
kubectl -n "$NS" get pods -o wide
kubectl get nodes -l node-group=wardensec -o wide
kubectl -n "$NS" delete job <the stuck job>   # WRITES, in the Warden namespace only
```

</details>
<!-- /hosting:eks -->
<!-- hosting:ecs -->
Read whether the `wardensec-scanner` schedule is enabled in Amazon EventBridge Scheduler. Compare its target with the ECS scanner task definition. If Scheduler attempted a run, check its delivery errors and read stopped tasks in the `wardensec` cluster for placement, image pull or startup failures. Use [Install, Health](/install#health) for the recorded cause.
<!-- /hosting:ecs -->


## The run fails

<!-- hosting:eks -->
`backoffLimit: 0`, so a failed run is one pod and one exit code, and that code is the diagnosis (the install guide on
wardensec.ai, Exit codes). [Runs](/runs) shows the run's failed step; the pod's log line `run.summary` names
`failed_step`.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
In Amazon ECS, read the stopped scanner task's stop reason and container exit code, then open its log stream in CloudWatch Logs `/wardensec/ecs/scanner`. If the log has a `run.summary` line, the run started: that line and [Runs](/runs) name the failed step. If it has none, the run may never have started: look first for the startup error, a line that begins `warden: ECS`. Two startup failures share an exit code with the table below:

- **Exit 65, `warden: ECS start refused: a task secret is missing, malformed or assigned to the wrong workload`.** Two secrets can cause this refusal, and this line does not say which one failed: either was not injected, or its value could not be used. The config is not the cause. Check both, even if the first looks right: that the `wardensec-scanner` task definition still names the scanner secret and the staged push secret (`WARDEN_PUSH_STAGED`, from `wardensec/<install id>/push-staged`). In the default scanner secret only `fingerprint_hmac_key` is required (see [`SELF-revoke`](SELF-revoke.md), "What Warden holds", for the full key list); the staged push secret must hold `notify_address` and `webhook_signing_key` and nothing else. Any other `ECS start refused` line also exits 65 and names its own cause.
- **Exit 1, `warden: ECS scanner: the run lease could not be read or taken, so this run does not start`.** The run never started, so there is no `run.summary` and no failed step. Check that the scanner's task role can read and write the state bucket and that the task can reach Amazon S3. The next scheduled task tries the lease again.
<!-- /hosting:ecs -->

| Exit | Name | Where to look |
|---|---|---|
| 64 | `USAGE` | a required secret or credential file was missing, before any network call: [`SELF-revoke`](SELF-revoke.md), "What Warden holds", lists each one and who puts it there |
| 65 | `CONFIG_INVALID` | config did not validate, wrong partition, `namespace` does not match where the scanner runs, or config.yaml still carries a `slack` block or a `slack` push destination (delete it, then add Slack as an incoming-webhook channel in [Settings, Alerts](/settings#alerts)). The config is rendered by the install service from the release and the signed settings, so the usual cause is a release that was just adopted: [Install, Version](/install#version) |
| 1 | `FAILED` | with a `run.summary` line in the log, the run started and died: the line names `failed_step`, and an unreadable endpoint or a denied read shows there first. Without one, the process may have stopped before the run started: read the startup error. A stalled process exits 1 with `process.loop.drained` in the log |
| 2 / 3 | `PARTIAL` / `DEGRADED` | only from a run started by hand with the scanner's `run` command: the run **did** finish and said so. A scheduled scan exits 0 for these; the outcome is on [Runs](/runs) and Health. If a target received nothing, the problem is the delivery, not the run: [`R-obs-notify`](R-obs-notify.md) |

Exit 70 (`SELF_DRIFT`) means one thing: a run that finished (COMPLETE, PARTIAL or DEGRADED) carrying an unsuppressed
`SELF_DRIFT` finding, whatever was delivered. The self-check raises it for `egress_direct_reachable`, a connection from
the scanner that did not go through Warden's proxy. It is a finding about Warden, not about the environment: read
`SELF_DRIFT` on the board. Every run that still carries the drift exits 70 until it is fixed.

<!-- hosting:eks -->
On EKS the self-check also raises it when the scan CronJob's declared image is not the image the run is executing, or
is declared without a digest (an image set by hand, on any deploy tool).
<!-- /hosting:eks -->


A run that dies before it finishes writes no finished run to the ledger. The alarm counts hours with no finished run
as silence once the hub exists. **If the release changed just before the failure, go back to the previous one**:
[Install, Version](/install#version) shows what the install service did with the newest adoption. The install service watches the
console's health for 30 minutes after an adoption and puts the previous release back by itself when it fails; if it
"holds" the release instead, an approver decides. To go back by hand an AWS administrator runs
`warden --root-sha256=<root-sha256> rollback --to <release>`, which asks the install service for the plan and shows it first.

Then ask for one run and read what it says. **Run a scan now** on [Runs](/runs) records a request an approver signs with a
passkey; the next scan takes it, subject to the minimum gap and the daily maximum the install's settings carry
(`scan.manual_min_gap_seconds`, `scan.manual_max_per_day`, under [Settings, Watching](/settings#watching), Schedule).
The button promises that the request is recorded and signed; everything after that is read back from what the scanner
wrote, including the case where a run started and stopped without finishing. While watching is paused the button is
refused, because a request nothing will pick up would sit until it expired.

<!-- hosting:eks -->
**The name matters when you have to make a Job by hand** (the console cannot be reached, or the cluster is too sick to
take a request). The CronJob's schedule is a scheduled scan: it fires every few minutes, every fire starts the scanner pod, and
the pod decides whether a run is due. A Job under any other name inherits that cadence gate, decides it is not due and exits 0
in seconds, a success you would read as a run that happened. A pod named `wardensec-manual-*` is ungated, which is what
break-glass is for; the pod name is the discriminator because it needs no API call and so still works when the cluster is
too sick to answer one. It does refuse to start while another run is genuinely in flight (a start marker under `runs/`
less than an hour old with no manifest beside it).

A run that died (a pod killed for memory writes no manifest either) holds the in-flight gate until an hour after its start: the
marker is in the bucket, not in Kubernetes, so deleting the dead Job changes nothing, and a manual Job started inside
the hour reads `gate: in_flight` in its first log line and exits 0. Wait out the hour, then start the manual Job again.
The run that died is not lost from the record: Runs lists it as `stopped`, and the next run that finishes files
`RUN_STOPPED` on the board naming it ([`R-01`](R-01.md)). It is never used as a baseline, even when it got as far as
writing its manifest.

<details>
<summary>Expert commands: the newest pods, their logs and a manual Job</summary>

```sh
kubectl -n "$NS" get pods -l app=wardensec --sort-by=.metadata.creationTimestamp \
  -o custom-columns='POD:.metadata.name,PHASE:.status.phase,EXIT:.status.containerStatuses[0].state.terminated.exitCode'
kubectl -n "$NS" logs <the newest pod> -c container --tail=200
kubectl -n "$NS" create job --from=cronjob/wardensec wardensec-manual-$(date +%s)   # WRITES, in the Warden namespace only
```

</details>
<!-- /hosting:eks -->


## The hourly log run

Beside the daily run every install runs an hourly **log profile**: the trail, GuardDuty and the address classifier's
`ec2` read, nothing else, and only the log-shaped rules' findings (a login probe, a new network, a Tor or listed caller,
a denied burst, instance credentials off host, an identity-pool abuse), so those reach the channel within the hour
instead of the next morning. It runs on the same scanner schedule and the same secrets, keeps its state under
`profiles/log/` inside the instance prefix, posts nothing on a quiet hour and never a board, and calls no model.

Its own dead-man is `wardensec-deadman-log`, which every hub step creates (it sets the stack's `LogProfile` to `true`): no
hourly run inside an hour and a half pages, exactly as the daily alarm does at its own window. Check the hourly run and its alarm independently of the daily run.

## Before you close it

- Confirm the alarm returned to OK. It carries an OK action, so the all-clear reaches the same address the page did;
  if no all-clear arrives, the run still is not finishing.
- If the gap covered more than one scheduled run, say so where the digest is read. The next digest compares against the
  last run that finished, not against the environment as it was yesterday, so "new today" will be wider than a day.
- If the cause was a change nobody can account for (a disabled schedule, a stopped task, or a credential you did not rotate), it is [`SELF-revoke`](SELF-revoke.md), not this page.
