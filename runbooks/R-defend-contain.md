# R-defend-contain — Defend is slower than its promise

Defend promises two times, both measured from instants AWS recorded and never from a workload's clock. From the event that made
detection fire reaching Warden to a plan in front of you, the 95th percentile is at most 90 seconds. From your signature
to the first steps of the plan in effect, it is at most 90 seconds for up to ten steps. These two codes say when one of them
is not being kept. Neither changes anything: Warden does not retry, skip or loosen a plan because it is slow.

Read first: the Defend page shows the last 30 days' median and 95th percentile of each figure, and Install, Health,
Live-event reader shows the last hour. The two pages measure the time after your signature differently. Health's hourly
"Verifier, signature to first step" ends when the first step takes effect. Defend's 30-day "Sign to first steps in effect"
ends when every step marked now has taken effect, and leaves out time spent waiting on AWS throttling. A case
that has a plan at rest shows its own times under its state bar.

## `CONTAIN_PIPELINE_SLOW`

Over the last 24 hours, the 95th percentile of the time from the triggering event reaching the hub live-event reader to the plan being
ready is over 90 seconds. AWS's own delivery time to the live-event reader is not counted: it is shown apart on each case.

1. On Health, Live-event reader, read the plan builder row and the verifier row. A long plan builder time is the scanner side: a
   large case, too little CPU or memory, or a plan request waiting behind others. A long queue-to-request time is the live-event reader.
<!-- hosting:eks -->
2. Check the node the live-event reader runs on (CPU, memory, restarts) and the queue's age on the same block.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
2. Check the `wardensec-lane` service in the `wardensec` Amazon ECS cluster (CPU, memory, stopped tasks) and the queue's age on
   the same block.
<!-- /hosting:ecs -->
3. The code clears itself when the 24-hour figure is back under 90 seconds. Dry runs are not counted.

## `CONTAIN_SLOW`

A plan you signed has not had its first steps (the ones marked now) take effect five minutes after your signature. The notice
names the step still running and why: running, throttled by AWS, being retried or waiting on a Defend cap. The time spent
waiting out AWS throttling is shown apart and is included in the five minutes.

1. Open the case and read the plan's steps: the one still running says what it is waiting for.
2. A throttled or retried step finishes by itself or fails with its reason; a step waiting on a cap says which cap, and the
   cap is raised by a signed change in Settings, Defend.
3. If the verifier looks stuck, `DEFEND_VERIFIER_SILENT` ([`R-defend-audit`](R-defend-audit.md)) will already have paged.
   Contain by hand what cannot wait; the plan's remaining steps run or stop on their own and the ledger records each.
