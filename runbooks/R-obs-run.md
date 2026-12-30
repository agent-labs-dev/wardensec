# R-obs-run — a run's own records, limits or service levels need a look

These codes are about Warden's runs, not about the environment. None of them changes what a run found, and none of them
is a run state: a run that raised one finished as it would have without it. They are early warnings, so each one is
counted by the notice alarm (`wardensec-notice-new`) and reaches a person by mail, to be handled the next working day.

## Do this first

1. Open [Runs](/runs) to check whether later scans and quick looks completed cleanly.
2. Jump to the matching topic or code section below.
3. Confirm whether the warning was a single late tick or a repeating pattern across runs.
4. Review schedule and budget settings under [Settings](/settings) only if the warning repeats.

## A 5-minute scan missed its mark

**What happened.** A scheduled 5-minute quick look started more than 2 minutes late or missed its scheduled mark (`TICK_SKIPPED`).

**Does it hurt you.** A single missed quick look does not drop findings; the next quick look and the next scheduled change check still read the window.

**What to do.** Open [Runs](/runs) to see whether newer quick looks are finishing on time. Nothing to do for a single missed mark; if several marks miss in a row, check [Install](/install) for live-event or runtime stalls.

| Code | What it claims |
|---|---|
| `TELEMETRY_MISSING` | A sealed run has no telemetry, counters or facts object, or two after-lists in a row are missing. |
| `COUNTERS_BROKEN` | A counters file does not chain to the one before it. |
| `STEP_NEAR_WALL` | A run step used more than 80 % of its time limit in two of the last three runs. |
| `MEMORY_NEAR_LIMIT` | The scanner's heap or resident memory peaked above 85 % of its limit in two of the last three runs. |
| `SPEND_DAY_HIGH` | Offline or historical runs only. Model spend exceeded 80 % of the day cap. |
| `SLO_BURN` | A service level is spending its error budget fast enough to run out inside its window. |
| `TICK_SKIPPED` | A 5-minute scan started more than 2 minutes after its mark, or its mark passed with no tick. |
| `SWEEP_OVERRUN` | A full scheduled check ran past the start of the next one. |

The Health page shows the same thresholds.

Every step below is **read-only**. Set once per shell: `R=<home region>`, `B=<state bucket>`, `ID=<InstallId>`, `P="wardensec/$ID"`,
`RUN=<the run id the finding names>`.

## `TELEMETRY_MISSING`

**What it claims.** The run's ledger record is sealed, but the report Warden writes about the run itself
(`runs/<run_id>.telemetry.json.gz`, its counters file or its facts) is not there, or the after-list that names the
run's late objects was missing for two runs in a row. Low; medium once it has held for three runs.

**Is it real.** Ask S3 for the object, without reading it.

```sh
aws s3api list-object-versions --region "$R" --bucket "$B" --prefix "$P/runs/$RUN.telemetry"
```

Then read the run's log for `persist.step.failed` with step `telemetry` or `counters`.

**Decide.** A single failed write is innocent: the run says so in its log, and the next run writes its own. A run that
wrote the object and the object is now gone is not: an object under these keys is written once and is never deleted
by Warden, so read [`R-run-forged`](R-run-forged.md) instead.

**It is over when** the next three runs carry their telemetry.

## `COUNTERS_BROKEN`

**What it claims.** Each counters file (`obs/counters/<profile>/<run_id>.json`) is the previous file of the same
profile plus this run's contribution, and names the previous file's SHA-256 in `prev_sha256`. This one names a
predecessor that is gone, unreadable or holds other bytes. The run restarted the chain from the newest readable file,
so the counters reset visibly. Medium.

**Is it real.**

```sh
aws s3api list-object-versions --region "$R" --bucket "$B" --prefix "$P/obs/counters/"
```

Every file holds one version and no delete marker. Compare the SHA-256 of the predecessor with the `prev_sha256` the
newer file names.

**Decide.** A predecessor that was never written (its run died first) is carried over, not broken; a broken chain
means a counters object changed after it was written. The counters are a convenience, never evidence, so nothing
Warden decided depends on them, but a changed object in the state bucket is a writer you do not know about: read
CloudTrail for `PutObject` on the key.

**It is over when** the next run's file chains to its predecessor.

## `STEP_NEAR_WALL`

**What it claims.** One step of the run used more than 80 % of its wall in two of the last three runs. If it reaches
the wall, the step stops and the run reports what it could not finish. Low.

**Is it real.** The health page's step table shows each step's duration against its wall for the last runs.

**Decide.** A step that grows with the environment (more accounts, more clusters, more objects) is expected to grow. A step
that jumped without the environment changing is usually a slow or throttling AWS API; the run's rate-limit counters say
which service.

**Fix.** Lengthen the schedule interval, or split the environment across profiles, through a signed policy change. Never
raise a wall by editing the scanner schedule.

**It is over when** the step stays under 80 % for two of three runs.

## `MEMORY_NEAR_LIMIT`

**What it claims.** The scanner's peak heap or resident memory was above 85 % of its limit in two of the last three
runs. Low; medium at 95 %. A scanner killed for memory is a run that stopped, raised as `RUN_STOPPED`.

**Is it real.** The run's telemetry records the peaks and the limit read from the container's cgroup.

**Decide and fix.** The adopted release sets the limit. It is not a policy key or an install setting.

<!-- hosting:eks -->
On EKS the limit is in the scan CronJob that the release's chart renders. Do not raise it by hand.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
On ECS the limit is in the `wardensec-scanner` task definition, which the `wardensec-ecs` stack creates. Do not raise it by hand.
<!-- /hosting:ecs -->

Check [Install, Version](/install#version) for a newer release. If the peaks stay high on the newest one, send support the recorded peaks and
the limit.

**It is over when** the peaks stay under 85 % for two of three runs.

## `SPEND_DAY_HIGH`

Fixed rules run by default. Each signed investigation lane uses a revision-specific role and private Bedrock endpoint. Model findings are advisory. Read the counters sealed with the affected run.

**What it claims.** The model spend reported for today is above 80 % of the day cap. At the cap, model work stops for
the day and the run says so; detection without the model goes on. Low.

**Is it real.** The health page shows today's spend against the cap, from the router's own reported cost.

**Decide.** A larger environment, or a burst of new findings, is expected spend. A sudden rise with nothing new in the environment
is worth reading in the run's model counters, by tier.

**Fix.** Raise the cap through a signed policy change, or leave it: reaching it never stops the watch.

**It is over when** a day closes under 80 %.

## `SLO_BURN`

**What it claims.** One of Warden's service levels (completeness, cadence, freshness, coverage, duration, Watchdog,
delivery) is spending its error budget at more than twice the sustainable rate, over at least two events. The finding's
subject is the service level. Medium.

**Is it real.** The health page shows each service level, its target, its budget left and the events behind the burn.

**Decide.** Find the events: late runs for cadence, partial reads for completeness or coverage, slow delivery for
delivery. Each of those has its own check on the health page, and the check's runbook is where the fix is.

**It is over when** the burn rate falls back under the threshold.

## `TICK_SKIPPED`

<!-- hosting:eks -->
**What it claims.** One CronJob, `wardensec`, fires every 5 minutes, and a pod that is still working keeps the next
marks itself. A scheduled scan reads the live-event reader's window from the last mark a scheduled scan answered, so a late or skipped tick loses no
event: its window folds into the next scan. What it costs is time to notice. The finding names the mark, how late the
tick was and why, as one of three words: `no_tick` (no pod ticked for the mark), `late_start` (the scheduled scan started more
than 2 minutes after its mark), `passed` (the mark went by while the pod could not tick). Medium.

**Is it real.** Read the CronJob's last schedule time and its Jobs, without changing anything.

```sh
kubectl -n wardensec get cronjob wardensec -o jsonpath='{.spec.schedule} {.status.lastScheduleTime}{"\n"}'
kubectl -n wardensec get jobs -l app.kubernetes.io/part-of=wardensec --sort-by=.metadata.creationTimestamp
```

**Decide.** `no_tick` over a stretch is the cluster not starting the pod (node pressure, quota, a suspended CronJob):
the dead-man alarm says the same thing from outside. `late_start` once is a slow node; on most scheduled scans it is the node
group's capacity. `passed` means the pod's event loop was held: compare the run's step durations on the health page.

**It is over when** scheduled scans start on their marks again.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
Open [Install, Health](/install#health) and compare the missed time with the `wardensec-scanner` schedule in EventBridge Scheduler. If Scheduler invoked the target, read the ECS scanner task stop reason and its CloudWatch Logs group `/wardensec/ecs/scanner`.
<!-- /hosting:ecs -->


## `SWEEP_OVERRUN`

**What it claims.** A full scheduled check ended after the time the next one was due. The scheduled scans kept their marks through it (they
run in-process while the scheduled check works); the next scheduled check starts late. Medium; high from the third overrun in a row, when
the environment has outgrown the scheduled check's cadence rather than had one slow hour.

**Is it real.** The health page lists the scheduled check's step durations; the slowest step is where the time went.

**Decide.** Once is a slow hour. Three in a row: widen the signed scan interval, or narrow the scope, in Settings; both
are signed changes.

**It is over when** a scheduled check finishes before the next one is due.

## The health verdict could not be read

For `wardensec-verdict-read-failed`, open Install and note the full scan's run ID,
finish time, and verdict read time. Runs and Coverage can still show what the
scan recorded. In the state bucket, check whether
`wardensec/<install ID>/runs/<run ID>.telemetry.json.gz` exists and whether the
scanner can read it. Check the scanner schedule or the scheduled scan task
on ECS if the verdict samples stop. The alarm watches two out of three five-minute
periods. Before the first full scan deadline it uses actual samples; a transition
back to insufficient data also notifies Pager. Once the deadline passes, a missing
sample counts as a failure. Two healthy periods clear the alarm. The separate `wardensec-deadman` alarm tracks full scans that stop
finishing.
