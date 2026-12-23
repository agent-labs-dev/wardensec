# The runbooks

Start with the `next:` line in a finding's digest entry. It names a **finding runbook** (`R-01` to `R-29`).
For an alarm, scheduled check or maintenance task, see **Operational runbooks** below.
Each page explains what to check before taking action and which steps you can undo.

Links beginning with `/` point to pages inside your installed Warden console.

## Finding runbooks

The [rule catalog](../docs/reference/CATALOG.md) lists the rule IDs.

| Runbook | Rules | The situation |
|---|---|---|
| [`R-01`](R-01.md) | V-025, V-030 | a self-check failed, or live AWS no longer matches the template it was rendered from |
| [`R-02`](R-02.md) | V-001 | a credential-shaped value is sitting inline in workload configuration instead of behind a secret reference |
| [`R-03`](R-03.md) | V-002, V-019, V-024 | a trail, a detector or an alarm is off, misconfigured, tampered with or newly silent |
| [`R-04`](R-04.md) | V-004, V-016, V-035, V-040 | a long-lived access key moved in a shape the rule names |
| [`R-05`](R-05.md) | V-003, V-028 | a principal was created, or handed privilege, by something that does not deploy |
| [`R-06`](R-06.md) | V-008 | a snapshot, image or export is readable from outside the organization |
| [`R-07`](R-07.md) | V-009 | something can assume a role without a password |
| [`R-08`](R-08.md) | V-007, V-010, V-033, V-036 | a policy document grants standing admin, or a path to it |
| [`R-09`](R-09.md) | V-012, V-029, V-031 | an EKS access grant or an administrative finding in a watched workload |
| [`R-10`](R-10.md) | V-022 | root or a console login has no MFA, or root still holds an access key |
| [`R-11`](R-11.md) | V-002, V-005, V-006 | the KMS key a trail encrypts with is scheduled for deletion, or is otherwise unusable |
| [`R-12`](R-12.md) | V-011, V-011a, V-013, V-013a | the organization's perimeter policy or the account's IMDS default is not in place |
| [`R-13`](R-13.md) | V-014, V-014a, V-015, V-015a, V-021, V-034, V-100 | a cluster endpoint or an S3 bucket is open wider than it should be |
| [`R-14`](R-14.md) | V-018, V-020, V-023, V-026, V-027, V-032, V-037, V-038 | part of the environment went unread this run, so nothing about it can be called clean |
| [`R-15`](R-15.md) | V-025 | the part of the environment Warden has declared it will never read got bigger |
| [`R-16`](R-16.md) | V-041 | an idle role, identity provider or instance profile nobody has used |
| [`R-17`](R-17.md) | V-041 | an idle IAM user's access key or console password nobody has used |
| [`R-18`](R-18.md) | V-017a, V-017, V-043, V-052 | a sign-in probe, a known identity on a new network, an outside caller refused, instance credentials used off their host, a principal off its own routine, or a numbered marker in a recorded name |
| [`R-19`](R-19.md) | V-014b | a public host lets the internet in on a non-web port, or an internet-facing ingress serves plain HTTP |
| [`R-21`](R-21.md) | V-019a | GuardDuty saw something one of Warden's own sensors did not: a product gap to file, or telemetry Warden does not read by decision |
| [`R-20`](R-20.md) | V-020a, V-020 | the customer user pool was touched outside its normal path: accounts minted by hand, the pool walked, sign-ups at volume, the pool changed |
| [`R-22`](R-22.md) | V-044 | someone wrote text meant to steer an AI reviewer into a tag, a description, a policy or a name |
| [`R-23`](R-23.md) | V-025, V-045 | the decoy list differs from its signed registration or someone used, read, looked up or changed a decoy |
| [`R-24`](R-24.md) | V-046 | software in the environment has a known vulnerability, ranked by whether it is exploited, reachable and powerful |
| [`R-25`](R-25.md) | V-047 | a vulnerability has a path to harm: exploited or exploitable, reachable and powerful, or a proven malicious package is running |
| [`R-26`](R-26.md) | V-048 | software is at or near the end of support, or has aged past a limit: a cluster, engine, runtime, operating system or image |
| [`R-27`](R-27.md) | V-049 | AWS published a security update or maintenance action that nobody has applied, or Patch Manager reports missing security patches |
| [`R-28`](R-28.md) | V-050 | the scanner cannot see some of what runs: Inspector off or not scanning, repositories or registries unscanned, instances unmanaged, inventory stale, sight lost or a filter hiding findings |
| [`R-29`](R-29.md) | V-051 | a baseline setting both public AWS baselines rate high is off: a world-open group, an open default group, a public address, an old or unrotated key, a key pending deletion, minor upgrades off, partial Config recording, unencrypted volumes |

Some rules use different runbooks for different findings. V-002 sends its two trail encryption key checks to
`R-11`. V-025 sends a growing declared gap to `R-15`. For V-041, use `R-17` for idle IAM users and `R-16` for
other identities. The silent-zero controls `C1`–`C9` and non-OK completeness receipts also lead to `R-14`.

## Operational runbooks

| Runbook | When you reach for it |
|---|---|
| [`R-object-lock`](R-object-lock.md) | Check signed record retention after an S3 permission refusal |
| [`R-registry-provenance`](R-registry-provenance.md) | Registry access and image provenance |
| [`R-secret-reads`](R-secret-reads.md) | V-018 secret-store reconnaissance |
| [`R-console-edge`](R-console-edge.md) | somebody needs inviting, offboarding or unlocking on the console; the console endpoint stopped answering; a page arrived that should not have |
<!-- hosting:eks -->
| [`R-cluster-audit`](R-cluster-audit.md) | `wardensec-admission-changed`, `wardensec-namespace-deleted`, `wardensec-namespace-entered` or `wardensec-audit-silent` paged: the cluster's audit log saw a change to Warden that did not come through the install service, or went quiet |
<!-- /hosting:eks -->
| [`R-missed-run`](R-missed-run.md) | `wardensec-deadman` paged, or a digest came back FAILED |
| [`R-run-forged`](R-run-forged.md) | `STATE_OVERWRITE_REFUSED`, `RUN_OBJECT_REWRITTEN`, `LEDGER_REWRITE`, `LEDGER_STREAM_FLOODED`, `RUN_RECORD_INVALID` or `STATE_OBJECT_REWRITTEN` paged: a run object or a run record is not what the run wrote |
| [`R-defend-path`](R-defend-path.md) | `DEFEND_PATH_CHANGED` paged: the identities that can change Defend's verifier or signer are not the ones A17 recorded |
| [`R-defend-selfcheck`](R-defend-selfcheck.md) | `DEFEND_RESIDUE`, `DEFEND_DRIFT`, `DEFEND_GUARD_ABSENT`, `PROTECTION_SQUATTED`, `DEFEND_BREAKGLASS_UNSIGNED`, `DEFEND_DEPLOYING`, `DEFEND_CONFIRM_UNSUBSCRIBED`, `GATE_SNS_SUBSCRIPTION_DECLINED`: residue while off, a Defend role's trust drifted, a missing guard, a squatter, an unsigned break-glass, Defend still being deployed, no confirmed subscription for the four words, or an SNS subscription request declined by the service |
| [`R-defend-audit`](R-defend-audit.md) | `DEFEND_UNLEDGERED_WRITE`, `DEFEND_UNCONFIRMED`, `DEFEND_IDENTITY_SPOOFED`, `DEFEND_VERIFIER_SILENT`, `DEFEND_REVERT_OVERDUE`, `DEFEND_WITNESS_CAPPED`, `DEFEND_VERDICT_SPLIT`, `PLAN_ATTACKER_CHURN`: a write no ledger entry holds, a call the trail does not show, a worn identity, a silent verifier, an overdue revert, a capped fan-out witness, a verdict the scanner does not accept, a signed step done over the attacker's changes |
| [`R-defend-verifier`](R-defend-verifier.md) | `DEFEND_DEVIATION`, `DEFEND_REVERT_STUCK`, `DEFEND_HOLD_UNDONE`, `DEFEND_FENCE_MISMATCH`, `DEFEND_POLICY_TAMPERED`, `DEFEND_LEDGER_BROKEN`, `DEFEND_ANCHOR_ROLLBACK`, `DEFEND_REVERT_HELD`, `DEFEND_PAUSED`, `DEFEND_CONFIRM_FAILED`, `DEFEND_ORDER_HELD`, `NIGHT_WATCH_FIRED`, `DEFEND_VERIFIER_DRIFT`, `DEFEND_LEDGER_TAMPERED`, `DEFEND_UNDONE`, `DEFEND_PROPOSAL_FALSE`, `DEFEND_FIRING_CONTRADICTED`, `DEFEND_K8S_GUARD_DRIFT`, `DEFEND_CAP_HIT`, `DEFEND_TARGET_GONE_EARLY`, `DEFEND_TRAIL_THROTTLED`, `DEFEND_TRAIL_BACKLOG`, `DEFEND_UNLICENSED`: the verifier's own alarms about its steps, and night watch's page |
| [`R-defend-contain`](R-defend-contain.md) | `CONTAIN_PIPELINE_SLOW` or `CONTAIN_SLOW`: Warden's own time from a detection to a plan is over its promise, or a plan you signed has not had its first steps take effect in five minutes |
| [`R-obs-run`](R-obs-run.md) | the notice mail named `TELEMETRY_MISSING`, `COUNTERS_BROKEN`, `STEP_NEAR_WALL`, `MEMORY_NEAR_LIMIT`, `SPEND_DAY_HIGH`, `SLO_BURN`, `TICK_SKIPPED` or `SWEEP_OVERRUN`: a run's own records, limits or service levels need a look |
| [`R-obs-sight`](R-obs-sight.md) | `FAMILY_UNOBSERVED_STREAK`, `FINDING_LOST_SIGHT`, `SCOPE_GAP_NEW` or `SCAN_BUDGET_TRUNCATED`: part of the environment went quiet because Warden stopped reading it, or is newly outside the watch |
| [`R-footprint`](R-footprint.md) | `FOOTPRINT_UNEXPECTED` or `FOOTPRINT_MISSING`: something wears the install's tag that no template declares, or a declared resource is gone |
| [`R-obs-analytics`](R-obs-analytics.md) | `ANALYTICS_GAP`: a closed day or month has no rollup that can be trusted |
| [`R-obs-plane`](R-obs-plane.md) | `OBSERVE_ALARM_DRIFT`, `NOTICE_UNSUBSCRIBED`, `OBS_METRICS_FORWARDED`, `OBS_ENDPOINT_DOWN`, `OBS_RECEIPT_EARLY`, `METRICS_UNSCRAPED`, `LOG_OVERRIDE` or `LABEL_REFUSED`: the alarms, the notice, the metrics endpoint or the log level are not as released |
| [`R-obs-notify`](R-obs-notify.md) | `REPORT_UNDELIVERED` or `REPORT_WITHHELD`: a report did not reach a target for 24 hours, or was not sent as built |
| [`R-custom-rules`](R-custom-rules.md) | `CUSTOM_RULE_BUDGET`, `CUSTOM_WINDOW_FULL`, `CUSTOM_RULE_NOISY`, `CUSTOM_RULE_INVALID`, `CUSTOM_RULE_STALE` or `CUSTOM_RULE_CHANGED`: a rule you or a pack wrote did not run as written |
| [`R-obs-export`](R-obs-export.md) | `EXPORT_FAILING`, `EXPORT_STALLED`, `EXPORT_TAMPERED`, `EXPORT_FORGED` or `EXPORT_FANOUT`: an export sink is failing, or holds what Warden did not send |
| [`R-deploy-calls`](R-deploy-calls.md) | a `watch-stacksets`, `watch-stackset-admin-role` or `watch-stack-calls` page: somebody other than the install service drove a StackSet, assumed the StackSets administration role, or operated a `wardensec-` stack |
<!-- hosting:ecs -->
| [`R-ecs-runtime`](R-ecs-runtime.md) | an ECS workload, protected execution role, schedule, or task override page, on an install that runs on ECS: somebody other than the install service changed, started or entered Warden's tasks, or used its ECS roles |
<!-- /hosting:ecs -->
<!-- hosting:eks -->
| [`R-move-instance`](R-move-instance.md) | Warden is moving to a new home cluster, or to a new hub account |
<!-- /hosting:eks -->
| [`R-flowlogs`](R-flowlogs.md) | turning the optional flow-log sensor on: launching `wardensec-flowlogs` by hand in the flow-log bucket's region, changing it, taking it away, or recovering it when its launcher is gone |
| [`R-upkeep`](R-upkeep.md) | the first week after an install, the maintenance calendar, a release to adopt or go back from, a release to move to before the first signature, or proving the dead-man alarm fires |
| [`SELF-revoke`](SELF-revoke.md) | Warden itself has to be taken away from whoever is holding it, in the order that works |

## Defend runbooks

Reached from the verifier's pager mail, the `/defend` page and its step pages. Each is for an approver.

| Runbook | When you reach for it |
|---|---|
| [`defend-undo`](defend-undo.md) | a step is still in force past its box (its revert held or stuck: [`R-defend-verifier`](R-defend-verifier.md)), or the verifier is gone and something it started must end: `warden defend undo --print` |
| [`defend-ledger`](defend-ledger.md) | the undo ledger is broken, tampered with or rolled back (see [`R-defend-verifier`](R-defend-verifier.md)) and does not verify; `warden verify --defend` |
| [`defend-drill`](defend-drill.md) | the install's one dry run per approver, a dry run after a change, or a dry run mail that said ACTED |

## Authority runbooks

Reached from the Approvers, Ledger and Recover pages of the console, or from [`R-01`](R-01.md)'s ledger table, whose
codes these pages explain in full. Each is for an approver: a person whose passkey signs decisions.

<!-- console:PASSKEY_RECOVERY -->
Use a spare passkey to revoke the lost one. If another approver still has a passkey, they can arrange removal and invite you again. If every approver passkey is lost, follow [the reinstallation procedure](R-new-generation.md). Open the runbook in your installed console to read the recorded recovery wait.
<!-- /console:PASSKEY_RECOVERY -->

| Runbook | When you reach for it |
|---|---|
| [`R-lost-key`](R-lost-key.md) | an approver lost a passkey, or every passkey: which door is open, and how long it waits |
| [`R-freeze`](R-freeze.md) | a passkey may be in the wrong hands, was cloned, or signed a burst you did not: stop it signing at once |
| [`R-standdown`](R-standdown.md) | somebody paused Defend, ended a standing order, vetoed a record, froze another approver or unenrolled a cluster without asking you |
| [`R-regenesis`](R-regenesis.md) | a recovery claim is pending, was refused or vetoed, or took effect |
| [`R-authority-stray`](R-authority-stray.md) | an object sits in the ledger bucket where no record belongs, or a record has a second version or a delete marker |
| [`R-new-generation`](R-new-generation.md) | every approver passkey is lost: the account administrator removes Warden and reinstalls it. Signed records stay locked for ten years. See [what stays after removal](R-new-generation.md). |
