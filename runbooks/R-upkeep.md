# R-upkeep — first-week checks, maintenance and release upgrades

Start at [Install, Health](/install#health). Its first line gives the overall verdict: whether Warden is working.
Each check tile below shows "OK", "Look", "Failing" or "Not checked". A tile can also show "Not due yet", "Running",
"No current list" or "no data".
[Install, Version](/install#version) lists the installed release and available updates. If you use the
**Expert commands** below, set `R=<home region>` once per shell.

## The first week

1. **Test the dead-man alarm** and confirm that the message reaches each intended recipient (next section).
2. **Review exceptions** under [Settings, Exceptions](/settings#exceptions). New installations start with none.
   An exception is bound to a finding's fingerprint **and** the hash of the cited material, never to a name
   pattern: if the evidence changes, the finding comes back as CHANGED even while it is quieted. Every one ends, at most
   90 days after it was signed, and the digest names the ones ending within 7 days. A malformed entry is dropped and
   reported as `CONFIG_INVALID`, never silently kept; entries that match no current finding are counted in one
   `SUPPRESSION_ORPHAN` line, so review and remove those entries ([`R-01`](R-01.md)). For rules that cannot be
   silenced, fix the reported issue.
3. **Compare the next full scan with the baseline.** Unchanged findings appear as `PERSISTING` and count
   toward the daily summary. The weekly board appears on the digest weekday (Monday by default). It lists every
   open CRITICAL and HIGH finding, its age, counts by rule and exceptions ending within 30 days. Use the next scheduled scan to check a fix.

See the [installation guide](https://wardensec.ai/docs/install) for findings to expect on a first install.

## Prove the dead-man alarm fires

Check the subscriptions, the metric and delivery separately. Run only one installation per environment. The filters, metric,
alarm and Pager topic have fixed names. [Install, Health](/install#health) shows the alarm status.

**(a) Is anyone subscribed?** An email subscription that reads `PendingConfirmation` still needs its recipient to
confirm it. Check the other subscriptions separately. [Install, AWS checks](/install#checks) can read Pager and Notice
email subscription counts.

**(b) Does the metric count full scans?** `WardensecRan` counts full runs whose state is not `FAILED`,
whether or not a notification was sent. Each such run adds 1 to the hourly sum. If the sum stays at zero,
check the metric filter on the ledger log group. A missed full run counts as silence for that hour.

**(c) Does an alarm reach a human?** Test the Pager route after setup and after any route change. This test exercises
the alarm action, topic and inboxes. Use the metric read above to check that a finished run reached the alarm's input.

1. An AWS administrator needs `cloudwatch:SetAlarmState` on `wardensec-deadman` and read access to the alarm and its
   history. In the hub account and Region, verify the alarm is healthy (`OK`), actions are enabled, and its ALARM
   action targets the intended Pager topic. If any prerequisite fails, stop. A firing alarm needs
   [the missed-run procedure](R-missed-run.md). Never clear or reset an alarm to make a test possible.
2. Tell the intended recipients to expect a test. Recheck the prerequisites immediately before testing. Record the
   UTC start time and set the alarm state to `ALARM` once, with that time in the test reason.
3. In CloudWatch alarm history, find the new test state change by its time and reason. Check the Pager topic action
   recorded for that event. A successful action confirms delivery to the topic only. Ask every intended recipient to confirm
   that the message from this test reached their inbox. If any message is missing, the test did not prove that route.
4. Wait for ordinary CloudWatch evaluation and verify in alarm history that it resumed and returned the healthy
   alarm to `OK`. If the alarm stays in `ALARM` or a real breach appears, follow the missed-run procedure.
   Warden cannot record this test or see who received it.

<!-- hosting:eks -->
**(d) Do the two DNS alarms count Warden, or the cluster?** `wardensec-dns-nxdomain` and
`wardensec-dns-long-qname` match the Resolver query log on `WardensecSourceAddressPrefix`. They mean something only
where that prefix matches Warden's lookups and nothing else. On a shared cluster it usually cannot: pods take
addresses from the whole node subnet, and they resolve through CoreDNS, so the Resolver logs CoreDNS's address and not
the pod's. If the busiest source addresses are CoreDNS pods or other workloads, the alarms are counting the cluster, and
one of them is in `ALARM` most of the day. Turn DNS alarm paging off in **Install > Parameters** (`DnsAlarmsPage` = `false`): both alarms stay in
CloudWatch, still evaluating, with no action. Do not raise the thresholds, and do not unsubscribe the pager to stop the
mail: the dead-man is on the same topic.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
Check that the DNS source prefix covers only the Warden ECS tasks. Compare query-log source addresses against task network interfaces before enabling paging.
<!-- /hosting:ecs -->

<details>
<summary>Expert commands: the subscription, the metric, the alarm test and the DNS sources</summary>

```sh
out() { aws cloudformation describe-stacks --stack-name wardensec-hub --region $R \
          --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
LEDGER=$(out LedgerLogGroupArn); LEDGER=${LEDGER#*:log-group:}; LEDGER=${LEDGER%:*}
PAGER=$(out PagerTopicArn)

aws sns list-subscriptions-by-topic --region $R --topic-arn $PAGER \
  --query 'Subscriptions[].[Protocol,Endpoint,SubscriptionArn]' --output table
aws cloudwatch get-metric-statistics --namespace Wardensec --metric-name WardensecRan \
  --start-time $(date -u -d '2 days ago' +%FT%TZ) --end-time $(date -u +%FT%TZ) \
  --period 3600 --statistics Sum --region $R --query 'sort_by(Datapoints,&Timestamp)[-5:]'
aws logs describe-metric-filters --log-group-name $LEDGER --region $R \
  --query 'metricFilters[].[filterName,filterPattern]' --output text
aws cloudwatch describe-alarms --alarm-names wardensec-deadman --region $R \
  --query 'MetricAlarms[0].[EvaluationPeriods,Metrics,TreatMissingData,StateValue,ActionsEnabled,AlarmActions]'
# Run only after verifying the prerequisites in (c).
TEST_AT=$(date -u +%FT%TZ)
aws cloudwatch set-alarm-state --alarm-name wardensec-deadman --state-value ALARM \
  --state-reason "Pager test $TEST_AT" --region $R
aws cloudwatch describe-alarm-history --alarm-name wardensec-deadman --start-date "$TEST_AT" --region $R
aws cloudwatch describe-alarms --region $R --alarm-names wardensec-dns-nxdomain wardensec-dns-long-qname \
  --query 'MetricAlarms[].[AlarmName,StateValue,length(AlarmActions)]' --output text
<!-- hosting:eks -->
kubectl -n kube-system get pods -l k8s-app=kube-dns -o wide
<!-- /hosting:eks -->
```

The alarm's window is `EvaluationPeriods` of `Period` seconds with `TreatMissingData` set to `breaching`: `[25, 3600,
"breaching", ...]` is about 25 hours without a completed full run that counts toward the metric.

</details>

## The maintenance calendar

Schedule the monthly and quarterly checks when you install Warden. The last column shows which tasks
raise an alarm and which require a manual check.

| What | When | How | What tells you if nobody does |
|---|---|---|---|
| A newer release | when [Install, Version](/install#version) lists one | Version shows the trust delta and the custody; an approver chooses Adopt; `warden --root-sha256=<root-sha256> upgrade --to <release> --plan` shows the plan first | the advisory feed raises a warning for known flaws in the release you run; nothing else tells you one exists |
| The stacks, against the release you adopt | at every adoption that ships new templates | the install service plans and applies them in order; read the capability diff first ("A release to adopt", below, and `ReviewedCapabilities`) | the plan shows the diff before anything applies; after you adopt, nothing tells you whether you read it |
| Exceptions | every one ends within **90 days**; there is no renew-forever | [Settings, Exceptions](/settings#exceptions): Renew, or End | the digest's delta line names the ones ending within 7 days and the board lists 30. Nothing renews automatically: an ended exception means the finding returns at full severity |
| The people | whenever anyone joins or leaves | [Settings, People](/settings#people) (Invite, Remove); [`R-console-edge`](R-console-edge.md) | [Install, Door](/install#door) shows a sign-in without a roster record. **Nothing tells you** that somebody left and nobody removed them |
| A spare passkey for every approver | once at onboarding, and whenever a device is replaced | [Settings, People](/settings#people), Add a passkey | **Nothing tells you:** an approver with one passkey on one device is one loss from [`R-lost-key`](R-lost-key.md) |
| The licence | before it expires | [Settings, Licence](/settings#licence), Add licence | `LICENSE_EXPIRING` at 30, 14, 7 and 1 days; watching never stops, only changes and Defend do |
| The certificate carrying both host names | automatic, while the delegation resolves | nothing, unless it pages: [`R-console-edge`](R-console-edge.md), "The certificate is close to expiry" | `wardensec-edge-certificate-expiry` pages at 21 days, and after three days with no reading at all. This is the one long-fuse failure the product does watch |
| IAM Access Analyzer spend | monthly, at the bill | keep an existing analyzer and set `CreateUnusedAccessAnalyzer=false`, or accept the line | **Nothing tells you:** the line is unbudgeted and priced per role and user analyzed per account |
| State bucket storage | at the bill, and once at install | `StateRetentionDays` is the only lever, and it cannot be lowered afterwards for objects already written | **Nothing tells you:** COMPLIANCE retention cannot be shortened by anyone, so the bucket and its bill outlive the install by up to that many days |
| `external_id`, `fingerprint_hmac_key` | on suspicion only, never on a clock | [`SELF-revoke`](SELF-revoke.md), "What Warden holds" | not applicable: rotating these on a schedule buys nothing and the HMAC rotation churns every keyed hash |
| The dead-man, after any move or rebuild | after [`R-move-instance`](R-move-instance.md), or any change of the account or the pager | the section above | a broken metric filter or delivery route can leave you unaware of a missed scan |

## A release to adopt, and going back

For an installation with a first signature, check the plan with
`warden --root-sha256=<root-sha256> upgrade --to <release> --plan`. If the installer requires a base update,
an AWS administrator reviews `warden --root-sha256=<root-sha256> base-update --to <release> --plan`
before running `warden --root-sha256=<root-sha256> base-update --to <release>`.

Review the changes to permissions and signing custody under [Install, Version](/install#version) before choosing
**Adopt**. The install service monitors console health for 30 minutes. If the console fails, the service
restores the previous adopted release when the rollback rules permit it and notifies the owner. If it cannot
verify health or restore that release, it holds the change for review. For a manual rollback,
`warden --root-sha256=<root-sha256> rollback --to <release>` shows the plan before asking for confirmation.

What a release can change is the install's own artifacts: `wardensec-address`, `wardensec-edge`, `wardensec-hub`,
`wardensec-hub-global`, `wardensec-gate`, the `wardensec-spoke` StackSet, the runtime stack
(`wardensec-ecs` on ECS or `wardensec-cluster` where Warden manages EKS resources), the enabled Defend stacks
(`wardensec-defend` and `wardensec-member-defend`), and the organization documents `infra/org/scp-wardensec-guard.json`
and `infra/org/rcp-wardensec-nodata.json`. Two stacks record what was reviewed: `wardensec-hub` and `wardensec-edge`
carry a `ReviewedCapabilities` parameter; `wardensec-hub-global` and the watched account StackSet carry no `ReviewedCapabilities`,
so a capability change reaches them only through the diff you read before you adopt.

<details>
<summary>Expert commands: the capability diff and a stack updated by hand</summary>

A reviewer with this repository reads what a release changes in what Warden may do, against the version you run:

```sh
npm run capabilities -- --release <vX.Y.Z> --base tools/__fixtures__/capabilities.golden.json
```

It prints "no change to what Warden may do", or one line per change. CloudFormation applies the hub stacks in a scoped deploy
window using `Wardensec-Deploy` or `Wardensec-DeployV2`. The `wardensec-iac-deploy` role has no identity policy. When an administrator has to update a stack by hand,
`aws cloudformation deploy` keeps the parameters you leave out: it sets `UsePreviousValue=true` for each one the caller
did not name, so an omitted parameter keeps the value the stack is running. For a parameter that is `NoEcho`, `describe-stacks` hands back asterisks. Never re-send those asterisks: a literal `****` is a value. Neither
the hub nor the watched account has a `NoEcho` parameter any more, so this stays a rule about the next one.

</details>

## A new release before the first signature

An installation without a first signature cannot upgrade in place. If setup reports
`UPGRADE_BEFORE_FIRST_SIGNATURE`, do not reopen the setup window or attach deployment policies by hand.

1. To move to the new release, have the account administrator run `warden uninstall`. Review the removal plan
   and confirm the installation ID. Check [what stays after removal](R-new-generation.md) before starting over.
   Signed records, if any, stay locked for ten years from each write.
2. After removal, run `warden --root-sha256=<root-sha256> setup --to <release>`. Online setup checks the
   publication age of the selected release. For offline setup, first run
   `warden --root-sha256=<root-sha256> bundle fetch --to <release>` on a connected machine and use the
   pinned setup command it prints.
3. Review the new installation plan with `warden --root-sha256=<root-sha256> setup go --to <release>`.
   For individual steps, first review each step in the new setup. Use the hash from that review in
   `warden --root-sha256=<root-sha256> setup do --to <release> --step <id> --plan-sha <hash> --yes`.

## Related pages

[`R-move-instance`](R-move-instance.md) for a new cluster or a new account, [`R-missed-run`](R-missed-run.md) for a run
that did not happen, [`R-console-edge`](R-console-edge.md) for the people and the console endpoint, and
[`SELF-revoke`](SELF-revoke.md) for taking Warden away from whoever holds it.
