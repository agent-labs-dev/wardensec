# R-obs-export — an export sink is failing, or what reached it is not what Warden sent

On ECS/Fargate and EKS, the scanner exports committed findings to the targets approvers sign in
`export.targets`. Each target sets a minimum severity and one or more formats. The run delivery record lists
each target and format with sent, refused, unconfirmed and skipped counts.

This release raises only `EXPORT_FANOUT` by itself. It does not alert on a failed, stalled, changed or forged export, so
check the delivery record regularly.

| Sink | Formats and destination |
|---|---|
| Files | OCSF, ASFF, CSV or JSONL in the installation's S3 spool, under `exports/<install id>/<run id>/<target id>/` |
| Security Hub | ASFF imported in the hub account and Region. Requires the hub setting `ExportSecurityHub`. |
| EventBridge | OCSF on the hub account's default bus, with source `wardensec.watch` and detail type `Warden Finding`. Requires the hub setting `ExportEventBridge`. |

## Do this first

1. Open [Runs](/runs) and read the affected run's delivery record. Note the target, format, outcome and reason.
2. Compare the target with the signed setting in [Ledger](/ledger). An empty export can be expected when no
   findings meet the threshold. A run that could not commit its findings skips export.
3. Read the destination in the hub account and Region. For S3, look under the affected run's prefix. For Security Hub
   or EventBridge, check the destination and the corresponding CloudTrail records that your trail captures.

## `EXPORT_FAILING`

Check refused and unconfirmed counts in the run delivery record. For a refusal, verify the hub setting and grants
for the signed sink. For a partial or unconfirmed delivery, check the recorded reason and read the destination before
assuming which entries arrived. Confirm the next eligible run's delivery at the destination.

## `EXPORT_STALLED`

Compare the last successful delivery with later scanner runs. Check whether runs completed, had eligible findings
and reached the export step before their deadline. Use [the run health procedure](R-obs-run.md) if runs have stopped
or are repeatedly cut short. Confirm that a later eligible run delivers to the target.

## `EXPORT_TAMPERED`

If the finding names a delivery integrity mismatch, keep the affected run and destination records for review.
Compare the received record with the scanner's committed finding and check the destination audit trail for changes.
Ask downstream operators to hold the affected copy until the mismatch is explained.

## `EXPORT_FORGED`

If a finding or event claims to be Warden's, compare it with the committed run and its delivery record. Read
CloudTrail for the relevant Security Hub imports or EventBridge writes where those calls are logged. Tell downstream
operators which entries are suspect and review which principals can publish to the destination.

## `EXPORT_FANOUT`

A rule on the default EventBridge bus can forward Security Hub imports outside the account. Review its owner,
pattern and targets. Use the hub Region for `R`.

```sh
aws events list-rules --region "$R" --event-bus-name default --query 'Rules[].[Name,State,EventPattern]' --output text
aws events list-targets-by-rule --region "$R" --event-bus-name default --rule <rule name> --query 'Targets[].Arn'
```

Run the second command for each rule whose pattern can match Security Hub findings. The account number in each target ARN
shows where they go. Confirm that your organization authorized every target outside this account. If nobody did, treat it
as a data leak: record the rule and its targets, then disable the rule.
