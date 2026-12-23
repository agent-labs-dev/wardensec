# R-new-generation — every approver passkey is lost

If every approver passkey is lost, ask the account administrator to remove Warden and reinstall it. Signed records stay locked for ten years from each write. Check what stays with warden footprint --after-uninstall.

Use the [administrator removal procedure](../docs/operations.md#administrator-removal). Preserve the retained ledger and removal record. Complete removal and verify it before installing again.

After the first signature on the new install, follow the setup reminder. Add a spare passkey on a separate device. If an approver still holds a live passkey in the original install, use the [lost-key procedure](R-lost-key.md) for that approver instead.

## What stays after removal

- The findings bucket (`StateBucket`) keeps versions for the chosen retention period. The signed records bucket (`AuthorityBucket`) keeps each version for ten years. S3 Object Lock in COMPLIANCE mode prevents deletion even by the account root until each date passes. A legal hold can extend protection.
- Both names contain the old `InstallId`. A fresh installation draws another ID and leaves the old versions and storage charges in place.
- The stack retains `LedgerLogGroup`, which the signed removal plan then deletes. `LedgerKey` and its alias remain for an administrator to review. Check for other uses before scheduling key deletion. S3 encrypts the buckets independently.
- The administrator removes the `SecretsKey` alias and schedules the key for deletion. Check the pending deletion date in KMS.
- The deployment journal, artifacts and their custody policies stay with the deployment custodian. Review retained access logs before removing them.

## Who can recover each stack

<!-- console:STACK_EXECUTION -->
Open this runbook in your installed console for the execution and recovery roles for your hosting mode. For account administrator recovery, see [Administrator removal](../docs/operations.md#administrator-removal).
<!-- /console:STACK_EXECUTION -->
