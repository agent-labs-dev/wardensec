# Check signed record retention

The signed records bucket policy denies direct configuration reads from unlisted identities, including account administrators. Use the signed records bucket name and its Region. The state and spool buckets have different retention.

An auditor with the configured `Wardensec-Witness-Reader` role can read the configuration directly. Set `AUTHORITY_BUCKET` to the physical name of the hub stack's `AuthorityBucket` and `WARDEN_REGION` to the stack's Region. With that reader's session, run:

```sh
aws s3api get-object-lock-configuration --bucket "$AUTHORITY_BUCKET" --region "$WARDEN_REGION"
```

Check that `ObjectLockConfiguration.Rule.DefaultRetention.Mode` is `COMPLIANCE`. An administrator's own session cannot substitute for that reader.

If the reader role is unavailable, ask the hub account's audit operator to open CloudTrail Event history in that Region, filter Resource name to the signed records bucket, and open the latest successful PutObjectLockConfiguration event. Compare the bucket name and the recorded mode and retention. That event establishes what AWS accepted at that time. If it is unavailable, the configuration remains unverified.
