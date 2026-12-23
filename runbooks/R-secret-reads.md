# V-018 — Secret-store reconnaissance

A burst of GetSecretValue calls can be a secret sync job or an unexpected set of reads by one identity.

1. Check whether the calling role and time match an approved sync job. Confirm the job was expected to read those secrets.
2. Open CloudTrail Event history in the finding's account and Region. Filter Event name to GetSecretValue around the finding's time. Compare the session issuer, source and secret identifiers with the job's records.
3. If the job cannot explain the reads, ask the account's incident responder to investigate the role session and check which secrets were accessed. Preserve the CloudTrail records and leave the case open while the reads are unexplained.
