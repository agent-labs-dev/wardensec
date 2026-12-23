# R-run-forged — a run's record or its objects are not what the run wrote

Every run writes its objects once. The snapshot, the findings board, the cited evidence, the manifest, the post record
and the objects list go to the state bucket with `If-None-Match`, each with the SHA-256 of its bytes. The objects list
`runs/<run_id>.objects.json` names every one of them, with its SHA-256 and size. The run's ledger record seals the
list: `rc.objects_sha256` is the SHA-256 of the list's bytes. Nothing ordinary rewrites any of this. The bucket
refuses a put without `If-None-Match` under these prefixes, and it refuses a delete that names no version.

This step summary covers six codes today. The other record-chain codes join it as their checks land.

| Code | What it claims |
|---|---|
| `STATE_OVERWRITE_REFUSED` | When the run came to write one of its objects, the key already held other bytes. The run did not overwrite them. It finished as DEGRADED under this code, and its objects list names the bytes it meant to write. |
| `RUN_OBJECT_REWRITTEN` | The run before this one no longer matches its sealed objects list. Either the list is missing or does not hash to the record's seal, or a listed object is gone or has another checksum or size. The finding names that run and the first problem found. |
| `LEDGER_REWRITE` | A run's ledger stream holds a second record for that run, with other bytes, ingested after the first. The first record ingested is the one every reader uses. The finding names the stream's run id. |
| `LEDGER_STREAM_FLOODED` | A run's ledger stream holds more events than any run writes. The stream yields no record. The finding names the stream's run id. |
| `STATE_OBJECT_REWRITTEN` | A trusted state object (`aggregates`, `resolved_index`) was written between runs. Its current version is not the one the newest chained run recorded in its manifest's `trusted_state`, or that recorded version is gone or does not hash to the record. The run used the recorded version, so the edit changed nothing. The finding names the object and the version that is current now (`current`). High, not critical: nothing the run concluded rests on the edit. |
| `RUN_RECORD_INVALID` | A run id, or a record's `finished` time, lies ahead of the time AWS recorded it. Such a record is never a head and never counts for the run cadence. The finding names the stream's run id and says which (`future_run_id` or `future_finished`). |

All but `STATE_OBJECT_REWRITTEN` are critical. For the first two, the keys are the run's own, chosen when it started. Only a writer that
could see the bucket, and write to it, could have put bytes under one first or changed one since.

The three ledger codes need a write to the ledger log group. Only the hub role is granted one, so treat any of them
as the hub role, or an administrator of the hub account, writing outside a run.

Every step below is **read-only**. Set once per shell: `R=<home region>`, `B=<state bucket>`, `ID=<InstallId>`, `P="wardensec/$ID"`,
`RUN=<the run id the finding names>`.

## Is it real

Read the run's list and see whether it hashes to what the record sealed.

```sh
aws s3api get-object --region "$R" --bucket "$B" --key "$P/runs/$RUN.objects.json" /tmp/objects.json
sha256sum /tmp/objects.json
aws logs get-log-events --region "$R" --log-group-name "/wardensec/ledger/$ID" \
  --log-stream-name "$ID/$RUN" --start-from-head --query 'events[0].message' --output text \
  | jq -r .rc.objects_sha256
```

Then, for any key the finding counts, ask S3 what it holds, without reading the object.

```sh
aws s3api list-object-versions --region "$R" --bucket "$B" --prefix "<key>"
aws s3api get-object-attributes --region "$R" --bucket "$B" --key "<key>" \
  --object-attributes Checksum ObjectSize
```

A listed object holds one version, no delete marker, and the listed checksum and size. Anything else is the finding.

`warden verify --chain` walks the run chain to the first signature, read-only, if you want the wider picture.

## If it is real

- Treat the hub role as held by someone else. Read CloudTrail for `PutObject` on the key and note the principal.
<!-- hosting:eks -->
- Suspend the scanner's CronJob through the GitOps hand-off, not the cluster (`R-missed-run.md`, Suspended).
<!-- /hosting:eks -->
<!-- hosting:ecs -->
- If you need to pause scanning while you investigate, use the signed pause in [Settings, Watching](/settings#watching).
<!-- /hosting:ecs -->
- Revoke the hub role's sessions in the order [SELF-revoke](SELF-revoke.md) gives.
- Never "repair" history. Do not delete, copy over or re-upload the object. The versions and the record are the
  evidence.

## If it is not

The one innocent cause is a failed write. A run whose objects-list put failed finished as DEGRADED, with
`persist.step.failed` for step `objects` in its log. The next run then finds no list and raises
`RUN_OBJECT_REWRITTEN`. Confirm the failure in that run's log line before you close the finding. Nothing needs fixing;
the next run writes its own list.

For `STATE_OBJECT_REWRITTEN`, the innocent cause is a run that wrote the object and stopped before its ledger record
(`RUN_STOPPED`, or a run set aside, in the same digest). Its write is the current version; the next completed run
binds its own and the finding does not repeat. List the key's versions and match the current one's time to that run.

```sh
aws s3api list-object-versions --region "$R" --bucket "$B" --prefix "$P/aggregates/current.json"
```

For a ledger code, read the stream the finding names, whole and in ingestion order. Every event is evidence.

```sh
aws logs get-log-events --region "$R" --log-group-name "/wardensec/ledger/$ID" \
  --log-stream-name "$ID/$RUN" --start-from-head
```

## It is over when

The next run raises neither code, and every version of the keys the finding counted is explained by a principal you
know.
