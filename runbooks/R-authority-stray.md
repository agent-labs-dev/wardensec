# R-authority-stray — something is in the ledger bucket that no ledger writer wrote

The ledger bucket holds Warden's signed decisions, one write-once object per position at `r/<12 digits>.json`.
Only the ledger writer may write it, and it writes only records the kernel admits. Every object is kept ten years under
COMPLIANCE retention. So anything else in the bucket was put there by a party that controls the hub account, and every
reader of the ledger sees it.

| Code | What it claims |
|---|---|
| `AUTHORITY_STRAY` (critical) | an object sits where no record belongs: a key outside `r/<12 digits>.json`, a multipart upload, another storage class, an object over the size cap, or bytes that are no record. One finding per object, once; the Ledger page lists it afterwards without paging again |
| `AUTHORITY_TAMPERED` (critical) | a record key holds a second version or a delete marker, or a record is kept for less than ten years |

A stray is listed and never read as a record, so it cannot change a decision. What it does change is time: every stray,
extra version or delete marker written inside a waiting record's lock moves that lock to 24 hours after it. The party
that can write strays is the party that would gain from delaying a lock, so the lock waits.

## Read first (all read-only)

1. The console's **Ledger** page, section *Strays*: where, the key and version id (fenced: they are a stranger's text),
   when it was written and why it is a stray.
2. Keep the evidence before anything moves: `warden authority export --out <file>`. The file holds every object
   version with its bytes and a hash over the whole; `warden authority verify --from <file>` folds it again
   anywhere, with no account.
3. Who wrote it: the bucket's CloudTrail data events (`PutObject`, `DeleteObject`, `CreateMultipartUpload`) for the
   key, if your trail records S3 data events; otherwise the management events on the bucket's policy and Object Lock
   configuration (`PutBucketPolicy`, `PutObjectLockConfiguration`), and who assumed the hub's deploy role.
4. Whether the bucket is still as released: `warden footprint` lists every resource the install runs, from the newest
   full scheduled check's inventory, then the drift from what the release expects.

## Decide

- **The writer is the ledger writer's own role.** It should not happen: the ledger writer writes only admitted records at free
  positions. Keep the export and report it through your security contact.
- **The writer is a person or a pipeline in your organization.** Somebody with the hub's deploy role wrote to the
  bucket. Nothing they wrote counts, but they could write again: find out why, and narrow who holds that role.
- **The writer is unknown, or the bucket policy changed.** Treat the hub account as entered. Go to
  [`SELF-revoke`](SELF-revoke.md) for the order of what to take away.

## Fix

There is nothing to clean up, and no step here deletes anything. The stray stays in the bucket for its retention and
on the Ledger page for good; the finding does not page twice. Restoring the bucket policy is a hub stack update
through setup, which records that it did. Pending records whose locks were extended simply wait longer; if a lock that
matters is being held off by repeated strays, the strays are the incident, not the lock.
