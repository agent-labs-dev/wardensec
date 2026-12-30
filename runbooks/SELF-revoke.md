# SELF-revoke — revoking Warden itself

<!-- hosting:eks -->
Order is load-bearing: **AWS first** (effective regardless of Kubernetes), **delivery second**, **the ServiceAccount
last**. Never verify by testing a credential you hold; verify by watching the next run fail. Every AWS step is an AWS
administrator's step under their own identity with MFA; Warden never holds the deploy role and cannot revoke itself.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
Start with the account administrator. Preserve the current task, identity and CloudTrail records. Use [Install, Footprint](/install#footprint) to identify the exact installation and its resources.
<!-- /hosting:ecs -->


## Start in the console

Before an administrator revokes access, use the console to check which identities and resources may be affected.

1. **[Install, Where it lives](/install#where)** names who and what can change Warden: the identities, the roles
   and the delivery path. A name you do not recognize there is the first thing to write down.
2. **[Install, Health](/install#health)** and **[Install, Version](/install#version)** say whether the running image is
   the adopted release's. Record any mismatch before making changes.
3. **[The Ledger](/ledger)** shows what was signed lately and by whom. If you cannot account for a signature,
   treat the passkey as compromised. Follow [`R-freeze`](R-freeze.md) under [Settings, People](/settings#people).
4. **[Footprint](/install#footprint)** lists every resource the install runs, so nothing is left behind by memory.

If the doubt is about *people* and not about the scanner, stop here and use the signed records runbooks
([`R-lost-key`](R-lost-key.md), [`R-freeze`](R-freeze.md)); revoking the scanner does not revoke an approver.

## When

- A `wardensec-watch-*` pager you cannot attribute; any evidence of a foreign process holding a Warden session
  (trail `sessionIssuer` = a Warden role, `userAgent` not `wardensec/`, or `sourceIdentity` not `wardensec-run-*`);
  a live policy, trust document, binding or running image digest that is not what the release renders and that nobody
  you know changed, found by the comparison [`R-01`](R-01.md) walks by hand.
- A compromised writer to the repository or pipeline that delivers the workloads: treat as a Warden compromise.
- `SELF_DRIFT` and `IMAGE_UNVERIFIED` name some of these in the digest ([`R-01`](R-01.md) says which); do not wait
  for one.

<!-- hosting:eks -->
## 1. AWS (an administrator, under `<IAC_DEPLOY_ROLE>`, MFA)

1. Delete the Pod Identity association `wardensec/wardensec` on the hub cluster. New pods get no credential; cached
   credentials live up to 6 h on the node (step 4).
2. Attach an inline `Deny *` to `Wardensec-Hub-ReadOnly` and to every `<spoke_role_name>` (a StackSet update, or per
   account) that invalidates every session issued before now. The SCP `ProtectRoles` allows this only from
   `<IAC_DEPLOY_ROLE>` or a StackSet execution role.
3. Confirm the global watcher paged for the `PutRolePolicy` you just made (that is the watcher's own liveness check).

<details>
<summary>Expert commands: the association and the deny document</summary>

```sh
aws eks list-pod-identity-associations --cluster-name <CLUSTER> --namespace wardensec
aws eks delete-pod-identity-association --cluster-name <CLUSTER> --association-id <id>   # WRITES
```

```json
{"Version":"2012-10-17","Statement":[{"Sid":"RevokeOlderSessions","Effect":"Deny","Action":"*","Resource":"*",
  "Condition":{"DateLessThan":{"aws:TokenIssueTime":"<now, ISO 8601 UTC>"}}}]}
```

</details>

## 2. Delivery

- Stop the thing that applies the workloads. Where your own pipeline delivers them ([Install, Placement and
  console](/install#placement) says whether it does), remove the environment's own `wardensec` Application (or Flux
  Kustomization) from the pipeline's repository through its break-glass path; the root app prunes it and the
  resources-finalizer cascades the CronJobs. Deleting the rendered directory alone only breaks the sync: the
  Application and its CronJobs stay.
- Where the install service delivers them, the install service's own journal is the record, and removing the workloads is the
  Uninstall section of [Install](/install#uninstall), which an administrator runs; stopping the install service itself is step 1.
- A signed pause ([Settings, Watching](/settings#watching), Schedule) stops runs and is reversible, but it revokes
  nothing: it is not a substitute for step 1.
- Do not edit live objects: self-heal reverts them within seconds and the edit is lost; the Application must go away.

## 3. Cluster (members of `wardensec-breakglass`; every use is a V-025 finding)

- Only after the Application is gone: delete the `wardensec` ServiceAccount. Earlier, self-heal recreates it with a new
  UID and the name-keyed association (already deleted in step 1) would re-arm on re-creation; the **UID change is the
  real revocation**.
- Delete any running Job pod.

<details>
<summary>Expert commands: the ServiceAccount and the Jobs</summary>

```sh
kubectl -n wardensec delete serviceaccount wardensec   # WRITES; only after the Application is gone
kubectl -n wardensec delete jobs --all                  # WRITES
```

</details>

## 4. Node

- Replace the dedicated node group (Bottlerocket managed node group `wardensec`); cached hub credentials live up to
  6 h on the node. Update the node group to a fresh AMI, or delete and recreate it.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
## Account administrator recovery

In Amazon ECS, identify the Warden tasks and schedules from the install footprint. Preserve their definitions and the CloudTrail events for the task and its role. Use the approved administrator removal procedure in [R-new-generation](R-new-generation.md) if this installation must be withdrawn.
<!-- /hosting:ecs -->


## What Warden holds

<!-- hosting:eks -->
This is the **whole inventory** of what Warden holds, and the way out of each. Every value is a file mounted from a
Kubernetes Secret that External Secrets syncs from Secrets Manager; nothing is an environment variable; the hub role can
read none of them. Writers are `<OPERATOR_ROLE>` with `aws:MultiFactorAuthPresent=true`, or `<IAC_DEPLOY_ROLE>`; the
secret's resource policy denies everyone else and `SecretPolicyWatcherRule` pages on any policy change.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
The scanner reads its configuration values from Secrets Manager. See [Install, Footprint](/install#footprint) for the resources in this installation.
<!-- /hosting:ecs -->

| Value | Where it lives | Consumer | How it is rotated |
|---|---|---|---|
| `external_id` | secret `wardensec/<install id>/scanner` | the scanner (the watched account trust's discriminator) | on suspicion only. It is a discriminator, not a secret: change `ExternalId` on the watched account StackSet and the hub stack, then force-sync. Watched account not yet rolled fail as `FAILED(AccessDenied)` and `COVERAGE_GAP` until the StackSet finishes |
| `fingerprint_hmac_key`, `fingerprint_hmac_key_prev` | secret `wardensec/<install id>/scanner` | the scanner (keyed hashes) | only when the state bucket may have been read, by a two-key overlap run (below) |
| `embers.json` | secret `wardensec/<install id>/embers` | The scanner checks decoy identifiers against an existing signed registration. | [Retire the registration](../docs/DECOYS.md#retire-and-remove) in **Settings → Watching**, remove the planted resources, then reset the registry to `{"v":1,"embers":[]}`. For a mismatch, follow [`R-23`](R-23.md). |
| `notify_address`, `webhook_signing_key` | secret `wardensec/<install id>/push-staged` | the push step | never by hand: an approver signs the change under [Settings, Alerts](/settings#alerts) and the install service proves the value against its fingerprint and writes it. The scanner alone mounts it |
| The Cognito **app client secret** | inside Cognito and the load balancer; never in git, workload configuration or a mounted file | the console endpoint | a stack update: [`R-console-edge`](R-console-edge.md), "Rotate the app client" |
| A person's **temporary password** | Cognito, from the install service | one person, once | `warden door reissue <e-mail>`: [`R-console-edge`](R-console-edge.md), "Reset a lost factor" |

Two things Warden deliberately does **not** hold, so that nobody goes looking for a rotation that does not exist:
the approvers' **passkeys** (the ledger carries public keys, and the private half never leaves the approver's
device, so a lost device is a credential removed and a new one registered, not a secret rotated:
[`R-lost-key`](R-lost-key.md)), and any **long-lived AWS key**: every identity in this product is a role assumed
by a workload, a StackSet or a release job.

**Write a value from a file, never from an argument.** A secret on the command line is in the shell history and in
every process listing for the life of the call. Arm the cleanup before the file exists, so a failed call cannot leave
plaintext behind, and delete the file as soon as the step passes.

<details>
<summary>Expert commands: the two-key overlap rotation of the fingerprint key</summary>

Keyed hashes (`stable_id_h`, `arn_h`, `access_key_h`, fingerprints) are HMAC-SHA256 under this key; rotating it churns
every keyed hash unless one run sees both keys. Under `<OPERATOR_ROLE>` with MFA, in one shell:

```sh
umask 077
trap 'shred -u /dev/shm/scanner.json 2>/dev/null || rm -f /dev/shm/scanner.json' EXIT INT TERM
# the file holds {"external_id":"<current>","fingerprint_hmac_key":"<new: openssl rand -base64 32>","fingerprint_hmac_key_prev":"<old>"}
aws secretsmanager put-secret-value --secret-id wardensec/<install id>/scanner --secret-string file:///dev/shm/scanner.json
<!-- hosting:eks -->
kubectl -n wardensec annotate externalsecret wardensec-secrets force-sync=$(date +%s)
<!-- /hosting:eks -->
```

The next run recomputes the hashes under both keys, re-binds suppressions and re-keys the aggregates in memory; the
manifest records the new `fingerprint_key_id`. After that run reports `COMPLETE`, write the secret again without
`fingerprint_hmac_key_prev` and let the scanner pick up the new value. A second run with `_prev` present is harmless; a run with neither the
old key nor `_prev` after a rotation reports every finding as new (loud, not silent).

</details>

After any rotation the next digest posts (the dead-man stays quiet), `SecretPolicyWatcherRule` did **not** page (values
changed, policies did not), and the footer shows the expected `fingerprint_key_id`.

## 5. Pins

- Rotate `external_id` through the watched account StackSet and the hub stack as the table says, and the fingerprint key only if
  the state bucket was readable by the attacker.
- If you suspect tampering with the console endpoint, follow “Tampering” in [R-console-edge](R-console-edge.md) to reissue it.

## 6. Verify

<!-- hosting:eks -->
- Watch Warden's own next scheduled run **fail** (exit 64 at boot: no credential, no association) and the dead-man
  alarm `wardensec-deadman` fire after its window of hourly periods with no finished full scan (25 hours by default).
  [Runs](/runs) shows the failure. [`R-missed-run`](R-missed-run.md) explains the alarm.
<!-- /hosting:eks -->
<!-- hosting:ecs -->
- Check that the named Warden ECS tasks stopped and that their schedule is disabled. Read the ECS events and CloudTrail to confirm the result.
<!-- /hosting:ecs -->

- CloudTrail, looked up by the hub role's ARN in the hub region and `<GLOBAL_REGION>`: no `AssumeRole` after the
  revocation timestamp.
- Never test a credential you hold to "see if it still works".

<details>
<summary>Expert commands: the CloudTrail lookup</summary>

```sh
aws cloudtrail lookup-events --lookup-attributes AttributeKey=ResourceName,AttributeValue=<hub role ARN> --region <hub region>
aws cloudtrail lookup-events --lookup-attributes AttributeKey=ResourceName,AttributeValue=<hub role ARN> --region <GLOBAL_REGION>
```

</details>

## Re-arm

<!-- hosting:eks -->
Reverse order: new node group, then secrets seeded, then the `SELF-revoke` inline denies removed through the stacks,
then the workloads delivered again (`warden refresh`, or your pipeline's Application restored), then the
association recreated by the hub stack. The first run is a `BOOTSTRAP` with `baseline_status: NONE` (the previous chain
is retained in the bucket; the ledger records the gap).
<!-- /hosting:eks -->
<!-- hosting:ecs -->
Follow [R-new-generation](R-new-generation.md) if the account administrator replaced the install. Check the first scan and record the retirement of the old install.
<!-- /hosting:ecs -->
