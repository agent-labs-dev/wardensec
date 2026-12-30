# Decoys

Decoys are bait. A decoy is a resource no legitimate workload uses. Warden creates an IAM user with an access key, an IAM role and a Secrets Manager secret on EKS and ECS installations.

Each decoy is named like the resources the account already has. When the account has too few names of one kind to copy, Warden skips that kind and says so before you confirm. An account whose people sign in only through IAM Identity Center has few or no IAM users, so it usually gets a role and a secret.

The secret costs about $0.40 a month at the us-east-1 list price. The IAM user and role are free.

1. In the hub account and Region, run `warden embers create` from a terminal with the adopted release. Review the creation summary and confirm. Keep the cleanup identifiers private.
2. After the next full scan, open **Settings → Watching**. Review the proposed types and count, then sign the registration. Place bait only after the signed set is active.
3. Review decoy touches in Findings and the live-event lane. The hub-region lane receives named value reads and role assumptions. The scan checks its configured CloudTrail sources and reports gaps where it could not read.

Warden compares salted hashes against the signed set. A missing, unreadable, or inconsistent registry raises `EMBER_SET_MISMATCH`. The signed hashes still match touches. On EKS, External Secrets refreshes the mounted registry. On ECS, each scanner task receives the registry at startup and publishes hashed matching data for the running lane.

## Drills and exceptions

From **Settings → Watching**, sign a decoy drill for selected decoys, an exact IAM user, IAM role or role session ARN, and a UTC window of up to 30 minutes. Wait for the change to take effect before practicing. A covered touch is recorded as a drill. Touches by other principals during that window keep their alarm severity.

A signed read exception covers only secret or parameter value reads by the specified principal until its UTC end. Credential use, role assumption, and changes to decoys keep their alarm severity. Both controls use the time AWS recorded for the call.

## Retire and remove

1. Review retirement in **Settings → Watching**. Warden may ask for a scan to measure the change before signing. Wait for the signed retirement to take effect.
2. In the hub account, remove the planted bait. Using the identifiers shown during creation, delete the decoy access key and then its IAM user, delete the decoy role, and schedule deletion of the decoy secret.
3. After those resources are removed, have the administrator clear the hub registry with the command Warden prints. Leave the registry itself in place.

Do step 3 last. It erases the only record of which resources are decoys. Run `warden embers create` while a set is recorded and it changes nothing and prints the command for this install:

```sh
aws secretsmanager put-secret-value --region <region> \
  --secret-id wardensec/<install-id>/embers \
  --secret-string '{"v":1,"embers":[]}' \
  --client-request-token <token>
```

Copy the whole command, token included. Setup and uninstall do not read the registry's value. They read its version metadata. The token is made from the registry's current version and becomes the ID of the version the command writes, so Warden treats a registry whose current version has that ID as cleared. The ID shows that the write used the printed token. It does not prove what the write contained, so do not change the `--secret-string`.

Repeating the command changes nothing. If you cleared the registry another way, Warden still treats it as holding a set. Run the printed command once to finish.

After the registry is cleared, `warden embers create` can make a new set.

## If the registry is scheduled for deletion

A registry scheduled for deletion in Secrets Manager may still hold the only record of live decoys. While it is, `warden embers create` creates nothing and `warden uninstall` stops.

If any decoy may still exist, restore the registry:

```sh
aws secretsmanager restore-secret --region <region> --secret-id wardensec/<install-id>/embers
```

Then delete the decoys and run the same Warden command again. If the registry still records a set, Warden prints the command that clears it.

If you are uninstalling and have confirmed that every decoy is deleted, you can instead wait until AWS finishes deleting the registry, then run `warden uninstall` again. An install without its registry cannot make new decoys.

## Before you uninstall

Delete the decoys first. Removing the hub deletes the registry, and decoys carry no Warden tag, so nothing could find them afterwards.

`warden uninstall` stops while the registry holds a set or is scheduled for deletion, or when it cannot read the registry's metadata. It checks before it asks you anything, and again before each request that can delete the hub. For a recorded set it prints the number and types from the signed registration, the steps above and the exact command. Without a signed registration it cannot tell how many decoys there are, and says so. `warden uninstall --preview` prints the same steps and still issues the preview. Clear the registry before you sign the removal, because a signed removal can expire while you work.

The same check covers an install that stopped before its first signature, if its hub stack still exists. Nothing is signed yet, so Warden cannot tell how many decoys there are. If the hub's own creation failed and rolled back, and the registry was never written, its scheduled deletion does not stop the uninstall.

Two cases need your own records:

- If `warden embers create` reported that it could not confirm the registry write, the resources exist but the registry may still be empty. Uninstall cannot detect them. Delete them with the identifiers that command showed.
- `warden footprint --after-uninstall` searches by tag, so it cannot find decoys.

Under CloudTrail LookupEvents, the daily run uses a scheduled key check that looks up every active access key on its sweep list. It reads up to 200 keys per account in shuffled order and reports omitted keys as a coverage gap. The change check does not read that list, so it checks no keys. It can still detect key use in the events it reads.

## Public source and decoy naming

The naming code in [src/install/embers.ts](../src/install/embers.ts) samples existing resource names. Warden detects touches by matching registered hashes. Anyone with access to the creation events or the stored identifiers can recognize a decoy.
