# Decoys

Decoys are bait. A decoy is a resource no legitimate workload uses. Warden creates an IAM user with an access key, an IAM role and a Secrets Manager secret on EKS and ECS installations.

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
3. After those resources are removed, have the administrator reset the hub registry at `wardensec/<install-id>/embers` to `{"v":1,"embers":[]}`. Leave the registry itself in place. The creation command permits one recorded set per install.

Under CloudTrail LookupEvents, the daily run uses a scheduled key check that looks up every active access key on its sweep list. It reads up to 200 keys per account in shuffled order and reports omitted keys as a coverage gap. The change check does not read that list, so it checks no keys. It can still detect key use in the events it reads.

## Public source and decoy naming

The naming code in [src/install/embers.ts](../src/install/embers.ts) samples existing resource names. Warden detects touches by matching registered hashes. Anyone with access to the creation events or the stored identifiers can recognize a decoy.
