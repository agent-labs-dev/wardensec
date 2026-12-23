import type { KubeDeleter } from "../../gate/retire/kube.js";

/** The Lease the live-event reader takes at run time (src/lane/lease.ts). */
export const LANE_LEASE = "wardensec-lane";

/**
 * No chart object owns the lane Lease and retire cannot delete it, so it outlives the chart. Both administrator removals
 * delete it here by exact name, UID and version, only when it carries the lane's labels and names no other install in
 * this install's own namespace. Any other Lease stays, and the namespace inventory names it.
 */
export async function removeLaneLease(
  client: Pick<KubeDeleter, "lease" | "deleteLease">,
  namespace: string,
  install: string,
  pause: () => Promise<void>,
  beforeWrite?: () => void,
): Promise<void> {
  const lease = await client.lease(namespace, LANE_LEASE);
  if (lease === null || lease.terminating || lease.part !== "wardensec") return;
  const { app } = lease.labels;
  if (app !== LANE_LEASE || (lease.install !== undefined && lease.install !== install)) return;
  await client.deleteLease(namespace, LANE_LEASE, lease.uid, lease.version, beforeWrite);
  for (let attempt = 0; ; attempt++) {
    const current = await client.lease(namespace, LANE_LEASE);
    if (current === null) return;
    if (current.uid !== lease.uid) throw new Error(`Lease ${namespace}/${LANE_LEASE} was replaced during removal.`);
    if (attempt >= 60)
      throw new Error(`Deletion of Lease ${namespace}/${LANE_LEASE} is still pending. Rerun the same cleanup command.`);
    await pause();
  }
}
