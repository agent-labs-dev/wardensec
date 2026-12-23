// One historical outcome per standing firing. Later expiry or undo does not change what the initial action achieved.
export type FiringState = "pending" | "frozen" | "failed" | "unverified";

export function firingResults<T extends Readonly<Record<string, unknown>>>(entries: readonly T[]) {
  const results = new Map<string, { state: FiringState; entry: T }>();
  for (const entry of entries) {
    const ref = entry.act_hash;
    if (typeof ref !== "string") continue;
    const prior = results.get(ref);
    if (entry.kind === "standing_fired" && entry.firing !== undefined) results.set(ref, { state: "pending", entry });
    if (prior === undefined || prior.state === "frozen" || prior.state === "failed") continue;
    if (entry.kind === "read_back_ok") results.set(ref, { state: "frozen", entry });
    if (entry.kind === "read_back_failed") results.set(ref, { state: "unverified", entry });
    if ((entry.kind === "step_failed" && prior.state === "pending") || entry.kind === "compensated")
      results.set(ref, { state: "failed", entry });
  }
  return results;
}
