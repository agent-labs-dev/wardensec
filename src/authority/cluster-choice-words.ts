import type { PolicyChange } from "./kernel/policykeys.js";

/** The first signature's Watch cluster selection, independent of the enrolled readers and Defend scope. */
export function clusterChoiceWords(policy: readonly PolicyChange[]): string {
  const v = policy.find((p) => p.key === "scope.clusters")?.value;
  if (v === undefined || typeof v !== "object" || v === null || Array.isArray(v)) return "Clusters: All of them";
  const choice = v as { mode?: string; clusters?: readonly string[] };
  const names = choice.clusters?.join(", ") ?? "";
  if (choice.mode === "only") return `Clusters: Only ${names || "none"}`;
  if (choice.mode === "except") return `Clusters: All except ${names}`;
  return "Clusters: All of them";
}
