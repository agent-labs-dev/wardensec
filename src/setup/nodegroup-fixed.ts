import node from "../model/embedded-node.json" with { type: "json" };

export const NODE_GROUP_FIXED = {
  AmiType: "BOTTLEROCKET_x86_64",
  InstanceTypes: node.instanceType,
  CapacityType: "ON_DEMAND",
} as const;

const list = (v: string): string =>
  v
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "")
    .join(",");

export function nodeGroupReplaced(
  live: Readonly<Record<string, string>>,
  typed: Readonly<Record<string, string>>,
  nodeGroupName: string,
): string | null {
  const liveName = (live.NodeGroupName ?? "").trim();
  if (liveName !== "" && liveName !== nodeGroupName) return null;
  for (const [key, fallback] of Object.entries(NODE_GROUP_FIXED)) {
    const was = list(live[key] ?? "");
    if (was === "") continue;
    const now = list(typed[key] ?? fallback);
    if (now === was) continue;
    return `node group ${liveName || nodeGroupName} runs ${key} ${was} and this run would set ${now}. EKS replaces a node group to change it, and CloudFormation cannot replace one with a fixed name, so the update would fail and roll back: re-state --parameter ${key}=${was}, or give the new group another name with the nodeGroupName answer`;
  }
  return null;
}
