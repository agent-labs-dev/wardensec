import { redactString } from "../redact/log-text.js";

export interface NamespaceInventory {
  present: boolean;
  total: number;
  warden: number;
  role: boolean;
  binding: boolean;
  others: string[];
  unverifiedParents?: string[];
  keptAfterSignature?: string[];
}

export function isNamespaceInventory(value: unknown): value is NamespaceInventory {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Partial<NamespaceInventory>;
  if (
    (v.unverifiedParents !== undefined &&
      (!Array.isArray(v.unverifiedParents) ||
        v.unverifiedParents.length > 20000 ||
        !v.unverifiedParents.every((x) => typeof x === "string" && /^pods\/[a-z0-9.-]{1,253}$/.test(x)))) ||
    (v.keptAfterSignature !== undefined &&
      (!Array.isArray(v.keptAfterSignature) ||
        v.keptAfterSignature.length > 512 ||
        !v.keptAfterSignature.every((x) => typeof x === "string" && /^[A-Za-z]+\/[a-z0-9.-]{1,253}$/.test(x)))) ||
    Object.keys(v)
      .filter((k) => k !== "unverifiedParents" && k !== "keptAfterSignature")
      .sort()
      .join() !== "binding,others,present,role,total,warden" ||
    typeof v.present !== "boolean" ||
    (!v.present && v.total !== 0) ||
    typeof v.total !== "number" ||
    !Number.isSafeInteger(v.total) ||
    v.total < 0 ||
    v.total > 20000 ||
    typeof v.warden !== "number" ||
    !Number.isSafeInteger(v.warden) ||
    v.warden < 0 ||
    v.warden > v.total ||
    typeof v.role !== "boolean" ||
    typeof v.binding !== "boolean" ||
    !Array.isArray(v.others)
  )
    return false;
  const grants = Number(v.role) + Number(v.binding);
  return (
    v.warden >= grants &&
    v.others.length === Math.min(16, v.total - grants) &&
    v.others.every((n) => typeof n === "string" && /^[a-z0-9][a-z0-9.-]{0,252}\/[a-z0-9][a-z0-9.-]{0,252}$/.test(n))
  );
}

export const namespaceCleanup =
  "If namespace wardensec is still there and you no longer need it, delete it and everything in it with: kubectl delete namespace wardensec";
export function keptAfterSignatureLine(object: string): string {
  return `Kept ${redactString(object)} because its creation before the signature could not be verified — review it before removing it yourself.`;
}

export function namespaceLines(v: NamespaceInventory): string[] {
  const kept = (v.keptAfterSignature ?? []).map(keptAfterSignatureLine);
  if (!v.present) return [...kept, "Namespace wardensec was already absent when Retire checked the cluster."];
  const items = [
    ...(v.role ? ["Role/retire"] : []),
    ...(v.binding ? ["RoleBinding/retire"] : []),
    ...v.others.map((n) => redactString(n)),
  ];
  return [
    ...kept,
    ...(v.unverifiedParents ?? []).map((name) => `${redactString(name)} is present. Its parent could not be verified.`),
    "Namespace wardensec was kept.",
    v.warden === 0
      ? "No objects of the inspected chart kinds were marked as belonging to this Warden install."
      : `The final inventory found ${v.warden} Warden ${v.warden === 1 ? "object" : "objects"} among the inspected chart kinds.`,
    ...(items.length
      ? [
          `Remaining objects of the inspected kinds (${v.total}): ${items.join(", ")}${items.length < v.total ? " (list shortened)" : ""}.`,
        ]
      : []),
    ...(v.role || v.binding ? ["Warden keeps its remaining retire grants for readback."] : []),
    namespaceCleanup,
  ];
}
