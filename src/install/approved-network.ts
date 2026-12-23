import { createHash } from "node:crypto";
import { type Json, parseTemplateStrict } from "../release/canon.js";
import { NETWORK_DOCUMENTS, networkSlot, networkSlots } from "./contract.js";

export interface ApprovedNetwork {
  vpcId: string;
  securityGroupId: string;
  subnets: readonly string[];
  routes: readonly string[];
}
export { NETWORK_DOCUMENTS, networkInputs, networkSlot, networkSlots } from "./contract.js";
export const NETWORK_DOCUMENT_BUDGET = 6000;

const record = (v: Json | undefined): Record<string, Json> | undefined =>
  v && typeof v === "object" && !Array.isArray(v) ? v : undefined;
export function networkCapacity(template: Uint8Array): number[] | null {
  const resources = record(record(parseTemplateStrict(template))?.Resources);
  if (!resources) return null;
  const values = networkSlots.map(
    (_, i) => record(record(resources[`DeployPolicy${i + 1}`])?.Metadata)?.ApprovedNetworkCapacity,
  );
  if (values.every((v) => v === undefined)) return null;
  if (
    !values.every(
      (v): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= NETWORK_DOCUMENT_BUDGET,
    )
  )
    throw new Error("The signed deployment policy has invalid network capacities.");
  return values;
}

function uniqueIds(ids: readonly string[], pattern: RegExp) {
  if (ids.some((id) => !pattern.test(id)))
    throw new Error("The approved EKS network is missing a physical resource ID.");
  return [...new Set(ids)].sort();
}

export function storedNetwork(raw: string): ApprovedNetwork {
  const n: unknown = JSON.parse(raw);
  if (
    !n ||
    typeof n !== "object" ||
    !("vpcId" in n) ||
    typeof n.vpcId !== "string" ||
    !("securityGroupId" in n) ||
    typeof n.securityGroupId !== "string" ||
    !("subnets" in n) ||
    !Array.isArray(n.subnets) ||
    !n.subnets.every((s) => typeof s === "string") ||
    !("routes" in n) ||
    !Array.isArray(n.routes) ||
    !n.routes.every((r) => typeof r === "string")
  )
    throw new Error("The approved network record is unreadable.");
  return { vpcId: n.vpcId, securityGroupId: n.securityGroupId, subnets: n.subnets, routes: n.routes };
}
export function approvedNetworkHash(n: ApprovedNetwork) {
  return createHash("sha256")
    .update(JSON.stringify([n.vpcId, n.securityGroupId, [...n.subnets].sort(), [...n.routes].sort()]))
    .digest("hex");
}

// The signed template has one optional network statement in each document. Both lists use the same
// statement; IAM checks route actions against route-table ARNs and RunInstances against subnet ARNs.
function place(arns: readonly string[], limits: readonly number[]): string[][] | null {
  if (arns.reduce((n, a) => n + a.length + 3, 0) > limits.reduce((a, b) => a + b, 0)) return null;
  const ordered = [...arns].sort((a, b) => b.length - a.length || a.localeCompare(b));
  const bins = limits.map((room) => ({ room, parameter: 4097, items: [] as string[] }));
  const tried = new Set<string>();
  const put = (at: number): boolean => {
    if (at === ordered.length) return true;
    const arn = ordered[at] as string,
      cost = arn.length + 3;
    const eligible = bins
      .filter((b) => b.room >= cost && b.parameter >= arn.length + 1)
      .sort((a, b) => a.room - b.room);
    if (!eligible.length) return false;
    // A bin may have unused space smaller than any remaining ARN. Bound the count at each size.
    for (let end = at; end < ordered.length; end++) {
      const length = (ordered[end] as string).length;
      if (end + 1 < ordered.length && ordered[end + 1]?.length === length) continue;
      if (
        bins.reduce(
          (total, b) => total + Math.min(Math.floor(b.room / (length + 3)), Math.floor(b.parameter / (length + 1))),
          0,
        ) <
        end - at + 1
      )
        return false;
    }
    const shape = `${at}:${bins
      .map((b) => `${b.room}/${b.parameter}`)
      .sort()
      .join(",")}`;
    if (tried.has(shape)) return false;
    const equivalent = new Set<string>();
    for (const bin of eligible) {
      const key = `${bin.room}/${bin.parameter}`;
      if (equivalent.has(key)) continue;
      equivalent.add(key);
      bin.items.push(arn);
      bin.room -= cost;
      bin.parameter -= arn.length + 1;
      if (put(at + 1)) return true;
      bin.items.pop();
      bin.room += cost;
      bin.parameter += arn.length + 1;
    }
    tried.add(shape);
    return false;
  };
  return put(0) ? bins.map((b) => b.items) : null;
}

export function packApprovedNetwork(
  n: ApprovedNetwork,
  account: string,
  region: string,
  limits: readonly number[],
): { ok: true; parameters: Record<string, string>; hash: string } | { ok: false; detail: string } {
  if (
    !/^\d{12}$/.test(account) ||
    !/^[-a-z0-9]+$/.test(region) ||
    !/^vpc-[0-9a-f]{8,17}$/.test(n.vpcId) ||
    !/^sg-[0-9a-f]{8,17}$/.test(n.securityGroupId) ||
    limits.length !== NETWORK_DOCUMENTS
  )
    throw new Error("The approved EKS network identity is invalid.");
  const subnets = uniqueIds(n.subnets, /^subnet-[0-9a-f]{8,17}$/),
    routes = uniqueIds(n.routes, /^rtb-[0-9a-f]{8,17}$/);
  const prefix = `arn:aws:ec2:${region}:${account}:`;
  const arns = [...subnets.map((id) => prefix + "subnet/" + id), ...routes.map((id) => prefix + "route-table/" + id)];
  const bins = place(arns, limits);
  if (bins)
    return {
      ok: true,
      hash: approvedNetworkHash({ ...n, subnets, routes }),
      parameters: {
        ApprovedEksVpcId: n.vpcId,
        ApprovedEksSecurityGroupId: n.securityGroupId,
        ...Object.fromEntries(bins.map((b, i) => [networkSlot(i + 1), b.join(",")])),
      },
    };
  // Shortest first proves the maximum count that can fit. Never submit the smaller selection.
  const sorted = [...arns].sort((a, b) => a.length - b.length || a.localeCompare(b));
  let low = 0,
    high = sorted.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (place(sorted.slice(0, mid), limits)) low = mid;
    else high = mid - 1;
  }
  const accepted = sorted.slice(0, low).filter((a) => a.startsWith(prefix + "subnet/")).length;
  return {
    ok: false,
    detail: `The six deploy policies fit ${accepted} of ${subnets.length} selected subnets and ${low - accepted} of ${routes.length} selected route tables, so select fewer or use the default Fargate hosting in Warden’s own network without this limit.`,
  };
}

/** The recipient stack must use the network groups already recorded by the administrator. */
export function administratorNetworkFacts(
  stack: string,
  gate: Readonly<Record<string, string>>,
): Record<string, string> {
  const groups =
    stack === "cluster" ? ["Node"] : stack === "edge" ? ["Alb", "Console"] : stack === "hub" ? ["Checks"] : [];
  return Object.fromEntries(
    groups.map((group) => {
      const name = `Administrator${group}SecurityGroupId`;
      return [name, gate[name] ?? ""];
    }),
  );
}
