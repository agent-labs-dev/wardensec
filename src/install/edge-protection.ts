import { canonicalJson, type Json, parseTemplateStrict } from "../release/canon.js";

export function onlyEdgeProtectionChange(
  before: string | undefined,
  after: string | undefined,
  expectedName: string,
  enable: boolean,
  details?: unknown,
): boolean {
  if (!before || !after) return false;
  try {
    const first = JSON.parse(before),
      second = JSON.parse(after);
    if (first?.Properties?.Name !== expectedName || !Array.isArray(first.Properties.LoadBalancerAttributes))
      return false;
    const p = first.Properties.LoadBalancerAttributes.filter(
      (a: { Key?: string }) => a.Key === "deletion_protection.enabled",
    );
    if (p.length !== 1 || p[0].Value !== String(!enable)) return false;
    const index = first.Properties.LoadBalancerAttributes.indexOf(p[0]);
    const path = `/Properties/LoadBalancerAttributes/${index}/Value`;
    if (details != null && !(Array.isArray(details) && details.every((d) => object(d) && d.path === path)))
      return false;
    p[0].Value = String(enable);
    return canonicalJson(first as Json) === canonicalJson(second as Json);
  } catch {
    return false;
  }
}

interface ProtectionRow {
  readonly logicalId: string;
  readonly resourceType: string;
  readonly action: string;
  readonly replacement: string | null;
  readonly beforeContext?: string;
  readonly afterContext?: string;
  readonly details?: unknown;
}

const placeholder = "{{changeSet:KNOWN_AFTER_APPLY}}";
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

function reference(v: unknown): string | undefined {
  if (!object(v) || Object.keys(v).length !== 1) return undefined;
  if (typeof v.Ref === "string") return v.Ref;
  const att = v["Fn::GetAtt"];
  return Array.isArray(att) && att.length === 2 && att.every((part) => typeof part === "string") ? att[0] : undefined;
}

function referencesAlb(v: unknown): boolean {
  return reference(v) === "Alb" || (v !== null && typeof v === "object" && Object.values(v).some(referencesAlb));
}

function atPath(root: unknown, path: string[]): unknown {
  let value = root;
  for (const key of path) {
    if (Array.isArray(value) && /^(0|[1-9][0-9]*)$/.test(key)) value = value[Number(key)];
    else if (object(value) && Object.hasOwn(value, key)) value = value[key];
    else return undefined;
  }
  return value;
}

function sameContext(before: unknown, after: unknown, paths: Map<string, string>, path = ""): boolean {
  if (after === placeholder) {
    if (!paths.has(path) || paths.get(path) !== before) return false;
    paths.delete(path);
    return true;
  }
  if (Array.isArray(after))
    return (
      Array.isArray(before) &&
      before.length === after.length &&
      after.every((value, index) => sameContext(before[index], value, paths, `${path}/${index}`))
    );
  if (!object(after)) return before === after;
  return (
    object(before) &&
    Object.keys(before).length === Object.keys(after).length &&
    Object.entries(after).every(
      ([key, value]) =>
        Object.hasOwn(before, key) &&
        sameContext(before[key], value, paths, `${path}/${key.replaceAll("~", "~0").replaceAll("/", "~1")}`),
    )
  );
}

function unchangedDependent(
  row: ProtectionRow,
  previous: Record<string, unknown>,
  resources: Record<string, unknown>,
  changed: Set<string>,
): boolean {
  const resource = resources[row.logicalId];
  if (!object(resource) || resource.Type !== row.resourceType || !referencesAlb(resource.Properties)) return false;
  if (!row.beforeContext || !row.afterContext || !Array.isArray(row.details) || !row.details.length) return false;
  const before = JSON.parse(row.beforeContext);
  const after = JSON.parse(row.afterContext);
  if (!object(before) || !object(before.Properties) || !object(after) || !object(after.Properties)) return false;
  const paths = new Map<string, string>();
  for (const detail of row.details) {
    if (!object(detail) || detail.requiresRecreation !== "Never" || typeof detail.beforeValue !== "string")
      return false;
    if (detail.afterValue !== placeholder) {
      if (detail.beforeValue !== detail.afterValue) return false;
      continue;
    }
    if (typeof detail.path !== "string" || !detail.path.startsWith("/Properties/")) return false;
    const path = detail.path
      .slice(1)
      .split("/")
      .map((key) => key.replaceAll("~1", "/").replaceAll("~0", "~"));
    const incoming = atPath(resource, path);
    const original = atPath(previous[row.logicalId], path);
    const ref = reference(incoming);
    if (!ref || !Object.hasOwn(previous, ref) || JSON.stringify(original) !== JSON.stringify(incoming)) return false;
    if (!Object.hasOwn(resources, ref) || (ref !== "Alb" && changed.has(ref))) return false;
    if (paths.has(detail.path) && paths.get(detail.path) !== detail.beforeValue) return false;
    paths.set(detail.path, detail.beforeValue);
  }
  return sameContext(before, after, paths) && paths.size === 0;
}

export function onlyEdgeProtectionChangeSet(
  rows: readonly ProtectionRow[],
  nextToken: string | null | undefined,
  expectedName: string,
  enable: boolean,
  previous: Uint8Array | null,
  incoming: Uint8Array,
): boolean {
  const ids = new Set(rows.map((row) => row.logicalId));
  const alb = rows.find((row) => row.logicalId === "Alb");
  if (
    nextToken != null ||
    ids.size !== rows.length ||
    alb?.resourceType !== "AWS::ElasticLoadBalancingV2::LoadBalancer" ||
    rows.some((row) => row.action !== "Modify" || row.replacement !== "False") ||
    !onlyEdgeProtectionChange(alb.beforeContext, alb.afterContext, expectedName, enable, alb.details)
  )
    return false;
  try {
    if (!previous) return false;
    const current = parseTemplateStrict(previous);
    const proposed = previous === incoming ? current : parseTemplateStrict(incoming);
    if (!object(current) || !object(current.Resources) || !object(proposed) || !object(proposed.Resources))
      return false;
    const before = current.Resources;
    const after = proposed.Resources;
    return rows.every((row) => row === alb || unchangedDependent(row, before, after, ids));
  } catch {
    return false;
  }
}
