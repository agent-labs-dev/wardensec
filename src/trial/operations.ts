import { budgets, type Operation, type WireField, type WireShape } from "./contract.js";

export function freeze<T extends object>(value: T): T {
  for (const item of Object.values(value)) if (item && typeof item === "object") freeze(item);
  return Object.freeze(value);
}

const marker: WireField = { name: "Marker", value: { pageToken: true } };
const literal = (name: string, value: string): WireField => ({ name, value: { literal: value } });
const field = (name: string, handle: string, value: string): WireField => ({ name, value: { handle, field: value } });

function entry(
  id: string,
  authority: string,
  wire: WireShape,
  dependencies: Operation["dependencies"] = {},
  paged = false,
): Operation {
  return {
    id,
    authority,
    wire,
    dependencies,
    phase: "inventory",
    commands: ["try", "post-quantum"],
    scope: authority === "cloudfront" ? "global" : "regional",
    projection: id,
    family: id.startsWith("pq.elbv2.") ? "elbv2" : id.startsWith("pq.classic.") ? "classic" : "cloudfront",
    pageAttempts: paged ? budgets.pageAttempts : null,
    distinctItems: null,
  };
}

function elb(
  family: "elbv2" | "classic",
  name: string,
  action: string,
  form: readonly WireField[],
  dependencies?: Operation["dependencies"],
  paged = false,
) {
  return entry(
    `pq.${family}.${name}`,
    "elasticloadbalancing",
    {
      protocol: "query",
      method: "POST",
      path: "/",
      action,
      contentType: "application/x-www-form-urlencoded",
      version: family === "elbv2" ? "2015-12-01" : "2012-06-01",
      form,
    },
    dependencies,
    paged,
  );
}

const elbv2 = [
  elb("elbv2", "load-balancers", "DescribeLoadBalancers", [literal("PageSize", "400"), marker], {}, true),
  elb(
    "elbv2",
    "listeners",
    "DescribeListeners",
    [field("LoadBalancerArn", "loadBalancer", "arn"), literal("PageSize", "400"), marker],
    { loadBalancer: "pq.elbv2.load-balancers" },
    true,
  ),
  elb(
    "elbv2",
    "tag-keys",
    "DescribeTags",
    [{ name: "ResourceArns", value: { list: "singleton", handle: "loadBalancer", field: "arn" } }],
    {
      loadBalancer: "pq.elbv2.load-balancers",
    },
  ),
  elb(
    "elbv2",
    "ssl-policies",
    "DescribeSSLPolicies",
    [{ name: "Names", value: { list: "singleton", handle: "listener", field: "sslPolicy" } }, marker],
    { listener: "pq.elbv2.listeners" },
    true,
  ),
  elb(
    "elbv2",
    "certificates",
    "DescribeListenerCertificates",
    [field("ListenerArn", "listener", "arn"), marker],
    { listener: "pq.elbv2.listeners" },
    true,
  ),
];

const classic = [
  elb("classic", "load-balancers", "DescribeLoadBalancers", [marker, literal("PageSize", "400")], {}, true),
  elb(
    "classic",
    "policies",
    "DescribeLoadBalancerPolicies",
    [
      field("LoadBalancerName", "loadBalancer", "name"),
      { name: "PolicyNames", value: { list: "classic-secure-policies", handle: "loadBalancer", field: "listeners" } },
    ],
    { loadBalancer: "pq.classic.load-balancers" },
  ),
];

function cfList(id: string, path: string, root?: string) {
  return entry(
    `pq.cloudfront.${id}`,
    "cloudfront",
    {
      protocol: "rest-xml",
      method: root ? "POST" : "GET",
      path: `/2020-05-31/${path}`,
      pathFields: [],
      query: root ? [] : [marker, literal("MaxItems", "100")],
      headers: root ? { "content-type": "application/xml" } : {},
      ...(root
        ? {
            body: {
              contentType: "application/xml",
              root,
              namespace: "http://cloudfront.amazonaws.com/doc/2020-05-31/",
              fields: [marker, literal("MaxItems", "100")],
            },
          }
        : {}),
    },
    {},
    true,
  );
}

function cfGet(id: string, path: string, outputField: string, producer: string) {
  return entry(
    `pq.cloudfront.${id}`,
    "cloudfront",
    {
      protocol: "rest-xml",
      method: "GET",
      path: `/2020-05-31/${path}/{id}`,
      pathFields: [field("id", "parent", outputField)],
      query: [],
      headers: {},
    },
    { parent: `pq.cloudfront.${producer}` },
  );
}

const cloudfront = [
  cfList("distributions", "distribution"),
  cfList("tenants", "distribution-tenants", "ListDistributionTenantsRequest"),
  cfList("groups", "connection-groups", "ListConnectionGroupsRequest"),
  cfGet("distribution", "distribution", "id", "distributions"),
  cfGet("origin-access-control", "origin-access-control", "accessControlId", "distribution"),
  cfGet("vpc-origin", "vpc-origin", "vpcOriginId", "distribution"),
];

function controlWire(action: string): WireShape {
  return {
    protocol: "query",
    method: "POST",
    action,
    version: "2011-06-15",
    path: "/",
    contentType: "application/x-www-form-urlencoded",
    form: [],
  };
}

const controls: Operation[] = [
  {
    ...entry("sts.identity", "sts", controlWire("GetCallerIdentity"), {}, false),
    phase: "identity",
    commands: ["try", "post-quantum"],
    family: "control",
  },
  {
    ...entry("sts.mfa", "sts", controlWire("GetSessionToken"), {}, false),
    phase: "mfa",
    hostPhase: true,
    commands: ["try"],
    family: "control",
  },
];

export const frozenOperations: readonly Operation[] = freeze([...controls, ...elbv2, ...classic, ...cloudfront]);
const byId = new Map(frozenOperations.map((operation) => [operation.id, operation]));

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function difference(actual: unknown, expected: unknown, field: string): string | undefined {
  if (actual === expected) return undefined;
  if (!record(actual) || !record(expected) || Array.isArray(actual) !== Array.isArray(expected)) return field;
  if (Array.isArray(actual) && Array.isArray(expected) && actual.length !== expected.length) return `${field}.length`;
  for (const key of new Set([...Object.keys(expected), ...Object.keys(actual)])) {
    const path = `${field}.${key}`;
    if (!Object.hasOwn(actual, key) || !Object.hasOwn(expected, key)) return path;
    const changed = difference(actual[key], expected[key], path);
    if (changed !== undefined) return changed;
  }
  return undefined;
}

export function assertFrozenOperation(input: unknown): Operation {
  if (!record(input) || typeof input.id !== "string") throw new Error("FROZEN_OPERATION_MISMATCH: invalid ID");
  const frozen = byId.get(input.id);
  if (!frozen) throw new Error(`FROZEN_OPERATION_MISMATCH: ${input.id} id`);
  for (const field of ["phase", "family", "authority", "scope", "hostPhase", "wire"] as const) {
    const changed =
      Object.hasOwn(input, field) === Object.hasOwn(frozen, field)
        ? difference(input[field], frozen[field], field)
        : field;
    if (changed !== undefined) throw new Error(`FROZEN_OPERATION_MISMATCH: ${input.id} ${changed}`);
  }
  return frozen;
}

// A separate ordered list pins admission and the disclosure. Even a new read
// in the broker must be reviewed before a local command can request it.
export const TRY_READ_ACTIONS = freeze([
  { id: "sts.identity", phase: "identity", action: "GetCallerIdentity" },
  { id: "sts.mfa", phase: "mfa", action: "GetSessionToken" },
  { id: "pq.elbv2.load-balancers", phase: "inventory", action: "DescribeLoadBalancers" },
  { id: "pq.elbv2.listeners", phase: "inventory", action: "DescribeListeners" },
  { id: "pq.elbv2.tag-keys", phase: "inventory", action: "DescribeTags" },
  { id: "pq.elbv2.ssl-policies", phase: "inventory", action: "DescribeSSLPolicies" },
  { id: "pq.elbv2.certificates", phase: "inventory", action: "DescribeListenerCertificates" },
  { id: "pq.classic.load-balancers", phase: "inventory", action: "DescribeLoadBalancers" },
  { id: "pq.classic.policies", phase: "inventory", action: "DescribeLoadBalancerPolicies" },
  { id: "pq.cloudfront.distributions", phase: "inventory", action: "ListDistributions" },
  { id: "pq.cloudfront.tenants", phase: "inventory", action: "ListDistributionTenants" },
  { id: "pq.cloudfront.groups", phase: "inventory", action: "ListConnectionGroups" },
  { id: "pq.cloudfront.distribution", phase: "inventory", action: "GetDistribution" },
  { id: "pq.cloudfront.origin-access-control", phase: "inventory", action: "GetOriginAccessControl" },
  { id: "pq.cloudfront.vpc-origin", phase: "inventory", action: "GetVpcOrigin" },
] as const);

/** The AWS actions a scan can make, as shown before and after it. The scan starts its broker with no MFA read. */
export function scanActions(cloudFront: boolean): string {
  const rows = TRY_READ_ACTIONS.filter(
    ({ id, phase }) => phase !== "mfa" && (cloudFront || !id.startsWith("pq.cloudfront.")),
  );
  return [...new Set(rows.map(({ action }) => action))].join(", ");
}

/**
 * The IAM actions behind the inventory reads of each service that denied one. A denied listing stops the reads after
 * it, so naming only the denied read would leave the next run short of the rest.
 */
export function deniedPermissions(denied: readonly string[]): string[] {
  const service = (id: string) => byId.get(id)?.authority;
  const services = new Set(denied.map(service));
  const rows = TRY_READ_ACTIONS.filter(({ id, phase }) => phase === "inventory" && services.has(service(id)));
  return [...new Set(rows.map(({ id, action }) => `${service(id)}:${action}`))];
}

export function assertTrialOperations(operations: readonly Operation[]): void {
  if (operations.length !== TRY_READ_ACTIONS.length) throw new Error("TRIAL_OPERATION_SET");
  TRY_READ_ACTIONS.forEach(({ id, phase, action }, index) => {
    const op = operations[index];
    if (
      !op ||
      op.id !== id ||
      op.phase !== phase ||
      !op.commands.includes("try") ||
      op.commands.includes("post-quantum") !== (phase !== "mfa") ||
      (op.hostPhase === true) !== (phase === "mfa") ||
      (op.wire.protocol === "query" && op.wire.action !== action) ||
      difference(op, byId.get(id), id) !== undefined
    )
      throw new Error("TRIAL_OPERATION_SET");
  });
}
