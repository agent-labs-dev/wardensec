import { consoleTargetName } from "../model/console-target.js";
import { edgeArnParts, edgeCidrProblem, parseIpv4Cidr, prefixMask } from "../model/edge-shapes.js";
import { HOSTNAME_PATTERN, hostnameShapeIssues } from "../model/hostnames.js";
import { EDGE_NAME, STACK_NAMES } from "./contract.js";

// The edge stack's ValuesForRender line (values-for-render.ts), read without a package for the install gate, which
// takes the console's chart values from it.

export const EDGE_VALUES_MAX_BYTES = 8192;

export interface EdgeValues {
  readonly v: 1;
  readonly region: string;
  readonly account: string;
  readonly zone: string;
  readonly zone_name_servers: readonly string[];
  readonly console_hostname: string;
  readonly signing_hostname: string;
  readonly alb_arn: string;
  readonly user_pool_id: string;
  readonly client_id: string;
  readonly cognito_domain: string;
  readonly tg_console_arn: string;
  readonly tg_signer_arn: string;
  readonly edge_subnet_cidrs: readonly string[];
  readonly setup_secret_name: string;
  readonly first_operator: string;
  readonly stack_id: string;
  readonly lb_controller_service_account: string;
}

const TG_ARN =
  /^arn:aws:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup\/wardensec-[a-z0-9-]{1,22}\/[0-9a-f]{16}$/;
const STRINGS: Readonly<Record<string, RegExp>> = {
  region: /^[a-z]{2}(-[a-z]+)+-[0-9]$/,
  account: /^[0-9]{12}$/,
  zone: HOSTNAME_PATTERN,
  console_hostname: HOSTNAME_PATTERN,
  signing_hostname: HOSTNAME_PATTERN,
  alb_arn: /^arn:aws:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:loadbalancer\/app\/wardensec-[a-z0-9-]+\/[0-9a-f]{16}$/,
  user_pool_id: /^[a-z0-9-]+_[A-Za-z0-9]+$/,
  client_id: /^[a-z0-9]{1,128}$/,
  cognito_domain: /^wardensec-edge-[a-z2-7]{8}\.auth\.[a-z0-9-]+\.amazoncognito\.com$/,
  tg_console_arn: TG_ARN,
  tg_signer_arn: TG_ARN,
  setup_secret_name: /^wardensec\/[a-z2-7]{8}\/bootstrap-operator$/,
  first_operator: /^[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,63}$/,
  stack_id:
    /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z][A-Za-z0-9-]{0,127}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  lb_controller_service_account:
    /^system:serviceaccount:[a-z0-9](?:[-a-z0-9]*[a-z0-9])?:[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$/,
};
const KEYS = [...Object.keys(STRINGS), "v", "zone_name_servers", "edge_subnet_cidrs"].sort();
const MAX_EMAIL = 254;

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

function validCidrs(cidrs: unknown): boolean {
  if (!Array.isArray(cidrs) || cidrs.length !== 2) return false;
  if (!cidrs.every((x) => typeof x === "string" && edgeCidrProblem(x) === null)) return false;
  const [a, b] = cidrs.map((x) => parseIpv4Cidr(x as string));
  if (a === null || a === undefined || b === null || b === undefined) return false;
  const mask = prefixMask(Math.min(a.prefix, b.prefix));
  return (a.base & mask) >>> 0 !== (b.base & mask) >>> 0;
}

type Hosting = "eks" | "ecs";
const EXPECTED: Readonly<Record<string, string>> = {
  alb_arn: "the Warden load balancer ARN in this account and Region",
  tg_console_arn: "the console target group ARN in this account and Region",
  tg_signer_arn: "the signer target group ARN in this account and Region",
  user_pool_id: "the Warden user pool ID in this Region",
  client_id: "the alphanumeric app client ID from the regional edge stack",
  cognito_domain: "the Warden user pool domain in this Region",
  edge_subnet_cidrs: "the two edge subnet CIDRs reserved by the installed ECS network",
  setup_secret_name: "wardensec/<install id>/bootstrap-operator for this install",
};
export function edgeFieldRefusal(field: string): string {
  return Object.hasOwn(EXPECTED, field)
    ? `console.edge.${field}: expected ${EXPECTED[field]}`
    : `wardensec-edge ValuesForRender: expected a valid ${field}`;
}

/** The cross-field rules: one account, one region, the front door's fixed names, each name server once. */
export function edgeCrossFieldIssues(
  v: EdgeValues,
  describe = (field: keyof EdgeValues, reason: string) => `${field} ${reason}`,
): string[] {
  const issues: string[] = [];
  const issue = (field: keyof EdgeValues, reason: string) => issues.push(describe(field, reason));
  const other = (what: string) => `this value came from another ${what}'s stack`;
  for (const field of ["alb_arn", "tg_console_arn", "tg_signer_arn", "stack_id"] as const) {
    const parts = edgeArnParts(v[field]);
    if (parts === null) continue;
    if (parts.account !== v.account) {
      issue(
        field,
        `names account ${parts.account}, but ValuesForRender is for account ${v.account}: ${other("account")}.`,
      );
    }
    if (parts.region !== v.region) {
      issue(field, `is in ${parts.region}, but ValuesForRender is for ${v.region}: ${other("region")}.`);
    }
  }
  const poolRegion = v.user_pool_id.slice(0, v.user_pool_id.indexOf("_"));
  if (poolRegion !== v.region) {
    issue("user_pool_id", `is in ${poolRegion}, but ValuesForRender is for ${v.region}: ${other("region")}.`);
  }
  const domainRegion = /\.auth\.([a-z0-9-]+)\.amazoncognito\.com$/.exec(v.cognito_domain)?.[1];
  if (domainRegion !== v.region) {
    issue(
      "cognito_domain",
      `is in ${String(domainRegion)}, but ValuesForRender is for ${v.region}: ${other("region")}.`,
    );
  }

  const alb = edgeArnParts(v.alb_arn)?.name ?? "";
  const install = /^wardensec\/([a-z2-7]{8})\/bootstrap-operator$/.exec(v.setup_secret_name)?.[1];
  const albInstall = /^wardensec-([a-z2-7]{8})-e[1-9][0-9]{0,11}$/.exec(alb)?.[1];
  if (!albInstall || albInstall !== install)
    issue("alb_arn", "does not identify a load balancer generation of this installation.");
  for (const [field, suffix] of [
    ["tg_console_arn", "con"],
    ["tg_signer_arn", "sgn"],
  ] as const) {
    const name = edgeArnParts(v[field])?.name;
    const id = v.setup_secret_name.split("/")[1];
    const scoped = suffix === "con" && id !== undefined && /^[a-z2-7]{8}$/.test(id) && name === consoleTargetName(id);
    if (!scoped && name !== `${EDGE_NAME}-${suffix}`) {
      issue(field, `names target group ${String(name)}, not ${EDGE_NAME}-${suffix} of this load balancer.`);
    }
  }
  if (!/^wardensec\/[a-z2-7]{8}\/bootstrap-operator$/.test(v.setup_secret_name)) {
    issue("setup_secret_name", `is ${v.setup_secret_name}, not wardensec/<install id>/bootstrap-operator.`);
  }
  const stackName = /:stack\/([^/]+)\//.exec(v.stack_id)?.[1];
  if (stackName !== STACK_NAMES.edge) {
    issue("stack_id", `names stack ${String(stackName)}, not ${STACK_NAMES.edge}.`);
  }
  const prefix = v.cognito_domain.slice(0, v.cognito_domain.indexOf("."));
  if (!install || prefix !== `${EDGE_NAME}-${install}`) {
    issue("cognito_domain", `does not match the domain of this install.`);
  }

  const seen = new Set<string>();
  for (const ns of v.zone_name_servers) {
    if (seen.has(ns)) issue("zone_name_servers", `lists ${ns} twice.`);
    seen.add(ns);
  }
  return issues;
}

/** The edge stack's line, when it is a good one: its shape, its cross-field rules and its host names' own rules. */
export function checkEdgeValues(text: string, hosting: Hosting = "eks", installId?: string): EdgeValues | string {
  const invalid = "wardensec-edge ValuesForRender: expected the version 1 edge stack output";
  if (new TextEncoder().encode(text).length > EDGE_VALUES_MAX_BYTES) return invalid;
  let doc: unknown;
  try {
    doc = JSON.parse(text.trim());
  } catch {
    return invalid;
  }
  if (!isObject(doc) || doc.v !== 1) return invalid;
  for (const [field, shape] of Object.entries(STRINGS)) {
    const value = doc[field];
    if (hosting === "ecs" && field === "lb_controller_service_account") {
      if (value !== "") return "wardensec-edge ValuesForRender: expected an empty controller service account on ECS";
    } else if (typeof value !== "string" || !shape.test(value)) return edgeFieldRefusal(field);
  }
  if (!validCidrs(doc.edge_subnet_cidrs)) return edgeFieldRefusal("edge_subnet_cidrs");
  if (Object.keys(doc).sort().join(",") !== KEYS.join(",") || (doc.first_operator as string).length > MAX_EMAIL)
    return invalid;
  const ns = doc.zone_name_servers;
  if (!Array.isArray(ns) || ns.length !== 4 || !ns.every((x) => typeof x === "string" && HOSTNAME_PATTERN.test(x)))
    return edgeFieldRefusal("zone_name_servers");
  const values = doc as unknown as EdgeValues;
  if (installId !== undefined && values.setup_secret_name !== `wardensec/${installId}/bootstrap-operator`)
    return `wardensec-edge ValuesForRender: ${edgeFieldRefusal("setup_secret_name")} (${/^[a-z2-7]{8}$/.test(installId) ? installId : "unread install id"}); read ${values.setup_secret_name}`;
  const issue = edgeCrossFieldIssues(values, edgeFieldRefusal)[0];
  if (issue !== undefined) return issue;
  if (hostnameShapeIssues(values.console_hostname, values.signing_hostname, values.zone).length > 0) return invalid;
  return values;
}

export function readEdgeValues(text: string, hosting?: Hosting): EdgeValues | null {
  const result = checkEdgeValues(text, hosting);
  return typeof result === "string" ? null : result;
}
