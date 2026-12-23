import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chartValues, readChart, renderChart } from "../../src/chart/render.js";
import {
  type CapabilityDial,
  type CapabilityManifest,
  type CapabilityManifestBody,
  CapabilityManifest as CapabilityManifestSchema,
  type CapabilityPlan,
  type CapabilityPlanLine,
  type CapabilityReceive,
  type CapabilitySecret,
  type CapabilityWrite,
  capabilitiesSha256,
  REGION_PRICE_RULE,
} from "../../src/model/capabilities.js";
import { awsRolesOf, parseTemplates } from "../../src/release/derive/index.js";
import {
  CAPABILITY_TEMPLATES,
  CapabilitiesError,
  DEFEND_TEMPLATE_NAMES,
  DEFEND_TEMPLATES,
  dict,
  list,
  sorted,
  type TemplateContext,
  text,
} from "../../src/release/derive/roles.js";
import { allowlistHosts, proxyAllowlistText } from "../egress-allowlist.js";
import { type PlanLine, planSet, type TemplatePlan } from "../plan.js";
import { AUTHORITY_AREA } from "./authority.js";
import { BROKER_AREA } from "./broker.js";
import { CHECKS_AREA } from "./checks.js";
import { CONSOLE_AREA } from "./console.js";
import { DEFEND_AREA } from "./defend.js";
import { GATE_AREA, gateInventoryGrants } from "./gate.js";
import { OBS_AREA } from "./obs.js";
import { RELAY_AREA } from "./relay.js";
import { SCANNER_AREA } from "./scanner.js";
import { WITNESS_AREA } from "./witness.js";

// What Warden may read, write, dial and receive, for one release (D14, invariant I7).

export const SECTION = "§10.2 C6";
export const ROOT = fileURLToPath(new URL("../..", import.meta.url));
export const GOLDEN_PATH = "tools/__fixtures__/capabilities.golden.json";
// The same release with Defend on: published as capabilities-defend.json.
export const GOLDEN_DEFEND_PATH = "tools/__fixtures__/capabilities.defend.golden.json";
// The estate a released manifest is built for: the repository's fictional one, so a release names no customer's
// account, zone or cluster.
export const RELEASE_ESTATE = Object.freeze({
  instance: "wardensec",
  account: "000000000000",
  globalRegion: "us-east-1",
  proxiedRegions: Object.freeze(["eu-west-1", "ap-southeast-2"]),
  // The services an interface endpoint serves at home, so the proxy never carries them there.
  endpointServices: Object.freeze([
    "access-analyzer",
    "cloudtrail",
    "ec2",
    "eks",
    "events",
    "guardduty",
    "kms",
    "logs",
    "monitoring",
    "rds",
    "secretsmanager",
    "sns",
    "sts",
  ]),
  consoleHostname: "console.wardensec.example.com",
  signingHostname: "sign.wardensec.example.com",
  zone: "wardensec.example.com",
});
export const CHART_DIR = "charts/wardensec";

export {
  CAPABILITY_TEMPLATES,
  CapabilitiesError,
  type CapabilityTemplate,
  DEFEND_TEMPLATES,
  rolesOfTemplate,
  type TemplateContext,
} from "../../src/release/derive/roles.js";

// ---- the release's facts ---------------------------------------------------------------------------------------------

export interface ReleaseFacts {
  instance: string;
  region: string;
  account: string;
  globalRegion: string;
  stateBucket: string;
  ledgerLogGroup: string;
  consoleEnabled: boolean;
  provider: "alb-cognito" | null;
  consoleHostname: string | undefined;
  signingHostname: string | undefined;
  zone: string | undefined;
  kubernetes: Record<string, string[] | { groups: string[]; never: string[] }>;
  dial: { scanner_proxy: string[]; sink: string[]; console_proxy: string[] };
  secrets: CapabilitySecret[];
}

// Resources the scanner never reads, asserted absent from its ClusterRole: the manifest says so in one line, and the
// line changes if the rule ever grows one of them.
export const EVERY_KEY = "*";

export const NEVER_READ = [
  "secrets",
  "pods/exec",
  "pods/attach",
  "pods/log",
  "pods/portforward",
  "serviceaccounts/token",
  "nodes/proxy",
  "services/proxy",
] as const;

interface K8sObject {
  apiVersion?: string;
  kind?: string;
  metadata?: { name?: string; namespace?: string; annotations?: Record<string, string> };
  [key: string]: unknown;
}

function rbacGrant(rules: readonly unknown[], scanner: boolean): string[] | { groups: string[]; never: string[] } {
  const lines: string[] = [];
  const groups: string[] = [];
  let wide = false;
  for (const raw of rules) {
    const rule = dict(raw);
    const resources = list(rule.resources)
      .map(text)
      .filter((r): r is string => r !== undefined);
    const verbs = list(rule.verbs)
      .map(text)
      .filter((v): v is string => v !== undefined);
    const names = list(rule.resourceNames)
      .map(text)
      .filter((n): n is string => n !== undefined);
    const apiGroups = list(rule.apiGroups).map((g) => (text(g) === "" ? "core" : text(g)));
    for (const group of apiGroups) if (group !== undefined) groups.push(group);
    if (list(rule.nonResourceURLs).length > 0) {
      lines.push(`${list(rule.nonResourceURLs).map(String).join(",")} ${verbs.join(",")}`);
      continue;
    }
    if (resources.includes("*")) wide = true;
    const subject = names.length > 0 ? `${resources.join(",")} ${names.join(",")}` : resources.join(",");
    lines.push(`${subject} ${verbs.join(",")}`);
  }
  return scanner && wide ? { groups: sorted(groups), never: [...NEVER_READ] } : lines;
}

// What the release may do in Kubernetes, dial and read as secrets, from the chart's reference render (the chart
// rendered with its own values.yaml, the render the gate derives from) and the fictional estate above.
export function releaseFacts(opts: { root: string }): ReleaseFacts {
  const e = RELEASE_ESTATE;
  const chart = readChart(join(opts.root, CHART_DIR));
  const values = chartValues(chart);
  const objects = renderChart(chart, values).objects as K8sObject[];
  const region = text(dict(dict(values).aws).region);
  const installId = text(dict(dict(values).aws).installId);
  if (region === undefined || installId === undefined) {
    throw new CapabilitiesError("the chart's values.yaml names no aws.region or aws.installId");
  }

  const kubernetes: ReleaseFacts["kubernetes"] = {};
  for (const o of objects) {
    if (o.kind !== "ClusterRole" && o.kind !== "Role") continue;
    const name = o.metadata?.name;
    if (name === undefined) continue;
    const key = o.kind === "Role" ? `${o.metadata?.namespace ?? "?"}/${name}` : name;
    kubernetes[key] = rbacGrant(list(o.rules), key === "wardensec-reader");
  }

  // One egress proxy for every workload: its allow list is what the install derives for the estate.
  const consoleHost = `public-keys.auth.elb.${region}.amazonaws.com`;
  const hosts = allowlistHosts(
    proxyAllowlistText({
      region,
      proxiedRegions: e.proxiedRegions,
      endpointServices: e.endpointServices,
      workloadHosts: [],
      console: true,
      s3ControlAccounts: [e.account],
    }),
  );
  const dial = {
    scanner_proxy: hosts.filter((h) => h !== consoleHost),
    sink: [] as string[],
    console_proxy: hosts.filter((h) => h === consoleHost),
  };

  // Which role reads which secret: the ExternalSecret names the path and the keys, its SecretStore names the
  // ServiceAccount, and the ServiceAccount's annotation names the role.
  const roleOfServiceAccount = new Map<string, string>();
  for (const o of objects) {
    if (o.kind !== "ServiceAccount") continue;
    const arn = o.metadata?.annotations?.["eks.amazonaws.com/role-arn"];
    const name = o.metadata?.name;
    if (arn === undefined || name === undefined) continue;
    roleOfServiceAccount.set(`${o.metadata?.namespace ?? ""}/${name}`, arn.slice(arn.lastIndexOf("/") + 1));
  }
  const storeReader = new Map<string, string>();
  for (const o of objects) {
    if (o.kind !== "SecretStore" && o.kind !== "ClusterSecretStore") continue;
    const name = o.metadata?.name;
    const namespace = o.metadata?.namespace ?? "";
    const jwt = dict(dict(dict(dict(o.spec).provider).aws).auth).jwt;
    const serviceAccountName = text(dict(dict(jwt).serviceAccountRef).name);
    if (name === undefined || serviceAccountName === undefined) continue;
    storeReader.set(
      `${namespace}/${name}`,
      roleOfServiceAccount.get(`${namespace}/${serviceAccountName}`) ?? serviceAccountName,
    );
  }
  const secretKeys = new Map<string, { keys: Set<string>; readers: Set<string> }>();
  for (const o of objects) {
    if (o.kind !== "ExternalSecret") continue;
    const namespace = o.metadata?.namespace ?? "";
    const store = text(dict(dict(o.spec).secretStoreRef).name);
    const reader = store === undefined ? undefined : storeReader.get(`${namespace}/${store}`);
    const note = (path: string, key: string | undefined): void => {
      const found = secretKeys.get(path) ?? { keys: new Set<string>(), readers: new Set<string>() };
      // EVERY_KEY: the whole secret is extracted, so what it holds is the secret's own schema, not a list here.
      found.keys.add(key ?? EVERY_KEY);
      if (reader !== undefined) found.readers.add(reader);
      secretKeys.set(path, found);
    };
    for (const raw of list(dict(o.spec).data)) {
      const remote = dict(dict(raw).remoteRef);
      const path = text(remote.key);
      if (path !== undefined) note(path, text(remote.property));
    }
    for (const raw of list(dict(o.spec).dataFrom)) {
      const path = text(dict(dict(raw).extract).key);
      if (path !== undefined) note(path, undefined);
    }
  }
  const secrets: CapabilitySecret[] = [...secretKeys.entries()]
    .map(([name, v]) => ({ name, keys: sorted([...v.keys]), readers: sorted([...v.readers]) }))
    .sort((a, b) => (a.name < b.name ? -1 : 1));

  return {
    instance: e.instance,
    region,
    account: e.account,
    globalRegion: e.globalRegion,
    stateBucket: `wardensec-state-${e.account}-${installId}`,
    ledgerLogGroup: `/wardensec/ledger/${installId}`,
    consoleEnabled: true,
    provider: "alb-cognito",
    consoleHostname: e.consoleHostname,
    signingHostname: e.signingHostname,
    zone: e.zone,
    kubernetes,
    dial,
    secrets,
  };
}

// ---- the areas -------------------------------------------------------------------------------------------------------

// What each part of Warden may write, dial and receive is written in its own area file under tools/capabilities/
// so each component area keeps its own grants without editing one shared table.

export const CAPABILITY_AREA_NAMES = [
  "scanner",
  "console",
  "authority",
  "gate",
  "defend",
  "witness",
  "broker",
  "obs",
  "relay",
  "checks",
] as const;
export type CapabilityAreaName = (typeof CAPABILITY_AREA_NAMES)[number];

// What an area's rows are built from: the release's facts, and whether this tree has the edge template at all.
export interface AreaInput {
  facts: ReleaseFacts;
  edgeTemplate: boolean;
  // Whether this manifest is the one built with Defend on.
  defend: boolean;
}

export interface AreaRows {
  write: CapabilityWrite[];
  dial: Partial<CapabilityDial>;
  receive: CapabilityReceive[];
  // Exact AWS reads this area's identity makes through managed policies the role rows name only by name.
  read?: string[];
}

export interface CapabilityArea {
  area: CapabilityAreaName;
  // The names this area writes as. A name belongs to one area, so a grant is always read back to the file that made it.
  who: readonly string[];
  // The dial lists this area fills. Each list belongs to one area.
  dial: readonly (keyof CapabilityDial)[];
  rows(input: AreaInput): AreaRows;
}

// The areas, in fixed order. One line per area.
export const CAPABILITY_AREAS: readonly CapabilityArea[] = [
  SCANNER_AREA,
  CONSOLE_AREA,
  AUTHORITY_AREA,
  GATE_AREA,
  DEFEND_AREA,
  WITNESS_AREA,
  BROKER_AREA,
  OBS_AREA,
  RELAY_AREA,
  CHECKS_AREA,
];

// Every area's rows, as the manifest carries them: writes sorted, each dial list from its one owner, receives in area
// order.
export interface ComposedRows {
  write: CapabilityWrite[];
  dial: CapabilityDial;
  receive: CapabilityReceive[];
  read: string[];
}

export function composeAreaRows(input: AreaInput, areas: readonly CapabilityArea[] = CAPABILITY_AREAS): ComposedRows {
  const whoOwner = new Map<string, CapabilityAreaName>();
  const dialOwner = new Map<string, CapabilityAreaName>();
  for (const area of areas) {
    for (const who of area.who) {
      if (whoOwner.has(who))
        throw new CapabilitiesError(`${who} is owned by two areas: ${whoOwner.get(who)} and ${area.area}`);
      whoOwner.set(who, area.area);
    }
    for (const key of area.dial) {
      if (dialOwner.has(key)) {
        throw new CapabilitiesError(`dial list ${key} is owned by two areas: ${dialOwner.get(key)} and ${area.area}`);
      }
      dialOwner.set(key, area.area);
    }
  }
  const write: CapabilityWrite[] = [];
  const dial: CapabilityDial = { scanner_proxy: [], sink: [], console_proxy: [], install_responder: [] };
  const receive: CapabilityReceive[] = [];
  const read = new Map<string, CapabilityAreaName>();
  for (const area of areas) {
    const rows = area.rows(input);
    for (const action of rows.read ?? []) {
      const owner = read.get(action);
      if (owner !== undefined && owner !== area.area)
        throw new CapabilitiesError(`read ${action} is claimed by two areas: ${owner} and ${area.area}`);
      read.set(action, area.area);
    }
    for (const w of rows.write) {
      if (!area.who.includes(w.who))
        throw new CapabilitiesError(`area ${area.area} writes as ${w.who}, which it does not own`);
      write.push(w);
    }
    for (const [key, hosts] of Object.entries(rows.dial) as [keyof CapabilityDial, string[]][]) {
      if (!area.dial.includes(key))
        throw new CapabilitiesError(`area ${area.area} fills dial list ${key}, which it does not own`);
      dial[key] = hosts;
    }
    receive.push(...rows.receive);
  }
  write.sort((a, b) => (`${a.who} ${a.where}` < `${b.who} ${b.where}` ? -1 : 1));
  return { write, dial, receive, read: [...read.keys()].sort() };
}

// ---- the plans -------------------------------------------------------------------------------------------------------

// tools/plan.ts's derivation, in the manifest's own spelling.
function planLines(lines: readonly PlanLine[]): CapabilityPlanLine[] {
  return lines.map((l) => ({
    type: l.type,
    ...(l.kind === undefined ? {} : { kind: l.kind }),
    count: l.count,
    note: l.note,
  }));
}

export function capabilityPlan(plan: TemplatePlan): CapabilityPlan {
  return {
    template: plan.template,
    template_sha256: plan.templateSha256,
    creates: planLines(plan.creates),
    modifies: planLines(plan.modifies),
    retains: planLines(plan.retains),
    actions: [...plan.actions],
    cost: plan.cost.map((c) => ({
      line: c.line,
      unit: c.unit,
      charge: c.charge,
      count: c.count,
      derived: c.derived,
      ...(c.note === undefined ? {} : { note: c.note }),
    })),
    price_basis: REGION_PRICE_RULE,
    irreversible: [...plan.irreversible],
    failure: plan.failure.map((f) => ({ when: f.when, leaves: [...f.leaves], recovery: f.recovery })),
    blockers: plan.blockers.map((b) => ({
      resource: b.resource,
      type: b.type,
      why: b.why,
      at_create: b.atCreate,
      once_finished: b.onceFinished,
      retained: b.retained,
      fills: b.fills,
      find: [...b.find],
      command: [...b.command],
      ...(b.note === undefined ? {} : { note: b.note }),
    })),
    will_not: [...plan.willNot],
  };
}

// ---- the manifest ----------------------------------------------------------------------------------------------------

export interface BuildOptions {
  root?: string;
  release: string;
  // Build the manifest with Defend on (capabilities-defend.json).
  defend?: boolean;
}

export function buildCapabilities(opts: BuildOptions): CapabilityManifest {
  const root = resolve(opts.root ?? ROOT);
  const facts = releaseFacts({ root });
  const ctx: TemplateContext = {
    instance: facts.instance,
    consoleEnabled: facts.consoleEnabled,
    provider: facts.provider,
  };

  // The roles come from src/release/derive/, the code the gate runs over the same released templates.
  const defend = opts.defend === true;
  const templates = new Map<string, Uint8Array>();
  for (const spec of [...CAPABILITY_TEMPLATES, ...DEFEND_TEMPLATES]) {
    const file = resolve(root, spec.file);
    if (existsSync(file)) templates.set(spec.file.slice(spec.file.lastIndexOf("/") + 1), readFileSync(file));
  }
  const { roles: aws_roles, edgeTemplate } = awsRolesOf(parseTemplates(templates), defend, ctx);

  const { write, dial, receive, read: aws_actions } = composeAreaRows({ facts, edgeTemplate, defend });

  // Every template PLAN_TEMPLATES names, or planSet refuses and names the missing ones.
  const plans = planSet(root)
    .filter((p) => defend || !DEFEND_TEMPLATE_NAMES.has(p.template))
    .map(capabilityPlan);

  const gate_inventory = gateInventoryGrants(root);
  const body: CapabilityManifestBody = {
    v: 1,
    release: opts.release,
    instance: facts.instance,
    read: {
      aws_roles,
      kubernetes: facts.kubernetes,
      ...(gate_inventory.length ? { gate_inventory } : {}),
      ...(aws_actions.length === 0 ? {} : { aws_actions }),
    },
    write,
    dial,
    receive,
    secrets: facts.secrets,
    ...(plans.length === 0 ? {} : { plan: plans }),
  };
  const manifest: CapabilityManifest = { ...body, sha256: capabilitiesSha256(body) };
  const parsed = CapabilityManifestSchema.safeParse(manifest);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    throw new CapabilitiesError(
      `the manifest this tree builds is not a capability manifest (${first?.path.join(".") ?? ""}: ${first?.message ?? "invalid"})`,
    );
  }
  return parsed.data;
}

export function manifestJson(manifest: CapabilityManifest): string {
  return `${JSON.stringify(manifest, null, 2)}\n`;
}

export function readManifest(path: string): CapabilityManifest {
  const parsed = CapabilityManifestSchema.safeParse(JSON.parse(readFileSync(path, "utf8")));
  if (!parsed.success) throw new CapabilitiesError(`${path} is not a capability manifest`);
  return parsed.data;
}

// ---- the diff ---------------------------------------------------------------------------------------------------------

function lines(manifest: CapabilityManifest): Map<string, string> {
  const out = new Map<string, string>();
  for (const role of manifest.read.aws_roles) {
    const accounts = role.accounts === "hub" ? "hub" : role.accounts === undefined ? "onboarded" : "listed accounts";
    const until = role.until === undefined ? "" : `, until ${role.until}`;
    const actions = role.actions === undefined ? "" : `, ${role.actions.length} actions`;
    const managed = role.managed === undefined ? "" : `, ${role.managed.join(" + ")}`;
    out.set(
      `read role ${role.role}`,
      `read role ${role.role} (${accounts}${managed}${actions}${until}, policies ${role.inline_sha256?.slice(0, 12) ?? "none"})`,
    );
  }
  for (const { action, resources } of manifest.read.gate_inventory ?? [])
    out.set(`gate reader ${action}`, `install service reader ${action} on ${resources.join(", ")}`);
  for (const action of manifest.read.aws_actions ?? []) out.set(`read aws ${action}`, `read aws ${action}`);
  for (const [name, grant] of Object.entries(manifest.read.kubernetes)) {
    const words = Array.isArray(grant)
      ? grant.join("; ")
      : `groups ${grant.groups.join(",")}; never ${grant.never.join(",")}`;
    out.set(`read kubernetes ${name}`, `read kubernetes ${name} (${words})`);
  }
  for (const w of manifest.write) out.set(`write ${w.who} ${w.where}`, `write ${w.who}: ${w.where}`);
  for (const [listName, hosts] of Object.entries(manifest.dial)) {
    for (const host of hosts as string[]) out.set(`dial ${host} (${listName})`, `dial ${host} (${listName})`);
  }
  for (const r of manifest.receive) {
    const key = `receive ${r.host}${r.path ?? ""}`;
    out.set(key, `${key} (${r.auth}, to ${r.to}${r.until === undefined ? "" : `, until ${r.until}`})`);
  }
  for (const s of manifest.secrets) {
    out.set(
      `secret ${s.name}`,
      `secret ${s.name} (keys ${s.keys.join(",") || "none"}; read by ${s.readers.join(",") || "nobody"})`,
    );
  }
  // One line per act.
  for (const p of manifest.plan ?? []) {
    const counts = (xs: readonly CapabilityPlanLine[]): number => xs.reduce((n, l) => n + l.count, 0);
    out.set(
      `plan ${p.template}`,
      `plan ${p.template} (${counts(p.creates)} created, ${counts(p.modifies)} changed, ${counts(p.retains)} kept, ${p.price_basis ?? "historical release pricing"}, ${p.blockers.length} delete blockers, ${p.will_not.length} will-nots, template ${p.template_sha256.slice(0, 12)})`,
    );
  }
  return out;
}

// One line per change, in reading order: what was added, what was removed, what changed in place.
export function diffCapabilities(base: CapabilityManifest, head: CapabilityManifest): string[] {
  const before = lines(base);
  const after = lines(head);
  const out: string[] = [];
  for (const [key, value] of after) {
    const old = before.get(key);
    if (old === undefined) out.push(`+ ${value}`);
    else if (old !== value) out.push(`~ ${value}`);
  }
  for (const [key, value] of before) if (!after.has(key)) out.push(`- ${value}`);
  return out.sort((a, b) => (a.slice(2) < b.slice(2) ? -1 : a.slice(2) > b.slice(2) ? 1 : a < b ? -1 : 1));
}

export const AREA_INDEX = {
  area: "Per-component capability descriptions behind the golden files in `tools/__fixtures__/`.",
  short: "Capability descriptions",
  tests: "`tools/capabilities.test.ts`",
} as const;
