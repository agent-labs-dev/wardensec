import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type CfnObject, evaluateConditions, parseTemplate } from "../../../tools/cfn.js";
import { CHART_DIR } from "../../../tools/chart-lint.js";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { CHECK_IDS, type CheckAnswer, type CheckId, overallStatus } from "../../checks/catalogue.js";
import { type AwsPlace, type ExpectedRow, expectedFromChart, expectedFromTemplate } from "../../footprint/expected.js";
import { buildInventory } from "../../footprint/inventory.js";
import type { K8sObjectRef, LiveRead, StackResource } from "../../footprint/live.js";
import type { InstallInventory } from "../../footprint/record.js";
import type { TemplateName } from "../../footprint/why.js";
import { keeperDoor } from "../../gate/door.js";
import type { AdoptionJournal } from "../../gate/journal.js";
import { serialiseCallToPlan } from "../../lane/latency.js";
import { ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { DEFAULT_AGENT_CEILINGS } from "../../model/config.js";
import { baseDraft } from "../../obs/__fixtures__/telemetry.js";
import { ALARM_TOKENS, SCRAPER_IDS } from "../../obs/labels.js";
import { buildTelemetry, type RunTelemetry } from "../../obs/telemetry.js";
import { baselineFacts } from "../../posture/__fixtures__/posture.js";
import type { ReleaseTrust } from "../../release/posture.js";
import type { StepName } from "../../run/budgets.js";
import { RECORDING_VERSION } from "../demo/site.js";
import { inventoryLines } from "../home/costs.js";
import type { Footprint, LiveSnapshot } from "../model/cases.js";
import type { LaneHealthRead, ObsSelf } from "../pages/health.js";
import type { EstateChange } from "../types.js";
import type { ContainRead } from "../words/contain.js";
import { CLUSTERS, DEMO_ESTATE_ACCOUNTS, DEMO_REGION_SCOPES, DEMO_REGIONS } from "./big-board.js";
import { timeline } from "./contain.js";
import { DEMO_MODELS, demoUlid, HUB, iso, PROD } from "./demo-plans.js";
import { type DemoSingle, demoActEntry } from "./demo-single.js";
import { SIGN_HOST } from "./signing.js";

// DEMO ONLY (tools/console-local.ts). A healthy install for the public demo:
// what a running install's readers would find, built the way the product builds each record. The footprint is the real
// templates and chart, matched against a live read that finds exactly what they declare; the telemetry is the
// product's own builder over the fixture draft; the contain records are the timeline fixture's, with their figures
// computed by the design's formulas. Every account is the demo estate's, every digest is a seeded sha256.

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const DAY_MS = 86_400_000;
const seeded = (s: string): string => createHash("sha256").update(`wardensec demo ${s}`).digest("hex");

/** The demo estate: the hub Warden runs in, and the three member accounts it watches (the board's accounts). */
export const DEMO_ACCOUNTS = DEMO_ESTATE_ACCOUNTS;
/** The clusters the estate runs: Warden's own node sits in the hub's platform cluster. */
export const DEMO_CLUSTERS = CLUSTERS.map(([account, region, name]) => ({ account, region, name }));

/** The live-event inputs the estate forwards: each account in the hub's Region, and each cluster's Region. */
export const DEMO_INPUT_SCOPES: readonly { readonly account: string; readonly region: string }[] = [
  ...DEMO_ACCOUNTS.map(({ id }) => ({ account: id, region: "us-east-1" })),
  ...DEMO_CLUSTERS.filter((c) => c.region !== "us-east-1").map(({ account, region }) => ({ account, region })),
];

const FORWARDING = [
  ...DEMO_INPUT_SCOPES,
  ...DEMO_REGION_SCOPES.filter(
    ({ account, region }) => !DEMO_INPUT_SCOPES.some((scope) => scope.account === account && scope.region === region),
  ),
];

/** Where the install runs: the hub's home region, Warden's own cluster in it, and the install id. */
export const DEMO_HUB = { home_region: "us-east-1", cluster: "platform-hub", install_id: "dem7hubq" } as const;

const setupParam = <S extends string, N extends string>(stack: S, name: N, shown: string) => ({
  stack,
  name,
  value_sha256: createHash("sha256").update(shown).digest("hex"),
  shown,
});

/**
 * The parameters setup snapshotted at genesis: the organization trail's log group the install reads, and values as
 * long as a real install's (a role ARN, a region list with no spaces).
 */
export const DEMO_SETUP_PARAMS = [
  setupParam("hub", "TrailLogGroupName", "org-trail/cloudtrail"),
  setupParam("gate", "NodeRoleArn", `arn:aws:iam::${HUB}:role/wardensec-node`),
  setupParam("edge", "PasskeySignIn", "on"),
  setupParam("hub", "ProxiedRegions", DEMO_REGIONS.join(",")),
] as const;

/** The release the ledger adopted and the console runs: one version, real-shaped digests. */
export const DEMO_RELEASE = {
  version: RECORDING_VERSION,
  release_sha256: seeded(`release ${RECORDING_VERSION}`),
  kernel_sha256: seeded(`kernel ${RECORDING_VERSION}`),
  seq: 1,
} as const;

// ---- the footprint: the real templates, read back as installed --------------------------------------------------------

const HUB_PLACE: AwsPlace = { account: HUB, region: DEMO_HUB.home_region };
const HUB_STACKS: readonly (readonly [TemplateName, string])[] = [
  ["base", "wardensec-base"],
  ["release", "wardensec-release"],
  ["gate", "wardensec-gate"],
  ["hub", "wardensec-hub"],
  ["hub-global", "wardensec-hub-global"],
  ["cluster", "wardensec-cluster"],
  ["defend", "wardensec-defend"],
  ["address", "wardensec-address"],
  ["edge", "wardensec-edge"],
];
const template = (t: string): unknown =>
  parseTemplate(readFileSync(join(ROOT, `infra/cloudformation/wardensec-${t}.yaml`), "utf8"));
/**
 * The values each hub stack was launched with that a price reads: the hub's interface endpoints sit in two
 * private subnets, one per zone the platform cluster's node group uses, so each is priced at two zones, as the installer
 * prices them. Every other count is the template's default.
 */
export const DEMO_STACK_PARAMETERS: Readonly<Partial<Record<TemplateName, Readonly<Record<string, string>>>>> = {
  hub: { EndpointSubnetIds: "subnet-0d3a5c19e2b7f4a61,subnet-07c8e4b21a9d3f5e2" },
  cluster: { NodeSubnetIds: "subnet-0d3a5c19e2b7f4a61,subnet-07c8e4b21a9d3f5e2", NodeCount: "1" },
};

const inventoryMemo = new Map<string, InstallInventory>();

/**
 * What a stack launched with Hosting=ecs holds: the template's resources whose Condition holds for that value and the
 * template's own defaults (an ECS install names no cluster and no cluster audit log), as CloudFormation creates them.
 */
function onEcs(body: unknown, place: AwsPlace): unknown {
  const t = body as CfnObject;
  const params = (t.Parameters ?? {}) as Record<string, CfnObject>;
  if (!("Hosting" in params)) return body;
  const resources = (t.Resources ?? {}) as Record<string, CfnObject>;
  const refs: Record<string, string | string[]> = {};
  for (const [name, p] of Object.entries(params)) {
    const given = String(p.Default ?? `<${name}>`);
    // A list parameter is a list to Fn::Join and Fn::Select.
    refs[name] = /List/.test(String(p.Type)) ? (given === "" ? [] : given.split(",")) : given;
  }
  for (const id of Object.keys(resources)) refs[id] ??= `<${id}>`;
  Object.assign(refs, { Hosting: "ecs", ClusterName: "", ClusterAuditLogGroup: "" });
  const conditions = evaluateConditions(t, {
    pseudo: { "AWS::Partition": "aws", "AWS::AccountId": place.account, "AWS::Region": place.region },
    refs,
    getAtts: {},
  });
  const kept = Object.entries(resources).filter(
    ([, r]) => typeof r.Condition !== "string" || conditions[r.Condition] === true,
  );
  return { ...t, Resources: Object.fromEntries(kept) };
}

/**
 * The install's inventory, as the last full scan wrote it: every stack, member and chart object, read as declared. An
 * install without Defend has no Defend stacks, so Footprint prices it without them.
 */
/**
 * `single`: an install that watches its own account alone (the first-scan scenario): the hub's stacks in that account,
 * and no member account.
 */
export function demoInventory(
  atMs: number,
  defend = true,
  single?: { readonly account: string; readonly ecs?: true },
): InstallInventory {
  const ecs = single?.ecs === true;
  const key = `${defend}|${single?.account ?? ""}|${ecs}`;
  const memo = inventoryMemo.get(key);
  if (memo !== undefined) return memo;
  const hubPlace: AwsPlace = single === undefined ? HUB_PLACE : { ...HUB_PLACE, account: single.account };
  const rows: ExpectedRow[] = [];
  // An ECS install's hub stacks: wardensec-ecs where the cluster stack is, and no Kubernetes cluster at all
  // (footprint/__fixtures__/uninstall.ts ECS_HUB_STACKS).
  const stacksOf = ecs
    ? HUB_STACKS.map(([t, s]) => (t === "cluster" ? (["ecs", "wardensec-ecs"] as const) : ([t, s] as const)))
    : HUB_STACKS;
  for (const [t, stack] of stacksOf) {
    if (!defend && t === "defend") continue;
    const parameters = DEMO_STACK_PARAMETERS[t];
    rows.push(
      ...expectedFromTemplate({
        template: t,
        stack,
        place: hubPlace,
        body: ecs ? onEcs(template(t), hubPlace) : template(t),
        ...(parameters === undefined ? {} : { parameters }),
      }),
    );
  }
  for (const a of single === undefined ? DEMO_ACCOUNTS.slice(1) : []) {
    const place: AwsPlace = { account: a.id, region: "us-east-1" };
    rows.push(
      ...expectedFromTemplate({ template: "member", stack: "wardensec-member", place, body: template("member") }),
    );
    if (!defend) continue;
    rows.push(
      ...expectedFromTemplate({
        template: "member-defend",
        stack: "wardensec-member-defend",
        place,
        body: template("member-defend"),
      }),
    );
  }
  const chart = readChart(CHART_DIR);
  const values = structuredClone(chartValues(chart)) as Record<string, Record<string, unknown>>;
  values.aws = { ...values.aws, installId: DEMO_HUB.install_id };
  const objects = ecs ? [] : renderChart(chart, values).objects;
  if (!ecs) rows.push(...expectedFromChart({ cluster: DEMO_HUB.cluster, namespace: "wardensec", objects }));
  const stacks = new Map<string, { place: AwsPlace; resources: StackResource[] }>();
  const k8s: K8sObjectRef[] = [];
  for (const r of rows) {
    if (r.match.by === "stack" && "account" in r.place) {
      const s = stacks.get(r.match.stack) ?? { place: r.place, resources: [] };
      if (s.place.account === r.place.account) {
        s.resources.push({
          logical_id: r.match.logical_id,
          physical_id:
            r.kind === "AWS::ResourceGroups::Group"
              ? seeded(`group ${r.match.logical_id}`).slice(0, 26)
              : `wardensec-${r.match.logical_id.toLowerCase()}`,
          type: r.kind,
          status: "CREATE_COMPLETE",
        });
      }
      stacks.set(r.match.stack, s);
    }
    if (r.match.by === "k8s" && "cluster" in r.place) {
      k8s.push({
        api_version: r.match.api_version,
        kind: r.match.kind,
        namespace: r.place.namespace,
        name: r.match.name,
      });
    }
  }
  // The pods the chart's Deployments run now, one per replica, as the read lists them beside the chart's own objects;
  // the scheduled scan's job has finished, so it runs none.
  for (const o of objects as readonly {
    kind?: unknown;
    metadata?: { name?: unknown };
    spec?: { replicas?: unknown };
  }[]) {
    if (o.kind !== "Deployment" || typeof o.metadata?.name !== "string") continue;
    const replicas = typeof o.spec?.replicas === "number" ? o.spec.replicas : 1;
    for (let n = 0; n < replicas; n++) {
      k8s.push({
        api_version: "v1",
        kind: "Pod",
        namespace: "wardensec",
        name: `${o.metadata.name}-${seeded(`pod ${o.metadata.name} ${n}`).slice(0, 5)}`,
      });
    }
  }
  const live: LiveRead = {
    stacks,
    k8s: ecs ? new Map() : new Map([[DEMO_HUB.cluster, k8s]]),
    tagged: [{ place: hubPlace, resources: [] }],
    gaps: [],
  };
  const inventory = buildInventory({
    install_id: DEMO_HUB.install_id,
    at: iso(atMs),
    release: `v${DEMO_RELEASE.version}`,
    expected: rows,
    live,
    model_ceiling_day_usd: DEFAULT_AGENT_CEILINGS.day_usd,
    model_case_reserve_day_usd: DEFAULT_AGENT_CEILINGS.attack_reserve_usd,
  }).inventory;
  inventoryMemo.set(key, inventory);
  return inventory;
}

// ---- the checks function, the gate's journal and the doors -----------------------------------------------------------

/** The checks function's answer for each guided step: every one done, read from AWS. */
export function demoCheck(check: CheckId, atMs: number, pagerPending = false): CheckAnswer {
  const at = iso(atMs);
  const items: Record<CheckId, CheckAnswer["items"]> = {
    // One item per role, named by its role as the checks function names it. Hunt's model access is not enabled, so
    // its probe is refused and the run keeps hunt rules-only (the agents' record says the same).
    bedrock_access: (["lead", "triage", "hunt", "refuter"] as const).map((role) =>
      role === "hunt"
        ? { subject: role, detail: DEMO_MODELS[role], status: "needed", reason: "model_no_access" }
        : { subject: role, detail: DEMO_MODELS[role], status: "done", reason: "model_ok" },
    ),
    dns_delegation: [{ subject: "console.wardensec.example.com", status: "done", reason: "ns_match" }],
    email_confirmed: [
      {
        subject: "wardensec-pager",
        status: "needed",
        reason: pagerPending ? "sub_pending" : "sub_authenticated",
        detail: "1",
      },
      { subject: "wardensec-notice", status: "done", reason: "sub_confirmed", detail: "1" },
    ],
    eks_access_entries: DEMO_CLUSTERS.map((c) => ({
      subject: `${c.account}/${c.region}/${c.name}`,
      status: "done",
      reason: "mode_api",
    })),
    org_trusted_access: [{ subject: "organization", status: "done", reason: "trusted_access_on" }],
  };
  return {
    check,
    status: overallStatus(items[check]),
    source: "aws",
    at,
    items: items[check],
    ...(check === "email_confirmed"
      ? {
          email_recipients: {
            "wardensec-pager": [
              { hint: "p***@e***", state: pagerPending ? ("pending" as const) : ("confirmed" as const) },
              { hint: "a***@e***", state: "gone" as const },
            ],
            "wardensec-notice": [{ hint: "n***@e***", state: "confirmed" as const }],
          },
        }
      : {}),
    ...(check === "bedrock_access" ? { probes: { used: 4, limit_reached: false } } : {}),
  };
}
export const DEMO_CHECKS: readonly CheckId[] = CHECK_IDS;

/** The gate's adoption of the genesis release: delivered, watched and settled. */
export function demoAdoption(genesisMs: number): { at_ms: number; adoption: AdoptionJournal } {
  const since = genesisMs + 40 * 60_000;
  return {
    at_ms: since + 15 * 60_000,
    adoption: {
      record_sha256: null,
      release_sha256: DEMO_RELEASE.release_sha256,
      previous_sha256: null,
      rolled_back_from: null,
      kube_plan_sha256: seeded(`kube plan ${RECORDING_VERSION}`),
      phase: "settled",
      since_ms: since,
      code: null,
    },
  };
}

/** Each person's door, as the gate's last run read it: the owner and both keepers signed in. */
export function demoDoors(atMs: number, keeperIds: readonly string[]) {
  return {
    at_ms: atMs,
    rows: [
      { username: "wd-owner", record_sha256: null, state: "open" as const },
      ...keeperIds.map((id) => ({
        username: keeperDoor(id),
        record_sha256: seeded(`door ${id}`),
        state: "open" as const,
      })),
    ],
  };
}

/** Who can change Warden, as the last full scan read the hub's IAM. */
export const DEMO_WHO_CAN_CHANGE = {
  principals: [
    { arn: `arn:aws:iam::${HUB}:role/platform-admins`, kinds: ["administrator", "stacks"] },
    { arn: `arn:aws:iam::${HUB}:role/security-engineering`, kinds: ["stacks"] },
  ],
  unread: [],
};

/** What the daily full scan `back` days before the newest spent on its AI checks, in dollars: Health and Runs agree. */
export function demoRunUsd(back: number): number {
  return (460_000 + (back % 4) * 30_000) / 1_000_000;
}

// ---- health: the last 30 daily full scans, and Warden's own measures ---------------------------------------------

/** The newest 30 full scans, one a day at 06:00 UTC, each sealed a few minutes later. */
/** A daily full scan's steps and their usual time, in run order (run/budgets.ts STEP_NAMES). */
const DEMO_STEP_MS: readonly (readonly [StepName, number])[] = [
  ["boot", 2_100],
  ["selfcheck", 3_400],
  ["scope", 1_200],
  ["collect_aws", 118_000],
  ["collect_k8s", 21_000],
  ["vulns", 14_000],
  ["normalise", 6_500],
  ["diff", 2_200],
  ["graph", 9_800],
  ["rules", 12_400],
  ["investigate", 31_000],
  ["cases", 1_900],
  ["render", 4_300],
  ["persist_post", 5_600],
  ["agents", 18_000],
  ["exit", 400],
];

export function demoTelemetry(nowMs: number): RunTelemetry[] {
  const day0 = Date.UTC(
    new Date(nowMs).getUTCFullYear(),
    new Date(nowMs).getUTCMonth(),
    new Date(nowMs).getUTCDate(),
    6,
  );
  const last = day0 <= nowMs ? day0 : day0 - DAY_MS;
  return Array.from({ length: 30 }, (_, i) => {
    const started = last - i * DAY_MS;
    const d = baseDraft();
    d.run_id = demoUlid(started, `full ${i}`);
    d.started = iso(started);
    d.scheduled_for = iso(started - 60_000);
    d.sealed_at = iso(started + 252_000 + (i % 5) * 7_000);
    d.release = `wardensec-${DEMO_RELEASE.version}`;
    d.image_digest = `sha256:${seeded(`image ${RECORDING_VERSION}`)}`;
    d.git_sha = seeded(`git ${RECORDING_VERSION}`).slice(0, 40);
    d.rulepack_version = "2026.09.1";
    // Every wanted read came back (the 900 the rail counts), every event family drained.
    d.collect.cells_expected = 900;
    d.collect.status = { ...d.collect.status, OK: 900 };
    d.collect.families = (["tamper", "identity", "key", "trust", "eks", "sign", "exposure", "compute"] as const).map(
      (family) => ({ family, outcome: "ok" as const, names_not_drained: 0 }),
    );
    // The agents ran on their models, inside the day's cap.
    d.intel.model_state = "on";
    d.intel.day_cap_micros = 15_000_000;
    d.intel.run_cap_micros = 750_000;
    d.intel.day_usd_micros = 2_100_000 - i * 9_000;
    d.intel.run_usd_micros = Math.round(demoRunUsd(i) * 1_000_000);
    // Every alarm read and quiet; the scrapers and the network policy probe answered.
    d.alarms = ALARM_TOKENS.map((alarm) => ({ alarm, state: "OK" as const, since: null }));
    d.alarms_read_at = iso(started + 240_000);
    d.obs_prev = {
      scrapes_24h: Object.fromEntries(SCRAPER_IDS.map((s) => [s, 96])) as never,
      otlp_failures_24h: 0,
      endpoint_ready: true,
      netpol_probe: "held",
    };
    // The service levels as the scanner measures them: the launch release runs no Witness, so no row is its.
    d.slo = {
      ...d.slo,
      levels: d.slo.levels.filter((l) => l.slo !== "witness").map((l) => ({ ...l, source: "scanner" as const })),
    };
    // Each step's time, a little different each day, so Health's step timing has its 30 days.
    let start = 0;
    d.steps = DEMO_STEP_MS.map(([step, ms], n) => {
      const duration = Math.round(ms * (1 + ((i * 7 + n * 3) % 11) / 40));
      const row = {
        step,
        span_id: seeded(`span ${i} ${step}`).slice(0, 16),
        start_ms: start,
        duration_ms: duration,
        wall_ms: null,
        outcome: "ok" as const,
        heap_peak_mb: 180 + n * 12,
        rss_peak_mb: 320 + n * 15,
      };
      start += duration;
      return row;
    });
    // The authority ledger the scan walked verified, at the record the keepers' last change wrote.
    d.integrity = {
      ...d.integrity,
      authority: { seq: 14, ok: true, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 2 },
    };
    // Defend's verifier ticked moments before the scan read its anchor: it is on and nothing is paused.
    d.integrity.defend = {
      seq: 41 - i,
      live: 0,
      applied_24h: 0,
      reverted_24h: 0,
      refused_24h: 0,
      paused: false,
      tick_age_s: 38,
    };
    return buildTelemetry(d, { scopeSize: 50 });
  });
}

export const DEMO_OBS_SELF: ObsSelf = { records: { runs: 30, telemetry: 30, counters: 30 } };

// ---- contain records: 30 days of them, and the attack's own once it is contained ------------------------------------

const BASE = Date.parse("2026-10-20T10:00:00Z");
const atS = (ms: number) => Math.round((ms - BASE) / 1000);

/** The practice runs of the last 30 days, each its own case and plan. */
function history(nowMs: number): string[] {
  // Practice runs only: a real case contained in the window would be on Cases too, and the demo estate has none but the
  // attack the visitor watches, whose own record joins these once its plan is signed and holds.
  const past = [
    {
      daysAgo: 27,
      t: { t0: 0, t1: 3, t2: 4, t3: 6, t4: 31, t5: 33, t6: 95, t7: 118, t8a: 141, t8: 141, t9: 147 },
      n: 2,
      drill: true,
    },
    {
      daysAgo: 13,
      t: { t0: 0, t1: 3, t2: 4, t3: 6, t4: 29, t5: 31, t6: 70, t7: 92, t8a: 113, t8: 113, t9: 118 },
      n: 2,
      drill: true,
    },
    {
      daysAgo: 4,
      t: { t0: 0, t1: 2, t2: 3, t3: 5, t4: 27, t5: 29, t6: 61, t7: 84, t8a: 104, t8: 104, t9: 110 },
      n: 2,
      drill: true,
    },
  ];
  return past.map((p, i) =>
    JSON.stringify(
      timeline({
        case_id: seeded(`past case ${i}`),
        plan_hash: seeded(`past plan ${i}`),
        drill: p.drill,
        t: p.t,
        at_s: atS(nowMs - p.daysAgo * DAY_MS - 3 * 3600_000),
        contained: { state: "contained", actors_contained: p.n, actors: p.n, steps_contained: p.n + 1, steps: p.n + 1 },
      }),
    ),
  );
}

/** The attack's own record once its plan is signed and every step held: its marks are the recording's. */
function liveRecord(s: LiveSnapshot): string | null {
  const c = s.cases.find((x) => x.status === "contained");
  if (c === undefined) return null;
  const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
  const exec = plan?.execution;
  if (plan === undefined || exec === undefined || exec.signed_at === null) return null;
  const done = exec.steps.map((x) => x.finished_at).filter((x): x is string => x !== null);
  if (done.length === 0) return null;
  const first = Date.parse(c.timeline[0]?.at ?? c.opened_at);
  const ready = s.activity.find((a) => a.id === "act/ready");
  const t = (iso8601: string) => atS(Date.parse(iso8601)) - atS(first);
  const effect = Math.min(...done.map(t));
  const all = Math.max(...done.map(t));
  const lineage = c.actors.filter((a) => a.role_in_case !== "infrastructure").length;
  return JSON.stringify(
    timeline({
      case_id: c.case_id,
      plan_hash: plan.plan_sha256,
      t: {
        t0: 0,
        t1: 8,
        t2: 10,
        t3: t(c.opened_at),
        t4: ready === undefined ? t(plan.plan.created) : t(ready.at),
        t5: (ready === undefined ? t(plan.plan.created) : t(ready.at)) + 2,
        t6: t(exec.signed_at),
        t7: effect,
        t8a: all,
        t8: all,
        t9: all + 6,
      },
      at_s: atS(first),
      contained: {
        state: "contained",
        actors_contained: lineage,
        actors: lineage,
        steps_contained: plan.plan.steps.length,
        steps: plan.plan.steps.length,
      },
    }),
  );
}

/** The contain records of the last 30 days, as the reader finds them now. */
export function demoContainRead(nowMs: number, s: LiveSnapshot): ContainRead & { readonly records: readonly string[] } {
  const live = liveRecord(s);
  // The store's own time is the recording's: read at the harness's fixed clock, the attack's record (ending after it)
  // fell outside the window and the panel never counted the case the visitor just watched.
  const at = Math.max(nowMs, Date.parse(s.at) || 0);
  return { now_ms: at, records: [...history(at), ...(live === null ? [] : [live])] };
}

// ---- the event lane's last hour, what changed in the estate, how the install is set up, what Defend holds ----------

/** The lane's cycles of the last hour, one every five minutes, each read, persisted and handed off; and the attack's
 *  call-to-plan record once its plan is drafted. */
// The live-event rules an open case's own records set off, as the reader's cycle that read them counts them: a key made
// for another user (LR-03), and three or more identities or keys made in one cycle (LR-04).
const MINTS = new Set(["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile"]);
function laneHitsIn(s: LiveSnapshot, fromMs: number, toMs: number): string[] {
  const names = s.cases
    .flatMap((c) => c.evidence)
    .filter((e) => e.source === "cloudtrail" || e.source === "event_lane")
    .filter((e) => {
      const at = Date.parse(e.at);
      return at >= fromMs && at < toMs;
    })
    .map((e) => e.name);
  const hits: string[] = [];
  for (const n of names) if (n === "CreateAccessKey" || n === "CreateLoginProfile") hits.push("LR-03");
  if (names.filter((n) => MINTS.has(n)).length >= 3) hits.push("LR-04");
  return hits;
}

export function demoLaneRead(clockMs: number, s: LiveSnapshot): LaneHealthRead {
  const nowMs = Math.max(clockMs, Date.parse(s.at) || 0);
  const receipts = Array.from({ length: 12 }, (_, i) => {
    const ended = nowMs - i * 300_000 - 20_000;
    const start = ended - 270_000;
    const id = `${new Date(start).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z-${seeded(`cycle ${i}`).slice(0, 8)}`;
    const t = new ReceiptTally(id, start);
    const received = Math.max(2 * FORWARDING.length + 1, 40 + ((i * 7) % 23));
    t.received(received, 2_000);
    // Every watched account and Region forwards: two events a cycle from each, the rest from the attacked account.
    for (let k = 0; k < received - 1; k++) {
      const scope = k < 2 * FORWARDING.length ? FORWARDING[k % FORWARDING.length] : undefined;
      t.accepted(
        scope?.account ?? PROD,
        scope?.region ?? "us-east-1",
        new Date(start).toISOString().replace(".000Z", "Z"),
      );
    }
    t.persisted(received - 1);
    t.rejected(1);
    t.deleted(received);
    const hits = laneHitsIn(s, start, ended);
    for (const rule of hits) t.hit(rule);
    // The cycle that read a case's first record is the one that seeded it.
    const seededCases = s.cases.filter((c) => {
      const at = Date.parse(c.timeline[0]?.at ?? "");
      return at >= start && at < ended;
    });
    const requests = seededCases.filter((c) => s.plans.some((p) => p.plan_id === c.response.contain_plan_id));
    t.handedOff({
      casesSeeded: hits.length > 0 ? seededCases.length : 0,
      plansRequested: hits.length > 0 ? requests.length : 0,
      budgetStops: 0,
    });
    return serialiseReceipt(t.finish(ended, { receive: 0, persist: 0, delete: 0, fetch: 0 }));
  });
  const c = s.cases[0];
  const plan = c === undefined ? undefined : s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
  const first = c?.timeline[0];
  const latency: LaneHealthRead["latency"] =
    c === undefined || plan === undefined || first === undefined
      ? []
      : [
          {
            text: serialiseCallToPlan({
              v: 1,
              case_id: c.case_id,
              cycle_id: `${first.at.replace(/[-:]/g, "").replace(/Z$/, "")}Z-${seeded("attack cycle").slice(0, 8)}`,
              event: { account: PROD, event_id: demoUuidOf(first.id), event_time: first.at },
              sent_ms: Date.parse(plan.plan.created),
              events_key: null,
              request_key: `wardensec/wardensec/proposals/defend/${first.at.slice(0, 13).replace(/[-T]/g, "")}/${plan.plan_id}.json`,
            }),
            request_written_ms: Date.parse(plan.plan.created),
          },
        ];
  return { now_ms: nowMs, receipts, latency };
}
const demoUuidOf = (seed: string): string => {
  const h = seeded(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
};

/** What changed in the estate over a window: findings opened and resolved by the full scans inside it. */
/**
 * What changed in the estate over a window. The last day is the newest full scan's own board, counted by severity and
 * state (new, resolved, reopened, not seen), so Health says what Runs and Findings say; the days before it follow a
 * steady spread.
 */
export function demoEstateChange(
  window: string,
  board?: { readonly findings: readonly { readonly severity: string; readonly state: string }[] },
): EstateChange {
  const days = window === "24h" ? 1 : window === "7d" ? 7 : window === "30d" ? 30 : window === "90d" ? 90 : 365;
  const k = (n: number) => (days <= 1 && board !== undefined ? 0 : Math.round(n * Math.min(days, 30) ** 0.8));
  const day = (state: string, sev: string): number =>
    board === undefined ? 0 : board.findings.filter((f) => f.state === state && f.severity === sev).length;
  const counts = (c: number, h: number, m: number, l: number, i: number, state = "") => ({
    critical: k(c) + day(state, "critical"),
    high: k(h) + day(state, "high"),
    medium: k(m) + day(state, "medium"),
    low: k(l) + day(state, "low"),
    info: k(i) + day(state, "info"),
  });
  return {
    opened: counts(0.05, 0.4, 0.9, 1.3, 0.6, "NEW"),
    resolved: counts(0.04, 0.5, 0.8, 1.1, 0.5, "RESOLVED"),
    lost_sight: counts(0, 0, 0, 0, 0, "UNOBSERVED"),
    reopened: counts(0, 0.05, 0.1, 0.1, 0, "REOPENED"),
    first_privileged_uses: k(0.2),
    signed_changes: Math.max(1, Math.round(days / 7)),
  };
}

/**
 * How the demo install is set up, as the assurance panel reads it. The approvers and their passkeys are the demo
 * ledger's (one passkey on one device each, as Settings › People lists them); the cluster audit log is on for Warden's
 * own cluster, where its silence alarm sits; the scanner runs on Warden's own node group (the cluster stack's
 * wardensec-node); the signing page is the one the console's Passkeys page opens.
 */
export const DEMO_POSTURE_FACTS = baselineFacts({
  signed_on: "2026-08-08",
  keepers: [
    { name: "Alice", key_class: "device_bound", keys: 1 },
    { name: "Bob", key_class: "device_bound", keys: 1 },
  ],
  keepers_at_signed: 2,
  key_class_at_signed: "device_bound",
  signing: { kind: "aws_assigned", host: SIGN_HOST },
  audit_log: { signed: "on", live: "on" },
  node: { signed_dedicated: true, live_dedicated: true },
});

/** The head and the rows it counts, from the same signed plan steps the case shows. */
export function demoDefendRecord(s: LiveSnapshot, consoleMs: number, single: DemoSingle | null) {
  const nowMs = Date.parse(s.at);
  const shiftMs = consoleMs - nowMs;
  const active: Json[] = [];
  const entries: Array<DemoSingle["entries"][number]> = [];
  for (const c of s.cases) {
    // Each step holds for its own time box from the moment it took effect, as the verifier's ledger fold holds
    // it, and leaves the head when it ends: the same ends the case and Now read from the plan's steps.
    const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
    if (plan === undefined || plan.execution.signed_at === null) continue;
    for (const run of plan.execution.steps) {
      const step = plan.plan.steps.find((x) => x.n === run.n);
      if (step === undefined || run.started_at === null || Date.parse(run.started_at) > nowMs) continue;
      if (run.status === "failed" || run.status === "undone" || run.status === "stopped") continue;
      const ends = Date.parse(run.finished_at ?? run.started_at) + step.time_box_s * 1000;
      if (ends <= nowMs) continue;
      const targetHash = createHash("sha256")
        .update(canon(step.target as never))
        .digest("hex");
      const expires = iso(ends + shiftMs);
      const hash = plan.plan_sha256;
      entries.push((seq) =>
        demoActEntry(seq, "plan_cursor", hash, Date.parse(run.started_at as string) + shiftMs, {
          cursor: {
            n: step.n,
            act: step.act,
            tranche: step.tranche,
            class: step.class,
            target_sha256: targetHash,
            forward: step.binding.forward,
          },
          expires_at: expires,
        }),
      );
      const last = step.binding.forward.at(-1) as Record<string, Json> | undefined;
      if (run.status === "done" && run.finished_at !== null && last !== undefined) {
        const at = Date.parse(run.finished_at) + shiftMs;
        const call = {
          item: step.n,
          step: last.i,
          op: last.op,
          account: last.account,
          region: last.region,
          resource_arn: last.resource_arn,
          params: last.params,
          session: {
            mode: "act",
            role_arn: `arn:aws:iam::${last.account}:role/Wardensec-Defend-Act`,
            session_name: `wd-a-${hash.slice(0, 32)}`,
            source_identity: `wd-defend-${hash.slice(0, 32)}`,
            access_key_id: "ASIAEXAMPLEEXAMPLE02",
            expires: iso(at + 900000),
          },
        } as Json;
        entries.push((seq) => demoActEntry(seq, "read_back_ok", hash, at, { call }));
      }
      active.push({
        act12: hash.slice(0, 12),
        item: step.n,
        action: step.act,
        target_sha256: targetHash,
        class: step.class,
        expires_at: expires,
      });
    }
  }
  if (single?.item) active.push(single.item);
  entries.push(...(single?.entries ?? []));
  const seq = 41 + entries.length;
  return {
    head: {
      v: 1,
      seq,
      hash: seeded(`defend head ${seq}`),
      active,
      paused: null,
      decided_index_sha256: seeded("defend decided index"),
    },
    entries,
  };
}

/** The day's response-plan slots a signed plan took (verifier/store/slots.ts): one per plan signed that UTC day. */
export function demoPlanSlots(s: LiveSnapshot, nowMs: number): number {
  const day = new Date(nowMs).toISOString().slice(0, 10);
  return s.plans.filter((p) => p.execution.signed_at !== null && p.execution.signed_at.slice(0, 10) === day).length;
}

/** The keys behind the running release, as the image's built-in root verifies them: two security keys for the root,
 *  one release key, held by different people, nothing pending. */
export const DEMO_RELEASE_TRUST: ReleaseTrust = {
  rootSerial: 1,
  thresholds: { root: 2, release: 1 },
  require: "security-key",
  distinctCustody: true,
  delayHours: 72,
  keys: [
    {
      kid: `wd-root-${seeded("root key a").slice(0, 8)}`,
      role: "root",
      class: "security_key",
      custody: "release-owner-1",
    },
    {
      kid: `wd-root-${seeded("root key b").slice(0, 8)}`,
      role: "root",
      class: "security_key",
      custody: "release-owner-2",
    },
    {
      kid: `wd-rel-${seeded("release key").slice(0, 8)}`,
      role: "release",
      class: "security_key",
      custody: "release-owner-1",
    },
  ],
  signers: [{ kid: `wd-rel-${seeded("release key").slice(0, 8)}`, class: "security_key", custody: "release-owner-1" }],
  pending: [],
};

// ---- the live record's running costs, from the same inventory -------------------------------------------------------

/**
 * The live record's running costs as the inventory prices them (one cost source): every priced resource the
 * last full scan counted, at list price, with the agents' line from the live record.
 */
function fitUsageNote(note: string, max = 300): string {
  if (note.length <= max) return note;
  const cut = note.slice(0, max);
  const dot = cut.lastIndexOf(".");
  return dot > 0 ? cut.slice(0, dot + 1) : cut;
}

export function demoFootprintOf(inv: InstallInventory, live: Footprint): Footprint {
  const lines: Footprint["lines"] = inventoryLines(inv);
  lines.push(
    live.lines.find((l) => l.place === "bedrock") ?? {
      id: "bedrock",
      item: "Agents on Bedrock",
      place: "bedrock",
      why: "Triage, investigation, hunting and chat; never more than the daily ceiling.",
      usd_month: null,
      basis: "usage; see the model line",
    },
  );
  return {
    lines,
    usd_month_fixed: inv.totals.usd_month_fixed,
    usage_note: fitUsageNote(inv.totals.usd_month_usage_note),
    price_source: live.price_source,
    models: live.models,
  };
}
