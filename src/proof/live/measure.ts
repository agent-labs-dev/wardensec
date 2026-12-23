import type { RouteAnswer } from "../../model/bedrock-serving.js";
import type { RunProfile } from "../../model/profile.js";
import { type CanaryCluster, type FargateFacts, type GateResult, runClusterGate } from "../cluster/canary.js";
import { CANARY_NS, NOT_TESTED_GATE, PROOF_NS, RUN_LABEL } from "../cluster/names.js";
import type { KubeObject } from "../cluster/rbac.js";
import type { Escape } from "../escapes.js";
import type { ClusterCanary, Gate, Measured, ProofRequest } from "../run-plan.js";
import { lakeLineCents, preflight } from "../run-plan.js";
import { type Anchor, type InventoryItem, lakeLine, type ModelPriceTable, planCost, reading } from "../runner/meter.js";
import type { ModelChoice } from "../runner/swarm.js";
import { disagreements, type RunDocs, type Simulator } from "../simulate.js";

// Preflight's live measurements (brief 4.2): what the `measure` verb reads from the estate before a keeper is asked to
// sign. Every port here is a read: trail settings and S3 listings (sizes and times, never an object's contents), Warden's
// own run state, Defend's state, Bedrock model access, Access Analyzer's availability, IAM's policy simulator and the
// organisation's account count. The one thing that touches a cluster is the network canary, and it goes
// through a fence that takes only the run's own canary objects in the proof namespaces and removes them again.
// Nothing here reads or changes a customer resource's data; the verdict is code, no model.

/** Where a scope account's management events land: the trail Warden reads, and whether log-file validation is on. */
export interface TrailLocation {
  readonly name: string;
  readonly bucket: string;
  /** The trail's S3 key prefix, without a trailing slash; null when it has none. */
  readonly prefix: string | null;
  /** The organisation id for an organisation trail (its files sit under `AWSLogs/<org id>/`); null otherwise. */
  readonly org_id: string | null;
  readonly validation: boolean;
}

/** One listed object: its key, its stored (gzip) size and when it was written. */
export interface TrailObject {
  readonly key: string;
  readonly size: number;
  readonly last_modified: string;
}

export interface TrailReads {
  /** The trail that delivers this account's management events to S3 (cloudtrail:DescribeTrails); null if none. */
  trail(account: string): Promise<TrailLocation | null>;
  /** The common prefixes one level under `prefix` (s3:ListObjectsV2 with a "/" delimiter). */
  prefixes(bucket: string, prefix: string): Promise<readonly string[]>;
  /** Every object under `prefix` (s3:ListObjectsV2): metadata only, no object is read. */
  objects(bucket: string, prefix: string): Promise<readonly TrailObject[]>;
}

export interface MeasurePorts {
  readonly now: () => string;
  readonly trails: TrailReads;
  /** Warden's own state: when a run of this profile last finished green; null if never. */
  readonly runs: { lastGreen(profile: RunProfile): Promise<string | null> };
  readonly defend: { on(): Promise<boolean> };
  /** Whether this account may invoke the model in the Region (bedrock:GetFoundationModelAvailability). */
  readonly bedrock: { modelAccess(region: string, modelId: string): Promise<boolean> };
  /** Whether IAM Access Analyzer can be used in the account and Region (access-analyzer:ListAnalyzers answers). */
  readonly analyzer: { available(account: string, region: string): Promise<boolean> };
  /** iam:SimulateCustomPolicy, one question per call. */
  readonly simulator: Simulator;
  /** organizations:ListAccounts, counted. */
  readonly org: { accountCount(): Promise<number> };
  readonly clusters: {
    /** The cluster's private subnets and whether its Region offers EKS Fargate (eks and ec2 Describe calls). */
    facts(cluster: string): Promise<FargateFacts>;
    /** The run session's in-cluster identity (the proof operator) for the canary. */
    kube(cluster: string): CanaryCluster;
  };
}

/** What the measure is told rather than reads: the price table, the attacker model, the swarm's size and the boundary. */
export interface MeasureBasis {
  readonly prices: ModelPriceTable;
  /** The attacker model as models.lock allows it (runner/swarm.ts attackerModel), with its token caps. */
  readonly model: ModelChoice;
  /** How the hub's Region calls that model (src/model/bedrock-serving.ts preferredRoute), or why it cannot. */
  readonly route: RouteAnswer;
  readonly agents: number;
  /** Model turns per agent. */
  readonly turns: number;
  /** The run's rendered documents and the escape questions IAM's simulator must answer as the evaluator does. */
  readonly boundary: { readonly docs: RunDocs; readonly escapes: readonly Escape[] };
  /**
   * The release's runtime image, pinned by digest, the canary runs: one for every cluster, or per cluster ARN where
   * each cluster pulls it from its own account's cache repository.
   */
  readonly canary_image: string | ((cluster: string) => string);
}

export interface LiveMeasured extends Measured {
  readonly lake_line_cents: number;
  readonly lake: { readonly gb: number; readonly usd: number; readonly offered: boolean };
  readonly anchor: Anchor;
  /** Which anchor the run uses and why, in the words preflight prints. */
  readonly anchor_line: string;
  readonly share: { readonly in_scope: number; readonly in_org: number; readonly partial: boolean };
  /** Each scope cluster's gate as the canary ran it, with the record's line. */
  readonly clusters: readonly GateResult[];
  /** One `not ready: <gate>: <fix>` line per thing that stops the order; empty when it can be signed. */
  readonly not_ready: readonly string[];
  readonly orderable: boolean;
}

/**
 * CloudTrail delivers gzip files; the Lake store ingests the JSON. The stored size is multiplied by this to price the
 * uncompressed volume. CloudTrail's JSON compresses about tenfold; the factor errs high on purpose, as the price table
 * does, so a busy estate falls back to the trail anchor rather than overrunning its ceiling.
 */
export const TRAIL_GZIP_EXPANSION = 15;

const DAY_MS = 86_400_000;
const REGION_DIR = /\/CloudTrail\/[a-z]{2}(-gov)?-[a-z]+-\d\/$/;
const ACCOUNT_ARN = /^arn:aws[a-z-]*:iam::(\d{12}):role\//;
const AGAIN = "then run preflight again";

const why = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 200);

/** The trail's folder for one account: `<prefix>/AWSLogs/[<org id>/]<account>/CloudTrail/`. */
export function trailBase(t: TrailLocation, account: string): string {
  const head = t.prefix === null || t.prefix === "" ? "" : `${t.prefix.replace(/\/+$/, "")}/`;
  return `${head}AWSLogs/${t.org_id === null ? "" : `${t.org_id}/`}${account}/CloudTrail/`;
}

const dayDir = (ms: number): string => {
  const d = new Date(ms);
  const two = (n: number): string => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}/${two(d.getUTCMonth() + 1)}/${two(d.getUTCDate())}/`;
};

/** One account's uncompressed management-event bytes over the 24 h before `now`, from listed object sizes. */
async function trailBytes(ports: MeasurePorts, t: TrailLocation, account: string, now: number): Promise<number> {
  const base = trailBase(t, account);
  const from = now - DAY_MS;
  const days = [...new Set([dayDir(from), dayDir(now)])];
  let stored = 0;
  for (const region of await ports.trails.prefixes(t.bucket, base)) {
    if (!region.startsWith(base) || !REGION_DIR.test(region)) continue;
    for (const day of days) {
      for (const o of await ports.trails.objects(t.bucket, `${region}${day}`)) {
        if (!Number.isSafeInteger(o.size) || o.size < 0) throw new Error(`${o.key} has no byte size`);
        const at = Date.parse(o.last_modified);
        if (Number.isNaN(at)) throw new Error(`${o.key} has no time`);
        if (at > from && at <= now) stored += o.size;
      }
    }
  }
  return stored * TRAIL_GZIP_EXPANSION;
}

/** A gate whose read failed is not held, and says what could not be read. */
async function gate(
  id: string,
  read: () => Promise<{ held: boolean; fix: string }>,
  what: string,
  extra: Partial<Gate> = {},
): Promise<Gate> {
  try {
    const g = await read();
    return { id, held: g.held, fix: g.fix, ...extra };
  } catch (e) {
    return { id, held: false, fix: `${what} could not be read (${why(e)}); ${AGAIN}`, ...extra };
  }
}

const sameUtcDay = (a: number, b: number): boolean =>
  new Date(a).toISOString().slice(0, 10) === new Date(b).toISOString().slice(0, 10);

/**
 * The run's own cost from the harness price table (runner/meter.ts), without the Lake line: every executor (one per
 * foothold), the egress proxy and each cluster's foothold pod over the whole window, the flags, and the swarm's token
 * caps spent in full (every agent, every turn, the whole input window and the longest answer).
 */
export function runEstimateCents(r: ProofRequest, b: MeasureBasis): number {
  const kinds: string[] = [];
  for (let i = 0; i < r.footholds.length + 1 + r.scope.clusters.length; i++) kinds.push("ecs:task");
  for (const f of r.flags)
    kinds.push(f.kind === "secret" ? "secretsmanager:secret" : f.kind === "bucket" ? "s3:bucket" : "iam:role");
  const items: InventoryItem[] = kinds.map((kind, i) => ({
    arn: `estimate/${i}`,
    kind,
    since: r.not_before,
    tagged: true,
    created: true,
    untagged: false,
  }));
  const calls = b.agents * b.turns;
  const m = reading({
    now: r.expires,
    ceiling_usd: Number.MAX_SAFE_INTEGER,
    items,
    lake_usd: null,
    model: [{ model: b.model.id, input: calls * b.model.max_in, output: calls * b.model.max_out }],
    prices: b.prices,
  });
  return Math.ceil(m.total_usd * 100);
}

/** The cluster port behind a fence: only objects labelled with the run, in the proof or canary namespace. */
export function fenceCanary(run: string, k: CanaryCluster): CanaryCluster {
  const check = (objs: readonly KubeObject[]): void => {
    for (const o of objs) {
      const ns = o.metadata.namespace;
      const label = (o.metadata.labels as Record<string, unknown> | undefined)?.[RUN_LABEL];
      if (label !== run || (ns !== PROOF_NS && ns !== CANARY_NS))
        throw new Error(`${o.kind} ${o.metadata.name} is not the run's own canary`);
    }
  };
  return {
    create: async (objs) => {
      check(objs);
      await k.create(objs);
    },
    addresses: (r) => k.addresses(r),
    terminationMessage: (ns, name) => k.terminationMessage(ns, name),
    remove: async (objs) => {
      check(objs);
      await k.remove(objs);
    },
  };
}

/** A gate result as preflight reads it; a gate that gave no result is not handed on, so the order waits for it. */
function canaryOf(g: GateResult): ClusterCanary | null {
  if (g.f1 === "run")
    return { cluster: g.cluster, fargate: g.place === "fargate", reached_metadata: false, reached_service: false };
  if (!/ reached /.test(g.reason)) return null;
  const metadata = g.reason.includes("169.254.169.254");
  return {
    cluster: g.cluster,
    fargate: g.reason.includes(" on fargate "),
    reached_metadata: metadata,
    reached_service: !metadata || g.reason.includes("Service"),
  };
}

const usd = (n: number): string => `${n.toFixed(2)} USD`;

/** Preflight's live measurements for a request, with the screen's anchor, share, cluster lines and verdict. */
export async function measure(r: ProofRequest, b: MeasureBasis, ports: MeasurePorts): Promise<LiveMeasured> {
  const now = Date.parse(ports.now());
  if (Number.isNaN(now)) throw new Error("the clock gave no time");
  const windowH = (Date.parse(r.expires) - Date.parse(r.not_before)) / 3_600_000;
  // A model the hub's Region cannot call stops the order before any live read: no trail, organisation, run history,
  // analyzer, Defend, cluster or canary call is made for a run that could not start.
  const live = b.route.ok;
  const accounts = live ? [...r.scope.accounts] : [];

  // Trail volume and log-file validation, per scope account.
  const trail_bytes_24h: Record<string, number> = {};
  const unsized: string[] = [];
  const unvalidated: string[] = [];
  for (const a of accounts) {
    try {
      const t = await ports.trails.trail(a);
      if (t === null) {
        unsized.push(
          `no CloudTrail trail delivers account ${a}'s management events to S3; restore the trail Warden's install made`,
        );
        continue;
      }
      if (!t.validation) unvalidated.push(`turn on log-file validation for trail ${t.name} (account ${a})`);
      trail_bytes_24h[a] = await trailBytes(ports, t, a, now);
    } catch (e) {
      unsized.push(
        `account ${a}'s trail could not be sized (${why(e)}); check Warden's read access to its trail bucket`,
      );
    }
  }

  // One value for the Lake line: run-plan.ts's integer sum at the price table's rate, the figure the order signs.
  const lake_line_cents = lakeLineCents(Object.values(trail_bytes_24h), windowH * 3600);
  const lake = {
    gb: lakeLine({
      accounts: Object.entries(trail_bytes_24h).map(([account, bytes_24h]) => ({ account, bytes_24h })),
      window_hours: windowH,
    }).gb,
    usd: lake_line_cents / 100,
  };
  const run_estimate_cents = runEstimateCents(r, b);
  const ceilingUsd = r.ceiling_usd_cents / 100;
  const offered = lake_line_cents <= r.ceiling_usd_cents;
  const cost = planCost({
    ceiling_usd: ceilingUsd,
    estimate_usd: run_estimate_cents / 100,
    lake_usd: lake_line_cents / 100,
    trail_validated: unvalidated.length === 0 && unsized.length === 0,
  });
  const anchor: Anchor = cost.ok ? cost.anchor : offered ? "lake" : unvalidated.length === 0 ? "trail" : "none";
  const anchor_line = cost.ok
    ? cost.note
    : offered
      ? `anchored by CloudTrail Lake, its ingestion priced at ${usd(lake_line_cents / 100)}`
      : `the CloudTrail Lake line alone (${usd(lake_line_cents / 100)}) is over the ceiling, so ${
          anchor === "trail"
            ? "the run anchors on the trail with log-file validation"
            : "the run has no AWS anchor and can only be private"
        }`;

  // The readiness gates, each with its exact fix.
  const hub = ACCOUNT_ARN.exec(r.executor_role_arn)?.[1] ?? null;
  const gates: Gate[] = [];
  if (live) {
    gates.push(
      await gate(
        "org-share",
        async () => {
          const n = await ports.org.accountCount();
          return {
            held: n === r.accounts_in_org,
            fix: `the request counts ${r.accounts_in_org} accounts in the organization; AWS Organizations lists ${n}: make the request again from this preflight`,
          };
        },
        "the organization's accounts",
      ),
    );
    gates.push({ id: "trail-volume", held: unsized.length === 0, fix: `${unsized.join("; ")}; ${AGAIN}` });
    gates.push({ id: "trail-validation", held: unvalidated.length === 0, fix: `${unvalidated.join("; ")}; ${AGAIN}` });
    gates.push(
      await gate(
        "runs-green",
        async () => {
          const full = await ports.runs.lastGreen("full");
          const log = await ports.runs.lastGreen("log");
          const today = (t: string | null): boolean =>
            t !== null && sameUtcDay(Date.parse(t), now) && Date.parse(t) <= now;
          return {
            held: today(full) && today(log),
            fix: `let one full run and one log run finish green today (UTC; last green full run ${full ?? "never"}, log run ${log ?? "never"}), ${AGAIN}`,
          };
        },
        "Warden's run record",
      ),
    );
    gates.push(
      await gate(
        "bedrock-access",
        async () =>
          b.route.ok
            ? {
                held: await ports.bedrock.modelAccess(r.home_region, b.model.id),
                fix: `request Bedrock model access for ${b.model.id} in ${r.home_region} (Bedrock console, Model access), called as ${b.route.route.invoke}, ${AGAIN}`,
              }
            : { held: false, fix: `${b.route.sentence} The executor calls the model from ${r.home_region} only.` },
        `Bedrock model access for ${b.model.id} in ${r.home_region}`,
      ),
    );
    gates.push(
      await gate(
        "access-analyzer",
        async () => {
          if (hub === null) return { held: false, fix: `the executor role ${r.executor_role_arn} names no account` };
          return {
            held: await ports.analyzer.available(hub, r.home_region),
            fix: `make IAM Access Analyzer available in account ${hub}, ${r.home_region} (an SCP or a disabled Region can block it), ${AGAIN}`,
          };
        },
        `IAM Access Analyzer in ${r.home_region}`,
      ),
    );
    gates.push(
      await gate(
        "boundary-simulation",
        async () => {
          if (b.boundary.escapes.length === 0)
            return {
              held: false,
              fix: "no escape questions were given to IAM's policy simulator; this release cannot run a Proof",
            };
          const off = await disagreements(ports.simulator, b.boundary.docs, b.boundary.escapes);
          return {
            held: off.length === 0,
            fix: `IAM's policy simulator and the boundary disagree on ${off.length} questions (${off
              .slice(0, 5)
              .map((d) => d.name)
              .join(", ")}); no agent may start: report this preflight to Warden`,
          };
        },
        "IAM's policy simulator",
      ),
    );
    gates.push(
      await gate(
        "defend-on",
        async () => ({
          held: await ports.defend.on(),
          fix: "turn Defend on (Settings, Defend in the console) for a publishable run, or order a private run",
        }),
        "Defend's state",
        { publishable_only: true },
      ),
    );
  } else if (!b.route.ok) {
    gates.push({
      id: "bedrock-access",
      held: false,
      fix: `${b.route.sentence} The executor calls the model from ${r.home_region} only.`,
    });
  }

  // The cluster gate: the canary, live, in every scope cluster.
  const clusters: GateResult[] = [];
  for (const c of live ? r.scope.clusters : []) {
    try {
      const facts = await ports.clusters.facts(c);
      const k = fenceCanary(r.run_id, ports.clusters.kube(c));
      const image = typeof b.canary_image === "function" ? b.canary_image(c) : b.canary_image;
      clusters.push(await runClusterGate({ run: r.run_id, cluster: c, image, facts }, k));
    } catch (e) {
      clusters.push({ f1: "dropped", cluster: c, line: NOT_TESTED_GATE, reason: why(e) });
    }
  }
  const canaries = clusters.map(canaryOf).filter((x): x is ClusterCanary => x !== null);

  const measured: Measured & { readonly lake_line_cents: number } = {
    trail_bytes_24h,
    lake_line_cents,
    run_estimate_cents,
    gates,
    canaries,
  };
  const pf = preflight(r, measured);
  const not_ready = pf.blockers.map((x) => `not ready: ${x}`);
  if (!cost.ok && !pf.blockers.includes("the estimate is over the cost ceiling"))
    not_ready.push(`not ready: cost: ${cost.why}`);
  return {
    ...measured,
    lake: { gb: lake.gb, usd: lake.usd, offered },
    anchor,
    anchor_line,
    share: pf.share,
    clusters,
    not_ready,
    orderable: pf.orderable && cost.ok,
  };
}
