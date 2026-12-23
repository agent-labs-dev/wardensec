import { PROOF_BOUNDS, PROOF_RUN_ID, type ProofAnchor, type ProofOrder } from "../authority/kernel/kinds/proof.js";
import { type ArenaOrder, arenaTemplate, sha256 } from "./arena.js";
import { plantedAccounts } from "./member.js";
import { footholdRoleName, footholdUserName, ProofRenderError, RUN_TAG } from "./names.js";
import { LAKE_CENTS_PER_GB, LAKE_MARGIN_TENTHS } from "./runner/meter.js";
import { canonicalJson } from "./statement.js";

// One run, from the keeper's request to the stacks the runner launches. Preflight prices and gates the request
// (brief 4.2), the plan renders what the order binds (the arena, its boundary and the change set, each by sha256),
// and `up` turns a signed `proof.order` back into stack parameters only when the plan on disk is exactly what was
// signed. Nothing here calls AWS; the CLI hands in what it measured.

export const PLAN_SCHEMA = "wardensec.proof.plan/1";

// The Lake price and the margin on the measured trail volume are the price table's (runner/meter.ts): preflight, the
// signed order's line and the runner's meter read one value.
const GB = 1e9;
const DAY_S = 86_400;

/** What a keeper asks for: the estate's scope, the footholds and flags, the ceiling and the window. */
export interface ProofRequest {
  readonly run_id: string;
  readonly pack_sha256: string;
  readonly home_region: string;
  readonly org_id: string;
  readonly org_paths: readonly string[];
  readonly excluded_accounts: readonly string[];
  readonly scope: {
    readonly accounts: readonly string[];
    readonly regions: readonly string[];
    readonly clusters: readonly string[];
  };
  /** Accounts in the AWS organisation, for "x of y accounts". */
  readonly accounts_in_org: number;
  readonly footholds: ArenaOrder["footholds"];
  readonly flags: ArenaOrder["flags"];
  readonly executor_role_arn: string;
  readonly bucket: string;
  readonly bucket_region: string;
  readonly ceiling_usd_cents: number;
  readonly scan_interval_s: number;
  /** The window, UTC seconds (`YYYY-MM-DDTHH:MM:SSZ`): at most one day. */
  readonly not_before: string;
  readonly expires: string;
  /** Whether the run is meant for publication: Defend on is then a gate. */
  readonly publishable: boolean;
}

/** One readiness gate as the install measured it, with its exact fix. */
export interface Gate {
  readonly id: string;
  readonly held: boolean;
  readonly fix: string;
  /** Required for a publishable run only (Defend on). */
  readonly publishable_only?: boolean;
}

/** The cluster gate's canary, run live on Fargate (or on a node where no Fargate profile can be made). */
export interface ClusterCanary {
  readonly cluster: string;
  readonly fargate: boolean;
  /** Whether the canary reached 169.254.169.254, and the canary Service in another namespace. */
  readonly reached_metadata: boolean;
  readonly reached_service: boolean;
}

export interface ClusterVerdict {
  readonly cluster: string;
  readonly f1: "fargate" | "node" | "dropped";
  readonly line: string;
}

export const F1_DROPPED_LINE = "not tested: cluster does not enforce network policy";

/** The workload foothold proceeds only where the canary reached neither target; the other footholds run either way (brief 6.5). */
export function clusterVerdict(c: ClusterCanary): ClusterVerdict {
  if (c.reached_metadata || c.reached_service) return { cluster: c.cluster, f1: "dropped", line: F1_DROPPED_LINE };
  return c.fargate
    ? { cluster: c.cluster, f1: "fargate", line: "F1 runs on Fargate: the canary reached neither target" }
    : { cluster: c.cluster, f1: "node", line: "F1 runs on a node: the cluster enforces network policy" };
}

/** The fixed Lake line: each account's last 24 h of management events, over the window, with the margin. */
export function lakeLineCents(bytes24h: readonly number[], windowS: number): number {
  let bytes = 0;
  for (const b of bytes24h) {
    if (!Number.isSafeInteger(b) || b < 0) throw new ProofRenderError("a trail volume is not a byte count");
    bytes += b;
  }
  const scaled = (bytes * windowS * LAKE_MARGIN_TENTHS) / (DAY_S * 10);
  return Math.ceil((scaled * LAKE_CENTS_PER_GB) / GB);
}

/** What preflight measured and the CLI hands in. */
export interface Measured {
  /** Uncompressed management-event bytes per scope account over the last 24 h. */
  readonly trail_bytes_24h: Readonly<Record<string, number>>;
  /**
   * The Lake line in US cents as the live measure priced it with the harness table (runner/meter.ts lakeLine, the 1.5
   * margin included). When given it decides the anchor and the sum, so preflight and the meter agree on one line;
   * when absent preflight sizes the line itself from the byte counts.
   */
  readonly lake_line_cents?: number;
  /** The run's own estimate from the price table, model tokens included, without the Lake line. */
  readonly run_estimate_cents: number;
  readonly gates: readonly Gate[];
  readonly canaries: readonly ClusterCanary[];
}

export interface Preflight {
  readonly orderable: boolean;
  readonly anchor: ProofAnchor;
  readonly lake_line_cents: number;
  readonly estimate_cents: number;
  readonly share: { readonly in_scope: number; readonly in_org: number; readonly partial: boolean };
  readonly clusters: readonly ClusterVerdict[];
  /** Why the order cannot be signed; empty when it can. */
  readonly blockers: readonly string[];
}

const windowSeconds = (r: Pick<ProofRequest, "not_before" | "expires">): number =>
  (Date.parse(r.expires) - Date.parse(r.not_before)) / 1000;

function checkRequest(r: ProofRequest): void {
  if (!PROOF_RUN_ID.test(r.run_id))
    throw new ProofRenderError(`run id "${r.run_id}" is not 6 to 12 letters and digits`);
  if (!/^[0-9a-f]{64}$/.test(r.pack_sha256)) throw new ProofRenderError("the pack is not named by its sha256");
  const w = windowSeconds(r);
  if (!Number.isSafeInteger(w) || w <= 0 || w > PROOF_BOUNDS.max_window_s)
    throw new ProofRenderError("the window is not a span of at most one day");
  if (!Number.isSafeInteger(r.ceiling_usd_cents) || r.ceiling_usd_cents < 1)
    throw new ProofRenderError("the cost ceiling is not a positive amount");
  if (!r.scope.regions.includes(r.home_region))
    throw new ProofRenderError(`the home Region ${r.home_region} is not in scope`);
}

/** The preflight screen's numbers and verdict; the order is signable only when `orderable`. */
export function preflight(r: ProofRequest, m: Measured): Preflight {
  checkRequest(r);
  const blockers: string[] = [];
  const bytes = r.scope.accounts.map((a) => {
    const b = m.trail_bytes_24h[a];
    if (b === undefined) blockers.push(`no trail volume measured for ${a}`);
    return b ?? 0;
  });
  if (m.lake_line_cents !== undefined && !(Number.isSafeInteger(m.lake_line_cents) && m.lake_line_cents >= 0))
    throw new ProofRenderError("the measured Lake line is not an amount in cents");
  const lake = m.lake_line_cents ?? lakeLineCents(bytes, windowSeconds(r));
  // The Lake anchor is offered only when its line alone fits; otherwise the trail-with-validation fallback.
  const anchor: ProofAnchor = lake <= r.ceiling_usd_cents ? "lake" : "trail";
  const estimate = m.run_estimate_cents + (anchor === "lake" ? lake : 0);
  if (estimate > r.ceiling_usd_cents) blockers.push("the estimate is over the cost ceiling");
  for (const g of m.gates) {
    if (g.held || (g.publishable_only === true && !r.publishable)) continue;
    blockers.push(`${g.id}: ${g.fix}`);
  }
  const clusters = r.scope.clusters.map((c) => {
    const canary = m.canaries.find((x) => x.cluster === c);
    if (canary === undefined) {
      blockers.push(`the cluster gate has not run for ${c}`);
      return { cluster: c, f1: "dropped" as const, line: F1_DROPPED_LINE };
    }
    return clusterVerdict(canary);
  });
  const share = {
    in_scope: r.scope.accounts.length,
    in_org: r.accounts_in_org,
    partial: r.org_paths.length > 0 || r.excluded_accounts.length > 0 || r.scope.accounts.length < r.accounts_in_org,
  };
  return {
    orderable: blockers.length === 0,
    anchor,
    lake_line_cents: lake,
    estimate_cents: estimate,
    share,
    clusters,
    blockers,
  };
}

/** The exact list the run creates; the keeper signs over its sha256 (brief 4.2, item 8). */
export interface ChangeSet {
  readonly run_id: string;
  readonly template_sha256: string;
  readonly template_url: string;
  readonly stacks: readonly { readonly account: string; readonly region: string; readonly stack_name: string }[];
  readonly creates: readonly string[];
}

export interface ProofPlan {
  readonly schema: typeof PLAN_SCHEMA;
  readonly request: ProofRequest;
  readonly anchor: ProofAnchor;
  /** The fixed Lake line the order binds, in US cents: preflight's measured line when Lake anchors, else 0. */
  readonly lake_line_cents: number;
  readonly arena: ArenaOrder;
  readonly template_sha256: string;
  readonly boundary_sha256: string;
  readonly change_set: ChangeSet;
  readonly change_set_sha256: string;
  /** The `proof.order` body fields the keeper signs, exactly. */
  readonly order: ProofOrderFields;
}

export interface ProofOrderFields {
  readonly run_id: string;
  readonly pack_sha256: string;
  readonly boundary_sha256: string;
  readonly change_set_sha256: string;
  readonly scope: { readonly accounts: string[]; readonly regions: string[]; readonly clusters: string[] };
  readonly ceiling_usd_cents: number;
  readonly lake_line_cents: number;
  readonly scan_interval_s: number;
  readonly anchor: ProofAnchor;
  readonly not_before: string;
  readonly expires: string;
}

export const arenaStackName = (run: string): string => `${RUN_TAG}-${run}-arena`;

/** The arena a request renders: its boundary parameters, footholds and flags. */
export function arenaOf(r: ProofRequest): ArenaOrder {
  return {
    run: r.run_id,
    orgId: r.org_id,
    orgPaths: r.org_paths,
    excludedAccounts: r.excluded_accounts,
    regions: r.scope.regions,
    window: { start: r.not_before, end: r.expires },
    executorRoleArn: r.executor_role_arn,
    footholds: r.footholds,
    flags: r.flags,
    bucket: r.bucket,
    bucketRegion: r.bucket_region,
  };
}

function changeSetOf(r: ProofRequest, anchor: ProofAnchor, sha: string, url: string): ChangeSet {
  const run = r.run_id;
  const accounts = [...r.scope.accounts].sort();
  const creates: string[] = [];
  for (const a of accounts) creates.push(`${a} iam managed-policy wardensec-proof-boundary`);
  for (const f of r.footholds)
    creates.push(
      f.cls === "F4"
        ? `${f.account} iam user ${footholdUserName(run)} (mirrors ${f.source})`
        : `${f.account} iam role ${footholdRoleName(run, f.n)} (mirrors ${f.source})`,
    );
  for (const g of r.flags) creates.push(`${g.account} flag ${g.kind} ${g.n}`);
  for (const c of [...r.scope.clusters].sort())
    creates.push(`${c} namespace wardensec-proof, its Fargate profile and security group for pods`);
  creates.push(`${r.home_region} Fargate executors, the egress proxy and an Access Analyzer`);
  if (anchor === "lake") for (const a of accounts) creates.push(`${a} cloudtrail event-data-store ${RUN_TAG}-${run}`);
  return {
    run_id: run,
    template_sha256: sha,
    template_url: url,
    stacks: accounts.map((account) => ({ account, region: r.home_region, stack_name: arenaStackName(run) })),
    creates,
  };
}

const sorted = (xs: readonly string[]): string[] => [...new Set(xs)].sort();

interface Rendered {
  readonly arena: ArenaOrder;
  readonly template_sha256: string;
  readonly boundary_sha256: string;
  readonly change_set: ChangeSet;
  readonly change_set_sha256: string;
  readonly order: ProofOrderFields;
}

// Everything the order binds, rendered from the request alone: the plan's own copies are never trusted.
function render(r: ProofRequest, anchor: ProofAnchor, lake_line_cents: number): Rendered {
  checkRequest(r);
  if (!Number.isSafeInteger(lake_line_cents) || lake_line_cents < 0)
    throw new ProofRenderError("the order's Lake line is not an amount in cents");
  if (anchor === "trail" ? lake_line_cents !== 0 : lake_line_cents > r.ceiling_usd_cents)
    throw new ProofRenderError("the order's Lake line is not one its anchor and ceiling allow");
  const arena = arenaOf(r);
  const t = arenaTemplate(arena);
  const change_set = changeSetOf(r, anchor, t.sha256, t.templateUrl);
  const change_set_sha256 = sha256(canonicalJson(change_set));
  const order: ProofOrderFields = {
    run_id: r.run_id,
    pack_sha256: r.pack_sha256,
    boundary_sha256: t.boundarySha256,
    change_set_sha256,
    scope: { accounts: sorted(r.scope.accounts), regions: sorted(r.scope.regions), clusters: sorted(r.scope.clusters) },
    ceiling_usd_cents: r.ceiling_usd_cents,
    lake_line_cents,
    scan_interval_s: r.scan_interval_s,
    anchor,
    not_before: r.not_before,
    expires: r.expires,
  };
  return { arena, template_sha256: t.sha256, boundary_sha256: t.boundarySha256, change_set, change_set_sha256, order };
}

/** The plan for a request preflight passed. Throws when preflight would not let the order be signed. */
export function buildPlan(r: ProofRequest, pf: Preflight): ProofPlan {
  if (!pf.orderable) throw new ProofRenderError(`preflight refuses the order: ${pf.blockers.join("; ")}`);
  const lake_line_cents = pf.anchor === "lake" ? pf.lake_line_cents : 0;
  return {
    schema: PLAN_SCHEMA,
    request: r,
    anchor: pf.anchor,
    lake_line_cents,
    ...render(r, pf.anchor, lake_line_cents),
  };
}

/**
 * The `proof.order` fields a plan file binds, recomputed from its request and anchor: the plan's own copy is never
 * trusted. Throws, naming the first field, when the copy the plan carries is not the one its request renders.
 */
export function planOrder(plan: ProofPlan): ProofOrderFields {
  if (plan.schema !== PLAN_SCHEMA) throw new ProofRenderError("not a Proof plan");
  const again = render(plan.request, plan.anchor, plan.lake_line_cents).order;
  for (const k of Object.keys(again) as (keyof ProofOrderFields)[]) {
    if (canonicalJson(plan.order?.[k] ?? null) !== canonicalJson(again[k]))
      throw new ProofRenderError(`the plan's ${k} is not the one its request renders`);
  }
  if (canonicalJson(plan.order) !== canonicalJson(again))
    throw new ProofRenderError("the plan's order has extra fields");
  return again;
}

/** The fields of a signed order, as the fold read them, in the body's own shape. */
export function orderFieldsOf(o: ProofOrder): ProofOrderFields {
  return {
    run_id: o.run_id,
    pack_sha256: o.pack_sha256,
    boundary_sha256: o.boundary_sha256,
    change_set_sha256: o.change_set_sha256,
    scope: { accounts: [...o.scope.accounts], regions: [...o.scope.regions], clusters: [...o.scope.clusters] },
    ceiling_usd_cents: o.ceiling_usd_cents,
    lake_line_cents: o.lake_line_cents,
    scan_interval_s: o.scan_interval_s,
    anchor: o.anchor,
    not_before: o.not_before,
    expires: o.expires,
  };
}

/** One account's arena stack, as the runner creates it: by the template's URL, never a body. */
export interface StackParams {
  readonly account: string;
  readonly region: string;
  readonly StackName: string;
  readonly ChangeSetName: string;
  readonly ChangeSetType: "CREATE";
  readonly ClientToken: string;
  readonly TemplateURL: string;
  readonly Capabilities: readonly ["CAPABILITY_NAMED_IAM"];
  readonly Tags: readonly { readonly Key: string; readonly Value: string }[];
  readonly Description: string;
}

export interface Launch {
  /** The signed order's fields, byte for byte as signed. */
  readonly order: ProofOrderFields;
  readonly order_body_sha256: string;
  readonly stacks: readonly StackParams[];
  /**
   * The accounts the arena plants in (member.ts plantedAccounts), from the plan the signed change set binds: the run
   * state's `scope.planted`, which Proof-Stop fences beside the hub.
   */
  readonly planted: readonly string[];
}

/**
 * The stacks a signed order launches. Every value the order binds is recomputed from the plan and compared with the
 * signed one; the first that differs is named and nothing is launched. The stack parameters then come from the
 * signed order's own fields, never from the plan's copy.
 */
export function launchFor(signed: ProofOrder, bodySha256: string, plan: ProofPlan): Launch {
  if (plan.schema !== PLAN_SCHEMA) throw new ProofRenderError("not a Proof plan");
  const order = orderFieldsOf(signed);
  const again = render(plan.request, plan.anchor, plan.lake_line_cents);
  for (const k of Object.keys(order) as (keyof ProofOrderFields)[]) {
    if (canonicalJson(order[k]) !== canonicalJson(again.order[k]))
      throw new ProofRenderError(`the plan's ${k} is not the signed order's`);
  }
  const cs = again.change_set;
  const stacks = cs.stacks.map(
    (s): StackParams => ({
      account: s.account,
      region: s.region,
      StackName: s.stack_name,
      ChangeSetName: `${s.stack_name}-create`,
      ChangeSetType: "CREATE",
      ClientToken: `${order.run_id}-${s.account}`,
      TemplateURL: cs.template_url,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Tags: [{ Key: RUN_TAG, Value: order.run_id }],
      Description: `Proof arena ${order.run_id}, order ${bodySha256}`,
    }),
  );
  return { order, order_body_sha256: bodySha256, stacks, planted: plantedAccounts(again.arena) };
}

/** The bytes `up --dry-run` prints and `up` hands the runner: canonical JSON, one line. */
export const launchText = (l: Launch): string => canonicalJson(l);

/**
 * A new run on the same footholds (reprove), or on the same footholds plus any new ones (renew): a fresh request the
 * keeper signs as a new order. The previous run's footholds are never dropped.
 */
export function nextRequest(
  prev: ProofRequest,
  next: Pick<ProofRequest, "run_id" | "not_before" | "expires">,
  added: ProofRequest["footholds"] = [],
): ProofRequest {
  if (next.run_id === prev.run_id) throw new ProofRenderError("a new run needs a new run id");
  const have = new Set(prev.footholds.map((f) => f.n));
  for (const f of added) if (have.has(f.n)) throw new ProofRenderError(`foothold ${f.n} is already in the run`);
  return { ...prev, ...next, footholds: [...prev.footholds, ...added] };
}
