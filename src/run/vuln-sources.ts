import { Semaphore } from "../aws/ratelimit.js";
import { ecrBasicPackages } from "../collectors/aws/ecr.js";
import { readEcsTaskNetworks } from "../collectors/aws/ecs-images.js";
import { inspectorRawItems } from "../collectors/aws/inspector2.js";
import { bounded } from "../collectors/aws/paginate.js";
import { DEFAULT_RETRY } from "../collectors/aws/ratelimit.js";
import type { PageSink, ScopeContext } from "../collectors/aws/types.js";
import { clientUntil } from "../collectors/aws/until.js";
import { SOFTWARE_READ_LIMIT, scanLimits } from "../collectors/budget.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { AccountId, ApiName, CollectorReceipt, KeyedHash, Region } from "../model/index.js";
import { KeyedHash as KeyedHashSchema } from "../model/index.js";
import type { HandleTable, SideTableEntry } from "../normalise/handles.js";
import { UNTRUSTED_MAX_CHARS } from "../normalise/untrusted.js";
import { errorInfo } from "../obs/errors.js";
import { logId } from "../obs/fields.js";
import { buildImageRecords, type PodDigestInput, parseImageRef } from "../vulns/images.js";
import { type ImageRaw, isImageDigest, type PackageRaw, type PlatformRaw } from "../vulns/inventory.js";
import { type Knowledge, knowledgeStates, type NoneReason, type ResourceReads } from "../vulns/knowledge.js";
import { type ReceiptInput, type ReceiptState, tally } from "../vulns/receipts.js";
import { SOFTWARE_READ } from "./budgets.js";
import { MirroredApiBudget } from "./collect.js";
import { assertRecording, type Composition, recordingSignal } from "./composition.js";
import type { StepContext } from "./lifecycle.js";
import type { ScopePlan } from "./scope.js";
import {
  collectVulnSources,
  type VulnClients,
  type VulnSourcesResult,
  vulnClientsOf,
  vulnClientsUntil,
} from "./vulns.js";

// The scanner's own sources in the full sweep: Inspector, ECS, ECR, SSM inventory, Lambda, Beanstalk and the managed
// data services, read in every account and region the run planned, through the run's SDK clients.11 routes
// (run/vulns.ts collectVulnSources).

/** the Inspector items the sweep hands the normaliser, per scope (inspector2.ts inspectorRawItems). */
export type InspectorKind = "insp.status" | "insp.coverage" | "insp.filter" | "insp.finding";

export interface VulnSweep {
  packages: { account: AccountId; region: Region; api: string; rows: PackageRaw[] }[];
  platforms: { account: AccountId; region: Region; api: string; rows: PlatformRaw[] }[];
  /** one sw.image row per digest ECR lists or something runs (ECS tasks, the cluster's pods), per scope. */
  images: {
    account: AccountId;
    region: Region;
    api: string;
    rows: (ImageRaw & {
      ecs_tasks?: {
        task: string;
        cluster: string;
        created_at: string;
        runtime_ids: string[];
        eni?: string;
        task_role_h?: KeyedHash;
      }[];
    })[];
    scanning: (boolean | undefined)[];
    inspectorOff: boolean;
  }[];
  taskEnis: { account: AccountId; region: Region; rows: Awaited<ReturnType<typeof readEcsTaskNetworks>> }[];
  instances: { eid: EvidenceRecord["eid"]; ssm?: Knowledge; inspectorOff: boolean }[];
  /** where Inspector's read answered that it does not scan Lambda functions in the scope. */
  lambdaUnscanned: { account: AccountId; region: Region }[];
  /** Inspector's status, coverage, filter and finding items, per scope, for the normaliser. */
  inspector: { account: AccountId; region: Region; api: string; kind: InspectorKind; rows: object[] }[];
  receipts: ReceiptInput[];
  /** One PARTIAL receipt per Region a limit cut, for the run's own coverage (cutReceipt). */
  cut: CollectorReceipt[];
  /** Account-region pairs read, and pairs with no session. */
  scopes: { read: number; unread: number };
}

/** The call each Inspector item kind is sourced from. */
const INSPECTOR_APIS: Readonly<Record<InspectorKind, string>> = {
  "insp.status": "inspector2:BatchGetAccountStatus",
  "insp.coverage": "inspector2:ListCoverage",
  "insp.filter": "inspector2:ListFilters",
  "insp.finding": "inspector2:ListFindings",
};

/** The sources a scope's receipts name, in the read order. `data` stays RDS's own cell (run/vulns-view.ts). */
const SWEEP_SOURCES = ["inspector", "images", "ecr", "ssm", "lambda", "beanstalk"] as const;

/** A collector receipt as a vulns receipt state: the closed words of vulns/receipts.ts. */
export function receiptStateOf(r: Pick<CollectorReceipt, "status" | "reason">): ReceiptState {
  switch (r.status) {
    case "OK":
      return "read";
    case "PARTIAL":
      return r.reason === "BudgetExhausted" ? "budget" : "partial";
    case "SUSPECT_ZERO":
      return "partial";
    case "SKIPPED":
      return "not_enabled";
    case "FAILED":
      // A read whose budget was over before its first answer is cut like one stopped in the middle.
      if (r.reason === "BudgetExhausted") return "budget";
      return r.reason === "AccessDenied" || r.reason === "ResourcePolicy" ? "denied" : "unread";
  }
}

/** The call each source is known by on the receipt of a Region a limit cut. */
const SOURCE_APIS: Readonly<Record<(typeof SWEEP_SOURCES)[number], ApiName>> = {
  inspector: "inspector2:ListFindings",
  images: "ecs:DescribeTasks",
  ecr: "ecr:DescribeImages",
  ssm: "ssm:GetInventory",
  lambda: "lambda:ListFunctions",
  beanstalk: "elasticbeanstalk:DescribeEnvironments",
} as Readonly<Record<(typeof SWEEP_SOURCES)[number], ApiName>>;

/**
 * The run's receipt for a Region whose software and image reads a limit cut, naming each source left unfinished; null
 * where none was. The scanner's own receipts are read by its rules alone, so without this one the run would count the
 * Region as read. `spent` says the account's signed call budget is what ran out.
 */
export function cutReceipt(
  account: AccountId,
  region: Region,
  receipts: readonly Pick<ReceiptInput, "source" | "state" | "gaps">[],
  spent: boolean,
  clock?: { now(): number },
): CollectorReceipt | null {
  const cut = SWEEP_SOURCES.filter((source) =>
    receipts.some(
      (r) => r.source === source && (r.state === "budget" || r.gaps.some((g) => g.reason === "budget" && g.count > 0)),
    ),
  );
  if (cut.length === 0) return null;
  const receipt = new ReceiptBuilder("inspector2", { account, region }, clock);
  for (const source of cut) receipt.error(SOURCE_APIS[source], spent ? "BudgetExhausted" : SOFTWARE_READ_LIMIT);
  receipt.undrained();
  receipt.partial("BudgetExhausted");
  return receipt.finish();
}

function gapState(complete: boolean, gaps: readonly { reason: string; count: number }[]): ReceiptState {
  if (complete) return "read";
  const has = (reason: string) => gaps.some((g) => g.reason === reason && g.count > 0);
  if (has("denied")) return "denied";
  if (has("budget")) return "budget";
  return "partial";
}

/** A read's own gap word as the closed knowledge reason (vulns/knowledge.ts NONE_REASONS). */
function gapReason(reason: string): NoneReason {
  if (reason === "denied") return "access_denied";
  if (reason === "budget") return "budget";
  if (reason === "no_scan") return "registry_unscanned";
  return "read_unfinished";
}

const emptyEntry = (source: ReceiptInput["source"], account: AccountId, region: Region): ReceiptInput => ({
  source,
  scope: { account, region },
  state: "unread",
  read_complete: false,
  resources_seen: 0,
  resources_with_list: {},
  gaps: [],
});

function ssmKnowledge(r: VulnSourcesResult): Knowledge[] {
  return knowledgeStates(
    r.ssm.instances.map(
      (i): ResourceReads => ({
        resource: i.instance,
        kind: "instance",
        region_read: true,
        ssm: {
          read: i.read,
          ...(i.ecosystem === undefined || i.ecosystem === "windows" ? {} : { ecosystem: i.ecosystem }),
          ...(i.windows === undefined ? {} : { windows: i.windows }),
          ...(i.captured_at === undefined ? {} : { captured_at: i.captured_at }),
        },
      }),
    ),
  );
}

/** One scope's receipts from what each source returned. */
export function receiptsOf(account: AccountId, region: Region, r: VulnSourcesResult, unmatchable = 0): ReceiptInput[] {
  const scope = { account, region };
  const insp = r.inspector2;
  const ssmStates = ssmKnowledge(r);
  const ssmState = receiptStateOf(r.ssm.receipt);
  return [
    {
      source: "inspector",
      scope,
      state: insp.state,
      read_complete: insp.read_complete,
      resources_seen: insp.coverage.length,
      resources_with_list: {},
      gaps: insp.gaps.map((g) => ({ reason: gapReason(g.reason), count: g.count })),
    },
    {
      source: "images",
      scope,
      state: gapState(r.ecs.complete, r.ecs.gaps),
      read_complete: r.ecs.complete,
      resources_seen: r.ecs.tasks.length,
      resources_with_list: {},
      gaps: r.ecs.gaps.map((g) => ({ reason: gapReason(g.reason), count: g.count })),
    },
    {
      source: "ecr",
      scope,
      state: gapState(r.ecr.complete && unmatchable === 0, r.ecr.gaps),
      read_complete: r.ecr.complete && unmatchable === 0,
      resources_seen: r.ecr.images.length,
      resources_with_list: {},
      gaps: [
        ...r.ecr.gaps.map((g) => ({ reason: gapReason(g.reason), count: g.count })),
        ...(unmatchable === 0 ? [] : [{ reason: "read_unfinished" as const, count: unmatchable }]),
      ],
    },
    {
      source: "ssm",
      scope,
      ...tally(ssmStates),
      state: ssmState,
      read_complete: ssmState === "read",
    },
    // where Inspector's coverage gave the functions (ListFunctions not called), the cell is that read's.
    r.lambdaCovered !== undefined
      ? {
          source: "lambda",
          scope,
          state: r.lambdaCovered.unrepresentable > 0 ? "partial" : insp.state,
          read_complete: insp.read_complete && r.lambdaCovered.unrepresentable === 0,
          resources_seen: r.lambdaCovered.functions,
          resources_with_list: {},
          gaps: [],
        }
      : {
          source: "lambda",
          scope,
          state: receiptStateOf(r.lambda.receipt),
          read_complete: r.lambda.receipt.status === "OK",
          resources_seen: r.lambda.functions.length,
          resources_with_list: {},
          gaps: [],
        },
    {
      source: "beanstalk",
      scope,
      state: receiptStateOf(r.beanstalk.receipt),
      read_complete: r.beanstalk.receipt.status === "OK",
      resources_seen: r.beanstalk.environments.length,
      resources_with_list: {},
      gaps: [],
    },
  ];
}

/** The digests ECS runs: the ECR read takes findings for these only. */
function runningDigests(r: Pick<VulnSourcesResult, "ecs">): Set<string> {
  const out = new Set<string>();
  for (const t of r.ecs.tasks) for (const k of t.containers) if (k.digest !== undefined) out.add(k.digest);
  return out;
}

/**
 * The image reference a pod's digest runs from. The side table keeps only the first characters of a long one: a digest
 * cut there is the running one, a cut tag is left out, and a cut repository name names nothing.
 */
function podImage(entry: SideTableEntry | undefined, digest: string): string | undefined {
  if (entry === undefined) return undefined;
  const [name = "", pinned] = entry.text.split("@", 2);
  let ref = pinned === undefined ? name : `${name}@${digest}`;
  if (pinned === undefined && entry.display.total > UNTRUSTED_MAX_CHARS) {
    const tag = name.indexOf(":", name.lastIndexOf("/") + 1);
    if (tag < 0) return undefined;
    ref = name.slice(0, tag);
  }
  return parseImageRef(ref) === null ? undefined : ref;
}

/**
 * the cluster's pods as per-digest inputs, by the account and region of the cell that read them: the k8s.pod records'
 * running_digest_ids (normalise/kinds.ts, from the kubelet's image ids), each with the reference it runs from, which is
 * what names the repository its findings are read in first.
 */
export function podDigests(
  evidence: readonly EvidenceRecord[],
  names: Pick<HandleTable, "expand">,
): Map<string, PodDigestInput[]> {
  const out = new Map<string, PodDigestInput[]>();
  for (const rec of evidence) {
    if (rec.kind !== "k8s.pod") continue;
    const ids = rec.material.running_digest_ids;
    if (!Array.isArray(ids)) continue;
    const images = new Map<unknown, string>();
    const listed = rec.volatile.running_digests;
    for (const [i, use] of (Array.isArray(listed) ? listed : []).entries()) {
      const digest = (use as { digest?: unknown } | null)?.digest;
      const handle = rec.untrusted[`volatile.running_digests[${i}].image`];
      if (!isImageDigest(digest) || handle === undefined) continue;
      const image = podImage(names.expand(handle), digest);
      if (image !== undefined) images.set(digest, image);
    }
    const digests = ids.filter(isImageDigest).map((digest) => {
      const image = images.get(digest);
      return { digest, pods: 1, nodes: 1, ...(image === undefined ? {} : { image }) };
    });
    if (digests.length === 0) continue;
    const k = `${rec.source.account}\u0000${rec.source.region}`;
    (out.get(k) ?? out.set(k, []).get(k))?.push({ workload: rec.eid, digests });
  }
  return out;
}

const STATE_OF_CELL: Readonly<Record<string, ReceiptState>> = {
  OK: "read",
  CAPPED: "budget",
  PARTIAL: "partial",
  SUSPECT_ZERO: "partial",
  SKIPPED: "not_enabled",
  DENIED: "denied",
  FAILED: "unread",
  MISSING: "unread",
};

/**
 * the data services' own coverage entries in the scanner's receipts: `data` (RDS, Aurora, DocumentDB and Neptune from
 * the rds collector, MSK and MQ from the dataservices collector), `cache` (ElastiCache, MemoryDB) and `search`
 * (OpenSearch), one per account and region a collector read, in the state its part of the receipt shows (vulns-view.ts
 * partStatus) and with the engines it saw.
 */
export function dataReceipts(
  receipts: readonly CollectorReceipt[],
  sources: {
    rds: readonly { account: AccountId; region: Region; engines: readonly { resource: string }[] }[];
    data: readonly { account: AccountId; region: Region; engines: readonly { service: string; resource: string }[] }[];
  },
  part: (r: CollectorReceipt, prefixes: readonly string[]) => string,
  whole: (r: CollectorReceipt) => string,
): ReceiptInput[] {
  const parts: readonly (readonly [ReceiptInput["source"], readonly string[], readonly string[]])[] = [
    ["cache", ["elasticache:", "memorydb:"], ["elasticache", "memorydb"]],
    ["search", ["opensearch:"], ["opensearch"]],
    ["data", ["kafka:", "mq:"], ["msk", "mq"]],
  ];
  const by = new Map<string, ReceiptInput>();
  const put = (e: ReceiptInput): void => {
    const k = `${e.source}\u0000${e.scope.account}\u0000${"region" in e.scope ? e.scope.region : ""}`;
    const have = by.get(k);
    if (have === undefined) by.set(k, e);
    else {
      const order: readonly ReceiptState[] = ["read", "not_enabled", "partial", "budget", "denied", "unread"];
      const state = order.indexOf(e.state) > order.indexOf(have.state) ? e.state : have.state;
      by.set(k, {
        ...have,
        state,
        read_complete: have.read_complete && e.read_complete,
        resources_seen: have.resources_seen + e.resources_seen,
      });
    }
  };
  const seen = (
    list: readonly { account: AccountId; region: Region; engines: readonly { resource: string; service?: string }[] }[],
    account: string,
    region: string,
    services?: readonly string[],
  ) =>
    new Set(
      list
        .filter((s) => s.account === account && s.region === region)
        .flatMap((s) => s.engines.filter((e) => services === undefined || services.includes(e.service ?? "")))
        .map((e) => e.resource),
    ).size;
  for (const r of receipts) {
    if (r.region === undefined || r.region === "global" || r.cluster !== undefined) continue;
    const account = r.account as AccountId;
    const region = r.region as Region;
    const entry = (source: ReceiptInput["source"], status: string, n: number): ReceiptInput => {
      const state = STATE_OF_CELL[status] ?? "unread";
      return {
        source,
        scope: { account, region },
        state,
        read_complete: state === "read",
        resources_seen: n,
        resources_with_list: {},
        gaps: [],
      };
    };
    if (r.collector === "rds") put(entry("data", whole(r), seen(sources.rds, account, region)));
    else if (r.collector === "dataservices")
      for (const [source, prefixes, services] of parts)
        put(entry(source, part(r, prefixes), seen(sources.data, account, region, services)));
  }
  return [...by.values()];
}

export interface SweepInput {
  /** The clients each scope's sources read through; production: the run's factory (vulnClientsOf). */
  clients?: VulnClients;
  /** Absolute clock value the reads stop at (each collector's deadline_ms). */
  deadline_ms: number;
  /** Calls each of the ECR and ECS reads may make per scope; by default what runs there decides. */
  max_calls?: number;
  /** the cluster's pods by account and region (podDigests over the run's k8s.pod records). */
  pods?: ReadonlyMap<string, readonly PodDigestInput[]>;
}

const emptySweep = (): VulnSweep => ({
  packages: [],
  platforms: [],
  images: [],
  taskEnis: [],
  instances: [],
  lambdaUnscanned: [],
  inspector: [],
  receipts: [],
  cut: [],
  scopes: { read: 0, unread: 0 },
});

/**
 * Reads every planned account and region's sources, as many Regions of an account at once as its budget allows, and
 * gathers what joins the inventory in the plan's order, whichever Region answered first. At the deadline, the step's
 * abort or the close of recording, no further call leaves and those still out end: the Regions still to read then say
 * `budget`. The step's own signal outlives the deadline, so the match keeps its time.
 */
export async function sweepVulnSources(
  ctx: StepContext,
  c: Composition,
  plan: Pick<ScopePlan, "regions_by_account">,
  input: SweepInput,
): Promise<VulnSweep> {
  return await bounded(recordingSignal(c, ctx.signal), input.deadline_ms - ctx.run.clock.now(), (signal) =>
    readPlanned(ctx, c, plan, input, signal),
  );
}

async function readPlanned(
  ctx: StepContext,
  c: Composition,
  plan: Pick<ScopePlan, "regions_by_account">,
  input: SweepInput,
  signal: AbortSignal,
): Promise<VulnSweep> {
  const clients = vulnClientsUntil(
    input.clients ??
      vulnClientsOf(ctx.clients, (a, r) => {
        const s = ctx.broker.scope(a, r);
        if (s === null) throw new Error("no session");
        return s;
      }),
    signal,
  );
  // The hasher of this sweep's own time: once recording closes, the composition's belongs to the later steps.
  const { keyed } = c;
  // Pages are not kept: what joins the inventory is each collector's projected result, never a response body.
  const sink: PageSink = () => undefined;
  const running = new Map<string, Map<string, EvidenceRecord["eid"]>>();
  for (const rec of c.evidence) {
    if (rec.kind !== "ec2.instance") continue;
    const state = rec.material.State;
    if (typeof state !== "object" || state === null || Array.isArray(state) || state.Name !== "running") continue;
    const id = c.handles.expand(rec.resource.handle)?.text;
    if (id === undefined || keyed(id) !== rec.resource.stable_id_h) continue;
    const key = `${rec.source.account}/${rec.source.region}`;
    const scope = running.get(key) ?? new Map<string, EvidenceRecord["eid"]>();
    scope.set(id, rec.eid);
    running.set(key, scope);
  }
  const definitions = new Map<string, { role: KeyedHash; at: number } | null>();
  for (const event of c.events) {
    if (
      event.event_source !== "ecs.amazonaws.com" ||
      event.event_name !== "RegisterTaskDefinition" ||
      event.error_code !== undefined
    )
      continue;
    const arn = event.request["ecs.definition_h"];
    const role = KeyedHashSchema.safeParse(event.request["ecs.taskRole_h"]);
    if (typeof arn !== "string" || !role.success) continue;
    const key = `${event.account}/${event.region}/${arn}`;
    const previous = definitions.get(key);
    const at = Date.parse(event.time);
    definitions.set(
      key,
      previous === null || (previous !== undefined && (previous.role !== role.data || previous.at !== at))
        ? null
        : { role: role.data, at },
    );
  }
  const lanes = scanLimits(ctx.run.config).region_concurrency;
  const pod = new Semaphore(SOFTWARE_READ.regions_at_once);
  const waiting = { all: 0 };
  const scopes = (Object.keys(plan.regions_by_account).sort() as AccountId[]).flatMap((account) => {
    // The sweep's own slots: a call that still hangs from the collection holds none of them.
    const slots = new Semaphore(lanes);
    const regions = [...(plan.regions_by_account[account] ?? [])].sort();
    const mine = { waiting: regions.length };
    waiting.all += regions.length;
    return regions.map((region) => ({ account, region, slots, mine }));
  });
  const parts = await Promise.all(
    scopes.map(async ({ account, region, slots, mine }) => {
      const out = emptySweep();
      const leaveQueue = () => {
        mine.waiting--;
        waiting.all--;
      };
      if (ctx.broker.scope(account, region) === null) {
        leaveQueue();
        out.scopes.unread++;
        for (const source of SWEEP_SOURCES) out.receipts.push(emptyEntry(source, account, region));
        return out;
      }
      const freeAccount = await slots.acquire();
      const freePod = await pod.acquire();
      leaveQueue();
      // The rounds of Regions still to come each keep a share of what is left of the reading time.
      const later = Math.max(Math.ceil(mine.waiting / lanes), Math.ceil(waiting.all / SOFTWARE_READ.regions_at_once));
      const left = Math.max(0, input.deadline_ms - ctx.run.clock.now());
      const deadline_ms =
        input.deadline_ms - later * Math.min(SOFTWARE_READ.waiting_ms, Math.floor(left / (later + 1)));
      const calls = ctx.limits.budget(account);
      const log = ctx.log.child({ account: logId("account_id", account), region: logId("region", region) });
      const scopeCtx: ScopeContext = {
        run_id: ctx.run.run_id,
        account,
        region,
        clock: ctx.run.clock,
        limiters: c.limiters,
        signal,
        retry: DEFAULT_RETRY,
        budget: {
          api_calls: new MirroredApiBudget(calls),
          bytes_per_collector: scanLimits(ctx.run.config).bytes_per_collector,
          deadline_ms,
        },
        log,
      };
      try {
        const started = ctx.run.clock.now();
        const pods = input.pods?.get(`${account}\u0000${region}`) ?? [];
        const podRunning = new Set(pods.flatMap((g) => g.digests.map((d) => d.digest)));
        const instances = running.get(`${account}/${region}`);
        const r = await collectVulnSources(scopeCtx, clients, sink, {
          inspector: { window_pages: SOFTWARE_READ.inspector_window_pages },
          ssm: { known_instances: [...(instances?.keys() ?? [])] },
          ecr: { mode: "sweep" },
          // what the cluster's pods run joins what ECS runs, so their images' findings are read too.
          running: podRunning,
          runningRefs: pods.flatMap((g) => g.digests),
          runningFrom: runningDigests,
          ...(input.max_calls === undefined ? {} : { maxCalls: input.max_calls }),
          // ListFunctions only where Inspector's coverage does not already give runtime and layers.
          lambdaFromInspector: true,
          // dataservices collector reads the data services in collect_aws; they are not read twice.
          dataservices: false,
        });
        assertRecording(c);
        out.scopes.read++;
        const basic = ecrBasicPackages(r.ecr);
        out.packages.push(
          { account, region, api: "inspector2:ListFindings", rows: r.inspector2.packages },
          { account, region, api: "ssm:GetInventory", rows: r.ssm.packages },
          { account, region, api: "ecr:DescribeImageScanFindings", rows: basic.rows },
        );
        out.platforms.push(
          {
            account,
            region,
            api: r.lambdaCovered === undefined ? "lambda:ListFunctions" : "inspector2:ListCoverage",
            rows: r.lambda.platforms,
          },
          { account, region, api: "elasticbeanstalk:DescribeEnvironments", rows: r.beanstalk.platforms },
        );
        // every digest ECR lists or something runs here becomes one sw.image row (vulns/images.ts).
        const images = buildImageRecords({
          account,
          region,
          ptc: r.ecr.ptc,
          map: [],
          ecr: r.ecr.images,
          tasks: r.ecs.tasks,
          pods,
        });
        const st = r.inspector2.status.find((x) => x.account === account);
        const ssm = new Map(ssmKnowledge(r).map((k) => [k.resource, k]));
        const coverage = new Map(
          r.inspector2.coverage
            .filter(
              (row) =>
                row.account === account && row.resource_type === "AWS_EC2_INSTANCE" && row.scan_type === "PACKAGE",
            )
            .map((row) => [row.resource, row]),
        );
        const inspectorOff = st?.state === "DISABLED" || st?.ec2 === "DISABLED";
        for (const [id, eid] of instances ?? []) {
          const scanned = coverage.get(id);
          const ssmOnly =
            inspectorOff ||
            (r.inspector2.read_complete &&
              scanned?.scan_status !== "ACTIVE" &&
              scanned?.reason !== "UNMANAGED_EC2_INSTANCE");
          const knowledge = ssmOnly ? ssm.get(id) : undefined;
          out.instances.push({
            eid,
            ...(knowledge === undefined ? {} : { ssm: knowledge }),
            inspectorOff,
          });
        }
        const tasksByDigest = new Map<string, NonNullable<VulnSweep["images"][number]["rows"][number]["ecs_tasks"]>>();
        for (const t of r.ecs.tasks) {
          if (t.created_at === undefined) continue;
          const cluster =
            /^arn:(aws(?:-[a-z0-9]+)*):ecs:([a-z0-9-]+):([0-9]{12}):cluster\/([A-Za-z0-9_-]{1,255})$/.exec(t.cluster);
          if (cluster === null || cluster[2] !== region || cluster[3] !== account) continue;
          const prefix = `arn:${cluster[1]}:ecs:${region}:${account}:task/${cluster[4]}/`;
          if (!t.task.startsWith(prefix) || !/^[a-f0-9]{32}$/.test(t.task.slice(prefix.length))) continue;
          const override =
            t.task_role?.startsWith(`arn:${cluster[1]}:iam::${account}:role/`) === true ? t.task_role : undefined;
          const definition =
            t.definition === undefined ? undefined : definitions.get(`${account}/${region}/${keyed(t.definition)}`);
          const role =
            override !== undefined
              ? keyed(override)
              : definition != null && definition.at <= Date.parse(t.created_at)
                ? definition.role
                : undefined;
          const digests = new Set(t.containers.flatMap((container) => container.digest ?? []));
          for (const digest of digests) {
            const tasks = tasksByDigest.get(digest) ?? [];
            tasks.push({
              task: t.task,
              cluster: t.cluster,
              created_at: t.created_at,
              runtime_ids: [
                ...new Set(
                  t.containers.flatMap((container) =>
                    container.digest === digest ? (container.runtime_id ?? []) : [],
                  ),
                ),
              ].sort(),
              ...(t.eni === undefined ? {} : { eni: t.eni }),
              ...(role === undefined ? {} : { task_role_h: role }),
            });
            tasksByDigest.set(digest, tasks);
          }
        }
        const ids = [
          ...new Set([...tasksByDigest.values()].flatMap((tasks) => tasks.flatMap((task) => task.eni ?? []))),
        ];
        if (ids.length > 0) {
          const scope = ctx.broker.scope(account, region);
          if (scope !== null) {
            const rows = await readEcsTaskNetworks(
              scopeCtx,
              clientUntil(ctx.clients.client("ec2", scope), signal),
              ids,
            );
            assertRecording(c);
            out.taskEnis.push({ account, region, rows });
          }
        }
        out.images.push({
          account,
          region,
          api: "ecr:DescribeImages",
          rows: images.records.map(({ row }) => {
            const tasks = tasksByDigest.get(row.digest);
            return tasks === undefined
              ? row
              : { ...row, ecs_tasks: tasks.sort((a, b) => a.task.localeCompare(b.task)) };
          }),
          scanning: images.records.map((i) => i.registry_scanning),
          inspectorOff: st?.state === "DISABLED" || st?.ecr === "DISABLED",
        });
        // An answer that Inspector is off for Lambda here, never a read that did not answer (that is the cell's to say).
        if (
          r.inspector2.state === "not_enabled" ||
          (r.inspector2.state === "read" && st !== undefined && st.lambda === "DISABLED")
        )
          out.lambdaUnscanned.push({ account, region });
        const items = inspectorRawItems(r.inspector2);
        for (const kind of ["insp.status", "insp.coverage", "insp.filter", "insp.finding"] as const) {
          const rows = items.filter((i) => i.kind === kind).map((i) => i.raw);
          out.inspector.push({ account, region, api: INSPECTOR_APIS[kind], kind, rows });
        }
        const entries = receiptsOf(account, region, r, basic.unusable);
        out.receipts.push(...entries);
        const cut = cutReceipt(account, region, entries, calls.remaining <= 0, ctx.run.clock);
        if (cut !== null) out.cut.push(cut);
        log.info("vulns.sources.read", {
          packages: r.inspector2.packages.length + r.ssm.packages.length + basic.rows.length,
          platforms: r.lambda.platforms.length + r.beanstalk.platforms.length,
          images: images.records.length,
          duration_ms: Math.max(0, ctx.run.clock.now() - started),
        });
      } catch (e) {
        assertRecording(c);
        log.warn("vulns.sources.unread", { error: errorInfo(e) });
        out.scopes.unread++;
        for (const source of SWEEP_SOURCES) out.receipts.push(emptyEntry(source, account, region));
      } finally {
        freePod();
        freeAccount();
      }
      return out;
    }),
  );
  return {
    packages: parts.flatMap((p) => p.packages),
    platforms: parts.flatMap((p) => p.platforms),
    images: parts.flatMap((p) => p.images),
    taskEnis: parts.flatMap((p) => p.taskEnis),
    instances: parts.flatMap((p) => p.instances),
    lambdaUnscanned: parts.flatMap((p) => p.lambdaUnscanned),
    inspector: parts.flatMap((p) => p.inspector),
    receipts: parts.flatMap((p) => p.receipts),
    cut: parts.flatMap((p) => p.cut),
    scopes: {
      read: parts.reduce((n, p) => n + p.scopes.read, 0),
      unread: parts.reduce((n, p) => n + p.scopes.unread, 0),
    },
  };
}
