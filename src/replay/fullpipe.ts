import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { type RevocationHistory, rollRevocations } from "../model/resolved.js";
import type { ScopedHistory } from "../model/scoped-history.js";
// The full-pipeline harness: raw CloudTrail records, raw API pages and raw Kubernetes objects, fed through the same
// code a run feeds them through — the page joins (run/pages.ts), the evidence and trail normalisers, the Kubernetes
// collector over an in-memory API server, the differ and the aggregate roll, then the rule engine with its lifecycle,
// correlator, allowlists, calibration and meta rules — and out the other end as findings and the completeness receipts
// they stand on.

import { ROOT_REPORT_USER } from "../collectors/aws/iam.js";
import type { RawPage } from "../collectors/aws/types.js";
import { applyC8, c9CopiesOf, evalC3, settleC9Homes } from "../collectors/controls.js";
import { assertReadablePath, type K8sResponse, type K8sTransport } from "../collectors/k8s/client.js";
import { collectK8s } from "../collectors/k8s/index.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import { type RollScope, rollAggregates } from "../diff/aggregates.js";
import { applyMassGone, diffEvidence } from "../diff/evidence.js";
import {
  computeLifecycle,
  type LifecycleObservation,
  REOPEN_WINDOW_DAYS,
  type ResolvedEntry,
} from "../diff/lifecycle.js";
import { buildMatchSet, type EmberMatchSet } from "../embers/match.js";
import { emberHash, reconcileEmbers, type SecretEmber } from "../embers/registry.js";
import { FieldPolicy, Keyring } from "../fieldpolicy/index.js";
import { EMBER_TYPE_LABELS } from "../model/config.js";
import { EVENT_FAMILIES, EventFamily, type EventFamilyCoverage } from "../model/event.js";
import {
  type BehavioralAggregates,
  type ChangeRecord,
  type CollectorId,
  type CollectorReceipt,
  type ControlResult,
  type EventRecord,
  type EvidenceKind,
  type EvidenceRecord,
  type Finding,
  type IsoDateTime,
  type JsonValue,
  type Pack,
  type ReceiptReason,
  type RunId,
  sha256Hex,
} from "../model/index.js";
import { AssetClassifier } from "../normalise/assets.js";
import { dedupeEvents, type EventContext, normaliseCloudTrailRecord, orderEvents } from "../normalise/events.js";
import { normaliseEvidence, normaliseK8sItem } from "../normalise/evidence.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { parseRuleCtxInput, RULES, type RuleCtxInput, ruleById, runDetection } from "../rules/index.js";
import { eventsOf, isEventsPage, ScopeJoin } from "../run/pages.js";
import { type FullPipeVulns, vulnStage } from "./vulns-stage.js";

export type { FullPipeVulnResource, FullPipeVulns, VulnRef } from "./vulns-stage.js";

export interface FullPipeClock {
  now(): number;
}

// What one day hands the next: the board, the evidence the differ reads as its baseline, the receipts that say which of
// that baseline was read whole, the behavioural aggregates and the resolved history the reopen window reads.
export interface FullPipeSnapshot {
  run_id: RunId;
  at: IsoDateTime;
  evidence: EvidenceRecord[];
  receipts: CollectorReceipt[];
  findings: Finding[];
  scoped_history?: ScopedHistory;
  aggregates: BehavioralAggregates | null;
  revocations?: RevocationHistory;
  resolved: ResolvedEntry[];
}

export interface FullPipeStore {
  load(): FullPipeSnapshot | null;
  save(snapshot: FullPipeSnapshot): void;
}

// The default store: memory, one snapshot deep, every saved run kept for the caller to read back.
export function memoryStore(): FullPipeStore & { readonly runs: FullPipeSnapshot[] } {
  const runs: FullPipeSnapshot[] = [];
  return {
    runs,
    load: () => runs.at(-1) ?? null,
    save: (s) => {
      runs.push(s);
    },
  };
}

// The run's watched set when every Secret entry is in the signed registry (src/embers/registry.ts reconcileEmbers).
function emberMatchSet(salt: string, secret: readonly SecretEmber[]): EmberMatchSet {
  const signed = {
    salt,
    embers: secret.map((e) => ({
      kind: e.kind,
      h: emberHash(salt, e.kind, e.id),
      type_label: EMBER_TYPE_LABELS[e.kind],
    })),
    count: secret.length,
  };
  return buildMatchSet(salt, reconcileEmbers(signed, secret).watch, secret);
}

export interface FullPipeCluster {
  account: string;
  region: string;
  name: string;
}

// The synthetic estate the variant runs over. Nothing here is a real account: a caller names its own.
export interface FullPipeEstate {
  hub_account: string;
  // Accounts of the organization; a principal outside them is foreign (EventContext.orgAccounts).
  accounts: readonly string[];
  regions_by_account: Readonly<Record<string, readonly string[]>>;
  clusters?: readonly FullPipeCluster[];
  // At least 32 bytes (fieldpolicy MIN_KEY_BYTES): the fingerprint key every keyed hash is taken under.
  fingerprint_key: Uint8Array;
  deployer_principals?: readonly string[];
  // The rule packs this install runs (policy rules.packs; rules/ctx.ts RuleCtxInput.run.packs); absent, core alone, as a fresh install.
  packs?: readonly Pack[];
  // The IP classifier's inventories (policy network.org_egress_cidrs, the published cloud ranges, the feeds).
  org_egress_cidrs?: readonly string[];
  cloud_cidrs?: readonly string[];
  tor_exits?: readonly string[];
  known_bad?: readonly string[];
  // The rule-input policy block (rules/ctx.ts RuleCtxInput.policy); absent, the defaults a fresh install runs with.
  policy?: RuleCtxInput["policy"];
  // The GitOps identities the admission policy admits (config admission.managers), as usernames; the run keys them the
  // way the boundary keys an audited username (rules/ctx.ts RunInfo.admission_managers_h). Absent, none is configured.
  admission_managers?: readonly string[];
  // Registered embers (V-045): the signed salt and the Secret's set, signed exactly as held (no mismatch).
  embers?: { salt: string; secret: readonly SecretEmber[] };
}

// A scope that did not read clean today. failed and skipped mean nothing of it was read: its pages are dropped before
// the normaliser, as a collector that never got a page through would leave them.
export interface ScopeOutcome {
  collector: CollectorId;
  account: string;
  // A region (or "global") for an AWS collector, a cluster name for k8s and eks-audit.
  scope: string;
  outcome: "partial" | "failed" | "skipped";
  reason: ReceiptReason;
}

export interface FullPipeDay {
  run_id: RunId;
  // Raw API pages, exactly as the AWS collectors stream them (collectors/aws/types.ts RawPage), LookupEvents pages
  // included.
  pages?: readonly RawPage[];
  // Raw CloudTrail records (the JSON a trail delivers), each keyed to its own recipientAccountId and awsRegion.
  trail?: readonly unknown[];
  // Raw Kubernetes objects per cluster name, keyed by the list path the API server serves them at (e.g.
  // "/api/v1/pods").
  k8s?: Readonly<Record<string, Readonly<Record<string, readonly unknown[]>>>>;
  scopes?: readonly ScopeOutcome[];
  // Controls the variant's estate states for a collector scope (the control's own scope says which).
  controls?: readonly { collector: CollectorId; result: ControlResult; on_fail?: ReceiptReason }[];
  // The vulnerability scanner's day (V-046, V-047): inventory rows and the advisories the feed holds. Absent, the
  // scanner did not run and the vulnerability rules are UNOBSERVED, as on any run without it.
  vulns?: FullPipeVulns;
}

export interface FullPipeRejection {
  scope: string;
  reason: string;
  kind: string;
  detail: string;
}

export interface FullPipeRun {
  run_id: RunId;
  now: IsoDateTime;
  bootstrap: boolean;
  evidence: EvidenceRecord[];
  events: EventRecord[];
  changes: ChangeRecord[];
  findings: Finding[];
  receipts: CollectorReceipt[];
  // What the normalisers refused, never silently dropped.
  rejected: FullPipeRejection[];
  // Pages that mapped to no evidence kind, per API.
  unmapped: Record<string, number>;
  // Rules the engine could not run, with the error: a variant must not hide one.
  errors: { rule_id: string; error: string }[];
}

export interface FullPipeOptions {
  estate: FullPipeEstate;
  clock: FullPipeClock;
  store: FullPipeStore;
  // Uniform [0, 1): the handle numbering. A seeded source makes the side table, and so the run, reproducible.
  rng: () => number;
  day: FullPipeDay;
}

// The AWS collectors a run plans per account and region, and the global ones; a cluster adds k8s and eks-audit.
const REGIONAL: readonly CollectorId[] = [
  "cloudtrail-posture",
  "cloudtrail-events",
  "kms",
  "s3",
  "ec2",
  "rds",
  "eks",
  "guardduty",
  // CodeBuild projects and stored source credentials: a quiet day reads none.
  "cicd-identity",
  // Identity Center and Roles Anywhere: a quiet day reads none.
  "identity-center",
  // Secrets Manager secrets and SSM parameters: a quiet day reads none.
  "secretsmanager",
  "ssm-parameters",
  // Queue and topic resource policies: a quiet day reads none.
  "sqs",
  "sns",
  // Cognito user pools and their app clients: a quiet day reads none.
  "cognito",
  // CloudHSM clusters: a quiet day reads none.
  "cloudhsm",
  // Load balancers and API Gateway APIs: a quiet day reads none.
  "elb",
  "apigateway",
  // the planned collectors of that the grid did not yet plan: the Config recorder, the Lambda, ECR and Backup resource
  // policies, and the AI function URLs.
  "config",
  "lambda",
  "ecr",
  "backup",
  "ai-surface",
];
const GLOBAL_SCOPE = "global";
// Every event family read to its end.
const DRAINED: readonly EventFamilyCoverage[] = EventFamily.options.map((family) => ({
  family,
  status: "OK",
  names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
}));

function scopeKey(collector: string, account: string, scope: string): string {
  return `${collector}|${account}|${scope}`;
}

function pageScope(page: RawPage): string {
  return page.source.cluster ?? page.source.region;
}

interface PlannedScope {
  collector: CollectorId;
  account: string;
  region?: string;
  cluster?: string;
}

// Empty since: ai-surface joined the grid (REGIONAL). The mechanism stays for the next collector outside it.
const OFF_GRID: ReadonlySet<CollectorId> = new Set<CollectorId>();

function plannedScopes(estate: FullPipeEstate): PlannedScope[] {
  const out: PlannedScope[] = [];
  for (const account of estate.accounts) {
    out.push({ collector: "iam", account, region: GLOBAL_SCOPE });
    // The account's security contact (V-100): the Account API's one endpoint, one read per account.
    out.push({ collector: "account-contacts", account, region: GLOBAL_SCOPE });
    if (account === estate.hub_account) out.push({ collector: "orgs", account, region: GLOBAL_SCOPE });
    for (const region of estate.regions_by_account[account] ?? []) {
      for (const collector of REGIONAL) out.push({ collector, account, region });
    }
  }
  for (const c of estate.clusters ?? []) out.push({ collector: "eks-audit", account: c.account, cluster: c.name });
  return out;
}

// An in-memory API server over raw objects: every list the collector asks for is served whole, one page, and an unnamed
// list is empty rather than missing — the collector reads a quiet cluster, not a broken one.
class ObjectTransport implements K8sTransport {
  constructor(private readonly lists: Readonly<Record<string, readonly unknown[]>>) {}

  get(path: string): Promise<K8sResponse> {
    assertReadablePath(path);
    if (path === "/metrics") return Promise.resolve(respond(200, undefined, ""));
    if (path === "/apis") return Promise.resolve(respond(200, { kind: "APIGroupList", groups: [] }));
    const items = this.lists[path] ?? [];
    return Promise.resolve(
      respond(200, { kind: "List", apiVersion: "v1", metadata: { resourceVersion: "1" }, items: [...items] }),
    );
  }
}

function respond(status: number, body: unknown, text?: string): K8sResponse {
  const raw = Buffer.from(text ?? JSON.stringify(body));
  return {
    status,
    bytes: raw.length,
    sha256: sha256Hex(raw),
    body,
    ...(text === undefined ? {} : { text }),
  };
}

// One day of the pipeline. Reads the previous day from the store, writes this one back, returns what the run held.
export async function runFullPipeline(o: FullPipeOptions): Promise<FullPipeRun> {
  const { estate, clock, store, day } = o;
  const now: IsoDateTime = new Date(clock.now()).toISOString();
  const previous = store.load();
  const bootstrap = previous === null;
  const keyring = new Keyring(estate.fingerprint_key);
  const policy = new FieldPolicy({ keyring });
  const keyed = (v: string) => keyring.hash(v);
  const handles = new HandleTable({ rng: o.rng });
  const assets = new AssetClassifier();
  const ipClass = new IpClassifier(
    estate.org_egress_cidrs ?? [],
    estate.cloud_cidrs ?? [],
    estate.tor_exits ?? [],
    estate.known_bad ?? [],
  );
  const evidence: EvidenceRecord[] = [];
  const events: EventRecord[] = [];
  const rejected: FullPipeRejection[] = [];
  const unmapped: Record<string, number> = {};
  const outcomes = new Map((day.scopes ?? []).map((s) => [scopeKey(s.collector, s.account, s.scope), s]));
  const unread = (collector: string, account: string, scope: string): boolean => {
    const s = outcomes.get(scopeKey(collector, account, scope));
    return s !== undefined && s.outcome !== "partial";
  };
  const clustersOf = (account: string, region: string): string[] =>
    (estate.clusters ?? []).filter((c) => c.account === account && c.region === region).map((c) => c.name);

  const ectx: EventContext = {
    keyed,
    handles,
    ipClass,
    orgAccounts: new Set(estate.accounts),
    deployerPrincipals: estate.deployer_principals ?? [],
    ...(estate.embers === undefined ? {} : { embers: emberMatchSet(estate.embers.salt, estate.embers.secret) }),
  };
  const takeEvent = (raw: unknown, account: string, region: string): void => {
    const r = normaliseCloudTrailRecord(raw, ectx);
    if (r.ok) events.push(r.record);
    else
      rejected.push({
        scope: scopeKey("cloudtrail-events", account, region),
        reason: r.reason,
        kind: "cloudtrail.event",
        detail: r.detail,
      });
  };

  // Pages, by the collector scope that read them, through the same joins a run's collectors stream into.
  const counts = new Map<string, { pages: number; items: number; bytes: number }>();
  const joins = new Map<string, ScopeJoin>();
  const takeItem = (
    collector: CollectorId,
    item: {
      kind: EvidenceKind;
      raw: Record<string, JsonValue>;
      source: RawPage["source"];
      observed_at: IsoDateTime;
    },
  ): void => {
    const r = normaliseEvidence(item.kind, item.raw, {
      run_id: day.run_id,
      account: item.source.account,
      region: item.source.region,
      ...(item.source.cluster === undefined ? {} : { cluster: item.source.cluster }),
      observed_at: item.observed_at,
      source: {
        api: item.source.api,
        page: item.source.page,
        response_sha256: item.source.response_sha256,
        request: item.source.request,
      },
      keyed,
      handles,
      assets,
      scanContent: (field, value) => policy.scan(field, value),
      clusters: clustersOf(item.source.account, item.source.region),
    });
    if (r.ok) evidence.push(r.record);
    else
      rejected.push({
        scope: scopeKey(collector, item.source.account, item.source.cluster ?? item.source.region),
        reason: r.reason,
        kind: item.kind,
        detail: r.detail,
      });
  };
  // two counts per account, from the pages the iam scope read (collectors/aws/iam.ts evaluates the same).
  const c3 = new Map<string, { report: number | null; gaad: number | null; exhausted: boolean }>();
  for (const page of day.pages ?? []) {
    const key = scopeKey(page.collector, page.source.account, pageScope(page));
    if (unread(page.collector, page.source.account, pageScope(page))) continue;
    if (page.collector === "iam") countC3(c3, page);
    const n = counts.get(key) ?? { pages: 0, items: 0, bytes: 0 };
    n.pages += 1;
    n.items += page.items;
    n.bytes += Buffer.byteLength(JSON.stringify(page.body));
    counts.set(key, n);
    if (isEventsPage(page)) {
      for (const raw of eventsOf(page)) takeEvent(raw, page.source.account, page.source.region);
      continue;
    }
    let join = joins.get(key);
    if (join === undefined) {
      join = new ScopeJoin(page.collector);
      joins.set(key, join);
    }
    for (const item of join.absorb(page)) takeItem(page.collector, item);
  }
  for (const join of joins.values()) {
    for (const item of join.finish()) takeItem(join.collector, item);
    for (const [api, n] of Object.entries(join.unmapped)) unmapped[api] = (unmapped[api] ?? 0) + n;
  }
  for (const raw of day.trail ?? []) {
    const rec = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
    const account = typeof rec.recipientAccountId === "string" ? rec.recipientAccountId : estate.hub_account;
    const region = typeof rec.awsRegion === "string" ? rec.awsRegion : GLOBAL_SCOPE;
    if (unread("cloudtrail-events", account, region)) continue;
    const key = scopeKey("cloudtrail-events", account, region);
    const n = counts.get(key) ?? { pages: 0, items: 0, bytes: 0 };
    n.items += 1;
    n.pages = Math.max(n.pages, 1);
    counts.set(key, n);
    takeEvent(raw, account, region);
  }

  // Receipts: one per planned AWS scope, built the way a collector builds its own, and the k8s collector's own.
  const receipts: CollectorReceipt[] = [];
  const planned = plannedScopes(estate);
  // A collector outside the phase-1 grid is read where the day's pages say it was, so a rule that needs its kind sees a
  // receipt for exactly those scopes and is UNOBSERVED everywhere else.
  const plannedKeys = new Set(
    planned.map((p) => scopeKey(p.collector, p.account, p.cluster ?? p.region ?? GLOBAL_SCOPE)),
  );
  for (const page of day.pages ?? []) {
    const key = scopeKey(page.collector, page.source.account, pageScope(page));
    if (!OFF_GRID.has(page.collector) || plannedKeys.has(key)) continue;
    plannedKeys.add(key);
    planned.push({ collector: page.collector, account: page.source.account, region: pageScope(page) });
  }
  for (const p of planned) {
    const scope = p.cluster ?? p.region ?? GLOBAL_SCOPE;
    const b = new ReceiptBuilder(
      p.collector,
      p.cluster === undefined ? { account: p.account, region: scope } : { account: p.account, cluster: p.cluster },
      clock,
    );
    const n = counts.get(scopeKey(p.collector, p.account, scope)) ?? { pages: 1, items: 0, bytes: 0 };
    b.call(Math.max(1, n.pages));
    for (let i = 0; i < Math.max(1, n.pages); i += 1) b.page(i === 0 ? n.bytes : 0, i === 0 ? n.items : 0);
    if (p.collector === "iam") {
      const k = c3.get(p.account);
      b.control(
        evalC3({
          account: p.account,
          credential_report_users: k?.report ?? null,
          authorization_details_users: k?.gaad ?? null,
          authorization_details_exhausted: k?.exhausted ?? false,
        }),
      );
    }
    for (const c of declaredControls(day, p.collector, p.account, scope)) b.control(c.result, c.on_fail);
    const out = outcomes.get(scopeKey(p.collector, p.account, scope));
    if (out?.outcome === "partial") b.partial(out.reason);
    else if (out?.outcome === "failed") b.fail(out.reason);
    else if (out?.outcome === "skipped") b.skip(out.reason);
    receipts.push(b.finish());
  }
  for (const c of estate.clusters ?? []) {
    const out = outcomes.get(scopeKey("k8s", c.account, c.name));
    if (out !== undefined && out.outcome !== "partial") {
      const b = new ReceiptBuilder("k8s", { account: c.account, cluster: c.name }, clock);
      if (out.outcome === "failed") b.fail(out.reason);
      else b.skip(out.reason);
      receipts.push(b.finish());
      continue;
    }
    const scope = { account: c.account, region: c.region, cluster: c.name };
    const startedAt = clock.now();
    const result = await collectK8s({
      transport: new ObjectTransport(day.k8s?.[c.name] ?? {}),
      policy,
      scope,
      now: () => new Date(clock.now()),
      emit: (item) => {
        const r = normaliseK8sItem(item, {
          run_id: day.run_id,
          account: c.account,
          region: c.region,
          cluster: c.name,
          observed_at: item.observed_at,
          source: { api: item.api, page: item.page, response_sha256: item.response_sha256, request: item.request },
          keyed,
          handles,
          assets,
        });
        if (r.ok) evidence.push(r.record);
        else
          rejected.push({
            scope: scopeKey("k8s", c.account, c.name),
            reason: r.reason,
            kind: item.kind,
            detail: r.detail,
          });
      },
    });
    // The collector times itself on the wall; the harness has only its injected clock, so the duration is that one's.
    let receipt: CollectorReceipt = { ...result.receipt, duration_ms: Math.max(0, clock.now() - startedAt) };
    const declared = declaredControls(day, "k8s", c.account, c.name);
    if (declared.length > 0) {
      const b = new ReceiptBuilder("k8s", { account: c.account, cluster: c.name }, clock);
      for (const d of declared) b.control(d.result, d.on_fail);
      const extra = b.finish();
      receipt = {
        ...receipt,
        controls: [...receipt.controls, ...extra.controls],
        ...(extra.status !== "OK" && receipt.status === "OK" ? { status: extra.status, reason: extra.reason } : {}),
      };
    }
    receipts.push(out?.outcome === "partial" ? partialOf(receipt, out.reason) : receipt);
  }

  // Normalise's own effect: a record the field policy refused makes its scope PARTIAL(FieldPolicy).
  const policyHit = new Set(rejected.filter((r) => r.reason === "FieldPolicy").map((r) => r.scope));
  let finalReceipts = receipts.map((r) =>
    policyHit.has(scopeKey(r.collector, r.account, r.cluster ?? r.region ?? GLOBAL_SCOPE))
      ? partialOf(r, "FieldPolicy")
      : r,
  );
  const deduped = dedupeEvents(orderEvents(events)).events;
  const seen = new Set<string>();
  const current = evidence.filter((r) => {
    if (seen.has(r.eid)) return false;
    seen.add(r.eid);
    return true;
  });

  // The differ and the aggregate roll, against the store's previous day.
  const diff = diffEvidence({
    current,
    baseline: previous?.evidence ?? [],
    receipts: finalReceipts,
    ...(previous === null ? {} : { baselineReceipts: previous.receipts }),
    events: deduped,
    now: clock.now(),
    hubAccount: estate.hub_account,
  });
  finalReceipts = settleC9Homes(
    applyMassGone(finalReceipts, diff).map((r) => applyC8(r, previousItems(previous, r))),
    c9CopiesOf(current),
  );
  // What a run's event reads hand the roll: every family drained over the read window wherever the receipt is OK.
  const eventScopes: RollScope[] = finalReceipts.flatMap((r) =>
    r.collector === "cloudtrail-events" && r.status === "OK" && r.region !== undefined
      ? [
          {
            account: r.account,
            region: r.region,
            from: new Date(clock.now() - 25 * 3600_000).toISOString(),
            to: now,
            families: DRAINED,
          },
        ]
      : [],
  );
  const roll = rollAggregates({
    scopes: eventScopes,
    ...(previous?.scoped_history ? { previousHistory: previous.scoped_history } : {}),
    previous: previous?.aggregates ?? null,
    date: now.slice(0, 10),
    events: deduped,
    receipts: finalReceipts,
    fingerprintKeyId: keyring.keyId,
  });

  // The vulnerability step: its records stand beside the evidence for the rules, never in the differ's baseline (the
  // inventory is vouched for by the vulns receipts, not a collector's).
  const scan =
    day.vulns === undefined
      ? undefined
      : vulnStage({
          vulns: day.vulns,
          ctx: { run_id: day.run_id, account: estate.hub_account, observed_at: now, keyed, handles },
          account: estate.hub_account,
          regions: estate.regions_by_account[estate.hub_account] ?? [],
          evidence: current,
          keyed,
        });
  const ruleEvidence = scan === undefined ? current : [...current, ...scan.records];

  // The rules, with the lifecycle a run gives them.
  const board = previous?.findings ?? [];
  const resolved = previous?.resolved ?? [];
  const rules = ruleById(RULES);
  const lifecycleOf = (findings: readonly Finding[], meta: boolean, observation: LifecycleObservation) =>
    computeLifecycle({
      now,
      current: findings,
      ...observation,
      baseline: bootstrap ? null : board.filter((f) => (f.mode === "meta") === meta),
      resolvedHistory: resolved,
      diff,
      receipts: finalReceipts,
      needsOf: (id) => rules.get(id)?.needs,
    }).findings;
  const parsed = parseRuleCtxInput({
    clock: { now },
    run: {
      run_id: day.run_id,
      hub_account: estate.hub_account,
      bootstrap,
      ...(estate.packs === undefined ? {} : { packs: [...estate.packs] }),
      ...(estate.admission_managers === undefined
        ? {}
        : { admission_managers_h: [...new Set(estate.admission_managers)].map((m) => keyed(m)) }),
    },
    evidence: ruleEvidence,
    changes: diff.changes,
    events: deduped,
    ...(roll.scoped_history ? { scoped_history: roll.scoped_history } : {}),
    aggregates: roll.aggregates,
    receipts: finalReceipts,
    controls: diff.c4.filter((v) => v.collector === null).map((v) => v.result),
    regions_by_account: Object.fromEntries(Object.entries(estate.regions_by_account).map(([a, r]) => [a, [...r]])),
    clusters: (estate.clusters ?? []).map((c) => ({
      account: c.account,
      region: c.region,
      name: c.name,
      resident: true,
    })),
    ...(estate.policy === undefined ? {} : { policy: estate.policy }),
    // V-045 rests on the match set the normaliser used (EventContext.embers above): the view says it was wired.
    ...(estate.embers === undefined ? {} : { embers: { key_coverage: [], state: [] } }),
    ...(scan === undefined ? {} : { vulns: scan.view }),
    history: { baseline: board, resolved, revocations: previous?.revocations ?? [] },
  });
  const window: [IsoDateTime, IsoDateTime] = [new Date(clock.now() - 25 * 3600_000).toISOString(), now];
  const detection = withFindingHasher(keyed, () =>
    runDetection({
      ctx: parsed.data,
      lifecycle: (findings, _ctx, observation) => lifecycleOf(findings, false, observation),
      window,
    }),
  );
  const findings = [
    ...detection.findings.filter((f) => f.mode !== "meta"),
    ...lifecycleOf(
      detection.findings.filter((f) => f.mode === "meta"),
      true,
      { failedRules: new Set([...detection.engine.errors, ...detection.engine.rejected].map((f) => f.rule_id)) },
    ),
  ];
  const nextResolved = [
    ...resolved,
    ...findings
      .filter((f) => f.state === "RESOLVED" && f.resolved_at !== undefined)
      .map((f) => ({ fingerprint: f.fingerprint, resolved_at: f.resolved_at as IsoDateTime })),
  ];
  store.save({
    run_id: day.run_id,
    at: now,
    evidence: current,
    receipts: finalReceipts,
    findings,
    ...(roll.scoped_history ? { scoped_history: roll.scoped_history } : {}),
    aggregates: roll.aggregates,
    revocations: rollRevocations(previous?.revocations ?? [], now, REOPEN_WINDOW_DAYS, deduped),
    resolved: nextResolved,
  });
  return {
    run_id: day.run_id,
    now,
    bootstrap,
    evidence: ruleEvidence,
    events: deduped,
    changes: diff.changes,
    findings,
    receipts: finalReceipts,
    rejected,
    unmapped,
    errors: detection.engine.errors.map((e) => ({ rule_id: e.rule_id, error: e.error })),
  };
}

function previousItems(previous: FullPipeSnapshot | null, r: CollectorReceipt): number | null {
  const prev = previous?.receipts.find(
    (b) =>
      b.collector === r.collector && b.account === r.account && (b.cluster ?? b.region) === (r.cluster ?? r.region),
  );
  return prev === undefined || prev.status !== "OK" ? null : prev.items;
}

function declaredControls(day: FullPipeDay, collector: CollectorId, account: string, scope: string) {
  return (day.controls ?? []).filter(
    (c) =>
      c.collector === collector &&
      c.result.scope.account === account &&
      (c.result.scope.cluster ?? c.result.scope.region ?? GLOBAL_SCOPE) === scope,
  );
}

function countC3(
  c3: Map<string, { report: number | null; gaad: number | null; exhausted: boolean }>,
  page: RawPage,
): void {
  const body = page.body;
  if (typeof body !== "object" || body === null || Array.isArray(body)) return;
  const k = c3.get(page.source.account) ?? { report: null, gaad: null, exhausted: true };
  if (page.source.api === "iam:GetAccountAuthorizationDetails") {
    const users = Array.isArray(body.UserDetailList) ? body.UserDetailList.length : 0;
    k.gaad = (k.gaad ?? 0) + users;
    if (body.IsTruncated === true) k.exhausted = false;
  } else if (page.source.api === "iam:GetCredentialReport") {
    const rows = Array.isArray(body.Rows) ? body.Rows : [];
    const users = rows.filter(
      (r) => typeof r === "object" && r !== null && !Array.isArray(r) && r.user !== ROOT_REPORT_USER,
    ).length;
    k.report = (k.report ?? 0) + users;
  } else return;
  c3.set(page.source.account, k);
}

function partialOf(r: CollectorReceipt, reason: ReceiptReason): CollectorReceipt {
  return r.status === "OK" ? { ...r, status: "PARTIAL", reason } : r;
}
