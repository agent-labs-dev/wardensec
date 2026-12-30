import {
  ACTIVITY_KINDS,
  type ChangedPath,
  type ChangeRecord,
  type CollectorId,
  type CollectorReceipt,
  type ControlResult,
  declaredKinds,
  type Eid,
  type EventRecord,
  type EvidenceIndexEntry,
  type EvidenceKind,
  type EvidenceRecord,
  type JsonValue,
  type KeyedHash,
  KIND_COLLECTOR,
  listingWindow,
  SELF_VOUCHING_KINDS,
  type Sha256Hex,
} from "../model/index.js";
import { ABSENT_HASH, canonicalHash, canonicalJson, leafPaths } from "../normalise/canonical.js";
import { isDerivedLeaf } from "../normalise/derived.js";

// Stage 4b / step 6: eid set diff, material-ahash diff and control.

export interface EvidenceDiffInput {
  current: readonly EvidenceRecord[];
  // The baseline snapshot (Acceptance).
  baseline: readonly EvidenceRecord[];
  // This run's receipts.
  receipts: readonly CollectorReceipt[];
  // The baseline run's receipts: a PARTIAL baseline contributes only scopes whose receipts were OK, "second run agrees"
  // reads the baseline's verdicts.
  baselineReceipts?: readonly CollectorReceipt[];
  // This run's events, for deletion evidence.
  events?: readonly EventRecord[];
  // prev → current keyed hashes when the fingerprint key rotated this run.
  rekey?: ReadonlyMap<KeyedHash, KeyedHash>;
  // This run's clock (epoch ms), against which a windowed listing's records age out (LISTING_WINDOWS).
  now?: number;
  // The hub account: the scope of the vacuous BOOTSTRAP verdict; the first receipt's account otherwise.
  hubAccount?: string;
  // Phase timings, for the run's log: the differ can take seconds on a live estate for inputs that replay in
  // milliseconds, and nothing said which of its passes.
  trace?: (phase: string, ms: number) => void;
}

export interface KindScope {
  kind: EvidenceKind;
  collector: CollectorId | null;
  account: string;
  region?: string;
  cluster?: string;
}

// One verdict; the BOOTSTRAP verdict is vacuous (no baseline to compare against) and carries no kind.
export interface C4Result extends Omit<KindScope, "kind"> {
  kind?: EvidenceKind;
  result: ControlResult;
}

export interface EvidenceDiff {
  changes: ChangeRecord[];
  byEid: ReadonlyMap<Eid, ChangeRecord>;
  // Baseline eids absent now whose scope is not OK, whose kind is held, or whose subject a declared gap left unread:
  // never GONE (I1).
  unobserved: ReadonlySet<Eid>;
  // verdicts, one per (kind, scope) with baseline records.
  c4: C4Result[];
  // The FAIL set: receipts for these become SUSPECT_ZERO(MassGone).
  massGone: KindScope[];
  baselineByEid: ReadonlyMap<Eid, EvidenceRecord>;
  currentByEid: ReadonlyMap<Eid, EvidenceRecord>;
  // This run's manifest.evidence_index.
  index: Record<Eid, EvidenceIndexEntry>;
  counts: { new: number; gone: number; changed: number; rotated: number; unchanged: number; unobserved: number };
}

// The diff once the lifecycle has read it (run/analyse.ts rulesStage): the same changes, verdicts, counts and index,
// without the two record maps.
export function withoutRecords(diff: EvidenceDiff): EvidenceDiff {
  return { ...diff, baselineByEid: new Map(), currentByEid: new Map() };
}

export const C4_MIN_FRACTION = 0.05;
export const C4_MIN_ITEMS = 3;

// is NA for one reason only, the scope's receipt not being OK; it carries the token writes for the same cause, so the
// scoreboard's "n/a (receipt_not_ok)" does not read as borrowing reason.
function naReason(status: "PASS" | "FAIL" | "NA"): { reason?: string } {
  return status === "NA" ? { reason: "receipt_not_ok" } : {};
}
const DELETION_EVENT = /^(Delete|Deregister|Terminate)[A-Za-z]*$|^ScheduleKeyDeletion$/;
const KEYED = /^[0-9a-f]{32}$/;

// CloudTrail eventSource per kind family; null = no CloudTrail trace of deletion exists (in-cluster objects).
const SERVICE_BY_PREFIX: Readonly<Record<string, string | null>> = {
  iam: "iam",
  orgs: "organizations",
  cloudtrail: "cloudtrail",
  kms: "kms",
  s3: "s3",
  ec2: "ec2",
  rds: "rds",
  eks: "eks",
  guardduty: "guardduty",
  k8s: null,
  events: "events",
  logs: "logs",
  cloudwatch: "monitoring",
  sm: "secretsmanager",
  canary: null,
};

export function scopeKey(collector: CollectorId | null, account: string, scope: string): string {
  return `${collector ?? "-"}|${account}|${scope}`;
}

export function recordScope(r: EvidenceRecord): KindScope {
  const collector = KIND_COLLECTOR[r.kind];
  return r.source.cluster === undefined
    ? { kind: r.kind, collector, account: r.source.account, region: r.source.region }
    : { kind: r.kind, collector, account: r.source.account, cluster: r.source.cluster };
}

export function recordScopeKey(r: EvidenceRecord): string {
  return scopeKey(KIND_COLLECTOR[r.kind], r.source.account, r.source.cluster ?? r.source.region);
}

// Worst status wins when a scope carries more than one receipt for a collector.
const STATUS_RANK = { OK: 0, SKIPPED: 1, PARTIAL: 2, SUSPECT_ZERO: 3, FAILED: 4 } as const;

export function indexReceipts(receipts: readonly CollectorReceipt[]): Map<string, CollectorReceipt> {
  const out = new Map<string, CollectorReceipt>();
  for (const r of receipts) {
    const key = scopeKey(r.collector, r.account, r.cluster ?? r.region ?? "?");
    const prev = out.get(key);
    if (prev === undefined || STATUS_RANK[r.status] > STATUS_RANK[prev.status]) out.set(key, r);
  }
  return out;
}

export function receiptOk(receipts: ReadonlyMap<string, CollectorReceipt>, key: string): boolean {
  return receipts.get(key)?.status === "OK";
}

// What this run's declared gaps left unread, per (collector, account, scope): the members' keyed hashes per kind, or
// "all" of a kind when the whole subject went unread, or "all" of every kind when the subject has no mapping.
type UnreadByKind = Map<EvidenceKind | "*", Set<KeyedHash> | "all">;

export function indexDeclared(receipts: readonly CollectorReceipt[]): Map<string, UnreadByKind> {
  const out = new Map<string, UnreadByKind>();
  for (const r of receipts) {
    for (const d of r.declared ?? []) {
      const key = scopeKey(r.collector, r.account, r.cluster ?? r.region ?? "?");
      let byKind = out.get(key);
      if (byKind === undefined) {
        byKind = new Map();
        out.set(key, byKind);
      }
      const kinds = declaredKinds(r.collector, d.subject);
      if (kinds === undefined) {
        byKind.set("*", "all");
        continue;
      }
      for (const kind of kinds) {
        const prev = byKind.get(kind);
        if (prev === "all") continue;
        if (d.members === undefined) {
          if (d.counted >= d.total) byKind.set(kind, "all");
          continue;
        }
        const set = prev ?? new Set<KeyedHash>();
        for (const m of d.members) set.add(m);
        byKind.set(kind, set);
      }
    }
  }
  return out;
}

// A vanished record is unread rather than gone when it is a declared member itself, or when a keyed leaf of its
// material names one (a refused key's grant carries the key's hash), or when its kind is held outright.
function declaredUnread(unread: UnreadByKind | undefined, r: EvidenceRecord): boolean {
  if (unread === undefined) return false;
  if (unread.get("*") === "all") return true;
  const members = unread.get(r.kind);
  if (members === undefined) return false;
  if (members === "all") return true;
  if (members.has(r.resource.stable_id_h)) return true;
  for (const v of leafPaths(r.material, "material").values()) {
    if (typeof v === "string" && KEYED.test(v) && members.has(v)) return true;
  }
  return false;
}

function hashOf(v: JsonValue | undefined): Sha256Hex {
  return v === undefined ? ABSENT_HASH : canonicalHash(v);
}

function contentLeaves(r: EvidenceRecord): Map<string, JsonValue> {
  const out = leafPaths(r.material, "material");
  leafPaths(r.fingerprints, "fingerprints", out);
  return out;
}

// True when `from` is the previous-key form of `to` (a bare keyed hash or a "wild:<hash>" pattern marker).
function rotated(
  from: JsonValue | undefined,
  to: JsonValue | undefined,
  rekey: ReadonlyMap<KeyedHash, KeyedHash>,
): boolean {
  if (typeof from !== "string" || typeof to !== "string") return false;
  if (KEYED.test(from)) return rekey.get(from) === to;
  if (from.startsWith("wild:") && to.startsWith("wild:")) return rekey.get(from.slice(5)) === to.slice(5);
  return false;
}

// Past this many bytes of material a record's material is compared as one leaf: a leaf walk over a record that size is
// the diff step's whole wall, and a change list nobody reads.
export const MAX_LEAF_DIFF_BYTES = 1024 * 1024;

// JSON.stringify, not canonicalJson: the size is a floor, not a hash, and V8's serialiser is three times faster over
// the eight-megabyte records this exists for.
function overLeafFloor(r: EvidenceRecord): boolean {
  return Buffer.byteLength(JSON.stringify(r.material), "utf8") > MAX_LEAF_DIFF_BYTES;
}

// The leaf-by-leaf comparison of two leaf maps: real changes and key rotations apart.
function diffLeaves(
  a: ReadonlyMap<string, JsonValue>,
  b: ReadonlyMap<string, JsonValue>,
  rekey: ReadonlyMap<KeyedHash, KeyedHash> | undefined,
  real: ChangedPath[],
  rot: ChangedPath[],
): void {
  const paths = new Set([...a.keys(), ...b.keys()]);
  for (const path of [...paths].sort()) {
    // A derived leaf moves with the normaliser, not the estate (normalise/derived.ts): a record whose only
    // movement is one is unchanged.
    if (isDerivedLeaf(path)) continue;
    const va = a.get(path);
    const vb = b.get(path);
    if (va !== undefined && vb !== undefined && canonicalJson(va) === canonicalJson(vb)) continue;
    const entry: ChangedPath = { path, from_hash: hashOf(va), to_hash: hashOf(vb) };
    if (rekey !== undefined && rotated(va, vb, rekey)) rot.push(entry);
    else real.push(entry);
  }
}

// Leaf-level material diff between two records of the same eid; null when nothing material moved.
export function changedPaths(
  from: EvidenceRecord,
  to: EvidenceRecord,
  rekey?: ReadonlyMap<KeyedHash, KeyedHash>,
): { real: ChangedPath[]; rotated: ChangedPath[] } {
  const real: ChangedPath[] = [];
  const rot: ChangedPath[] = [];
  if (overLeafFloor(from) || overLeafFloor(to)) {
    const fromHash = hashOf(from.material);
    const toHash = hashOf(to.material);
    if (fromHash !== toHash) real.push({ path: "material", from_hash: fromHash, to_hash: toHash });
    diffLeaves(
      leafPaths(from.fingerprints, "fingerprints"),
      leafPaths(to.fingerprints, "fingerprints"),
      rekey,
      real,
      rot,
    );
    return { real, rotated: rot };
  }
  diffLeaves(contentLeaves(from), contentLeaves(to), rekey, real, rot);
  return { real, rotated: rot };
}

// Last updated before its listing's window opened: absent because the listing does not return it.
function expired(r: EvidenceRecord, now: number | undefined): boolean {
  const window = now === undefined ? undefined : listingWindow(r.kind);
  if (now === undefined || window === undefined) return false;
  // The severe open pass has no updatedAt bound. Its absence needs a complete read of the same scope;
  // only probes and archived findings leave the GuardDuty listing by age.
  const service = r.material.Service;
  if (
    r.kind === "guardduty.finding" &&
    typeof r.material.Severity === "number" &&
    r.material.Severity >= 7 &&
    typeof service === "object" &&
    service !== null &&
    !Array.isArray(service) &&
    service.Archived === false
  )
    return false;
  const updated = Date.parse(window.updatedAt(r) ?? "");
  return Number.isFinite(updated) && updated < now - window.hours * 3_600_000;
}

function serviceOf(kind: EvidenceKind): string | null {
  return SERVICE_BY_PREFIX[kind.split(".")[0] ?? ""] ?? null;
}

// The Kubernetes resources whose deletion accounts for a vanished record of each k8s kind.
const K8S_RESOURCES_OF: Readonly<Partial<Record<EvidenceKind, readonly string[]>>> = {
  "k8s.namespace": ["namespaces"],
  "k8s.node": ["nodes"],
  "k8s.pod": ["pods", "namespaces"],
  "k8s.serviceaccount": ["serviceaccounts", "namespaces"],
  "k8s.configmap": ["configmaps", "namespaces"],
  "k8s.service": ["services", "namespaces"],
  "k8s.workload": ["deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs", "namespaces"],
  "k8s.rbac_binding": ["rolebindings", "clusterrolebindings", "namespaces"],
  "k8s.rbac_role": ["roles", "clusterroles", "namespaces"],
  "k8s.webhook": ["validatingwebhookconfigurations", "mutatingwebhookconfigurations"],
  "k8s.vap": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"],
  "k8s.networkpolicy": ["networkpolicies", "namespaces"],
  "k8s.ingress": ["ingresses", "namespaces"],
  "k8s.aws_auth": ["configmaps"],
  "k8s.externalsecret": ["externalsecrets", "namespaces"],
};

// Completed Kubernetes deletes the audit stream recorded, per cluster and resource: the eks-audit collector's
// `eksaudit.delete` rows of this run (material.resource is literal, volatile.count the requests).
function k8sDeletions(current: readonly EvidenceRecord[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const r of current) {
    if (r.kind !== "eksaudit.delete" || r.source.cluster === undefined) continue;
    const resource = r.material.resource;
    const count = r.volatile.count;
    if (typeof resource !== "string" || typeof count !== "number") continue;
    const key = `${r.source.account}|${r.source.cluster}|${resource}`;
    out.set(key, (out.get(key) ?? 0) + count);
  }
  return out;
}

function deletionsFor(
  scope: KindScope,
  deletions: ReadonlyMap<string, number>,
  k8s: ReadonlyMap<string, number>,
): number {
  if (scope.cluster !== undefined) {
    const resources = K8S_RESOURCES_OF[scope.kind];
    if (resources === undefined) return 0;
    return resources.reduce((n, res) => n + (k8s.get(`${scope.account}|${scope.cluster}|${res}`) ?? 0), 0);
  }
  const service = serviceOf(scope.kind);
  return service === null ? 0 : (deletions.get(`${scope.account}|${service}`) ?? 0);
}

export function diffEvidence(input: EvidenceDiffInput): EvidenceDiff {
  const receipts = indexReceipts(input.receipts);
  const baselineReceipts = input.baselineReceipts === undefined ? null : indexReceipts(input.baselineReceipts);

  let phaseStart = performance.now();
  const lap = (phase: string): void => {
    const now = performance.now();
    input.trace?.(phase, Math.round(now - phaseStart));
    phaseStart = now;
  };
  const currentByEid = new Map<Eid, EvidenceRecord>();
  for (const r of input.current) if (r.kind !== "canary" && !currentByEid.has(r.eid)) currentByEid.set(r.eid, r);
  // A PARTIAL baseline contributes only scopes whose receipts were OK (Acceptance).
  const baselineByEid = new Map<Eid, EvidenceRecord>();
  for (const r of input.baseline) {
    if (r.kind === "canary" || baselineByEid.has(r.eid)) continue;
    if (
      baselineReceipts !== null &&
      !SELF_VOUCHING_KINDS.has(r.kind) &&
      !receiptOk(baselineReceipts, recordScopeKey(r))
    )
      continue;
    baselineByEid.set(r.eid, r);
  }

  lap("index");
  // Deletion-shaped events per (account, service) for.
  const deletions = new Map<string, number>();
  for (const e of input.events ?? []) {
    if (!DELETION_EVENT.test(e.event_name) || e.error_code !== undefined) continue;
    const service = e.event_source.replace(/\.amazonaws\.com$/, "");
    const key = `${e.account}|${service}`;
    deletions.set(key, (deletions.get(key) ?? 0) + 1);
  }
  const k8sDeletes = k8sDeletions(input.current);

  lap("deletions");
  // Baseline verdicts by (kind, scope) for "second run agrees".
  const baselineC4Failed = new Set<string>();
  for (const r of input.baselineReceipts ?? []) {
    for (const c of r.controls) {
      if (c.control_id !== "C4" || c.status !== "FAIL") continue;
      const kind =
        typeof c.observed === "object" && c.observed !== null && !Array.isArray(c.observed)
          ? c.observed.kind
          : undefined;
      if (typeof kind === "string")
        baselineC4Failed.add(`${kind}|${c.scope.account}|${c.scope.cluster ?? c.scope.region ?? "?"}`);
    }
  }

  // Group baseline records by (kind, scope).
  const declared = indexDeclared(input.receipts);
  const groups = new Map<string, { scope: KindScope; eids: Eid[]; gone: Eid[]; expired: Eid[]; unread: Eid[] }>();
  for (const r of baselineByEid.values()) {
    const scope = recordScope(r);
    const scopeText = scope.cluster ?? scope.region ?? "?";
    const key = `${r.kind}|${scope.account}|${scopeText}`;
    let g = groups.get(key);
    if (g === undefined) {
      g = { scope, eids: [], gone: [], expired: [], unread: [] };
      groups.set(key, g);
    }
    g.eids.push(r.eid);
    if (currentByEid.has(r.eid)) continue;
    if (declaredUnread(declared.get(scopeKey(scope.collector, scope.account, scopeText)), r)) g.unread.push(r.eid);
    else if (expired(r, input.now)) g.expired.push(r.eid);
    else g.gone.push(r.eid);
  }

  lap("groups");
  const c4: C4Result[] = [];
  const massGone: KindScope[] = [];
  const held = new Set<string>();
  for (const [key, g] of groups) {
    // Window aggregates churn by nature (model/evidence.ts ACTIVITY_KINDS): their gone records are GONE below like any
    // other, and neither weighs nor holds them — a quiet day is never a mass disappearance.
    if (ACTIVITY_KINDS.has(g.scope.kind)) continue;
    const scopeText = g.scope.cluster ?? g.scope.region ?? "?";
    const observedScope = receiptOk(receipts, scopeKey(g.scope.collector, g.scope.account, scopeText));
    // The denominator is what this run could have seen: a record a declared gap holds unread is neither present nor
    // gone, and counted it would let a mostly-unread kind hide a mass disappearance among the rest.
    const observable = g.eids.length - g.unread.length - g.expired.length;
    const threshold = Math.max(Math.ceil(observable * C4_MIN_FRACTION), C4_MIN_ITEMS);
    const deletionEvents = deletionsFor(g.scope, deletions, k8sDeletes);
    const exceeded = g.gone.length > threshold && deletionEvents === 0;
    const agreed = exceeded && baselineC4Failed.has(key);
    const status = !observedScope ? "NA" : exceeded && !agreed ? "FAIL" : "PASS";
    if (status === "FAIL") {
      held.add(key);
      massGone.push(g.scope);
    }
    c4.push({
      ...g.scope,
      result: {
        control_id: "C4",
        scope:
          g.scope.cluster === undefined
            ? { account: g.scope.account, region: g.scope.region ?? "global" }
            : { account: g.scope.account, cluster: g.scope.cluster },
        status,
        observed: {
          ...naReason(status),
          kind: g.scope.kind,
          baseline_items: observable,
          unread_items: g.unread.length,
          gone_items: g.gone.length,
          expired_items: g.expired.length,
          threshold,
          deletion_events: deletionEvents,
          agreed_with_baseline: agreed,
        },
        expected: { max_gone_items: threshold, or_deletion_events: true },
      },
    });
  }

  // on BOOTSTRAP passes vacuously, as one hub/global verdict, so the first run reports it counted; on a later run every
  // observed (kind, scope) carries a verdict, PASS where the baseline had nothing to lose.
  const account = input.hubAccount ?? input.receipts[0]?.account ?? input.current[0]?.source.account;
  if (baselineByEid.size === 0 && account !== undefined) {
    c4.push({
      collector: null,
      account,
      region: "global",
      result: {
        control_id: "C4",
        scope: { account, region: "global" },
        status: "PASS",
        observed: { reason: "bootstrap", baseline_items: 0 },
        expected: { max_gone_items: 0, or_deletion_events: true },
      },
    });
  } else {
    const seenScopes = new Set<string>();
    for (const r of currentByEid.values()) {
      if (ACTIVITY_KINDS.has(r.kind)) continue;
      const scope = recordScope(r);
      const key = `${r.kind}|${scope.account}|${scope.cluster ?? scope.region ?? "?"}`;
      if (groups.has(key) || seenScopes.has(key)) continue;
      seenScopes.add(key);
      const scopeText = scope.cluster ?? scope.region ?? "?";
      const observedScope = receiptOk(receipts, scopeKey(scope.collector, scope.account, scopeText));
      const status = observedScope ? "PASS" : "NA";
      c4.push({
        ...scope,
        result: {
          control_id: "C4",
          scope:
            scope.cluster === undefined
              ? { account: scope.account, region: scope.region ?? "global" }
              : { account: scope.account, cluster: scope.cluster },
          status,
          observed: {
            ...naReason(status),
            kind: scope.kind,
            baseline_items: 0,
            gone_items: 0,
            threshold: C4_MIN_ITEMS,
            deletion_events: 0,
          },
          expected: { max_gone_items: C4_MIN_ITEMS, or_deletion_events: true },
        },
      });
    }
  }

  lap("c4");
  const changes: ChangeRecord[] = [];
  const unobserved = new Set<Eid>();
  const counts = { new: 0, gone: 0, changed: 0, rotated: 0, unchanged: 0, unobserved: 0 };

  for (const r of currentByEid.values()) {
    const before = baselineByEid.get(r.eid);
    if (before === undefined) {
      changes.push({ eid: r.eid, kind: "NEW", changed_paths: [] });
      counts.new++;
      continue;
    }
    if (before.ahash === r.ahash) {
      counts.unchanged++;
      continue;
    }
    const { real, rotated: rot } = changedPaths(before, r, input.rekey);
    if (real.length > 0) {
      changes.push({ eid: r.eid, kind: "CHANGED", changed_paths: real });
      counts.changed++;
    } else if (rot.length > 0) {
      changes.push({ eid: r.eid, kind: "CHANGED", changed_paths: rot, reason: "fingerprint_key_rotated" });
      counts.rotated++;
    } else counts.unchanged++;
  }

  lap("changed");
  for (const g of groups.values()) {
    const key = `${g.scope.kind}|${g.scope.account}|${g.scope.cluster ?? g.scope.region ?? "?"}`;
    const scopeText = g.scope.cluster ?? g.scope.region ?? "?";
    const observedScope = receiptOk(receipts, scopeKey(g.scope.collector, g.scope.account, scopeText));
    for (const eid of [...g.gone, ...g.expired]) {
      if (observedScope && !held.has(key)) {
        changes.push({ eid, kind: "GONE", changed_paths: [] });
        counts.gone++;
      } else {
        unobserved.add(eid);
        counts.unobserved++;
      }
    }
    for (const eid of g.unread) {
      unobserved.add(eid);
      counts.unobserved++;
    }
  }

  lap("gone");
  const byEid = new Map<Eid, ChangeRecord>();
  for (const c of changes) byEid.set(c.eid, c);
  const index: Record<Eid, EvidenceIndexEntry> = {};
  for (const r of currentByEid.values()) index[r.eid] = { ahash: r.ahash, vhash: r.vhash };

  lap("out");
  return { changes, byEid, unobserved, c4, massGone, baselineByEid, currentByEid, index, counts };
}

// Attaches verdicts to this run's receipts and marks FAIL scopes SUSPECT_ZERO(MassGone).
export function applyMassGone(receipts: readonly CollectorReceipt[], diff: EvidenceDiff): CollectorReceipt[] {
  // Verdicts by collector, account and scope, in their own order. Nested maps, not one joined key: a verdict without a
  // collector or a scope must match only a receipt without it.
  const index = new Map<C4Result["collector"], Map<string, Map<string | undefined, ControlResult[]>>>();
  for (const c of diff.c4) {
    const accounts = index.get(c.collector) ?? new Map<string, Map<string | undefined, ControlResult[]>>();
    index.set(c.collector, accounts);
    const scopes = accounts.get(c.account) ?? new Map<string | undefined, ControlResult[]>();
    accounts.set(c.account, scopes);
    const scope = c.cluster ?? c.region;
    const verdicts = scopes.get(scope);
    if (verdicts === undefined) scopes.set(scope, [c.result]);
    else verdicts.push(c.result);
  }
  return receipts.map((r) => {
    const mine = index
      .get(r.collector)
      ?.get(r.account)
      ?.get(r.cluster ?? r.region);
    if (mine === undefined) return r;
    const failed = mine.some((c) => c.status === "FAIL");
    const controls = [...r.controls, ...mine];
    if (!failed || r.status !== "OK") return { ...r, controls };
    return { ...r, status: "SUSPECT_ZERO", reason: "MassGone", controls };
  });
}
