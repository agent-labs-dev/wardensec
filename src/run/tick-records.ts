import { createHash } from "node:crypto";
import { z } from "zod";
import { jsonReady, pageDigest, withoutMetadata } from "../collectors/aws/json.js";
import type { RawPage } from "../collectors/aws/types.js";
import { parseUnknown } from "../json/parse.js";
import { type EvidenceKind, EvidenceRecord, eidFor } from "../model/evidence.js";
import type { ApiName, IsoDateTime, JsonValue, RunId } from "../model/index.js";
import { Eid } from "../model/primitives.js";
import type { CollectorId } from "../model/receipt.js";
import { ahashFor } from "../normalise/canonical.js";
import { kindSpec, type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import { CHANGE_RECORD_MARK } from "../rules/change-records.js";
import { canonicalOrder } from "./pages/order.js";
import { S3Join } from "./pages/s3.js";
import { ScopeJoin } from "./pages.js";
import { type Described, REFRESH_MAX_PER_TICK, type RefreshApi, type RefreshTarget } from "./refresh.js";
import { scanReadPass } from "./scan-read.js";

// What a tick keeps of the records it refreshed.

export const TICK_RECORDS_PREFIX = "tick/";
/** The largest tick object the next run reads. */
export const TICK_RECORDS_MAX_BYTES = 16 * 1024 * 1024;
/** The most tick objects one run reads (one per cycle that refreshed: 12 an hour across the hours since the full run). */
export const TICK_RECORDS_OBJECTS_MAX = 1200;

const CYCLE_ID = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/;

export const TickRecords = z.strictObject({
  v: z.literal(1),
  cycle: z.string().regex(CYCLE_ID),
  records: z.array(EvidenceRecord).max(REFRESH_MAX_PER_TICK),
  gone: z.array(Eid).max(REFRESH_MAX_PER_TICK),
});
export type TickRecords = z.infer<typeof TickRecords>;

function cycleTime(nowMs: number): string {
  return new Date(nowMs)
    .toISOString()
    .replace(/[-:]/gu, "")
    .replace(/\.\d{3}Z$/u, "Z");
}

/** The cycle id: the tick's start to the second and eight hex of its run id, so two ticks never share a key. */
export function tickCycleId(nowMs: number, run_id: RunId): string {
  return `${cycleTime(nowMs)}-${createHash("sha256").update(run_id).digest("hex").slice(0, 8)}`;
}

export function tickRecordsKey(cycle: string): string {
  if (!CYCLE_ID.test(cycle)) throw new Error("not a cycle id");
  return `${TICK_RECORDS_PREFIX}${cycle.slice(0, 4)}/${cycle.slice(4, 6)}/${cycle.slice(6, 8)}/${cycle.slice(9, 11)}/${cycle}.json`;
}

export function serialiseTickRecords(rec: TickRecords): string {
  return `${JSON.stringify(TickRecords.parse(rec))}\n`;
}

/** null for anything that is not a tick object in the closed shape. */
export function parseTickRecords(text: string): TickRecords | null {
  try {
    const r = TickRecords.safeParse(parseUnknown(text));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

// ---- the next run's read ----

/** The minimal store this reads: a complete-or-not listing and a bounded read, under one prefix (as run/lane-custom-hits.ts). */
export interface TickRecordsStore {
  readonly prefix: string;
  listKeys(dir: string, opts: { maxPages: number }): Promise<{ keys: readonly string[]; complete: boolean }>;
  getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null>;
}

export interface TickOverlayRead {
  /** Tick objects read. */
  readonly objects: number;
  /** In cycle order: a later object's answer for an identity wins. */
  readonly cycles: readonly TickRecords[];
  /** True when a listing or an object could not be read: the run lays nothing over its held state and says so. */
  readonly unread: boolean;
}

function hourDirs(fromMs: number, toMs: number): string[] {
  const out: string[] = [];
  const start = Math.floor(fromMs / 3_600_000) * 3_600_000;
  for (let t = start; t <= toMs; t += 3_600_000) {
    const d = new Date(t).toISOString();
    out.push(`${TICK_RECORDS_PREFIX}${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`);
  }
  return out;
}

const NONE: TickOverlayRead = { objects: 0, cycles: [], unread: false };
const UNREAD: TickOverlayRead = { objects: 0, cycles: [], unread: true };

export async function readTickRecords(store: TickRecordsStore, fromMs: number, toMs: number): Promise<TickOverlayRead> {
  if (!(fromMs <= toMs)) return NONE;
  const cycles: TickRecords[] = [];
  let incomplete = false;
  let objects = 0;
  try {
    for (const dir of hourDirs(fromMs, toMs)) {
      const listed = await scanReadPass("tick_overlay_list", () =>
        store.listKeys(`${store.prefix}/${dir}`, { maxPages: 5 }),
      );
      incomplete ||= !listed.complete;
      for (const key of [...listed.keys].sort()) {
        if (!key.endsWith(".json")) continue;
        objects += 1;
        if (objects > TICK_RECORDS_OBJECTS_MAX) return UNREAD;
        const bytes = await scanReadPass("tick_overlay_get", () => store.getBytes(key, TICK_RECORDS_MAX_BYTES));
        if (bytes === null) return UNREAD;
        const rec = parseTickRecords(Buffer.from(bytes).toString("utf8"));
        // The object names its own cycle: one under another cycle's key is not read as records.
        if (rec === null || !key.endsWith(`/${rec.cycle}.json`)) return UNREAD;
        cycles.push(rec);
      }
    }
  } catch {
    return UNREAD;
  }
  return { objects, cycles, unread: incomplete };
}

/**
 * The held snapshot with the ticks' records laid over it: a record replaces the held one of the same identity (or
 * joins), a `gone` identity leaves. Only what a tick observed after the held run finished counts: an older answer is
 * the held run's to have superseded. A bucket keeps the Region the held run read: the tick does not ask, and a bucket
 * never moves.
 */
export function overlayEvidence(
  base: readonly EvidenceRecord[],
  cycles: readonly TickRecords[],
  since: IsoDateTime,
): { evidence: EvidenceRecord[]; eids: Set<string>; records: number; gone: number } {
  const latest = new Map<string, EvidenceRecord | null>();
  let records = 0;
  let gone = 0;
  const cutoff = since === "" ? null : Date.parse(since);
  // Removals carry only the UTC cycle second. Round up so an earlier tick cannot erase a newer snapshot.
  const firstCycle = cutoff === null ? "" : cycleTime(Math.ceil(cutoff / 1000) * 1000);
  for (const c of cycles) {
    for (const r of c.records) {
      if (cutoff !== null && Date.parse(r.observed_at) < cutoff) continue;
      latest.set(r.eid, r);
      records += 1;
    }
    if (c.cycle < firstCycle) continue;
    for (const e of c.gone) {
      latest.set(e, null);
      gone += 1;
    }
  }
  if (latest.size === 0) return { evidence: [...base], eids: new Set(), records, gone };
  const evidence = base.filter((r) => !latest.has(r.eid));
  const located = new Map(
    base.flatMap((r) =>
      r.kind === "s3.bucket" && r.material.Location !== undefined ? [[r.eid, r.material.Location]] : [],
    ),
  );
  for (const r of latest.values()) {
    if (r === null) continue;
    const Location = r.material.Location === undefined ? located.get(r.eid) : undefined;
    if (Location === undefined) {
      evidence.push(r);
      continue;
    }
    const material = { ...r.material, Location };
    evidence.push({ ...r, material, ahash: ahashFor(material, r.fingerprints) });
  }
  return { evidence, eids: new Set(latest.keys()), records, gone };
}

// ---- the tick's normalisation ----

/** The describes whose single answer is the whole of the sweep's record for the resource: the closed list records. */
export const RECORDED_APIS: Readonly<
  Partial<Record<RefreshApi, { collector: CollectorId; api: ApiName; kind: EvidenceKind }>>
> = {
  "ec2:DescribeSecurityGroups": { collector: "ec2", api: "ec2:DescribeSecurityGroups", kind: "ec2.security_group" },
  "ec2:DescribeInstances": { collector: "ec2", api: "ec2:DescribeInstances", kind: "ec2.instance" },
  "rds:DescribeDBInstances": { collector: "rds", api: "rds:DescribeDBInstances", kind: "rds.instance" },
  "eks:DescribeCluster": { collector: "eks", api: "eks:DescribeCluster", kind: "eks.cluster" },
};

/** What a describer needs to turn an answer into a record: the normaliser's context for a page of this scope. */
export type TickNormaliser = (page: {
  account: string;
  region: string;
  api: ApiName;
  response_sha256: string;
  observed_at: IsoDateTime;
}) => NormaliseContext;

/** An SDK answer of a recorded describe as a `Described`. */
export function describedOf(
  t: RefreshTarget,
  answer: unknown,
  normalise: TickNormaliser,
  observed_at: IsoDateTime,
): Described {
  const spec = RECORDED_APIS[t.api];
  if (spec === undefined || typeof answer !== "object" || answer === null) return { outcome: "found" };
  const body = jsonReady(withoutMetadata(answer)) as JsonValue;
  const region = t.region === "global" ? "global" : t.region;
  const sha = pageDigest(body);
  const page: RawPage = {
    collector: spec.collector,
    source: {
      api: spec.api,
      account: t.account as never,
      region: region as never,
      page: 1,
      response_sha256: sha,
      request: {},
    },
    observed_at,
    items: 1,
    body,
  };
  const join = new ScopeJoin(spec.collector);
  const items = [...join.absorb(page), ...join.finish()].filter((i) => i.kind === spec.kind);
  const nctx = normalise({ account: t.account, region, api: spec.api, response_sha256: sha, observed_at });
  const made = items.flatMap((i) => {
    const r = normaliseEvidence(i.kind, i.raw, nctx);
    return r.ok ? [r.record] : [];
  });
  // The describe asked for one resource: an answer naming none of it says it is gone, and an answer that is not that
  // resource (or not one the boundary accepts) is not taken for it: the outcome stays `found`, with no record.
  if (items.length === 0) return { outcome: "gone", ...goneOf(t, spec.kind) };
  const only = made.length === 1 ? made[0] : undefined;
  if (only === undefined) return { outcome: "found" };
  const expected = goneOf(t, spec.kind).gone_eid;
  if (expected !== undefined && only.eid !== expected) return { outcome: "found" };
  return { outcome: "found", record: only };
}

/** The identity a removed resource had, where the target's own id is the kind's stable id. */
function goneOf(t: RefreshTarget, kind: EvidenceKind): { gone_eid?: Eid } {
  if (kind !== "ec2.security_group" && kind !== "ec2.instance") return {};
  const stable = kindSpec(kind)?.stableId(kind === "ec2.instance" ? { InstanceId: t.id } : { GroupId: t.id });
  return typeof stable === "string" ? { gone_eid: eidFor(kind, t.account, t.region, stable) } : {};
}

// ---- the composed records: several reads of one resource made into the item the sweep's join makes ----

type Obj = Record<string, JsonValue>;

/**
 * The describes whose record is composed from several reads of the one resource. `change`: thinner than the sweep's
 * record of the same identity (rules/change-records.ts), so only the rules that judge it file on it. `home`: the kind
 * lives in the home region, as the s3 collector places it, whatever region the write landed in.
 */
export const COMPOSED_APIS: Readonly<
  Partial<
    Record<
      RefreshApi,
      { collector: CollectorId; api: ApiName; kind: EvidenceKind; region: "global" | "home"; change: boolean }
    >
  >
> = {
  "iam:GetRole": { collector: "iam", api: "iam:GetRole", kind: "iam.role", region: "global", change: true },
  "iam:GetUser": { collector: "iam", api: "iam:GetUser", kind: "iam.user", region: "global", change: true },
  "iam:GetInstanceProfile": {
    collector: "iam",
    api: "iam:GetInstanceProfile",
    kind: "iam.instance_profile",
    region: "global",
    change: false,
  },
  "s3:GetBucketPolicy": { collector: "s3", api: "s3:GetBucketPolicy", kind: "s3.bucket", region: "home", change: true },
  "s3:GetAccountPublicAccessBlock": {
    collector: "s3",
    api: "s3control:GetPublicAccessBlock",
    kind: "s3.account_pab",
    region: "home",
    change: false,
  },
};

/** One bucket read: the answer's body, null for the absence the API answers (no block, no policy), undefined unread. */
export type BucketRead<T> = T | null | undefined;

/** What the tick's reads answered, per composed kind, as the SDK returned it. */
export type ComposedAnswer =
  | { kind: "iam.role"; role: unknown; attached: readonly unknown[]; inline: readonly string[] }
  | {
      kind: "iam.user";
      user: unknown;
      attached: readonly unknown[];
      inline: readonly string[];
      groups: readonly string[];
      mfa: readonly unknown[];
      /** GetLoginProfile's answer; null when the user has no console password. */
      login: unknown;
    }
  | { kind: "iam.instance_profile"; profile: unknown }
  | {
      kind: "s3.bucket";
      bucket: string;
      pab: BucketRead<unknown>;
      policy_status: BucketRead<unknown>;
      policy: BucketRead<string>;
      ownership: BucketRead<unknown>;
      acl: BucketRead<unknown>;
    }
  | { kind: "s3.account_pab"; pab: BucketRead<unknown> };

function plain(v: unknown): Obj {
  const out = jsonReady(withoutMetadata(v ?? {})) as JsonValue;
  return typeof out === "object" && out !== null && !Array.isArray(out) ? out : {};
}

const sortedNames = (names: readonly string[]): string[] => [...new Set(names)].sort();

// A page of one bucket detail read, in the body shape the s3 collector emits (collectors/aws/s3.ts).
function s3Page(api: ApiName, account: string, observed_at: IsoDateTime, body: Obj): RawPage {
  return {
    collector: "s3",
    source: {
      api,
      account: account as never,
      region: "global",
      page: 1,
      response_sha256: pageDigest(body),
      request: {},
    },
    observed_at,
    items: 1,
    body,
  };
}

function bucketPages(
  a: Extract<ComposedAnswer, { kind: "s3.bucket" }>,
  account: string,
  observed_at: IsoDateTime,
): RawPage[] {
  const at = (api: ApiName, body: Obj): RawPage => s3Page(api, account, observed_at, body);
  const bucket = a.bucket;
  const pages: RawPage[] = [];
  const read = <T>(api: ApiName, r: BucketRead<T>, present: (v: T) => Obj, absent: Obj): void => {
    if (r === undefined) return;
    pages.push(
      at(
        api,
        r === null ? { ...absent, Bucket: bucket, Exists: false } : { ...present(r), Bucket: bucket, Exists: true },
      ),
    );
  };
  read("s3:GetPublicAccessBlock", a.pab, plain, { PublicAccessBlockConfiguration: null });
  read("s3:GetBucketPolicyStatus", a.policy_status, plain, { PolicyStatus: null });
  read("s3:GetBucketPolicy", a.policy, (p) => ({ Policy: p }), { Policy: null });
  read("s3:GetBucketOwnershipControls", a.ownership, plain, { OwnershipControls: null });
  if (a.acl !== undefined && a.acl !== null) pages.push(at("s3:GetBucketAcl", { ...plain(a.acl), Bucket: bucket }));
  return pages;
}

/** The item the sweep's join would make of this resource from these reads; null when the reads name none. */
export function composedItem(a: ComposedAnswer, account: string, observed_at: IsoDateTime): Obj | null {
  switch (a.kind) {
    case "iam.role":
      return {
        ...plain(a.role),
        AttachedManagedPolicies: canonicalOrder(a.attached.map(plain)),
        RolePolicyList: sortedNames(a.inline).map((n) => ({ PolicyName: n })),
      };
    case "iam.user": {
      const mfa = a.mfa.map(plain).map((d) => {
        const entry: Obj = {};
        if (d.SerialNumber !== undefined) entry.SerialNumber = d.SerialNumber;
        if (d.EnableDate !== undefined) entry.EnableDate = d.EnableDate;
        return entry;
      });
      const item: Obj = {
        ...plain(a.user),
        AttachedManagedPolicies: canonicalOrder(a.attached.map(plain)),
        UserPolicyList: sortedNames(a.inline).map((n) => ({ PolicyName: n })),
        GroupList: sortedNames(a.groups),
        MFADevices: canonicalOrder(mfa),
      };
      if (a.login !== null && a.login !== undefined) {
        const l = plain(a.login);
        const login: Obj = {};
        if (l.CreateDate !== undefined) login.CreateDate = l.CreateDate;
        if (l.PasswordResetRequired !== undefined) login.PasswordResetRequired = l.PasswordResetRequired;
        item.LoginProfile = login;
      }
      return item;
    }
    case "iam.instance_profile": {
      const p = plain(a.profile);
      return { ...p, Roles: canonicalOrder(Array.isArray(p.Roles) ? p.Roles : []) };
    }
    case "s3.bucket": {
      const join = new S3Join();
      for (const page of bucketPages(a, account, observed_at)) join.absorb(page);
      return join.finish().find((i) => i.kind === "s3.bucket")?.raw ?? null;
    }
    case "s3.account_pab": {
      if (a.pab === undefined) return null;
      const body: Obj =
        a.pab === null ? { PublicAccessBlockConfiguration: null, Exists: false } : { ...plain(a.pab), Exists: true };
      const page = s3Page("s3control:GetPublicAccessBlock", account, observed_at, { ...body, AccountId: account });
      return new S3Join().absorb(page)[0]?.raw ?? null;
    }
  }
}

/** A composed answer as a `Described`: the record the sweep's boundary makes of the item, marked when it is thinner. */
export function composedOf(
  t: RefreshTarget,
  answer: ComposedAnswer,
  normalise: TickNormaliser,
  observed_at: IsoDateTime,
  home_region: string,
): Described {
  const spec = COMPOSED_APIS[t.api];
  if (spec === undefined || answer.kind !== spec.kind) return { outcome: "found" };
  const raw = composedItem(answer, t.account, observed_at);
  if (raw === null) return { outcome: "found" };
  const region = spec.region === "global" ? "global" : home_region;
  const sha = pageDigest(raw);
  const base = normalise({ account: t.account, region, api: spec.api, response_sha256: sha, observed_at });
  const nctx: NormaliseContext = spec.change
    ? { ...base, source: { ...base.source, request: { ...(base.source.request ?? {}), [CHANGE_RECORD_MARK]: true } } }
    : base;
  const made = normaliseEvidence(spec.kind, raw, nctx);
  // An answer the boundary refuses is no record anybody could judge: counted as a failed read, never as recorded.
  return made.ok ? { outcome: "found", record: made.record } : { outcome: "failed" };
}
