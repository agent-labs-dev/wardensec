import { z } from "zod";
import type {
  AccountId,
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Sev,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, IsoDateTime, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, citeEvent, lastCallAt, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks, HELD_MAX_AGE_HOURS } from "../checks.js";
import { runInventory, trailViewOfRecord } from "../clauses/trail-view.js";
import { isMint, mintRelation } from "../clauses/V-004.js";
import { restricted } from "../conditions.js";
import { citationProvenance, isVerifiedTrue, type VerifiedFact, verified, verifiedValue } from "../facts/index.js";
import { adminManagedActions, listOf } from "../iam/privilege.js";
import { broadResources, coversService, touchesService } from "../shared/glob.js";
import { type CheckDecl, type Rule, type RuleCtx, type RuleNeed, stateSnapshot } from "../types.js";

// V-004 Access-key anomalies (aws ID-01, ID-05, ID-24; T1098.001; CIS 1.12/1.13).
const RULE_ID = "V-004";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = [
  "aws ID-01",
  "aws ID-05",
  "aws ID-24",
  "attck T1098.001",
  "CIS 1.12",
  "CIS 1.13",
];

// thresholds.
export const BURST_KEYS = 3;
export const BURST_USERS = 2;
export const BURST_WINDOW_S = 60;
const AGED_DAYS = 180;
const IDLE_DAYS = 30;
export const GRACE_DAYS = 7;
export const MULTI_ACTIVE_KEYS = 2;
// CIS 1.14 / CIS 1.12 annotations (per I2: numbers only, never a non-use claim).
const ROTATE_DAYS = 90;
const UNUSED_DAYS = 45;
const MAX_USE_CITATIONS = 25;
const DAY_MS = 24 * 3600 * 1000;

// What AWS attaches to a user whose access key it found in public. AWS-managed ARNs stay literal in material
// (normalise/kinds.ts ARN spec), and the name has carried several versions.
const QUARANTINE = /^arn:aws[a-z-]*:iam::aws:policy\/AWSCompromisedKeyQuarantine(V\d+)?$/;
const CUTOVER_GRACE_MS = 30 * 60_000;

const AccessKeyMaterial = z.looseObject({
  AccessKeyId_h: KeyedHashSchema,
  Status: z.enum(["Active", "Inactive"]),
  CreateDate: IsoDateTime.optional(),
  UserId_h: KeyedHashSchema.optional(),
});
const AccessKeyVolatile = z.looseObject({
  AccessKeyLastUsed: z.looseObject({ LastUsedDate: IsoDateTime.optional() }).optional(),
});
const Statement = z.looseObject({
  Effect: z.string().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Resource: z.array(z.string()).optional(),
  NotResource: z.array(z.string()).optional(),
  Condition: z.unknown().optional(),
});
const UserMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  // A list or an entry nobody read is stored as null. The user is still one of the account's.
  AttachedManagedPolicies: listOf(z.looseObject({ PolicyArn: z.string().optional() }).catch({})),
  UserPolicyList: listOf(
    z.looseObject({ PolicyDocument: z.looseObject({ Statement: z.array(Statement).optional() }).optional() }).catch({}),
  ),
});

export const TITLES = {
  burst: "Three or more access keys minted across two or more users within 60 s",
  burst_unresolved: "Three or more access keys minted within 60 s; target users not fully resolvable",
  cross_user: "Access key minted on another user",
  dormant_user: "New access key on a user whose existing key is aged (180 d) or idle (30 d)",
  post_revocation: "Access key used after its own deactivation or deletion",
  rotation: "Rotation-shaped second Active access key; old key must go Inactive within 7 d",
  multi_active: "More than one Active access key on a user",
  rotation_overdue: "Old access key still Active 7 d after a new key was minted",
  old_key_used: "Old access key used after a new key was minted",
  quarantined: "AWS reported an exposed access key on this user and a key is still Active",
  post_revocation_unobserved: "Read-only use after an access-key revocation unobserved (lookup source)",
} as const;

// Admin is read off the user's own documents here; what a group grants is V-010's to weigh (iam.group), so admin
// inherited through a group stays unobserved on these findings rather than read as absent.
const ADMIN_GROUP_NOTE = "admin via group membership unobserved (this rule reads the user record only)";
// Under cloudtrail.source lookup only the named families and the write sample are read: a revoked key's read-only
// probes never reach the window, so post-revocation use is decided on writes alone.
const LOOKUP_NOTE = "read-only use after revocation not read (cloudtrail-events lookup source)";
const MAX_REVOCATION_CITATIONS = 25;
const KEY_FIELDS: FieldPath[] = ["material.Status", "material.CreateDate", "material.UserId_h"];

type Code = "burst" | "mint" | "post_revocation" | "post_revocation_unobserved" | "multi_active" | "quarantined";
type Phase = "rotation" | "overdue" | "used" | "standing";
type MintedBy = "self" | "deployer" | "other" | "unknown";

interface KeyView {
  record: EvidenceRecord;
  key_h: KeyedHash;
  status: "Active" | "Inactive";
  created: number | null;
  user_h: KeyedHash | null;
  last_used: number | null;
}

interface UserView {
  record: EvidenceRecord;
  user_h: KeyedHash;
  arn_h: KeyedHash | null;
  admin_direct: boolean;
  quarantined: boolean;
}

interface AccountIndex {
  keys: Map<KeyedHash, KeyView>;
  users: Map<KeyedHash, UserView>;
  byUser: Map<KeyedHash, KeyView[]>;
}

interface Mint {
  event: EventRecord | null;
  key: KeyView | null;
  user: UserView | null;
  minted_by: MintedBy;
  time: number;
}

const byHash = (a: { key_h: KeyedHash }, b: { key_h: KeyedHash }): number => (a.key_h < b.key_h ? -1 : 1);

function ms(iso: string | undefined): number | null {
  if (iso === undefined) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t;
}

function daysBetween(from: number, to: number): number {
  return Math.max(0, Math.floor((to - from) / DAY_MS));
}

// Admin decided from the user's own documents only (AWS-managed literal ARNs, `*`/`iam:*` on `*` without a restricting
// condition — rules/conditions.ts); V-010 owns the full computation, group-inherited admin is declared unobserved on
// every finding that reads this.
function adminDirect(m: z.infer<typeof UserMaterial>): boolean {
  if (m.AttachedManagedPolicies?.some((p) => adminManagedActions(p.PolicyArn) !== undefined)) return true;
  for (const inline of m.UserPolicyList ?? []) {
    for (const st of inline.PolicyDocument?.Statement ?? []) {
      if (st.Effect !== "Allow" || restricted(st.Condition)) continue;
      if (!broadResources(st)) continue;
      if (st.Action?.some((a) => coversService(a, "iam"))) return true;
      if (st.NotAction?.length && !st.NotAction.some((a) => touchesService(a, "iam"))) return true;
    }
  }
  return false;
}

function indexAccounts(ctx: RuleCtx): Map<AccountId, AccountIndex> {
  const out = new Map<AccountId, AccountIndex>();
  const at = (account: AccountId): AccountIndex => {
    const have = out.get(account);
    if (have !== undefined) return have;
    const idx: AccountIndex = { keys: new Map(), users: new Map(), byUser: new Map() };
    out.set(account, idx);
    return idx;
  };
  // An hourly run indexes the newest full run's keys and users: its findings carry state_age_hours.
  const state = stateSnapshot(ctx);
  for (const record of state.byKind("iam.user")) {
    const m = UserMaterial.safeParse(record.material);
    if (!m.success) continue;
    at(record.source.account).users.set(record.resource.stable_id_h, {
      record,
      user_h: record.resource.stable_id_h,
      arn_h: m.data.Arn_h ?? null,
      admin_direct: adminDirect(m.data),
      quarantined: m.data.AttachedManagedPolicies?.some((p) => QUARANTINE.test(p.PolicyArn ?? "")) === true,
    });
  }
  for (const record of state.byKind("iam.access_key")) {
    const m = AccessKeyMaterial.safeParse(record.material);
    if (!m.success) continue;
    const v = AccessKeyVolatile.safeParse(record.volatile);
    const key: KeyView = {
      record,
      key_h: m.data.AccessKeyId_h,
      status: m.data.Status,
      created: ms(m.data.CreateDate),
      user_h: m.data.UserId_h ?? null,
      last_used: v.success ? ms(v.data.AccessKeyLastUsed?.LastUsedDate) : null,
    };
    const idx = at(record.source.account);
    idx.keys.set(key.key_h, key);
    if (key.user_h !== null) {
      const list = idx.byUser.get(key.user_h);
      if (list === undefined) idx.byUser.set(key.user_h, [key]);
      else list.push(key);
    }
  }
  for (const idx of out.values()) for (const list of idx.byUser.values()) list.sort(byHash);
  return out;
}

const PRINCIPAL_TYPE: Readonly<Record<EventRecord["principal"]["type"], string>> = {
  IAMUser: "AWS::IAM::User",
  AssumedRole: "AWS::STS::AssumedRole",
  Root: "AWS::IAM::Root",
  AWSService: "AWS::Service",
  FederatedUser: "AWS::STS::FederatedUser",
  WebIdentityUser: "AWS::STS::WebIdentityUser",
  Unknown: "AWS::IAM::Principal",
};

// The finding's subject: the caller's display handle, exactly as resourceOf names an evidence record.
function principalResource(e: EventRecord): FindingResource {
  return { handle: e.principal.handle, type: PRINCIPAL_TYPE[e.principal.type], asset_class: "identity" };
}

function uniqueResources(list: readonly FindingResource[]): FindingResource[] {
  const seen = new Set<string>();
  return list.filter((r) => {
    if (seen.has(r.handle)) return false;
    seen.add(r.handle);
    return true;
  });
}

function byTime(a: EventRecord, b: EventRecord): number {
  const t = Date.parse(a.time) - Date.parse(b.time);
  return t !== 0 ? t : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function keyHashOf(e: EventRecord): KeyedHash | null {
  const h = e.request.accessKeyId;
  return typeof h === "string" && KeyedHashSchema.safeParse(h).success ? h : null;
}

// A mint resolved through the access_key_h join; `minted_by` is self when the caller's ARN hash is the owner's,
// deployer for an IaC-shaped session (I7, normalise.isDeployer), other for any other resolved owner.
function resolveMint(ctx: RuleCtx, e: EventRecord, idx: AccountIndex): Mint {
  const key = e.response_ref === undefined ? null : (idx.keys.get(e.response_ref.access_key_h) ?? null);
  const user = key !== null && key.user_h !== null ? (idx.users.get(key.user_h) ?? null) : null;
  // Self or another's is the order clause's (src/rules/clauses/V-004.ts), with the iam snapshot as its inventory.
  const relation = mintRelation(
    trailViewOfRecord(e),
    runInventory([], () => (user === null ? null : { arn: user.arn_h })),
  );
  const minted_by: MintedBy =
    relation === "self"
      ? "self"
      : relation === "other"
        ? isVerifiedTrue(ctx.facts.ownership.callerIsDeployer(e))
          ? "deployer"
          : "other"
        : "unknown";
  return { event: e, key, user, minted_by, time: Date.parse(e.time) };
}

interface OtherKeys {
  count: number;
  max_age_days: number;
  max_idle_days: number;
  aged: boolean;
  idle: boolean;
  records: EvidenceRecord[];
}

// The owner's other keys (any Status): aged = created >= 180 d ago; idle = last used >= 30 d ago, or never used and
// created >= 30 d ago.
// `rotation`: the owner or its deployer minted the key, so a key it rotated out is no sign of a dormant owner.
function otherKeysOf(idx: AccountIndex, key: KeyView, now: number, rotation = false): OtherKeys {
  const out: OtherKeys = { count: 0, max_age_days: 0, max_idle_days: 0, aged: false, idle: false, records: [] };
  if (key.user_h === null) return out;
  for (const other of idx.byUser.get(key.user_h) ?? []) {
    if (other.key_h === key.key_h || (rotation && rotatedOut(other, key))) continue;
    out.count += 1;
    out.records.push(other.record);
    if (other.created === null) continue;
    const age = daysBetween(other.created, now);
    const idle = daysBetween(other.last_used ?? other.created, now);
    out.max_age_days = Math.max(out.max_age_days, age);
    out.max_idle_days = Math.max(out.max_idle_days, idle);
    if (age >= AGED_DAYS) out.aged = true;
    if (idle >= IDLE_DAYS) out.idle = true;
  }
  return out;
}

// A completed rotation: the old key was in use until the new one existed and is now Inactive. Its owner is not dormant.
function rotatedOut(other: KeyView, key: KeyView): boolean {
  return (
    other.status === "Inactive" &&
    other.last_used !== null &&
    key.created !== null &&
    other.last_used >= key.created - GRACE_DAYS * DAY_MS
  );
}

function activeCount(idx: AccountIndex, key: KeyView | null): number {
  if (key === null || key.user_h === null) return 0;
  return (idx.byUser.get(key.user_h) ?? []).filter((k) => k.status === "Active").length;
}

// Rotation-shaped: a non-admin owner minted the key himself or his IaC deployer did, beside an existing Active key.
// Only this shape may take the deployer −1 (I7, policy/allowlists.deployerModifierAllowed).
function rotationShaped(mint: Mint, idx: AccountIndex): boolean {
  if (mint.user === null || mint.key === null) return false;
  if (mint.minted_by !== "self" && mint.minted_by !== "deployer") return false;
  return !mint.user.admin_direct && activeCount(idx, mint.key) >= MULTI_ACTIVE_KEYS;
}

interface Spec {
  code: Code;
  conditionKeys: string[];
  mode: Finding["mode"];
  title: string;
  account: AccountId;
  resources: FindingResource[];
  evidence: EvidenceCitation[];
  facts: Facts;
  floor: Sev;
  attck: string[];
  sources: SourceRef[];
  external_principal?: VerifiedFact<boolean>;
  coverage_note?: string;
}

function build(rule: Rule, ctx: RuleCtx, spec: Spec): Finding {
  const prov = citationProvenance(ctx, spec.evidence, RULE_ID);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.floor,
    ceiling: "critical",
    band: rule.band,
    ...(spec.external_principal === undefined ? {} : { externalPrincipal: spec.external_principal }),
    basis: [verified("use", `access_key:${spec.code}`, spec.facts.rotation_shaped === true, prov)],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: spec.mode,
    title: spec.title,
    account: spec.account,
    region: "global",
    resources: uniqueResources(spec.resources),
    evidence: spec.evidence,
    facts: { ...spec.facts, code: spec.code },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: spec.attck, sources: spec.sources },
    exposure: graded.exposure,
    ...(spec.coverage_note !== undefined ? { coverage_note: spec.coverage_note } : {}),
  });
}

const MINT_FIELDS: FieldPath[] = ["event_name", "response_ref.access_key_h"];

// ---- burst (aws ID-05; T1098.001): >=3 CreateAccessKey across >=2 users in <=60 s by one principal ----

interface Chain {
  mints: Mint[];
  users: Set<KeyedHash>;
  unresolved: number;
}

// Successful mints by one principal chained by gap <= 60 s; a chain qualifies when some three consecutive mints fit in
// 60 s. Target users are counted only through the join; an unresolved target (key not listed) is counted as a
// key, never as a user.
function chainsOf(mints: readonly Mint[]): Chain[] {
  const out: Chain[] = [];
  let cur: Mint[] = [];
  const flush = (): void => {
    const fits = cur.some((m, i) => {
      const third = cur[i + BURST_KEYS - 1];
      return third !== undefined && third.time - m.time <= BURST_WINDOW_S * 1000;
    });
    if (cur.length >= BURST_KEYS && fits) {
      const users = new Set<KeyedHash>();
      let unresolved = 0;
      for (const m of cur) {
        if (m.user !== null) users.add(m.user.user_h);
        else unresolved += 1;
      }
      out.push({ mints: cur, users, unresolved });
    }
    cur = [];
  };
  for (const m of mints) {
    const prev = cur[cur.length - 1];
    if (prev !== undefined && m.time - prev.time > BURST_WINDOW_S * 1000) flush();
    cur.push(m);
  }
  flush();
  return out;
}

function burstFindings(rule: Rule, ctx: RuleCtx, account: AccountId, idx: AccountIndex, mints: readonly Mint[]) {
  const out: Finding[] = [];
  const consumed = new Set<EventRecord>();
  const now = Date.parse(ctx.clock.now);
  const byPrincipal = new Map<KeyedHash, Mint[]>();
  for (const m of mints) {
    if (m.event === null) continue;
    const list = byPrincipal.get(m.event.principal.arn_h);
    if (list === undefined) byPrincipal.set(m.event.principal.arn_h, [m]);
    else list.push(m);
  }
  for (const [principal_h, list] of [...byPrincipal.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    for (const chain of chainsOf(list)) {
      const resolved = chain.users.size >= BURST_USERS;
      if (!resolved && (chain.unresolved === 0 || chain.users.size + chain.unresolved < BURST_USERS)) continue;
      const events = chain.mints.flatMap((m) => (m.event === null ? [] : [m.event]));
      for (const e of events) consumed.add(e);
      const first = events[0] as EventRecord;
      const last = events[events.length - 1] as EventRecord;
      const keyRecords = chain.mints.flatMap((m) => (m.key === null ? [] : [m.key.record]));
      const users = chain.mints.flatMap((m) => (m.user === null ? [] : [m.user.record]));
      const facts: Facts = {
        principal_h,
        principal_type: first.principal.type,
        ...lastCallOf(events),
        keys_created: chain.mints.length,
        users: chain.users.size,
        keys_unresolved: chain.unresolved,
        window_seconds: Math.round((Date.parse(last.time) - Date.parse(first.time)) / 1000),
        cross_user_mints: chain.mints.filter((m) => m.minted_by === "other" || m.minted_by === "deployer").length,
        dormant_targets: chain.mints.filter((m) => {
          if (m.key === null) return false;
          const o = otherKeysOf(idx, m.key, now);
          return o.aged || o.idle;
        }).length,
        deployer: events.every((e) => isVerifiedTrue(ctx.facts.ownership.callerIsDeployer(e))),
        rotation_shaped: false,
        freshness_sensitive: true,
      };
      out.push(
        build(rule, ctx, {
          code: "burst",
          conditionKeys: ["burst", `p:${principal_h}`, ...events.map((e) => `t:${e.tid}`)],
          mode: "log",
          title: resolved ? TITLES.burst : TITLES.burst_unresolved,
          account,
          resources: [principalResource(first), ...users.map(resourceOf)],
          evidence: [
            ...events.map((e) => citeEvent(e, MINT_FIELDS)),
            ...[...new Set(keyRecords)].map((r) => cite(r, ["material.UserId_h"])),
          ],
          facts,
          floor: "high",
          attck: ["T1098.001"],
          sources: ["aws ID-05", "attck T1098.001"],
          external_principal: ctx.facts.ownership.callerOutsideOrg(first),
        }),
      );
    }
  }
  return { findings: out, consumed };
}

// ---- mint (aws ID-05 cross-user; aws ID-01 aged/idle owner): one finding per anomalous new key ----

function mintFindings(rule: Rule, ctx: RuleCtx, account: AccountId, idx: AccountIndex, mints: readonly Mint[]) {
  const out: Finding[] = [];
  const now = Date.parse(ctx.clock.now);
  for (const m of mints) {
    if (m.key === null || m.user === null) continue;
    const e = m.event;
    const cross_user = e !== null && m.minted_by !== "self";
    const rotation = m.minted_by === "self" || m.minted_by === "deployer";
    const other = otherKeysOf(idx, m.key, now, rotation);
    const dormant = other.aged || other.idle;
    if (!cross_user && !dormant) continue;
    const rotation_shaped = rotationShaped(m, idx);
    const facts: Facts = {
      key_h: m.key.key_h,
      ...(e === null
        ? m.key.created === null
          ? {}
          : { last_call_at: new Date(m.key.created).toISOString() }
        : { principal_h: e.principal.arn_h, principal_type: e.principal.type, ...lastCallOf([e]) }),
      via: e === null ? "diff" : "event",
      minted_by: m.minted_by,
      cross_user,
      dormant_target: dormant,
      target_aged: other.aged,
      target_idle: other.idle,
      other_keys: other.count,
      other_key_max_age_days: other.max_age_days,
      other_key_max_idle_days: other.max_idle_days,
      target_keys_active: activeCount(idx, m.key),
      target_admin_direct: m.user.admin_direct,
      admin_via_group: "unobserved",
      rotation_shaped,
      freshness_sensitive: true,
    };
    out.push(
      build(rule, ctx, {
        code: "mint",
        conditionKeys: ["mint", `k:${m.key.key_h}`, ...(e === null ? [] : [`p:${e.principal.arn_h}`])],
        mode: e === null ? "diff" : "log",
        title: cross_user ? TITLES.cross_user : TITLES.dormant_user,
        account,
        resources: [...(e === null ? [] : [principalResource(e)]), resourceOf(m.user.record), resourceOf(m.key.record)],
        evidence: [
          ...(e === null ? [] : [citeEvent(e, MINT_FIELDS)]),
          cite(m.key.record, ["material.UserId_h", "material.CreateDate"]),
          cite(m.user.record, ["material.Arn_h"]),
          ...other.records.map((r) => cite(r, ["material.CreateDate"])),
        ],
        facts,
        floor: "high",
        attck: ["T1098.001"],
        sources: cross_user ? ["aws ID-05", "attck T1098.001"] : ["aws ID-01", "aws ID-05", "attck T1098.001"],
        ...(e === null ? {} : { external_principal: ctx.facts.ownership.callerOutsideOrg(e) }),
        coverage_note: ADMIN_GROUP_NOTE,
      }),
    );
  }
  return out;
}

// ---- post-revocation use (aws ID-24; T1078.004): the key's own DeleteAccessKey / UpdateAccessKey(Inactive) ----

function postRevocationFindings(
  rule: Rule,
  ctx: RuleCtx,
  account: AccountId,
  idx: AccountIndex,
  events: EventRecord[],
) {
  const out: Finding[] = [];
  const revocations = new Map<KeyedHash, { event: EventRecord; kind: "delete" | "inactive" }[]>();
  const reactivations = new Map<KeyedHash, number[]>();
  for (const e of events) {
    if (e.event_source !== "iam.amazonaws.com" || e.error_code !== undefined) continue;
    const k = keyHashOf(e);
    if (k === null) continue;
    if (e.event_name === "DeleteAccessKey" || (e.event_name === "UpdateAccessKey" && e.request.status === "Inactive")) {
      const entry = {
        event: e,
        kind: e.event_name === "DeleteAccessKey" ? ("delete" as const) : ("inactive" as const),
      };
      const list = revocations.get(k);
      if (list === undefined) revocations.set(k, [entry]);
      else list.push(entry);
    } else if (e.event_name === "UpdateAccessKey" && e.request.status === "Active") {
      const list = reactivations.get(k);
      if (list === undefined) reactivations.set(k, [Date.parse(e.time)]);
      else list.push(Date.parse(e.time));
    }
  }
  for (const [key_h, revs] of [...revocations.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const first = revs[0] as (typeof revs)[number];
    const revokedAt = Date.parse(first.event.time);
    const reenabled = reactivations.get(key_h) ?? [];
    // A use counts when no re-activation sits between the revocation and the use.
    const uses = events.filter((e) => {
      if (e.principal.access_key_h !== key_h) return false;
      const t = Date.parse(e.time);
      return t > revokedAt && !reenabled.some((r) => r > revokedAt && r <= t);
    });
    if (uses.length === 0) continue;
    const byPrincipal = new Map<KeyedHash, EventRecord[]>();
    for (const u of uses) {
      const list = byPrincipal.get(u.principal.arn_h);
      if (list === undefined) byPrincipal.set(u.principal.arn_h, [u]);
      else list.push(u);
    }
    for (const [principal_h, list] of [...byPrincipal.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      const successes = list.filter((u) => u.error_code === undefined).length;
      const head = list[0] as EventRecord;
      const key = idx.keys.get(key_h);
      const facts: Facts = {
        key_h,
        principal_h,
        principal_type: head.principal.type,
        revocation: first.kind,
        revocations: revs.length,
        uses: list.length,
        successes,
        denied: list.length - successes,
        first_use_after_seconds: Math.round((Date.parse(head.time) - revokedAt) / 1000),
        key_status: key === undefined ? "gone" : key.status,
        rotation_shaped: false,
        freshness_sensitive: true,
        ...lastCallOf([...revs.map((r) => r.event), ...list]),
      };
      out.push(
        build(rule, ctx, {
          code: "post_revocation",
          conditionKeys: ["post_revocation", `p:${principal_h}`, `k:${key_h}`],
          mode: "log",
          title: TITLES.post_revocation,
          account,
          resources: [principalResource(head), ...(key === undefined ? [] : [resourceOf(key.record)])],
          evidence: [
            ...revs.map((r) => citeEvent(r.event, ["event_name", "request.accessKeyId", "request.status"])),
            ...list.slice(0, MAX_USE_CITATIONS).map((u) => citeEvent(u, ["event_name", "principal.access_key_h"])),
          ],
          facts,
          // Activity by a revoked credential is CRITICAL; denied attempts alone start HIGH.
          floor: successes > 0 ? "critical" : "high",
          attck: ["T1078.004"],
          sources: ["aws ID-24"],
          external_principal: ctx.facts.ownership.callerOutsideOrg(head),
        }),
      );
    }
  }
  return out;
}

// The clause above reads every event the window carries; under a lookup source that is the named families and the write
// sample, never a revoked key's read-only calls.
function postRevocationUnobserved(
  rule: Rule,
  ctx: RuleCtx,
  account: AccountId,
  idx: AccountIndex,
  events: EventRecord[],
) {
  const source = verifiedValue(ctx.facts.environment.cloudtrailSource(account), undefined);
  if (source === "cwlogs") return [];
  const revocations = events.filter(
    (e) =>
      e.event_source === "iam.amazonaws.com" &&
      e.error_code === undefined &&
      keyHashOf(e) !== null &&
      (e.event_name === "DeleteAccessKey" || (e.event_name === "UpdateAccessKey" && e.request.status === "Inactive")),
  );
  if (revocations.length === 0) return [];
  const keys = [...new Set(revocations.map((e) => keyHashOf(e)))].flatMap((k) => {
    const key = k === null ? undefined : idx.keys.get(k);
    return key === undefined ? [] : [key.record];
  });
  const f = build(rule, ctx, {
    code: "post_revocation_unobserved",
    conditionKeys: ["post_revocation_unobserved", `acct:${account}`],
    mode: "log",
    title: TITLES.post_revocation_unobserved,
    account,
    resources: keys.map(resourceOf),
    evidence: revocations
      .slice(0, MAX_REVOCATION_CITATIONS)
      .map((e) => citeEvent(e, ["event_name", "request.accessKeyId", "request.status"])),
    facts: {
      revocations: revocations.length,
      revoked_keys_listed: keys.length,
      ...lastCallOf(revocations),
      source: source ?? "unknown",
      rotation_shaped: false,
    },
    floor: "high",
    attck: ["T1078.004"],
    sources: ["aws ID-24"],
    coverage_note: LOOKUP_NOTE,
  });
  return [{ ...f, state: "UNOBSERVED" as const }];
}

// ---- >1 Active key (aws ID-01, ID-24; CIS 1.13; CIS 1.12 annotation): one standing finding per user ----

const MINT_AUTHORS: ReadonlySet<string> = new Set<MintedBy>(["self", "deployer", "other"]);

// Who made a user's newest key, from the board row whose newest key it was. A row cites its user, then every Active key
// newest first, and names the author of that first key alone: a key cited further down has no author here.
const NEWEST_KEY_CITATION = 1;
function carriedMint(ctx: RuleCtx, account: AccountId, user_h: KeyedHash, newest: KeyView): MintedBy | undefined {
  return ctx.history.baseline.find(
    (f) =>
      f.rule_id === RULE_ID &&
      f.account === account &&
      f.state !== "RESOLVED" &&
      f.facts.code === "multi_active" &&
      f.facts.user_h === user_h &&
      MINT_AUTHORS.has(String(f.facts.minted_by)) &&
      f.evidence[NEWEST_KEY_CITATION]?.ref === newest.record.eid,
  )?.facts.minted_by as MintedBy | undefined;
}

function multiActiveFindings(rule: Rule, ctx: RuleCtx, account: AccountId, idx: AccountIndex, mints: readonly Mint[]) {
  const out: Finding[] = [];
  const now = Date.parse(ctx.clock.now);
  const mintByKey = new Map<KeyedHash, Mint>();
  for (const m of mints) if (m.key !== null && m.event !== null) mintByKey.set(m.key.key_h, m);
  for (const [user_h, keys] of [...idx.byUser.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const user = idx.users.get(user_h);
    const active = keys.filter((k) => k.status === "Active");
    if (user === undefined || active.length < MULTI_ACTIVE_KEYS) continue;
    const ordered = [...active].sort((a, b) => (b.created ?? -1) - (a.created ?? -1) || byHash(a, b));
    // One key without a CreateDate leaves the order unknown: no key is then the newest, none is old, and the user's keys
    // are a standing condition, never a rotation that ran late.
    const newest = active.every((k) => k.created !== null) ? ordered[0] : undefined;
    const old = newest === undefined ? [] : ordered.slice(1);
    const created = newest?.created ?? null;
    const newestAge = created === null ? null : daysBetween(created, now);
    const mint = newest === undefined ? undefined : mintByKey.get(newest.key_h);
    // The mint leaves the event window after a day. The board row that saw it still names who made it.
    const carried = newest === undefined || mint !== undefined ? undefined : carriedMint(ctx, account, user_h, newest);
    const minted_by: MintedBy = mint?.minted_by ?? carried ?? "unknown";
    const ownMint = minted_by === "self" || minted_by === "deployer";
    const rotation_shaped = ownMint && !user.admin_direct;
    const recorded = mint !== undefined || carried !== undefined;
    // The old key signs its own replacement, so the allowance covers every self or pipeline mint, an administrator's
    // included.
    const cutover = created === null ? null : created + (ownMint ? CUTOVER_GRACE_MS : 0);
    const usedOld = old.filter((k) => cutover !== null && k.last_used !== null && k.last_used > cutover);
    const usedAfterNew = usedOld.length;
    const overdue = newestAge !== null && newestAge > GRACE_DAYS;
    const oldAges = old.map((k) => (k.created === null ? 0 : daysBetween(k.created, now)));
    const oldIdle = old.map((k) => (k.created === null ? 0 : daysBetween(k.last_used ?? k.created, now)));
    // The phase is in the fingerprint: the HIGH rotation form RESOLVES and the CRITICAL escalation posts NEW, since a
    // last-used tick is volatile and never drives CHANGED. CRITICAL needs a recorded mint: without one, two old keys are
    // a standing condition and not a rotation that failed.
    const late = recorded && overdue;
    const usedLate = recorded && usedAfterNew > 0 && (overdue || !rotation_shaped);
    const phase: Phase = usedLate ? "used" : late ? "overdue" : rotation_shaped ? "rotation" : "standing";
    const title =
      phase === "used"
        ? TITLES.old_key_used
        : phase === "overdue"
          ? TITLES.rotation_overdue
          : phase === "rotation"
            ? TITLES.rotation
            : TITLES.multi_active;
    const facts: Facts = {
      user_h,
      phase,
      keys_active: active.length,
      newest_key_age_days: newestAge ?? -1,
      new_key_in_diff: newest !== undefined && ctx.diff.byEid(newest.record.eid)?.kind === "NEW",
      minted_by,
      old_keys: active.length - 1,
      old_key_max_age_days: Math.max(0, ...oldAges),
      old_key_min_idle_days: old.length === 0 ? 0 : Math.min(...oldIdle),
      old_keys_over_90d: oldAges.filter((d) => d >= ROTATE_DAYS).length,
      old_keys_idle_over_45d: oldIdle.filter((d) => d >= UNUSED_DAYS).length,
      old_keys_used_after_new: usedAfterNew,
      grace_days_left: newestAge === null ? 0 : Math.max(0, GRACE_DAYS - newestAge),
      overdue,
      admin_direct: user.admin_direct,
      admin_via_group: "unobserved",
      rotation_shaped,
      // An old key used after its successor was minted is an act, timed by its last use; a key merely still Active is
      // a condition, whatever mint the finding cites.
      ...(phase === "used"
        ? lastCallAt(usedOld.map((k) => (k.last_used === null ? undefined : new Date(k.last_used).toISOString())))
        : { condition: true }),
    };
    out.push(
      build(rule, ctx, {
        code: "multi_active",
        conditionKeys: ["multi_active", `u:${user_h}`, `phase:${phase}`],
        mode: "state",
        title,
        account,
        resources: [resourceOf(user.record), ...ordered.map((k) => resourceOf(k.record))],
        evidence: [
          cite(user.record, ["material.Arn_h", "material.AttachedManagedPolicies", "material.UserPolicyList"]),
          ...ordered.map((k) => cite(k.record, KEY_FIELDS)),
          ...(mint === undefined || mint.event === null ? [] : [citeEvent(mint.event, MINT_FIELDS)]),
        ],
        facts,
        floor: usedLate || late ? "critical" : "high",
        attck: ["T1098.001"],
        sources: ["aws ID-01", "aws ID-24", "CIS 1.12", "CIS 1.13"],
        coverage_note: ADMIN_GROUP_NOTE,
      }),
    );
  }
  return out;
}

// ---- AWS quarantined the user: the policy limits what the exposed key can do and leaves it working ----

function quarantineFindings(rule: Rule, ctx: RuleCtx, account: AccountId, idx: AccountIndex): Finding[] {
  const out: Finding[] = [];
  for (const [user_h, keys] of [...idx.byUser.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const user = idx.users.get(user_h);
    const active = keys.filter((k) => k.status === "Active");
    if (user?.quarantined !== true || active.length === 0) continue;
    out.push(
      build(rule, ctx, {
        code: "quarantined",
        conditionKeys: ["quarantined", `u:${user_h}`],
        mode: "state",
        title: TITLES.quarantined,
        account,
        resources: [resourceOf(user.record), ...active.map((k) => resourceOf(k.record))],
        evidence: [
          cite(user.record, ["material.Arn_h", "material.AttachedManagedPolicies"]),
          ...active.map((k) => cite(k.record, KEY_FIELDS)),
        ],
        facts: {
          user_h,
          keys_active: active.length,
          admin_direct: user.admin_direct,
          admin_via_group: "unobserved",
          rotation_shaped: false,
          condition: true,
        },
        floor: "critical",
        attck: ["T1078.004"],
        sources: [...SOURCES],
        coverage_note: ADMIN_GROUP_NOTE,
      }),
    );
  }
  return out;
}

function conditionKeysOf(f: Finding): string[] {
  const code = String(f.facts.code);
  const p = typeof f.facts.principal_h === "string" ? [`p:${f.facts.principal_h}`] : [];
  switch (code) {
    case "burst":
      return [code, ...p, ...f.evidence.filter((c) => c.ref.startsWith("t/")).map((c) => `t:${c.ref}`)];
    case "mint":
    case "post_revocation":
      return [code, ...p, `k:${String(f.facts.key_h)}`];
    case "multi_active":
      return [code, `u:${String(f.facts.user_h)}`, `phase:${String(f.facts.phase)}`];
    case "quarantined":
      return [code, `u:${String(f.facts.user_h)}`];
    case "post_revocation_unobserved":
      return [code, `acct:${f.account}`];
    default:
      return [code];
  }
}

const NEEDS: RuleNeed[] = ["iam.access_key", "iam.user", "ev:key"];
const HELD = { kinds: ["iam.access_key", "iam.user"] as const, max_age_hours: HELD_MAX_AGE_HOURS };

// Per-check needs.
export const CHECK_DECLS: readonly CheckDecl[] = [
  ...(["burst", "post_revocation", "post_revocation_unobserved"] as const).map(
    (id): CheckDecl => ({
      id,
      mode: "log",
      needs: ["ev:key"],
      snapshot_needs: { kinds: [...HELD.kinds], max_age_hours: HELD.max_age_hours },
    }),
  ),
  { id: "mint", mode: "log", needs: NEEDS },
  { id: "multi_active", mode: "state", needs: NEEDS },
  { id: "quarantined", mode: "state", needs: ["iam.access_key", "iam.user"] },
];

export const V004: Rule = {
  thresholds: {
    burst_keys: BURST_KEYS,
    burst_window_seconds: BURST_WINDOW_S,
    burst_users: BURST_USERS,
    aged_days: AGED_DAYS,
    idle_days: IDLE_DAYS,
    grace_days: GRACE_DAYS,
  },
  id: RULE_ID,
  version: VERSION,
  title: "Access-key anomalies",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log", "state", "diff"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: NEEDS,
  checkFact: "code",
  checks: CHECK_DECLS,
  eventWatch: ["CreateAccessKey", "DeleteAccessKey", "UpdateAccessKey"],
  remediation: "R-04",
  fixtures: {
    positive: [
      "fixtures/rules/V-004/pos/burst-across-users.json",
      "fixtures/rules/V-004/pos/cross-user-and-dormant-mints.json",
      "fixtures/rules/V-004/pos/use-after-revocation.json",
      "fixtures/rules/V-004/pos/rotation-shaped-and-overdue.json",
      "fixtures/rules/V-004/pos/quarantined-by-aws.json",
    ],
    negative: ["fixtures/rules/V-004/neg/routine-keys-and-self-mint.json"],
    empty: ["fixtures/rules/V-004/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const out: Finding[] = [];
    const accounts = indexAccounts(ctx);
    const eventsByAccount = new Map<AccountId, EventRecord[]>();
    for (const e of [...ctx.events].sort(byTime)) {
      const list = eventsByAccount.get(e.account);
      if (list === undefined) eventsByAccount.set(e.account, [e]);
      else list.push(e);
    }
    for (const account of [...new Set([...accounts.keys(), ...eventsByAccount.keys()])].sort()) {
      const idx = accounts.get(account) ?? { keys: new Map(), users: new Map(), byUser: new Map() };
      const events = eventsByAccount.get(account) ?? [];
      const eventMints = events.filter((e) => isMint(trailViewOfRecord(e))).map((e) => resolveMint(ctx, e, idx));
      // Diff mode: a key NEW since baseline with no mint in the window is still a new key on its owner, unless it was
      // created before watching began: then it is existing state a first read of the user found.
      const minted = new Set(eventMints.flatMap((m) => (m.key === null ? [] : [m.key.key_h])));
      const since = ctx.run.watching_since === undefined ? null : Date.parse(ctx.run.watching_since);
      const diffMints: Mint[] = [...idx.keys.values()]
        .filter(
          (k) =>
            !isVerifiedTrue(ctx.facts.environment.isBootstrap()) &&
            !minted.has(k.key_h) &&
            ctx.diff.byEid(k.record.eid)?.kind === "NEW",
        )
        .filter((k) => since === null || k.created === null || k.created >= since)
        .sort(byHash)
        .map((k) => ({
          event: null,
          key: k,
          user: k.user_h === null ? null : (idx.users.get(k.user_h) ?? null),
          minted_by: "unknown",
          time: k.created ?? 0,
        }));
      const burst = burstFindings(V004, ctx, account, idx, eventMints);
      out.push(...burst.findings);
      const rest = eventMints.filter((m) => m.event !== null && !burst.consumed.has(m.event));
      out.push(...mintFindings(V004, ctx, account, idx, [...rest, ...diffMints]));
      out.push(...postRevocationFindings(V004, ctx, account, idx, events));
      out.push(...postRevocationUnobserved(V004, ctx, account, idx, events));
      out.push(...multiActiveFindings(V004, ctx, account, idx, eventMints));
      out.push(...quarantineFindings(V004, ctx, account, idx));
    }
    return gateChecks(V004, ctx, out);
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), conditionKeysOf(f));
  },
};
