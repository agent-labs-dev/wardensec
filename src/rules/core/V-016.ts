import type {
  AccountId,
  EventRecord,
  EvidenceCitation,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  RevocationKeyed,
  SourceRef,
} from "../../model/index.js";
import {
  EVENT_FAMILY_KEYS,
  eventKey,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  ruleMajor,
} from "../../model/index.js";
import { eventRevocations, reactivationKeys } from "../../model/resolved.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { verified, verifiedValue } from "../facts/index.js";
import { eventSucceeded } from "../facts/use.js";
import type { Rule, RuleCtx } from "../types.js";

// V-016 Post-revocation success (row V-016; aws ID-09, I6). A revocation is a point in time, and this
// rule re-reads every one for 30 days: any later success by the revoked credential or identity is CRITICAL, and so
// is any success by a session that credential minted, before or after the revocation (a GetSessionToken or
// GetFederationToken session outlives the key that minted it; an assumed-role session outlives the user who
// assumed it). The revocation set is the union of
//   - the window's own revocations: DeleteAccessKey, UpdateAccessKey(Inactive) (the key, request.accessKeyId) and
//     ScheduleKeyDeletion (the KMS key, resources[].arn_h);
//   - policy.revocations[] (PolicyView.revocations_h, keyed exactly as the normaliser keys the identity named);
//   - prior successful revocations retained independently of the board's resolution times.
// Every join is a keyed hash: a key is `principal.access_key_h`, an identity `principal.arn_h` or the
// `session_issuer_h` of its sessions, a KMS key a `resources[].arn_h` on a cryptographic call (CancelKeyDeletion is
// its reactivation, stated), a minted session the minting event's
// `response_ref.access_key_h`. No name, user agent or session name is read (I5). The rule is never quiet, never
// lowered by the deployer allowlist (I7) and claims nothing about absence: where the window cannot show a revoked
// credential's reads (the lookup source reads named families only) it says so, UNOBSERVED (I9).
const RULE_ID = "V-016";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws ID-09", "aws CS-11", "aws CS-12"];

const REVISIT_DAYS = 30;
const DAY_MS = 86_400_000;
// A session minted by a minted session, and so on: four links cover key → session → role → chained role.
const MAX_LINEAGE_DEPTH = 4;
const MAX_USE_CITATIONS = 25;
const MAX_REVOCATION_CITATIONS = 25;

export const TITLES = {
  POST_REVOCATION_USE: "Revoked credential or identity used successfully after its revocation",
  POST_REVOCATION_MINT: "Revoked credential or identity minted a new credential after its revocation",
  POST_REVOCATION_LINEAGE: "Session minted by a revoked credential used after the revocation",
  POST_REVOCATION_UNOBSERVED: "Use after revocation unobserved (lookup source reads named families only)",
} as const;
type Code = keyof typeof TITLES;

// Under cloudtrail.source lookup only the named families and the write sample reach the window: a revoked credential's
// reads, and most of its writes, never do.
const LOOKUP_NOTE =
  "calls by a revoked credential outside the watched families are not read (cloudtrail-events lookup)";

type Match = "key" | "principal" | "session" | "resource" | "any";
type Origin = "event" | "policy" | "history" | "lineage";

interface Point {
  h: KeyedHash;
  match: Match;
  kind: string;
  origin: Origin;
  // Revocation time; a lineage point inherits its root's.
  at: number;
  account: AccountId | null;
  until?: number;
  // The window event that revoked it, for an event point.
  event: EventRecord | null;
  depth: number;
  root: Point | null;
  // The chain of minting events from the root to this point, root side first.
  mints: EventRecord[];
}

const POLICY_MATCH: Readonly<Record<RevocationKeyed["kind"], Match>> = {
  access_key: "key",
  kms_key: "resource",
  session: "session",
  user: "principal",
  role: "principal",
  access_entry: "principal",
  login_profile: "principal",
};

const PRINCIPAL_TYPE: Readonly<Record<EventRecord["principal"]["type"], string>> = {
  IAMUser: "AWS::IAM::User",
  AssumedRole: "AWS::STS::AssumedRole",
  Root: "AWS::IAM::Root",
  AWSService: "AWS::Service",
  FederatedUser: "AWS::STS::FederatedUser",
  WebIdentityUser: "AWS::STS::WebIdentityUser",
  Unknown: "AWS::IAM::Principal",
};

const REVOCATION_FIELDS: FieldPath[] = ["event_name", "request.accessKeyId", "request.status", "resources"];
const USE_FIELDS: FieldPath[] = ["event_name", "principal.arn_h", "principal.access_key_h"];
const MINT_FIELDS: FieldPath[] = ["event_name", "principal.access_key_h", "response_ref.access_key_h"];

function byTime(a: EventRecord, b: EventRecord): number {
  const t = Date.parse(a.time) - Date.parse(b.time);
  return t !== 0 ? t : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function keyHashOf(e: EventRecord): KeyedHash | null {
  const h = e.request.accessKeyId;
  return typeof h === "string" && KeyedHashSchema.safeParse(h).success ? h : null;
}

function reactivatesKey(e: EventRecord): boolean {
  return e.event_source === "iam.amazonaws.com" && e.event_name === "UpdateAccessKey" && e.request.status === "Active";
}

// A KMS key's use is cryptographic: a key pending deletion refuses every such call, so a success means the key works.
const KMS_CRYPTO: ReadonlySet<string> = new Set(EVENT_FAMILY_KEYS.sign);

function usesKmsKey(e: EventRecord): boolean {
  return KMS_CRYPTO.has(eventKey(e.event_source, e.event_name));
}

function reactivatesKmsKey(e: EventRecord): boolean {
  return e.event_source === "kms.amazonaws.com" && e.event_name === "CancelKeyDeletion";
}

// Whether the event acts as (or, for a KMS key, cryptographically uses) the point's subject.
function matches(p: Point, e: EventRecord): boolean {
  if (p.until !== undefined && Date.parse(e.time) >= p.until) return false;
  const pr = e.principal;
  switch (p.match) {
    case "key":
      return pr.access_key_h === p.h;
    case "session":
      return pr.arn_h === p.h;
    case "principal":
      return pr.arn_h === p.h || pr.session_issuer_h === p.h;
    case "resource":
      return usesKmsKey(e) && e.resources.some((r) => r.arn_h === p.h);
    case "any":
      return pr.arn_h === p.h || pr.access_key_h === p.h || pr.session_issuer_h === p.h;
  }
}

function point(
  h: KeyedHash,
  match: Match,
  kind: string,
  origin: Origin,
  at: number,
  account: AccountId | null,
  event: EventRecord | null,
): Point {
  return { h, match, kind, origin, at, account, event, depth: 0, root: null, mints: [] };
}

// The revocation set, before lineage: the window's revocations, the policy's and the history's, each kept only while it
// is under 30 days old (I6).
function revocationPoints(ctx: RuleCtx, events: readonly EventRecord[]): Point[] {
  const now = Date.parse(ctx.clock.now);
  const out: Point[] = [];
  const seen = new Set<string>();
  const add = (p: Point): void => {
    if (Number.isNaN(p.at) || now - p.at > REVISIT_DAYS * DAY_MS || p.at > now) return;
    const k = `${p.match}|${p.h}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push(p);
  };
  for (const e of events) {
    for (const r of eventRevocations(e))
      add(point(r.h, POLICY_MATCH[r.kind], r.kind, "event", Date.parse(r.revoked_at), e.account, e));
  }
  for (const r of ctx.policy.revocations_h ?? []) {
    add(point(r.h, POLICY_MATCH[r.kind], r.kind, "policy", Date.parse(r.revoked_at), null, null));
  }
  const active = new Map<string, number[]>();
  for (const e of events) {
    for (const key of reactivationKeys(e)) {
      const times = active.get(key) ?? [];
      times.push(Date.parse(e.time));
      active.set(key, times);
    }
  }
  for (const r of ctx.history.revocations ?? []) {
    const p = point(r.h, POLICY_MATCH[r.kind], r.kind, "history", Date.parse(r.revoked_at), null, null);
    const until = active.get(`${r.kind}|${r.h}`)?.find((t) => t > p.at);
    if (until !== undefined) p.until = until;
    add(p);
  }
  for (const r of ctx.history.resolved) {
    if (r.principal_h === undefined) continue;
    add(point(r.principal_h, "any", "resolved_finding", "history", Date.parse(r.resolved_at), null, null));
  }
  return out;
}

// Lineage: every credential a revoked subject minted, at any time in the window, is revoked with it — a
// session minted before the key was deleted outlives the deletion.
function withLineage(points: Point[], events: readonly EventRecord[]): Point[] {
  const out = [...points];
  const keys = new Set(out.filter((p) => p.match === "key").map((p) => p.h));
  const mints = events.filter((e) => eventSucceeded(e) && e.response_ref !== undefined);
  let frontier = out;
  for (let depth = 1; depth <= MAX_LINEAGE_DEPTH && frontier.length > 0; depth += 1) {
    const next: Point[] = [];
    for (const parent of frontier) {
      for (const e of mints) {
        const child = e.response_ref?.access_key_h;
        if (child === undefined || keys.has(child) || !matches(parent, e)) continue;
        keys.add(child);
        const root = parent.root ?? parent;
        next.push({
          h: child,
          match: "key",
          kind: root.kind,
          origin: "lineage",
          at: parent.at,
          account: e.account,
          event: root.event,
          depth,
          root,
          mints: [...parent.mints, e],
        });
      }
    }
    out.push(...next);
    frontier = next;
  }
  return out;
}

interface Hit {
  point: Point;
  principal_h: KeyedHash;
  uses: EventRecord[];
  reactivated: boolean;
}

// Successes after the revocation, each credited to the most direct point it matches (the shallowest link), and grouped
// by (point, acting identity).
function hitsOf(points: readonly Point[], events: readonly EventRecord[]): Hit[] {
  const ordered = [...points].sort((a, b) => a.depth - b.depth || (a.h < b.h ? -1 : a.h > b.h ? 1 : 0));
  const reactivations = events.filter((e) => eventSucceeded(e) && reactivatesKey(e));
  const kmsReactivations = events.filter((e) => eventSucceeded(e) && reactivatesKmsKey(e));
  const between = (r: EventRecord, p: Point, t: number) => Date.parse(r.time) > p.at && Date.parse(r.time) <= t;
  const groups = new Map<string, Hit>();
  for (const e of events) {
    if (!eventSucceeded(e)) continue;
    const t = Date.parse(e.time);
    const p = ordered.find((x) => t > x.at && e.tid !== x.event?.tid && matches(x, e));
    if (p === undefined) continue;
    const k = `${p.match}|${p.h}|${e.principal.arn_h}`;
    const g = groups.get(k);
    if (g !== undefined) {
      g.uses.push(e);
      continue;
    }
    const reactivated =
      p.origin !== "lineage" &&
      ((p.match === "key" && reactivations.some((r) => keyHashOf(r) === p.h && between(r, p, t))) ||
        (p.match === "resource" &&
          kmsReactivations.some((r) => r.resources.some((x) => x.arn_h === p.h) && between(r, p, t))));
    groups.set(k, { point: p, principal_h: e.principal.arn_h, uses: [e], reactivated });
  }
  return [...groups.values()];
}

function codeOf(hit: Hit): Code {
  if (hit.uses.some((u) => u.response_ref !== undefined)) return "POST_REVOCATION_MINT";
  return hit.point.origin === "lineage" ? "POST_REVOCATION_LINEAGE" : "POST_REVOCATION_USE";
}

// The subject and the identity acting as it, never the code: a use that later turns out to mint stays one finding.
function conditionKeysOf(match: string, subject: string, principal: string): string[] {
  return ["post_revocation", `s:${match}:${subject}`, `p:${principal}`];
}

function principalResource(e: EventRecord): FindingResource {
  return { handle: e.principal.handle, type: PRINCIPAL_TYPE[e.principal.type], asset_class: "identity" };
}

function uniqueCitations(list: readonly EvidenceCitation[]): EvidenceCitation[] {
  const seen = new Set<string>();
  return list.filter((c) => {
    if (seen.has(c.ref)) return false;
    seen.add(c.ref);
    return true;
  });
}

function hitFinding(rule: Rule, ctx: RuleCtx, hit: Hit): Finding {
  const code = codeOf(hit);
  const p = hit.point;
  const head = hit.uses[0] as EventRecord;
  const minted = hit.uses.filter((u) => u.response_ref !== undefined).length;
  const facts: Facts = {
    code,
    subject_h: p.h,
    subject_match: p.match,
    principal_h: hit.principal_h,
    principal_type: head.principal.type,
    revocation_kind: p.kind,
    revocation_origin: p.root?.origin ?? p.origin,
    lineage_depth: p.depth,
    successes: hit.uses.length,
    ...lastCallOf([...(p.event === null ? [] : [p.event]), ...p.mints, ...hit.uses]),
    minted,
    first_use_after_seconds: Math.round((Date.parse(head.time) - p.at) / 1000),
    reactivated: hit.reactivated,
    freshness_sensitive: true,
  };
  if (p.root !== null) facts.root_subject_h = p.root.h;
  const evidence = uniqueCitations([
    ...(p.event === null ? [] : [citeEvent(p.event, REVOCATION_FIELDS)]),
    ...p.mints.map((m) => citeEvent(m, MINT_FIELDS)),
    ...hit.uses
      .slice(0, MAX_USE_CITATIONS)
      .map((u) => citeEvent(u, u.response_ref === undefined ? USE_FIELDS : MINT_FIELDS)),
  ]);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "critical",
    ceiling: "critical",
    band: rule.band,
    externalPrincipal: ctx.facts.ownership.callerOutsideOrg(head),
    basis: [
      verified("use", "post_revocation_success", true, {
        source: "cloudtrail.event",
        kind: "event",
        observed_at: head.time,
        refs: [head.tid],
      }),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: conditionKeysOf(p.match, p.h, hit.principal_h),
    mode: "log",
    title: TITLES[code],
    account: head.account,
    region: "global",
    resources: [principalResource(head)],
    evidence,
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: p.depth > 0 ? ["T1550.001", "T1078.004"] : ["T1078.004"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

// One UNOBSERVED marker per account whose window holds a revocation, when the window is a lookup read: the successes
// this rule looks for are mostly calls no watched family names.
function unobservedFindings(rule: Rule, ctx: RuleCtx, points: readonly Point[], events: readonly EventRecord[]) {
  const accounts = new Set<AccountId>();
  for (const p of points) if (p.origin === "event" && p.account !== null) accounts.add(p.account);
  const out: Finding[] = [];
  for (const account of [...accounts].sort()) {
    const sourceFact = ctx.facts.environment.cloudtrailSource(account);
    const source = verifiedValue(sourceFact, undefined);
    if (source === "cwlogs") continue;
    const mine = points.filter((p) => p.origin !== "lineage" && (p.account === account || p.account === null));
    const revoking = events.filter((e) => mine.some((p) => p.event?.tid === e.tid));
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: rule.band[0],
      ceiling: rule.band[1],
      band: rule.band,
      basis: [sourceFact],
    });
    const f = makeFinding(rule, ctx.clock, {
      conditionKeys: ["post_revocation_unobserved", `acct:${account}`],
      mode: "log",
      title: TITLES.POST_REVOCATION_UNOBSERVED,
      account,
      region: "global",
      resources: [],
      evidence: revoking.slice(0, MAX_REVOCATION_CITATIONS).map((e) => citeEvent(e, REVOCATION_FIELDS)),
      facts: {
        code: "POST_REVOCATION_UNOBSERVED",
        revocations: mine.length,
        from_window: mine.filter((p) => p.origin === "event").length,
        from_policy: mine.filter((p) => p.origin === "policy").length,
        from_history: mine.filter((p) => p.origin === "history").length,
        source: source ?? "unknown",
        ...lastCallOf(revoking),
      },
      floor: graded.floor,
      ceiling: graded.ceiling,
      attack: { attck: ["T1078.004"], sources: [...SOURCES] },
      exposure: graded.exposure,
      coverage_note: LOOKUP_NOTE,
    });
    out.push({ ...f, state: "UNOBSERVED" as const });
  }
  return out;
}

export const V016: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Post-revocation success",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log"],
  band: ["critical", "critical"],
  sources: [...SOURCES],
  needs: ["ev:key", "ev:tamper", "ev:session_mint/GetSessionToken", "ev:session_mint/GetFederationToken"],
  // The revocations themselves ride the key and tamper families V-004 and V-002 watch (both core, never off); this rule
  // adds the session mints a revocation has to follow.
  eventWatch: ["GetSessionToken", "GetFederationToken"],
  remediation: "R-04",
  fixtures: {
    positive: [
      "fixtures/rules/V-016/pos/key-used-after-deletion.json",
      "fixtures/rules/V-016/pos/session-outlives-deleted-key.json",
      "fixtures/rules/V-016/pos/policy-and-history-revocations.json",
    ],
    negative: ["fixtures/rules/V-016/neg/denied-and-earlier-use.json"],
    empty: ["fixtures/rules/V-016/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const events = [...ctx.events].sort(byTime);
    const base = revocationPoints(ctx, events);
    const points = withLineage(base, events);
    const out = hitsOf(points, events).map((h) => hitFinding(V016, ctx, h));
    out.push(...unobservedFindings(V016, ctx, base, events));
    return out;
  },
  fingerprint(f) {
    if (f.facts.code === "POST_REVOCATION_UNOBSERVED") {
      return fingerprintFor(RULE_ID, ruleMajor(VERSION), ["post_revocation_unobserved", `acct:${f.account}`]);
    }
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeysOf(String(f.facts.subject_match), String(f.facts.subject_h), String(f.facts.principal_h)),
    );
  },
};
