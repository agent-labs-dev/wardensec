import { z } from "zod";
import type { AccountId, EventRecord, Facts, FieldPath, Finding, Region, SourceRef } from "../../model/index.js";
import { EVENT_FAMILIES, fingerprintFor, ruleMajor } from "../../model/index.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { isVerifiedTrue, verified } from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";

// V-038 CloudHSM control plane and audit (row V-038; aws). The crypto-signing pack. Nothing here reads a name: cluster,
// backup and HSM are display handles, never values (I5).
const RULE_ID = "V-038";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CS-07"];
const MAX_CITATIONS = 25;
const CHECK = "control_plane";
const SOURCE = "cloudhsm.amazonaws.com";

export const TITLES = {
  CLUSTER_DELETED: "HSM cluster deleted",
  HSM_DELETED: "HSM removed from a cluster",
  BACKUP_DELETED: "HSM backup deleted",
  BACKUP_RETENTION_CHANGED: "HSM backup retention changed",
  BACKUP_COPIED_OUT: "HSM backup copied to another region",
  BACKUP_SHARE_CHANGED: "HSM backup sharing policy changed",
  CLUSTER_FROM_BACKUP: "HSM cluster built or restored from a backup",
  HSM_ADDED: "HSM added to a cluster",
} as const;
type Code = keyof typeof TITLES;

const CODE_BY_NAME: Readonly<Record<string, Code>> = {
  DeleteCluster: "CLUSTER_DELETED",
  DeleteHsm: "HSM_DELETED",
  DeleteBackup: "BACKUP_DELETED",
  ModifyCluster: "BACKUP_RETENTION_CHANGED",
  ModifyBackupAttributes: "BACKUP_RETENTION_CHANGED",
  CopyBackupToRegion: "BACKUP_COPIED_OUT",
  PutResourcePolicy: "BACKUP_SHARE_CHANGED",
  DeleteResourcePolicy: "BACKUP_SHARE_CHANGED",
  RestoreBackup: "CLUSTER_FROM_BACKUP",
  CreateHsm: "HSM_ADDED",
};

const ALWAYS_CRITICAL: ReadonlySet<Code> = new Set(["CLUSTER_DELETED", "HSM_DELETED", "BACKUP_COPIED_OUT"]);

const CHECKS: readonly CheckDecl[] = [
  {
    id: CHECK,
    mode: "log",
    needs: ["ev:hsm_control"],
    optional: ["cloudhsm.cluster"],
    titles: Object.values(TITLES),
  },
];

const FIELDS: FieldPath[] = ["event_name", "principal.arn_h", "principal.is_deployer", "request"];

// CreateCluster is a new cluster in general and a copy of key material only when it names a backup to start from.
function codeOf(e: EventRecord): Code | null {
  if (e.event_source !== SOURCE) return null;
  if (e.event_name === "CreateCluster") return e.request.SourceBackupId === undefined ? null : "CLUSTER_FROM_BACKUP";
  return CODE_BY_NAME[e.event_name] ?? null;
}

function judged(e: EventRecord): boolean {
  if (e.error_code !== undefined) return false;
  const p = e.principal;
  return !p.is_deployer && p.type !== "AWSService" && p.slr !== true;
}

interface Group {
  code: Code;
  account: AccountId;
  region: Region;
  events: EventRecord[];
}

const Hsm = z.looseObject({ hsmCount: z.number().optional(), hsmActive: z.number().optional() });

// How much sits behind a call: the clusters and active HSMs the latest inventory holds at this account and region.
function inventory(ctx: RuleCtx, account: string, region: string): { clusters: number; hsms_active: number } {
  let clusters = 0;
  let active = 0;
  for (const r of ctx.snapshot.byKind("cloudhsm.cluster")) {
    if (r.source.account !== account || r.source.region !== region) continue;
    clusters += 1;
    const m = Hsm.safeParse(r.material);
    if (m.success) active += m.data.hsmActive ?? 0;
  }
  return { clusters, hsms_active: active };
}

function conditionKeys(code: string, principal: string, account: string, region: string): string[] {
  return [code, `p:${principal}`, `scope:${account}/${region}`];
}

function finding(rule: Rule, ctx: RuleCtx, g: Group): Finding {
  const head = g.events[0] as EventRecord;
  const outsideFact = ctx.facts.reach.callerOutsideOrgAny(g.events);
  const rootFact = ctx.facts.reach.callerRootAny(g.events);
  const escalatesFact = ctx.facts.reach.callerEscalates(g.events);
  const presenceFact = ctx.facts.environment.regionalPresence("cloudhsm.cluster", g.account, g.region);
  const destructiveFact = verified("reach", "hsm_destructive_or_copy", ALWAYS_CRITICAL.has(g.code), {
    source: "cloudtrail.event",
    kind: "event",
    observed_at: head.time,
    refs: [head.tid],
  });
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "high",
    ceiling: "critical",
    band: rule.band,
    escalate: [
      { when: destructiveFact, to: "critical" },
      { when: escalatesFact, to: "critical" },
    ],
    externalPrincipal: outsideFact,
    basis: [rootFact, presenceFact],
  });
  const facts: Facts = {
    check: CHECK,
    code: g.code,
    principal_h: head.principal.arn_h,
    principal_type: head.principal.type,
    calls: g.events.length,
    ...lastCallOf(g.events),
    outside_org: isVerifiedTrue(outsideFact),
    by_root: isVerifiedTrue(rootFact),
    with_mfa: g.events.every((e) => e.principal.mfa),
    ...inventory(ctx, g.account, g.region),
  };
  return makeFinding(rule, ctx.clock, {
    conditionKeys: conditionKeys(g.code, head.principal.arn_h, g.account, g.region),
    mode: "log",
    title: TITLES[g.code],
    account: g.account,
    region: g.region,
    resources: [{ handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    evidence: g.events.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, FIELDS)),
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1485", "T1552"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

export const V038: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "CloudHSM control plane and audit",
  titles: Object.values(TITLES),
  pack: "crypto-signing",
  mode: ["log"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["ev:hsm_control"],
  eventWatch: [...EVENT_FAMILIES.hsm_control],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-038/pos/destroy-and-thin-out.json",
      "fixtures/rules/V-038/pos/copies-of-the-key-material.json",
    ],
    negative: ["fixtures/rules/V-038/neg/deployer-service-denied-and-new-cluster.json"],
    empty: ["fixtures/rules/V-038/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const groups = new Map<string, Group>();
    const events = [...ctx.events].sort((a, b) =>
      a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : 1,
    );
    for (const e of events) {
      const code = codeOf(e);
      if (code === null || !judged(e)) continue;
      const k = conditionKeys(code, e.principal.arn_h, e.account, e.region).join("|");
      const g = groups.get(k);
      if (g === undefined) groups.set(k, { code, account: e.account, region: e.region, events: [e] });
      else g.events.push(e);
    }
    return [...groups.values()].map((g) => finding(V038, ctx, g));
  },
  fingerprint(f) {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeys(String(f.facts.code), String(f.facts.principal_h), f.account, String(f.region)),
    );
  },
};
