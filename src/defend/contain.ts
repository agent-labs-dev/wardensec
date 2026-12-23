import { LISTENER_POLICY_ACTION } from "../verifier/actions/table.js";
// The Contain panel's table and the console's draft builders (steps 1 to 3, 3.5.3, 3.5.5).

import { randomBytes } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { formatUtcSeconds, parseUtcSeconds } from "../authority/kernel/clock.js";
import { type ProofRecords, proofOrderLiveAt } from "../authority/kernel/kinds/proof.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { ContainGone } from "../model/run-contain.js";
import { globMatches, principalMatch } from "../proof/principal-match.js";
import { actionOf, type DefendActionId } from "../verifier/actions/table.js";
import { OFFERED_ACTS, offeredOn } from "../verifier/judge/actor-acts.js";
import { subjectIdsOf } from "../verifier/judge/evidence.js";
import {
  DEFEND_CTX,
  type DefendClass,
  type DefendTarget,
  MAX_SPAN_S,
  type Parsed,
  parseStored,
  readActBody,
  readPlanRequest,
  readTarget,
} from "../verifier/parse.js";
import { readSignature } from "../verifier/signed-request.js";
import { CASE_RESOURCE_ASK_KIND, type CaseResourceAsk, MAX_LINKED_ASKED, readCaseResourceAsk } from "./case-input.js";
import { type ProofManifest, proofScopeCheck } from "./proof-scope.js";

type Obj = { readonly [key: string]: Json };

/** What a bundle adds to its primary item, from the finding's own targets (step 1). */
export type BundleRule = "role_of_instance" | "access_entries_of_role";

export interface ContainRow {
  /** A closed code: the form names the option by it, never by an action or a target. */
  readonly id: string;
  readonly action: DefendActionId;
  readonly bundle: readonly BundleRule[];
}

const ROLE: ContainRow = { id: "contain_role", action: "aws.iam.role.quarantine", bundle: ["access_entries_of_role"] };
const USER: ContainRow = { id: "contain_user", action: "aws.iam.user.quarantine", bundle: [] };
const KEY: ContainRow = { id: "deactivate_key", action: "aws.iam.access_key.deactivate", bundle: [] };
const INSTANCE: ContainRow = {
  id: "isolate_instance",
  action: "aws.ec2.instance.isolate",
  bundle: ["role_of_instance", "access_entries_of_role"],
};
const ENTRY: ContainRow = { id: "suspend_access_entry", action: "aws.eks.access_entry.suspend", bundle: [] };

const BUCKET: ContainRow = { id: "block_public_access", action: "aws.s3.bucket.block_public", bundle: [] };

const NODE: ContainRow = { id: "cordon_node", action: "k8s.node.cordon", bundle: [] };
const CRON: ContainRow = { id: "suspend_cronjob", action: "k8s.cronjob.suspend", bundle: [] };

const PANEL_LIST: Readonly<Record<string, readonly ContainRow[]>> = {
  "V-014b::Direct IPv4 NodePort path configured": [NODE],
  "V-031::Workload runs a privileged container": [CRON],
  "V-031::Workload shares the node's process, IPC or network namespace": [CRON],
  "V-031::Workload mounts a sensitive directory of the node": [CRON],
  "V-031::Workload runs a container as root": [CRON],
  "V-004::Access key used after its own deactivation or deletion": [KEY, USER],
  "V-004::Access key minted on another user": [KEY, USER],
  "V-004::Old access key used after a new key was minted": [KEY, USER],
  "V-004::Three or more access keys minted across two or more users within 60 s": [USER],
  "V-003::IAM user created": [USER],
  "V-003::IAM user privileged or credentialed within 15 minutes of creation": [USER, KEY],
  "V-003::IAM role created": [ROLE],
  "V-017a::Instance-role credentials used away from their instance": [ROLE, INSTANCE],
  "V-017a::Principal active from a network it has never used": [ROLE, USER],
  "V-012::Access entry created or widened": [ENTRY],
  "V-012::EKS access entry grants cluster-admin": [ENTRY],
  "V-012::EKS access entry grants AmazonEKSAdminPolicy": [ENTRY],
  // A bucket whose public access block was deleted and written back may have come back weaker: only an S3 bucket
  // target the finding itself pins is offered the block, and the verifier reads the live block before it acts.
  "V-008::Exposure setting written then reverted on one resource within 24 hours": [BUCKET],
  "V-015::Bucket public access block not fully enabled": [BUCKET],
  "V-015::Bucket readable by anyone": [BUCKET],
  "V-015::Bucket policy admits anyone who sends a chosen Referer header": [BUCKET],
  "V-015a::Trail bucket public access block not fully enabled": [BUCKET],
};

/** `rule_id::title` to the options its findings offer, most specific first; built acts only (OFFERED_ACTS). */
export const CONTAIN_OPTIONS: Readonly<Record<string, readonly ContainRow[]>> = Object.freeze(
  Object.fromEntries(
    Object.entries(PANEL_LIST)
      .map(([k, rows]) => [k, rows.filter((r) => OFFERED_ACTS.has(r.action))] as const)
      .filter(([, rows]) => rows.length > 0),
  ),
);

const EARLIER_TITLES = new Map([
  ["V-003::IAM user created by a non-deployer principal", "V-003::IAM user created"],
  ["V-003::IAM role created by a non-deployer principal", "V-003::IAM role created"],
  ["V-012::Access entry created or widened outside the deployer identity", "V-012::Access entry created or widened"],
]);

type Hosting = "ecs" | "eks";
function listedRows(rule: string, title: string): readonly ContainRow[] {
  const key = `${rule}::${title}`;
  return CONTAIN_OPTIONS[EARLIER_TITLES.get(key) ?? key] ?? [];
}

/** The scan stores evidence independently of the console's hosting. */
export function offersAnyContain(rule: string, title: string): boolean {
  return listedRows(rule, title).length > 0;
}

function containRows(rule: string, title: string, hosting: Hosting): readonly ContainRow[] {
  if (hosting !== "eks" && hosting !== "ecs") return [];
  return listedRows(rule, title).filter((row) => offeredOn(row.action, hosting));
}

/** The note every act drafted from a finding of this rule carries: fixed text, never a model's or a person's. */
export const NOTE_TEMPLATES: Readonly<Record<string, string>> = Object.freeze({
  "V-014b": "Stop scheduling new pods on the node identified in the V-014b finding.",
  "V-031": "Suspend future runs of the CronJob identified in the V-031 finding.",
  "V-003": "Contain the principal identified in the V-003 finding.",
  "V-004": "Contain an access-key anomaly found by rule V-004.",
  "V-008": "Block public access to the bucket identified in the V-008 finding.",
  "V-012": "Suspend the cluster access identified in the V-012 finding.",
  "V-015": "Block public access to the bucket identified in the V-015 finding.",
  "V-015a": "Block public access to the trail bucket identified in the V-015a finding.",
  "V-017a": "Contain a credential used from an unexpected place, found by rule V-017a.",
});

/**
 * What the panel and the plan request read about a finding: its run's anchor, its identity, its citations, and the
 * targets its own records name, with every pin AWS or the API server wrote.
 */
export interface ContainFacts {
  readonly run_id: string;
  readonly chain_hash: string;
  readonly checkpoint: "manifest" | "rules";
  readonly finding_id: string;
  readonly rule_id: string;
  readonly title: string;
  readonly fingerprint: string;
  readonly citations: readonly { readonly ref: string; readonly ahash: string }[];
  readonly trail_events: readonly { readonly account: string; readonly region: string; readonly event_id: string }[];
  /** DefendTarget candidates; each is read with the verifier's own parser and dropped when it fails. */
  readonly targets: readonly Json[];
  readonly gone?: readonly ContainGone[];
  /**
   * Set when the finding's actor is a principal of a live Proof run: the run's manifest. Every target an option names
   * must then be in it (proof-scope.ts, PROOF_SCOPE); an option naming anything else is never offered or drafted.
   */
  readonly proof?: ProofManifest | null;
}

/** Where the console reads ContainFacts from. Absent, or null for a finding, and no panel is drawn. */
export interface ContainReads {
  facts(fid: string): Promise<ContainFacts | null>;
  /** A live Proof run's union inventory. Absent, or null for a run, and a proof actor's finding offers nothing. */
  proofManifest?(run: string): Promise<ProofManifest | null>;
}

/** Whether any principal a finding's targets name is one of Proof run `run`'s (or under the proof path at all). */
export function actorIsProof(facts: ContainFacts, run: string): boolean {
  const m = principalMatch(run);
  const names: string[] = [];
  for (const t of facts.targets) {
    if (typeof t !== "object" || t === null || Array.isArray(t)) continue;
    for (const k of ["arn", "principal_arn"]) {
      const v = (t as Record<string, Json>)[k];
      if (typeof v === "string") names.push(v);
    }
  }
  return names.some(
    (a) =>
      globMatches(m.userArn, a) ||
      globMatches(m.issuerArn, a) ||
      a.includes(`/foothold-${run}-`) ||
      a.includes(`/wdp-${run}-`) ||
      a.includes(`assumed-role/foothold-${run}-`) ||
      a.includes(`assumed-role/wdp-${run}-`),
  );
}

/**
 * PROOF_SCOPE wiring: while a Proof order is live and the finding's actor is one of its principals, the facts carry
 * the run's union inventory, so every option must name only what the run made. A manifest that cannot be read is an
 * empty one: the finding offers no option at all (fail closed), never one against a real resource.
 */
export async function scopeForProof(
  facts: ContainFacts,
  records: ProofRecords,
  nowMs: number,
  manifestOf?: (run: string) => Promise<ProofManifest | null>,
): Promise<ContainFacts> {
  const live = proofOrderLiveAt(records, nowMs);
  if (live === null) return facts;
  const run = live.order.run_id;
  if (!actorIsProof(facts, run)) return facts;
  let manifest: ProofManifest | null = null;
  try {
    manifest = manifestOf === undefined ? null : await manifestOf(run);
  } catch {
    manifest = null;
  }
  const proof = manifest !== null && manifest.run_id === run ? manifest : { run_id: run, aws_arns: [], k8s_uids: [] };
  return { ...facts, proof };
}

export interface ContainItem {
  readonly action: DefendActionId;
  readonly target: DefendTarget;
  readonly time_box_s: number;
}

export interface ContainOption {
  /** `<row id>.<index of the primary target>`: what the panel's form posts and the route recomputes. */
  readonly key: string;
  readonly row: ContainRow;
  /** The primary item first, then the bundle, at most three. */
  readonly items: readonly ContainItem[];
  /** The class the catalogue starts from; the verifier's plan may raise it. */
  readonly base_class: DefendClass;
}

export const MAX_ITEMS = 3;

function fits(action: DefendActionId, t: DefendTarget): boolean {
  const a = actionOf(action);
  if (a === null || a.cloud !== t.cloud) return false;
  return t.cloud === "aws" ? t.type === a.target : t.kind === a.target;
}

function readTargets(raw: readonly Json[]): DefendTarget[] {
  const out: DefendTarget[] = [];
  for (const t of raw.slice(0, 16)) {
    try {
      const parsed = readTarget(t, "target", true);
      if (!out.some((o) => canon(o) === canon(parsed))) out.push(parsed);
    } catch {
      // A candidate the verifier's parser refuses is no target: proof or silence.
    }
  }
  return out;
}

function item(action: DefendActionId, target: DefendTarget): ContainItem {
  return { action, target, time_box_s: (actionOf(action) as NonNullable<ReturnType<typeof actionOf>>).boxes.default_s };
}

/** An option's items: the row's act and what its bundle rules add, each only if a hand executes it (OFFERED_ACTS). */
function bundled(
  row: ContainRow,
  primary: DefendTarget,
  all: readonly DefendTarget[],
  hosting: Hosting,
): ContainItem[] {
  const items: ContainItem[] = [item(row.action, primary)];
  const add = (action: DefendActionId, t: DefendTarget): void => {
    if (offeredOn(action, hosting)) items.push(item(action, t));
  };
  const { cloud: provider } = primary;
  let role: DefendTarget | null = provider === "aws" && primary.type === "iam.role" ? primary : null;
  for (const rule of row.bundle) {
    if (rule === "role_of_instance") {
      // The finding names the role its instance runs as; one role, the first the run recorded.
      role = all.find((t) => fits("aws.iam.role.quarantine", t)) ?? null;
      if (role !== null) add("aws.iam.role.quarantine", role);
    } else if (role !== null) {
      for (const t of all) {
        if (fits("aws.eks.access_entry.suspend", t) && t.principal_arn === role.arn) {
          add("aws.eks.access_entry.suspend", t);
        }
      }
    }
  }
  return items.slice(0, MAX_ITEMS);
}

/** The options a finding offers, from the static table and the finding's own targets. Empty when it offers none. */
export function containOptions(facts: ContainFacts, hosting: Hosting): ContainOption[] {
  const rows = containRows(facts.rule_id, facts.title, hosting);
  if (!rows.length) return [];
  const targets = readTargets(facts.targets);
  const out: ContainOption[] = [];
  for (const row of rows) {
    for (const [i, t] of targets.entries()) {
      if (!fits(row.action, t)) continue;
      const items = bundled(row, t, targets, hosting);
      if (!inProofScope(facts, items)) continue;
      out.push({ key: `${row.id}.${i}`, row, items, base_class: "standard" });
    }
  }
  return out;
}

// PROOF_SCOPE: a finding a Proof run's own principal caused proposes only against what the run made.
function inProofScope(facts: ContainFacts, items: readonly ContainItem[]): boolean {
  const manifest = facts.proof ?? null;
  return (
    manifest === null ||
    proofScopeCheck(
      manifest,
      items.map((x) => x.target),
    ).ok
  );
}

/** Whether the static table has rows for this finding at all (the panel is drawn only then). */
export function offersContain(rule_id: string, title: string, hosting: Hosting): boolean {
  return containRows(rule_id, title, hosting).length > 0;
}

function evidenceOf(facts: ContainFacts, items: readonly ContainItem[]): Obj {
  const subjects: string[] = [];
  for (const it of items) for (const id of subjectIdsOf(it.target)) if (!subjects.includes(id)) subjects.push(id);
  return {
    kind: "finding",
    run_id: facts.run_id,
    chain_hash: facts.chain_hash,
    checkpoint: facts.checkpoint,
    finding_id: facts.finding_id,
    rule_id: facts.rule_id,
    title: facts.title,
    fingerprint: facts.fingerprint,
    subjects: subjects.slice(0, 16),
    citations: facts.citations.slice(0, 16).map((c) => ({ ref: c.ref, ahash: c.ahash })),
    trail_events: facts.trail_events
      .slice(0, 8)
      .map((e) => ({ account: e.account, region: e.region, event_id: e.event_id })),
  };
}

export interface PlanRequestInput {
  readonly hosting: Hosting;
  readonly instance_id: string;
  /** Epoch ms; written as whole UTC seconds. */
  readonly created_ms: number;
  readonly actor_sub: string;
  readonly facts: ContainFacts;
  readonly option: ContainOption;
}

/** Why a plan request was not drafted: a closed code, shown on the refusal page and written to the console log. */
export type PlanDraftCode = "PLAN_OUT_OF_PROOF_SCOPE" | "PLAN_ACT_NOT_BUILT" | "PLAN_REQUEST_REFUSED";

/** A drafted request, or the check that refused it and, for the verifier's parser, the field it refused (no index). */
export type PlanDraft =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly code: PlanDraftCode; readonly field: string | null };

/** The `DefendPlanRequest` as canonical text, read back with the verifier's own parser, or the check that refused it. */
export function draftPlanRequest(p: PlanRequestInput): PlanDraft {
  // The route recomputes its options from the facts; this holds PROOF_SCOPE again for any caller that does not.
  if (!inProofScope(p.facts, p.option.items)) return { ok: false, code: "PLAN_OUT_OF_PROOF_SCOPE", field: null };
  // A signed plan never holds a step no hand executes: refuse here, not at execution ("no hand for this call").
  if ((p.hosting !== "eks" && p.hosting !== "ecs") || !p.option.items.every((x) => offeredOn(x.action, p.hosting))) {
    return { ok: false, code: "PLAN_ACT_NOT_BUILT", field: null };
  }
  const request: Obj = {
    v: 1,
    kind: "defend.plan",
    instance_id: p.instance_id,
    created: formatUtcSeconds(Math.floor(p.created_ms / 1000) * 1000),
    actor_sub: p.actor_sub,
    intent: "apply",
    items: p.option.items.map((x) => ({ action: x.action, target: x.target, time_box_s: x.time_box_s })),
    evidence: evidenceOf(p.facts, p.option.items),
  };
  const text = canon(request);
  const read = parseStored(text, readPlanRequest, "request");
  // The parser's path names a field of the format, never a value; the list index is dropped so the set stays closed.
  if (!read.ok) return { ok: false, code: "PLAN_REQUEST_REFUSED", field: read.path.replace(/\[[0-9]+\]/g, "") };
  return { ok: true, text };
}

/** The note for an act drafted from this rule's finding, or null when the rule has no template. */
export function noteFor(rule_id: string): string | null {
  return Object.hasOwn(NOTE_TEMPLATES, rule_id) ? (NOTE_TEMPLATES[rule_id] ?? null) : null;
}

export function isListenerPolicyPlan(plan: Obj): boolean {
  const items = plan.items;
  return Array.isArray(items) && items.length === 1 && (items[0] as Obj | null)?.action === LISTENER_POLICY_ACTION;
}

export function actNote(plan: Obj, evidence: Obj): string | null {
  return plan.intent !== "apply" || isListenerPolicyPlan(plan)
    ? typeof evidence.statement === "string"
      ? evidence.statement
      : null
    : noteFor(typeof evidence.rule_id === "string" ? evidence.rule_id : "");
}

export interface ActBodyInput {
  readonly instance_id: string;
  readonly hub_account_id: string;
  /** Epoch ms; written as whole UTC seconds. */
  readonly created_ms: number;
  /** The plan result exactly as the verifier wrote it, already read with readPlanResult. */
  readonly plan: Obj;
  /** The plan request's evidence, as the console wrote it. */
  readonly evidence: Obj;
  /** 16 random bytes; injected so a test can fix them. */
  readonly nonce?: Uint8Array;
  /** A drill: checked and authorised for real, and nothing changes. Defaults to false. */
  readonly drill?: boolean;
  /** An undo or renewal: the live act or plan the request named (its hash). Absent for a new act. */
  readonly act_ref?: string;
}

/**
 * The `DefendActBody` as canonical text: the plan embedded whole, the class it computed, and a life of 15 minutes
 * (standard) or 60 (critical). A new act's note is the rule's template; an undo's or renewal's is the approver's own
 * statement, and it names the act or plan it undoes or renews. Null when it cannot be drafted.
 */
export function actBodyText(p: ActBodyInput): string | null {
  const cls = p.plan.class;
  if (cls !== "standard" && cls !== "critical") return null;
  const intent = p.plan.intent;
  if (Object.hasOwn(p.plan, "refusal")) return null;
  if (intent !== "apply" && intent !== "revert" && intent !== "renew") return null;
  const ref = intent === "apply" ? null : (p.act_ref ?? null);
  if (intent !== "apply" && (ref === null || !/^[0-9a-f]{64}$/.test(ref))) return null;
  if (p.drill && isListenerPolicyPlan(p.plan)) return null;
  const note = actNote(p.plan, p.evidence);
  if (note === null) return null;
  const created = Math.floor(p.created_ms / 1000) * 1000;
  const body: Obj = {
    v: 1,
    ctx: DEFEND_CTX,
    kind: "defend.act",
    instance_id: p.instance_id,
    hub_account_id: p.hub_account_id,
    created: formatUtcSeconds(created),
    not_after: formatUtcSeconds(created + MAX_SPAN_S[cls] * 1000),
    nonce: Buffer.from(p.nonce ?? randomBytes(16)).toString("base64url"),
    note,
    intent,
    ...(ref === null ? {} : { act_ref: ref }),
    drill: p.drill === true,
    plan: p.plan,
    evidence: p.evidence,
    class: cls,
  };
  const text = canon(body);
  const parsed: Parsed<Obj> = parseStored(text, readActBody, "body");
  return parsed.ok ? text : null;
}

// ----: the response plan's console records. The console asks for a plan for a
//
// case (the proposal), reads back the plan the verifier built (`defend/plans/<plan_id>.json`, a ResponsePlan, no
// authority), and files the keeper's signature over the verifier's own bytes.

const CASE_PLAN_ASK_KEYS = Object.freeze([
  "v",
  "kind",
  "instance_id",
  "created",
  "actor_sub",
  "case_id",
  "case_sha256",
  "linked",
  "remainder_of",
]);
export const CASE_PLAN_ASK_KIND = "defend.case_plan_request";
export { MAX_LINKED_ASKED } from "./case-input.js";

const HEX64 = /^[0-9a-f]{64}$/;
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const ACTOR_ID = /^a\/[A-Za-z0-9_-]{1,64}$/;
const INSTANCE_ID = /^[a-z0-9-]{1,16}$/;
const SUB = /^[A-Za-z0-9@._:|+-]{1,128}$/;

export interface CasePlanAsk {
  readonly instance_id: string;
  /** Epoch ms; written as whole UTC seconds. */
  readonly created_ms: number;
  readonly actor_sub: string;
  readonly case_id: string;
  /** The case version the keeper looked at; the verifier builds from the newest and records both. */
  readonly case_sha256: string;
  /** Linked actors the keeper ticked: their steps are always held (5.). Sorted and distinct when written. */
  readonly linked: readonly string[];
  /** "Plan the remainder": the plan whose steps not done the new plan carries; null for a first plan. */
  readonly remainder_of: string | null;
  readonly resource?: CaseResourceAsk;
}

/** Reads a stored ask strictly: exact keys, every value by pattern. Null for anything else. */
export function readCasePlanAsk(v: Json | undefined): Obj | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Obj;
  const keys = Object.keys(o);
  const resource = o.kind === CASE_RESOURCE_ASK_KIND;
  const allowed = resource ? [...CASE_PLAN_ASK_KEYS, "resource"] : CASE_PLAN_ASK_KEYS;
  if (keys.length !== allowed.length || !keys.every((k) => allowed.includes(k))) return null;
  if (o.v !== 1 || (!resource && o.kind !== CASE_PLAN_ASK_KIND)) return null;
  const str = (x: Json | undefined, re: RegExp): boolean => typeof x === "string" && re.test(x);
  if (!str(o.instance_id, INSTANCE_ID) || !str(o.actor_sub, SUB)) return null;
  if (!str(o.case_id, HEX64) || !str(o.case_sha256, HEX64)) return null;
  if (typeof o.created !== "string" || parseUtcSeconds(o.created) === null) return null;
  if (o.remainder_of !== null && !str(o.remainder_of, ULID)) return null;
  const linked = o.linked;
  if (!Array.isArray(linked) || linked.length > MAX_LINKED_ASKED) return null;
  if (!linked.every((x) => str(x, ACTOR_ID))) return null;
  for (let i = 1; i < linked.length; i++) if (String(linked[i - 1]) >= String(linked[i])) return null;
  if (resource && (linked.length !== 0 || o.remainder_of !== null || readCaseResourceAsk(o.resource) === null))
    return null;
  return o;
}

/** The ask as canonical text, or null when its own reader would refuse it (a bad id, too many linked actors). */
export function casePlanAskText(a: CasePlanAsk): string | null {
  const linked = [...new Set(a.linked)].sort();
  const ask: Obj = {
    v: 1,
    kind: a.resource === undefined ? CASE_PLAN_ASK_KIND : CASE_RESOURCE_ASK_KIND,
    instance_id: a.instance_id,
    created: formatUtcSeconds(Math.floor(a.created_ms / 1000) * 1000),
    actor_sub: a.actor_sub,
    case_id: a.case_id,
    case_sha256: a.case_sha256,
    linked,
    remainder_of: a.remainder_of,
    ...(a.resource === undefined ? {} : { resource: { ...a.resource } }),
  };
  return readCasePlanAsk(ask) === null ? null : canon(ask);
}

/**
 * What the signer posts back for a plan: the plan it rendered, by id and by the hash it computed, and one signature. It
 * carries no body: the console files the verifier's own stored bytes, never the browser's.
 */
export interface PlanReply {
  readonly plan_id: string;
  readonly plan_hash: string;
  readonly sig: Obj;
}

/** Reads the signer's reply `{v:1, plan_id, plan_hash, sigs:[one webauthn signature]}`. Null for anything else. */
export function readPlanReply(record: string, max = 16 * 1024): PlanReply | null {
  if (typeof record !== "string" || record.length === 0 || record.length > max) return null;
  const p = parseStored(
    record,
    (v) => {
      if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("not an object");
      return v as Obj;
    },
    "reply",
  );
  if (!p.ok) return null;
  const r = p.value;
  if (Object.keys(r).sort().join(",") !== "plan_hash,plan_id,sigs,v" || r.v !== 1) return null;
  if (typeof r.plan_id !== "string" || !ULID.test(r.plan_id)) return null;
  if (typeof r.plan_hash !== "string" || !HEX64.test(r.plan_hash)) return null;
  if (!Array.isArray(r.sigs) || r.sigs.length !== 1) return null;
  const sig = parseStored(canon(r.sigs[0] as Json), readSignature, "sig");
  if (!sig.ok || sig.value.kind !== "webauthn") return null;
  return { plan_id: r.plan_id, plan_hash: r.plan_hash, sig: sig.value };
}

/**
 * The stored signed plan the judge reads (plan-judge.ts readStored): canonical `{plan, sigs}`, the plan as parsed from
 * the verifier's own canonical bytes.
 */
export function signedPlanText(plan: Json, sigs: readonly Obj[]): string {
  return canon({ plan, sigs: [...sigs] });
}
