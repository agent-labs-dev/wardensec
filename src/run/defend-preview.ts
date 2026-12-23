import { formatUtcSeconds } from "../authority/kernel/clock.js";
import { estate, type PreviewView, type Sentence, say } from "../console/model/cases.js";
import type { CaseForDefend, DefendActor, DefendEventRef, ExactTarget, StatementId } from "../defend/case-input.js";
import { BECAUSE_MAX, statementIdOf } from "../intel/planreq.js";
import type { EvidenceStore } from "../intel/store.js";
import type { Tid } from "../model/primitives.js";
import type { HandleTable } from "../normalise/handles.js";
import { actorTable, OFFERED_ACTS } from "../verifier/judge/actor-acts.js";
import { DEFAULT_LIMITS } from "../verifier/judge/limits.js";
import { identityOf } from "../verifier/judge/plan.js";
import { planParts } from "../verifier/judge/plan-parts.js";
import { buildProtectedSet } from "../verifier/judge/protect.js";
import { observationKey, type StepObservation } from "../verifier/judge/response-plan.js";
import type { DefendTarget } from "../verifier/parse.js";
import type { ArnIndex } from "./case-targets.js";
import type { CaseRecord } from "./steps/common.js";

// (WIRING-AUDIT-2): the locked Defend preview.

const PREVIEW_HUB = "000000000000";
const PREVIEW_BUILD = "0".repeat(64);
const PREVIEW_NONCE = "AAAAAAAAAAAAAAAAAAAAAA";
const PREVIEW_PLAN_ID = "00000000000000000000000000";
const MAX_EVENTS = 16;
const NO_PROTECTED = buildProtectedSet({
  wardensec: [],
  deploy: [],
  installer: [],
  customer: [],
  breakglass: [],
  deploy_assumers: [],
  instances: [],
  buckets: [],
  k8s_uids: [],
});

function eventRefsOf(evidence: readonly string[], store: EvidenceStore): DefendEventRef[] {
  const out: DefendEventRef[] = [];
  for (const ref of evidence) {
    if (!ref.startsWith("t/") || out.length >= MAX_EVENTS) continue;
    const e = store.events.get(ref as Tid);
    if (e !== undefined) out.push({ account: e.account, region: e.region, event_id: ref.slice(2) });
  }
  return out;
}

/** An intel instant as the case input holds it: whole seconds, UTC (the case input's reader refuses anything else). */
const sec = (iso: string): string => formatUtcSeconds(Math.floor(Date.parse(iso) / 1000) * 1000);

/** The case as Defend reads it (src/defend/case-input.ts), from the run's case record and the exact targets. */
export function caseForDefendOf(
  r: CaseRecord,
  exact: Readonly<Record<string, ExactTarget>>,
  store: EvidenceStore,
  index?: ArnIndex | null,
  admins?: ReadonlyMap<string, readonly DefendTarget[]>,
): CaseForDefend {
  if (r.case.origin === "model-found") throw new Error("Model-found cases are advisory");
  const req = r.plan_request;
  const named = new Map<string, Set<StatementId>>();
  for (const [i, item] of (req?.requests ?? []).entries()) {
    const s = named.get(item.actor_id) ?? new Set<StatementId>();
    for (const id of req?.because[i] ?? []) s.add(id as StatementId);
    named.set(item.actor_id, s);
  }
  // Kubernetes actions require a live read in the verifier. Cite the case's own finding even without a draft.
  for (const a of r.case.actors) {
    if (!exact[a.actor_id]?.kind.startsWith("k8s.")) continue;
    const statements = named.get(a.actor_id) ?? new Set<StatementId>();
    if (statements.size >= BECAUSE_MAX) continue;
    for (const id of r.case.findings) {
      const cite = store.findings.get(id)?.evidence.find((c) => a.evidence.includes(c.ref));
      if (!cite) continue;
      statements.add(
        statementIdOf({
          t: exact[a.actor_id]?.kind === "k8s.pod" ? "pod_finding" : "workload_finding",
          finding_id: id,
          ref: cite.ref,
          ahash: cite.ahash_at_eval,
        }),
      );
      named.set(a.actor_id, statements);
      break;
    }
  }
  const quarantined = new Set(
    (req?.requests ?? []).filter((x) => x.action.endsWith(".quarantine")).map((x) => x.actor_id),
  );
  const actors: DefendActor[] = r.case.actors.map((a) => ({
    actor_id: a.actor_id,
    kind: a.kind,
    entry: a.entry,
    role_in_case: a.role_in_case,
    ...(a.generation === undefined ? {} : { generation: a.generation }),
    first_seen: sec(a.first_seen),
    last_seen: sec(a.last_seen),
    exact: Object.hasOwn(exact, a.actor_id) ? (exact[a.actor_id] as ExactTarget) : null,
    facts: {
      created_by: null,
      created_at: null,
      // A's shared-role test passed exactly when the request quarantines the role (src/intel/planreq.ts).
      shared_role_test_passed: quarantined.has(a.actor_id),
      acting_itself: false,
      source_credential: null,
      keys_used: [],
      via_endpoint: a.evidence.some((t) => store.events.get(t as Tid)?.vpc_endpoint === true),
      can_create_or_assume: false,
    },
    because: { statement_ids: [...(named.get(a.actor_id) ?? [])].sort(), events: eventRefsOf(a.evidence, store) },
    keeper_added: false,
  }));
  const accounts = new Set<string>();
  for (const { exact: x } of actors) {
    if (!x || x.kind === "ip") continue;
    const target = x.kind === "sts.session" ? x.issuer : x.target;
    if (typeof target.account === "string") accounts.add(target.account);
    if ("role" in x && typeof x.role?.account === "string") accounts.add(x.role.account);
  }
  const candidates = [...accounts]
    .flatMap((account) => admins?.get(account) ?? [])
    .sort((a, b) => String(a.arn).localeCompare(String(b.arn)));
  const entries = new Map<string, DefendTarget>();
  for (const a of actors)
    for (const ref of a.because.events) {
      if (!index || entries.size >= 40) break;
      const e = store.events.get(`t/${ref.event_id}` as Tid);
      const target = e && index.scan.entryForCall(e);
      if (target) entries.set(String(target.arn), target);
    }
  return {
    ...(entries.size ? { access_entries: [...entries.values()] } : {}),
    ...(candidates.length && candidates.length <= 40 ? { admin_candidates: candidates } : {}),
    case_id: r.case.case_id,
    case_sha256: r.case_sha256,
    status: r.case.status,
    updated_at: sec(r.case.updated_at),
    actors,
    request:
      req === null
        ? null
        : {
            built_at: sec(req.built_at),
            urgency: req.urgency,
            items: req.requests.map((x, i) => ({
              act: x.action,
              actor_id: x.actor_id,
              statement_ids: [...(req.because[i] ?? [])] as StatementId[],
            })),
          },
  };
}

/** The scanner's observation of a target it holds in inventory: nothing read live, so nothing dry-run. */
function previewObservation(t: DefendTarget, at: string, vpc_id?: string): StepObservation {
  return {
    observed: {
      identity: identityOf(t),
      prior: {},
      blast: {},
      caveats: [],
      partial: true,
      ...(vpc_id === undefined ? {} : { vpc_id }),
    },
    // The plan record has no "not run"; the projection below never carries this placeholder anywhere.
    dry_run: { method: "live_reread", outcome: "would_succeed", at },
  };
}

export interface PreviewInput {
  readonly record: CaseRecord;
  readonly exact: Readonly<Record<string, ExactTarget>>;
  readonly index: ArnIndex;
  readonly store: EvidenceStore;
  readonly handles: Pick<HandleTable, "expand">;
  readonly instance_id: string;
  /** Epoch ms of the run's clock. */
  readonly now_ms: number;
}

function accountOfTarget(t: DefendTarget): string {
  return t.cloud === "aws" ? String(t.account) : (String(t.cluster_arn).split(":")[4] ?? "");
}

function targetName(t: DefendTarget, byArn: ReadonlyMap<string, string>, handles: PreviewInput["handles"]) {
  const handle = byArn.get(String(t.arn));
  const shown = handle === undefined ? undefined : handles.expand(handle)?.display.text;
  const raw = shown === undefined || shown.length === 0 ? String(t.arn) : shown;
  return estate(Array.from(raw).slice(0, 120).join(""));
}

/**
 * The plan Defend would run for this case, in parts when one plan cannot hold it; [] when it would plan nothing (no
 * open case, no exact target in inventory, or every step protected). Pure; never throws for a case it cannot plan.
 */
export function previewPlansOf(p: PreviewInput): PreviewView[] {
  const r = p.record;
  if (r.case.origin === "model-found" || (r.case.status !== "active_attack" && r.case.status !== "suspected"))
    return [];
  const c = caseForDefendOf(r, p.exact, p.store);
  if (!c.actors.some((a) => a.exact !== null)) return [];
  const now = formatUtcSeconds(Math.floor(p.now_ms / 1000) * 1000);
  const inventory = new Set([...p.index.byHash.values()].filter((v) => v.inventory).map((v) => v.arn));
  const byArn = new Map([...p.index.byHash.values()].map((v) => [v.arn, v.handle]));
  const base = {
    inventory: { roles: new Map(), users: new Map(), instances: new Map() },
    available: OFFERED_ACTS,
    block_sets: { v4: null, v6: null },
    addresses: { own: [], keepers: [] },
  } as const;
  const observations = new Map<string, StepObservation>();
  for (const row of actorTable(c, base)) {
    for (const { act, target } of row.acts) {
      if (target.cloud === "aws" && inventory.has(String(target.arn))) {
        observations.set(observationKey(act, target), previewObservation(target, now));
      }
    }
  }
  for (const item of r.plan_request?.requests ?? []) {
    if (item.action !== "aws.ec2.instance.isolate") continue;
    const exact = p.exact[item.actor_id];
    if (exact?.kind === "ec2.instance") {
      observations.set(observationKey(item.action, item.target), previewObservation(item.target, now, exact.vpc_id));
    }
  }
  if (observations.size === 0) return [];
  const events = new Map<string, "confirmed">();
  for (const a of c.actors) for (const e of a.because.events) events.set(e.event_id, "confirmed");
  let out: ReturnType<typeof planParts>;
  try {
    out = planParts({
      ids: () => ({ plan_id: PREVIEW_PLAN_ID, nonce: PREVIEW_NONCE }),
      instance_id: p.instance_id,
      hub_account_id: PREVIEW_HUB,
      verifier_build: PREVIEW_BUILD,
      drill: false,
      now,
      case: c,
      edges: [],
      ...base,
      observations,
      limits: DEFAULT_LIMITS,
      signed: { crown_jewel_accounts: [], raise_class: [] },
      protected: NO_PROTECTED,
      admins: new Map(),
      events,
    });
  } catch {
    return [];
  }
  if (!out.ok) return [];
  return out.parts.map((part) => {
    const title: Sentence =
      part.parts === 1
        ? say`The plan Defend would run for this case.`
        : say`Part ${part.part} of ${part.parts} of the plan Defend would run for this case.`;
    return {
      case_id: r.case.case_id,
      part: part.part,
      parts: part.parts,
      title,
      signable: false as const,
      steps: part.plan.steps.slice(0, 60).map((s) => ({
        n: s.n,
        stage: s.stage,
        act: s.act,
        target: targetName(s.target, byArn, p.handles),
        account: accountOfTarget(s.target),
        tranche: s.tranche,
        time_box_s: s.time_box_s,
        dry_run: "not_run" as const,
        check: "live_before_act" as const,
      })),
    };
  });
}
