import { type CaseResourceAsk, CREATED_RESOURCE_ACTS, MAX_LINKED_ASKED } from "../../defend/case-input.js";
import { actionOf } from "../../verifier/actions/table.js";
import type { ResponsePlan } from "../../verifier/plan/records.js";
import { currentCase } from "../authority/case-forms.js";
import type { ObservedDefend } from "../defend-deployment.js";
import { formValue } from "../http.js";
import type { RequestContext } from "../types.js";
import { type Case, type LiveSnapshot, type PlanView, type PreviewView, planIn } from "./cases.js";

type Scan = NonNullable<Case["response"]["scan"]>;

type WatchResponse = {
  readonly mode: "watch";
  readonly state: "complete" | "partial" | "unavailable" | "empty";
  readonly at: string | null;
  readonly parts: readonly PreviewView[];
  readonly actions: number;
};

export type CaseResponseFacts =
  | WatchResponse
  | { readonly mode: "defend"; readonly state: "waiting"; readonly steps: number }
  | { readonly mode: "defend"; readonly state: "preparing" | "none" | "recorded" }
  | { readonly mode: "unknown" };

export function caseResponseOf(input: {
  readonly caseId: string;
  readonly scan: Scan | undefined;
  readonly previews: readonly PreviewView[];
  readonly plans: readonly PlanView[];
  readonly request: boolean;
  readonly now: number;
  readonly deployment?: ObservedDefend | null;
}): CaseResponseFacts {
  const parts = input.previews.filter((p) => p.case_id === input.caseId);
  if (input.scan?.mode === "watch" || (input.scan === undefined && parts.length > 0)) {
    const actions = parts.reduce((total, part) => total + part.steps.length, 0);
    const shown = new Set(parts.map((p) => p.part)).size;
    const state =
      shown === 0
        ? input.scan?.preview === "empty"
          ? "empty"
          : "unavailable"
        : parts.some((p) => p.parts > shown)
          ? "partial"
          : "complete";
    return { mode: "watch", state, at: input.scan?.at ?? null, parts, actions };
  }
  const waiting = input.plans.find(
    (p) =>
      p.execution.state === "drafted" && p.execution.signed_at === null && Date.parse(p.plan.expires_at) > input.now,
  );
  if (waiting !== undefined) return { mode: "defend", state: "waiting", steps: waiting.plan.steps.length };
  if (input.plans.length > 0) return { mode: "defend", state: "recorded" };
  if (input.deployment != null && input.deployment.kind !== "active") return { mode: "unknown" };
  if (input.request) return { mode: "defend", state: "preparing" };
  return input.scan?.mode === "defend" ? { mode: "defend", state: "none" } : { mode: "unknown" };
}

export function casePlansOf(snap: LiveSnapshot, c: Case): PlanView[] {
  return [c.response.contain_plan_id, c.response.secure_plan_id].flatMap((id) => {
    const plan = id === null ? null : planIn(snap, id);
    return plan?.case_id === c.case_id ? [plan] : [];
  });
}

export function caseResponseIn(
  snap: LiveSnapshot,
  c: Case,
  now = Date.parse(snap.at),
  deployment: ObservedDefend | null = null,
): CaseResponseFacts {
  return caseResponseOf({
    caseId: c.case_id,
    scan: c.response.scan,
    previews: snap.previews ?? [],
    plans: casePlansOf(snap, c),
    request: c.response.state === "preparing",
    now,
    deployment,
  });
}

export function defendCaseCoverage(snap: LiveSnapshot | null, now: number) {
  if (snap === null) return null;
  const open = snap.cases.filter((c) => c.status !== "closed");
  const attacks = open.filter((c) => c.status === "active_attack");
  return {
    open: open.length,
    waiting: open.filter((c) => {
      const response = caseResponseIn(snap, c, now);
      return response.mode === "defend" && response.state === "waiting";
    }).length,
    attacks: attacks.length,
    firstAttack: attacks[0]?.case_id ?? null,
  };
}

/** The creation records shown on this case. The verifier checks them against its own CloudTrail intake. */
export function caseCreationOffers(c: Case) {
  if (c.status !== "active_attack" && c.status !== "suspected") return [];
  const lineage = new Map(
    c.actors
      .filter((actor) => actor.entry === "lineage" && actor.kind === "principal")
      .map((actor) => [actor.actor_id, actor]),
  );
  return c.evidence
    .flatMap((row) => {
      if (
        row.source !== "cloudtrail" ||
        row.event_id === null ||
        !row.fields.some(
          ({ field, value }) =>
            (field === "outcome" && value.estate === "succeeded") ||
            (row.name === "CreateRole" && field === "roleName"),
        )
      )
        return [];
      const act =
        row.name === "CreateRole"
          ? CREATED_RESOURCE_ACTS.CreateRole
          : row.name === "CreateUser"
            ? CREATED_RESOURCE_ACTS.CreateUser
            : null;
      if (act === null) return [];
      const creator = row.actor_ids.flatMap((id) => {
        const actor = lineage.get(id);
        return actor === undefined ? [] : [actor];
      });
      const action = actionOf(act);
      if (creator.length !== 1 || creator[0] === undefined || action === null) return [];
      return [{ event: row, event_id: row.event_id, creator: creator[0], act, time_box_s: action.boxes.default_s }];
    })
    .slice(0, 16);
}

export function isCreatedResourcePlan(plan: ResponsePlan): boolean {
  return plan.steps.length === 1 && plan.steps[0]?.actor_ids[0]?.startsWith("a/created-") === true;
}

const HEX64 = /^[0-9a-f]{64}$/;

export async function caseResponseAsk(ctx: RequestContext) {
  const form = ctx.req.form;
  const case_id = formValue(form, "case_id", 64) ?? "";
  const case_sha256 = formValue(form, "case_sha256", 64) ?? "";
  const remainder = form?.getAll("remainder_of") ?? [];
  const linked = form?.getAll("linked") ?? [];
  if (
    !HEX64.test(case_id) ||
    !HEX64.test(case_sha256) ||
    linked.length > MAX_LINKED_ASKED ||
    linked.some((id) => id.length > 80) ||
    remainder.length > 1
  )
    return {
      ok: false,
      status: 400,
      text: "This ask does not name one case and its version. Nothing was written.",
    } as const;
  const base = { case_id, case_sha256, linked, remainder_of: remainder[0] ?? null };
  const event = form?.getAll("creation_event") ?? [];
  if (event.length === 0) return { ok: true, ask: base } as const;
  const current = await currentCase(ctx, case_id);
  const offered =
    current.ok && current.sha === case_sha256
      ? caseCreationOffers(current.view).find(({ event_id }) => event_id === event[0])
      : undefined;
  if (event.length !== 1 || linked.length !== 0 || remainder.length !== 0 || offered === undefined)
    return {
      ok: false,
      status: 409,
      text: "The current case does not offer this creation record. Reload the case and try again.",
    } as const;
  const resource: CaseResourceAsk = { event_id: offered.event_id, time_box_s: offered.time_box_s };
  return { ok: true, ask: { ...base, resource } } as const;
}
