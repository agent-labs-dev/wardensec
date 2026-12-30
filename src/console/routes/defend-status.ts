import type { FoldState } from "../../authority/kernel/fold.js";
import { wholeSecondNow } from "../../authority/time.js";
import { orderReviewedAt, ordersInForce } from "../../verifier/authority.js";
import { rehearsing } from "../../verifier/standing/night-watch.js";
import { deploymentLine, type ObservedDefend } from "../defend-deployment.js";
import type { readLive } from "../live-read.js";
import { snapOf } from "../live-read.js";
import { type PlanView, sentenceHtml } from "../model/cases.js";
import type { DefendCanonicalState } from "../model/verdict.js";
import { type DefendApproval, defendApprovalCard, defendStateStepsCard, type WaitingPlan } from "../pages/defend.js";
import { caseHeadline } from "../words/contain.js";
import { dateTimeWords } from "../words/when.js";

// Small readings the Defend page takes from the signed record and the live record.

/** The verifier's own reading of the standing orders in force now, and how many of them are still in rehearsal. */
export function signedOrdersNow(state: FoldState, now: number): { in_force: number; rehearsing: number } {
  const orders = ordersInForce(state, wholeSecondNow(now));
  return {
    in_force: orders.length,
    rehearsing: orders.filter((o) => rehearsing(o.order, o.effective_at, orderReviewedAt(o), now)).length,
  };
}

/** A drafted plan that no one has signed yet and that has not expired: the only kind that waits for a signature. */
export const waitsToSign = (p: PlanView, now: number): boolean =>
  p.execution.state === "drafted" && p.execution.signed_at === null && Date.parse(p.plan.expires_at) > now;

/** The Defend page while its deployment is not active: shared verdict, explicit state, numbered steps, and practice card. */
export const recoveryHtml = async (
  deployment: ObservedDefend,
  approval: DefendApproval,
  practice: Promise<string>,
  verdictHtml = "",
  canonicalState: DefendCanonicalState = deployment.kind === "read_failed"
    ? "read_failed"
    : deployment.kind === "absent" || deployment.kind === "requested"
      ? "licensed_not_deployed"
      : "deploying",
): Promise<string> =>
  `${verdictHtml}<h1>Defend</h1>${defendStateStepsCard(canonicalState, dateTimeWords(deployment.at))}${deploymentLine(deployment)}${defendApprovalCard(approval)}${await practice}`;

type LiveRead = Awaited<ReturnType<typeof readLive>> | null;

/** The response plans drafted and not yet signed, the soonest sign-by first, from the live record; null when unread. */
export function waitingPlans(read: LiveRead, now: number): WaitingPlan[] | null {
  if (read === null || read.kind === "unread") return null;
  const snap = snapOf(read);
  if (snap === null) return [];
  return snap.plans
    .filter((p) => waitsToSign(p, now))
    .map((p) => {
      const c = snap.cases.find((x) => x.case_id === p.case_id);
      return {
        plan_id: p.plan_id,
        case_id: p.case_id,
        headline_html: sentenceHtml(c === undefined ? p.title : caseHeadline(c)),
        steps: p.plan.steps.length,
        sign_by_ms: Date.parse(p.plan.expires_at),
      };
    })
    .sort((a, b) => a.sign_by_ms - b.sign_by_ms);
}
