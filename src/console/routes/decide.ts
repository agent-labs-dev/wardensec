import { renderRefusal, renderReview } from "../pages/review.js";
import { type DecideTarget, type Draft, draftForRun, type Outcome, runDecideFormFrom, targetPaths } from "../review.js";
import { requestRun } from "../runrequest.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";

// "Run a scan now": the console drafts a run request, the signer shows what the passkey will sign and posts the
// signature back here.

const RUN: DecideTarget = { kind: "run" };

async function review(ctx: RequestContext, target: DecideTarget, outcome: Outcome<Draft>): Promise<ConsoleResponse> {
  return outcome.ok ? await renderReview(ctx, outcome.value) : renderRefusal(ctx, target, outcome.refusal, "draft");
}

export const DECIDE_ROUTES: Route[] = [
  // "Run a scan now" (src/console/runrequest.ts).
  {
    method: "POST",
    pattern: /^\/runs\/request$/,
    template: "/runs/request",
    role: "keeper",
    form: targetPaths(RUN).draftForm,
    handle: (ctx) => Promise.resolve(review(ctx, RUN, draftForRun(ctx))),
  },
  {
    method: "POST",
    pattern: /^\/runs\/decide$/,
    template: "/runs/decide",
    role: "keeper",
    origin: "signer",
    form: (_p, form) => runDecideFormFrom(form),
    handle: (ctx) => requestRun(ctx),
  },
];
