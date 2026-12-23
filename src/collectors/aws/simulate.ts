import { SimulatePrincipalPolicyCommand } from "@aws-sdk/client-iam";
import { z } from "zod";
import type { AccountId } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { jsonReady, pageDigest, withoutMetadata } from "./json.js";
import { pageMarker, sendOnce } from "./paginate.js";
import type { CollectorDeps, ScopeContext } from "./types.js";

// iam:SimulatePrincipalPolicy for blast radius. Every call goes through the collectors' limiter, retry, call
// budget and deadline, and a refusal is an answer, never a throw.

const API = "iam:SimulatePrincipalPolicy";
const MAX_PAGES = 10;

/** One request, exactly as sent (blast.ts `SimRequest`). */
export interface SimRequestIn {
  readonly principal_arn: string;
  readonly actions: readonly string[];
  readonly resource_arns: readonly string[];
}

/** The decision of one evaluated pair, in AWS's words (blast.ts `RawPairDecision`). */
export interface PairDecision {
  readonly action: string;
  readonly resource: string;
  readonly decision: string;
  readonly missing_context: boolean;
}

/** What came back (blast.ts `SimRun`), plus the calls it cost. */
export interface SimRunResult {
  readonly ok: boolean;
  readonly decisions: readonly PairDecision[];
  readonly page_digests: readonly string[];
  readonly calls: number;
}

const Decision = z.string().max(32);
const ResourceResult = z.looseObject({
  EvalResourceName: z.string().max(2048),
  EvalResourceDecision: Decision,
  MissingContextValues: z.array(z.string().max(256)).max(64).optional(),
});
const EvaluationResult = z.looseObject({
  EvalActionName: z.string().max(128),
  EvalResourceName: z.string().max(2048).optional(),
  EvalDecision: Decision,
  MissingContextValues: z.array(z.string().max(256)).max(64).optional(),
  ResourceSpecificResults: z.array(ResourceResult).max(64).optional(),
});
const SimulationPage = z.looseObject({
  EvaluationResults: z.array(EvaluationResult).max(1000).optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().max(4096).optional(),
});
type SimulationPage = z.infer<typeof SimulationPage>;

/** Each evaluated (action, resource) pair of one page, resource-specific results first when AWS gives them. */
export function pageDecisions(page: SimulationPage): PairDecision[] {
  const out: PairDecision[] = [];
  for (const r of page.EvaluationResults ?? []) {
    const actionMissing = (r.MissingContextValues ?? []).length > 0;
    if (r.ResourceSpecificResults !== undefined && r.ResourceSpecificResults.length > 0) {
      for (const rr of r.ResourceSpecificResults)
        out.push({
          action: r.EvalActionName,
          resource: rr.EvalResourceName,
          decision: rr.EvalResourceDecision,
          missing_context: actionMissing || (rr.MissingContextValues ?? []).length > 0,
        });
    } else if (r.EvalResourceName !== undefined) {
      out.push({
        action: r.EvalActionName,
        resource: r.EvalResourceName,
        decision: r.EvalDecision,
        missing_context: actionMissing,
      });
    }
  }
  return out;
}

/** Sends one plan's requests from `account`'s client, following each Marker. Never throws. */
export async function runSimRequests(
  ctx: ScopeContext,
  deps: Pick<CollectorDeps, "clients">,
  account: AccountId,
  requests: readonly SimRequestIn[],
  signal?: AbortSignal,
): Promise<SimRunResult> {
  const receipt = new ReceiptBuilder("iam", { account, region: "global" }, ctx.clock);
  const decisions: PairDecision[] = [];
  const digests: string[] = [];
  const fail = (): SimRunResult => ({ ok: false, decisions: [], page_digests: [], calls: receipt.counts.api_calls });
  if (requests.length === 0) return { ok: true, decisions, page_digests: digests, calls: 0 };
  if (!/^[0-9]{12}$/.test(account) || requests.some((r) => r.principal_arn.split(":")[4] !== account)) return fail();
  const client = deps.clients.iam(account);
  const scope = signal === undefined ? ctx : { ...ctx, signal };
  for (const req of requests) {
    const seen = new Set<string>();
    let marker: string | undefined;
    for (let page = 0; ; page += 1) {
      if (page >= MAX_PAGES) return fail();
      const sent = await sendOnce(scope, receipt, "iam", {
        api: API,
        send: () => {
          scope.signal?.throwIfAborted();
          return client.send(
            new SimulatePrincipalPolicyCommand(input(req, marker)),
            scope.signal ? { abortSignal: scope.signal } : {},
          );
        },
      });
      if (!sent.ok) return fail();
      const body = jsonReady(withoutMetadata(sent.out));
      const parsed = SimulationPage.safeParse(body);
      if (!parsed.success) return fail();
      digests.push(pageDigest(body));
      decisions.push(...pageDecisions(parsed.data));
      const next = pageMarker(parsed.data.IsTruncated, parsed.data.Marker);
      if (next === undefined) break;
      if (next === null || seen.has(next)) return fail();
      seen.add(next);
      marker = next;
    }
  }
  return { ok: true, decisions, page_digests: digests, calls: receipt.counts.api_calls };
}

function input(req: SimRequestIn, marker: string | undefined) {
  return {
    PolicySourceArn: req.principal_arn,
    ActionNames: [...req.actions],
    ResourceArns: [...req.resource_arns],
    ...(marker === undefined ? {} : { Marker: marker }),
  };
}
