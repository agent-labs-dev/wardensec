import type { RuntimePorts } from "../../agent/runtime.js";
import { AGENT_DENIED_CODES, AgentCallError, type ConverseInput } from "../../awslite/svc/bedrock-runtime.js";
import { ROUTE_PROOF_CODES, type RouteProofCode, type RouteProofMark } from "../../model/agent-memory.js";
import { type RunId, sha256Hex } from "../../model/primitives.js";
import type { AgentGrant } from "./ports.js";

// A model the grant allows only through a profile must refuse a direct call. A refusal, or a value not provable here,
// is carried per value; a throttle, an answer to the first proof of a value no earlier run read, and an open grant are
// proven again on the next run.

export const ROUTE_PROOF_DEADLINE_MS = 20_000;

// "unread": the memory could not be read, so the route is proven again.
export type PriorProof = RouteProofMark | null | "unread";

export interface RouteProofInput {
  readonly grant: AgentGrant;
  readonly hubRegion: string;
  readonly runId: RunId;
  readonly prior: PriorProof;
  readonly converse: RuntimePorts["converse"];
  readonly deadlineMs?: number;
}

export interface RouteProofAnswer {
  readonly mark: RouteProofMark;
  readonly fresh: boolean;
  // null after an open grant was found: no other model call this run.
  readonly converse: RuntimePorts["converse"] | null;
}

const FOUNDATION_MODEL =
  /^arn:aws(?:-[a-z]+)*:bedrock:([a-z]{2}(?:-[a-z]+)+-[0-9])::foundation-model\/[A-Za-z0-9._:-]{1,128}$/;
// Not read: tried again next run.
const NOT_READ: ReadonlySet<string> = new Set([
  "ThrottlingException",
  "ServiceUnavailableException",
  "ModelTimeoutException",
]);
const CODES: ReadonlySet<string> = new Set(ROUTE_PROOF_CODES);
const DENIED: ReadonlySet<string> = new Set(AGENT_DENIED_CODES);

const regionOf = (arn: string): string | null => FOUNDATION_MODEL.exec(arn)?.[1] ?? null;

export function routedValueSha256(routed: readonly string[]): string {
  return sha256Hex([...new Set(routed)].sort().join(","));
}

// An ARN in both lists is a direct route: the lists are checked here, not trusted.
export function routeProofTarget(
  grant: AgentGrant,
  hubRegion: string,
): { readonly arn: string } | { readonly reason: "NO_HUB_REGION_ROUTE" | "HUB_ROUTE_ON_DEMAND" } {
  const direct = new Set(grant.models);
  const here = [...new Set(grant.routed)].filter((a) => regionOf(a) === hubRegion).sort();
  const arn = here.find((a) => !direct.has(a));
  if (arn !== undefined) return { arn };
  return { reason: here.length === 0 ? "NO_HUB_REGION_ROUTE" : "HUB_ROUTE_ON_DEMAND" };
}

// No profile, one output token, a fixed one-character text.
export function routeProofProbe(arn: string): ConverseInput {
  return {
    modelId: arn,
    mode: "text",
    schema: { type: "object" },
    system: [{ kind: "text", text: "." }],
    messages: [{ role: "user", content: [{ kind: "text", text: "." }] }],
    maxTokens: 1,
  };
}

export function routeProofSelfCodes(mark: RouteProofMark): readonly "AGENT_ROUTE_OPEN"[] {
  return mark.outcome === "open" ? ["AGENT_ROUTE_OPEN"] : [];
}

type Outcome = Pick<RouteProofMark, "outcome" | "code">;

// Authorization is not documented to precede validation: other codes are neither outcome.
function outcomeOfError(e: unknown): Outcome {
  if (!(e instanceof AgentCallError)) return { outcome: "not_provable", code: "OtherError" };
  if (DENIED.has(e.code)) return { outcome: "held", code: e.code as RouteProofCode };
  if (e.awsCode === null && e.status === null) return { outcome: "not_read", code: "NoAnswer" };
  if (e.awsCode !== null && NOT_READ.has(e.awsCode)) return { outcome: "not_read", code: e.awsCode as RouteProofCode };
  const known = e.awsCode !== null && CODES.has(e.awsCode) && e.awsCode !== "AccessDeniedException";
  return { outcome: "not_provable", code: known ? (e.awsCode as RouteProofCode) : "OtherError" };
}

const TIMED_OUT = Symbol("timed out");

async function call(converse: RuntimePorts["converse"], arn: string, deadlineMs: number): Promise<Outcome> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<typeof TIMED_OUT>((resolve) => {
    timer = setTimeout(() => resolve(TIMED_OUT), deadlineMs);
  });
  try {
    const r = await Promise.race([converse(routeProofProbe(arn)), late]);
    if (r === TIMED_OUT) return { outcome: "not_read", code: "NoAnswer" };
    return { outcome: "open", code: "AGENT_ROUTE_OPEN" };
  } catch (e) {
    return outcomeOfError(e);
  } finally {
    clearTimeout(timer);
  }
}

// IAM and an endpoint policy take time to apply a change after it is read back
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html#troubleshoot_general_eventual-consistency,
// https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html), so a run that reads a new value can
// still be answered by the grant it replaced. A value is settled once an earlier run read it too; an unread record
// says nothing either way, so an answer then is read as open.
function settled(prior: PriorProof, routed_sha256: string): boolean {
  return prior === "unread" || (prior !== null && prior.routed_sha256 === routed_sha256);
}

export async function proveRoute(input: RouteProofInput): Promise<RouteProofAnswer> {
  const routed_sha256 = routedValueSha256(input.grant.routed);
  const prior = input.prior;
  if (
    prior !== null &&
    prior !== "unread" &&
    prior.routed_sha256 === routed_sha256 &&
    (prior.outcome === "held" || prior.outcome === "not_provable")
  ) {
    return { mark: prior, fresh: false, converse: input.converse };
  }
  const target = routeProofTarget(input.grant, input.hubRegion);
  if ("reason" in target) {
    const mark: RouteProofMark = {
      routed_sha256,
      outcome: "not_provable",
      code: target.reason,
      arn: null,
      run_id: input.runId,
    };
    return { mark, fresh: true, converse: input.converse };
  }
  const called = await call(input.converse, target.arn, input.deadlineMs ?? ROUTE_PROOF_DEADLINE_MS);
  const got: Outcome =
    called.outcome === "open" && !settled(prior, routed_sha256)
      ? { outcome: "not_read", code: "GRANT_UNSETTLED" }
      : called;
  const mark: RouteProofMark = { routed_sha256, ...got, arn: target.arn, run_id: input.runId };
  // Any answer leaves the run rules-only: the grant it found may be wider than the signed choice.
  return { mark, fresh: true, converse: called.outcome === "open" ? null : input.converse };
}
