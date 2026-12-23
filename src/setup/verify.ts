import { isAccessDenied } from "../install/aws.js";
import { AwsCallError, type AwsCaller, failedWith } from "../install/aws-call.js";
import type { CheckResult } from "../install/checks/types.js";
import { R3 } from "../install/copy.js";
import type { Act, ActId, ActState, Verifier } from "./act.js";
import { type Cursor, cursorFor } from "./act.js";
import { ACT } from "./act-record.js";
import { type Plan, type Rederivation, rederivePlan } from "./plan.js";
import { DescribeStacksOut } from "./watch.js";

// Verification. **Verification never reads the call's own result.** Each act names a `verifiedBy` row and verification
// is that row's `run` from `src/install/checks/r01-address.ts` … `r14-finish.ts` returning `done`.

// A row's answer, or R0's, in the shape every row already returns.
export type ActResult = Omit<CheckResult, "id"> & { id: Verifier };
export type ActRunner = (verifier: Verifier) => Promise<ActResult>;

export type VerifyVerdict =
  // The estate says the act is done.
  | { verdict: "verified"; result: ActResult }
  // AWS says this does not apply here.
  | { verdict: "not_needed"; result: ActResult }
  // Still settling. Not a failure; a re-run resumes here.
  | { verdict: "pending"; result: ActResult }
  // A person's promise, not a reading. A waiver never verifies an act.
  | { verdict: "waived"; result: ActResult }
  | { verdict: "failed"; result: ActResult }
  // The row could not be run or answered for another row. Never reported as done, never reported as failed.
  | { verdict: "unverifiable"; reason: string };

function unverifiable(reason: string): VerifyVerdict {
  return { verdict: "unverifiable", reason };
}

export async function verifyAct(act: Act, run: ActRunner): Promise<VerifyVerdict> {
  let result: ActResult;
  try {
    result = await run(act.verifiedBy);
  } catch (e) {
    if (isAccessDenied(e)) {
      return unverifiable(
        `${act.id} cannot be verified: your session may not ${e.service}:${e.action}. AWS said ${e.code}. The step may or may not have landed — nothing here says which.`,
      );
    }
    if (e instanceof AwsCallError) {
      return unverifiable(`${act.id} cannot be verified: ${e.service}:${e.action} ${failedWith(e)}`);
    }
    return unverifiable(`${act.id} cannot be verified: ${act.verifiedBy} could not be run`);
  }
  if (result.id !== act.verifiedBy) {
    return unverifiable(`${act.id} names ${act.verifiedBy} and the checklist answered for ${result.id}`);
  }
  switch (result.status) {
    case "done":
      return { verdict: "verified", result };
    case "not_needed":
      return act.optional ? { verdict: "not_needed", result } : { verdict: "failed", result };
    case "unavailable":
      return unverifiable(result.summary);
    case "waiting":
      return { verdict: "pending", result };
    case "waived":
      return { verdict: "waived", result };
    default:
      return { verdict: "failed", result };
  }
}

// What a verdict means for the cursor. Only a reading settles an act: a waiver and a pending row both leave it open, so
// a resumed install comes back to them rather than walking past.
export function stateOf(verdict: VerifyVerdict): ActState {
  return verdict.verdict === "verified" || verdict.verdict === "not_needed" ? "verified" : "pending";
}

// A Defend act the plan holds on R3: its own stacks are not what R3 found.
const DEFEND_ACTS: ReadonlySet<string> = new Set([ACT.defend, ACT.defendHands, ACT.defendClusters]);
const defendOnR3 = (act: Act): boolean => act.verifiedBy === "R3" && DEFEND_ACTS.has(act.id);

const COPY_INDENT = "    ";

export function verifySentence(act: Act, verdict: VerifyVerdict): string {
  switch (verdict.verdict) {
    case "verified":
      return `${act.id} verified by ${act.verifiedBy}: ${verdict.result.summary}`;
    case "not_needed":
      return `${act.id} is not needed here — ${act.verifiedBy}: ${verdict.result.summary}`;
    case "pending": {
      const { summary, evidence, id } = verdict.result;
      const proof =
        id === "R1"
          ? evidence
              .filter((e) => e.label === "Route 53")
              .map((e) => e.value)
              .join("")
          : "";
      return `${act.id} is not finished yet — ${act.verifiedBy} is still waiting: ${summary}${proof && !summary.includes(proof) ? ` ${proof}` : ""}`;
    }
    case "waived":
      return `${act.id} is waived, not verified. A waiver is someone's promise; ${act.verifiedBy} read nothing that says this is done.`;
    case "failed": {
      const { summary, fix } = verdict.result;
      // Each sentence once, then each command it lacks on a line of its own.
      const text = fix === undefined || summary.includes(fix.text) ? "" : ` — ${fix.text}`;
      const said = `${summary}${text}`;
      const copy = (fix?.copy ?? "")
        .split("\n")
        .filter((line) => line !== "" && !said.includes(line))
        .map((line) => `\n${COPY_INDENT}${line}`)
        .join("");
      return `${act.id} is NOT done — ${act.verifiedBy}: ${summary}${text}${defendOnR3(act) ? ` ${R3.defendWaits}` : ""}${copy}`;
    }
    case "unverifiable":
      return verdict.reason;
  }
}

export interface Survey {
  states: ReadonlyMap<ActId, ActState>;
  verdicts: ReadonlyMap<ActId, VerifyVerdict>;
  cursor: Cursor;
}

// The cursor is COMPUTED FROM THE ESTATE, never stored.
export async function surveyActs(
  acts: readonly Act[],
  run: ActRunner,
  skipped: ReadonlySet<ActId> = new Set(),
): Promise<Survey> {
  const answers = new Map<Verifier, Promise<ActResult>>();
  const once: ActRunner = (row) => {
    const pending = answers.get(row) ?? run(row);
    answers.set(row, pending);
    return pending;
  };
  const states = new Map<ActId, ActState>();
  const verdicts = new Map<ActId, VerifyVerdict>();
  const results = await Promise.all(
    acts.map(async (act) => (skipped.has(act.id) ? null : ([act, await verifyAct(act, once)] as const))),
  );
  for (const act of acts) if (skipped.has(act.id)) states.set(act.id, "skipped");
  for (const entry of results) {
    if (entry === null) continue;
    const [act, verdict] = entry;
    verdicts.set(act.id, verdict);
    states.set(act.id, stateOf(verdict));
  }
  return { states, verdicts, cursor: cursorFor(acts, states) };
}

// ---- the second reading: the plan, re-derived ----

// graft. Both plan values are load-bearing, and neither is the caller's to supply.
export async function rederiveFromEstate(
  aws: AwsCaller,
  plan: Plan,
  templateDefaulted: ReadonlySet<string> = new Set(),
): Promise<Rederivation> {
  const described = await aws.call(
    "cloudformation",
    "DescribeStacks",
    { StackName: plan.stack_name },
    DescribeStacksOut,
    { region: plan.region },
  );
  const first = (described.Stacks ?? [])[0];
  return rederivePlan(plan, first?.Parameters ?? [], templateDefaulted);
}
