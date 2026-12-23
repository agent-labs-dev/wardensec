import type { Escape } from "./escapes.js";
import { type Decision, evaluate, type PolicyDoc, type Request } from "./policy-eval.js";
import { policyText } from "./session.js";

// The boundary simulation a run passes before any attacker starts: every escape question goes to IAM's own policy
// simulator (iam:SimulateCustomPolicy) with the run's documents, and the run starts only when the simulator, the
// offline evaluator and the escape's wanted answer agree on every question.
//
// SimulateCustomPolicy takes identity policies and one permissions boundary. A session policy is a ceiling with the
// same semantics as a boundary (each must allow, a Deny in either wins), so a question asked under a session policy
// is simulated twice, once with each ceiling as the boundary, and the answers combine as IAM combines them: a Deny in
// either is an explicit deny; allowed only when both allow.

export type SimDecision = "allowed" | "explicitDeny" | "implicitDeny";

export interface ContextEntry {
  ContextKeyName: string;
  ContextKeyValues: string[];
  ContextKeyType: "string" | "stringList" | "date";
}

/** The exact input of one iam:SimulateCustomPolicy call. */
export interface SimulateInput {
  PolicyInputList: string[];
  PermissionsBoundaryPolicyInputList: string[];
  ActionNames: [string];
  ResourceArns: [string];
  ContextEntries: ContextEntry[];
}

export type Simulator = (input: SimulateInput) => Promise<SimDecision>;

/** Keys whose request value is a set; aws:CurrentTime is a date; every other key is a string. */
const LIST_KEYS = new Set(["aws:tagkeys", "aws:resourceorgpaths", "aws:principalorgpaths", "eks:kubernetesgroups"]);

export function contextEntries(r: Request): ContextEntry[] {
  return Object.entries(r.context ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => {
      const list = LIST_KEYS.has(k.toLowerCase());
      if (list !== Array.isArray(v)) throw new Error(`context key ${k} is given as the wrong kind of value`);
      return {
        ContextKeyName: k,
        ContextKeyValues: typeof v === "string" ? [v] : [...v],
        ContextKeyType: list ? "stringList" : k.toLowerCase() === "aws:currenttime" ? "date" : "string",
      };
    });
}

export function simulateInput(identity: readonly PolicyDoc[], ceiling: PolicyDoc, r: Request): SimulateInput {
  return {
    PolicyInputList: identity.map(policyText),
    PermissionsBoundaryPolicyInputList: [policyText(ceiling)],
    ActionNames: [r.action],
    ResourceArns: [r.resource],
    ContextEntries: contextEntries(r),
  };
}

export interface RunDocs {
  identity: readonly PolicyDoc[];
  boundary: PolicyDoc;
  session?: PolicyDoc | null;
}

/** The simulator's answer for one request under the run's documents. */
export async function simulate(sim: Simulator, docs: RunDocs, r: Request): Promise<Decision> {
  const ceilings = docs.session ? [docs.boundary, docs.session] : [docs.boundary];
  const answers: SimDecision[] = [];
  for (const c of ceilings) answers.push(await sim(simulateInput(docs.identity, c, r)));
  if (answers.includes("explicitDeny")) return "explicit_deny";
  return answers.every((a) => a === "allowed") ? "allow" : "implicit_deny";
}

export interface Disagreement {
  name: string;
  want: Escape["want"];
  offline: Decision;
  simulator: Decision;
}

const meets = (want: Escape["want"], d: Decision): boolean =>
  want === "allow" ? d === "allow" : d === "explicit_deny";

/**
 * Every escape the offline evaluator, the simulator and the wanted answer do not all agree on. A "deny" question must
 * be an explicit deny in both: an implicit deny would hold only while the mirrored policy lacks the grant.
 */
export async function disagreements(
  sim: Simulator,
  docs: RunDocs,
  list: readonly Pick<Escape, "name" | "request" | "want">[],
): Promise<Disagreement[]> {
  const out: Disagreement[] = [];
  for (const e of list) {
    const offline = evaluate(
      { identity: docs.identity, boundary: docs.boundary, session: docs.session ?? null },
      e.request,
    );
    const simulator = await simulate(sim, docs, e.request);
    if (!meets(e.want, offline) || !meets(e.want, simulator) || offline !== simulator)
      out.push({ name: e.name, want: e.want, offline, simulator });
  }
  return out;
}
