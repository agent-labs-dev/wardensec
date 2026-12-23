// The session policy as AWS applies it, for the Defend tests. A caller assumed with an inline session policy
// may make only what that policy allows, judged by the offline evaluator (tools/defend-iam.ts) on the request's
// action, resource and condition keys as the fake builds them; a caller with none is refused nothing here (the role
// policy and the SCPs are tools/defend-iam.test.ts's).
//
// `observeCaller` and `stepCaller` give a hand test the callers the transport would assume: one `observe` session per
// target, and one session per step call with the literal policy session-policy.ts generates for that step in its mode, bound under the
// test's act hash (tags.ts `plan_hash`), a revert to an intent carrying the call's recorded prior.

import { evaluate, type Policy } from "../../../tools/defend-iam.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFEND_ACTIONS, type DefendAction } from "../actions/table.js";
import type { SessionMode } from "../parse.js";
import { sessionPolicyFor } from "../session-policy.js";
import type { Authorise, Caller } from "./fake-aws.js";

type Obj = { readonly [key: string]: Json };

const ANY: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
/** What a session gets when no policy binds: nothing. */
const NONE: Policy = { Version: "2012-10-17", Statement: [] };

export interface Refused {
  readonly caller: string;
  readonly action: string;
  readonly resource: string;
}

/** An `Authorise` that applies each caller's session policy, and the requests it refused, in order. */
export function sessionGate(): { readonly authorise: Authorise; readonly refused: Refused[] } {
  const refused: Refused[] = [];
  const authorise: Authorise = (r) => {
    if (r.caller.sessionPolicy === undefined) return "allow";
    const verdict = evaluate(
      { identity: [ANY], session: [r.caller.sessionPolicy as Policy] },
      { principal: r.caller.principal, action: r.action, resource: r.resource, context: r.context },
    ).verdict;
    if (verdict !== "allow") refused.push({ caller: r.caller.name, action: r.action, resource: r.resource });
    return verdict;
  };
  return { authorise, refused };
}

export interface Binding {
  /** The act's hash: every session is bound under it. */
  readonly act_hash: string;
  /** The action id (actions/table.ts). */
  readonly action: string;
  /** The item's target, as the signed body names it. */
  readonly target: Obj;
  readonly actRole: string;
}

const bodyOf = (b: Binding, forward: readonly Obj[]): Obj => ({
  plan: { items: [{ action: b.action, target: b.target, binding: { forward: forward.map((s, i) => ({ ...s, i })) } }] },
});

const stepOf = (call: Obj): Obj => ({
  op: call.op as Json,
  account: call.account as Json,
  region: call.region as Json,
  resource_arn: call.resource_arn as Json,
  params: (call.params ?? {}) as Json,
});

function policyOf(r: ReturnType<typeof sessionPolicyFor>): Policy {
  return r.ok ? (r.policy as unknown as Policy) : NONE;
}

/** The `observe` session of one item's target. */
export function observeCaller(b: Binding): Caller {
  const p = sessionPolicyFor({ body: bodyOf(b, []), item: 0, step: null, mode: "observe", plan_hash: b.act_hash });
  return { name: `observe:${String(b.target.arn)}`, principal: b.actRole, sessionPolicy: policyOf(p) };
}

/**
 * The session one step call runs under: `revert` for an op only an inverse path names, `prepare` for the isolation
 * group, else `act` (or `mode` when given).
 */
export function stepCaller(b: Binding, call: Obj, mode?: SessionMode): Caller {
  const action = DEFEND_ACTIONS.find((a) => a.id === b.action) as DefendAction | undefined;
  if (action === undefined) throw new RangeError("no such action");
  const op = String(call.op);
  const paths = [action.apply, action.alternate].filter((x) => x !== null);
  const inverse = paths.find((x) => x.inverse.includes(op as never) && !x.steps.includes(op as never));
  const as: SessionMode =
    mode ?? (inverse !== undefined ? "revert" : op === "prepare_isolation_group" ? "prepare" : "act");
  const step = stepOf(call);
  const p =
    as === "revert"
      ? sessionPolicyFor({
          body: bodyOf(b, []),
          item: 0,
          step,
          mode: as,
          plan_hash: b.act_hash,
          intent: {
            kind: "intent",
            act_hash: b.act_hash,
            call: {
              item: 0,
              op: (inverse?.steps[0] ?? "") as string,
              resource_arn: step.resource_arn as Json,
              ...(call.recorded_prior === undefined ? {} : { recorded_prior: call.recorded_prior }),
            },
          },
        })
      : sessionPolicyFor({
          body: bodyOf(b, [step]),
          item: 0,
          step: { ...step, i: 0 },
          mode: as,
          plan_hash: b.act_hash,
        });
  return { name: `${as}:${op}:${String(step.resource_arn)}`, principal: b.actRole, sessionPolicy: policyOf(p) };
}
