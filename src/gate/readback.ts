import { createHash } from "node:crypto";
import type { FoldState } from "../authority/kernel/fold.js";
import { deploymentSha256, type GenesisDeployment } from "../authority/kernel/genesis-deployment.js";
import { A17_YES, a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import { entitlementsOf } from "../authority/kernel/licstate.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import { type GateResponse, refused } from "./api.js";
import type { ApplyResult, StackPlanResult } from "./apply/apply.js";
import type { EffectiveParam } from "./effective.js";

// The A17 readback through the install service. The person's yes at their terminal is recorded as the hub
// role's `wardensec:a17-readback` tag by CloudFormation running as Wardensec-Deploy, the one role the organization
// guard lets tag a Warden role, so the same path works in a standalone account and in a member account. Write-once:
// refused when the fold or the hub already holds a readback, before a first signature, or for another install,
// genesis or answer. The gate admits a yes from the setup session; the launcher does the readback and the root check.

/** The `readback` request as main.ts hands it on, its install already checked against the gate's own. */
export type ReadbackAsk = { readonly genesis_hash: string } & (
  | { readonly answer_sha256: string }
  | { readonly signed: true }
  | { readonly check: true; readonly release_sha256: string }
);

export interface ReadbackDeps {
  /** The gate's own fold of the ledger. */
  readonly fold: () => Promise<FoldState>;
  /** The hub stack's live parameters, or null when it does not exist. */
  readonly hubLive: () => Promise<Readonly<Record<string, string>> | null>;
  /** The hub's derived parameters for this fold, as the bell derives them. */
  readonly hubDerived: (state: FoldState) => Promise<readonly EffectiveParam[]>;
  /** The bell's own plan and apply of one stack with these values, each signed at the hash given. */
  readonly plan: (r: {
    readonly keeper_params: Readonly<Record<string, string>>;
    readonly signed: Readonly<Record<string, string>>;
  }) => Promise<StackPlanResult>;
  readonly apply: (plan_sha256: string) => Promise<ApplyResult>;
  /** After a failed apply: the explicit deny that refused the hub role's tag, in words, or null. */
  readonly denied: () => Promise<string | null>;
  readonly deploymentFacts?: (state: FoldState) => Promise<GenesisDeployment["facts"] | null>;
}

const sha256 = (v: string): string => createHash("sha256").update(v, "utf8").digest("hex");

/** The answer hash the gate takes: the typed answer, trimmed as A17 reads it, exactly yes. */
export const YES_SHA256 = sha256(A17_YES);

const no = (code: Parameters<typeof refused>[1], detail: string): GateResponse => refused("readback", code, detail);

export function deploymentDifference(signed: GenesisDeployment["facts"], live: GenesisDeployment["facts"]): string {
  const rows = (facts: GenesisDeployment["facts"]) => [
    ...facts.path_access,
    ...facts.deploy_assumers.map((role) => {
      const account = role.arn.split(":role/")[0];
      return `${role.arn} ${role.unique_id} ${account}:role/Wardensec-Deploy iam:PassRole`;
    }),
  ];
  const before = new Set(rows(signed));
  const after = new Set(rows(live));
  const changed = [...before].find((row) => !after.has(row)) ?? [...after].find((row) => !before.has(row));
  if (!changed) return "The live Defend deployment facts differ from the first signature.";
  const [principal, , resource] = changed.split(" ");
  return `Access changed for ${principal} on ${resource}; run warden defend readback for the current inventory.`;
}

async function verifyDeployment(
  deps: Pick<ReadbackDeps, "deploymentFacts">,
  state: FoldState,
  ask: ReadbackAsk,
): Promise<GateResponse | null> {
  const deployment = state.genesis?.defend_deployment;
  if (deployment === undefined && !("signed" in ask)) return null;
  if (deployment === undefined || !("signed" in ask))
    return no("GATE_READBACK_MISMATCH", "This first signature needs its signed deployment facts checked.");
  if (!entitlementsOf(state.license).defend)
    return no("GATE_NEEDS_DEFEND_LICENSE", "The current licence does not cover Defend.");
  if (state.genesis?.defend?.release_keyset_sha256 !== BUILT_IN_ROOT_SHA256)
    return no("GATE_READBACK_MISMATCH", "The founding terms and the installed release keys differ.");
  const live = await deps.deploymentFacts?.(state).catch(() => null);
  if (live == null) return no("GATE_PARAM_NOT_READ", "The signed Defend deployment facts could not be read again.");
  return deploymentSha256(live) === deployment.sha256
    ? null
    : no("GATE_READBACK_MISMATCH", deploymentDifference(deployment.facts, live));
}

export async function readbackInputs(
  deps: Pick<ReadbackDeps, "fold" | "hubLive" | "hubDerived" | "deploymentFacts">,
  ask: ReadbackAsk,
) {
  if ("answer_sha256" in ask && ask.answer_sha256 !== YES_SHA256)
    return no("GATE_READBACK_MISMATCH", "the answer recorded is not yes, so no readback was recorded");
  const state = await deps.fold().catch(() => null);
  if (state === null || state.status !== "folded" || state.degraded !== null)
    return no("GATE_FOLD_DEGRADED", "the install service could not fold the ledger, so it recorded nothing");
  if (state.install === null || state.genesis === null)
    return no("GATE_READBACK_NO_GENESIS", "the ledger holds no first signature, so there is nothing to read back");
  if (state.install.genesis_hash !== ask.genesis_hash)
    return no("GATE_READBACK_MISMATCH", "the readback names another first signature than the ledger's");
  if ((state.genesis.defend ?? null) === null)
    return no("GATE_READBACK_MISMATCH", "the first signature carries no Defend choice to read back");
  const problem = await verifyDeployment(deps, state, ask);
  if (problem !== null) return problem;
  const value = a17ReadbackRecord(state.install.genesis_hash);
  if (value === null) return no("GATE_READBACK_NO_GENESIS", "the first signature has no hash to bind a readback to");
  if (state.a17_readback && "check" in ask) return { value, change: null };
  if (state.a17_readback) return no("GATE_READBACK_EXISTS", "this first signature's readback is already recorded");
  const live = await deps.hubLive();
  if (live === null) return no("GATE_OP_UNAVAILABLE", "the hub stack does not exist, so the readback has no role");
  if (!Object.hasOwn(live, "A17Readback"))
    return no("GATE_OP_UNAVAILABLE", "the hub stack runs a release without the readback parameter: run warden refresh");
  if (live.A17Readback !== "") return no("GATE_READBACK_EXISTS", "the hub stack already carries a readback");

  // Every hub value the bell derives, with the readback: the plan moves nothing else.
  const derived = await deps.hubDerived({ ...state, a17_readback: true });
  const wanted = derived.filter((p) => p.stack === "hub");
  if (!wanted.some((p) => p.name === "A17Readback" && p.value === value))
    return no("GATE_FOLD_DEGRADED", "the install service could not derive the readback");
  const keeper_params = Object.fromEntries(wanted.map((p) => [p.name, p.value]));
  const signed = Object.fromEntries(wanted.map((p) => [p.name, sha256(p.value)]));
  return { value, change: { keeper_params, signed } };
}

export async function recordReadback(
  deps: ReadbackDeps,
  ask: Exclude<ReadbackAsk, { check: true }>,
): Promise<GateResponse> {
  const inputs = await readbackInputs(deps, ask);
  if ("ok" in inputs) return inputs;
  if (inputs.change === null) return no("GATE_READBACK_EXISTS", "this first signature’s readback is already recorded");
  const {
    value,
    change: { keeper_params, signed },
  } = inputs;
  const planned = await deps.plan({ keeper_params, signed });
  if (!planned.ok) return { ok: false, op: "readback", refusals: planned.refusals.slice(0, 64).map((r) => ({ ...r })) };
  if (planned.plan.refusals.length > 0)
    return { ok: false, op: "readback", refusals: planned.plan.refusals.slice(0, 64).map((r) => ({ ...r })) };
  if ("signed" in ask) {
    const current = await deps.fold().catch(() => null);
    if (
      current === null ||
      current.status !== "folded" ||
      current.degraded !== null ||
      current.install?.genesis_hash !== ask.genesis_hash
    )
      return no("GATE_READBACK_MISMATCH", "The first signature changed before deployment.");
    const problem = await verifyDeployment(deps, current, ask);
    if (problem !== null) return problem;
  }
  const applied = await deps.apply(planned.plan.plan_sha256);
  if (!applied.ok) {
    const deny = await deps.denied().catch(() => null);
    if (deny !== null) return no("GATE_READBACK_DENIED", deny);
    return { ok: false, op: "readback", refusals: applied.refusals.slice(0, 64).map((r) => ({ ...r })) };
  }
  return { ok: true, op: "readback", readback_sha256: value };
}

// "... is not authorized to perform: iam:TagRole on resource: ... with an explicit deny in a service control policy:
// arn:aws:organizations::<management>:policy/o-.../service_control_policy/p-..." (the policy ARN where AWS names it).
const EXPLICIT_DENY =
  /with an explicit deny in an? (service control policy|resource control policy|identity-based policy|permissions boundary|session policy)(?::? ?(arn:aws[a-z-]*:organizations::([0-9]{12}):policy\/[A-Za-z0-9_/-]{1,256}))?/;

/** A CloudFormation failure reason's explicit deny, in the gate's own words: the kind, and the policy AWS named. */
export function explicitDeny(reason: string): string | null {
  const m = EXPLICIT_DENY.exec(reason);
  if (m === null) return null;
  const kind = m[1] as string;
  const which = m[2] === undefined ? `a ${kind} AWS did not name` : `the ${kind} ${m[2]} (account ${m[3]})`;
  const head = `iam:TagRole on Wardensec-Hub-ReadOnly was refused by an explicit deny in ${which}, so the readback was not recorded.`;
  if (kind !== "service control policy" && kind !== "resource control policy") return head;
  return `${head} Warden's organization guard (ProtectRoles in infra/org/scp-wardensec-guard.json) exempts Wardensec-Deploy; ask the organization's administrator which statement of that policy denies it.`;
}
