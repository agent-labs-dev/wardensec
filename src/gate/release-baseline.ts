import type { AdoptionView, FoldState, InstallParamValue } from "../authority/kernel/fold.js";
import {
  isAdminSwitch,
  isGenesisSeal,
  STACK_TEMPLATES,
  type StackKey,
  TIME_BOXED_PARAMS,
} from "../authority/kernel/kinds/install-params.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { edgeCutover } from "../install/deployment-review.js";
import { GATE_STACK_NAMES, type GateStack } from "./api.js";
import { valueSha256 } from "./apply/params.js";
import type { EffectiveReleasePlan } from "./keeper-deployments.js";
import { effectiveAdoptions } from "./release-return.js";
import { gateCodeNames } from "./writer-params.js";

// A release upgrade moves stacks to the values in its signed plan and leaves the ledger's parameter rows as they were.

export interface SignedBaseline {
  /** The signed values, with the updates the applier confirmed. */
  readonly params: readonly InstallParamValue[];
  /** An update under way, or whose receipt was not read: the stack may hold its values too. */
  readonly settling: Readonly<Record<string, string>> | null;
}

export interface PlanEvidence {
  /** The signed operations of a plan. Null: they were not read. */
  readonly intents: (plan: EffectiveReleasePlan) => Promise<readonly DeploymentIntent[] | null>;
  readonly outcome: (approval: string, intent: DeploymentIntent) => Promise<"applied" | "sent" | "not-applied">;
}

/**
 * One stack's signed values. The newest effective adoption whose update of the stack the applier confirmed gives them,
 * a return to an older release included. A setting signed or in force after that adoption keeps its own value.
 */
export async function releaseBaseline(
  state: FoldState,
  stack: GateStack,
  plans: readonly EffectiveReleasePlan[],
  evidence: PlanEvidence,
): Promise<SignedBaseline> {
  const { params } = state.install_records;
  let settling: SignedBaseline["settling"] = null;
  if (!isStackKey(stack)) return { params, settling };
  const rows = new Map(params.filter((p) => p.stack === stack).map((p) => [p.name, p]));
  // A value that only the unconfirmed update signs is held to it.
  const result = (held: readonly InstallParamValue[]): SignedBaseline => {
    const names = new Set(held.filter((p) => p.stack === stack).map((p) => p.name));
    const only = Object.entries(settling ?? {}).filter(([name]) => !names.has(name));
    return { params: [...held, ...only.map(([name, shown]) => signedRow(stack, name, shown))], settling };
  };
  const planned = new Set<string | null>([null]);
  for (const plan of plans) {
    const intents = await evidence.intents(plan);
    if (intents === null) throw new Error("the signed plan of an adopted release was not read");
    const own = intents.filter(({ target }) => target.kind === "stack" && target.name === GATE_STACK_NAMES[stack]);
    if (own.length > 0) planned.add(plan.approvalSha256);
    const ownsCode = plan.releaseSha256 === state.trust.adopted?.release_sha256;
    const codeStands = ownsCode || codeKept(state, plan.adoption, planned);
    // An edge transfer updates its stack several times, in a fixed order.
    for (const intent of [...(edgeCutover(own) ?? own)].reverse()) {
      const outcome = await evidence.outcome(plan.approvalSha256, intent);
      if (outcome === "applied")
        return result(adoptedRows(state, stack, plan, intent, settling === null ? ownsCode : codeStands));
      if (outcome === "sent")
        settling ??= Object.fromEntries(
          Object.entries(intent.parameters).filter(([name]) => {
            const row = rows.get(name);
            return moves(stack, name, codeStands) && !(row && outlives(state, row, plan.adoption));
          }),
        );
    }
  }
  const code =
    settling !== null && stack === "gate" && codeKept(state, null, planned)
      ? (state.genesis?.params ?? []).filter((p) => p.stack === stack && gateCodeNames.has(p.name) && !rows.has(p.name))
      : [];
  return result([...params, ...code.map((p) => ({ ...p, stack, by: null, until_ms: null }))]);
}

const isStackKey = (stack: GateStack): stack is GateStack & StackKey => Object.hasOwn(STACK_TEMPLATES, stack);

const signedRow = (stack: StackKey, name: string, shown: string): InstallParamValue => ({
  stack,
  name,
  value_sha256: valueSha256(shown),
  by: null,
  until_ms: null,
  shown,
});

/** Whether a release update decides this value. */
const moves = (stack: StackKey, name: string, code: boolean): boolean =>
  !isAdminSwitch(stack, name) &&
  !isGenesisSeal(stack, name) &&
  !TIME_BOXED_PARAMS.includes(name) &&
  (code || stack !== "gate" || !gateCodeNames.has(name));

/** An adoption without a plan for the gate stack can move the gate's code. Null: since genesis. */
function codeKept(state: FoldState, since: AdoptionView | null, planned: ReadonlySet<string | null>): boolean {
  const history = effectiveAdoptions(state);
  const at = since === null ? 0 : history.indexOf(since);
  return at >= 0 && history.slice(at + 1).every((a) => planned.has(a.body_sha256));
}

function adoptedRows(
  state: FoldState,
  stack: StackKey,
  { adoption }: EffectiveReleasePlan,
  { parameters }: DeploymentIntent,
  code: boolean,
): readonly InstallParamValue[] {
  const own = new Map(state.install_records.params.filter((p) => p.stack === stack).map((p) => [p.name, p]));
  for (const [name, shown] of Object.entries(parameters)) {
    if (!moves(stack, name, code)) continue;
    const row = own.get(name);
    const signed = signedRow(stack, name, shown);
    if (row !== undefined && (row.value_sha256 === signed.value_sha256 || outlives(state, row, adoption))) continue;
    own.set(name, signed);
  }
  return [...state.install_records.params.filter((p) => p.stack !== stack), ...own.values()];
}

/** Whether a setting was signed, came into force or ended after the adoption did. */
function outlives(state: FoldState, row: InstallParamValue, adoption: AdoptionView): boolean {
  const from = adoption.effective_at ?? 0;
  if (row.reverted_at_ms !== undefined) return row.reverted_at_ms >= from;
  if (row.by === null) return false;
  const signed = state.decisions.find((d) => d.body_sha256 === row.by);
  if (signed === undefined || signed.seq === null || adoption.seq === null) return true;
  return signed.seq > adoption.seq || (signed.effective_at ?? signed.lm) > from;
}
