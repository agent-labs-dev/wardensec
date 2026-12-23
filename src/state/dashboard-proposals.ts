import { scopeProfile, stateKeys } from "../model/manifest.js";
import { RunId } from "../model/primitives.js";
import { DashboardProposals, type Proposal } from "../normalise/known-good-proposals.js";
import { StateError } from "./errors.js";
import { dashboardHash, type StateStore } from "./s3.js";

type Board = Parameters<typeof dashboardHash>[0];

function binding(store: StateStore, input: Board, generation: number) {
  const digest = dashboardHash(input);
  if (
    !digest ||
    scopeProfile(store.scope) !== "full" ||
    input.run.instance_id !== store.instance_id ||
    input.run.state !== "COMPLETE"
  )
    return null;
  return { run_id: RunId.parse(input.run.run_id), instance_id: store.instance_id, generation, board_sha256: digest };
}

export async function putDashboardProposals(
  store: StateStore,
  input: Board,
  generation: number,
  proposals: readonly Proposal[],
) {
  const bound = binding(store, input, generation);
  if (!bound) throw new StateError("STATE_OBJECT_INVALID", "proposals require a published complete full scan");
  await store.putJsonOnce(DashboardProposals, stateKeys.dashboardProposals(store.scope, bound.run_id), {
    v: 1,
    ...bound,
    proposals: [...proposals],
  });
}

export async function getDashboardProposals(store: StateStore, input: Board, generation: number) {
  const bound = binding(store, input, generation);
  if (!bound) return null;
  const saved = await store.getJson(
    DashboardProposals,
    stateKeys.dashboardProposals(store.scope, bound.run_id),
    32 * 1024,
  );
  if (
    !saved ||
    saved.board_sha256 !== bound.board_sha256 ||
    saved.generation !== generation ||
    saved.instance_id !== bound.instance_id ||
    saved.run_id !== bound.run_id
  )
    return null;
  return saved.proposals;
}
