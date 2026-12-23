// Every reason the drill stops before it acts, or refuses to call a run finished, by a code of its own and one plain
// sentence that says what to do. A refusal never guesses past a read it could not make.

export const DRILL_REFUSALS = Object.freeze({
  no_order:
    "No signed test run order applies to this run yet: sign its order, wait for its lock to end, then run it again.",
  window_not_open:
    "This run's signed window is not open now: run it inside the window its order names, or sign a new order.",
  order_ended: "This run's order was ended: sign a new order for a new run.",
  order_sealed: "This run's order has already sealed a statement: sign a new order for a new run.",
  order_repeat: "More than one signed order names this run: end them, then sign one order for a new run.",
  order_unread: "This run's order could not be read again before a move, so the moves stopped: run the cleanup.",
  export_stale:
    "The authority export is more than five minutes old, so an order may have ended since: export it again, then run the test run.",
  hashes_differ:
    "What is about to launch is not what was signed: render the plan again from the same inputs, or sign an order for this plan.",
  order_differs:
    "The signed order names another account, Region or window than this plan: sign an order for this plan.",
  policy_check_failed:
    "The rendered policies would let the test run reach beyond its own path: do not launch; report this test run version.",
  defend_orders_not_in_force:
    "Defend is on but the fresh-key and fresh-identity orders are not both in force: sign them and wait for their lock, or run the test run as detection only.",
  defend_off_asked_contained:
    "Defend is off, so nothing can contain the decoys: run the test run as detection only, or turn Defend on first.",
  creator_history_missing:
    "Warden has not yet built this account's creator history: wait for its first build, then run the test run.",
  creator_history_stale:
    "This account's creator history is more than six hours old: wait for the next build, then run the test run.",
  creator_history_disagrees:
    "This account's creator history disagrees with its last build: wait for a clean build, then run the test run.",
  path_excluded:
    "A signed order excludes the test run's path, so it would never act on the decoys: end that exclusion, or run the test run as detection only.",
  activations_low:
    "Fewer than 31 automatic actions are left in this hour: wait for the next hour so the test run does not crowd out real events.",
  drill_live: "Another test run is running in this account: let it finish and clean up first.",
  drill_leftovers: "An earlier test run left objects under its path: run its cleanup first.",
  iam_quota_low: "IAM has fewer than 50 users or roles left under its quota here: free some up before a test run.",
  lane_stalled: "Warden's event lane has stalled, so it could not see the test run: fix the lane first.",
  verifier_stale: "Defend's verifier has not checked in recently, so it could not act: fix the verifier first.",
  launcher_not_role: "The test run is launched from a role session: sign in with a role, not a user or the root.",
  launcher_not_planned:
    "This session is not the role the plan names as the test run's launcher: sign in with that role, or plan the run for this one.",
  stack_unexpected:
    "CloudFormation's change set holds something other than the test run's role and boundary: it and its empty stack were deleted, nothing was made.",
  stack_failed: "The test run's stack did not finish creating: run the cleanup, then try again.",
  caller_acted_on:
    "Warden acted on the test run's own caller as it was made, before any move: nothing was moved; run the cleanup and report it.",
  decoy_trust_differs:
    "A decoy role read back from IAM with a trust other than the one the test run made it with: it was deleted and the moves stopped, so run the cleanup and report this test run version.",
  run_incomplete: "Not every scripted move ran: the run cannot be measured whole; run the cleanup and start a new run.",
  record_unread: "A record the statement needs could not be read yet: measure again once it can be read.",
  cleanup_waiting:
    "Cleanup is not finished: each action Warden took ends by itself, so clean again after the time shown, or sign each action's undo to finish sooner.",
  statement_leaks: "The statement would carry an account, a name or a licence: it was not built.",
  scratch_publish: "This run used shortened test timing: its statement can never be published.",
} as const);

export type DrillRefusalCode = keyof typeof DRILL_REFUSALS;

export interface Refusal {
  readonly code: DrillRefusalCode;
  readonly sentence: string;
  /** What was read that led to it, for the run record: never shown on a public page. */
  readonly detail?: string;
}

export const refusal = (code: DrillRefusalCode, detail?: string): Refusal =>
  detail === undefined ? { code, sentence: DRILL_REFUSALS[code] } : { code, sentence: DRILL_REFUSALS[code], detail };

export class DrillRefused extends Error {
  readonly refusals: readonly Refusal[];
  constructor(rs: readonly Refusal[]) {
    super(rs.map((r) => `${r.code}: ${r.sentence}${r.detail === undefined ? "" : ` (${r.detail})`}`).join("\n"));
    this.refusals = rs;
  }
}

export const refuse = (code: DrillRefusalCode, detail?: string): never => {
  throw new DrillRefused([refusal(code, detail)]);
};
