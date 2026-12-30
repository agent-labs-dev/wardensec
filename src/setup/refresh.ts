import { REFRESH_WORDS as W } from "../cli/words.js";
import type { GateIssue, GitopsRollout, RuntimeAnswer } from "../gate/api.js";
import { DEFEND_PLAN_PREFIX, defendDeployRemedy } from "../gate/defend-deployment.js";
import { raiseSetupRefusal } from "./refusal.js";
import {
  clean,
  type MoveIo,
  type MoveIssue,
  type MoveResult,
  type ReleaseRef,
  runMove,
  type UpgradePort,
} from "./upgrade.js";

// `warden refresh`: the administrator's way back when the console is broken and nothing inside it can mend it.

export type HealthRead = "ok" | "failed" | null;

export type ReconcileAnswer =
  | { readonly ok: true; readonly seq: number | null; readonly notices: readonly GateIssue[] }
  | {
      readonly ok: false;
      readonly refusals: readonly GateIssue[];
      /** No whole answer came in time (a proxy or NAT dropped the wait); the gate may still be applying. */
      readonly late?: true;
    };

/** The gate as `refresh` reaches it: the upgrade engine's port, the bell, console health and the previous adoption. */
export interface RefreshPort extends UpgradePort {
  /** `{op: "reconcile"}` on `wardensec-gate:live`. */
  reconcile(): Promise<ReconcileAnswer>;
  admissionReadback?(): Promise<readonly string[]>;
  /** Console health, read through the gate the way its adoption watch reads it; null when it could not be read. */
  runtimeStatus?(): Promise<{
    gitops?: GitopsRollout;
    health?: HealthRead;
    /** The release of each component that the install service proved. */
    running?: RuntimeAnswer["running"];
  } | null>;
  consoleHealth(): Promise<HealthRead>;
  /**
   * The adopted release that ran before the binding one (the gate's adoption journal `previous_sha256`, or the newest
   * earlier effective adoption), or null when there is none the gate can load.
   */
  previousAdopted(): Promise<ReleaseRef | null>;
}

export type RefreshOutcome =
  /** Reconciled and the console is healthy. */
  | "healthy"
  | "gitops_ready"
  /** Reconciled; console health could not be read; nothing rolled back. */
  | "unproven"
  /** The gate refused the reconcile. */
  | "refused"
  /**
   * Console health failed and nothing was rolled back: pre-genesis, no previous adoption, a floor, or a rollback the
   * gate refused, that waits for keepers or that the administrator stopped (`rollback` says which).
   */
  | "held"
  /** Console health failed and the previous adopted release was put back (`rollback` says how). */
  | "rolled_back"
  /** Console health failed; the rollback's cards were printed and nothing applied (no terminal). */
  | "planned";

export interface RefreshResult {
  readonly outcome: RefreshOutcome;
  readonly issues: readonly MoveIssue[];
  readonly rollback: MoveResult | null;
}

export interface RefreshRequest {
  /** No terminal: print the rollback's cards, apply nothing. The reconcile still runs: it needs no approval. */
  readonly planOnly: boolean;
}

const issueLines = (issues: readonly GateIssue[]) => issues.map((i) => `${i.code}: ${clean(i.detail)}`);

async function readHealth(port: RefreshPort): Promise<HealthRead> {
  try {
    const h = await port.consoleHealth();
    return h === "ok" || h === "failed" ? h : null;
  } catch {
    return null;
  }
}

export async function runRefresh(port: RefreshPort, io: MoveIo, req: RefreshRequest): Promise<RefreshResult> {
  const done = (outcome: RefreshOutcome, issues: readonly MoveIssue[] = [], rollback: MoveResult | null = null) =>
    Object.freeze({ outcome, issues: Object.freeze([...issues]), rollback });

  io.out([W.ringing]);
  let answer: ReconcileAnswer;
  try {
    answer = await port.reconcile();
  } catch {
    answer = {
      ok: false,
      refusals: [
        {
          code: raiseSetupRefusal("GATE_FOLD_DEGRADED", "APPROVED"),
          detail: "the install service did not answer the reconcile",
        },
      ],
    };
  }
  if (!answer.ok) {
    io.out([W.refused, ...issueLines(answer.refusals)]);
    return done("refused", answer.refusals);
  }
  const notes = [W.reconciled(answer.seq)];
  for (const n of answer.notices) {
    if (n.detail.startsWith(DEFEND_PLAN_PREFIX)) notes.push(`${clean(n.detail)}. ${defendDeployRemedy(n.detail)}`);
    else if (n.code === "GATE_BELL_QUEUED") notes.push(W.queued);
    else if (n.code === "GATE_DRIFT" || n.code === "GATE_SEAL_DRIFT") notes.push(W.drift(clean(n.detail)));
  }
  io.out([...notes, ...((await port.admissionReadback?.()) ?? [])]);

  const runtime = await port.runtimeStatus?.();
  const gitops = runtime?.gitops;
  if (gitops != null) {
    const target = gitops.target ?? "the signed target";
    switch (gitops.state) {
      case "grants_required":
        io.out([
          "GitOps: wait. The install service cannot list pods, ReplicaSets and Jobs in wardensec. Keep the current workload revision and check that the Role named `gate` and its existing binding are present, then run warden refresh.",
        ]);
        return done("unproven");
      case "baseline_required":
        io.out([
          "GitOps: wait. The install service has not proved the running baseline. Keep or restore the currently admitted workload revision through GitOps, wait for its pods, then run warden refresh.",
        ]);
        return done("unproven");
      case "admission_pending":
        io.out([
          `GitOps: wait. Both admission policies have yet to admit ${target}. Keep the current revision and run warden refresh again.`,
        ]);
        return done("unproven");
      case "ready":
        io.out([
          `GitOps: admission verified for ${target}. Apply that workload revision through GitOps, retain the namespaced read permissions, then run warden refresh to verify convergence.`,
        ]);
        return done("gitops_ready");
      case "settled":
        io.out([`GitOps: the workloads for ${target} are verified and admission has narrowed.`]);
        return done("healthy");
    }
  }

  const health = port.runtimeStatus === undefined ? await readHealth(port) : (runtime?.health ?? null);
  if (health === "ok") {
    io.out([W.healthOk]);
    return done("healthy");
  }
  if (health === null) {
    io.out([W.healthUnproven]);
    return done("unproven");
  }

  if (port.runtimeStatus !== undefined) {
    io.out(["The install service reports an unhealthy rollout. Run warden refresh again to read the recovery state."]);
    return done("held");
  }

  const status = await port.status();
  const adopted = status.mode === "pre_genesis" ? null : status.adopted;
  if (adopted === null) {
    io.out([W.preGenesis]);
    return done("held");
  }
  io.out([W.healthFailed(clean(adopted.version, 64))]);
  const previous = await port.previousAdopted();
  if (previous === null || previous.release_sha256 === adopted.release_sha256 || previous.seq >= adopted.seq) {
    io.out([W.noPrevious]);
    return done("held");
  }
  // the binding (adopted) release's floor binds a rollback to anything below it. The gate judges it again.
  if (previous.seq < adopted.rollback_floor) {
    const detail = W.belowFloor(clean(previous.version, 64), clean(adopted.version, 64), adopted.rollback_floor);
    io.out([detail]);
    return done("held", [{ code: raiseSetupRefusal("ROLLBACK_BELOW_FLOOR", "APPROVED"), detail }]);
  }

  io.out([W.rollingBack(clean(previous.version, 64))]);
  const moved = await runMove(port, io, { move: "rollback", target: previous, planOnly: req.planOnly });
  if (req.planOnly) {
    io.out([W.needsTerminal]);
    return done("planned", [], moved);
  }
  const back = moved.outcome === "done" || moved.outcome === "unconfirmed" || moved.outcome === "partial";
  if (!back) return done("held", moved.issues, moved);
  io.out([W.healthAfter(await readHealth(port))]);
  return done("rolled_back", moved.issues, moved);
}
