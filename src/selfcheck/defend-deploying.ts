import type { AccountId, Token } from "../model/index.js";
import { DEFEND_DEPLOY_WINDOW_MS } from "../plane/constants.js";
import type { SelfSignal } from "../rules/types.js";
import type { DefendTrustingRole } from "./defend.js";

// a run between the A17 readback and the end of A17b reads a half-built Defend (roles absent, no tick yet). Those
// absences are the deployment, said as one attention code, DEFEND_DEPLOYING. In flight is decided from the run's reads:
// the moment Defend came on (a `defend.enable`'s effect, or for genesis's choice when IAM created the verifier's role)
// and whether the pieces its stacks create are there. The clock only bounds it; a piece that is there and wrong is never
// held, and a verifier that ticked since that moment and went silent is silent.

/** How long after the signed moment an absent Defend piece reads as the deployment, not as drift. */
export { DEFEND_DEPLOY_WINDOW_MS };
/** How long the hourly check still reads Defend's roles: past the window, until a daily run has surely read them. */
export const DEFEND_SETTLE_MS = DEFEND_DEPLOY_WINDOW_MS + 26 * 3_600_000;
// The record's writer and the run read two clocks.
const AHEAD_MS = 5 * 60_000;

export const DEFEND_DEPLOY_SUBJECT: Token = "defend.deploy";

export interface DefendRolePresence {
  readonly account: AccountId;
  readonly role: DefendTrustingRole;
  readonly present: boolean | null;
}

export interface DefendDeployFacts {
  readonly now: number;
  readonly on_since_ms: number | null;
  readonly roles: readonly DefendRolePresence[];
  /** Whether a healthy tick was written since the signed moment; null when not read. */
  readonly verifier_ticked: boolean | null;
}

export interface DefendDeployState {
  readonly roles_waiting: readonly DefendRolePresence[];
  readonly verifier_waiting: boolean;
}

function within(now: number, on_since_ms: number | null, span: number): boolean {
  if (on_since_ms === null) return false;
  const age = now - on_since_ms;
  return age >= -AHEAD_MS && age <= span;
}

export const withinDeployWindow = (now: number, on_since_ms: number | null): boolean =>
  within(now, on_since_ms, DEFEND_DEPLOY_WINDOW_MS);
export const withinSettle = (now: number, on_since_ms: number | null): boolean =>
  within(now, on_since_ms, DEFEND_SETTLE_MS);

/** Where the tick read looks back to for "ticked since the signed moment". */
export const tickSince = (on_since_ms: number): number => on_since_ms - AHEAD_MS;

/** The deployment in flight, or null: Defend stands, its signed moment is unknown, or the window has passed. */
export function defendDeploying(f: DefendDeployFacts): DefendDeployState | null {
  if (!withinDeployWindow(f.now, f.on_since_ms)) return null;
  const roles_waiting = f.roles.filter((r) => r.present === false);
  const verifier_waiting = f.verifier_ticked === false;
  if (roles_waiting.length === 0 && !verifier_waiting) return null;
  return { roles_waiting, verifier_waiting };
}

export function deployingSignal(hub: AccountId, s: DefendDeployState): SelfSignal {
  return {
    code: "DEFEND_DEPLOYING",
    account: hub,
    subject: DEFEND_DEPLOY_SUBJECT,
    facts: { roles_waiting: s.roles_waiting.length, verifier_waiting: s.verifier_waiting },
  };
}

/**
 * The hourly check past the window: a role the signed scope says a stack creates and that is still absent is drift, as
 * the daily run says it, so a deployment that never finished does not read clean until the next daily run.
 */
export function undeployedDrift(roles: readonly DefendRolePresence[]): SelfSignal[] {
  return roles
    .filter((r) => r.present === false)
    .map((r) => ({
      code: "DEFEND_DRIFT",
      account: r.account,
      subject: `trust:${r.role}`,
      facts: { present: false, trusts_only_verifier: false },
    }));
}

/** What the deployment holds: a drift that is only a role not created yet, a silence that is no tick yet. */
export function heldByDeployment(s: DefendDeployState, sig: SelfSignal): boolean {
  if (sig.code === "DEFEND_VERIFIER_SILENT") return s.verifier_waiting;
  if (sig.code !== "DEFEND_DRIFT" || sig.facts?.present !== false) return false;
  return s.roles_waiting.some((r) => r.account === sig.account && sig.subject === `trust:${r.role}`);
}
