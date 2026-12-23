// V-003's order clause (`REWITNESS`, row `V-003::IAM user privileged or credentialed within 15 minutes of creation`):
// both cited events exist, the first a successful CreateUser, the second a successful privileging or credentialing call
// on the same user within 900 s after it.

import { V003_CHAIN_TITLE, V003_RULE_ID } from "./titles.js";
import type { TrailView } from "./trail-view.js";

export { V003_CHAIN_TITLE, V003_RULE_ID };
export const CHAIN_WINDOW_S = 900;
export const CHAIN_STEP_NAMES: ReadonlySet<string> = new Set([
  "AttachUserPolicy",
  "PutUserPolicy",
  "AddUserToGroup",
  "CreateAccessKey",
  "CreateLoginProfile",
]);

const IAM_SOURCE = "iam.amazonaws.com";

/** A successful IAM write (the only events V-003 reads). */
export function succeededIam(view: TrailView): boolean {
  return view.event_source === IAM_SOURCE && view.error_code === null && !view.read_only;
}

/** A successful CreateUser that names its user. */
export function isUserCreation(view: TrailView): boolean {
  return succeededIam(view) && view.event_name === "CreateUser" && view.target_user !== null;
}

/**
 * Whether `step` continues the chain `create` starts: same account, a successful IAM write on the same user, strictly
 * after the creation and at most 900 s later.
 */
export function chainStep(create: TrailView, step: TrailView): boolean {
  if (!isUserCreation(create) || !succeededIam(step)) return false;
  if (step.account !== create.account || step.target_user !== create.target_user) return false;
  const offset = Date.parse(step.time) - Date.parse(create.time);
  return offset > 0 && offset <= CHAIN_WINDOW_S * 1000;
}

/** The clause a standing order fires on: `chainStep` with a step that privileges or credentials the user. */
export function chainClause(create: TrailView, step: TrailView): boolean {
  return chainStep(create, step) && CHAIN_STEP_NAMES.has(step.event_name);
}
