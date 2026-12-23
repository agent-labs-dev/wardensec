// Reassertion respects an undo by root or by a principal in the signed recovery sets.

/** Whoever undid an effect, by AWS-written facts from the event (reassert.ts `undoerOf`). */
export interface Undoer {
  readonly arn: string;
  /** The role's or user's unique id (AROA…, AIDA…); for the root user, the account id. */
  readonly unique_id: string;
}

const ROOT = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:root$/;

/** The identities re-assertion never fights, by unique id, besides the root user (always). */
export interface NeverFought {
  /** The Defend act role in each account: its own writes are never an undo to fight. */
  readonly act_roles: readonly string[];
  readonly deploy: readonly string[];
  readonly deploy_assumers: readonly string[];
  readonly breakglass: readonly string[];
}

/** Whether an undo by this principal stands: the root user, the act role, the deploy role and its users, break-glass. */
export function neverFought(u: Undoer, n: NeverFought): boolean {
  if (ROOT.test(u.arn)) return true;
  return [n.act_roles, n.deploy, n.deploy_assumers, n.breakglass].some((ids) => ids.includes(u.unique_id));
}
