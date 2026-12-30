import { DEPLOY_POLICY_COUNT, DEPLOY_ROLE_NAME, type LeftWindow, type MarkedStack } from "./deploy-window.js";

// The uninstall's words for a deploy window it found held when one of its own stack deletes went to open it: one plain
// paragraph each, naming what holds the window and what the person does. Never the bare code alone.

// The role is the one that holds the window: Wardensec-DeployV2 on a fresh serial install, Wardensec-Deploy before it.
// Its policies keep their Wardensec-Deploy-n names on both.
const roleWords = (role: string) => `role ${role}`;
const AGAIN = "Run `warden uninstall` again";
/** The command that prints what holds the window, its end and its recovery. */
export const WINDOW_STATUS =
  "`warden setup window-status` shows what holds the window, until when, and the command that recovers it.";
const again = "run `warden uninstall` again";

/** HH:MM UTC of an epoch second, rounded up to the minute so the time said is never before the lease ends. */
export function utcMinute(epochSeconds: number): string {
  const d = new Date(Math.ceil(epochSeconds / 60) * 60_000);
  return `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
}

const named = (stacks: readonly MarkedStack[] | undefined): string =>
  (stacks ?? []).map((s) => `‹${s.stack}› in ${s.region}`).join(", ");

/**
 * Whose window a run found: one an earlier run of this removal left ("earlier"), or the one the install service held
 * for this run's own deletions, which this run tried to close once they had finished and could not ("this"), or one
 * nothing shows to be this removal's ("unknown").
 */
export type WindowWhose = "earlier" | "this" | "unknown";

const OWN_HELD = "the install service held for this removal's own deletions";

/** The paragraph for a window this run did not open, or null when it settled or nothing held it. */
export function leftWindowWords(
  left: LeftWindow | { readonly state: "unread"; readonly code: string },
  whose: WindowWhose,
  role: string,
): string | null {
  const own = whose === "this";
  const ROLE = roleWords(role);
  const leftOpen = whose === "unknown" ? "that was left open" : "an earlier run of this removal left open";
  switch (left.state) {
    case "clear":
    case "settled":
      return null;
    case "unread":
      return `The deploy window of ${ROLE} is held, and this run could not read what holds it (${left.code}). Nothing was deleted at this step, and the role was left as it is. ${AGAIN} in a few minutes.`;
    case "waiting":
      return `AWS is still running the operation this removal started on ${named(left.stacks)}, and it needs the deploy window of ${ROLE}, which stays open for it. Nothing more was deleted. ${AGAIN} once that operation has finished: it then closes the window and continues from this step.`;
    case "own":
      return `An earlier run of this removal left the deploy window of ${ROLE} open${left.stacks.length > 0 ? ` for ${named(left.stacks)}` : ""}. A run closes it only while the signed removal is in force, and for this run it is not. Nothing was deleted at this step. ${AGAIN} once the signed decommission is in force: it then closes the window and continues.`;
    case "held":
      switch (left.by) {
        case "lease": {
          const at = utcMinute(left.until ?? 0);
          if (own)
            return `The deploy window of ${ROLE} is held by a lease that runs until ${at} UTC, which ${OWN_HELD}. Nothing was deleted at this step, and the window was left as it is. ${AGAIN} after ${at} UTC: it then closes the window and continues from this step.`;
          return `The deploy window of ${ROLE} is held by a lease that runs until ${at} UTC: somebody may be changing this account through Warden now, or an earlier run of this removal stopped inside its window. Nothing was deleted at this step, and the window was left as it is. ${AGAIN} after ${at} UTC: it then closes ${whose === "unknown" ? "what was left open" : "what an earlier run of this removal left"} and continues from this step.`;
        }
        case "receipt":
          if (left.detail) return left.detail;
          return `The deploy window of ${ROLE} is held by a \`warden setup\` or upgrade that has not confirmed it closed (a wardensec:window:proof tag on the role). It is not this removal's, so nothing was deleted at this step and the window was left as it is. Run that command again where it was started so it closes its window, then run \`warden uninstall\` again.`;
        case "marker": {
          const which = named(left.stacks);
          return `The deploy window of ${ROLE} is held for an operation that is not this removal's${which === "" ? ", on a marker that names no stack" : `, on ${which}`}. Nothing was deleted at this step, and the window was left as it is. See the role's wardensec:window:stack tags with \`aws iam list-role-tags --role-name ${role}\`; once nothing runs on the stack a tag names, whoever started that operation removes its tag. Then ${again}.`;
        }
        case "grant": {
          const n = left.count === 1 ? "1 grant" : `${left.count ?? 0} grants`;
          return `Role ${role} holds ${n} the deploy window never gives: an inline policy, or a policy other than ${DEPLOY_ROLE_NAME}-1..${DEPLOY_POLICY_COUNT}. Warden never removes a grant it did not give, so nothing was deleted at this step and the role was left as it is. See them with \`aws iam list-role-policies --role-name ${role}\` and \`aws iam list-attached-role-policies --role-name ${role}\`; once whoever added them has removed them, ${again}.`;
        }
        case "unread":
          return `The stack that holds the deploy window of ${ROLE}, ${named(left.stacks)}, could not be read, so this run cannot tell whether its operation has finished. Nothing was deleted at this step, and the window was left open. ${AGAIN} in a few minutes.`;
        case "changed":
          return `Another deploy-window change appeared on ${ROLE} while this run was closing the window ${own ? OWN_HELD : leftOpen}, so it stopped${left.detail ? ` (${left.detail})` : ""}. Nothing was deleted at this step. ${AGAIN} in a few minutes.`;
        case "interrupted":
          return `This run began closing the deploy window ${own ? `of ${ROLE} that ${OWN_HELD}` : `${leftOpen} on ${ROLE}`}, and a call failed part way (${left.detail ?? "Error"}): some of its expired leases or temporary policies may already be removed, and the rest are as they were. No stack was deleted at this step. ${AGAIN} in a few minutes: it reads the role again and finishes the close.`;
        case "unclosed":
          return `This run closed ${own ? `the deploy window of ${ROLE} that ${OWN_HELD}` : `${whose === "unknown" ? "what was left open" : "what an earlier run of this removal left"} on ${ROLE}`}, but the role did not read back closed (${left.detail ?? "unread"}). Nothing was deleted at this step. Check it with \`aws iam list-attached-role-policies --role-name ${role}\`, then ${again}.`;
      }
  }
}

/** The line a run prints when it closed a window an earlier run of this removal left open. */
export function leftWindowSettled(left: Extract<LeftWindow, { state: "settled" }>, role: string): string {
  const ROLE = roleWords(role);
  const what = [
    left.expired > 0 ? `its lease had expired` : "",
    left.stacks.length > 0 ? `${named(left.stacks)} no longer ran its operation` : "",
  ].filter(Boolean);
  return `An earlier run of this removal left the deploy window of ${ROLE} open${what.length > 0 ? ` (${what.join("; ")})` : ""}. This run closed it and read the role back closed${left.detached > 0 ? `, with ${left.detached} temporary ${left.detached === 1 ? "policy" : "policies"} detached` : ""}. Going on.`;
}

/** The line a run prints when it closed the window the install service held for this run's own deletes. */
export function ownWindowClosed(left: Extract<LeftWindow, { state: "settled" }>, role: string): string {
  const ROLE = roleWords(role);
  const what =
    left.stacks.length > 0
      ? `deletion of ${named(left.stacks)}, which has finished`
      : "own deletions, which have finished";
  return `The install service held the deploy window of ${ROLE} for this removal's ${what}. This run closed the window and read the role back closed${left.detached > 0 ? `, with ${left.detached} temporary ${left.detached === 1 ? "policy" : "policies"} detached` : ""}.`;
}

/**
 * The one sentence a run prints where its close of the window the install service held for its own deletions did not
 * finish: why, and what happens and what to do. Nothing in it is an earlier run's.
 */
export function ownWindowNotClosed(
  left: LeftWindow | { readonly state: "unread"; readonly code: string },
  role: string,
): string {
  const ROLE = roleWords(role);
  const why = (() => {
    switch (left.state) {
      case "unread":
        return `the role could not be read (${left.code})`;
      case "waiting":
        return `AWS is still running the operation on ${named(left.stacks)}`;
      case "held":
        switch (left.by) {
          case "lease":
            return `a lease on it runs until ${utcMinute(left.until ?? 0)} UTC`;
          case "receipt":
          case "marker":
          case "grant":
            return "something that is not this removal's holds it too";
          case "unread":
            return `the stack it was held for, ${named(left.stacks)}, could not be read`;
          case "changed":
            return "another deploy-window change appeared on the role while this run closed it";
          case "interrupted":
            return `a call failed part way (${left.detail ?? "Error"}), so some of its temporary policies may already be detached`;
          case "unclosed":
            return `the role did not read back closed (${left.detail ?? "unread"})`;
        }
        return "it is held";
      default:
        return "it is held";
    }
  })();
  return `The deploy window of ${ROLE} that ${OWN_HELD} was not closed at this step, because ${why}; the next deletion that needs the window closes it first, or stops and says what holds it, and if this run stops before then, ${again}.`;
}

/** The line a run prints while it waits for its own earlier operation before closing the window it holds. */
export function leftWindowWaiting(stacks: readonly MarkedStack[]): string {
  return `Still waiting for ${named(stacks)}, which this removal started earlier, before closing the deploy window it holds.`;
}

/** The paragraph for a window that would not open after nothing was found holding it. */
export function windowNotOpened(detail: string, role: string, heldUntilMs?: number): string {
  const when = heldUntilMs === undefined ? "in a few minutes" : `at or after ${new Date(heldUntilMs).toISOString()}`;
  return `The deploy window of ${roleWords(role)} could not be opened (${detail.replace(/\.$/, "")}). Nothing was deleted at this step. ${AGAIN} ${when}. ${WINDOW_STATUS}`;
}
