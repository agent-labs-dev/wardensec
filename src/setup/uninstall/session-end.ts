import { z } from "zod";
import { STACK_NAMES } from "../../install/contract.js";
import { type WindowPort, windowDeployRoleName } from "../../install/deploy-window.js";
import { withSetupWindowSession } from "../../install/deploy-window-caller.js";
import type { SetupAws } from "../aws.js";
import { classifyExpiry } from "../session.js";
import { removalOutlastsSession, type StepRef, sessionEndedStop } from "../uninstall-words.js";

// A signed removal outlasts many administrator sessions: it is said before the removal starts, and a session that ends
// part way through is said once, with nothing recorded as failed, so the next run continues it. The session is the one
// the command started with: nothing here renews or reads it again.

// "About" figures from measured removals with Defend, rounded up so a session too short for any of them is told: the
// Defend stack's delete took up to 22.4 minutes, the hub's 21.4, a whole removal 65 to 75 on ECS and about 80 on EKS.
export const DEFEND_DELETE_MS = 23 * 60_000;
export const HUB_DELETE_MS = 22 * 60_000;
/** Every other step together: what the longest measured removal (80 minutes) leaves after those two, rounded up. */
export const OTHER_REMOVAL_MS = 37 * 60_000;
export const SLOW_STACKS: Readonly<Record<string, number>> = Object.freeze({
  [STACK_NAMES.defend]: DEFEND_DELETE_MS,
  [STACK_NAMES.hub]: HUB_DELETE_MS,
});

/** How long this removal usually takes, given the slow stacks it still has to delete. */
export const usualRemovalMs = (slow: readonly string[]): number =>
  slow.reduce((ms, name) => ms + (SLOW_STACKS[name] ?? 0), OTHER_REMOVAL_MS);

/** Where a run stood when its session was found to be over. */
export interface SessionStop {
  /** The steps running then; none: no step was. */
  readonly running?: readonly StepRef[];
  /** The running steps are stacks the last read showed deleting, or stacks the install service removes together. */
  readonly stacks?: "deleting" | "together";
  /** The step that had not started yet, when the run stood between two. */
  readonly next?: StepRef | undefined;
  /** The run was waiting for the removal to be signed. */
  readonly waiting?: boolean;
  readonly plan?: { readonly steps: readonly StepRef[] };
}

/** Keep enough of the administrator session for the next operation and a verified deploy role close. */
export function withRemovalSession<T>(
  deadline: number | undefined,
  now: () => number,
  owed: (message: string) => void,
  run: () => Promise<T>,
): Promise<T> {
  return deadline === undefined
    ? run()
    : withSetupWindowSession({ deadline, now, stepMs: 2 * 60_000, closeSettled: true, owed }, run);
}

export function removalSession(o: {
  readonly aws: SetupAws;
  /** When the session ends, as the launcher or the credential chain gave it; null when unknown. */
  readonly endsAt: Date | null;
  readonly now: () => number;
}) {
  let ended: { readonly at: number; readonly given: boolean } | null = null;
  /** The deploy window's tags and policies this run wrote on Wardensec-Deploy and has not seen removed. */
  const held = new Set<string>();
  /** The role of the window port this run watches: Wardensec-DeployV2 on a fresh serial install. */
  let role = "";
  /** Asks AWS who the session is, and only after something failed. */
  async function expired() {
    if (ended !== null) return ended;
    try {
      await o.aws.call("sts", "GetCallerIdentity", {}, z.unknown());
    } catch (e) {
      if (classifyExpiry(e) !== "expired") return null;
      const now = o.now();
      const given = o.endsAt !== null && o.endsAt.getTime() <= now;
      ended = { at: given && o.endsAt !== null ? o.endsAt.getTime() : now, given };
    }
    return ended;
  }
  return {
    endsAt: o.endsAt,
    over: async (): Promise<boolean> => (await expired()) !== null,
    /** The paragraph that ends a run whose session is over, or null while AWS still accepts it. */
    async stopped(stop: SessionStop, signedUntil: number | null): Promise<string | null> {
      const end = await expired();
      if (end === null) return null;
      const gate = stop.plan?.steps.find((s) => s.action === "delete_stack" && s.target === STACK_NAMES.gate)?.n;
      const at = stop.running?.[0]?.n ?? stop.next?.n;
      return sessionEndedStop({
        ...stop,
        ...end,
        now: o.now(),
        signedUntil,
        // While wardensec-gate stands, its reconcile ring closes a window nobody holds; after its step, nothing but a
        // later run of this removal does.
        windowLeft: held.size > 0 && gate !== undefined && at !== undefined && at > gate ? role : null,
      });
    },
    /** One sentence when the session ends before this removal usually would; null otherwise, or when that is unknown. */
    outlasts(slow: readonly string[], continuing: boolean): string | null {
      if (o.endsAt === null) return null;
      const usualMs = usualRemovalMs(slow);
      const leftMs = o.endsAt.getTime() - o.now();
      if (leftMs <= 0 || leftMs >= usualMs) return null;
      return removalOutlastsSession({
        usualMs,
        leftMs,
        endsAt: o.endsAt.getTime(),
        defend: slow.includes(STACK_NAMES.defend),
        continuing,
      });
    },
    /** The deploy window's port, noting what this run holds open. */
    watch(port: WindowPort): WindowPort {
      role = windowDeployRoleName(port);
      return {
        ...port,
        async tagRole(tags, prepare) {
          await port.tagRole(tags, prepare);
          for (const key of Object.keys(tags)) held.add(key);
        },
        async untagRole(keys, markers) {
          await port.untagRole(keys, markers);
          for (const key of keys) held.delete(key);
        },
        async attachPolicy(arn, owner, prepare) {
          await port.attachPolicy(arn, owner, prepare);
          held.add(arn);
        },
        async detachPolicy(arn, owner) {
          await port.detachPolicy(arn, owner);
          held.delete(arn);
        },
      };
    },
  };
}

export type RemovalSession = ReturnType<typeof removalSession>;
