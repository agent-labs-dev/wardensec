import type { StepRun } from "./execute.js";
import { type Print, withReminder } from "./live.js";
import { removalCommand } from "./read-report.js";

const POLL_MS = 30_000;
const WAIT_MS = 50 * 60_000;
const MARGIN_MS = 60_000;

export function ecsWaitLine(name: string) {
  return `ECS is deleting ${name}. Warden will check all pending task definitions after stack removal.`;
}

/** One read-only round for all outstanding families, followed by one shared pause. */
export function waitForTaskDefinitions<T>(
  rows: readonly T[],
  verify: (row: T) => Promise<StepRun>,
  clock: {
    now(): number;
    sleep?: ((ms: number) => Promise<void>) | undefined;
    sessionEndsAt?: number | undefined;
    removalEndsAt?: number | null | undefined;
    print?: Print | undefined;
    signed: boolean;
  },
): Promise<Map<T, StepRun>> {
  const session = clock.sessionEndsAt ?? Infinity;
  const approval = clock.removalEndsAt ?? Infinity;
  const deadline = Math.min(clock.now() + WAIT_MS, Math.min(session, approval) - MARGIN_MS);
  const results = new Map<T, StepRun>();
  let pending = [...rows];
  return withReminder(
    clock.print,
    () => `ECS to release ${pending.length} task definition families`,
    async () => {
      for (let round = 0; round <= WAIT_MS / POLL_MS && clock.now() <= deadline; round++) {
        const reads = await Promise.all(
          pending.map(async (row): Promise<StepRun> => {
            try {
              return await verify(row);
            } catch {
              return { failed: "TaskDefinitionsNotRead" };
            }
          }),
        );
        let failed = false;
        pending = pending.filter((row, index) => {
          const out = reads[index] ?? { failed: "TaskDefinitionsNotRead" };
          if (typeof out === "object" && out.ecsPending) return true;
          results.set(row, out);
          if (typeof out === "object") failed = true;
          return false;
        });
        if (failed || pending.length === 0) return results;
        if (!clock.sleep || round === WAIT_MS / POLL_MS || clock.now() + POLL_MS > deadline) break;
        await clock.sleep(POLL_MS);
      }
      const refresh = session <= approval && session - clock.now() <= POLL_MS + MARGIN_MS;
      const remedy = removalCommand({ wait: clock.signed && approval - clock.now() > POLL_MS + MARGIN_MS });
      for (const row of pending)
        results.set(row, {
          failed: "TaskDefinitionNotDeleted",
          detail: `ECS has not confirmed deletion of all task definitions. ${refresh ? "Refresh your AWS sign-in and run" : "Run"} ${remedy} to continue.`,
        });
      return results;
    },
  );
}
