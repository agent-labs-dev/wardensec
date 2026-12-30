import {
  type Captured,
  HostInterrupted,
  type HostPorts,
  HostRefused,
  type RunPlan,
  type TeardownReadback,
} from "./host.js";
import { captureRoles, IsolationRefused, requireIsolation, type TrialIsolation } from "./isolation.js";

export interface CaptureEngine {
  preflight(): Promise<void>;
  start(plan: RunPlan, signal: AbortSignal): Promise<void>;
  isolation(plan: RunPlan, signal: AbortSignal): Promise<TrialIsolation>;
  inventory(plan: RunPlan, session: Buffer, signal: AbortSignal): Promise<Captured>;
  teardown(plan: RunPlan): Promise<void>;
  readback(plan: RunPlan): Promise<TeardownReadback>;
}

export function capturePlan(id: string): RunPlan {
  if (!/^[a-f0-9]{32}$/.test(id)) throw new Error("TRIAL_RUN_ID");
  const run = `wd-trial-${id}`;
  return {
    id: run,
    containers: captureRoles.map((role) => `${run}-${role}`),
    channels: [`${run}-relay`, `${run}-worker`],
    credentials: `${run}-broker-stdin`,
  };
}

export function capturePorts(
  engine: CaptureEngine,
  resolveSession: (signal: AbortSignal) => Promise<Buffer>,
  caller: number,
): Pick<HostPorts, "preflight" | "plan" | "capture" | "teardown" | "readback"> {
  return {
    preflight: () => engine.preflight(),
    plan: capturePlan,
    async capture(plan, signal) {
      await engine.start(plan, signal);
      const checked = async () => {
        try {
          return requireIsolation(await engine.isolation(plan, signal), plan.id, caller);
        } catch (error) {
          if (error instanceof HostInterrupted) throw error;
          if (error instanceof HostRefused) throw new HostRefused("TRIAL_ISOLATION", error.detail);
          throw new HostRefused("TRIAL_ISOLATION", [
            (error instanceof IsolationRefused ? error : new IsolationRefused("unread")).message,
          ]);
        }
      };
      const mode = await checked();
      signal.throwIfAborted();
      const session = await resolveSession(signal);
      try {
        if ((await checked()) !== mode)
          throw new HostRefused("TRIAL_ISOLATION", [new IsolationRefused("mode").message]);
        signal.throwIfAborted();
        return { ...(await engine.inventory(plan, session, signal)), isolation: mode };
      } finally {
        session.fill(0);
      }
    },
    teardown: (plan) => engine.teardown(plan),
    readback: (plan) => engine.readback(plan),
  };
}
