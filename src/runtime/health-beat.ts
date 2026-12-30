import { writeFile } from "node:fs/promises";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { ECS_HEALTH_BEAT_MS, ECS_HEALTH_FILE } from "./ecs-paths.js";

// The sign of life a worker with no port gives its container health check: a file it touches while its event loop
// turns. The check (ecs-workload-render.ts) reads only the file's age, so a beat says the process is alive, never that
// its work succeeds; alarms cover that. On EKS nothing reads the file.

export interface HealthBeat {
  readonly write?: () => Promise<void>;
  /** Calls `beat` every `ms` until the returned function is called. The timer must not keep the process alive. */
  readonly every?: (ms: number, beat: () => void) => () => void;
  readonly log: Pick<ObsLog, "warn">;
}

const touch = (): Promise<void> => writeFile(ECS_HEALTH_FILE, `${new Date().toISOString()}\n`, { mode: 0o600 });

const unrefEvery = (ms: number, beat: () => void): (() => void) => {
  const timer = setInterval(beat, ms).unref();
  return () => clearInterval(timer);
};

/** Touches the health file now and every 30 seconds until the returned function is called. Logs one failed write. */
export function startHealthBeat({ write = touch, every = unrefEvery, log }: HealthBeat): () => void {
  let said = false;
  const beat = (): void => {
    write().catch((error: unknown) => {
      if (said) return;
      said = true;
      log.warn("health.beat.unwritten", { error: errorInfo(error) });
    });
  };
  beat();
  return every(ECS_HEALTH_BEAT_MS, beat);
}
