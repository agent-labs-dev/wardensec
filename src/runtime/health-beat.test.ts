import { readFileSync, statSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { ECS_HEALTH_BEAT_MS, ECS_HEALTH_FILE } from "./ecs-paths.js";
import { startHealthBeat } from "./health-beat.js";

vi.mock("node:fs/promises", () => ({ writeFile: vi.fn(() => Promise.resolve()) }));

afterEach(() => vi.useRealTimers());

const quiet = () => ({ warn: vi.fn() });

describe("the worker's sign of life", () => {
  it("touches the health file at once, then every 30 seconds until it is stopped", async () => {
    vi.useFakeTimers();
    const stop = startHealthBeat({ log: quiet() });
    const touches = () => vi.mocked(writeFile).mock.calls.map(([file]) => file);
    expect(touches()).toEqual([ECS_HEALTH_FILE]);
    await vi.advanceTimersByTimeAsync(2 * ECS_HEALTH_BEAT_MS);
    expect(touches()).toEqual([ECS_HEALTH_FILE, ECS_HEALTH_FILE, ECS_HEALTH_FILE]);
    stop();
    await vi.advanceTimersByTimeAsync(10 * ECS_HEALTH_BEAT_MS);
    expect(touches()).toHaveLength(3);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("writes something each time, so the file's age moves, and lets nobody else read it", async () => {
    const { writeFile: real } = await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");
    startHealthBeat({ log: quiet(), every: () => () => undefined });
    const [, content, options] = vi.mocked(writeFile).mock.calls[0] ?? [];
    const dir = makeTempDir("wd-beat-");
    const file = join(dir, "health");
    await real(file, content as string, options);
    expect(readFileSync(file, "utf8")).not.toBe("");
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it("goes on after a failed write, and says so once", async () => {
    const log = quiet();
    let beat: () => void = () => undefined;
    let writes = 0;
    startHealthBeat({
      log,
      write: () => {
        writes++;
        return Promise.reject(Object.assign(new Error("disk full"), { code: "ENOSPC" }));
      },
      every: (ms, f) => {
        expect(ms).toBe(ECS_HEALTH_BEAT_MS);
        beat = f;
        return () => undefined;
      },
    });
    beat();
    beat();
    await vi.waitFor(() => expect(log.warn).toHaveBeenCalled());
    expect(writes).toBe(3);
    expect(log.warn).toHaveBeenCalledOnce();
    expect(log.warn.mock.calls[0]?.[0]).toBe("health.beat.unwritten");
  });

  it("does not keep the process alive", () => {
    const set = vi.spyOn(globalThis, "setInterval");
    const stop = startHealthBeat({ log: quiet() });
    const timer = set.mock.results[0]?.value as NodeJS.Timeout;
    expect(timer.hasRef()).toBe(false);
    stop();
  });
});
