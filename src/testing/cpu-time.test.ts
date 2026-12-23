import { expect, it, vi } from "vitest";
import { startCpuTimer } from "./__fixtures__/cpu-time.js";

it("reports user and system CPU time since the interval started, in milliseconds", () => {
  const start = { user: 10_000, system: 4_000 };
  const usage = vi.spyOn(process, "cpuUsage").mockReturnValueOnce(start).mockReturnValueOnce({
    user: 2_000,
    system: 500,
  });
  const elapsed = startCpuTimer();
  expect(elapsed()).toBe(2.5);
  expect(usage).toHaveBeenNthCalledWith(1);
  expect(usage).toHaveBeenNthCalledWith(2, start);
});
