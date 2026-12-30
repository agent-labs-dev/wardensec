import { describe, expect, it, vi } from "vitest";
import { run, SHELLS } from "./fixture.js";
import { fresh, installFaultHarness, V2 } from "./launcher-world.js";

// The one launcher case that measures elapsed time, so it runs in the wall-time suite, alone on its worker.
vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

for (const shell of SHELLS) {
  describe(`launcher release keys without hardware under ${shell.name}`, () => {
    it("recovers from a single transient 503 inside the original command bound with a real wait", () => {
      const { w } = fresh();
      const h = installFaultHarness(w, [{ path: "index.txt", attempt: 1, exit: 22, http: "503" }], { realSleep: true });
      const started = Date.now();
      const r = run(w, shell, ["setup"], { env: h.env });
      const elapsedMs = Date.now() - started;
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toContain(`Verified Warden ${V2.name}`);
      expect(h.countOf("index.txt")).toBe(2);
      expect(h.stale()).toEqual([]);
      expect(elapsedMs).toBeGreaterThanOrEqual(900);
      expect(elapsedMs).toBeLessThan(10_000);
    });
  });
}
