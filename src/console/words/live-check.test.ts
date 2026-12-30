import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DEFEND_ACCESS_WORDS } from "./defend-access.js";

// A step's check before it is signed is a live re-read of its target. "Dry run" is kept for a plan signed to change
// nothing and for a decoy drill.
const ROOT = join(import.meta.dirname, "..", "..", "..");
const read = (path: string): string => readFileSync(join(ROOT, path), "utf8");

describe("what the console says happens before a step acts", () => {
  it("says each step's target is checked live, never that the step is dry-run", () => {
    expect(DEFEND_ACCESS_WORDS.what).toMatch(/checked live/);
    expect(DEFEND_ACCESS_WORDS.preview_dry).toBe("Live check: not run.");
    expect(read("src/console/pages/chat.ts")).toMatch(/checked against its live target/);
    expect(read("docs/architecture.md")).toMatch(/plan page \(steps, targets, live check, undo\)/);
    for (const text of [
      JSON.stringify(DEFEND_ACCESS_WORDS),
      read("src/console/pages/chat.ts"),
      read("docs/architecture.md"),
    ]) {
      expect(text).not.toMatch(/(?:each|every) step (?:is |was )?dry[- ]run|targets, dry run|dry run: not run/i);
    }
  });

  it("holds the plan drafter to it: every method it records is a live re-read, and the demo's plans record the same", () => {
    const methods = [...read("src/verifier/steps-plans.ts").matchAll(/method: "([a-z0-9_]+)"/g)].map((m) => m[1]);
    expect(methods.length).toBeGreaterThan(0);
    expect(new Set(methods)).toEqual(new Set(["live_reread"]));
    expect(read("src/console/__fixtures__/demo-plans.ts")).not.toMatch(/aws_dryrun|k8s_dryrun/);
  });
});
