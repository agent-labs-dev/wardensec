import { describe, expect, it } from "vitest";
import { type Progress, type ProgressStep, progressLines } from "./uninstall-progress.js";

// The stop report's stack summary: when step 24 finishes, 25 fails (DeployWindowBusy), and 26 and 27
// not started, and the report said "Stacks still present: none." while wardensec-release, wardensec-base-deploy and
// wardensec-base all stood. A reader takes that line as everything gone.

const stack = (n: number, target: string, status: ProgressStep["status"], code?: string): ProgressStep => ({
  n,
  phase: "stacks",
  action: "delete_stack",
  by: "administrator",
  target,
  quarantined: false,
  status,
  ...(code === undefined ? {} : { code }),
});

const stopped = (steps: ProgressStep[]): Progress => ({
  v: 1,
  kind: "wardensec.uninstall.progress",
  uninstall_id: "01JZ0000000000000000000000",
  install_id: "q2r3s4t5",
  release: "v0.0.0",
  started_at: "2026-11-25T19:03:14Z",
  updated_at: "2026-11-25T19:03:16Z",
  state: "stopped",
  decommission: "in_force",
  steps,
  report_mailed_at: null,
  observation: 0,
  proof: null,
});

describe("the stop report's stack summary", () => {
  it("does not say no stack is present while some are unconfirmed or not started", () => {
    const lines = progressLines(
      stopped([
        stack(24, "wardensec-gate", "done"),
        stack(25, "wardensec-release", "failed", "DeployWindowBusy"),
        stack(26, "wardensec-base-deploy", "not_started"),
        stack(27, "wardensec-base", "not_started"),
      ]),
    );
    expect(lines).not.toContain("Stacks still present: none.");
    expect(lines.filter((l) => l.startsWith("Stacks still present"))).toEqual([]);
    expect(lines).toContain("Stacks confirmed removed: wardensec-gate.");
    expect(lines).toContain("Stack removals not confirmed: wardensec-release.");
    expect(lines).toContain("Stack removals not started: wardensec-base-deploy, wardensec-base.");
  });

  it("still names a stack read standing", () => {
    const lines = progressLines(
      stopped([stack(14, "wardensec-hub", "failed", "StackStillPresent"), stack(15, "wardensec-gate", "not_started")]),
    );
    expect(lines).toContain("Stacks still present: wardensec-hub.");
  });
});
