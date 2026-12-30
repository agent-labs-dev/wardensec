import assert from "node:assert/strict";
import { expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { STACK_NAMES } from "../install/contract.js";
import { hashOf } from "./__fixtures__/registry-journeys.js";
import { goAccount } from "./bootstrap/__fixtures__/go-account.js";
import { releaseSetupCommand } from "./dispatch.js";
import type { SetupDeps } from "./dispatch-surface.js";
import { GO_RESUME_EXIT } from "./go.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The first build of the acts catalogue takes seconds. Pay it at import, not inside the test's timeout.
buildCatalogue({ release: "v1.4.2" });

// The hub is deployed and one Region stays denied. The command the stop names must finish the install: a new plan with
// a new exclusion, over a hub that was created under the earlier one.
it("finishes an install after a Region is excluded in a new plan made once the hub is deployed", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    auditRegions: ["eu-west-1", "us-west-2"],
    deniedAuditRegion: "us-west-2",
  });
  try {
    const plan = await h.run({ tty: true });
    expect(plan.code, plan.errors).toBe(0);
    const first = hashOf(plan.text);
    expect((await h.run({ sha: first })).code).toBe(GO_RESUME_EXIT);
    const stopped = await h.run({ sha: first, installer: true, approvedBootstrap: true });
    expect(stopped.code).not.toBe(0);
    expect(h.estate.stacks.get(STACK_NAMES.hub)?.status).toBe("CREATE_COMPLETE");
    const screen = stopped.errors.replace(/\s+/g, " ");
    // One stop, with the Region, the AWS error and one next command.
    expect(stopped.errors).not.toContain("COMMAND_FAILED");
    expect(stopped.errors.match(/^Next:$/gm)).toHaveLength(1);
    expect(stopped.text).not.toMatch(/^Next:$/m);
    expect(screen).toContain("Regional forwarding failed in us-west-2.");
    expect(screen).toContain("cloudformation:DescribeStacks AccessDenied");
    expect(screen).toContain("The hub keeps the Region list it was deployed with.");
    const saved = /setup answers( .*?--expert --audit-region-opt-out us-west-2) && /.exec(screen)?.[1];
    assert(saved);

    // The denial stays. Only the plan changes, by the command the stop printed.
    const said: string[] = [];
    const io = { stdout: (s: string) => void said.push(s), stderr: (s: string) => void said.push(s) };
    const options = saved.trim().split(" ").slice(-3);
    const answered = await releaseSetupCommand(["setup", "answers", "--journal", h.root, ...options], {
      env: { AWS_REGION: "eu-central-1" },
      exists: () => false,
      ...io,
    } as unknown as SetupDeps);
    expect(answered, said.join("")).toBe(0);
    const again = await h.run({ tty: true });
    expect(again.code, again.errors).toBe(0);
    expect(again.text.replace(/\s+/g, " ")).toContain("No live detection in us-west-2");
    const second = hashOf(again.text);
    expect(second).not.toBe(first);
    // The administrator's step is in place, so the launcher goes straight to the installer session.
    const done = await h.run({ sha: second, installer: true, approvedBootstrap: true });
    expect(done.code, done.errors + done.text.slice(-600)).toBe(0);
    expect(done.text).toContain("12 of 12 steps are done.");
    expect(h.estate.stacks.get("wardensec-member-audit-eu-west-1")?.status).toBe("CREATE_COMPLETE");
    expect(h.estate.stacks.has("wardensec-member-audit-us-west-2")).toBe(false);
    expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
    // What the stop disclosed: no resource reads these two, so CloudFormation takes no update that changes only them.
    expect(h.estate.stacks.get(STACK_NAMES.hub)?.parameters).toMatchObject({
      RegionalAuditRegions: "eu-west-1,us-west-2",
      RegionalAuditOptOut: "",
    });
  } finally {
    h.restore();
  }
}, 120_000);
