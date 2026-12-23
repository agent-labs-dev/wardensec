import { describe, expect, it, vi } from "vitest";
import { ACCOUNT } from "../testing/authority-ledger.js";
import { estate, foldNow } from "../testing/defend-authority.js";
import { defendOnDoneLines, defendReadback, stagedDefendScope, writeDefendStop } from "./defend-on.js";
import { defendEnrollmentNext, planRefusals } from "./defend-staged.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

describe("warden defend on, once deployed", () => {
  it("prints the deploy-role list by default, with where to paste it", () => {
    const lines = defendOnDoneLines(
      "console.example.invalid",
      [
        { arn: "arn:aws:iam::111122223333:role/Wardensec-Deploy", unique_id: "AROAEXAMPLEDEPLOY001" },
        { arn: "arn:aws:iam::111122223333:role/ci-deployer", unique_id: "AROAEXAMPLEDEPLOYR01" },
      ],
      0,
    );
    expect(lines).toEqual([
      "CloudFormation reported completed Defend stacks at 1970-01-01T00:00:00.000Z. Verifier self-check unread. Open Settings › Defend at https://console.example.invalid/settings#defend.",
      "Paste these lines into its deploy-role field, then sign:",
      "  arn:aws:iam::111122223333:role/Wardensec-Deploy AROAEXAMPLEDEPLOY001",
      "  arn:aws:iam::111122223333:role/ci-deployer AROAEXAMPLEDEPLOYR01",
      "Paste the links from your AWS subscription emails into this command:\n  warden alerts confirm",
    ]);
  });

  it("says so when IAM could not be read, and never prints an empty list to sign", () => {
    const lines = defendOnDoneLines(
      "console.example.invalid",
      { unread: "IAM's role listing was refused or failed" },
      0,
    );
    expect(lines.join("\n")).toContain("could not be read (IAM's role listing was refused or failed)");
    expect(lines.join("\n")).not.toContain("Paste these lines");
  });
});

it("keeps cost next to the action scope and only shows configured optional settings", () => {
  const { L } = estate(true, {}, [], { witness: false });
  const state = foldNow(L);
  const prices = { defend: 2, withDefend: 5, source: "Pricing estimate" };
  const lines = defendReadback(state, prices, "email", ACCOUNT, []);
  expect(lines.slice(1, 5).map((line) => line.split(":")[0])).toEqual([
    "Proposed action scope",
    "Clusters",
    "Actions",
    "Cost",
  ]);
  expect(lines[4]).toContain("including $2.00 for Defend, plus AWS usage charges. Pricing estimate.");
  expect(lines[5]).toContain("wardensec-member-defend");
  const choice = state.genesis?.defend;
  expect(stagedDefendScope({ ...choice, settings: {} }, prices)).toEqual([
    `Proposed action scope: ${ACCOUNT}.`,
    "Clusters in the proposed action scope: none.",
    "Actions: identities, containment. An approver signs a response or a standing order.",
    lines[4],
  ]);
  expect(lines.join("\n")).not.toMatch(/Watchdog:|Break-glass identities:|Hosts it may reach:|Model:/);
});

it("keeps the plan remedy and directs unfinished enrollment to its own instructions", () => {
  const lines: string[] = [];
  const problem = planRefusals([{ code: "NotReady", detail: "Stack is pending" }]);
  expect(problem).toBeTruthy();
  writeDefendStop((text) => lines.push(text), "DEFEND_READBACK", problem ?? "");
  writeDefendStop(
    (text) => lines.push(text),
    "DEFEND_READBACK",
    "Enrollment incomplete.",
    defendEnrollmentNext("v1.2.3", "us-east-1"),
  );
  expect(lines[0]).toContain("stack events");
  expect(lines[1]).toContain(
    'warden/releases/v1.2.3/enroll-member-defend.sh" enroll HUB_PROFILE MEMBER_PROFILE us-east-1',
  );
  expect(lines.join("")).not.toContain("defend readback");
});
