import { expect, it } from "vitest";
import { DEFEND_UNCONFIRMED, planRefusals, withRemedy } from "./defend-staged.js";

it.each(["GATE_DEPLOY_WINDOW_BUSY", "GATE_DEPLOY_NOT_SETTLED"])(
  "points to the deploy window when the gate refuses with %s",
  (code) => {
    const detail = "An IAM write is unresolved. Reconcile the deployment journal before opening a window.";
    for (const line of [
      planRefusals([{ code, detail }]),
      planRefusals([{ code: "DEFEND_READBACK", detail: `${code}: ${detail}` }]),
      withRemedy(`${code}: ${detail}`),
    ]) {
      expect(line).toContain("warden setup window-status");
      expect(line).toContain("warden defend on");
      expect(line).not.toMatch(/stack events|deployment journal|\.\./);
    }
  },
);

it("keeps stack diagnostics for other Defend deployment errors", () => {
  const line = planRefusals([{ code: "DEFEND_READBACK", detail: "The stack rejected the update." }]);
  expect(line).toContain("The stack rejected the update. Review the stack events");
});

it("gives a safe next step when the gate cannot confirm deployment", () => {
  expect(DEFEND_UNCONFIRMED).toContain("warden setup window-status");
  expect(DEFEND_UNCONFIRMED).toContain("warden defend on");
  expect(DEFEND_UNCONFIRMED).not.toMatch(/lost|remov|uninstall/i);
});
