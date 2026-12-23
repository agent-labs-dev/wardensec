import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { STACK_NAMES } from "../install/contract.js";
import { SetupWindowSessionEnded } from "../install/deploy-window-caller.js";
import { ACCOUNT } from "./__fixtures__/acts.js";
import { SdkError } from "./__fixtures__/sdk.js";
import { goAccount } from "./bootstrap/__fixtures__/go-account.js";
import { GO_RESUME_EXIT } from "./go.js";
import { GO_RENEW_EXIT } from "./session-renew.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);
buildCatalogue({ release: "v1.4.2" });

it("renews the approved installer when a step discovers a short session or an expired token", async () => {
  const runId = "ab".repeat(12);
  const minute = 60_000;
  let fault: "budget" | "expired" | undefined;
  const h = goAccount(false, false, undefined, "ecs", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    replayStep(id, window) {
      // The walk already checked its estimate. The step now sees the live
      // session before it can submit a proposal.
      if (id !== "A05e" || !fault) return 0;
      const left = fault === "budget" ? 5 * minute : 0;
      window.nowMs += end - left - h.now();
      h.setNow(end - left);
      if (fault === "budget") throw new SetupWindowSessionEnded(9 * minute, "");
      throw new SdkError("ExpiredToken", 403);
    },
  });
  let end = h.now() + 60 * minute;
  try {
    h.useNamedRole();
    const expires = new Date(end).toISOString();
    const plan = await h.run({ tty: true, view: "compact", approve: true, runId: `${runId}:plan`, expires });
    expect(plan.code, plan.errors).toBe(74);
    const [sha] = readFileSync(join(h.root, `go-${runId}.sha`), "utf8").split(" ");
    assert(sha);
    const run = { sha, runId: `${runId}:0` };
    const bootstrap = await h.run({ ...run, expires });
    expect(bootstrap.code, bootstrap.errors).toBe(GO_RESUME_EXIT);
    const install = () =>
      h.run({
        ...run,
        installer: true,
        approvedBootstrap: true,
        expires: new Date(end).toISOString(),
        renewedSource: { expires: end, issuedAt: h.now(), actor: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/renewed` },
      });
    for (const failure of ["budget", "expired"] as const) {
      fault = failure;
      const paused = await install();
      expect(paused.code, paused.errors).toBe(GO_RENEW_EXIT);
      expect(paused.errors).not.toContain("GO_SESSION_ENDED");
      expect(paused.asked).toEqual([]);
      expect(h.estate.stacks.has(STACK_NAMES.runtime)).toBe(false);
      end = h.now() + 60 * minute;
    }
    fault = undefined;
    const resumed = await install();
    expect(resumed.code, resumed.errors).toBe(0);
    expect(resumed.asked).toEqual([]);
    expect(h.journal().match(/"act_id":"-","event":"approved"/g)).toHaveLength(1);
  } finally {
    h.restore();
  }
}, 90_000);
