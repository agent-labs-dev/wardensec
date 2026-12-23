import { describe, expect, it } from "vitest";
import type { DecommissionView, FoldState } from "../authority/kernel/fold.js";
import { foldWith } from "./__fixtures__/fold.js";
import { installationHold } from "./decommission.js";

const release = "b".repeat(64);
function state(status: DecommissionView["status"], target = release): FoldState {
  const base = foldWith();
  return {
    ...base,
    trust: { ...base.trust, adopted: { release_sha256: release } } as FoldState["trust"],
    install_records: {
      ...base.install_records,
      decommissions: [
        {
          body_sha256: "d".repeat(64),
          seq: 1,
          release_sha256: target,
          reason: "retire",
          status,
          from_ms: 100,
          until_ms: 200,
          effective_at_ms: 100,
        },
      ],
    },
  };
}

describe("installation decommission hold", () => {
  it.each(["waiting", "scheduled"] as const)("does not extend a %s window", (status) => {
    expect(installationHold(state(status))).toBeNull();
  });
  it("keeps the installation held after the signed removal window ends", () => {
    expect(installationHold(state("ended"))).toMatchObject({
      code: "GATE_DECOMMISSION_IN_FORCE",
      detail: expect.stringContaining("Removal in progress since"),
    });
  });
  it("keeps the installation held across release adoption", () => {
    expect(installationHold(state("in_force"))?.code).toBe("GATE_DECOMMISSION_IN_FORCE");
    expect(installationHold(state("in_force", "c".repeat(64)))?.code).toBe("GATE_DECOMMISSION_IN_FORCE");
    expect(installationHold(foldWith())).toBeNull();
  });
});

it("names unread release evidence on the hold shared by rollback", () => {
  const key = `stock/${release}.txt`;
  const unread = { ...foldWith(), degraded: "unread" as const, evidence_gaps: [{ kind: "release stock", key }] };
  expect(installationHold(unread)).toEqual({
    code: "GATE_FOLD_DEGRADED",
    detail: `Could not read release stock at ${key}, so restore the verified stock manifest and its named objects before retrying the release or rollback.`,
  });
});
