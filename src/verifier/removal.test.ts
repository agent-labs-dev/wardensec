import { describe, expect, it } from "vitest";
import type { DecommissionView, FoldState } from "../authority/kernel/fold.js";
import { installationHold } from "../gate/decommission.js";
import { decommissionInForce } from "../setup/uninstall-entry.js";
import { removalInForce } from "./removal.js";

const RUNNING = "b".repeat(64);
const BODY = "d".repeat(64);

function state(status: DecommissionView["status"], release = RUNNING, adopted: string | null = RUNNING): FoldState {
  const d = { body_sha256: BODY, seq: 1, release_sha256: release, reason: "retire", status };
  return {
    trust: adopted === null ? null : { adopted: { release_sha256: adopted } },
    install_records: { decommissions: [{ ...d, from_ms: 100, until_ms: 200, effective_at_ms: 100 }] },
  } as unknown as FoldState;
}

// One in-force test for the verifier's Defend reading, the gate's installation hold and the uninstall.
describe("the signed removal in force", () => {
  it("is the decommission in force for the running release, read alike by all three", () => {
    expect(removalInForce(state("in_force"))?.body_sha256).toBe(BODY);
    expect(installationHold(state("in_force"))?.code).toBe("GATE_DECOMMISSION_IN_FORCE");
    expect(decommissionInForce(state("in_force"))).toBe(BODY);
  });

  it("holds protection after the deletion authority expires", () => {
    expect(removalInForce(state("ended"))).toBeUndefined();
    expect(decommissionInForce(state("ended"))).toBeNull();
    expect(installationHold(state("ended"))?.code).toBe("GATE_DECOMMISSION_IN_FORCE");
  });

  it.each([
    ["waiting", RUNNING, RUNNING],
    ["scheduled", RUNNING, RUNNING],
    ["in_force", "c".repeat(64), RUNNING],
    ["in_force", RUNNING, null],
  ] as const)("is none for a %s decommission of %s with %s adopted", (status, release, adopted) => {
    const s = state(status, release, adopted);
    expect(removalInForce(s)).toBeUndefined();
    expect(installationHold(s)?.code).toBe(status === "in_force" ? "GATE_DECOMMISSION_IN_FORCE" : undefined);
    expect(decommissionInForce(s)).toBeNull();
  });
});
