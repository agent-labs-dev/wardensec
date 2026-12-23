import { describe, expect, it } from "vitest";
import { localAuthority } from "../console/__fixtures__/local-authority.js";
import { wireAuthority } from "../console/command.js";
import { createObsLogger } from "../log.js";
import { assuranceOf } from "../posture/assurance.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import type { AuthorityRun } from "./authority.js";
import { persistPosture } from "./posture-step.js";

const NOW = Date.UTC(2026, 9, 20, 12, 0, 0);
const RUN = "01JAAAAAAAAAAAAAAAAAAAAAAA";

async function authority(): Promise<Pick<AuthorityRun, "state" | "held">> {
  const state = await wireAuthority(localAuthority(() => NOW).source, () => NOW, silentLog, 0).authority.fold();
  return { state, held: state };
}

describe("the run's write of the assurance panel's facts names the hosting", () => {
  const log = createObsLogger({ level: "silent" });

  it("states ECS hosting when the run is an ECS task, so the panel never reads the missing cluster as a failed read", async () => {
    const facts = await persistPosture({
      store: null,
      authority: await authority(),
      run_id: RUN,
      nowMs: NOW,
      hosting: "ecs",
      log,
    });
    expect(facts?.hosting).toBe("ecs");
    expect(assuranceOf(facts as NonNullable<typeof facts>).find((r) => r.id === "cluster_audit_log")?.value).toBe(
      "ecs_record",
    );
  });

  it("states nothing on EKS, and the cluster rows are unread, as before", async () => {
    const facts = await persistPosture({ store: null, authority: await authority(), run_id: RUN, nowMs: NOW, log });
    expect(facts).not.toBeNull();
    expect(facts).not.toHaveProperty("hosting");
    expect(assuranceOf(facts as NonNullable<typeof facts>).find((r) => r.id === "cluster_audit_log")?.unread).toBe(
      true,
    );
  });
});
