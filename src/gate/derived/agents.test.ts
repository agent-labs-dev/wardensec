import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { foldWith } from "../__fixtures__/fold.js";
import { effectiveState } from "../effective.js";
import { AGENT_MODELS, agentEstateReads } from "./agents.js";

describe("an installed scanner never uses a legacy shared model route", () => {
  const fold = foldWith([{ key: "llm.enabled", value: true, by: "a".repeat(64) }]);
  it("gives the install plan empty lists even when model access is signed", () => {
    expect(agentEstateReads(fold, null, null)).toEqual({
      "authority.agentModelArns": { ok: true, value: [] },
      "authority.agentRoutedModelArns": { ok: true, value: [] },
    });
  });

  it("clears the hub's prior model grant even without a surviving policy record", () => {
    for (const state of [fold, foldWith()]) {
      const live = { AgentModelArns: "old", AgentRoutedModelArns: "old" };
      const eff = effectiveState(state, 0, { hub_live: live }, [AGENT_MODELS]);
      expect(eff.params).toEqual(Object.keys(live).map((name) => ({ stack: "hub", name, value: "", rows: [] })));
    }
  });

  it("keeps the conditional grants bounded to the declared parameters", () => {
    const hub = readFileSync(new URL("../../../infra/cloudformation/wardensec-hub.yaml", import.meta.url), "utf8");
    const ceilings = readFileSync(
      new URL("../../../infra/cloudformation/wardensec-boundaries.yaml", import.meta.url),
      "utf8",
    );
    const pinned = (text: string) => text.split("\n").filter((line) => line.includes('"Sid":"PinnedModelsOnly"'));
    expect(pinned(hub)).toHaveLength(2);
    expect(pinned(ceilings)).toHaveLength(1);
    const grants = [...pinned(hub), ...pinned(ceilings)];
    for (const grant of grants) expect(grant).toContain('"Resource": !Ref AgentModelArns}');
  });
});
