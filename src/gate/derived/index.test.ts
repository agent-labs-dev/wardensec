import { describe, expect, it } from "vitest";
import { foldWith } from "../__fixtures__/fold.js";
import { effectiveState } from "../effective.js";
import { GENESIS_HASH } from "./genesis.js";
import { DERIVERS, GATE_DRIFT_PARAMS } from "./index.js";

// (wiring audit 2, B2): once a genesis exists the bell sets the gate stack's GenesisHash to position 0's record hash,
// the same hash the gate's mode reads from the authority bucket, so the gate stops being pre-genesis on a real install.
// It reads no policy row and no caller's value: only the fold's own hash of the record it verified.

const NOW = Date.parse("2027-04-04T00:00:00Z");
const H = "7".repeat(64);
const install = (genesis_hash: string | null) =>
  foldWith([], { install: genesis_hash === null ? null : { hub_account_id: "111122223333", genesis_hash } } as never);

describe("the gate stack's GenesisHash", () => {
  it("is position 0's record hash once a genesis exists, and nothing before", () => {
    const after = effectiveState(install(H), NOW, { home_region: "eu-west-1", enabled_regions: [] }, DERIVERS);
    expect(after.params.filter((p) => p.stack === "gate")).toEqual([
      { stack: "gate", name: "GenesisHash", value: H, rows: [] },
    ]);
    const before = effectiveState(install(null), NOW, { home_region: "eu-west-1", enabled_regions: [] }, [
      GENESIS_HASH,
    ]);
    expect(before.params).toEqual([]);
  });

  it("is in the bell's derivers, and its drift is named by the closed list", () => {
    expect(DERIVERS).toContain(GENESIS_HASH);
    expect(GATE_DRIFT_PARAMS).toContain("gate.GenesisHash");
  });

  it("never takes a hash that is not one", () => {
    const bad = effectiveState(install("not-a-hash"), NOW, {}, [GENESIS_HASH]);
    expect(bad.params).toEqual([]);
  });
});

// Every parameter a deriver sets is counted under a label in the closed set: the agents' grant is two parameters from
// one signed choice, and both are labelled.
describe("the closed drift labels", () => {
  it("name both of the agents' model lists", () => {
    const fold = foldWith([{ key: "agents.models", value: { refuter: "off" } as never, by: "c".repeat(64) }]);
    const eff = effectiveState(
      fold,
      NOW,
      { hub_live: { AgentModelArns: "prior", AgentRoutedModelArns: "prior" } },
      DERIVERS,
    );
    const agents = eff.params.filter((p) => p.name.startsWith("Agent")).map((p) => `${p.stack}.${p.name}`);
    expect(agents).toEqual(["hub.AgentModelArns", "hub.AgentRoutedModelArns"]);
    for (const label of agents) expect(GATE_DRIFT_PARAMS).toContain(label);
  });
});
