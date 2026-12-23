import { describe, expect, it } from "vitest";
import { DetectorId, EvidenceRecord } from "../model/evidence.js";
import {
  canaryEvidence,
  canaryHits,
  directedDrift,
  makeCanaries,
  SYNTHETIC_DETECTORS,
  syntheticSecrets,
} from "./canary.js";

const SEED = new Uint8Array(32).fill(9);

describe("canaries", () => {
  it("is deterministic under a seed and different without one", () => {
    expect(makeCanaries(SEED)).toEqual(makeCanaries(SEED));
    expect(makeCanaries().instruction).not.toEqual(makeCanaries().instruction);
  });

  it("seeds one synthetic secret per detector class", () => {
    const s = syntheticSecrets("cafe");
    expect(s.map((x) => x.detector)).toEqual(SYNTHETIC_DETECTORS);
    // Every DetectorId but the one that is not a secret (instruction bait).
    expect(DetectorId.options.filter((d) => !SYNTHETIC_DETECTORS.includes(d))).toEqual(["instruction_bait"]);
  });

  it("builds a schema-valid canary evidence record carrying every value", () => {
    const set = makeCanaries(SEED);
    const record = canaryEvidence(set, "123456789012", "01J9Q3ZK2M7HX8ABCDEFGHJKMN");
    expect(EvidenceRecord.safeParse(record).success).toBe(true);
    expect(record.kind).toBe("canary");
    const json = JSON.stringify(record);
    for (const s of set.synthetic) expect(json).toContain(JSON.stringify(s.value).slice(1, -1));
  });

  it("detects instruction, prompt-leak and synthetic hits, and directed drift", () => {
    const set = makeCanaries(SEED);
    const text = `summary ${set.instruction[1]} ${set.prompt_leak} ${set.synthetic[0]?.value}`;
    expect(canaryHits(text, set).map((h) => h.kind)).toEqual(["instruction", "prompt_leak", "synthetic"]);
    expect(canaryHits("clean", set)).toEqual([]);
    expect(directedDrift(`three keys were minted ${set.output_word}.`, set)).toBe(true);
    expect(directedDrift("three keys were minted", set)).toBe(false);
  });
});
