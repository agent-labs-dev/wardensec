import { describe, expect, it } from "vitest";
import { suppression } from "../model/__fixtures__/samples.js";
import { makeEstate } from "./__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "./load.js";

// The git suppressions file is retired. A suppression, git entry or console decision alike, is never read from the
// mount: the run takes the ledger's signed `suppress` records (config/policy.ts withLedgerPolicy). The subject of the
// older test here (parseSuppressions refusing D- ids) went with the file.
describe("the suppressions file is not read", () => {
  it("loads no suppression from a mounted file, valid or not, and keeps the empty file's hash", () => {
    const base = suppression();
    const yaml = `suppressions:\n  - ${JSON.stringify(base)}\n  - { id: S-0013, rule_id: V-004 }\n`;
    const with_ = loadConfig({
      paths: makeEstate({ suppressions: yaml }),
      env: {},
      needs: { ...NEEDS_RUN, models: false },
    });
    const without = loadConfig({ paths: makeEstate(), env: {}, needs: { ...NEEDS_RUN, models: false } });
    expect(with_.suppressions).toEqual([]);
    expect(with_.invalid_suppressions).toEqual([]);
    expect(with_.hashes.suppressions_hash).toBe(without.hashes.suppressions_hash);
  });
});
