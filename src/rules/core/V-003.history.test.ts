import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { baseInput } from "../__fixtures__/estate.js";
import { at, T0, v003ChainEstate } from "../__fixtures__/V-003.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V003 } from "./V-003.js";

// A principal created before the install watched and given power after it is judged: the finding is timed by the
// latest step of its chain, never by the creation alone.

function run(watching: string): Finding[] {
  const input = RuleCtxInput.parse(baseInput(v003ChainEstate()));
  const out = runEngine([V003], buildRuleCtx({ ...input, run: { ...input.run, watching_since: watching } }), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}
const rows = (fs: readonly Finding[]) => fs.map((f) => [f.severity.assigned, f.facts.before_install]);

describe("V-003 history over a chain", () => {
  it("judges a user created before the watch start whose administrator rights were attached after it", () => {
    // CreateUser at T0, AttachUserPolicy at T0+30s, CreateAccessKey at T0+61s: the watch start falls between them.
    expect(rows(run(at(T0, 15)))).toEqual([["critical", undefined]]);
  });

  it("is history when every step of the chain is before the watch start", () => {
    expect(rows(run(at(T0, 3600)))).toEqual([["info", true]]);
  });
});
