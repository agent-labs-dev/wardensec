import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import type { SingleHeld } from "../model/singles-held.js";
import { caseBody } from "./case.js";
import { caseContained } from "./case-words.js";

// A single action in force from a case's finding, counted on the case: an actor it blocks is held, any other target it
// contains is one more thing of the case, and nothing else changes.
async function suspected() {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("suspected", { wall: () => wall });
  wall = sc.clock.start + 30_000;
  const s = structuredClone(await sc.snapshot());
  const c = s.cases.find((x) => x.status === "suspected");
  if (c === undefined) throw new Error("no suspected case");
  return { s, c };
}

function single(target: string, account: string | null, endsMs: number): SingleHeld {
  return {
    act12: "a1b2c3d4e5f6",
    action: "aws.iam.role.quarantine",
    origin: {
      target,
      target_key: `aws ${target}`,
      apply: true,
      account,
      finding: null,
      case: null,
      signers: ["You"],
      signed_ms: endsMs - 4_000_000,
    },
    applied_ms: endsMs - 3_600_000,
    ends_ms: endsMs,
    undo: null,
  };
}

describe("a case's containment with a single action in force", () => {
  it("holds the actor a role's single action blocks, and names it on the tile", async () => {
    const { s, c } = await suspected();
    const actor = c.actors.find((a) => a.entry === "lineage" && a.kind === "principal");
    if (actor === undefined) throw new Error("no principal");
    const ends = Date.parse(s.at) + 3_600_000;
    const x = single(`role/${actor.value.estate}`, actor.account, ends);
    const k = caseContained(c, [x]);
    expect(k.blocked.has(actor.actor_id)).toBe(true);
    expect(k.own).toEqual([]);
    const lin = c.actors.filter((a) => a.entry === "lineage" && a.role_in_case !== "infrastructure").length;
    expect([k.held, k.total]).toEqual([lin, lin]);
    const html = caseBody(s, c, undefined, "", { kind: "none" }, [x]);
    const at = new Date(ends).toISOString().slice(11, 16);
    expect(html).toContain(`<span class="sub">role/${actor.value.estate} by a single action until ${at} UTC</span>`);
    expect(html).toContain(`data-s="contained"`);
  });

  it("counts a role of another account, or another kind of target, as its own thing", async () => {
    const { c } = await suspected();
    const actor = c.actors.find((a) => a.entry === "lineage" && a.kind === "principal");
    if (actor === undefined || actor.account === null) throw new Error("no principal with an account");
    const lin = c.actors.filter((a) => a.entry === "lineage" && a.role_in_case !== "infrastructure").length;
    const other = caseContained(c, [single(`role/${actor.value.estate}`, "999988887777", 1)]);
    expect([other.held, other.total, other.blocked.size]).toEqual([1, lin + 1, 0]);
    const machine = caseContained(c, [single("instance/i-0123456789abcdef0", actor.account, 1)]);
    expect([machine.held, machine.total, machine.blocked.size]).toEqual([1, lin + 1, 0]);
    // Two actions on one target are one thing.
    const twice = caseContained(c, [single("role/other", actor.account, 1), single("role/other", actor.account, 2)]);
    expect([twice.held, twice.total]).toEqual([1, lin + 1]);
    // No single action: the case as the live record has it.
    expect([caseContained(c, []).held, caseContained(c, []).total]).toEqual([0, lin]);
  });
});
