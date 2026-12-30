import { describe, expect, it } from "vitest";
import type { AdoptionView, FoldState, InstallParamValue } from "../authority/kernel/fold.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { foldWith } from "./__fixtures__/fold.js";
import { paramSha256 } from "./effective.js";
import type { EffectiveReleasePlan } from "./keeper-deployments.js";
import { type PlanEvidence, releaseBaseline } from "./release-baseline.js";

const A = "a".repeat(64);
const B = "b".repeat(64);
const SETTING = "5".repeat(64);
type Outcome = Awaited<ReturnType<PlanEvidence["outcome"]>>;

const row = (name: string, shown: string, over: Partial<InstallParamValue> = {}): InstallParamValue => ({
  stack: "hub",
  name,
  shown,
  value_sha256: paramSha256(shown),
  by: null,
  until_ms: null,
  ...over,
});
/** A release whose adoption was signed at `seq` and came into force at `seq * 100`. */
const plan = (release: string, seq: number): EffectiveReleasePlan => ({
  releaseSha256: release,
  approvalSha256: paramSha256(`approval ${seq}`),
  commitment: paramSha256(`plan ${seq}`),
  adoption: { body_sha256: paramSha256(`approval ${seq}`), seq, effective_at: seq * 100 } as AdoptionView,
});
function state(params: readonly InstallParamValue[], over: { adopted?: string; decisions?: unknown[] } = {}) {
  const base = foldWith();
  return {
    ...base,
    trust: { adopted: { release_sha256: over.adopted ?? A } },
    decisions: over.decisions ?? [],
    install_records: { ...base.install_records, params },
  } as unknown as FoldState;
}
/** The signed values of each plan for one stack, and what the applier answers for it. */
const evidence = (
  held: ReadonlyMap<EffectiveReleasePlan, readonly [Record<string, string>, Outcome] | null>,
  name = "wardensec-hub",
): PlanEvidence => {
  const of = (approval: string) => [...held].find(([p]) => p.approvalSha256 === approval)?.[1];
  return {
    intents: (p) => {
      const found = held.get(p);
      const target = { kind: "stack", name };
      return Promise.resolve(found ? [{ target, parameters: found[0] } as unknown as DeploymentIntent] : null);
    },
    outcome: (approval) => Promise.resolve(of(approval)?.[1] ?? "not-applied"),
  };
};
const values = async (...args: Parameters<typeof releaseBaseline>) =>
  Object.fromEntries(
    (await releaseBaseline(...args)).params.map(({ stack, name, shown }) => [`${stack}.${name}`, shown]),
  );

describe("the signed values of a stack after a release update", () => {
  const old = plan(A, 5);
  const newer = plan(B, 9);

  it("come from the newest update that the applier confirmed", async () => {
    const s = state([row("Release", "v0"), row("Size", "s")]);
    const both = new Map([
      [newer, [{ Release: "v2" }, "applied"]],
      [old, [{ Release: "v1" }, "applied"]],
    ] as const);
    expect(await values(s, "hub", [newer, old], evidence(both))).toEqual({ "hub.Release": "v2", "hub.Size": "s" });
    const refused = new Map([
      [newer, [{ Release: "v2" }, "not-applied"]],
      [old, [{ Release: "v1" }, "applied"]],
    ] as const);
    expect(await releaseBaseline(s, "hub", [newer, old], evidence(refused))).toMatchObject({ settling: null });
    expect(await values(s, "hub", [newer, old], evidence(refused))).toMatchObject({ "hub.Release": "v1" });
  });

  it("stay as they were while an update is sent and not confirmed", async () => {
    const s = state([row("Release", "v0")]);
    const sent = new Map([
      [newer, [{ Release: "v2" }, "sent"]],
      [old, [{ Release: "v1" }, "applied"]],
    ] as const);
    expect(await values(s, "hub", [newer, old], evidence(sent))).toEqual({ "hub.Release": "v1" });
    expect((await releaseBaseline(s, "hub", [newer, old], evidence(sent))).settling).toEqual({ Release: "v2" });
  });

  it.each([
    ["after", 12, { Release: "v2" }],
    ["before", 7, { Release: "v2", Size: "v2" }],
  ])("leave a setting signed %s an unconfirmed update to its own rule", async (_when, seq, settling) => {
    const s = state([row("Release", "v0"), row("Size", "mine", { by: SETTING })], {
      decisions: [{ body_sha256: SETTING, seq, effective_at: seq * 100, lm: seq * 100 }],
    });
    const sent = new Map([[newer, [{ Release: "v2", Size: "v2" }, "sent"]]] as const);
    expect(await releaseBaseline(s, "hub", [newer], evidence(sent))).toMatchObject({ params: [{}, { shown: "mine" }] });
    expect((await releaseBaseline(s, "hub", [newer], evidence(sent))).settling).toEqual(settling);
  });

  describe("for the install service's own code, while an update is unconfirmed", () => {
    const zip = "GateZipSha256";
    const genesis = { params: [{ stack: "gate", name: zip, shown: "v0", value_sha256: paramSha256("v0") }] };
    const founding = { body_sha256: null, seq: 0, release_sha256: A, lane: "effective" };
    const withHistory = (adoptions: readonly unknown[], adopted = B) => {
      const s = state([], { adopted });
      return { ...s, genesis, install_records: { ...s.install_records, adoptions } } as unknown as FoldState;
    };
    const effective = (p: EffectiveReleasePlan) => {
      Object.assign(p.adoption, { lane: "effective", release_sha256: p.releaseSha256 });
      return p.adoption;
    };
    const gate = (...rows: [EffectiveReleasePlan, string, Outcome][]) =>
      evidence(new Map(rows.map(([p, code, outcome]) => [p, [{ [zip]: code }, outcome]])), "wardensec-gate");

    it("hold the code to the founding release or to the update", async () => {
      const s = withHistory([founding, effective(newer)]);
      const read = await releaseBaseline(s, "gate", [newer], gate([newer, "v2", "sent"]));
      expect(read).toMatchObject({ params: [{ name: zip, shown: "v0" }], settling: { [zip]: "v2" } });
    });

    it("hold it to the release confirmed before the update", async () => {
      const s = withHistory([founding, effective(old), effective(newer)]);
      const read = await releaseBaseline(s, "gate", [newer, old], gate([newer, "v2", "sent"], [old, "v1", "applied"]));
      expect(read).toMatchObject({ params: [{ name: zip, shown: "v1" }], settling: { [zip]: "v2" } });
    });

    it("hold it to the update alone after an adoption without a plan", async () => {
      const bare = { body_sha256: "c".repeat(64), seq: 7, release_sha256: "d".repeat(64), lane: "effective" };
      const s = withHistory([founding, effective(old), bare, effective(newer)]);
      const read = await releaseBaseline(s, "gate", [newer, old], gate([newer, "v2", "sent"], [old, "v1", "applied"]));
      expect(read).toMatchObject({ params: [{ name: zip, shown: "v2" }], settling: { [zip]: "v2" } });
    });
  });

  it("are not given when the signed plan of a release cannot be read", async () => {
    const s = state([row("Release", "v0")]);
    await expect(releaseBaseline(s, "hub", [newer], evidence(new Map([[newer, null]])))).rejects.toThrow("not read");
  });

  it.each([
    ["signed after the release", 12, 1200, "mine"],
    ["signed before the release and in force after it", 7, 1000, "mine"],
    ["signed and in force before the release", 7, 800, "v2"],
  ])("follow a setting %s: %s", async (_when, seq, effective_at, expected) => {
    const s = state([row("Size", "mine", { by: SETTING })], {
      decisions: [{ body_sha256: SETTING, seq, effective_at, lm: seq * 100 }],
    });
    const held = new Map([[newer, [{ Size: "v2" }, "applied"]]] as const);
    expect(await values(s, "hub", [newer], evidence(held))).toEqual({ "hub.Size": expected });
  });

  it("follow a setting that ended after the release", async () => {
    const held = new Map([[newer, [{ Size: "timed" }, "applied"]]] as const);
    const ended = (at: number) => state([row("Size", "earlier", { reverted_at_ms: at })]);
    expect(await values(ended(950), "hub", [newer], evidence(held))).toEqual({ "hub.Size": "earlier" });
    expect(await values(ended(850), "hub", [newer], evidence(held))).toEqual({ "hub.Size": "timed" });
  });

  it("take the install service's own code only from the release in force", async () => {
    const held = new Map([[newer, [{ GateZipSha256: "code", Hosting: "ecs" }, "applied"]]] as const);
    const gate = evidence(held, "wardensec-gate");
    expect(await values(state([], { adopted: B }), "gate", [newer], gate)).toEqual({
      "gate.GateZipSha256": "code",
      "gate.Hosting": "ecs",
    });
    expect(await values(state([], { adopted: A }), "gate", [newer], gate)).toEqual({ "gate.Hosting": "ecs" });
  });
});
