import { describe, expect, it } from "vitest";
import { PINNED } from "../../tools/pinned.js";
import { releaseCommand } from "../release/command.js";
import type { Act, ActId } from "./act.js";
import { ACT } from "./act-record.js";
import { adoptionRefusal, adoptionWait, RELEASE_ACTS } from "./adoption.js";
import type { BoundCatalogue } from "./catalogue.js";
import type { Survey, VerifyVerdict } from "./verify.js";
import { planLines, type StackState, walkOf } from "./walk.js";

// A hub adopted an earlier release at genesis; setup loaded with the newer release read A06, A06b, A06c and A11 done, A04 NOW,
// with nothing on the page saying the target release is not the adopted release.

const ACCOUNT = "111111111111";
const DISCLOSURE = {
  creates: [],
  modifies: [],
  retains: [],
  changes: [],
  cost: [],
  irreversible: [],
  onFailure: [],
  actions: [],
  typicalMs: 1,
};
const act = (id: string, kind: "stack" | "local", needs: string[], verifiedBy: string): Act =>
  ({
    id,
    title: `act ${id}`,
    kind,
    ...(kind === "stack"
      ? {
          stack: {
            name: `wardensec-${id.toLowerCase()}`,
            templateFile: "t.yaml",
            region: "us-east-1",
            account: ACCOUNT,
            capabilities: [],
          },
        }
      : {}),
    needs,
    optional: false,
    verifiedBy,
    disclosure: DISCLOSURE,
  }) as unknown as Act;

const ACTS = [
  act("A03", "local", [], "R0c"),
  act("A04", "local", ["A03"], "R3"),
  act("A05", "stack", ["A03"], "R9"),
  act("A06", "stack", ["A05"], "R5"),
  act("A06b", "stack", ["A06"], "R5"),
  act("A06c", "local", ["A06b"], "R0d"),
  act("A07", "stack", ["A06"], "R6"),
  act("A10", "stack", ["A06"], "R1"),
  act("A11", "local", ["A10"], "R11"),
  act("A13", "local", ["A11"], "R12"),
  act("A16", "local", ["A13"], "R13"),
];
const verdict = (id: string, v: "verified" | "pending"): VerifyVerdict =>
  ({
    verdict: v,
    result: { id, status: v === "verified" ? "done" : "waiting", summary: `${id} read`, evidence: [], observedAt: "" },
  }) as VerifyVerdict;
const STATES: Record<string, "verified" | "pending"> = {
  A03: "verified",
  A04: "pending",
  A05: "pending",
  A06: "verified",
  A06b: "verified",
  A06c: "verified",
  A07: "pending",
  A10: "pending",
  A11: "verified",
  A13: "verified",
  A16: "pending",
};
const surveyOf = (states: Record<string, "verified" | "pending">): Survey => ({
  states: new Map(Object.entries(states) as [ActId, "verified" | "pending"][]),
  verdicts: new Map(
    Object.entries(states).map(([id, s]) => [id as ActId, verdict(ACTS.find((a) => a.id === id)?.verifiedBy ?? "", s)]),
  ),
  cursor: { next: null, done: [], blocked: [] },
});
const catalogue = { release: "v0.0.0-beta.49", sha256: "a".repeat(64), acts: ACTS } as unknown as BoundCatalogue;
const settled = (): StackState => ({ known: true, status: "UPDATE_COMPLETE", id: "arn:stack" });
const stacks = new Map<ActId, StackState>(["A05", "A06", "A06b", "A07", "A10"].map((id) => [id as ActId, settled()]));
const RC48 = { version: "v0.0.0-beta.48", release_sha256: `2f248d12${"0".repeat(56)}` };
const RC49 = { version: "v0.0.0-beta.49", release_sha256: `5a10b8fc${"1".repeat(56)}` };
const WAITING = ["A04", "A05", "A06", "A06b", "A06c", "A07", "A10", "A11"];

describe("the walk on a release that is not adopted", () => {
  const input = { catalogue, survey: surveyOf(STATES), stacks, skipped: new Set<ActId>() };

  it("says so at the top, marks the release's acts waiting, keeps the rest, and names the adoption as NEXT", () => {
    const walk = walkOf({ ...input, adoption: adoptionWait(RC48, RC49) });
    const state = (id: string) => walk.lines.find((l) => l.act.id === id)?.state;
    for (const id of WAITING) expect(state(id), id).toBe("adoption");
    expect(state("A03")).toBe("done");
    expect(state("A13")).toBe("done");
    expect(walk.cursor).toBeNull();
    expect(walk.lines.find((l) => l.act.id === "A11")?.why).toMatch(
      /^A11 waits on release adoption: .*v0\.0\.0-beta\.48 \(2f248d12\).*v0\.0\.0-beta\.49 \(5a10b8fc\)\. Read just now: /,
    );

    const page = planLines(walk, catalogue, null).join("\n");
    expect(page.split("\n\n")[0]?.replace(/\s+/g, " ")).toContain(
      "THIS RELEASE IS NOT ADOPTED YET. Setup runs v0.0.0-beta.49 (5a10b8fc); your environment runs v0.0.0-beta.48 (2f248d12).",
    );
    expect(page.replace(/\s+/g, " ")).toContain(
      "your console's Install › Version page, where approvers sign release.adopt for v0.0.0-beta.49",
    );
    expect(page).toMatch(/A04 +act A04 +to adopt/);
    expect(page).toContain("A04 waits on release adoption");
    expect(page).toContain("NEXT: release adoption — v0.0.0-beta.49 (5a10b8fc) waits for approvers");
    expect(page).not.toContain("NEXT: A04");
    expect(page).not.toMatch(/\bautomatic/i);
    expect(page).not.toMatch(/of 11 steps/);
    expect(page).toContain("If your environment's release is the newer one, adopt nothing");
  });

  it("holds every act the install service plans per release, stacks and the Defend acts included", () => {
    for (const id of Object.values(ACT)) {
      const perRelease = !["A00", "A01", "A02", "A03", "A13", "A15", "A16", "A18"].includes(id);
      expect(RELEASE_ACTS.has(id), id).toBe(perRelease);
    }
  });

  it("says when the adopted release was not read, and changes nothing else", () => {
    const walk = walkOf({ ...input, adoption: "unread" });
    expect(walk.adoptionUnread).toBe(true);
    expect(walk.cursor).toBe("A04");
    expect(planLines(walk, catalogue, null).join("\n")).toContain("The adopted release was not read just now");
  });

  it("still offers an earlier act still to do, under the same banner", () => {
    const walk = walkOf({
      ...input,
      survey: surveyOf({ ...STATES, A03: "pending" }),
      adoption: adoptionWait(RC48, RC49),
    });
    expect(walk.cursor).toBe("A03");
    const page = planLines(walk, catalogue, null).join("\n");
    expect(page).toContain("THIS RELEASE IS NOT ADOPTED YET.");
    expect(page).toContain("NEXT: A03");
  });

  it("is unchanged when the loaded release is the adopted one, or when the adoption was not read", () => {
    const plain = walkOf(input);
    expect(adoptionWait(RC49, RC49)).toBeNull();
    expect(adoptionWait(null, RC49)).toBeNull();
    expect(walkOf({ ...input, adoption: adoptionWait(RC49, RC49) })).toEqual(plain);
    expect(plain.cursor).toBe("A04");
    expect(plain.lines.find((l) => l.act.id === "A11")?.state).toBe("done");
    expect(planLines(plain, catalogue, null).join("\n")).not.toContain("NOT ADOPTED");
  });

  it("gives show the same plain words in place of the install service's code", () => {
    const words = adoptionRefusal("A06", { adopted: RC48, loaded: RC49 });
    expect(words).toMatch(/^A06 waits on release adoption\. Setup runs v0\.0\.0-beta\.49 \(5a10b8fc\)/);
    expect(words).toContain("Install › Version");
    expect(words).not.toMatch(/GATE_|release\.adopt\b(?! for)/);
  });
});

// Right after approvers adopt a new release, setup loaded with the new release reads pods still on the prior index. R11
// waits and names `warden upgrade`; A11 is not setup's after the first signature, so it must never be NEXT.
describe("the walk after adoption, with the scanner still on the earlier release", () => {
  const lag = {
    verdict: "pending",
    result: {
      id: "R11",
      status: "waiting",
      summary: "The cluster runs image 1b66ae9d; this release, v0.0.0-beta.49, is 5cded922.",
      fix: { text: "Run warden upgrade.", copy: releaseCommand("upgrade", undefined, [], "v0.4.0") },
      evidence: [],
      observedAt: "",
    },
  } as unknown as VerifyVerdict;
  const states = {
    ...STATES,
    A04: "verified",
    A05: "verified",
    A07: "verified",
    A10: "verified",
    A11: "pending",
  } as const;
  const survey = (): Survey => {
    const s = surveyOf(states);
    return { ...s, verdicts: new Map([...s.verdicts, ["A11" as ActId, lag]]) };
  };

  it("hands A11 to `warden upgrade`, leaves A16 NEXT, and names the upgrade", () => {
    const walk = walkOf({ catalogue, survey: survey(), stacks, skipped: new Set<ActId>(), adoption: null });
    expect(walk.lines.find((l) => l.act.id === "A11")?.state).toBe("upgrade");
    expect(walk.cursor).toBe("A16");
    expect(walk.upgrade).toBe(true);
    const page = planLines(walk, catalogue, null).join("\n");
    expect(page).toMatch(/A11 +act A11 +to upgrade/);
    // A line too long for the terminal puts each command on its own copyable row, without the backticks.
    expect(page).toMatch(new RegExp(`moves by\\n +${PINNED("upgrade")}$`, "m"));
    expect(page).toContain("NEXT: A16");
    expect(page).not.toContain("NEXT: A11");
  });

  it("names `warden upgrade` as NEXT once nothing else is left", () => {
    const s = survey();
    const done = { ...s, states: new Map([...s.states, ["A16" as ActId, "verified" as const]]) };
    const walk = walkOf({ catalogue, survey: done, stacks, skipped: new Set<ActId>() });
    expect(walk.cursor).toBeNull();
    const page = planLines(walk, catalogue, null).join("\n");
    expect(page).toContain("NEXT: the scanner does not run this release yet");
    expect(page).toMatch(new RegExp(`read it:\\n +${PINNED("upgrade")} --plan\\n\\s*shows the move`));
  });

  it("keeps the ordinary NOW for A11 while R11 waits for anything else", () => {
    const plain = { ...lag, result: { ...(lag as { result: object }).result, fix: { text: "wait" } } } as VerifyVerdict;
    const s = surveyOf(states);
    const walk = walkOf({
      catalogue,
      survey: { ...s, verdicts: new Map([...s.verdicts, ["A11" as ActId, plain]]) },
      stacks,
      skipped: new Set<ActId>(),
    });
    expect(walk.cursor).toBe("A11");
    expect(walk.upgrade).toBeUndefined();
  });
});
