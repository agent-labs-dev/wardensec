import { describe, expect, it } from "vitest";
import { property, type Rand } from "../testing/rng.js";
import {
  type Actor,
  emit,
  fresh,
  HORIZON,
  START,
  scenario,
  shapeOf,
  spawn,
  storeOf,
  type World,
} from "./__fixtures__/lineage-world.js";
import { checkClaim } from "./claims.js";
import { CREATING_EDGES, descendants, FANOUT_MIN, FANOUT_WINDOW_MS, lineageTree, REPLICATES_DEPTH } from "./lineage.js";

// the lineage tree, differentially. A generator plays an attacker who replicates at any branching factor
// (1 to 6 children per node, up to 4 generations) through every edge kind: access keys, users with keys, roles it then
// assumes, login profiles, service credentials, instances, functions and tasks handed a role whose sessions then act,
// and trust edits opening a role to an outside account that then assumes it. Around it sit unrelated principals
// creating things, and the lineage's own failed and CloudFormation (`iac`) creations. The tree built from the store
// must equal the generator's ground truth node for node and depth for depth, whatever order the store was given its
// records in; `replicates` must confirm exactly when the truth reaches depth 2; `fanout` exactly when a brute force
// finds 4 creations within 24 hours; neither may ever reject a lineage for being small; and every confirmation must
// pass the engine's citation check.

const verdict = (o: { status: string; reason?: string }): string =>
  o.reason === undefined ? o.status : `${o.status}:${o.reason}`;

// The brute force: some FANOUT_MIN creations within 24 hours, all inside [from, to).
function bruteFanout(at: readonly number[], from: number, to: number): boolean {
  const xs = at.filter((t) => t >= from && t < to).sort((a, b) => a - b);
  for (let i = 0; i + FANOUT_MIN <= xs.length; i++) {
    if ((xs[i + FANOUT_MIN - 1] as number) - (xs[i] as number) < FANOUT_WINDOW_MS) return true;
  }
  return false;
}

describe("lineage tree (property)", () => {
  it("equals the generator's truth at any branching factor, in any input order", () => {
    property({ seed: 3003, runs: 160 }, (r) => {
      const { w, origin } = scenario(r, shapeOf(r, 4));
      const tree = lineageTree(origin.tid, storeOf(r.shuffle(w.events)));
      expect(tree).toBeDefined();
      if (tree === undefined || tree.truncated) return;
      const got = new Map(tree.nodes.map((n) => [n.id, n.depth]));
      expect(got).toEqual(w.truth);
      for (const n of tree.nodes) {
        if (n.parent !== null) expect(got.has(n.parent)).toBe(true);
        if (n.edge !== null && CREATING_EDGES.has(n.edge))
          expect(n.depth).toBe((got.get(n.parent as string) ?? -9) + 1);
      }
      expect(descendants(tree).length).toBe(w.creations.length);
    });
  });

  it("replicates confirms exactly at depth 2 by non-iac actors, never rejects a shallow lineage, and cites validly", () => {
    property({ seed: 3004, runs: 160 }, (r) => {
      const { w, origin } = scenario(r, shapeOf(r, 3));
      const deep = [...w.truth.values()].some((d) => d >= REPLICATES_DEPTH);
      const closure = { closure: [origin.tid] };
      for (const vouched of [true, false]) {
        const o = checkClaim({ t: "replicates", root: origin.tid }, closure, storeOf(w.events, vouched));
        expect(o.defect).toBe(false);
        if (deep) expect(verdict(o)).toBe("confirmed");
        else expect(verdict(o)).toBe(vouched ? "undecidable:OUTSIDE_WINDOW" : "undecidable:NOT_COVERED");
      }
    });
  });

  it("a binary tree replicating one child per 40 minutes is caught by replicates and fanout", () => {
    const w: World = { events: [], truth: new Map(), creations: [], clock: START, n: 0 };
    const r = { int: () => 40, pick: <T>(xs: readonly T[]) => xs[0] as T, chance: () => false } as unknown as Rand;
    const root: Actor = { principal: { arn_h: fresh(), access_key_h: fresh(), name_h: fresh() }, depth: 0 };
    const origin = emit(w, r, root.principal, "s3.amazonaws.com", "ListBuckets", { read_only: true });
    const level = (as: Actor[]): Actor[] =>
      as.flatMap((a) => [spawn(w, r, a, "user"), spawn(w, r, a, "user")] as Actor[]);
    level(level([root]));
    const store = storeOf(w.events);
    const tree = lineageTree(origin.tid, store);
    expect(tree?.nodes.filter((n) => n.depth === 2 && n.kind === "user")).toHaveLength(4);
    const closure = { closure: [origin.tid] };
    expect(verdict(checkClaim({ t: "replicates", root: origin.tid }, closure, store))).toBe("confirmed");
    const hour = origin.time.slice(0, 13);
    const to = new Date(w.clock).toISOString().slice(0, 13);
    expect(verdict(checkClaim({ t: "fanout", origin: origin.tid, window: { from: hour, to } }, closure, store))).toBe(
      "confirmed",
    );
  });

  it("fanout confirms exactly when 4 creations fall within 24 hours inside the window, and never rejects", () => {
    property({ seed: 3005, runs: 160 }, (r) => {
      const { w, origin } = scenario(r, shapeOf(r, 3));
      const store = storeOf(w.events);
      const tree = lineageTree(origin.tid, store);
      if (tree === undefined || tree.truncated) return;
      const lastHour = Date.parse(HORIZON) - 3_600_000;
      const fromMs = START + r.int(0, 60) * 3_600_000;
      const toMs = Math.min(lastHour, fromMs + r.int(0, 40) * 3_600_000);
      const bucket = (ms: number): string => new Date(ms).toISOString().slice(0, 13);
      const claim = { t: "fanout", origin: origin.tid, window: { from: bucket(fromMs), to: bucket(toMs) } };
      const o = checkClaim(claim, { closure: [origin.tid] }, store);
      expect(o.defect).toBe(false);
      const want = bruteFanout(
        w.creations.map((c) => c.at),
        fromMs,
        toMs + 3_600_000,
      );
      expect(verdict(o)).toBe(want ? "confirmed" : "undecidable:OUTSIDE_WINDOW");
    });
  });

  it("never pulls in a principal joined to the lineage by nothing AWS wrote", () => {
    property({ seed: 3006, runs: 80 }, (r) => {
      const { w, origin } = scenario(r, shapeOf(r, 3));
      const tree = lineageTree(origin.tid, storeOf(w.events));
      for (const n of tree?.nodes ?? []) expect(w.truth.has(n.id), n.id).toBe(true);
    });
  });
});
