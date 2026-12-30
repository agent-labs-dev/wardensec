import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { type Actor, type Case, estate } from "../model/cases.js";
import { label, swarmSvg } from "./swarm-svg.js";

// the swarm's lineage tree, drawn on the server. The origin on top, a row per generation, workload
// children in their generation, every edge labelled by its kind, the still-growing marker, and the actors linked only
// by behaviour drawn apart, below the tree, never in a generation row.

async function attackCase(seconds = 200): Promise<Case> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  const c = structuredClone((await sc.snapshot()).cases[0]);
  if (c === undefined || c.swarm === null) throw new Error("no swarm");
  return c;
}

const nodeOf = (svg: string, id: string) => {
  const at = svg.indexOf(`data-k="${id}"`);
  const open = svg.lastIndexOf("<a ", at);
  return svg.slice(open, svg.indexOf("</a>", at));
};
const yOf = (node: string) => Number(/<rect x="[0-9.]+" y="([0-9.]+)"/.exec(node)?.[1]);

/** A linked actor, with its coordination edge from the origin. */
function withLinked(c: Case): Case {
  const origin = c.actors.find((a) => a.role_in_case === "origin");
  if (origin === undefined || c.swarm === null) throw new Error("no origin");
  const linked: Actor = {
    ...origin,
    actor_id: "a/linked-1",
    value: estate("ops-reporting"),
    what: "IAM role",
    entry: "linked",
    role_in_case: "member",
    generation: null,
    parent: null,
    state: "active",
  };
  return {
    ...c,
    actors: [...c.actors, linked],
    swarm: {
      ...c.swarm,
      edges: [
        ...c.swarm.edges,
        { from: origin.actor_id, to: linked.actor_id, how: "same_tooling", evidence: origin.evidence[0] ?? "ev/x" },
      ],
    },
  };
}

describe("the swarm lineage tree", () => {
  it("puts the origin alone on top and each generation in its own row below", async () => {
    const c = await attackCase();
    const svg = swarmSvg(c);
    const origin = c.actors.find((a) => a.role_in_case === "origin");
    if (origin === undefined || c.swarm === null) throw new Error("no origin");
    expect(nodeOf(svg, origin.actor_id)).toContain("ln-origin");
    expect(svg.match(/ln-origin/g)).toHaveLength(1);
    const rowY = new Map<number, number>();
    for (const n of c.swarm.nodes) {
      const y = yOf(nodeOf(svg, n.actor_id));
      if (rowY.has(n.generation)) expect(y).toBe(rowY.get(n.generation));
      rowY.set(n.generation, y);
    }
    const gens = [...rowY.keys()].sort((a, b) => a - b);
    for (let i = 1; i < gens.length; i++) {
      expect(rowY.get(gens[i] as number)).toBeGreaterThan(rowY.get(gens[i - 1] as number) as number);
    }
  });

  it("draws a workload child in its generation, marked as a workload, under the edge that launched it", async () => {
    const c = await attackCase();
    const svg = swarmSvg(c);
    const launched = new Set(c.swarm?.edges.filter((e) => e.how === "launched").map((e) => e.to));
    const wl = c.actors.find((a) => a.kind === "workload" && a.role_in_case === "child" && launched.has(a.actor_id));
    if (wl === undefined || c.swarm === null) throw new Error("no launched workload child");
    const node = nodeOf(svg, wl.actor_id);
    expect(node).toContain("ln-workload");
    // In its generation's row, below its parent.
    const parent = c.swarm.edges.find((e) => e.to === wl.actor_id)?.from ?? "";
    expect(yOf(node)).toBeGreaterThan(yOf(nodeOf(svg, parent)));
    expect(svg).toMatch(/<g class="ln-edge ln-edge-launched[^"]*"><title>launched<\/title>/);
    // A principal is not marked a workload.
    expect(nodeOf(svg, c.actors.find((a) => a.role_in_case === "origin")?.actor_id ?? "")).not.toContain("ln-workload");
  });

  it("labels every edge by its kind, from a closed list of words", async () => {
    const c = await attackCase();
    const svg = swarmSvg(withLinked(c));
    const labels = [...svg.matchAll(/<text class="ln-how"[^>]*>([^<]*)<\/text>/g)].map((m) => m[1]);
    expect(labels.length).toBe((c.swarm?.edges.length ?? 0) + 1);
    for (const l of labels)
      expect(["created", "minted", "assumed", "launched", "passed a role", "same tooling"]).toContain(l);
  });

  it("ends in the still-growing marker while it grows, and not once it stops", async () => {
    const c = await attackCase();
    if (c.swarm === null) throw new Error("no swarm");
    expect(swarmSvg({ ...c, swarm: { ...c.swarm, still_growing: true } })).toContain("Still growing");
    expect(swarmSvg({ ...c, swarm: { ...c.swarm, still_growing: false } })).not.toContain("Still growing");
  });

  it("draws linked actors apart, below the tree, with a dashed edge, and leaves them out of the counts", async () => {
    const c = withLinked(await attackCase());
    const svg = swarmSvg(c);
    const band = svg.indexOf('class="ln-linked-band"');
    expect(band).toBeGreaterThan(0);
    expect(svg).toContain("Linked by behavior, not in the response");
    const node = nodeOf(svg, "a/linked-1");
    expect(node).toContain("ln-linked");
    const deepest = Math.max(...(c.swarm?.nodes ?? []).map((n) => yOf(nodeOf(svg, n.actor_id))));
    expect(yOf(node)).toBeGreaterThan(deepest);
    expect(svg).toMatch(/<g class="ln-edge ln-edge-same_tooling ln-edge-linked"><title>same tooling<\/title>/);
    // The summary counts the lineage only.
    const lineageCount = c.swarm?.nodes.length ?? 0;
    expect(svg).toMatch(new RegExp(`<title id="lineage-title">How it spread: ${lineageCount} things`));
    // A linked actor is never drawn in a generation row, even when the swarm hands it in as a node.
    const asNode = {
      ...c,
      swarm:
        c.swarm === null
          ? null
          : {
              ...c.swarm,
              nodes: [
                ...c.swarm.nodes,
                {
                  actor_id: "a/linked-1",
                  generation: 1,
                  state: "active" as const,
                  appeared_at: c.opened_at,
                  contained_at: null,
                },
              ],
            },
    };
    expect(yOf(nodeOf(swarmSvg(asNode), "a/linked-1"))).toBe(yOf(node));
    expect(swarmSvg(asNode).match(/data-k="a\/linked-1"/g)).toHaveLength(1);
  });

  it("quarantines and escapes every estate name, and builds no attribute from one", async () => {
    const c = withLinked(await attackCase());
    const hostile = `"><script>alert(1)</script>`;
    const svg = swarmSvg({ ...c, actors: c.actors.map((a) => ({ ...a, value: estate(`${hostile}${a.actor_id}`) })) });
    expect(svg).not.toContain("<script>");
    expect(svg).not.toMatch(/="[^"]*script/);
    expect(svg).toContain("‹&quot;&gt;&lt;script");
    expect(svg).not.toMatch(/style=/);
  });

  it("says that a node is a decoy in words that fit the node", async () => {
    const c = await attackCase();
    const words = "someone with one of your decoys";
    const svg = swarmSvg({ ...c, actors: c.actors.map((a) => ({ ...a, value: estate(words) })) });
    expect(svg).toContain(">‹one of your decoys›</text>");
    expect(svg).toContain(`‹${words}›`);
    expect(svg).not.toContain("U+0020");
  });

  it("is empty for a case that is not a swarm", async () => {
    const c = await attackCase();
    expect(swarmSvg({ ...c, swarm: null })).toBe("");
  });

  it("cuts a long name in the middle, keeping its last four characters, so two keys never look the same", () => {
    expect(label("AKIAEXAMPLESWARM0002")).toBe("‹AKIAEXAMPLESW…0002›");
    expect(label("AKIAEXAMPLESWARM0003")).not.toBe(label("AKIAEXAMPLESWARM0002"));
    expect(label("short-name")).toBe("‹short-name›");
    expect(label("<b>x</b>".repeat(4))).not.toContain("<b>");
  });

  it("puts each edge's word at the edge's midpoint and says 'created' for a minted key (W31)", async () => {
    const c = await attackCase();
    const svg = swarmSvg(c);
    expect(c.swarm?.edges.some((e) => e.how === "minted")).toBe(true);
    expect(svg).not.toContain(">minted<");
    const edges = [
      ...svg.matchAll(
        /<path d="M([0-9.]+) ([0-9.]+) C[0-9.]+ ([0-9.]+) ([0-9.]+) [0-9.]+ ([0-9.]+) [0-9.]+"\/><text class="ln-how" x="([0-9.]+)" y="([0-9.]+)" text-anchor="middle">/g,
      ),
    ];
    expect(edges.length).toBeGreaterThan(3);
    for (const m of edges) {
      const [x1, , mid, x2, , lx, ly] = m.slice(1).map(Number) as number[];
      expect(Math.abs((lx as number) - ((x1 as number) + (x2 as number)) / 2)).toBeLessThanOrEqual(0.1);
      expect(Math.abs((ly as number) - ((mid as number) + 4))).toBeLessThanOrEqual(0.1);
    }
  });
});

it("counts drawn lineage rows even when the reported generations include missing or linked actors", async () => {
  const c = withLinked(await attackCase(15));
  if (!c.swarm) throw new Error("missing swarm");
  const rows = new Set(
    c.swarm.nodes
      .filter((n) => c.actors.some((a) => a.actor_id === n.actor_id && a.entry !== "linked"))
      .map((n) => n.generation),
  );
  c.swarm.generations = 32;
  expect(swarmSvg(c)).toContain(`over ${rows.size} waves`);
  const initial = await attackCase(15);
  expect(initial.swarm?.generations).toBe(rows.size);
});
