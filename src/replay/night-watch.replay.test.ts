import { describe, expect, it } from "vitest";
import { neverPostBytes } from "../notify/gate.js";
import type { NightWatchPage } from "../notify/night-watch.js";
import { USER_QUARANTINE } from "../verifier/standing/derive.js";
import { falsePositiveUndone, firstNightDeploy, type NightResult, swarmAt3am } from "./scenarios/night-watch.js";

// Three nights replayed through the verifier's judgement, the page and the morning report. Each ends in the state the
// design names; every firing has exactly one page; no page carries estate text.

const text = (p: NightWatchPage) => [p.draft.subject, ...p.draft.lines].join(" ");
const firings = (r: NightResult) => r.decisions.filter((d) => d.outcome === "fire" || d.outcome === "hold").length;

function noEstateText(r: NightResult): void {
  for (const p of r.pages) {
    const t = text(p);
    for (const s of r.estate_text) expect(t, s).not.toContain(s);
    expect(t).not.toMatch(/arn:aws|[0-9]{12}|AKIA|AIDA|AROA/);
    expect(neverPostBytes(t, [], { packs: [], canaries: [], allowed_links: [] })).toEqual([]);
  }
}

describe("night watch replay", () => {
  it("a 3 a.m. swarm: the offspring are frozen, the origin is held as a plan, one page", async () => {
    const r = await swarmAt3am();
    const [d, again] = r.decisions;
    if (d === undefined || d.outcome === "ignore") throw new Error("the swarm did not fire");
    expect(d.outcome).toBe("fire");
    expect(d.trigger).toBe("LR-04::Mint fan-out");
    expect(d.fire.map((t) => [t.role, t.target.kind, t.action])).toEqual([
      ["offspring", "user", USER_QUARANTINE],
      ["offspring", "user", USER_QUARANTINE],
      ["offspring", "user", USER_QUARANTINE],
    ]);
    expect(d.held.map((h) => [h.role, h.hold])).toEqual([["origin", "origin"]]);
    // Delivered again: claimed once, ignored the second time.
    expect(again).toMatchObject({ outcome: "ignore", why: "already_claimed" });
    expect(r.pages).toHaveLength(firings(r));
    expect(r.pages).toHaveLength(1);
    expect(text(r.pages[0] as NightWatchPage)).toContain("Night watch requested containment of 3 users after activity");
    expect(text(r.pages[0] as NightWatchPage)).toContain("The caller was held for an approver.");
    noEstateText(r);
  });

  it("a legitimate first night deploy is paged and held, and nothing is frozen", async () => {
    const r = await firstNightDeploy();
    const [d] = r.decisions;
    if (d === undefined || d.outcome === "ignore") throw new Error("the deploy did not page");
    expect(d.outcome).toBe("hold");
    expect(d.fire).toEqual([]);
    expect(d.creator).toEqual({ unusual: false, why: "automation" });
    expect(r.pages).toHaveLength(1);
    const t = text(r.pages[0] as NightWatchPage);
    expect(t).toContain("held");
    expect(t).toContain("automation list");
    noEstateText(r);
  });

  it("a false positive undone in the morning: Undo all is one critical undo held 30 minutes, then nothing is left", async () => {
    const r = await falsePositiveUndone();
    const [d] = r.decisions;
    expect(d?.outcome).toBe("fire");
    expect(r.pages).toHaveLength(1);
    noEstateText(r);
    const m = r.morning;
    if (m === undefined) throw new Error("no morning report");
    expect(m.before.acts).toHaveLength(1);
    expect(m.before.acts[0]?.undo).toMatch(/^\/defend\/a\/[0-9a-f]{12}\/undo$/);
    expect(m.before.undo_all).toEqual({
      acts: [m.before.acts[0]?.act12],
      // Undo all names the order and the night it undoes, which the console takes as its filter.
      order12: expect.stringMatching(/^[0-9a-f]{12}$/),
      night: "2026-10-19",
      class: "critical",
      solo_hold_s: 1800,
      page: "/defend/undo-all",
    });
    expect(m.before.draft.lines.join(" ")).toContain("Undo all from last night");
    expect(m.after.undo_all).toBeNull();
    expect(m.after.acts.every((a) => !a.live && a.undo === null)).toBe(true);
    expect(m.after.draft.lines.join(" ")).toContain("This action was undone.");
  });
});
