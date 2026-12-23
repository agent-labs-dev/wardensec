import { describe, expect, it } from "vitest";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "./__fixtures__/signing.js";
import { type LiveSnapshot, say } from "./model/cases.js";

describe("Needs you parity across Home, /needs, and /live.json", () => {
  it("keeps the exact same count and urgency order (Now before Today before This week) on Home, /needs, and /live.json", async () => {
    const h = await consoleHarness([]);
    h.clock.now = new Date(NOW);
    const base = new DemoScenario("quiet", { wall: () => NOW.getTime() });
    const baseSnap = await base.snapshot();
    // Deliberately unsorted live items (this_week, today, now) to prove every surface sorts identically through read-model.ts.
    const mixedSnap: LiveSnapshot = {
      ...baseSnap,
      cases: [],
      plans: [],
      needs_you: [
        {
          id: "n/week-item",
          kind: "expiring_hold",
          sentence: say`Review weekly hold renewal.`,
          why: say`Expires next week.`,
          href: "/defend",
          urgency: "this_week",
          case_id: null,
          since: NOW.toISOString(),
        },
        {
          id: "n/today-item",
          kind: "contested",
          sentence: say`Review contested action today.`,
          why: say`Changed outside Warden.`,
          href: "/defend",
          urgency: "today",
          case_id: null,
          since: NOW.toISOString(),
        },
        {
          id: "n/now-item",
          kind: "keeper_task",
          sentence: say`Rotate exposed deploy key now.`,
          why: say`Requires operator action immediately.`,
          href: "/cases",
          urgency: "now",
          case_id: null,
          since: NOW.toISOString(),
        },
      ],
    };
    h.deps.live = {
      version: () => Promise.resolve(mixedSnap.version),
      snapshot: () => Promise.resolve(mixedSnap),
    };

    const [homeRes, needsRes, liveRes] = await Promise.all([
      h.get(ALICE, "/"),
      h.get(ALICE, "/needs"),
      h.get(ALICE, "/live.json"),
    ]);

    expect(homeRes.status).toBe(200);
    expect(needsRes.status).toBe(200);
    expect(liveRes.status).toBe(200);

    const homeCount = Number(/data-count="needs_you">(\d+)</.exec(homeRes.body)?.[1] ?? "-1");
    const needsHeadingCount = Number(
      /<h1>Needs you\s*<span[^>]*data-count="needs_you"[^>]*>(\d+)</.exec(needsRes.body)?.[1] ?? "-1",
    );
    const liveData = JSON.parse(liveRes.body) as {
      counters: { needs_you: number };
      needs_you: readonly { id: string; urgency: string; text: string }[];
    };

    const homeNeeds = /<section[^>]*id="needs"[\s\S]*?<\/section>/.exec(homeRes.body)?.[0] ?? "";
    const homeKeys = [...homeNeeds.matchAll(/data-key="([^"]+)"/g)].map((m) => m[1] ?? "");
    const needsActions =
      /<section class="card" aria-label="Actions">[\s\S]*?<\/section>/.exec(needsRes.body)?.[0] ?? "";
    const needsKeys = [...needsActions.matchAll(/data-key="([^"]+)"/g)].map((m) => m[1] ?? "");

    // Home and /needs render the exact same items in the exact same urgency order (Now -> Today -> This week).
    expect(homeKeys).toEqual(["n/now-item", "health", "pager", "n/today-item", "n/week-item"]);
    expect(needsKeys).toEqual(homeKeys);
    expect(homeCount).toBe(homeKeys.length);
    expect(needsHeadingCount).toBe(homeCount);

    // /live.json exposes the exact same live items in the exact same Now -> Today -> This week urgency order.
    const liveKeys = homeKeys.filter((k) => k.startsWith("n/"));
    expect(liveData.counters.needs_you).toBe(liveKeys.length);
    expect(liveData.needs_you.map((i) => i.id)).toEqual(liveKeys);

    for (const [label, body] of [
      ["Home", homeRes.body],
      ["/needs", needsRes.body],
    ] as const) {
      const nowPos = body.indexOf('data-key="n/now-item"');
      const healthPos = body.indexOf('data-key="health"');
      const pagerPos = body.indexOf('data-key="pager"');
      const todayPos = body.indexOf('data-key="n/today-item"');
      const weekPos = body.indexOf('data-key="n/week-item"');
      expect(nowPos, `${label} now before health`).toBeLessThan(healthPos);
      expect(healthPos, `${label} Now (health) before Today (pager)`).toBeLessThan(pagerPos);
      expect(pagerPos, `${label} Today (pager) before Today (item)`).toBeLessThan(todayPos);
      expect(todayPos, `${label} Today before This week`).toBeLessThan(weekPos);
    }

    // /needs links to /pending so Pending is explained and reachable.
    expect(needsRes.body).toContain('href="/pending"');
  });
});
