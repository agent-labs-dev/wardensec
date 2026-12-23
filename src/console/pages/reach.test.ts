import { describe, expect, it, vi } from "vitest";
import { estate, foldNow, K2, K1 as KD1 } from "../../testing/defend-authority.js";
import { ALICE, BOB, consoleHarness, HIGH, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { RAIL } from "../html.js";
import { screenText } from "../words/plain.js";
import { RANK_WORDS } from "../words/posture.js";
import { FOOTPRINT_CARD_WORDS, ORDERS_CARD_WORDS } from "../words/proactive.js";
import { ordersCard } from "./defend.js";
import { NIGHT_WATCH_START } from "./defend-orders.js";
import { footprintCard } from "./install.js";
import { topRisks } from "./now.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Footprint and Standing orders must be directly reachable. Every rail page links both within
// two hops, and the pages that own them say what they are in a card, not a bare link.

const FOOTPRINT = [
  "/install#footprint",
  "/install/reference/footprint",
  "/install/reference/footprint#every-resource",
  "/footprint",
];
const ORDERS = ["/defend/orders"];

const hrefs = (html: string, from = 0): string[] =>
  [...html.slice(from).matchAll(/href="([^"]+)"/g)].map((m) => m[1] as string);

describe("every rail page reaches Footprint and Standing orders in two hops", () => {
  it("walks the served pages", async () => {
    const { L, b } = estate(false);
    const h = await consoleHarness([HIGH]);
    h.deps.authority = {
      fold: () => Promise.resolve(foldNow(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? KD1 : identity.email === BOB && b !== null ? K2 : null),
      outcomes: new SignOutcomes(),
    };
    const drawn = RAIL;
    for (const who of [ALICE, VIEWER]) {
      const hop1 = new Map<string, string[]>();
      for (const r of drawn) {
        const res = await h.get(who, r.href);
        expect(res.status, r.href).toBe(200);
        hop1.set(r.href, hrefs(res.body));
      }
      const reach = new Set<string>();
      for (const [, links] of hop1) for (const l of links) reach.add(l);
      // Hop 2: the rail pages' own links, as served.
      const two = new Map<string, Set<string>>();
      for (const r of drawn) {
        const seen = new Set<string>(hop1.get(r.href));
        for (const next of drawn) for (const l of hop1.get(next.href) ?? []) seen.add(l);
        two.set(r.href, seen);
      }
      for (const [page, seen] of two) {
        expect(
          FOOTPRINT.some((f) => seen.has(f)),
          `${who} ${page} footprint`,
        ).toBe(true);
        expect(
          ORDERS.some((o) => seen.has(o)),
          `${who} ${page} orders`,
        ).toBe(true);
      }
      // And not only through the rail: the owning pages carry the link in their own body.
      const install = await h.get(who, "/install");
      // Install owns Footprint: after the first signature it opens on health and links Footprint's own page, which
      // carries the card. The card links on to the full list only when there is one (the card test below), never back
      // to the section it sits in.
      expect(install.body).toContain('id="footprint"');
      expect(hrefs(install.body, install.body.indexOf("<main"))).not.toContain("/install#footprint");
      expect(hrefs(install.body, install.body.indexOf("<main"))).toContain("/install/reference/footprint");
      const footprint = await h.get(who, "/install/reference/footprint");
      expect(footprint.body).toContain(FOOTPRINT_CARD_WORDS.title);
      const defend = await h.get(who, "/defend");
      expect(hrefs(defend.body, defend.body.indexOf("<main"))).toContain("/defend/orders");
      expect(defend.body).toContain(ORDERS_CARD_WORDS.title);
    }
  });
});

describe("the Footprint card on Install", () => {
  const inv = (rows: { usd: number | null; kind: string }[]) =>
    ({
      kind: "inventory",
      inventory: {
        at: "2026-10-01T00:00:00Z",
        rows: rows.map((r) => ({
          name: r.kind,
          kind: r.kind,
          part: "hub",
          state: "present",
          why: null,
          usd_basis: "",
          usd_month: r.usd,
          place: { account: "111111111111", region: "us-east-1" },
          origin: "stack:wardensec-hub",
        })),
        totals: {
          usd_month_usage_note: "AWS list prices, fixture date",
          usd_month_fixed: rows.reduce((s, r) => s + (r.usd ?? 0), 0),
          accounts: 1,
          regions: 1,
        },
      },
    }) as never;

  it("counts, prices and names the top three, never a number it does not have", () => {
    const html = footprintCard(
      inv([
        { usd: 1, kind: "AWS::A::Alpha" },
        { usd: 9, kind: "AWS::B::Bravo" },
        { usd: 5, kind: "AWS::C::Charlie" },
        { usd: 3, kind: "AWS::D::Delta" },
        { usd: null, kind: "AWS::E::Echo" },
      ]),
    );
    expect(html).toContain(FOOTPRINT_CARD_WORDS.title);
    expect(html).toContain("5 resources");
    expect(html).toContain("$18.00");
    expect(html.indexOf("<li>Bravo")).toBeLessThan(html.indexOf("<li>Charlie"));
    expect(html).not.toContain("<li>Alpha");
    // The card sits in the Footprint section: its link goes on to the full list, not back to the section.
    expect(html).toContain('href="/install/reference/footprint#every-resource"');
    // With no running costs on the page, the not-yet line promises none.
    expect(footprintCard({ kind: "none" } as never)).toContain(FOOTPRINT_CARD_WORDS.none_unpriced);
    expect(footprintCard({ kind: "none" } as never)).not.toContain(FOOTPRINT_CARD_WORDS.none);
    expect(footprintCard({ kind: "unread" } as never)).toContain(FOOTPRINT_CARD_WORDS.unread);
  });
});

describe("the standing orders card on Defend", () => {
  it("does not promise review for orders that can act immediately", () => {
    for (const in_force of [1, 2]) {
      const card = ordersCard({ in_force, rehearsing: 0, can_issue: true });
      expect(card).toContain(ORDERS_CARD_WORDS.in_force(in_force));
      expect(card).not.toContain("wait for review");
    }
  });

  it("keeps the create link and leaves hold mechanics with the order", () => {
    const some = ordersCard({ in_force: 2, can_issue: true });
    expect(some).toContain(ORDERS_CARD_WORDS.in_force(2));
    expect(some).toContain('href="/defend/orders"');
    const none = ordersCard({ in_force: 0, can_issue: true });
    expect(none).toContain(ORDERS_CARD_WORDS.none);
    expect(none).not.toContain("organization hold policy");
    // the create link starts night watch, the one standing order the launch release issues; never the general form.
    expect(none).toContain(`href="${NIGHT_WATCH_START}"`);
    expect(none).not.toContain("/defend/orders/new");
    expect(ordersCard({ in_force: 0, can_issue: false })).not.toContain(NIGHT_WATCH_START);
    expect(ordersCard(null)).toContain(ORDERS_CARD_WORDS.unread);
  });
});

describe("top risks on Home", () => {
  it("keeps ranked problems in order, links to them, and omits informational findings", () => {
    const mk = (rank: number, word = "high") => ({
      story_id: `p/${rank}`,
      rank,
      sentence: [`Risk ${rank}`],
      severity: { word },
    });
    const html = topRisks({ posture: [mk(4), mk(2), mk(0, "info"), mk(1), mk(3)] } as never);
    expect(html).toContain("Top risks");
    expect(html).toContain('href="/posture#p-1"');
    expect(html).not.toMatch(/Risk [04]/);
    expect(html.indexOf("Risk 1")).toBeLessThan(html.indexOf("Risk 2"));
    expect(html).toContain("Risk 3");
    const empty = topRisks({ posture: [] });
    expect(empty).toMatch(/<section[^>]* hidden>/);
    expect(empty).not.toContain("home-risks");
  });

  it("names what the list counts and tells two lines with the same words apart", () => {
    const mk = (rank: number, resource: string) => ({
      story_id: `p/${rank}`,
      rank,
      sentence: ["EC2 instance has a public address"],
      why: ["The finding for ", { estate: resource }, " is open."],
      severity: { word: "high" },
    });
    const html = topRisks({ posture: [mk(1, "web-a"), mk(2, "web-b")] } as never);
    const items = [...html.matchAll(/<li>(.*?)<\/li>/g)].map(([, item]) => item ?? "");
    expect(items).toHaveLength(2);
    expect(items[0]).toMatch(/<span class="muted">· .*web-a.* · rank 1<\/span>/);
    expect(items[1]).toMatch(/<span class="muted">· .*web-b.* · rank 2<\/span>/);
    expect(screenText(html)).toContain(RANK_WORDS.home_ranked);
    const single = topRisks({ posture: [mk(1, "web-a")] } as never);
    expect(single).not.toContain("rank 1");
  });

  it("uses singular and plural exclusion sentences for theme and historical counts", () => {
    expect(RANK_WORDS.missing_theme(1)).toBe(
      "Excluded 1 open finding outside the ranked risk themes. It remains on Findings.",
    );
    expect(RANK_WORDS.missing_theme(2)).toBe(
      "Excluded 2 open findings outside the ranked risk themes. They remain on Findings.",
    );
    expect(RANK_WORDS.historical(1)).toBe(
      "Excluded 1 finding about activity from before Watch began. It remains on Findings.",
    );
    expect(RANK_WORDS.historical(2)).toBe(
      "Excluded 2 findings about activity from before Watch began. They remain on Findings.",
    );
  });
});
