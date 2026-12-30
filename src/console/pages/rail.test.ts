import { describe, expect, it, vi } from "vitest";
import { estate, foldNow, K2, K1 as KD1 } from "../../testing/defend-authority.js";
import { ALICE, BOB, consoleHarness, HIGH, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { RAIL, RAIL_OWNER, shell, TABS } from "../html.js";
import { dumpViolations } from "../words/plain.js";
import { K1, Ledger, newKey, run } from "./__fixtures__/authority.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// After the 10-21 demo the founder could not find his way around the pages beyond Now, Cases and the case page. The
// rail is the 5.5 navigation (plus Defend, a product pillar), every page on it reads in the same language, and every
// page that left the rail is still one click from the page that owns it.

type Harness = Awaited<ReturnType<typeof consoleHarness>>;

async function harness(): Promise<Harness> {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  };
  return h;
}

const railOf = (html: string) => {
  const nav = html.split('<div class="content">')[0] ?? "";
  return [...nav.matchAll(/<span class="rail-item">.*?<a href="([^"]+)"[^>]*>([^<]+)/g)].map((m) => ({
    href: m[1],
    label: m[2],
  }));
};

const page = (active: Parameters<typeof shell>[0]["active"], role: "keeper" | "viewer" = "keeper") =>
  shell({ title: "x", nonce: "n", instance: "wardensec", role, active, body: "<h1>x</h1>" });

describe("the rail follows the navigation layout", () => {
  it("draws group 1 and group 2 in the design's order, with Defend in group 1", () => {
    const html = page("now");
    const rule = html.indexOf('<div class="nav-rule">');
    const g1 = railOf(`${html.slice(0, rule)}</nav>`).map((r) => r.label);
    expect(g1).toEqual(["Home", "Risks", "Cases", "Defend"]);
    expect(railOf(html).map((r) => r.label)).toEqual([...g1, "Runs", "Settings"]);
    // A viewer reads the same rail: no row is keeper-only now that Passkeys lives under Settings.
    expect(railOf(page("now", "viewer"))).toEqual(railOf(html));
  });

  it("marks exactly one destination, falling back to the parent for pages without a link", () => {
    for (const [key, owner] of Object.entries(RAIL_OWNER)) {
      const html = page(key as never);
      const marked = [
        ...html
          .slice(0, html.indexOf('<div class="content">'))
          .matchAll(/<a href="([^"]+)" aria-current="(page|true)"/g),
      ];
      expect(marked, key).toHaveLength(1);
      const tab = Object.values(TABS)
        .flat()
        .find(([k]) => k === key);
      const direct =
        tab?.[1] ??
        (
          {
            health: "/install/reference/health",
            needs: "/needs",
            pending: "/pending",
            chat: "/chat",
            harden: "/harden",
            footprint: "/install",
            decisions: "/ledger",
          } as Record<string, string>
        )[key];
      expect(marked[0]?.[1], key).toBe(direct ?? RAIL.find((r) => r.key === owner)?.href);
      expect(marked[0]?.[2], key).toBe(direct ? "page" : "true");
    }
    expect(page("findings")).toContain('<a href="/findings" aria-current="page">');
  });

  it("answers every rail page and every tab with its label as the title and an h1, and no raw dumps, for an approver and a viewer", async () => {
    const h = await harness();
    const tabs = Object.values(TABS)
      .flat()
      .map(([, href, label]) => ({ href, label }));
    for (const who of [ALICE, VIEWER]) {
      for (const r of [...RAIL, ...tabs]) {
        // Passkeys is an approver's own tab.
        if (who === VIEWER && r.href === "/passkeys") continue;
        const res = await h.get(who, r.href);
        expect(res.status, `${who} ${r.href}`).toBe(200);
        expect(res.body, `${who} ${r.href}`).toContain(`<title>${r.label} · Warden AI</title>`);
        expect(res.body, `${who} ${r.href}`).toMatch(/<main[^>]*>[\s\S]*<h1[ >]/);
        expect(dumpViolations(res.body), `${who} ${r.href}`).toEqual([]);
      }
    }
  });

  it("keeps every page that left the rail one link away from the page that owns it", async () => {
    const h = await harness();
    const owned: Record<string, readonly string[]> = {
      // the Keepers page is Settings › People now (/keepers redirects there, asserted below). Coverage and Clusters are
      // Settings › Watching now (they redirect there, asserted below).
      "/settings?tab=people": ["/passkeys"],
      // Harden left the rail with the other proposals' owner; Risks links to it.
      "/posture": ["/harden"],
    };
    for (const [owner, paths] of Object.entries(owned)) {
      const res = await h.get(ALICE, owner);
      const main = res.body.slice(res.body.indexOf("<main"));
      for (const p of paths) {
        expect(main, `${owner} links ${p}`).toContain(`href="${p}"`);
        expect((await h.get(ALICE, p)).status, p).toBe(200);
      }
    }
    // This row's subject changed: Install absorbs Setup, Health, Release, Footprint and Uninstall as sections of its
    // own page, each one link from its section list, and their old addresses redirect to those sections.
    const install = await h.get(ALICE, "/install");
    const main = install.body.slice(install.body.indexOf("<main"));
    for (const [from, section] of [
      ["/setup", "placement"],
      ["/health", "health"],
      ["/release", "version"],
      ["/footprint", "footprint"],
      ["/uninstall", "uninstall"],
    ] as const) {
      // After the first signature Install opens on health, and every other section is one link to its own page.
      expect(main, section).toContain(`id="${section}"`);
      if (section !== "health") expect(main, section).toContain(`href="/install/reference/${section}"`);
      // The footprint's old address opens that page itself; the others land on the overview.
      const to = section === "footprint" ? "/install/reference/footprint" : `/install#${section}`;
      expect((await h.get(ALICE, from)).headers.location, from).toBe(to);
    }
    // nothing reads the older decision ledger, so /decisions answers 301 to the Ledger itself.
    expect((await h.get(ALICE, "/ledger")).body).not.toContain('href="#earlier"');
    const decisions = await h.get(ALICE, "/decisions");
    expect([decisions.status, decisions.headers.location]).toEqual([301, "/ledger"]);
    const keepers = await h.get(ALICE, "/keepers");
    expect([keepers.status, keepers.headers.location]).toEqual([301, "/settings#people"]);
    for (const p of ["/coverage", "/clusters"]) {
      const res = await h.get(ALICE, p);
      expect([res.status, res.headers.location], p).toEqual([
        301,
        p === "/clusters" ? "/settings#w-clusters" : "/settings#watching",
      ]);
    }
  });

  it("keeps Defend's standing orders one link from Defend, with Defend marked and no raw dump (DF-S49)", async () => {
    const { L, b } = estate(false);
    const h = await consoleHarness([HIGH]);
    h.deps.authority = {
      fold: () => Promise.resolve(foldNow(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? KD1 : identity.email === BOB && b !== null ? K2 : null),
      outcomes: new SignOutcomes(),
    };
    const owner = await h.get(ALICE, "/defend");
    expect(owner.body.slice(owner.body.indexOf("<main"))).toContain('href="/defend/orders"');
    for (const [who, p] of [
      [ALICE, "/defend/orders"],
      [VIEWER, "/defend/orders"],
    ] as const) {
      const res = await h.get(who, p);
      expect(res.status, p).toBe(200);
      expect(
        [...res.body.matchAll(/<a href="([^"]+)" aria-current="(?:page|true)"/g)].map((m) => m[1]),
        p,
      ).toEqual(["/defend"]);
      expect(res.body, p).toMatch(/<main[^>]*>[\s\S]*<h1[ >]/);
      expect(dumpViolations(res.body), p).toEqual([]);
    }
  });

  it("catches each kind of raw dump", () => {
    const wrap = (b: string) => `<main><h1>t</h1>${b}</main>`;
    expect(
      dumpViolations(wrap("<details><summary>a</summary><details><summary>b</summary></details></details>")),
    ).toEqual([expect.objectContaining({ kind: "nested_disclosure" })]);
    expect(dumpViolations(wrap("<pre>x</pre>"))[0]?.kind).toBe("raw_block");
    expect(dumpViolations(wrap('<p>{"mode":"all"}</p>'))[0]?.kind).toBe("raw_json");
    expect(dumpViolations(wrap("<p>run_id: 01J</p>"))[0]?.kind).toBe("key_value");
    expect(dumpViolations("<main><p>no heading</p></main>")[0]?.kind).toBe("no_heading");
    // Behind one Details, detail is where it belongs.
    expect(
      dumpViolations(
        wrap('<details class="fold"><summary>Details</summary><pre>{"mode":"all"} run_id: 1</pre></details>'),
      ),
    ).toEqual([]);
  });
});

describe("tables stack on a phone", () => {
  // The script runs against exactly the DOM it uses: querySelector(All), children, tagName, textContent and the two
  // attribute calls. A heading is copied as text; nothing is parsed as markup.
  interface Node {
    tagName: string;
    textContent: string;
    children: Node[];
    attrs: Record<string, string>;
    hasAttribute(n: string): boolean;
    setAttribute(n: string, v: string): void;
  }
  const el = (tagName: string, textContent = "", children: Node[] = [], attrs: Record<string, string> = {}): Node => ({
    tagName,
    textContent,
    children,
    attrs,
    hasAttribute: (n) => Object.hasOwn(attrs, n),
    setAttribute: (n, v) => {
      attrs[n] = v;
    },
  });
  const table = (head: Node[], rows: Node[][], spans = false) => {
    const trs = rows.map((cells) => el("TR", "", cells));
    const headRow = el("TR", "", head);
    return {
      querySelector: (sel: string) => (sel === "[colspan]" && spans ? el("TD") : null),
      querySelectorAll: (sel: string) =>
        sel === "thead th"
          ? head.filter((h) => h.tagName === "TH")
          : sel === ":scope > thead > tr"
            ? [headRow]
            : sel === "tbody tr" || sel === ":scope > tbody > tr"
              ? trs
              : [],
    };
  };

  it("keeps an empty corner cell's place, so every label sits over its own column", async () => {
    const { TABLE_LABELS_JS } = await import("../client.js");
    const rowHead = el("TH", "Opened");
    const critical = el("TD", "1");
    const high = el("TD", "0");
    const bare = el("TD", "x");
    const named = el("TD", "y");
    const tables = [
      table([el("TD", ""), el("TH", "Critical"), el("TH", "High")], [[rowHead, critical, high]]),
      table([el("TD", " "), el("TH", "Kept")], [[bare, named]]),
    ];
    const doc = { querySelectorAll: (sel: string) => (sel === "main table" ? tables : []) };
    new Function("document", TABLE_LABELS_JS)(doc);
    expect(critical.attrs["data-label"]).toBe("Critical");
    expect(high.attrs["data-label"]).toBe("High");
    expect(rowHead.attrs["data-label"]).toBeUndefined();
    // A body cell under the empty corner gets no label at all, never its neighbour's.
    expect(bare.attrs["data-label"]).toBeUndefined();
    expect(named.attrs["data-label"]).toBe("Kept");
  });

  it("passes over a table with no head, and labels the tables after it", async () => {
    const { TABLE_LABELS_JS } = await import("../client.js");
    const plain = el("TD", "x");
    const bare = {
      querySelector: () => null,
      querySelectorAll: (sel: string) =>
        sel === "tbody tr" || sel === ":scope > tbody > tr" ? [el("TR", "", [plain])] : [],
    };
    const later = el("TD", "1");
    const tables = [bare, table([el("TD", ""), el("TH", "Critical")], [[el("TH", "Opened"), later]])];
    const doc = { querySelectorAll: (sel: string) => (sel === "main table" ? tables : []) };
    new Function("document", TABLE_LABELS_JS)(doc);
    expect(plain.attrs["data-label"]).toBeUndefined();
    expect(later.attrs["data-label"]).toBe("Critical");
  });

  it("takes the labels from the last of two head rows, the one over the cells", async () => {
    const { TABLE_LABELS_JS } = await import("../client.js");
    const a = el("TD", "1");
    const b = el("TD", "2");
    const top = el("TR", "", [el("TH", "Window"), el("TH", "Last day")]);
    const bottom = el("TR", "", [el("TH", "Opened"), el("TH", "Closed")]);
    const two = {
      querySelector: () => null,
      querySelectorAll: (sel: string) =>
        ({
          "thead th": [...top.children, ...bottom.children],
          "thead tr": [top, bottom],
          ":scope > thead > tr": [top, bottom],
          "tbody tr": [el("TR", "", [a, b])],
          ":scope > tbody > tr": [el("TR", "", [a, b])],
        })[sel] ?? [],
    };
    const doc = { querySelectorAll: (sel: string) => (sel === "main table" ? [two] : []) };
    new Function("document", TABLE_LABELS_JS)(doc);
    expect(a.attrs["data-label"]).toBe("Opened");
    expect(b.attrs["data-label"]).toBe("Closed");
  });

  it("labels a table drawn inside a cell with its own headings, never the outer table's", async () => {
    const { TABLE_LABELS_JS } = await import("../client.js");
    // As a browser answers: a descendant selector also reaches the inner table's rows; a :scope child one does not.
    const day = el("TD", "1 Nov");
    const ratio = el("TD", "99%");
    const innerHead = el("TR", "", [el("TH", "Day"), el("TH", "Ratio")]);
    const innerRow = el("TR", "", [day, ratio]);
    const met = el("TD", "Met");
    const spark = el("TD", "", []);
    const outerHead = el("TR", "", [el("TD", ""), el("TH", "Met"), el("TH", "30 days")]);
    const outerRow = el("TR", "", [el("TH", "Complete"), met, spark]);
    const outer = {
      querySelector: () => null,
      querySelectorAll: (sel: string) =>
        ({
          "thead th": [...outerHead.children, ...innerHead.children].filter((c) => c.tagName === "TH"),
          "thead tr": [outerHead, innerHead],
          "tbody tr": [outerRow, innerRow],
          ":scope > thead > tr": [outerHead],
          ":scope > tbody > tr": [outerRow],
        })[sel] ?? [],
    };
    const inner = {
      querySelector: () => null,
      querySelectorAll: (sel: string) =>
        ({
          "thead th": innerHead.children,
          "thead tr": [innerHead],
          "tbody tr": [innerRow],
          ":scope > thead > tr": [innerHead],
          ":scope > tbody > tr": [innerRow],
        })[sel] ?? [],
    };
    const doc = { querySelectorAll: (sel: string) => (sel === "main table" ? [outer, inner] : []) };
    new Function("document", TABLE_LABELS_JS)(doc);
    expect(met.attrs["data-label"]).toBe("Met");
    expect(spark.attrs["data-label"]).toBe("30 days");
    expect(day.attrs["data-label"]).toBe("Day");
    expect(ratio.attrs["data-label"]).toBe("Ratio");
  });

  it("labels each body cell with its column's heading, as text, and advances past spanning cells in a mixed table", async () => {
    const { TABLE_LABELS_JS } = await import("../client.js");
    const a = el("TD", "a");
    const b = el("TD", "1");
    const rowHead = el("TH", "b");
    const c = el("TD", "2");
    const kept = el("TD", "x", [], { "data-label": "Mine" });
    const spanned = Object.assign(el("TD", "y"), { colSpan: 2 });
    const group = Object.assign(el("TH", "group"), { colSpan: 3 });
    const last = el("TD", "last");
    const ordinary = el("TD", "ordinary");
    const tables = [
      table(
        [el("TH", " Run "), el("TH", '<img src=x onerror="1">'), el("TH", "Kept")],
        [
          [a, b, kept],
          [rowHead, c],
        ],
      ),
      table([el("TH", "A"), el("TH", "B"), el("TH", "Z")], [[group], [spanned, last], [ordinary]], true),
    ];
    const doc = { querySelectorAll: (sel: string) => (sel === "main table" ? tables : []) };
    new Function("document", TABLE_LABELS_JS)(doc);
    expect(a.attrs["data-label"]).toBe("Run");
    expect(b.attrs["data-label"]).toBe('<img src=x onerror="1">');
    expect(kept.attrs["data-label"]).toBe("Mine");
    expect(rowHead.attrs["data-label"]).toBeUndefined();
    expect(c.attrs["data-label"]).toBe('<img src=x onerror="1">');
    expect(spanned.attrs["data-label"]).toBeUndefined();
    expect(group.attrs["data-label"]).toBeUndefined();
    expect(ordinary.attrs["data-label"]).toBe("A");
    expect(last.attrs["data-label"]).toBe("Z");
  });

  it("rides on every shell page, and the phone layout prints the label", async () => {
    const { TABLE_LABELS_JS } = await import("../client.js");
    expect(page("runs")).toContain(TABLE_LABELS_JS);
    const { CONSOLE_CSS } = await import("../css.js");
    expect(CONSOLE_CSS).toContain("td[data-label]::before{content:attr(data-label)");
  });
});
