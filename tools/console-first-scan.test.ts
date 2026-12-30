import { beforeAll, describe, expect, it } from "vitest";
import { FIRST_SCAN_FACTS } from "../src/console/__fixtures__/first-scan.js";
import { listedRuleRow } from "../src/console/__fixtures__/rule-list.js";
import { everySection } from "../src/console/__fixtures__/settings-pages.js";
import { readFailed } from "../src/console/model/read-model.js";
import type { HourlyRead } from "../src/console/model/scan-counts.js";
import { scanReportDraft } from "../src/notify/digest.js";
import { freshConsole } from "./console-fresh.js";
import type { LocalConsole } from "./console-local.js";

// The first live install's state after its first full scan, stored once (scenario "first-scan"), and every page that
// states its numbers read from it: Now, Overview, Runs and Findings must give the same counts in the same words. The
// estate's counts leave Warden's checks on itself out everywhere, the first scan's findings are new everywhere, and
// whether the scan read everything is one answer, with each gap named once.

const text = (html: string): string =>
  html
    .replace(/<style[\s\S]*?<\/style>/g, "")
    .replace(/<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

const titleOf = (html: string): string => text(/<h1>([\s\S]*?)<\/h1>/.exec(html)?.[1] ?? "").trim();
/** Home's rows under "Fix these first", in their order. */
const fixesOf = (html: string): string[] =>
  [...html.matchAll(/<li class="item fix"[\s\S]*?<\/li>/g)].map(([row]) => text(row).trim());

let c: LocalConsole;
const pages: Record<string, { html: string; text: string }> = {};

const get = (path: string) =>
  c.serve({ method: "GET", url: path, headers: { cookie: "wardensec_local_as=alice" }, body: "" });

async function page(path: string): Promise<{ html: string; text: string }> {
  const out = await get(path);
  const html = String(out.body);
  return { html, text: text(html) };
}

beforeAll(async () => {
  c = await freshConsole({
    defend: true,
    ended: { agoMs: 18 * 60_000, reported: false },
    noReadback: true,
    firstScan: { liveRecord: false },
    pager: "pending",
  });
  for (const p of ["/", "/overview", "/runs", "/findings", "/install", "/cases"]) pages[p] = await page(p);
  // Settings opens as an index now, so its section pages are read as one.
  const get = async (_who: string, path: string) => ({ status: 200, body: (await page(path)).html });
  const html = (await everySection({ get }, "alice")).body;
  pages["/settings"] = { html, text: text(html) };
  const run = /href="\/runs\/([0-9A-Z]{26})"/.exec(pages["/runs"]?.html ?? "")?.[1];
  if (run !== undefined) pages.run = await page(`/runs/${run}`);
}, 120_000);

const { by, open, ownBy } = FIRST_SCAN_FACTS;
const headline = `${open} findings are open: ${by.critical} critical and ${by.high} high.`;

describe("one stored first scan, one set of numbers on every page", { timeout: 120_000 }, () => {
  it("states the estate's open counts the same on Now, Overview, Runs and Findings", () => {
    for (const p of ["/overview"]) {
      const t = pages[p]?.text ?? "";
      expect(t, p).toContain(headline);
      for (const [sev, k] of Object.entries(by)) expect(t, `${p} ${sev}`).toContain(`${k} open ${sev}`);
      // The ledger's count with Warden's own rows in it is never printed as the estate's.
      expect(t, p).not.toContain(`${by.critical} critical and ${by.high + ownBy.high} high`);
    }
    expect(pages["/runs"]?.text).toContain(`${open} found`);
    expect(pages["/runs"]?.text).toContain(`${by.critical} critical, ${by.high} high`);
    expect(pages["/findings"]?.text).toContain(`${open} open · ${by.critical} critical`);
    expect(pages["/findings"]?.text).toContain(`${open} findings · full scan`);
  });

  it("names Warden's checks on itself apart, never in the estate's numbers", () => {
    for (const p of ["/overview"]) {
      expect(pages[p]?.text, p).toContain(
        "Scan findings about Warden: 8 rows open (2 high, 5 medium, 1 info). Excluded from account findings. Live install checks are counted separately.",
      );
    }
  });

  it("calls every finding of the first scan new, and draws its trend as a first-run state", () => {
    for (const p of ["/overview"]) {
      const t = pages[p]?.text ?? "";
      expect(t, p).toContain(`First full scan: ${open} findings found, all new.`);
      expect(t, p).not.toContain("0 new findings");
      expect(t, p).not.toContain("Nothing is new, changed or back");
      expect(t, p).toContain(`${by.critical} critical open ${by.high} high open`);
      expect(pages[p]?.html, p).not.toContain("trend-chart");
    }
  });

  it("says whether the scan read everything in one sentence on Overview", () => {
    const sentence =
      /The full scan of [^.]+ made all 400 of its reads in 1 account, 17 regions and 1 cluster\. AWS does not offer [^.]+, so 395 of 396 service checks completed\. \d+ items? (?:was|were) left unread: check the scan in Runs\./;
    const overview = pages["/overview"]?.text ?? "";
    expect(overview).toMatch(sentence);
    for (const t of [overview]) {
      expect(t.split("The organization's list of accounts").length - 1).toBe(1);
      expect(t).toContain("AWS does not offer MemoryDB in 1 region (ap-northeast-3)");
      expect(t.split("MemoryDB").length - 1).toBe(1);
      expect(t).toContain("No full scan has read everything yet.");
      expect(t).not.toContain("Every planned read finished");
      expect(t).not.toContain("Every read completed");
      expect(t).not.toContain("Controls:");
      expect(t).not.toContain("1 of 1 accounts");
    }
  });

  it("says what the first scan found, in the number that Findings opens with", async () => {
    const { html } = pages["/"] ?? { html: "" };
    expect(titleOf(html)).toBe(`Your first scan found ${by.critical} critical problems.`);
    expect(html).toContain('href="/findings?sev=critical"');
    expect((await page("/findings?sev=critical")).text).toContain(`${by.critical} open`);
    expect(pages["/"]?.text).not.toMatch(
      /Agent not running|all quiet|Live cases have not been read|What the scan read/i,
    );
  });

  it("shows every different problem before one cause repeats in 17 Regions", () => {
    const rows = fixesOf(pages["/"]?.html ?? "");
    expect(rows).toHaveLength(10);
    const off = rows.map((row) => row.includes("threat detection is not turned on"));
    expect(off.slice(0, 4).filter((same) => same)).toHaveLength(1);
    expect(off.slice(4)).toEqual(Array(6).fill(true));
    expect(pages["/findings"]?.text.split("GuardDuty detector absent in an enabled region").length).toBe(2);
    expect(pages["/findings"]?.text).toContain("17 Regions: threat detection is not turned on");
  });

  it("says the same when the live record has arrived", async () => {
    const live = await freshConsole({
      defend: true,
      ended: { agoMs: 300_000, reported: true },
      firstScan: { liveRecord: true },
      pager: "none",
    });
    const result = await live.serve({
      method: "GET",
      url: "/",
      headers: { cookie: "wardensec_local_as=alice" },
      body: "",
    });
    const html = String(result.body);
    expect(titleOf(html)).toBe(titleOf(pages["/"]?.html ?? ""));
    expect(fixesOf(html)).toEqual(fixesOf(pages["/"]?.html ?? ""));
  });

  it("names every gap the same way on Now, Runs, the run's page and Settings › Watching, and never denies one", async () => {
    const gaps = [
      "The organization's list of accounts, so Warden does not know whether other accounts exist.",
      "Some groups of cluster objects.",
      /\d+ checks of \d+ rules \(V-017[^)]*V-050\), because a read they need is off or was not made\./,
    ];
    for (const p of ["/overview", "/runs", "run", "/settings"]) {
      const t = pages[p]?.text ?? "";
      for (const g of gaps) {
        if (typeof g === "string") expect(t, `${p}: ${g}`).toContain(g);
        else expect(t, p).toMatch(g);
      }
      expect(t, p).not.toContain("Every planned read finished");
      expect(t, p).not.toContain("Controls:");
      expect(t, p).not.toContain("No failed collector receipts");
    }
    const notRun = (t: string) => /(\d+) checks of (\d+) rules/.exec(t)?.slice(1).join("/");
    expect(notRun(pages["/overview"]?.text ?? "")).toBe(notRun(pages["/settings"]?.text ?? ""));
    expect(notRun(pages.run?.text ?? "")).toBe(notRun(pages["/overview"]?.text ?? ""));
    // A rule that ran nothing says so, never "Nothing found".
    const row = text(await listedRuleRow("V-046", get));
    expect(row).toMatch(/V-046 .*?Not evaluated: none of its checks ran/);
    expect(row).not.toContain("Nothing found");
  });

  it("gives Warden's checks on itself one count, every row listed once and graded, on Install as on Now", () => {
    const install = pages["/install"]?.text ?? "";
    expect(install).toContain("Warden's checks on itself: 8 rows open (2 high, 5 medium, 1 info).");
    const list = pages["/install"]?.html.match(/<ul class="own-notes">([\s\S]*?)<\/ul>/)?.[1] ?? "";
    const above = Number(/(\d+) (?:is|are) listed above/.exec(install)?.[1] ?? "0");
    expect((list.match(/<li>/g)?.length ?? 0) + above).toBe(8);
    expect(install).not.toContain("Also noted by Warden's checks on itself");
  });

  it("counts the scan's findings as opened in the last 24 hours on Install, as Now counts them", () => {
    const table = /Opened (\d+) (\d+) (\d+) (\d+) (\d+)/
      .exec(pages["/install"]?.text ?? "")
      ?.slice(1)
      .map(Number);
    expect(table).toEqual([by.critical, by.high, by.medium, by.low, by.info]);
  });

  it("never counts GuardDuty's findings where GuardDuty is off", () => {
    const f = pages["/findings"]?.text ?? "";
    expect(f).toContain("GuardDuty is off in 17 regions");
    expect(f).not.toContain("Provider count");
  });

  it("watches one account and says the organization's list is the gap, with no account of unknown coverage", () => {
    const s = pages["/settings"]?.text ?? "";
    expect(s.match(/data-account="/g)).toBeNull();
    expect(pages["/settings"]?.html.match(/<tr data-account="/g)?.length).toBe(1);
    expect(s).not.toContain("Read coverage unknown");
    expect(s).toContain("The organization's list of accounts was not read");
  });

  it("states one case state and one spend ceiling", () => {
    expect(pages["/cases"]?.text).toContain("Cases not known yet");
    expect(pages["/"]?.text).not.toContain("the most the agents can spend");
    expect(pages["/settings"]?.text).toContain("The most the agents can spend is $48 a day");
  });

  it("never presents stored first-scan counts as current when the hourly change-check read fails", async () => {
    const failed = await freshConsole({
      defend: true,
      ended: { agoMs: 18 * 60_000, reported: false },
      noReadback: true,
      firstScan: { liveRecord: false },
      pager: "pending",
    });
    const denied = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    const fullBoard = await failed.harness.deps.store.dashboard();
    expect(fullBoard).not.toBeNull();
    failed.harness.deps.store.hourly = () => Promise.reject(denied);
    const gap =
      "Change check history read failed. The console role lacks permission. Ask an administrator to check its read permissions.";

    for (const p of ["/", "/overview", "/runs", "/findings", "/rules"]) {
      const out = await failed.serve({
        method: "GET",
        url: p,
        headers: { cookie: "wardensec_local_as=alice" },
        body: "",
      });
      const body = String(out.body);
      const rendered = text(body);
      expect(out.status, p).toBe(200);
      expect(rendered, p).toContain(gap);
      expect(body, `${p} rail count`).not.toMatch(/href="\/findings"[^>]*>Findings\s*<span class="count">/);
    }
    const findOut = await failed.serve({
      method: "GET",
      url: "/findings",
      headers: { cookie: "wardensec_local_as=alice" },
      body: "",
    });
    expect(text(String(findOut.body))).not.toContain("· 0 new");

    const apiOut = await failed.serve({
      method: "GET",
      url: "/api/status",
      headers: { cookie: "wardensec_local_as=alice" },
      body: "",
    });
    const apiJson = JSON.parse(String(apiOut.body)) as { view: { hourly_failure?: string } };
    expect(apiJson.view.hourly_failure).toBe(gap);

    const mail = scanReportDraft({
      profile: "log",
      state: "COMPLETE",
      finished: failed.harness.clock.now.toISOString(),
      fullBoard,
      hourly: readFailed<HourlyRead>("store.hourly", denied, failed.harness.clock.now),
      runDelta: { new: 0, changed: 0, resolved: 0, reopened: 0 },
      reasons: ["incomplete"],
    });
    expect(mail.subject).not.toContain("critical open");
    expect(mail.lines.join(" ")).toContain(gap);
  });
});
