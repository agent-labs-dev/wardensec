import { describe, expect, it } from "vitest";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness, NOW, VIEWER } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { run as foldLedger, K1, Ledger, newKey } from "./pages/__fixtures__/authority.js";
import { ROUTE_REGISTRY } from "./route-registry.js";
import { handleConsoleRequest } from "./server.js";

async function wiredHarness() {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const h = await consoleHarness();
  h.clock.now = new Date(NOW);
  h.deps.store.dashboard = () => Promise.resolve(dashboardInput());
  h.deps.live = new DemoScenario("attack", { wall: () => NOW.getTime() });
  h.deps.authority = {
    fold: () => Promise.resolve(foldLedger(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  return h;
}

describe("shell error shape, bad query handling, and fragment safety", () => {
  it("renders one canonical error shape with distinct 404 vs 405 causes and a way on from each", async () => {
    const h = await wiredHarness();
    const cases = [
      { kind: "unknown route", run: () => h.get(VIEWER, "/no-such-page"), status: 404 },
      { kind: "wrong method", run: () => h.post(ALICE, "/findings", {}), status: 405 },
    ] as const;

    const causes: string[] = [];
    for (const tc of cases) {
      const res = await tc.run();
      expect(res.status, tc.kind).toBe(tc.status);
      expect(res.body, tc.kind).toContain("data-error-page");
      expect(res.body, tc.kind).toContain(`data-error-status="${tc.status}"`);
      expect(res.body, tc.kind).toContain(
        tc.status === 404
          ? '<p class="error-back"><a href="/">Home</a><a href="/findings">Findings</a></p>'
          : '<a href="/">Back to Home</a>',
      );
      expect(res.body, tc.kind).not.toContain("Back to Now");
      const cause = /<p class="error-cause">([^<]+)<\/p>/.exec(res.body)?.[1] ?? "";
      expect(cause.length, tc.kind).toBeGreaterThan(10);
      causes.push(cause);
    }
    expect(causes[0]).not.toBe(causes[1]);
    expect(causes[1]).not.toContain("The link may be old or mistyped.");
  });

  it("ignores unknown query parameters on /assurance with a canonical notice and Clear link instead of 400", async () => {
    const h = await wiredHarness();
    const res = await h.get(VIEWER, "/assurance?x=1");
    expect(res.status).toBe(200);
    expect(res.body).toContain('data-notice="info"');
    expect(res.body).toContain("x");
    expect(res.body).toContain('href="/assurance"');
  });

  it("redirects direct browser document navigation on /now/live?page=cases to /cases instead of rendering an unstyled fragment", async () => {
    const h = await wiredHarness();
    const res = await handleConsoleRequest(
      {
        method: "GET",
        url: "/now/live?page=cases",
        headers: {
          ...browserHeaders(h.deps.identity, VIEWER, "GET", "/now/live?page=cases"),
          "sec-fetch-dest": "document",
        },
        body: "",
      },
      h.deps,
    );
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe("/cases");
  });

  it("lights a rail item on every registered shell page and never emits an unnamed /cases link", async () => {
    const h = await wiredHarness();
    for (const path of ["/", "/needs", "/pending", "/harden", "/recover", "/assurance", "/ledger", "/defend/orders"]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      const nav = res.body.match(/<nav class="sidebar"[\s\S]*?<\/nav>/)?.[0] ?? "";
      expect(nav, `${path} must light a rail item`).toMatch(/aria-current="(?:page|true)"/);
      expect(res.body, `${path} must not contain unnamed /cases link`).not.toMatch(
        /<a\b[^>]*href="\/cases"[^>]*><\/a>/,
      );
    }
  });

  it("renders a failed read through the Notice component and never as empty/none/healthy", async () => {
    const h = await wiredHarness();
    h.deps.store.dashboard = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
    const res = await h.get(ALICE, "/needs");
    expect(res.status).toBe(200);
    expect(res.body).toContain("data-notice=");
    expect(res.body).not.toContain("Nothing needs you");
  });

  it("routes PUT, DELETE, oversized query, malformed URL, and bad /now/live page through the one error card", async () => {
    const h = await wiredHarness();
    h.deps.runbooks = () => ({
      v: 1,
      sha256: "0".repeat(64),
      pages: [{ id: "R-01", title: "Runbook 1", markdown: "# R-01\n\nCheck." }],
    });
    const raw = (method: string, url: string) =>
      handleConsoleRequest(
        {
          method,
          url,
          headers: browserHeaders(h.deps.identity, VIEWER, method === "POST" ? "POST" : "GET", url),
          body: "",
        },
        h.deps,
      );
    const cases = [
      { kind: "PUT", res: await raw("PUT", "/findings"), status: 405 },
      { kind: "DELETE", res: await raw("DELETE", "/settings"), status: 405 },
      { kind: "oversized query", res: await raw("GET", `/findings?q=${"a".repeat(2100)}`), status: 400 },
      { kind: "malformed path", res: await raw("GET", "//evil.example/x"), status: 400 },
      { kind: "bad /now/live page", res: await raw("GET", "/now/live?page=zz"), status: 400 },
      { kind: "unknown rule 404", res: await h.get(ALICE, "/rules/NO-SUCH-RULE"), status: 404 },
      { kind: "invalid posture ranking 404", res: await h.get(ALICE, "/posture/ranking?page=999"), status: 404 },
      { kind: "unknown ledger value 404", res: await h.get(ALICE, "/ledger/value/no.such.key"), status: 404 },
      { kind: "unknown ledger seq 404", res: await h.get(ALICE, "/ledger/999999"), status: 404 },
      { kind: "unknown run 404", res: await h.get(ALICE, "/runs/01ZZZZZZZZZZZZZZZZZZZZZZZZ"), status: 404 },
      { kind: "unknown case 404", res: await h.get(ALICE, `/c/${"0".repeat(64)}`), status: 404 },
      { kind: "unknown /findings/:id 404", res: await h.get(ALICE, "/findings/missing-id"), status: 404 },
      { kind: "unknown /f/:id 404", res: await h.get(ALICE, "/f/missing-id"), status: 404 },
      { kind: "unknown runbook 404", res: await h.get(ALICE, "/runbooks/R-DOES-NOT-EXIST"), status: 404 },
    ] as const;
    for (const tc of cases) {
      expect(tc.res.status, tc.kind).toBe(tc.status);
      expect(tc.res.body, tc.kind).toContain(`data-error-page data-error-status="${tc.status}"`);
      expect(tc.res.body, `${tc.kind} must include a back link`).toMatch(/<p class="error-back"><a href="\/[^"]*">/);
    }

    // 503 error pages (/ledger/value/:key via ledgerUnread and /runbooks/:id with missing book) also use messagePage with back link.
    const h503 = await wiredHarness();
    h503.deps.authority = {
      ...(h503.deps.authority as object),
      fold: () => Promise.reject(new Error("ledger down")),
    } as never;
    const ledger503 = await h503.get(ALICE, "/ledger/value/scan.paused");
    expect(ledger503.status).toBe(503);
    expect(ledger503.body).toContain('data-error-page data-error-status="503"');
    expect(ledger503.body).toMatch(/<p class="error-back"><a href="\/[^"]*">/);

    h503.deps.runbooks = () => null;
    const runbook503 = await h503.get(ALICE, "/runbooks/R-01");
    expect(runbook503.status).toBe(503);
    expect(runbook503.body).toContain('data-error-page data-error-status="503"');
    expect(runbook503.body).toMatch(/<p class="error-back"><a href="\/[^"]*">/);
  });

  it("ignores unknown query parameters with the one canonical notice across every registered HTML route", async () => {
    const h = await wiredHarness();
    const missing: string[] = [];
    for (const r of ROUTE_REGISTRY) {
      if (r.path.endsWith(".csv") || r.path === "/runbooks") continue;
      const res = await h.get(ALICE, `${r.path}?zzunknown=1`);
      if (res.status >= 300 && res.status < 400) continue;
      if (res.status !== 200 || !res.body.includes('data-query-ignored="true"')) {
        missing.push(`${r.path} -> ${res.status}`);
      }
    }
    expect(missing).toEqual([]);

    // Invalid /rules severity uses the canonical query notice and renders rules (never old filter_unknown error).
    const badRules = await h.get(ALICE, "/rules?sev=bogus");
    expect(badRules.status).toBe(200);
    expect(badRules.body).toContain('data-query-ignored="true"');
    expect(badRules.body).toContain("critical, high, medium, low, info");
    expect(badRules.body).not.toContain("A filter in the address is not one Warden knows");

    // Findings arrangement parameters (theme, case, lineage, story) are preserved on /findings and /findings.csv.
    const byTheme = await h.get(ALICE, "/findings?theme=identity");
    expect(byTheme.status).toBe(200);
    expect(byTheme.body).not.toContain("Ignored unknown parameter theme");
    expect(byTheme.body).not.toContain('data-query-ignored="true"');

    const caseId = "a".repeat(64);
    const byCase = await h.get(ALICE, `/findings?case=${caseId}`);
    expect(byCase.status).toBe(200);
    expect(byCase.body).not.toContain("Ignored unknown parameter case");
    const byCaseCsv = await h.get(ALICE, `/findings.csv?case=${caseId}`);
    expect(byCaseCsv.status).toBe(200);

    const byStory = await h.get(ALICE, "/findings?story=p%2Fci-key");
    expect(byStory.status).toBe(200);
    expect(byStory.body).not.toContain("Ignored unknown parameter story");
    expect(byStory.body).not.toContain('data-query-ignored="true"');
    const byStoryCsv = await h.get(ALICE, "/findings.csv?story=p%2Fci-key");
    expect(byStoryCsv.status).toBe(200);

    const byLineage = await h.get(ALICE, "/findings?lineage=lin-1");
    expect(byLineage.status).toBe(200);
    expect(byLineage.body).not.toContain("Ignored unknown parameter lineage");
    expect(byLineage.body).not.toContain('data-query-ignored="true"');
    const byLineageCsv = await h.get(ALICE, "/findings.csv?lineage=lin-1");
    expect(byLineageCsv.status).toBe(200);

    // Install redirects & /install/pieces preserve window=7d.
    const pieces7d = await h.get(ALICE, "/install/pieces?window=7d");
    expect(pieces7d.status).toBe(200);
    expect(pieces7d.body).not.toContain('data-query-ignored="true"');
    const release7d = await h.get(ALICE, "/release?window=7d");
    expect(release7d.status).toBe(301);
    expect(release7d.headers.location).toContain("window=7d");

    // Unknown parameter alongside valid window=7d on /install preserves window=7d instead of resetting to 24h.
    const mixedInstall = await h.get(ALICE, "/install?window=7d&bogus=1");
    expect(mixedInstall.status).toBe(200);
    expect(mixedInstall.body).toContain('data-query-ignored="true"');
    expect(mixedInstall.body).toContain("/install/reference/health?window=7d");

    // /posture/ranking?page=1&zz=1 keeps valid page=1 and shows the canonical ignored-query notice for zz.
    const hRank = await wiredHarness();
    const baseLive = hRank.deps.live;
    if (baseLive === undefined) throw new Error("missing live");
    const baseSnap = await baseLive.snapshot();
    if (baseSnap === null) throw new Error("missing snap");
    const rankedSnap = {
      ...baseSnap,
      risk_ranking: {
        started_at: baseSnap.at,
        count: baseSnap.posture.length + 2,
        gaps: [],
        remaining: ["f/1111111111", "f/1111111112"],
      },
    };
    hRank.deps.live = {
      version: () => Promise.resolve(rankedSnap.version),
      snapshot: () => Promise.resolve(rankedSnap),
    };
    const rankingMixed = await hRank.get(ALICE, "/posture/ranking?page=1&zz=1");
    expect(rankingMixed.status).toBe(200);
    expect(rankingMixed.body).toContain('data-query-ignored="true"');
    expect(rankingMixed.body).toContain("Ignored unknown parameter zz");

    // Replacement tokens ($& / $') in query input are inserted literally and never expand <main>.
    const dollarToken = await h.get(ALICE, "/rules?sev=$%26$'");
    expect(dollarToken.status).toBe(200);
    expect(dollarToken.body).toContain('data-query-ignored="true"');
    expect((dollarToken.body.match(/<main\b/gi) ?? []).length).toBe(1);
    expect(dollarToken.body).toContain("$&amp;$");
  });
});
