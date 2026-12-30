import { describe, expect, it } from "vitest";
import { PLAN_READY_S } from "../src/console/__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "../src/console/__fixtures__/signing.js";
import { SignOutcomes } from "../src/console/authority/decide.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET } from "../src/console/html.js";
import { K1, Ledger, run } from "../src/console/pages/__fixtures__/authority.js";
import { freshConsole } from "./console-fresh.js";
import { ECS, FIRST_SCAN, localConsole } from "./console-local.js";
import {
  auditReadability,
  auditRenderedPages,
  auditVisualSystem,
  lightSheet,
  type RenderedPage,
} from "./visual-system.js";

function stripClosedDetails(html: string): string {
  let out = html;
  for (;;) {
    const next = out.replace(/<details(?![^>]*\bopen\b)[^>]*>[\s\S]*?<\/details>/gi, "");
    if (next === out) return out;
    out = next;
  }
}

const CORE_ROUTES = [
  "/",
  "/needs",
  "/pending",
  "/ledger",
  "/settings",
  "/genesis",
  "/recover",
  "/install",
  "/install/pieces",
  "/install/reference/parameters",
  "/install/reference/footprint",
  "/assurance",
  "/defend",
  "/defend/orders",
  "/cases",
  "/findings",
  "/passkeys",
  "/runs",
  "/rules",
  "/coverage",
  "/chat",
  "/posture",
  "/harden",
  "/agents",
  "/overview",
  "/vulnerabilities",
  "/vulnerabilities/where",
] as const;

type ServeFn = (url: string) => Promise<{
  status: number;
  headers: Record<string, string | readonly string[]>;
  body: string | Uint8Array;
}>;

async function collectPages(
  state: string,
  serve: ServeFn,
  seeds: readonly string[],
  followPatterns: readonly RegExp[] = [],
): Promise<RenderedPage[]> {
  const queue = [...seeds];
  const seen = new Set<string>();
  const matched = new Map<RegExp, number>();
  const out: RenderedPage[] = [];
  while (queue.length > 0) {
    const url = queue.shift() as string;
    const bare = url.replace(/#.*$/, "");
    if (seen.has(bare)) continue;
    seen.add(bare);
    const reply = await serve(bare);
    if (reply.status !== 200) continue;
    const type = String(reply.headers["content-type"] ?? "");
    if (!type.includes("text/html")) continue;
    const html = typeof reply.body === "string" ? reply.body : Buffer.from(reply.body).toString("utf8");
    if (!/^\s*<!doctype html/i.test(html)) continue;
    out.push({ state, url: bare, html });
    if (followPatterns.length > 0) {
      for (const m of html.matchAll(/\bhref="(\/[^"#]*)"/g)) {
        const href = (m[1] ?? "").replaceAll("&amp;", "&");
        for (const re of followPatterns) {
          if (!re.test(href)) continue;
          const count = matched.get(re) ?? 0;
          if (count < 2 && !seen.has(href)) {
            matched.set(re, count + 1);
            queue.push(href);
          }
          break;
        }
      }
    }
  }
  return out;
}

async function demoServer(
  scenario: "attack" | "suspected" | "quiet" | typeof FIRST_SCAN | typeof ECS,
  seconds: number,
): Promise<ServeFn> {
  let t = 0;
  const own = scenario === FIRST_SCAN || scenario === ECS;
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario } as NodeJS.ProcessEnv, {
    wall: () => NOW.getTime() + t * 1000,
    ...(own ? {} : { board: { total: 120, critical: 10 } }),
  });
  const serve: ServeFn = (url) =>
    c.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
  await serve("/live.json");
  t = seconds;
  await serve("/live.json");
  await serve("/live.json");
  return serve;
}

function assertPageReadability(pages: readonly RenderedPage[]) {
  expect(pages.length).toBeGreaterThan(0);
  const report = auditRenderedPages(pages);
  expect(report.hierarchyViolations).toEqual([]);
  expect(report.cutoffHtmlViolations).toEqual([]);
  expect(report.tableHtmlViolations).toEqual([]);
  expect(report.wallOfSentencesViolations).toEqual([]);
  expect(report.duplicateStatusViolations).toEqual([]);
  expect(report.ok).toBe(true);
}

describe("one visual system across console, signer and sign-in branding", () => {
  it("keeps one token palette, four type sizes, one radius, two weights and shared components", () => {
    const report = auditVisualSystem();
    // The brand kit's sixteen and three signals: critical, medium and good.
    expect(report.paletteTokenCount).toBe(19);
    expect(report.typeSizeTokens).toEqual(["--t-13:13px", "--t-15:15px", "--t-20:20px", "--t-28:28px"]);
    expect(report.radiusTokens).toEqual(["--r:6px"]);
    expect(report.weightTokens).toEqual(["--w-regular:400", "--w-semibold:600"]);
    expect(report.signerEmbedsConsoleCss).toBe(true);
    expect(report.missingComponents).toEqual([]);
    expect(report.rawColorViolations).toEqual([]);
    expect(report.fontSizeViolations).toEqual([]);
    expect(report.radiusViolations).toEqual([]);
    expect(report.weightViolations).toEqual([]);
    expect(report.brandingColorViolations).toEqual([]);
    expect(report.readability.ok).toBe(true);
    expect(report.ok).toBe(true);
  });

  it("holds contrast, type floor, line length, spacing scale, 32px controls, focus ring, reduced motion and table scroll", () => {
    const report = auditReadability();
    expect(report.contrastViolations).toEqual([]);
    expect(report.typeScaleViolations).toEqual([]);
    expect(report.lineLengthViolations).toEqual([]);
    expect(report.spacingScaleViolations).toEqual([]);
    expect(report.controlViolations).toEqual([]);
    expect(report.reducedMotionViolations).toEqual([]);
    expect(report.tableScrollViolations).toEqual([]);
    expect(report.cutoffCssViolations).toEqual([]);
    expect(report.ok).toBe(true);
  });

  it("holds the same contrast in the light theme, and finds a light text that is too pale", () => {
    const light = lightSheet(CONSOLE_STYLESHEET);
    expect(light).not.toBe(CONSOLE_STYLESHEET);
    expect(auditReadability(light).contrastViolations).toEqual([]);
    const pale = light.replace("--wd-text-muted:#4C5364", "--wd-text-muted:#9AA0AC");
    expect(pale).not.toBe(light);
    expect(auditReadability(pale).contrastViolations.length).toBeGreaterThan(0);
  });

  it("serves one shared stylesheet and at most one visible primary button on each primary console route", async () => {
    const c = await freshConsole();
    for (const url of ["/", "/posture", "/cases", "/defend", "/runs", "/settings", "/install"]) {
      const reply = await c.serve({
        method: "GET",
        url,
        headers: { cookie: "wardensec_local_as=alice" },
        body: "",
      });
      const html = typeof reply.body === "string" ? reply.body : Buffer.from(reply.body).toString("utf8");
      expect(reply.status, url).toBe(200);
      expect(html, url).toContain(`href="${CONSOLE_CSS_PATH}"`);
      const visible = stripClosedDetails(html);
      const primaries = visible.match(/class="[^"]*\bprimary\b[^"]*"/g) ?? [];
      expect(primaries.length, `${url} visible primary actions`).toBeLessThanOrEqual(1);
    }
  });

  it("holds page hierarchy, disclosure length, full labels and table scroll on attack-plan-ready pages", async () => {
    const serve = await demoServer("attack", PLAN_READY_S + 5);
    const pages = await collectPages("attack-plan-ready", serve, CORE_ROUTES, [
      /^\/c\/[0-9a-f]+$/,
      /^\/f\/[^/?]+$/,
      /^\/runs\/[^/?]+$/,
      /^\/defend\/plans\/[A-Z0-9]+$/,
      /^\/vulnerabilities\/a\/[^/?]+$/,
      /^\/vulnerabilities\/r\/[^/?]+$/,
    ]);
    assertPageReadability(pages);
  });

  it.each([
    ["healthy-quiet", "quiet", 0],
    ["suspected", "suspected", PLAN_READY_S + 5],
    ["first-scan", FIRST_SCAN, 0],
    ["ecs", ECS, 0],
  ] as const)("holds readability on %s scenario pages", async (label, scenario, seconds) => {
    const serve = await demoServer(scenario, seconds);
    const pages = await collectPages(label, serve, [
      "/",
      "/posture",
      "/findings",
      "/cases",
      "/defend",
      "/runs",
      "/settings",
      "/install",
      "/needs",
      "/overview",
      "/vulnerabilities",
    ]);
    assertPageReadability(pages);
  });

  it("holds readability on fresh watch, fresh defend and first-signature pages", async () => {
    const pages: RenderedPage[] = [];
    for (const defend of [false, true]) {
      const c = await freshConsole({ defend, wall: () => NOW.getTime() });
      const serve: ServeFn = (url) =>
        c.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
      pages.push(
        ...(await collectPages(defend ? "fresh-defend" : "fresh-watch", serve, [
          "/",
          "/posture",
          "/findings",
          "/cases",
          "/defend",
          "/runs",
          "/settings",
          "/install",
          "/needs",
        ])),
      );
    }
    const L = new Ledger();
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
      emailHmac: () => "a".repeat(64),
      genesis: {
        founderEmail: ALICE,
        hubAccountId: "111122223333",
        authorityBucket: "wardensec-authority-111122223333-prod-1-g01",
        generation: 1,
        release: {
          version: "1.0.0",
          release_sha256: "a".repeat(64),
          kernel_sha256: "b".repeat(64),
          seq: 1,
          fold_rules: [],
        },
        params: [],
        acceptedGaps: [],
      },
    };
    const genesisServe: ServeFn = async (url) => {
      const res = await h.get(ALICE, url);
      return { status: res.status, headers: res.headers, body: res.body };
    };
    pages.push(...(await collectPages("first-signature", genesisServe, ["/genesis", "/", "/settings", "/needs"])));
    assertPageReadability(pages);
  });
});
