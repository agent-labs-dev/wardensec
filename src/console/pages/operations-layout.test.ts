import { describe, expect, it } from "vitest";
import { localConsole } from "../../../tools/console-local.js";
import type { AgentsBlock } from "../../model/ledger.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import type { HealthVerdict } from "../../obs/telemetry.js";
import { baseSnapshot } from "../__fixtures__/harden.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { FIRST_CSS } from "../css-first.js";
import { INSTALL_CSS } from "../css-install.js";
import type { AgentsView } from "../model/cases.js";
import type { ConsoleHealthRead } from "../types.js";
import { dumpViolations } from "../words/plain.js";
import { bodiesOf, K1, Ledger, MIN, newKey, restraint, run } from "./__fixtures__/authority.js";
import { agentsDetailHtml, agentsViewRunsOf } from "./agents.js";
import { HEALTH_NONE, HEALTH_TILES, healthBody, healthRows, readMeterHtml } from "./health.js";
import { tileSources } from "./health-readback.js";

type Full = Extract<HealthVerdict, { scope: "full" }>;
type Check = Full["checks"][number];

function fullVerdict(over: Partial<Full> = {}, rows: Partial<Record<Check["id"], Partial<Check>>> = {}): Full {
  const base = healthVerdict("full");
  return {
    ...base,
    ...over,
    checks: base.checks.map((c) => ({ ...c, since: null, ...(rows[c.id] ?? {}) })),
  };
}

function healthRead(over: Partial<ConsoleHealthRead> = {}): ConsoleHealthRead {
  return {
    full: fullVerdict(),
    integrity: healthVerdict("integrity"),
    reads: { ok: 14, wanted: 20, unwatched: 0 },
    defend_on: false,
    ...over,
  };
}

function signedLedger(): Ledger {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  restraint(L, a, "llm.enabled", true, false);
  L.wait(MIN);
  return L;
}

async function settingsHarness(L: Ledger | null) {
  const h = await consoleHarness();
  if (L !== null) {
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
    };
  }
  return h;
}

function sampleAgentsBlock(): AgentsBlock {
  return {
    jobs: [{ job: "triage", items: 2, turns: 4 }],
    roles: [
      {
        role: "lead",
        model: "us.anthropic.claude-opus-4-1-v1:0",
        calls: 2,
        tokens_in: 500,
        tokens_out: 100,
        usd: 0.12,
      },
    ],
    stops: {},
    drops: {},
    decoy_outcome: "not_planted",
    followups: {},
    transcripts: ["a".repeat(64)],
    transcripts_elided: 0,
  };
}

function sampleAgentsView(): AgentsView {
  return {
    roles: [{ role: "lead", model: "us.anthropic.claude-opus-4-1-v1:0", logging: "on" }],
    ceilings: [{ ceiling: "day", spent: 1.2, limit: 15 }],
    ...agentsViewRunsOf([
      { run_id: `01JB01${"0".repeat(20)}`, at: "2026-10-19T12:00:00.000Z", block: sampleAgentsBlock() },
    ]),
  };
}

describe("Health read-meter eligibility, omission and scoped CSS", () => {
  it.each([
    [0, 10],
    [7, 10],
    [184, 184],
  ])("renders a noninteractive read-meter for valid %i/%i counts", (made, wanted) => {
    expect(readMeterHtml(made, wanted)).toBe(
      `<meter class="read-meter" min="0" max="${wanted}" value="${made}" aria-hidden="true"></meter>`,
    );
  });

  it.each([
    [0, 0],
    [1, 0],
    [-1, 10],
    [11, 10],
    [Number.NaN, 10],
    [1.5, 10],
    [undefined, 10],
    [5, null],
    [5, -2],
  ])("omits read-meter for invalid, conflicting or unavailable counts (%s / %s)", (made, wanted) => {
    expect(readMeterHtml(made, wanted)).toBe("");
  });

  it("places the meter after the Reads tile note while preserving tileLink aria-label", () => {
    const html = healthRows(healthRead(), null, "24h", null, undefined, null, undefined, null, null, null, {
      made: 9,
      tried: 12,
    });
    const readsTile = html.match(/<a class="tile[^"]*" href="\/coverage"[^>]*>[\s\S]*?<\/a>/)?.[0];
    expect(readsTile).toBeDefined();
    expect(readsTile).toContain(
      '</span><meter class="read-meter" min="0" max="12" value="9" aria-hidden="true"></meter></a>',
    );
    const aria = readsTile?.match(/aria-label="([^"]+)"/)?.[1] ?? "";
    expect(aria).toContain("Reads");
    expect(aria).not.toContain("<meter");
  });

  it("uses v.reads when scan is absent and omits meter when reads check is unknown or conflicting", () => {
    const known = healthBody(healthRead({ reads: { ok: 14, wanted: 20, unwatched: 0 } }), null, "24h");
    expect(known).toContain('<meter class="read-meter" min="0" max="20" value="14" aria-hidden="true"></meter>');

    const unknown = healthBody(
      healthRead({
        full: fullVerdict({}, { "coverage.reads": { status: "unknown" } }),
        reads: { ok: 14, wanted: 20, unwatched: 0 },
      }),
      null,
      "24h",
    );
    expect(unknown).not.toContain("<meter");

    const conflicting = healthBody(healthRead({ reads: { ok: 25, wanted: 20, unwatched: 0 } }), null, "24h");
    expect(conflicting).not.toContain("<meter");

    for (const scan of [
      { made: 12, tried: 12 },
      { made: 9, tried: 12 },
    ]) {
      const mixed = healthRows(
        healthRead({
          full: fullVerdict({}, { "coverage.reads": { status: "unknown" } }),
          reads: null,
        }),
        null,
        "24h",
        null,
        undefined,
        null,
        undefined,
        null,
        null,
        null,
        scan,
      );
      expect(mixed).toContain("Cannot tell");
      expect(mixed).toContain(`${scan.made} of ${scan.tried}`);
      expect(mixed).not.toContain("<meter");
    }
  });

  it("omits meter on missing or unreadable health when no valid scan read exists", () => {
    const unreadNoScan = healthBody(null, null, "24h");
    expect(unreadNoScan).not.toContain("<meter");

    const unreadWithScan = healthRows(null, null, "24h", null, undefined, null, undefined, null, null, null, {
      made: 4,
      tried: 5,
    });
    expect(unreadWithScan).toContain('<meter class="read-meter" min="0" max="5" value="4" aria-hidden="true"></meter>');

    const firstScan = healthBody(HEALTH_NONE, null, "24h");
    expect(firstScan).not.toContain("<meter");
  });

  it("styles read-meter track in inset and fill in Paper at 8px without green", () => {
    expect(INSTALL_CSS).toContain("meter.read-meter{display:block;width:100%;height:var(--s-2)");
    expect(INSTALL_CSS).toContain("background:var(--bg-inset)");
    expect(INSTALL_CSS).toContain(
      "meter.read-meter::-webkit-meter-optimum-value,meter.read-meter::-webkit-meter-suboptimum-value,meter.read-meter::-webkit-meter-even-less-good-value{background:var(--fg-1)",
    );
    expect(INSTALL_CSS).not.toMatch(/read-meter[^}]*var\(--ok\)/);
  });
});

describe("Install & Health structure, tile order and metadata facts", () => {
  it("keeps Needs you before Health by part, preserves first six tile order, and breaks metadata at fact boundaries", () => {
    const html = healthBody(healthRead(), null, "24h");
    expect(html.indexOf('<section class="card" id="needs">')).toBeLessThan(html.indexOf('aria-label="Health by part"'));
    const tileNames = [...html.matchAll(/<span class="tile-name">([^<]+)<\/span>/g)].map((m) => m[1]);
    expect(tileNames.slice(0, 6)).toEqual(HEALTH_TILES.slice(0, 6).map((t) => t.label));

    const r = healthRead();
    const sources = tileSources(r, r, null, null, Date.parse(r.full.as_of) + 60_000);
    expect(sources).toContain("data-tile-sources");
    expect(sources).toContain('<span class="meta-fact">');
  });

  it("renders Install reference health header and status metadata group", async () => {
    const srv = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const res = await srv.serve({ method: "GET", url: "/install/reference/health", body: "", headers: {} });
    expect(res.status).toBe(200);
    expect(res.body).toContain('<div class="install-ref-head">');
    expect(res.body).toContain('<p class="install-back">');
    expect(res.body).toContain('<div class="install-status-meta">');
  });

  it("defines 3/2/1 tile-row breakpoints, baseline alignment, metadata facts and compact verified-empty Needs you", () => {
    expect(INSTALL_CSS).toContain(
      'main .tile-row[aria-label="Health by part"]{display:grid;align-items:start;gap:var(--s-3);grid-template-columns:repeat(3,minmax(0,1fr))',
    );
    expect(INSTALL_CSS).toContain(
      'main .tile-row[aria-label="Health by part"]>a.tile{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:baseline;align-self:stretch;align-content:start;',
    );
    expect(INSTALL_CSS).toContain("main [data-defend-deployment]:not(.warn)");
    expect(INSTALL_CSS).not.toContain("main .group-row .cnt");
    expect(INSTALL_CSS).toContain("@media (max-width:1099px)");
    expect(INSTALL_CSS).toContain("@media (max-width:640px)");
    expect(INSTALL_CSS).toContain(
      "main section.card#needs:not(:has(ol.needs)):not(:has(.warn)){display:flex;flex-direction:column;gap:var(--s-2)",
    );
  });
});

describe("Settings single-track layout, sticky jump disclosure, search and role boundaries", () => {
  it("puts Jump to section beside search on All sections with all section hashes and zero nested disclosures", async () => {
    const h = await settingsHarness(signedLedger());
    const res = await h.get(ALICE, "/settings");
    expect(res.status).toBe(200);
    expect(res.body).toContain('<div class="settings-head">');
    expect(res.body).toContain('<div class="settings-toolbar">');
    expect(res.body).toContain('<details class="settings-jump" data-settings-jump><summary>Jump to section</summary>');
    expect(res.body).toContain('<nav class="toc settings-sections"');
    for (const hash of ["#watching", "#agents", "#defend", "#people", "#alerts", "#exceptions", "#licence"]) {
      expect(res.body).toContain(`href="${hash}"`);
    }
    expect(dumpViolations(res.body)).toEqual([]);
  });

  it.each(["watching", "waits", "licence", "license", "exceptions"])(
    "omits Jump to section disclosure on single-tab ?tab=%s view",
    async (tab) => {
      const h = await settingsHarness(signedLedger());
      const res = await h.get(ALICE, `/settings?tab=${tab}`);
      expect(res.status).toBe(200);
      expect(res.body).not.toContain("data-settings-jump");
    },
  );

  it("retains search form contract, Clear link and results view on ?find=...", async () => {
    const h = await settingsHarness(signedLedger());
    const res = await h.get(ALICE, "/settings?find=quiet");
    expect(res.status).toBe(200);
    expect(res.body).toContain('<form method="get" action="/settings" role="search" class="settings-find">');
    expect(res.body).toContain('name="find" maxlength="80"');
    expect(res.body).toContain("data-find-results");
    expect(res.body).not.toContain('<div class="settings">');
  });

  it("omits search form on no-ledger state and keeps viewer read-only", async () => {
    const noLedger = await settingsHarness(null);
    const nlRes = await noLedger.get(ALICE, "/settings");
    expect(nlRes.status).toBe(200);
    expect(nlRes.body).not.toContain('class="settings-find"');

    const h = await settingsHarness(signedLedger());
    const viewerRes = await h.get(VIEWER, "/settings");
    expect(viewerRes.status).toBe(200);
    expect(viewerRes.body).toContain('class="settings-find"');
    const viewerMain = viewerRes.body.slice(viewerRes.body.indexOf("<main"), viewerRes.body.indexOf("</main>"));
    expect(viewerMain).not.toContain('method="post"');
  });

  it("enforces single-track Settings CSS, 8px find grid and 560px max width", () => {
    expect(FIRST_CSS).toContain("main .settings{display:grid;grid-template-columns:minmax(0,1fr)");
    expect(FIRST_CSS).toContain(
      "main form.settings-find{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:var(--s-2)",
    );
    expect(FIRST_CSS).toContain("max-width:560px");
    expect(FIRST_CSS).toContain("main .settings-toolbar{position:sticky;");
    expect(FIRST_CSS).toContain("main .settings-toolbar:has(details.settings-jump[open]){position:static}");
    expect(FIRST_CSS).toContain(
      "scroll-margin-top:calc(var(--sticky-header) + var(--banner-h,0px) + var(--s-12) + var(--s-8))",
    );
  });
});

describe("Operations routes, role matrix and page-specific contracts", () => {
  const ROUTES: readonly [string, number, number][] = [
    ["/install", 200, 200],
    ["/install/reference/health", 200, 200],
    ["/posture", 200, 200],
    ["/findings", 200, 200],
    ["/runs", 200, 200],
    ["/rules", 200, 200],
    ["/agents", 200, 200],
    ["/passkeys", 200, 403],
    ["/settings", 200, 200],
  ];

  it.each(ROUTES)(
    "serves %s with status %i for approver and %i for viewer",
    async (path, approverStatus, viewerStatus) => {
      const h = await settingsHarness(signedLedger());
      const a = await h.get(ALICE, path);
      const v = await h.get(VIEWER, path);
      expect(a.status).toBe(approverStatus);
      expect(v.status).toBe(viewerStatus);
    },
  );

  it("never emits /risks on Risks (/posture) and keeps Findings controls, Runs 3-reading grid and Passkeys table class", async () => {
    const srv = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const posture = await srv.serve({ method: "GET", url: "/posture", body: "", headers: {} });
    expect(posture.status).toBe(200);
    expect(posture.body).not.toContain('href="/risks"');

    const findings = await srv.serve({ method: "GET", url: "/findings", body: "", headers: {} });
    expect(findings.status).toBe(200);
    expect(findings.body).toContain("data-findings-controls");
    expect(findings.body).toContain("data-findings-chips");
    expect(findings.body).toContain('class="filterbar findings-filter"');
    expect(INSTALL_CSS).toContain(
      "main .flush:has(form.findings-filter):not(:has(.filterbar:not(form.findings-filter))){--stick:calc(var(--sticky-header) + var(--banner-h,0px))}",
    );
    expect(INSTALL_CSS).toContain("main .flush form.findings-filter{position:static;top:auto;");

    const runs = await srv.serve({ method: "GET", url: "/runs", body: "", headers: {} });
    expect(runs.status).toBe(200);
    expect(runs.body).toContain("data-runs-summary");
    expect(INSTALL_CSS).toContain(
      "main .runs-summary[data-runs-summary]{display:grid;grid-template-columns:repeat(3,minmax(0,1fr))",
    );
    expect(INSTALL_CSS).toContain(
      "@media (max-width:720px){main .runs-summary[data-runs-summary]{grid-template-columns:minmax(0,1fr)",
    );

    const passkeys = await srv.serve({ method: "GET", url: "/passkeys", body: "", headers: {} });
    expect(passkeys.status).toBe(200);
    expect(passkeys.body).toContain('class="passkeys-table"');
    expect(INSTALL_CSS).toContain("main table.passkeys-table .this-device:not(:empty)");
    expect(INSTALL_CSS).toContain(
      "main table.passkeys-table tr.registering td{background:var(--bg-2);color:var(--fg-1)}",
    );
  });

  it("places Agents cadence and limits above job runs and role/work tables below", async () => {
    const s = await baseSnapshot();
    s.agents_view = sampleAgentsView();
    const html = agentsDetailHtml(s);
    const cadenceIdx = html.indexOf('class="agent-cadence"');
    const limitsIdx = html.indexOf('class="agent-ceilings');
    const runsIdx = html.indexOf('class="agent-runs"');
    const rolesIdx = html.indexOf('class="agent-roles');
    expect(cadenceIdx).toBeGreaterThan(-1);
    expect(limitsIdx).toBeGreaterThan(cadenceIdx);
    expect(runsIdx).toBeGreaterThan(limitsIdx);
    expect(rolesIdx).toBeGreaterThan(runsIdx);
  });
});
