import { describe, expect, it } from "vitest";
import { healthVerdict } from "../obs/__fixtures__/telemetry.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "./__fixtures__/signing.js";
import { CASE_JS } from "./client-case.js";
import { HANDOFF_JS } from "./client-plan.js";
import { CONSOLE_CSS } from "./css.js";
import { INSTALL_CSS } from "./css-install.js";
import { verdictOf } from "./model/verdict.js";
import { shellVerdictStrip } from "./pages/verdict-banner.js";

const NOW_MS = Date.parse("2026-12-07T12:00:00Z");

describe("console UI polish regressions", () => {
  it("M2: notWatching downgrades the verdict and never says Working", () => {
    const v = verdictOf({
      nowMs: NOW_MS,
      firstScanDone: true,
      installWindow: { kind: "closed" },
      lane: { state: "ok", lastCycleAt: "2026-12-07T11:58:00Z" },
      forwarding: { receiving: 16, total: 16 },
      defend: { state: "protecting" },
      notWatching: true,
    });
    expect(v.kind).toBe("action_needed");
    expect(v.state).toBe("not-watching");
    const box = shellVerdictStrip(v);
    expect(box).toContain('data-warden-alert="not-watching"');
    expect(box).toContain('data-verdict-label="Warden: not watching"');
    expect(box).not.toMatch(/Warden is working/);
  });

  it("draws no box while nothing is red, and never the words Action needed", () => {
    const facts = {
      nowMs: NOW_MS,
      firstScanDone: true,
      lane: { state: "ok", lastCycleAt: "2026-12-07T11:58:00Z" },
      forwarding: { receiving: 1, total: 1 },
    } as const;
    const calm = shellVerdictStrip(verdictOf({ ...facts, installWindow: { kind: "open" } }));
    // The box is there for the page's script to fill, hidden and without a word.
    expect(calm).toMatch(
      /^<span hidden [^>]*><\/span><div class="warden-alert" role="status" data-warden-alert="" hidden><\/div>$/,
    );
    const red = shellVerdictStrip(verdictOf({ ...facts, alerts: "nobody" }));
    expect(red).toContain("data-warden-alert");
    expect(red).not.toMatch(/Action needed|needs attention/i);
  });

  it("M1: case swap preserves equivalent details, focus and announces at the reading position", () => {
    expect(CASE_JS).toContain("detailKey");
    expect(CASE_JS).toContain("summary:");
    expect(CASE_JS).toContain("focusKeyOf");
    expect(CASE_JS).toContain("findFocus");
    expect(CASE_JS).toContain("preventScroll");
    expect(CASE_JS).toContain("announce(adopted, restored)");
    expect(CASE_JS).toContain("summaryKey");
    expect(CASE_JS).toContain("s.textContent.trim() === summaryKey) d.open = true;");
  });

  it("H1 client: hand-off polling withdraws sign and links to the current plan", () => {
    expect(HANDOFF_JS).toContain("data-plan-field");
    expect(HANDOFF_JS).toContain("data-superseded-link");
    expect(HANDOFF_JS).toContain("/defend/plans/");
    expect(HANDOFF_JS).toContain("removeChild(stale)");
    expect(CONSOLE_CSS).toContain("[hidden]{display:none!important}");
  });

  it("a live record from before the last scan is not the present, whatever state it stored", async () => {
    const h = await consoleHarness();
    h.clock.now = new Date(NOW.getTime() + 20_000);
    const quietSnap = await new DemoScenario("quiet", { wall: () => h.clock.now.getTime() }).snapshot();
    const agedRoute = {
      ...quietSnap,
      at: new Date(Date.parse(quietSnap.at) - 4 * 86_400_000).toISOString(),
      now: {
        ...quietSnap.now,
        state: "watching" as const,
        last_full_read_at: new Date(
          Date.parse(quietSnap.now.last_full_read_at ?? quietSnap.at) - 4 * 86_400_000,
        ).toISOString(),
      },
    };
    h.deps.live = { version: async () => agedRoute.version, snapshot: async () => agedRoute };
    h.deps.store.dashboard = async () => ({ ...dashboardInput(), findings: [] });
    h.deps.health = async () => ({
      full: healthVerdict("full"),
      integrity: healthVerdict("integrity"),
      reads: { ok: 100, wanted: 100, unwatched: 0 },
      defend_on: false,
    });
    const res = await h.get(ALICE, "/");
    expect(res.status).toBe(200);
    expect(res.body).toContain('data-warden-state="unknown"');
    expect(res.body).toMatch(/data-rail-checks[^>]*>Warden: state unknown<\/a>/);
    expect(res.body).not.toMatch(/Warden is working|No problems found/);
  });

  it("L1-L4, M4, L7: CSS holds the spacing, header, rail, licence and Risks fixes", () => {
    expect(CONSOLE_CSS).toContain("gap:var(--s-1) .35em");
    expect(CONSOLE_CSS).toContain(".livehead time,.livehead b{margin-inline-start:.35em}");
    expect(CONSOLE_CSS).toContain(".license-pill{display:inline-flex;align-items:center;min-height:24px}");
    expect(CONSOLE_CSS).toContain(".rail-dock .sidebar-foot{grid-column:3/-1;grid-row:1}");
    expect(CONSOLE_CSS).toContain("scroll-padding-block:var(--s-2)");
    expect(CONSOLE_CSS).toContain(".rail-context a,.rail-dock .nav a,.sidebar .nav a{scroll-margin-block:var(--s-2)}");
    expect(CONSOLE_CSS).toContain("@media (min-width:861px){.pagehead{flex-wrap:nowrap}");
    expect(CONSOLE_CSS).toContain("main .feed-item{grid-template-columns:8ch minmax(0,1fr)}");
    expect(INSTALL_CSS).toContain(
      "main .posture-stories .story{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))",
    );
    expect(INSTALL_CSS).toContain(".posture-stories .story>.story-top");
  });
});
