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
import { liveHead, stateSection } from "./pages/now.js";
import { verdictBanner } from "./pages/verdict-banner.js";
import { STATUS_WORDS } from "./words/status.js";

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
    expect(v.label).not.toBe("Working");
    expect(v.liveDetectionDegraded).toBe(true);
    expect(v.gaps[0]?.key).toBe("not_watching");
    const banner = verdictBanner(v, { compact: true });
    expect(banner).not.toContain(">Working<");
    expect(banner).toContain("Not watching");
  });

  it("M2: liveHead downgrades Health OK when the snapshot is not watching", () => {
    const snap = {
      now: { state: "not_watching", last_event_at: "2026-12-03T12:00:00Z", last_full_read_at: "2026-12-03T12:00:00Z" },
    } as never;
    const head = liveHead(snap, NOW_MS, false, undefined, null, undefined, STATUS_WORDS.ok);
    expect(head).not.toContain("Health OK");
    expect(head).toContain(`Health ${STATUS_WORDS.unknown}`);
  });

  it("L8: verdict banner does not repeat Action needed after the badge", () => {
    const v = verdictOf({
      nowMs: NOW_MS,
      firstScanDone: true,
      installWindow: { kind: "open" },
      lane: { state: "ok" },
      forwarding: { receiving: 1, total: 1 },
      defend: { state: "protecting" },
    });
    const html = verdictBanner(v, { compact: true });
    expect(html).not.toContain("Action needed —");
    expect(html).not.toContain("<b>Action needed");
    expect(html).not.toContain("Warden needs attention");
  });

  it("L5: quiet Home separates scan facts into three labelled cells", async () => {
    const sc = new DemoScenario("quiet", { wall: () => Date.parse("2026-09-12T10:00:20Z") });
    const snap = await sc.snapshot();
    const html = stateSection(snap, Date.parse(snap.at));
    expect(html).toContain("watch-scope-cells");
    expect(html).toContain(">Full scan<");
    expect(html).toContain(">Last change check<");
    expect(html).toContain(">Scope and missing reads<");
    expect(html.match(/class="watch-scope-cell"/g)).toHaveLength(3);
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

  it("M1 (stale Home): aging snapshot.at and last_full_read_at by four days, with stored state watching, downgrades header and verdict", async () => {
    const sc = new DemoScenario("quiet", { wall: () => Date.parse("2026-09-12T10:00:20Z") });
    const snap = await sc.snapshot();
    const aged = {
      ...snap,
      at: new Date(Date.parse(snap.at) - 4 * 86_400_000).toISOString(),
      now: {
        ...snap.now,
        state: "watching" as const,
        last_full_read_at: new Date(Date.parse(snap.now.last_full_read_at ?? snap.at) - 4 * 86_400_000).toISOString(),
      },
    };
    expect(aged.now.state).toBe("watching");
    const head = liveHead(aged as never, Date.parse(snap.at), false, undefined, null, undefined, STATUS_WORDS.ok);
    expect(head).not.toContain("Health OK");
    expect(head).toContain(`Health ${STATUS_WORDS.unknown}`);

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
    expect(res.body).toContain("Not watching");
    expect(res.body).toContain('data-verdict="action_needed"');
    expect(res.body).not.toContain('data-verdict="working"');
    expect(res.body).not.toContain("Health OK");
    expect(res.body).toContain(`Health ${STATUS_WORDS.unknown}`);
  });

  it("M3: quiet cells say the change-check time is not recorded when the comparison is unavailable", async () => {
    const sc = new DemoScenario("quiet", { wall: () => Date.parse("2026-09-12T10:00:20Z") });
    const snap = await sc.snapshot();
    const html = stateSection(snap, Date.parse(snap.at));
    expect(html).toContain("watch-scope-cell");
    // stateSection passes the board's finish as fullScanAt; with no board it is null, so no categorical absence is claimed.
    const { quietScopeCells } = await import("./pages/quiet-scope.js");
    const missing = quietScopeCells(snap, Date.parse(snap.at), null, null);
    expect(missing).toContain("Change check time not recorded");
    expect(missing).not.toContain("No change check since the full scan");
    const missingRead = quietScopeCells(
      { ...snap, now: { ...snap.now, last_full_read_at: null as never } },
      Date.parse(snap.at),
      snap.at,
      null,
    );
    expect(missingRead).toContain("Change check time not recorded");
  });

  it("L3: liveHead does not throw when snapshot.now is missing", () => {
    expect(() => liveHead({} as never, NOW_MS)).not.toThrow();
    const head = liveHead({} as never, NOW_MS, false, undefined, null, undefined, STATUS_WORDS.ok);
    expect(head).toContain("Last AWS event");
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
