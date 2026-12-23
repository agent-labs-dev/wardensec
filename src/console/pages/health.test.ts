import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { cycleId, isoSeconds, ReceiptTally, receiptKey, serialiseReceipt } from "../../lane/receipt.js";
import { NO_MODEL_GRANTED_WORDS } from "../../model/agents-result.js";
import { EventFamily } from "../../model/event.js";
import { CollectorId } from "../../model/receipt.js";
import { alertDelivery } from "../../notify/alert-delivery.js";
import { account, baseDraft, healthVerdict, iso, T0, ulid, witnessView } from "../../obs/__fixtures__/telemetry.js";
import { ALARM_TOKENS, SCRAPER_IDS } from "../../obs/labels.js";
import { alarmNameOf } from "../../obs/plane.js";
import { buildTelemetry, type HealthVerdict, type RunTelemetry, type RunTelemetryDraft } from "../../obs/telemetry.js";
import { ago, checkSentence, headlineText, OUTSIDE_CONSOLE } from "../../obs/words.js";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { escHtml } from "../../render/escape.js";
import { selfCodeSpec } from "../../rules/selfcodes/index.js";
import { agentLineOf } from "../../run/live-snapshot.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../../state/__fixtures__/fakes.js";
import { StateStore } from "../../state/s3.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { healthPill } from "../html.js";
import { currentPagerRead, deliveryEvidenceHtml, pagerEvidence } from "../model/alert-delivery.js";
import { say } from "../model/cases.js";
import { consoleReaders } from "../readers.js";
import type { ConsoleHealthRead, EstateChange, HealthDetailRead } from "../types.js";
import { ALERTS_WORDS } from "../words/alerts.js";
import { ALARM_ABSENT_WORDS } from "../words/install.js";
import { dumpViolations } from "../words/plain.js";
import {
  ALARMS_NOT_MADE,
  agentHealthLine,
  alarmsBlock,
  consoleHeadline,
  estateBlock,
  HEALTH_DETAIL_RUNS,
  HEALTH_NONE,
  HEALTH_TILES,
  healthBody,
  healthChrome,
  installNeedRows,
  integrityBlock,
  intelBlock,
  lowerBlocks,
  namedCheckSentence,
  needsPerson,
  type ObsSelf,
  percentile,
  pillState,
  readsBlock,
  selfBlock,
  selfCodeTitles,
  selfCodeWords,
  sinceLine,
  sloBlock,
  tileRow,
  timingBlock,
  unrecordedBlock,
  validDetail,
  validHealth,
  verdictBand,
  verdictLine,
} from "./health.js";
import { boardFailureRows } from "./health-summary.js";

// /health blocks 1 to 4, the pill in the rail foot beside the watch line, one tile row of observability's six
// plus one per contract, and the two Overview lines. The verdict excludes posture, so nothing on this page
// recomputes or adjusts the verdict it was handed.

type Full = Extract<HealthVerdict, { scope: "full" }>;
type Check = Full["checks"][number];

function full(over: Partial<Full> = {}, rows: Partial<Record<Check["id"], Partial<Check>>> = {}): Full {
  const base = healthVerdict("full");
  return {
    ...base,
    ...over,
    checks: base.checks.map((c) => ({ ...c, since: null, ...(rows[c.id] ?? {}) })),
  };
}

function read(over: Partial<ConsoleHealthRead> = {}): ConsoleHealthRead {
  return {
    full: full(),
    integrity: healthVerdict("integrity"),
    reads: { ok: 900, wanted: 900, unwatched: 0 },
    defend_on: false,
    ...over,
  };
}

const ATTENTION: Full = full(
  { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 2, check: "license" } },
  {
    license: { status: "attention", since: iso(T0 - 3_600_000) },
    "export.lag": { status: "attention", since: iso(T0 - 60_000) },
    "model.canary": { status: "unknown", since: null },
    "cadence.log": { status: "fail", since: iso(T0 - 7_200_000) },
  },
);

describe("the pill", () => {
  it("is the verdict in one word, and only the verdict: OK, Look, Failing, Cannot tell", () => {
    expect(pillState(read())).toBe("OK");
    expect(pillState(read({ full: full({ verdict: "attention" }) }))).toBe("Look");
    // A failing check is named as failing, never as the watch stopping: only Now's own verdict says Not watching.
    expect(pillState(read({ full: full({ verdict: "failing" }) }))).toBe("Failing");
    expect(pillState(read({ full: full({ verdict: "unknown" }) }))).toBe("Cannot tell");
  });

  it("says Unknown when health was not read, and when what was read is not a verdict", () => {
    expect(pillState(null)).toBe("Cannot tell");
    expect(pillState(read({ full: { ...full(), verdict: "fine" } as unknown as Full }))).toBe("Cannot tell");
    expect(pillState(read({ full: { ...full(), scope: "integrity" } as unknown as Full }))).toBe("Cannot tell");
    expect(pillState(read({ integrity: full() as unknown as ConsoleHealthRead["integrity"] }))).toBe("Cannot tell");
  });

  // Health is Install's first section, so the pill links there.
  it("links to Install's Health and puts the headline beside it in the rail", () => {
    expect(healthPill("OK")).toContain('href="/install#health"');
    const chrome = healthChrome(read());
    expect(chrome.healthPill).toBe(healthPill("OK"));
    // Healthy, the rail's line is numbers: the scan's age and the reads that finished.
    const slots = full().slots;
    const rail = (elapsed: number) =>
      `Watching your accounts · Warden's install checks pass · full scan ${ago((slots.full_ago_s ?? 0) + elapsed)}`;
    expect(full().headline).toBe("healthy");
    expect(chrome.healthHeadline).toBe(rail(0));
    expect(chrome.healthHeadline).not.toContain("Change check");
    expect(healthChrome(null)).toEqual({
      healthPill: healthPill("Cannot tell"),
      healthHeadline: "Health not read. No usable verdict returned. Reload Health.",
    });
    // Given the page's now, the rail's ages are counted to it, not to when the verdict was computed.
    const asOf = Date.parse(full().as_of);
    expect(healthChrome(read(), asOf + 300_000).healthHeadline).toBe(rail(300));
    expect(healthChrome(read(), asOf).healthHeadline).toBe(rail(0));
    // Its ages carry the instant they count from, so the page's clock keeps them current; the rest is escaped text.
    const html = healthChrome(read(), asOf + 300_000).healthHeadlineHtml ?? "";
    const marks = [...html.matchAll(/<span data-ago="([^"]+)">([^<]+)<\/span>/g)];
    expect(marks.length).toBeGreaterThan(0);
    for (const [, at] of marks) expect(Number.isFinite(Date.parse(at ?? ""))).toBe(true);
    expect(html.replace(/<[^>]+>/g, "")).toBe(escHtml(rail(300)));
    expect(healthChrome(read()).healthHeadlineHtml).toBeUndefined();
  });

  it("gives the rail's one line its scan age, ageing with the page, and nothing when the scan time is not known", () => {
    const asOf = Date.parse(full().as_of);
    const fullAgo = full().slots.full_ago_s ?? 0;
    const line = healthChrome(read(), asOf + 300_000).healthScanHtml ?? "";
    const at = new Date(asOf + 300_000 - (fullAgo + 300) * 1000).toISOString();
    expect(line).toBe(`· full scan <span data-ago="${at}" data-coarse>${ago(fullAgo + 300)}</span>`);
    expect(healthChrome(read()).healthScanHtml).toBe(`· full scan ${ago(fullAgo)}`);
    const unknownAge = full({ slots: { ...full().slots, full_ago_s: undefined } });
    expect(healthChrome(read({ full: unknownAge }), asOf).healthScanHtml).toBeUndefined();
    expect(healthChrome(null).healthScanHtml).toBeUndefined();
  });
});

describe("block 1: the verdict band", () => {
  it("shows the headline, the driver and the time computed in UTC, and keeps what alerts carry out of the verdict", () => {
    const band = verdictBand(read({ full: ATTENTION }));
    expect(band).toContain(escHtml(consoleHeadline(read({ full: ATTENTION }))));
    expect(consoleHeadline(read({ full: ATTENTION }))).toBe(
      `Watching, with 1 failing; 2 to look at; 1 check Warden cannot judge. First: ${checkSentence("license", "attention")}`,
    );
    expect(band).toContain("Driven by the scanner&#39;s own record");
    expect(band).toContain(`<time datetime="${iso(T0)}">1 Oct 2026, 03:00 UTC</time>`);
    // The verdict region carries the verdict and its metadata only; the privacy explanation is not part of it.
    expect(band).not.toContain("outside the console");
    expect(verdictBand(null)).not.toContain("outside the console");
    expect(band).not.toMatch(/\d\dZ</);
  });

  it("links the compact verdict to the checks it counts", () => {
    const line = verdictLine(read({ full: ATTENTION }));
    expect(line).not.toContain("First:");
    expect(line).toContain("<summary>Health readback</summary>");
    expect(line).toContain("Driven by the scanner&#39;s own record. Computed");
    expect(line).not.toContain(OUTSIDE_CONSOLE);
    expect(line).not.toMatch(/<h[1-6]/);
    expect(line).toContain("First check");
    expect(line.match(/<p /g)).toHaveLength(3);
    // The counts link to the list they count.
    expect(line).toContain('<a href="#needs">1 failing; 2 to look at; 1 check Warden cannot judge</a>');
    const unread = verdictLine(null);
    expect(unread).toContain("verdict-unknown");
    expect(unread).not.toContain(OUTSIDE_CONSOLE);
  });

  it("names the failing time without repeating privacy guidance", () => {
    const line = verdictLine(
      read({
        full: full(
          {
            ...ATTENTION,
            verdict: "failing",
            headline: "failing",
            slots: { ...ATTENTION.slots, since: iso(T0 - 60_000) },
          },
          {
            "cadence.log": { status: "fail" },
          },
        ),
      }),
    );
    const headline = line.match(/class="verdict-headline">(.*?)<\/p>/)?.[1] ?? "";
    expect(headline.match(/ since /g)).toHaveLength(1);
    expect(headline).toContain("02:59 UTC");
    expect(headline.replace(/<[^>]+>/g, "").split(/\s+/).length).toBeLessThanOrEqual(20);
    expect(line).not.toContain("nothing about your accounts leaves the console");
  });

  it("keeps thirteen actionable Health checks to status, a short observation and one link each", () => {
    const checks: Check["id"][] = [
      "cadence.full",
      "cadence.log",
      "cadence.orders",
      "run.state",
      "run.died",
      "coverage.places",
      "coverage.families",
      "chain.run",
      "chain.authority",
      "assurance.drift",
      "delivery.notify",
      "alarms.pager",
      "license",
    ];
    const verdict = full(ATTENTION, Object.fromEntries(checks.map((id) => [id, { status: "fail" }])));
    const html = needsPerson(read({ full: verdict, defend_on: true }));
    const rows = [...html.matchAll(/<li class="need need-fail"[^>]*>(.*?)<\/li>/g)];
    expect(rows).toHaveLength(checks.length);
    for (const [, row] of rows) {
      expect(row).toMatch(/^<span class="need-status">Failing<\/span> /);
      const text = row?.match(/class="need-text">([^<]+)</)?.[1];
      expect(text?.split(/\s+/).length, text).toBeLessThanOrEqual(20);
      expect(row?.match(/<a [^>]*href=/g)).toHaveLength(1);
    }
  });

  it("links a Pager alarm to the evidence page that owns the alarm table", () => {
    const alarm = read({ full: full(ATTENTION, { "alarms.pager": { status: "attention" } }) });
    const html = needsPerson(alarm);
    expect(html).toMatch(/data-check="alarms.pager"[^>]*>[\s\S]*?href="\/install\/reference\/health#alarms"/);
  });

  it("uses one Health evaluation timestamp and keeps the full-scan receipt time", () => {
    const evaluated = read();
    const tiles = tileRow(
      evaluated,
      null,
      { made: 382, tried: 407, finished: iso(T0 - 60_000) },
      false,
      null,
      null,
      T0,
    );
    expect(tiles.match(/Health evaluation/g)).toHaveLength(1);
    expect(tiles.indexOf("Health evaluation")).toBeLessThan(tiles.indexOf('class="tile-row"'));
    expect(tiles).toContain("Full scan record");
    expect(tiles).toContain(iso(T0 - 60_000));
  });

  it("a failed current board rules out the all-clear even with no other coverage limit", () => {
    const band = verdictLine(read(), [], null, [], [], false, null, T0, boardFailureRows());
    expect(band).toContain('<a href="#needs">1 failing</a>');
    expect(band).toContain("verdict-band verdict-failing");
    expect(band).not.toContain("No problems in the recorded health checks");
  });

  it("names every recorded limit instead of giving a broad all-clear", () => {
    const calm = verdictLine(read(), []);
    expect(calm).toContain("No problems in the recorded health checks.");
    const blind = verdictLine(read(), [say`Object reads on 2 of 3 sensitive buckets.`, say`One cluster's audit log.`]);
    expect(blind).not.toContain("No problems in the recorded health checks");
    expect(blind).toContain(
      '<a href="/#state">2 limits on what Warden sees</a>: object reads on 2 of 3 sensitive buckets; one cluster&#39;s audit log.',
    );
    expect(verdictBand(read(), [say`One cluster's audit log.`])).toContain(">1 limit on what Warden sees</a>");
  });

  it("keeps the scan time and an unread source visible during an attack", () => {
    const line = verdictLine(read(), [say`Object reads on 2 of 3 sensitive buckets.`], null, [], [], true);
    const firstScreen = line.split("<details")[0];
    expect(firstScreen).toContain("Full scan");
    expect(firstScreen).toContain("Warden cannot see: object reads on 2 of 3 sensitive buckets.");
    expect(firstScreen).not.toContain("Watching");
  });

  it("withholds the recorded health summary when checks are unresolved", () => {
    const unknown = read({
      full: {
        ...read().full,
        checks: read().full.checks.map((c) => (c.id === "coverage.reads" ? { ...c, status: "unknown" as const } : c)),
      },
    });
    expect(verdictLine(unknown, [])).not.toContain("No problems in the recorded health checks");
    const noted = [
      { fid: "f1", text: "Some groups of cluster objects could not be read", severity: "low", code: null },
    ] as const;
    expect(verdictLine(read(), [], null, [], noted)).not.toContain("No problems in the recorded health checks");
    // Inverted: nothing below it, and the sentence stands.
    expect(verdictLine(read(), [], null, [], [])).toContain("No problems in the recorded health checks.");
  });

  it("draws unknown like failing, never like healthy", () => {
    const band = verdictBand(null);
    expect(band).toContain("verdict-unknown");
    expect(band).toContain("Warden cannot tell whether it is watching");
    expect(band).not.toContain("verdict-healthy");
  });
});

describe("block 2: the tile row", () => {
  it("is observability's six, then one per contract, each a link; Defend only when it is on", () => {
    expect(HEALTH_TILES.map((t) => t.label)).toEqual([
      "Full run",
      "Change check",
      "Reads",
      "Run and signed-record chains",
      "License",
      "Delivery",
      "Approvals and settings",
      "Intelligence",
      "Release integrity",
      "Self checks",
      "Watchdog",
      "Defend",
    ]);
    const off = tileRow(read());
    expect(off.match(/<a [^>]*class="tile /g)?.length).toBe(11);
    expect(off).not.toContain(">Defend<");
    const on = tileRow(read({ defend_on: true }));
    expect(on.match(/<a [^>]*class="tile /g)?.length).toBe(12);
    expect(on).toContain(">Defend<");
  });

  it("shows each tile as its worst check, unknown drawn worse than attention", () => {
    const row = tileRow(read({ full: ATTENTION }));
    expect(row).toMatch(/tile-fail"[^>]*><span class="tile-name">Change check<\/span><span class="tile-state">Failing/);
    expect(row).toMatch(/tile-unknown"[^>]*><span class="tile-name">Intelligence<\/span>/);
    expect(row).toMatch(/tile-look"[^>]*><span class="tile-name">License<\/span>/);
    expect(row).toMatch(/tile-ok"[^>]*><span class="tile-name">Full run<\/span><span class="tile-state">OK/);
  });

  it("hatches a tile with nothing to show as no data, never a zero", () => {
    // A verdict without the release's check: its tile has nothing to be the worst of.
    const f = full();
    const row = tileRow(
      read({ reads: null, full: { ...f, checks: f.checks.filter((c) => c.id !== "self.critical") } }),
    );
    const release = row.slice(row.indexOf(">Release integrity<") - 80, row.indexOf(">Watchdog<"));
    expect(release).toContain("tile-nodata");
    expect(release).toContain('fill="url(#hatch-nodata)"');
    expect(release).toContain("no data");
    expect(release).not.toMatch(/>0</);
  });

  it("reads the Release tile from the release's own check, so a healthy release says OK, never no data", () => {
    const row = tileRow(read());
    expect(row).toMatch(/tile-ok"[^>]*><span class="tile-name">Release integrity<\/span><span class="tile-state">OK/);
  });

  // a fresh install's two false critical codes (edge binding, Defend residue) read "Release Failing".
  it("fails the Release tile only for the release's own codes, and says Cannot tell when the open codes are unread", () => {
    const f = full();
    const critical: Full = {
      ...f,
      checks: f.checks.map((c) => (c.id === "self.critical" ? { ...c, status: "fail" } : c)),
    };
    const tile = (row: string) =>
      /<a class="(tile [^"]*)"[^>]*><span class="tile-name">Release integrity</.exec(row)?.[1] ?? "";
    const others = [
      { code: "CONSOLE_EDGE_BINDING", band: "critical" },
      { code: "DEFEND_RESIDUE", band: "critical" },
    ] as const;
    expect(tile(tileRow(read({ full: critical, self_codes: [...others] })))).toContain("tile-ok");
    const own = [...others, { code: "IMAGE_UNVERIFIED", band: "high" }] as const;
    expect(tile(tileRow(read({ full: critical, self_codes: [...own] })))).toContain("tile-look");
    const drift = [{ code: "RELEASE_NOT_ADOPTED", band: "critical" }] as const;
    expect(tile(tileRow(read({ full: critical, self_codes: [...drift] })))).toContain("tile-fail");
    expect(tile(tileRow(read({ full: critical })))).toContain("tile-unknown");
    // The rest of self.critical has its own tile, so the row never reads all OK under a critical header.
    const self = (row: string) =>
      /<a class="(tile [^"]*)"[^>]*><span class="tile-name">Self checks</.exec(row)?.[1] ?? "";
    expect(self(tileRow(read({ full: critical, self_codes: [...others] })))).toContain("tile-fail");
    expect(self(tileRow(read({ full: critical, self_codes: [...drift] })))).toContain("tile-ok");
  });

  it("says Cannot tell on the Defend tile with the reason when a Defend read was refused, never OK", () => {
    const f = full();
    const unread: Full = {
      ...f,
      checks: f.checks.map((c) =>
        c.id === "chain.defend" || c.id === "defend.sweep" ? { ...c, status: "unknown" } : c,
      ),
    };
    const tile = (row: string) => row.slice(row.lastIndexOf('<a class="tile', row.indexOf(">Defend<")));
    const refused = tile(
      tileRow(read({ full: unread, defend_on: true, defend_unread: { read: "ledger", reason: "AccessDenied" } })),
    );
    expect(refused).toMatch(
      /tile-unknown"[^>]*><span class="tile-name">Defend<\/span><span class="tile-state">Cannot tell/,
    );
    expect(refused).toContain("The undo ledger could not be read: access refused.");
    const ok = tile(tileRow(read({ defend_on: true })));
    expect(ok).toContain("tile-ok");
    expect(ok).not.toContain("could not be read");
    // A reason that is not a closed word is not drawn at all: the read is refused whole.
    expect(
      validHealth(read({ defend_on: true, defend_unread: { read: "lane", reason: "AccessDenied" } as never })),
    ).toBeNull();
  });

  it("draws Intelligence as no current list while the advisory fetch brings none, whatever the verdict says of it", () => {
    const intel = (row: string) => /Intelligence<\/span><span class="tile-state">([^<]*)</.exec(row)?.[1];
    expect(intel(tileRow(read(), null, null, true))).toBe("No current list");
    expect(intel(tileRow(read(), null, null, false))).toBe("OK");
  });

  it("counts Reads from the newest full scan's read model when the board was read, as every page counts it", () => {
    const row = tileRow(read(), null, { made: 398, tried: 400 });
    expect(row).toContain("398 of 400 collector reads made");
    expect(row).not.toContain("900 of 900 collector reads made");
  });

  it("counts only missing attempted reads when another service is unsupported", () => {
    const row = tileRow(read(), null, { made: 414, tried: 416, word: "Partly read", gaps: 3 });
    expect(row).toContain("414 of 416 collector reads made; 2 results missing");
  });

  it("says ok of wanted for Reads, and draws unwatched places in their own hatch", () => {
    const watched = tileRow(read());
    expect(watched).toContain("900 of 900 collector reads made");
    expect(watched).not.toContain("hatch-unwatched");
    const gaps = tileRow(read({ reads: { ok: 870, wanted: 900, unwatched: 3 } }));
    expect(gaps).toContain("870 of 900 collector reads made");
    expect(gaps).toContain('fill="url(#hatch-unwatched)"');
    expect(gaps).toContain("3 places unwatched");
  });

  it("defines both hatches once on the page, as SVG attributes", () => {
    const body = healthBody(read(), null, "24h");
    expect(body.match(/<pattern id="hatch-nodata"/g)?.length).toBe(1);
    expect(body.match(/<pattern id="hatch-unwatched"/g)?.length).toBe(1);
    expect(body).not.toMatch(/style=/);
  });
});

describe("the agents' line", () => {
  const line = (codes: string[]) =>
    agentLineOf({
      agents: { on: true, models: [{ role: "lead", model: "anthropic.claude-opus-4-1-v1:0" }], day_usd: 5 } as never,
      work: { result: { self_codes: codes, spend: { usd: 0 } } } as never,
    });

  it("says agents off when the hub grants no model, in the Agents page's words", () => {
    const body = healthBody(
      read(),
      null,
      "24h",
      null,
      undefined,
      undefined,
      undefined,
      undefined,
      line(["AGENT_NO_MODEL_GRANTED"]),
    );
    expect(body).toContain('id="health-agents"');
    expect(body).toContain(`<a href="/agents">${NO_MODEL_GRANTED_WORDS.head}</a>`);
    expect(body).toContain(escHtml(NO_MODEL_GRANTED_WORDS.why));
  });

  it("says on when they ran, and nothing when no live record is read", () => {
    expect(agentHealthLine(line([]))).toContain(">Agents on</a>.");
    expect(agentHealthLine(null)).toBe("");
    expect(healthBody(read(), null, "24h")).not.toContain('id="health-agents"');
  });
});

describe("block 3: Needs a person", () => {
  it("lists every fail, unknown and attention check, failing first, then cannot tell, then to look at, newest first within each, and nothing that passes", () => {
    const block = needsPerson(read({ full: ATTENTION }));
    const order = ["cadence.log", "model.canary", "export.lag", "license"].map((id) =>
      block.indexOf(`data-check="${id}"`),
    );
    for (const i of order) expect(i).toBeGreaterThan(-1);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(block.match(/data-check=/g)?.length).toBe(4);
    expect(block).not.toContain('data-check="cadence.full"');
  });

  it("explains what the Chains tile measures", () => {
    expect(tileRow(read())).toContain("Whether scan records and signed decisions verify.");
  });

  it("gives each its fixed sentence, since when, and one action in words", () => {
    const block = needsPerson(read({ full: ATTENTION }));
    expect(block).toContain(escHtml(checkSentence("cadence.log", "fail")));
    expect(block).toContain(escHtml(checkSentence("model.canary", "unknown")));
    expect(block).toContain(`<time datetime="${iso(T0 - 60_000)}">`);
    const licStart = block.indexOf('data-check="license"');
    const lic = block.slice(licStart, block.indexOf("</li>", licStart));
    // the row's action is one link in words to a page of this console, never a runbook id or a file in a repository.
    expect([...lic.matchAll(/<a /g)]).toHaveLength(1);
    expect(lic).toContain('<a class="need-act" href="/settings#licence">Add or renew it under Settings, License</a>');
    expect(block).toContain('<a class="need-act" href="/runs">See the change checks on Runs</a>');
    const lag = block.slice(block.indexOf('data-check="export.lag"'));
    expect(lag.slice(0, lag.indexOf("</li>"))).toMatch(
      /<a class="need-act" href="\/runbooks\/R-[0-9]+">Read the guide for [^<]+<\/a>/,
    );
    expect(block).not.toContain(">How to fix it<");
    expect(block).not.toContain("<code");
    expect(lic).not.toContain(".md");
  });

  it("says plainly when nothing needs a person, and when it cannot tell", () => {
    expect(needsPerson(read())).toContain("No health problem needs a person.");
    expect(needsPerson(null)).toContain("Health was not read");
  });

  it("says only health is clear, and points to Needs you for what waits on a person, never a bare all clear", () => {
    const clear = needsPerson(read());
    expect(clear).not.toContain("Nothing needs a person.");
    expect(clear).toContain('<a href="/needs">Needs you</a>');
    // Under listed health problems too; and never when health was not read, where it would read as an all clear.
    expect(needsPerson(read({ full: ATTENTION }))).toContain('<a href="/needs">Needs you</a>');
    expect(needsPerson(null)).not.toContain('href="/needs"');
  });
});

describe("block 4: what changed in the environment", () => {
  const change: EstateChange = {
    opened: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
    resolved: { critical: 0, high: 1, medium: 3, low: 0, info: 0 },
    lost_sight: null,
    reopened: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
    first_privileged_uses: null,
    signed_changes: 3,
  };

  it("links each count to the list it counts", () => {
    const block = estateBlock(change, "24h", false);
    expect(block).toContain('href="/findings?sev=critical&amp;state=new">1</a>');
    expect(block).toContain('href="/findings?sev=medium&amp;state=resolved">3</a>');
    expect(block).toContain('href="/findings?sev=medium&amp;state=reopened">1</a>');
    expect(block).toContain('href="/ledger">3</a>');
  });

  it("hatches what was not measured as no data, never zero, and draws no count it has no reader for", () => {
    const block = estateBlock(change, "24h", false);
    const lost = block.slice(block.indexOf("Lost sight of"), block.indexOf("Reopened"));
    expect(lost).toContain("hatch-nodata");
    expect(lost).not.toMatch(/>0</);
    for (const gone of ["Defend actions", "Decoy touches", "New paths", "Bursts"]) {
      expect(estateBlock(change, "24h", true)).not.toContain(gone);
    }
    expect(estateBlock(null, "24h", false)).toContain("no data");
    // While the first full scan runs, the reason, never a bare hatch.
    expect(estateBlock(null, "24h", false, true)).toContain("The first full scan fills this in when it ends.");
    expect(estateBlock(null, "24h", false, true)).not.toContain("no data");
  });

  it("switches the window from a closed list", () => {
    const block = estateBlock(change, "7d", false);
    expect(block).toContain('aria-current="true">7 days');
    for (const w of ["24h", "7d", "30d", "90d", "365d"])
      expect(block).toContain(`href="/install/reference/health?window=${w}"`);
  });
});

describe("the verdict excludes posture", () => {
  it("renders the verdict it was handed and never adjusts it from the rows", () => {
    // A healthy verdict is shown as healthy whatever a row says: the verdict is healthOf's (where keeps posture out of
    // it), and this page has no input through which a posture could reach the band or the pill.
    const healthy = full({}, { license: { status: "attention" } });
    expect(pillState(read({ full: healthy }))).toBe("OK");
    expect(verdictBand(read({ full: healthy }))).toContain("verdict-healthy");
    const body = healthBody(read({ full: healthy }), null, "24h");
    expect(body).not.toMatch(/posture|assurance/i);
  });
});

describe("the Overview lines", () => {
  it("counts new and resolved findings since the run before, and omits what it cannot count", () => {
    expect(sinceLine({ new: 4, new_critical: 0, new_high: 1, resolved: 2, paths: 1, signed: 3, defend: 0 })).toBe(
      "Since the last full run: 4 new findings (1 high), 2 resolved, 1 new path to a most valuable asset, 3 signed changes, 0 Defend actions.",
    );
    expect(
      sinceLine({ new: 1, new_critical: 0, new_high: 0, resolved: 0, paths: null, signed: null, defend: null }),
    ).toBe("Since the last full run: 1 new finding, 0 resolved.");
    expect(
      sinceLine({ new: 3, new_critical: 1, new_high: 2, resolved: 0, paths: null, signed: null, defend: null }),
    ).toBe("Since the last full run: 3 new findings (1 critical, 2 high), 0 resolved.");
  });
});

// These tests' subject changed: Health is Install's first section (GET /install), and /health redirects there.
describe("Install's Health and the rail, through the server", () => {
  async function get(path: string, r: ConsoleHealthRead | null | undefined, change?: EstateChange | null) {
    const h = await consoleHarness();
    if (r !== undefined) h.deps.health = async () => r;
    if (change !== undefined) h.deps.estateChange = async () => change;
    return await h.get(VIEWER, path);
  }

  it.each(["code", "receipt"])(
    "uses the rendered action rows across every page for a stalled reader (%s)",
    async (source) => {
      const h = await consoleHarness([]);
      const board = await h.deps.store.dashboard();
      const ended = h.clock.now.getTime() - 3600000;
      if (source === "receipt")
        h.deps.laneHealth = () =>
          Promise.resolve({
            now_ms: ended + 3600000,
            latency: [],
            receipts: [
              serialiseReceipt({
                cycle_id: cycleId(ended - 30000, "0000cafe"),
                started: isoSeconds(ended - 30000),
                ended: isoSeconds(ended),
                received: 1,
                persisted: 1,
                deleted: 1,
                rejected: 0,
                oldest_age_s: 2,
                newest_event_time: isoSeconds(ended - 40000),
                per_scope: [],
                hits_by_rule: {},
                cases_seeded: 0,
                plans_requested: 0,
                budget_stops: 0,
              }),
            ],
          });
      const verdict = read({
        full: full(
          {},
          {
            "steps.budget": { status: "attention" },
            ...(source === "code" ? { "self.critical": { status: "attention" as const } } : {}),
          },
        ),
        self_codes: source === "code" ? [{ code: "LANE_STALLED", band: "high" }] : [],
        overruns: [{ step: "collect_aws", duration_ms: 905000, wall_ms: 900000, cut: false }],
      });
      h.deps.health = () => Promise.resolve(verdict);
      h.deps.installAlarms = () => Promise.resolve({ at: iso(T0), alarms: null });
      const plain = (s: string) =>
        s
          .replace(/<[^>]*>/g, " ")
          .replace(/&#39;/g, "'")
          .replace(/\s+/g, " ");
      for (const path of [
        "/install",
        "/install/reference/health",
        "/",
        "/needs",
        "/overview",
        `/runs/${board?.run.run_id}`,
        "/rules",
      ]) {
        const page = await h.get(VIEWER, path);
        expect(page.status, path).toBe(200);
        const main = page.body.split("<main")[1]?.split("</main>")[0] ?? "";
        expect(main, path).toContain('data-verdict-label="Action needed"');
        const rail = page.body.match(/<details class="rail-state">[\s\S]*?<\/details>/)?.[0] ?? "";
        for (const html of [main, rail]) {
          expect(plain(html), path).not.toMatch(/install checks pass|A Health check needs a look/);
          expect(html, path).not.toContain('data-verdict-label="Working"');
          expect(plain(html), path).toContain("Self checks · 3 open · 2 Failing · 1 Cannot tell");
        }
        if (path.startsWith("/install")) {
          const list = main.split('id="needs"')[1]?.split("</section>")[0] ?? "";
          const items = [...list.matchAll(/<li class="need need-(\w+)"[^>]*>.*?<\/li>/g)];
          expect(
            items.map((m) => m[1]),
            path,
          ).toEqual(["fail", "fail", "unknown"]);
          expect(
            items
              .filter((m) => m[1] === "fail")
              .map((m) => plain(m[0]))
              .join(" "),
          ).toMatch(/reader (has )?stall/);
          expect(list).not.toContain("steps.budget");
          expect(main).toContain('data-check="steps.budget"');
          expect(main).toMatch(/tile-name">Self checks<\/span><span class="tile-state">Failing/);
        }
        if (path === "/" || path === "/needs" || path === "/install") {
          if (source === "receipt") expect(main, path).not.toMatch(/Live events: <b>Working/);
          if (source === "receipt" && path !== "/needs")
            expect(main).toMatch(/data-strip="event_lane"[^>]*>Live events: <b>Stalled/);
        }
        if (path === "/" || path === "/needs") {
          expect(main).toContain('data-key="health"');
          expect(plain(main)).not.toMatch(/past its .*budget|905 s/);
        }
      }
    },
  );
  it.each(["stacks", "rollback", "daemonsets", "subscriptions", "deadman"])(
    "shares the observed %s grade with the rail",
    async (kind) => {
      const h = await consoleHarness([]);
      h.deps.health = () => Promise.resolve(kind === "deadman" ? null : read());
      if (kind === "stacks") h.deps.installStackObservation = () => Promise.resolve(null);
      if (kind === "rollback")
        h.deps.installStackObservation = () =>
          Promise.resolve({ at_ms: T0, states: { hub: "UPDATE_ROLLBACK_COMPLETE" } });
      if (kind === "daemonsets") h.deps.installDaemonSets = () => Promise.resolve(null);
      if (kind === "subscriptions")
        h.deps.installTopics = () => Promise.resolve({ at: iso(T0), pager: null, notice: null });
      if (kind === "deadman") {
        h.deps.installAlarms = () =>
          Promise.resolve({
            at: iso(T0),
            alarms: [
              { name: alarmNameOf("deadman_full"), pages: true, condition: null, state: "ALARM", since: iso(T0) },
            ],
          });
        h.deps.store.state.listRuns = () => Promise.reject(new Error("read failed"));
      }
      const page = await h.get(VIEWER, "/install");
      const actions = page.body.split('id="needs"')[1]?.split("</section>")[0] ?? "";
      const grades = [...actions.matchAll(/class="need-status">([^<]+)/g)].map((m) => m[1]);
      const grade = kind === "deadman" ? "Failing" : kind === "rollback" ? "Look" : "Cannot tell";
      expect(grades).toContain(grade);
      const rail = page.body.match(/data-rail-checks[^>]*>([^<]+)/)?.[1];
      expect(rail).toContain(`${grades.length} open`);
      expect(rail).toContain(`${grades.filter((g) => g === grade).length} ${grade}`);
    },
  );
  it("serves the health actions before the checks to a viewer", async () => {
    const res = await get("/install", read({ full: ATTENTION }));
    expect(res.status).toBe(200);
    const at = ["verdict-band", 'id="needs"', "tile-row", 'id="estate"'].map((s) => res.body.indexOf(s));
    for (const i of at) expect(i).toBeGreaterThan(-1);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
  });

  it("ignores a window outside the closed list with the canonical query notice", async () => {
    const bad = await get("/install?window=1y", read());
    expect(bad.status).toBe(200);
    expect(bad.body).toContain('data-query-ignored="true"');
    expect(bad.body).toContain("window=1y");
    expect((await get("/install?window=7d", read())).status).toBe(200);
    expect((await get("/health?window=7d", read())).headers.location).toBe("/install?window=7d#health");
  });

  it("puts the pill and headline in every shell page's rail, and the pill links Health", async () => {
    const res = await get("/settings", read({ full: full({ verdict: "failing" }) }));
    const foot = res.body.slice(res.body.indexOf('class="sidebar-foot"'));
    expect(foot).toContain(healthPill("Failing"));
    // Health left the rail for Install; the rail foot's pill is still its link on every page.
    expect(foot).toContain('href="/install#health"');
    const unread = await get("/settings", undefined);
    expect(unread.body).toContain(healthPill("Cannot tell"));
    expect(unread.body).toContain("Health not read. No usable verdict returned. Reload Health.");
  });

  it("says Unknown when the health read throws", async () => {
    const h = await consoleHarness();
    h.deps.health = () => Promise.reject(new Error("bucket gone"));
    const res = await h.get(VIEWER, "/install");
    expect(res.status).toBe(200);
    expect(res.body).toContain(healthPill("Cannot tell"));
    expect(res.body).toContain("verdict-unknown");
  });

  it("never lets a read carry markup onto the page", async () => {
    const evil = { ...ATTENTION, checks: [{ ...ATTENTION.checks[0], id: "<script>x</script>" }] };
    const res = await get("/install", read({ full: evil as unknown as Full }));
    expect(res.body).not.toContain("<script>x");
    expect(res.body).toContain("verdict-unknown");
  });

  it("adds the health headline and the Overview's own since line to the Overview", async () => {
    // The Overview is its own tab under Risks; Home keeps one sentence.
    const res = await get("/overview", read({ full: ATTENTION }));
    expect(res.status).toBe(200);
    expect(res.body).toMatch(/class="own-checks"><a href="\/install#needs">Self checks · \d+ open · 1 Failing/);
    // What changed since the scan before is the Overview's own count (model/scan-counts.ts), the estate's alone.
    expect(res.body).toMatch(/Since the full scan before: |First full scan: /);
  });
});

// ----: /health blocks 5 to 11 and the observability bill in quantities ----
//
// Every lower block draws from the newest full runs' sealed telemetry, re-validated here, and from observability's own
// quantities. Missing data is "no data", never zero; every word comes from a closed table; nothing a record carries
// becomes markup, a class or a link. The verdict is not an input to any lower block.

const DAY = 86_400_000;

function tele(i: number, over?: (d: RunTelemetryDraft) => void): RunTelemetry {
  const d = baseDraft();
  d.run_id = ulid(100 + i);
  d.started = iso(T0 - i * DAY);
  d.scheduled_for = iso(T0 - i * DAY - 60_000);
  d.sealed_at = iso(T0 - i * DAY + 600_000);
  over?.(d);
  return buildTelemetry(d, { scopeSize: 50 });
}

function step(name: RunTelemetryDraft["steps"][number]["step"], duration_ms: number, wall_ms: number | null) {
  return {
    step: name,
    span_id: "00000000000000a1",
    start_ms: 0,
    duration_ms,
    wall_ms,
    outcome: "ok" as const,
    heap_peak_mb: 300,
    rss_peak_mb: 500,
  };
}

function self(over: Partial<ObsSelf> = {}): ObsSelf {
  return { records: { runs: 30, telemetry: 30, counters: 29 }, ...over };
}

// The row an attribute marks: from the marker to the end of its row.
function rowAt(block: string, marker: string): string {
  const at = block.indexOf(marker);
  expect(at).toBeGreaterThan(-1);
  return block.slice(at, block.indexOf("</tr>", at));
}

const detail = (runs: unknown[], s: unknown = self()): HealthDetailRead => ({ runs, self: s });

describe("the lower blocks read only what validates", () => {
  it("keeps full runs that parse, newest first, at most 30, and counts what it refused", () => {
    const runs: unknown[] = Array.from({ length: 34 }, (_, i) => tele(i)).reverse();
    runs.push(tele(40, (d) => (d.profile = "log")));
    runs.push({ ...tele(41), run_id: "<b>x</b>" });
    runs.push("not a record");
    const d = validDetail(detail(runs));
    expect(d?.runs.length).toBe(HEALTH_DETAIL_RUNS);
    expect(d?.runs[0]?.run_id).toBe(ulid(100));
    expect(d?.refused).toBe(2);
    const body = lowerBlocks(detail(runs), false);
    expect(body).toContain("2 records did not parse and are not drawn.");
    expect(body).not.toContain("<b>x");
  });

  it("draws every block 5 to 11, in order, after the environment block, with no data and never a zero when nothing was read", () => {
    const page = healthBody(read(), null, "24h", null);
    const ids = ["estate", "slo", "timing", "reads", "intel", "integrity", "alarms", "obs-self"].map((id) =>
      page.indexOf(`id="${id}"`),
    );
    for (const i of ids) expect(i).toBeGreaterThan(-1);
    expect([...ids].sort((a, b) => a - b)).toEqual(ids);
    const lower = lowerBlocks(null, false);
    expect(lower.match(/class="nodata"/g)?.length).toBeGreaterThanOrEqual(7);
    expect(lower).not.toMatch(/>0</);
  });

  it("refuses a self read that is not exactly the declared shape, and keeps the runs", () => {
    for (const bad of [
      { ...self(), extra: 1 },
      self({ records: { runs: 30, telemetry: 31, counters: 0 } }),
      self({ records: { runs: 30, telemetry: 30, counters: -1 } }),
      { ...self(), pod: null },
      { ...self(), bill: null },
    ]) {
      const d = validDetail(detail([tele(0)], bad));
      expect(d?.self).toBeNull();
      expect(d?.runs.length).toBe(1);
    }
  });

  it("draws blocks 5 to 11 inside one closed fold under the environment block, with a plain summary", () => {
    // The lane block is drawn when its read is wired, even with nothing read (null), and sits in the same fold.
    const page = healthBody(read(), null, "24h", detail([tele(0), tele(1)]), undefined, null);
    const open = page.indexOf('<details class="card health-detail" id="health-detail">');
    const close = page.indexOf("</details>", page.indexOf('id="obs-self"'));
    expect(open).toBeGreaterThan(page.indexOf('id="estate"'));
    expect(open).toBeGreaterThan(page.indexOf('id="needs"'));
    for (const id of ["slo", "timing", "reads", "intel", "integrity", "alarms", "obs-self", "lane"]) {
      const at = page.indexOf(`id="${id}"`);
      expect(at, id).toBeGreaterThan(open);
      expect(at, id).toBeLessThan(close);
    }
    const summary = /<details class="card health-detail" id="health-detail"><summary>(.*?)<\/summary>/.exec(page)?.[1];
    expect(summary).toContain("Detail behind each part");
    expect(page.slice(open, page.indexOf(">", open))).not.toContain("open");
    // One fold and nothing folded inside it.
    expect(
      dumpViolations(`<main><h1>Install</h1>${page}</main>`).filter((v) => v.kind === "nested_disclosure"),
    ).toEqual([]);
  });

  it("keeps the note on records that did not parse outside the fold, where it is seen", () => {
    const page = healthBody(read(), null, "24h", detail([tele(0), "not a record"]));
    const note = page.indexOf("1 record did not parse");
    expect(note).toBeGreaterThan(-1);
    expect(note).toBeLessThan(page.indexOf('id="health-detail"'));
  });

  it("is not computed from the verdict: a failing verdict leaves the lower blocks unchanged", () => {
    const runs = [tele(0), tele(1)];
    const a = healthBody(read(), null, "24h", detail(runs));
    const b = healthBody(read({ full: full({ verdict: "failing" }) }), null, "24h", detail(runs));
    const lowerOf = (p: string) => p.slice(p.indexOf('id="slo"'));
    expect(lowerOf(a)).toBe(lowerOf(b));
  });
});

describe("Health block 5: service levels, 30 days", () => {
  it("gives each SLO its met days, budget left, bad events, source and a 30-point sparkline", () => {
    const runs = Array.from({ length: 5 }, (_, i) =>
      tele(i, (d) => {
        d.slo = {
          ...d.slo,
          levels: d.slo.levels.map((l) =>
            l.slo === "coverage" && l.window === "30d"
              ? {
                  ...l,
                  met: i !== 2,
                  ratio_permille: i === 3 ? null : 940 + i,
                  budget_left: 2,
                  bad_events: 1,
                  source: "scanner" as const,
                }
              : l,
          ),
        };
      }),
    );
    const block = sloBlock(validDetail(detail(runs)));
    const row = block.slice(block.indexOf('data-slo="coverage"'));
    expect(row).toContain("Met on 4 of 5 days");
    expect(row).toContain("Budget left: 2 bad runs");
    expect(row).toContain("1 bad event");
    expect(row).toContain("Measured by the scanner");
    expect(block).toContain('data-slo="completeness"');
    expect(block).toContain("Measured by the Watchdog");
    const spark = row.slice(row.indexOf("<svg"), row.indexOf("</svg>"));
    expect(spark).toContain('data-points="30"');
    expect(spark).not.toContain("style=");
    // The values behind the lines are one visible table, a day a row and a level a column, that scrolls sideways
    // inside its card on a phone; never hidden from a sighted reader and never a fold inside the page's detail fold.
    expect(block).not.toContain("sr-only");
    expect(block).not.toContain("<details");
    const days = block.slice(block.indexOf('<div class="scroll"><table class="slo-days keep-grid">'));
    expect(days.length).toBeLessThan(block.length);
    const heads = [...days.slice(0, days.indexOf("</thead>")).matchAll(/<th scope="col">(.*?)<\/th>/g)].map(
      (m) => m[1],
    );
    expect(heads[0]).toBe("Day");
    expect(heads).toContain("Reads covered");
    expect(heads).toContain("Complete full runs");
    expect(days.match(/<tr><th scope="row">/g)?.length).toBe(30);
    // Each day's figure sits under its own level: the coverage column carries 94.1% on the day of run 1.
    const col = heads.indexOf("Reads covered");
    const ratios = [...days.matchAll(/<tr><th scope="row">[^<]*<\/th>(.*?)<\/tr>/g)].map((m) =>
      [...(m[1] ?? "").matchAll(/<td>(.*?)<\/td>/g)].map((c) => c[1]),
    );
    expect(ratios.some((cells) => cells[col - 1] === "94.1%")).toBe(true);
  });

  it("says no data when no snapshot was read", () => {
    expect(sloBlock(null)).toContain("no data");
  });

  it("leaves the Watchdog row out while no run carries its level, and draws every other missing level as no data", () => {
    const runs = Array.from({ length: 3 }, (_, i) =>
      tele(i, (d) => {
        d.slo = { ...d.slo, levels: d.slo.levels.filter((l) => l.slo !== "witness" && l.slo !== "delivery") };
      }),
    );
    const block = sloBlock(validDetail(detail(runs)));
    expect(block).not.toContain('data-slo="watchdog"');
    // Not in the rows, and not as a column of the day table either.
    expect(block).not.toContain("Watchdog cycles seen");
    expect(block.slice(block.indexOf('data-slo="delivery"'))).toContain("no data");
  });
});

describe("Health block 6: step timing", () => {
  it("gives step timing, memory peaks, and the current pod request", () => {
    const runs = Array.from({ length: 20 }, (_, i) =>
      tele(i, (d) => {
        d.steps = [step("collect_aws", (i + 1) * 1000, 60_000), step("rules", 500, null)];
        d.memory = { ...d.memory, heap_peak_mb: 400 + i, rss_peak_mb: 700 };
      }),
    );
    expect(percentile([5, 1, 4, 2, 3], 0.5)).toBe(3);
    expect(percentile([5, 1, 4, 2, 3], 0.95)).toBe(5);
    expect(percentile([], 0.5)).toBeNull();
    const read = { ...detail(runs), scannerMemoryRequest: "2Gi" };
    const block = timingBlock(validDetail(read));
    expect(block).toContain("Current scanner pod memory request 2Gi.");
    const row = block.slice(block.indexOf('data-step="collect_aws"'));
    expect(row).toContain("10.0 s");
    expect(row).toContain("19.0 s");
    expect(row).toContain("wall 60.0 s");
    expect(block.slice(block.indexOf('data-step="rules"'))).toContain("no wall");
    expect(block.indexOf('data-step="collect_aws"')).toBeLessThan(block.indexOf('data-step="rules"'));
    expect(block).toContain("Heap peak 419 MB of 1,536 MB");
    expect(block).toContain("RSS peak 700 MB of 2,048 MB");
  });
});

describe("Health block 7: reads", () => {
  it("shows coverage per run, the five worst collectors, refused cells newest first, families and the source", () => {
    const runs = [0, 1].map((i) =>
      tele(i, (d) => {
        d.collect.cells_expected = 100;
        d.collect.status = { ...d.collect.status, OK: 90 - i, DENIED: 4, CAPPED: 3, STARVED: 3 };
        const iam = d.collect.by_collector.iam;
        d.collect.by_collector = {
          ...d.collect.by_collector,
          iam: { ...iam, cells: 10, by_status: { ...iam.by_status, OK: 2, DENIED: 8 } },
        };
        d.collect.by_scope = [
          {
            account: account(i),
            region: "eu-west-1",
            cluster: null,
            status_by_collector: CollectorId.options.map(() => 0),
            expected: 10,
            ok: 2,
            worst: i === 0 ? "DENIED" : "STARVED",
            error_class: null,
          },
          {
            account: account(9),
            region: "us-east-1",
            cluster: null,
            status_by_collector: CollectorId.options.map(() => 0),
            expected: 10,
            ok: 10,
            worst: "OK",
            error_class: null,
          },
        ];
        d.collect.families = [
          { family: EventFamily.parse(EventFamily.options[0]), outcome: "partial", names_not_drained: 2 },
        ];
        d.collect.event_source = "lookup_events";
      }),
    );
    const block = readsBlock(validDetail(detail(runs)));
    expect(block).toContain("90 of 100");
    expect(block).toContain("89 of 100");
    // The per-scan figures behind the line are a visible table that scrolls inside its card, not a screen reader's only.
    expect(block).not.toContain("sr-only");
    const perScan = block.slice(block.indexOf('<div class="scroll"><table class="keep-grid">'));
    expect(perScan.length).toBeLessThan(block.length);
    expect(perScan).toContain("<caption>Reads that came back OK, per full scan</caption>");
    expect(perScan.slice(0, perScan.indexOf("</table>"))).toContain("89 of 100");
    const worst = block.slice(block.indexOf('class="worst-collectors"'));
    expect(worst).toContain('data-collector="iam"');
    expect(worst.match(/data-collector=/g)?.length).toBeLessThanOrEqual(5);
    const refused = block.slice(block.indexOf('class="refused-cells"'));
    expect(refused.indexOf(account(0))).toBeLessThan(refused.indexOf(account(1)));
    expect(refused).not.toContain(account(9));
    expect(block).toContain("Event history lookups");
    expect(block).toContain('href="/coverage"');
  });
});

describe("Health block 8: intelligence", () => {
  it("says the model state in fixed words, spend against the cap, planner calls and p95, discards, canaries", () => {
    const r = tele(0, (d) => {
      d.intel.model_state = "tripped";
      d.intel.day_usd_micros = 1_250_000;
      d.intel.day_cap_micros = 5_000_000;
      // The broker status domain is still empty (the intelligence slices fill it), so no call can be in a valid
      // record yet: the block says there were none rather than a latency.
      d.intel.graph = {
        nodes: 10,
        edges: 9,
        jewels_complete: 3,
        jewels_incomplete: 1,
        paths: { proven: 1, conditional: 0, unknown: 0 },
      };
    });
    const v = validDetail(detail([r]));
    const block = intelBlock(v);
    expect(block).toContain("Tripped: model calls are paused");
    const signed = intelBlock(v, false, false, true);
    expect(signed).toContain("Tripped: model calls are paused");
    expect(signed).toContain("/settings?tab=agents");
    expect(signed).not.toContain("0 planner calls");
    expect(block).toContain("$1.25 of $5.00");
    expect(block).not.toContain("does not record");
    // Spend is told by the day it was counted on, never as "today" by a run.
    expect(block).toContain("Model spend on the day of the full scan of");
    expect(block).not.toContain("Spent today by the run");
    expect(block).toContain("0 planner calls in the newest run, so no latency");
    expect(block).toContain("3 of 4 most valuable assets");
    expect(intelBlock(null)).toContain("no data");
  });
});

describe("Health block 8: spend a run did not record", () => {
  it("says the full scan does not record model spend and points at Agents, never $0.00 of $0.00", () => {
    const block = intelBlock(validDetail(detail([tele(0)])));
    expect(block).not.toContain("$0.00 of $0.00");
    expect(block).toContain("The full scan does not record model spend;");
    expect(block).toContain('<a href="/agents">Agents</a> shows what is spent');
  });
});

describe("Health block 9: integrity", () => {
  it("counts verified authority records and shows each Watchdog check", () => {
    const runs = [0, 1, 2].map((i) =>
      tele(i, (d) => {
        d.integrity.authority = { seq: 12, ok: true, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 2 };
        d.integrity.defend = { seq: 4, live: 0, applied_24h: 0, reverted_24h: 0, paused: false, tick_age_s: 90 };
        const w = witnessView();
        d.integrity.witness = i === 1 ? { ...w, integrity: { ...w.integrity, footprint: "FAIL" } } : w;
      }),
    );
    const v = validDetail(detail(runs));
    const block = integrityBlock(v, false);
    expect(block).toContain("Record chain verified");
    expect(block).toContain("Approvals and settings: 13 records verified (positions 0..12)");
    expect(block).not.toContain("Defend ledger");
    expect(integrityBlock(v, true)).toContain("Defend ledger 4, verifier scan 90 s ago");
    const fp = block.slice(block.indexOf('data-witness-check="footprint"'));
    expect(fp).toContain("Last FAIL");
    expect(fp).toContain(iso(T0 - DAY + 600_000));
    expect(block.slice(block.indexOf('data-witness-check="copy"'))).toContain("No FAIL or UNREAD in 3 runs");
  });
});

describe("Health block 10: alarms", () => {
  it("lists every alarm Warden makes with its state and the time the run read it; one a whole read lacks is not there", () => {
    const r = tele(0, (d) => {
      d.alarms = [{ alarm: "deadman_full", state: "ALARM", since: iso(T0 - 3_600_000) }];
      d.alarms_read_at = iso(T0 + 300_000);
    });
    const block = alarmsBlock(validDetail(detail([r])), [], undefined, false);
    for (const a of ALARM_TOKENS.filter((t) => !ALARMS_NOT_MADE.has(t))) expect(block).toContain(`data-alarm="${a}"`);
    expect(rowAt(block, 'data-alarm="deadman_full"')).toContain("In alarm");
    // The run asked for every alarm by name and AWS answered: one it did not return is missing, marked as a warning.
    expect(rowAt(block, 'data-alarm="error_burst"')).toContain(
      `<td class="warn">${escHtml("Missing: Warden makes this alarm and the run did not find it.")}`,
    );
    expect(rowAt(block, 'data-alarm="deadman_full"')).not.toContain('class="warn"');
    expect(block).not.toContain("Not read");
    expect(block).toContain(`which read the alarms at <time datetime="${iso(T0 + 300_000)}">`);
    expect(block).toContain('data-alarm-source="scan"');
    const unread = alarmsBlock(validDetail(detail([tele(0)])));
    expect(unread).toContain("The newest run did not read the alarms.");
  });

  it("an alarm no template makes is never listed as unread, nor is Defend's before Defend is set up", () => {
    const r = tele(0, (d) => {
      d.alarms = [{ alarm: "deadman_full", state: "OK", since: null }];
      d.alarms_read_at = iso(T0 + 300_000);
    });
    const block = alarmsBlock(validDetail(detail([r])), [], undefined, false);
    for (const a of ALARMS_NOT_MADE) expect(block).not.toContain(`data-alarm="${a}"`);
    // Defend known off: its alarms come with it.
    expect(rowAt(block, 'data-alarm="defend_deadman"')).toContain(">Comes with Defend.<");
    expect(rowAt(block, 'data-alarm="defend_deadman"')).not.toContain('class="warn"');
    // Defend on: missing, as any other alarm Warden makes.
    expect(rowAt(alarmsBlock(validDetail(detail([r])), [], undefined, true), 'data-alarm="defend_deadman"')).toContain(
      `<td class="warn">${escHtml(ALARM_ABSENT_WORDS.missing)}`,
    );
    // The health verdict, which says whether Defend is on, not read: neither, so not read.
    const unknown = alarmsBlock(validDetail(detail([r])), [], undefined, null);
    for (const a of ["defend_deadman", "defend_creator_history"])
      expect(rowAt(unknown, `data-alarm="${a}"`)).toContain(">Not read<");
    expect(rowAt(unknown, 'data-alarm="error_burst"')).toContain(escHtml(ALARM_ABSENT_WORDS.missing));
    // A read that failed leaves every alarm it did not return not read.
    const failed = tele(0, (d) => {
      d.alarms = [{ alarm: "deadman_full", state: "UNREAD", since: null }];
      d.alarms_read_at = iso(T0 + 300_000);
    });
    const unread = alarmsBlock(validDetail(detail([failed])));
    expect(rowAt(unread, 'data-alarm="error_burst"')).toContain("Not read");
    expect(rowAt(unread, 'data-alarm="defend_deadman"')).toContain("Not read");
  });

  it("names as not made exactly the plane's alarms no template of this release makes", () => {
    const dir = fileURLToPath(new URL("../../../infra/cloudformation/", import.meta.url));
    const made = new Set(
      readdirSync(dir)
        .filter((f) => f.endsWith(".yaml"))
        .flatMap((f) => [
          ...readFileSync(`${dir}${f}`, "utf8").matchAll(/AlarmName:\s*"?(wardensec-[a-z0-9-]+)"?\s*$/gm),
        ])
        .map((m) => m[1]),
    );
    expect(ALARM_TOKENS.filter((t) => !made.has(alarmNameOf(t)))).toEqual([...ALARMS_NOT_MADE]);
  });
});

describe("an alarm setup did not install", () => {
  const absent = new Map([
    ["unexpected_write", null],
    ["error_burst", null],
  ] as const);
  const row = (block: string, alarm: string) => {
    const at = block.indexOf(`data-alarm="${alarm}"`);
    return block.slice(at, block.indexOf("</tr>", at));
  };

  it("omits the rows setup did not install and keeps the other alarm reads", () => {
    const r = tele(0, (d) => {
      d.alarms = [{ alarm: "deadman_full", state: "OK", since: null }];
      d.alarms_read_at = iso(T0 + 300_000);
    });
    const d = validDetail(detail([r]));
    const block = alarmsBlock(d, [], absent);
    for (const alarm of absent.keys()) {
      expect(block).not.toContain(`data-alarm="${alarm}"`);
    }
    const before = alarmsBlock(d);
    for (const alarm of ALARM_TOKENS.filter((a) => a !== "unexpected_write" && a !== "error_burst"))
      expect(row(block, alarm), alarm).toBe(row(before, alarm));
    expect(row(before, "error_burst")).toContain(escHtml(ALARM_ABSENT_WORDS.missing));
  });

  it("is shown as read where a run did read it", () => {
    const r = tele(0, (d) => {
      d.alarms = [{ alarm: "error_burst", state: "OK", since: null }];
      d.alarms_read_at = iso(T0 + 300_000);
    });
    expect(row(alarmsBlock(validDetail(detail([r])), [], absent), "error_burst")).toContain("OK");
  });
});

describe("Health block 11: observability itself and the bill", () => {
  const withObs = () =>
    tele(0, (d) => {
      d.obs_prev = {
        scrapes_24h: { ...Object.fromEntries(SCRAPER_IDS.map((s) => [s, 0])), "s-01": 1440 } as never,
        otlp_failures_24h: 2,
        endpoint_ready: true,
        netpol_probe: "held",
      };
      d.exports_prev = [
        { sink: "securityhub", status: "ok", records: 10, refused: 0, backlog_records: 5, last_at: iso(T0) },
      ];
      d.labels_refused = 3;
      d.stdout_foreign_lines = 7;
    });

  it("draws run records and refusals without unshipped monitoring or export controls", () => {
    const block = selfBlock(validDetail(detail([withObs()])));
    expect(block).not.toMatch(/scrape|probe|OTLP|export|data-sink/i);
    expect(block).toContain("Telemetry 30 of 30 runs, counters 29 of 30.");
    expect(block).toContain("3 labels refused");
    expect(block).toContain("7 foreign stdout lines");
    for (const gone of ["metrics pod", "after-lists", "Rollups", "Bucket sizes", "obs-bill", "unit prices"]) {
      expect(block).not.toContain(gone);
    }
  });
});

describe("Health blocks through the server", () => {
  it("serves blocks 5 to 11 from deps.healthDetail, and no data when the read throws", async () => {
    const h = await consoleHarness();
    h.deps.health = async () => read();
    h.deps.healthDetail = async () => detail([tele(0)]);
    // through Install's Health section.
    const res = await h.get(VIEWER, "/install");
    expect(res.status).toBe(200);
    expect(res.body).toContain('id="obs-self"');
    expect(res.body).toContain("Telemetry 30 of 30 runs, counters 29 of 30.");
    const h2 = await consoleHarness();
    h2.deps.healthDetail = () => Promise.reject(new Error("bucket gone"));
    const res2 = await h2.get(VIEWER, "/install");
    expect(res2.status).toBe(200);
    expect(res2.body).toContain('id="obs-self"');
    expect(res2.body).not.toContain("Telemetry 30 of 30 runs");
  });
});

// Health names the last write that failed, so the console says why a run that read is not counted.
describe("the last failed write", () => {
  const marker = {
    v: 1 as const,
    run_id: "01M6Q0RP0SG7CEHAXVHJ6RMFRN",
    instance_id: "mkvvwzbo",
    profile: "log" as const,
    state: "DEGRADED" as const,
    at: "2026-11-05T23:37:21.000Z",
    failed: ["ledger"],
    codes: ["LEDGER_WRITE_FAILED"],
  };

  it("names the run, its profile, the failed step and its code", () => {
    const html = unrecordedBlock({ run_id: marker.run_id, profile: "log", marker });
    expect(html).toContain("Last failed write");
    expect(html).toContain("hourly log scan");
    expect(html).toContain(marker.run_id);
    expect(html).toContain("Failed: ledger (LEDGER_WRITE_FAILED).");
    // An hourly log scan never counts as a full read, so its marker says nothing about the watch.
    expect(html).toContain("Until an hourly log scan writes its record, Warden does not count that hour");
    expect(html).not.toContain("not watching");
    expect(html).not.toContain("full read");
  });

  it("says a full scan's read is not counted, and leaves whether the watch is current to Now", () => {
    const html = unrecordedBlock({ run_id: marker.run_id, profile: "full", marker: { ...marker, profile: "full" } });
    expect(html).toContain("does not count its read as a full read; Now says whether the watch is still current.");
    expect(html).not.toContain("not watching");
  });

  it("says the step is unknown when the marker could not be read, and draws nothing without one", () => {
    expect(unrecordedBlock({ run_id: marker.run_id, profile: "full", marker: "unreadable" })).toContain(
      "the failed step is not known",
    );
    expect(unrecordedBlock(null)).toBe("");
  });
});

// When a critical self code is open and Health shows Release Failing, the header should not misreport
// and no surface named the code. The console now names each open code in a reader's words, one row each.
describe("the open self codes, named", () => {
  const SELF_FAILING: Full = full(
    { verdict: "failing", driver: "scanner", headline: "failing", slots: { check: "self.critical" } },
    { "self.critical": { status: "fail" } },
  );
  const named = read({
    full: SELF_FAILING,
    self_codes: [
      { code: "PROXY_ALLOWLIST_DRIFT", band: "critical" },
      { code: "PROXY_ALLOWLIST_DRIFT", band: "critical" },
      { code: "RELEASE_NOT_ADOPTED", band: "high" },
    ],
  });

  it("names the critical codes in the sentence, once each, and the high ones only at attention", () => {
    expect(selfCodeTitles(named, "fail")).toEqual([selfCodeWords("PROXY_ALLOWLIST_DRIFT")]);
    expect(selfCodeTitles(named, "attention")).toEqual([selfCodeWords("RELEASE_NOT_ADOPTED")]);
    expect(selfCodeTitles(named, "unknown")).toEqual([]);
    expect(namedCheckSentence(named, "self.critical", "fail")).toBe("The list of hosts Warden may reach has changed.");
    expect(namedCheckSentence(named, "license", "fail")).toBe(checkSentence("license", "fail"));
  });

  it("the header and Needs a person carry the observed failure name", () => {
    const words =
      "A check Warden runs on itself is failing: 1 failing; 1 to look at. First: The list of hosts Warden may reach has changed.";
    expect(healthChrome(named).healthHeadline).toBe(words);
    expect(verdictLine(named)).toContain('<a href="#needs">1 failing; 1 to look at</a>');
    expect(verdictBand(named)).toContain(escHtml(words));
    const block = needsPerson(named);
    expect(block).toContain(escHtml("The list of hosts Warden may reach has changed."));
    expect(block).toContain(escHtml(selfCodeWords("RELEASE_NOT_ADOPTED")));
    expect(block.match(/data-code=/g)).toHaveLength(2);
  });

  it("names a missed live event in one sentence a reader takes in once", () => {
    const LOOK: Full = full(
      { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 1, check: "self.critical" } },
      { "self.critical": { status: "attention" } },
    );
    const gap = read({ full: LOOK, self_codes: [{ code: "LANE_GAP", band: "high" }] });
    const words = "The live-event reader missed events recorded in Event history.";
    expect(selfCodeWords("LANE_GAP")).toBe(words);
    expect(healthChrome(gap).healthHeadline).toBe(`Watching, with 1 to look at. First: ${words}`);
    expect(needsPerson(gap)).toContain(escHtml(words));
  });

  it("says the plain words when no code was handed over, and refuses a code it does not know", () => {
    const plain = read({ full: SELF_FAILING });
    expect(healthChrome(plain).healthHeadline).toBe(headlineText(SELF_FAILING));
    expect(headlineText(SELF_FAILING)).toContain(checkSentence("self.critical", "fail"));
    expect(
      healthChrome(read({ full: SELF_FAILING, self_codes: [{ code: "NOT_A_CODE", band: "critical" }] })).healthHeadline,
    ).toBe("Health not read. No usable verdict returned. Reload Health.");
  });
});

// When the cases step runs slightly over its 10 s budget with its results written, the header should not say "Not watching
// properly. A step ran out of its time budget." An overrun that wrote its results is Look, named with the step.
describe("a step's overrun, named", () => {
  const cases = { step: "cases" as const, duration_ms: 11_233, wall_ms: 10_000, cut: false };
  const LOOK: Full = full(
    { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 1, check: "steps.budget" } },
    { "steps.budget": { status: "attention" } },
  );
  const CUT: Full = full(
    { verdict: "failing", driver: "scanner", headline: "failing", slots: { check: "steps.budget" } },
    { "steps.budget": { status: "fail" } },
  );
  const late = "The cases step took 11.2 s, 1.2 s past its 10 s budget; its results are complete.";

  it("the header says Look and watching, and Health's row names the step, its time and its budget", () => {
    const r = read({ full: LOOK, overruns: [cases] });
    expect(pillState(r)).toBe("Look");
    expect(healthChrome(r).healthHeadline).toBe(`Watching, with 1 to look at. First: ${late}`);
    expect(healthChrome(r).healthHeadline).not.toContain("Not watching");
    expect(needsPerson(r)).toContain(escHtml(late));
  });

  it("names the stopped step without claiming it wrote nothing", () => {
    const r = read({ full: CUT, overruns: [{ step: "rules", duration_ms: 20_000, wall_ms: 15_000, cut: true }] });
    expect(pillState(r)).toBe("Failing");
    expect(healthChrome(r).healthHeadline).toBe(
      "A check Warden runs on itself is failing. The rules step ran out of its 15 s budget at 20 s and was stopped.",
    );
  });

  it("an AWS read cut at its wall names the reads it left out, in the header and in Needs a person", () => {
    const aws = { step: "collect_aws" as const, duration_ms: 612_000, wall_ms: 600_000, cut: true, missing: 14 };
    const r = read({ full: CUT, overruns: [aws] });
    const words =
      "The AWS read step ran out of its 600 s budget at 612 s and stopped with 14 reads not made; the scan's results are missing them.";
    expect(pillState(r)).toBe("Failing");
    expect(healthChrome(r).healthHeadline).toBe(`A check Warden runs on itself is failing. ${words}`);
    expect(needsPerson(r)).toContain(escHtml(words));
    expect(healthChrome(read({ full: CUT, overruns: [{ ...aws, missing: -1 }] })).healthHeadline).toBe(
      "Health not read. No usable verdict returned. Reload Health.",
    );
  });

  it("keeps the stopped AWS read and unknown checks in the short rail, qualifying partial results", () => {
    const aws = { step: "collect_aws" as const, cut: true, duration_ms: 905200, wall_ms: 900000, missing: 3 };
    const fullRead = full(CUT, {
      "cadence.log": { status: "unknown" },
      "coverage.places": { status: "unknown" },
      license: { status: "unknown" },
    });
    const r = read({ full: fullRead, overruns: [aws], reads: { ok: 0, wanted: 3, unwatched: 0 } });
    const line = healthChrome(r).railFailure ?? "";
    expect(line).toContain("3 unjudged");
    expect(line).toContain("905.2/900s");
    expect(line).toContain("no results");
    expect(line.split(/\s+/).length).toBeLessThanOrEqual(25);
    expect(healthChrome({ ...r, reads: { ok: 1, wanted: 4, unwatched: 0 } }).railFailure).toContain("3 missed");
  });

  it("put missing Pager service first and keep the budget limit separate", () => {
    const r = read({ full: LOOK, overruns: [cases] });
    const delivery = alertDelivery({ scan: { at: iso(T0), pager: "none" }, defendWaiting: false });
    const html = needsPerson(r, null, [], [], delivery);
    const actions = /<ol class="needs">([\s\S]*?)<\/ol>/.exec(html)?.[1] ?? "";
    expect(actions).toMatch(/^<li [^>]*data-check="alarms.pager"/);
    expect(actions).toContain("No paging subscription");
    expect(actions).not.toContain('data-check="steps.budget"');
    expect(html).toMatch(/<section class="card" id="own-limits">[\s\S]*data-check="steps.budget"/);
    // A step budget failure that cut reads stays in Needs a person rather than moving to own limits.
    const cutHtml = needsPerson(read({ full: CUT }), null, [], [], delivery);
    const cutActions = /<ol class="needs">([\s\S]*?)<\/ol>/.exec(cutHtml)?.[1] ?? "";
    expect(cutActions).toContain('data-check="steps.budget"');
    expect(cutHtml).not.toContain('id="own-limits"');
  });

  it("keeps the plain sentence when no overrun matches the status, and refuses an unknown step", () => {
    expect(namedCheckSentence(read({ full: CUT, overruns: [cases] }), "steps.budget", "fail")).toBe(
      checkSentence("steps.budget", "fail"),
    );
    expect(namedCheckSentence(read({ full: LOOK }), "steps.budget", "attention")).toBe(
      checkSentence("steps.budget", "attention"),
    );
    const bad = read({ full: LOOK, overruns: [{ ...cases, step: "nope" as never }] });
    expect(healthChrome(bad).healthHeadline).toBe("Health not read. No usable verdict returned. Reload Health.");
  });
});

describe("the independent install read", () => {
  const at = "2026-11-27T14:44:00.000Z";
  it("names a missing read alongside the dated full-scan receipt", () => {
    const body = tileRow(read(), null, {
      made: 11,
      tried: 12,
      finished: at,
      word: "Partly read",
      gaps: 1,
      gapNames: ["CloudTrail event history in us-west-2 did not read in full."],
    });
    expect(body).toContain("Last full scan record finished");
    expect(body).toContain("CloudTrail event history in us-west-2");
  });

  it("list unread sources before the first verdict", () => {
    const observed = installNeedRows({ at, alarms: null }, { at, pager: null, notice: null }, null);
    expect(verdictLine(HEALTH_NONE, [], null, [], [], false, null, undefined, observed)).toContain('href="#needs"');
    const rows = needsPerson(HEALTH_NONE, null, [], [], null, null, null, observed);
    expect(rows).toContain("CloudWatch alarms could not be read");
    expect(rows).toContain("SNS could not read Pager or Notice");
    expect(rows).not.toContain("No health problem");
  });

  it("judges a confirmed Pager by SNS's count when the alarm read failed, and an unread SNS as unread", () => {
    const topics = { at, pager: { confirmed: 1, pending: 0 }, notice: null };
    expect(currentPagerRead({ at, alarms: null }, topics)).toEqual({ at, pager: "confirmed", active: 1 });
    expect(currentPagerRead({ at, alarms: null }, { at, pager: null, notice: null })).toEqual({ at, pager: "unread" });
    expect(currentPagerRead({ at, alarms: [] }, { at, pager: null, notice: null })).toEqual({
      at,
      pager: "cannot_page",
    });
  });

  it("keeps a live empty or pending Pager route visible whether or not the alarm read answered", () => {
    const later = new Date(Date.parse(at) + 60_000).toISOString();
    const counts = (confirmed: number, pending: number) => ({ at: later, pager: { confirmed, pending }, notice: null });
    // The alarm read failed: the topic's own count still names an empty or pending route, dated by the topic read.
    expect(currentPagerRead({ at, alarms: null }, counts(0, 0))).toEqual({ at: later, pager: "none" });
    expect(currentPagerRead({ at, alarms: null }, counts(0, 1))).toEqual({ at: later, pager: "pending" });
    // The alarm pages: an empty topic is still empty, never confirmed.
    const paging = [
      { name: alarmNameOf("deadman_full"), state: "OK" as const, since: null, pages: true, condition: null },
    ];
    expect(currentPagerRead({ at, alarms: paging }, counts(0, 0))).toEqual({ at: later, pager: "none" });
    expect(currentPagerRead({ at, alarms: paging }, counts(1, 0))).toEqual({
      at: later,
      pager: "confirmed",
      active: 1,
    });
  });

  it("says a firing alarm is not a delivery, and points to Settings for that", () => {
    const firing = [
      { name: alarmNameOf("deadman_full"), state: "ALARM" as const, since: at, pages: true, condition: null },
    ];
    const topics = { at, pager: { confirmed: 1, pending: 0 }, notice: null };
    const text = JSON.stringify(installNeedRows({ at, alarms: firing }, topics, null));
    expect(text).toContain(`in alarm at`);
    expect(text).toContain(ALERTS_WORDS.delivery_separate);
    const quiet = [{ ...(firing[0] as (typeof firing)[number]), state: "OK" as const }];
    expect(JSON.stringify(installNeedRows({ at, alarms: quiet }, topics, null))).not.toContain(
      ALERTS_WORDS.delivery_separate,
    );
  });

  it("puts the Pager readback and the topic counts under one Delivery evidence fold, each read named by its source", () => {
    const topics = { at, pager: { confirmed: 0, pending: 1 }, notice: { confirmed: 1, pending: 0 } };
    const facts = { scan: null, change: null, check: null, defendWaiting: false };
    const pending = alertDelivery({ ...facts, current: { at, pager: "pending" } });
    const html = deliveryEvidenceHtml(pending, topics, true);
    expect(html).toMatch(/^<details class="fold"><summary>Delivery evidence<\/summary>/);
    expect(html).toContain("Pager has 0 confirmed and 1 pending. Notice has 1 confirmed and 0 pending.");
    expect(pagerEvidence(pending)?.label).toBe("SNS subscriptions checked at");
    expect(pagerEvidence(alertDelivery({ ...facts, current: { at, pager: "cannot_page" } }))?.label).toBe(
      "CloudWatch alarms checked at",
    );
    expect(pagerEvidence(alertDelivery({ ...facts, current: { at, pager: "confirmed" } }))?.label).toBe(
      "CloudWatch and SNS checks at",
    );
    // With no delivery read, only the topic counts are shown, unfolded.
    expect(deliveryEvidenceHtml(null, topics, true)).not.toContain("<details");
  });

  it("exposes DaemonSet evidence independently of the full verdict", async () => {
    const h = await consoleHarness([], { empty: true, edge: true });
    h.deps.installDaemonSets = async () => ({
      at,
      complete: true,
      faults: [{ namespace: "kube-system", name: "sysctl-agent", reason: "CrashLoopBackOff" }],
    });
    const install = (await h.get(VIEWER, "/install")).body;
    expect(install).toContain("kube-system/sysctl-agent had a pod that was not Ready");
    const home = (await h.get(VIEWER, "/")).body;
    expect(home).toContain("kube-system/sysctl-agent had a pod that was not Ready");
    expect(home).not.toContain("Nothing has failed");
  });

  it("draw only returned alarms and current topic counts", async () => {
    const h = await consoleHarness([], { empty: true, edge: true });
    h.deps.installAlarms = async () => ({
      at,
      alarms: [{ name: "wardensec-deadman-log", state: "OK", since: at, pages: true, condition: null }],
    });
    h.deps.installTopics = async () => ({
      at,
      pager: { confirmed: 0, pending: 1 },
      notice: { confirmed: 2, pending: 0 },
    });
    const page = (await h.get(VIEWER, "/install")).body;
    expect(page).toContain("wardensec-deadman-log");
    expect(page).not.toContain('<th scope="row">wardensec-witness-silent');
    expect(page).toContain("Pager has 0 confirmed and 1 pending");
    expect(page).toContain("Notice has 2 confirmed and 0 pending");
    expect(page).toContain("Pager alarms reach nobody");
  });
});

describe("Current checks across the console", () => {
  async function checked(pager?: number, pending = 0) {
    const h = await consoleHarness([]);
    const { full_ago_s: _, ...slots } = full().slots;
    h.deps.health = async () => read({ full: full({ slots }) });
    h.deps.installAlarms = async () => ({
      at: iso(T0),
      alarms: [{ name: alarmNameOf("deadman_full"), pages: true, condition: null, state: "OK", since: null }],
    });
    if (pager !== undefined)
      h.deps.installTopics = async () => ({
        at: iso(T0),
        pager: { confirmed: pager, pending },
        notice: { confirmed: 1, pending: 0 },
      });
    return h;
  }

  it.each(["subscriptions", "stacks", "rollback", "mismatch", "daemonsets", "verdict"])(
    "uses the worst grade for the real rail pill and page verdict when reading %s",
    async (kind) => {
      const h = await checked(kind === "subscriptions" ? undefined : 1);
      if (kind === "mismatch")
        h.deps.installStackObservation = async () => ({ at_ms: T0, states: { hub: "mismatch" } });
      if (kind === "stacks") h.deps.installStackObservation = async () => null;
      if (kind === "rollback")
        h.deps.installStackObservation = async () => ({ at_ms: T0, states: { hub: "UPDATE_ROLLBACK_COMPLETE" } });
      if (kind === "daemonsets") h.deps.installDaemonSets = async () => null;
      if (kind === "verdict") h.deps.health = () => Promise.reject(new Error("denied"));
      const board = await h.deps.store.dashboard();
      const grade = kind === "rollback" || kind === "mismatch" ? "Look" : "Cannot tell";
      for (const path of [
        "/",
        "/needs",
        "/install",
        "/install/reference/health",
        "/overview",
        `/runs/${board?.run.run_id}`,
        "/rules",
      ]) {
        const { status, body } = await h.get(VIEWER, path);
        expect(status, path).toBe(200);
        expect(body.match(/<a class="pill health health-[a-z]+" href="[^"]*">([^<]+)/)?.[1], path).toBe(grade);
        expect(body.match(/data-verdict-label="([^"]+)"/)?.[1], path).toBe(grade);
        expect(body, path).not.toMatch(/install checks pass|class="verdict-band verdict-healthy/);
        if (path === "/") expect(body, path).toContain(`>Health ${grade}</a>`);
        if (kind === "subscriptions" && path === "/install") {
          expect(body).toMatch(/data-check="alarms.pager"[^>]*><span class="need-status">Cannot tell/);
          expect(body).toMatch(/tile-name">Delivery<\/span><span class="tile-state">Cannot tell/);
        }
      }
    },
  );

  function cycle(h: Awaited<ReturnType<typeof checked>>, minutes: number, fault = false, oldest = 2) {
    const now = h.clock.now.getTime();
    const end = now - minutes * 60_000;
    const tally = new ReceiptTally(cycleId(end - 30_000, "0000cafe"), end - 30_000);
    tally.received(1, oldest * 1000);
    tally.persisted(1);
    const receipt = tally.finish(end, fault ? { receive: 1, persist: 0, delete: 0, fetch: 0 } : undefined);
    h.deps.laneHealth = async () => ({ now_ms: now, latency: [], receipts: [serialiseReceipt(receipt)] });
    h.deps.laneLastCycle = async () => receipt;
  }

  it("keeps a run detail and its checks visible when the current board fails", async () => {
    const h = await checked(1);
    const run = (await h.deps.store.dashboard())?.run.run_id;
    h.deps.store.dashboard = () => Promise.reject(new Error("denied"));
    const { status, body } = await h.get(VIEWER, `/runs/${run}`);
    expect(status).toBe(200);
    expect(body).toContain("Self checks · 1 open · 1 Failing");
    expect(body).toContain('data-verdict-label="Action needed"');
  });

  it.each([30, 62, 119, 125, 200, 525600])(
    "retains a real reader stall across directories at %i minutes",
    async (age) => {
      const h = await checked(1);
      const now = Date.UTC(2026, 9, 20, 12, 1);
      h.clock.now = new Date(now);
      const bucket = fakeBucket();
      const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      for (const minutes of [age + 800000, age + 1, age]) {
        const end = now - minutes * 60_000;
        const id = cycleId(end - 30_000, "0000cafe");
        const receipt = new ReceiptTally(id, end - 30_000).finish(end);
        bucket.objects.set(`${state.prefix}/${receiptKey(id)}`, Buffer.from(serialiseReceipt(receipt)));
      }
      const readers = consoleReaders({
        state,
        nowMs: () => now,
        defendOn: async () => false,
        dashboard: async () => null,
      });
      h.deps.laneHealth = readers.laneHealth;
      h.deps.laneLastCycle = readers.laneLastCycle;
      expect((await readers.laneHealth())?.receipts.length).toBeGreaterThan(0);
      expect((await readers.laneLastCycle())?.ended).toBe(isoSeconds(now - age * 60_000));
      for (const path of ["/", "/install", "/install/reference/health", "/needs", "/overview", "/rules"]) {
        const { body } = await h.get(VIEWER, path);
        expect(body, path).toContain("Self checks · 1 open · 1 Failing");
        expect(body, path).toContain('data-verdict-label="Action needed"');
        if (path === "/" || path.startsWith("/install")) expect(body, path).toContain("Live events: <b>Stalled</b>");
        if (path.startsWith("/install")) expect(body, path).toContain('data-code="LANE_STALLED"');
      }
    },
  );

  it.each([false, true])(
    "does not consume event-work or a partial receipt list as a last cycle (has keys %s)",
    async (hasKeys) => {
      const bucket = fakeBucket();
      const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      const seen: string[] = [];
      const start = Date.UTC(2026, 9, 20, 11, 1);
      const id = cycleId(start, "0000abba");
      const key = `${state.prefix}/${receiptKey(id)}`;
      bucket.objects.set(key, Buffer.from(serialiseReceipt(new ReceiptTally(id, start).finish(start + 1000))));
      const list = state.listKeys.bind(state);
      state.listKeys = (dir, options) => {
        seen.push(dir);
        if (dir.includes("/receipts/") && dir.endsWith("/11/"))
          return Promise.resolve({ keys: hasKeys ? [key] : [], complete: false });
        return list(dir, options);
      };
      const readers = consoleReaders({
        state,
        nowMs: () => Date.UTC(2026, 9, 20, 12, 1),
        defendOn: async () => false,
        dashboard: async () => null,
      });
      await expect(readers.laneHealth()).resolves.toMatchObject({ receiptsIncomplete: true });
      expect(await readers.laneLastCycle()).toBeNull();
      expect(seen).not.toContain(`${state.prefix}/lane/receipts/`);
      expect(seen).not.toContain(`${state.prefix}/lane/latency/`);
    },
  );

  it("never concludes a stall from an incomplete listing even with a stale receipt", async () => {
    const h = await checked(1);
    cycle(h, 30);
    const lane = await h.deps.laneHealth?.();
    if (!lane) throw new Error("missing receipt");
    h.deps.laneHealth = async () => ({ ...lane, receiptsIncomplete: true });
    for (const path of ["/", "/install", "/install/reference/health"]) {
      const { body } = await h.get(VIEWER, path);
      expect(body, path).not.toMatch(
        /data-code="LANE_STALLED"|Live events: <b>Stalled|data-verdict-label="Action needed"/,
      );
      expect(body, path).toContain("Live events: <b>Incomplete");
    }
  });
  it.each(["full", "hourly"])("deduplicates a stall recorded in the %s board without a scan code", async (source) => {
    const h = await checked(1);
    cycle(h, 30);
    const board = dashboardInput();
    const first = board.findings[0];
    if (!first) throw new Error("fixture finding missing");
    const own = {
      ...board,
      findings: [
        {
          ...first,
          fid: dashFid(77),
          rule_id: "V-025",
          state: "NEW" as const,
          severity: "high" as const,
          title: selfCodeSpec("LANE_STALLED").title,
        },
      ],
    };
    if (source === "hourly") {
      h.deps.store.dashboard = async () => ({ ...board, findings: [] });
      h.deps.store.hourly = async () => ({
        history: null,
        board: { ...own, run: { ...own.run, started: new Date(Date.parse(board.run.finished) + 60000).toISOString() } },
      });
    } else h.deps.store.dashboard = async () => own;
    const { body } = await h.get(VIEWER, "/install");
    expect(body.match(/data-code="LANE_STALLED"/g)).toHaveLength(1);
    expect(body).toContain("1 open · 1 Failing");
  });

  it.each(["both", "last", "recorded"])("counts a stalled cycle once with evidence from %s", async (source) => {
    const h = await checked(1);
    cycle(h, source === "last" ? 180 : 30);
    if (source !== "both")
      h.deps.laneHealth = async () => ({ now_ms: h.clock.now.getTime(), receipts: [], latency: [] });
    if (source === "recorded") delete h.deps.laneLastCycle;
    if (source !== "last")
      h.deps.health = async () =>
        read({
          full: full({}, { "self.critical": { status: "attention" } }),
          self_codes: [{ code: "LANE_STALLED", band: "high" }],
        });
    const { body } = await h.get(VIEWER, "/install");
    expect(body).toContain("Self checks · 1 open · 1 Failing");
    expect(body.match(/data-code="LANE_STALLED"/g)).toHaveLength(1);
    expect(body).toContain("Live events: <b>Stalled</b>");
  });

  it.each([14, 15, 16, 30, 59, 60, 61, 90, 119])(
    "uses one stall threshold for the strip and row at %i minutes",
    async (minutes) => {
      const h = await checked(1);
      cycle(h, minutes, minutes === 30);
      if (minutes === 90) delete h.deps.laneLastCycle;
      for (const path of ["/", "/install", "/install/reference/health"]) {
        const { body } = await h.get(VIEWER, path);
        const stalled = minutes >= 15;
        expect(body.match(/data-strip="event_lane"[^>]*>Live events: <b>([^<]+)/)?.[1], path).toBe(
          stalled ? "Stalled" : "Working",
        );
        expect(body.includes('data-verdict-label="Action needed"'), path).toBe(stalled);
        if (path !== "/") expect(body.includes('data-code="LANE_STALLED"'), path).toBe(stalled);
      }
    },
  );

  it.each(["denied", "gate", "gate and SNS", "behind", "behind and rollback", "behind and failure"])(
    "keeps the rail, banner and actions consistent with a separate gap (%s)",
    async (mode) => {
      const h = await checked(1);
      h.deps.installStackObservation = async () => ({
        at_ms: T0,
        states: { hub: "UPDATE_COMPLETE", gate: "UPDATE_COMPLETE" },
      });
      if (mode === "denied")
        h.deps.hubParameterStack = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
      if (mode.startsWith("gate"))
        h.deps.hubParameterStack = async () => ({
          retryAt: T0,
          readAt: T0,
          checks: { gate: { verified: false, failure: "AccessDenied" } },
        });
      if (mode === "gate and SNS") h.deps.installTopics = () => Promise.reject(new Error("denied"));
      if (mode.startsWith("behind")) cycle(h, 1, false, 900);
      if (mode === "behind and rollback")
        h.deps.installStackObservation = async () => ({ at_ms: T0, states: { hub: "UPDATE_ROLLBACK_COMPLETE" } });
      if (mode === "behind and failure") h.deps.installAlarms = () => Promise.reject(new Error("denied"));
      const grade =
        mode === "behind" || mode.endsWith("rollback") ? "Look" : mode.endsWith("failure") ? "Failing" : "Cannot tell";
      const board = await h.deps.store.dashboard();
      for (const path of [
        "/",
        "/needs",
        "/install",
        "/install/reference/health",
        "/overview",
        `/runs/${board?.run.run_id}`,
        "/rules",
      ]) {
        const { body, status } = await h.get(VIEWER, path);
        expect(status, path).toBe(200);
        expect(body.match(/class="pill health health-[a-z]+" href="[^"]*">([^<]+)/)?.[1], path).toBe(grade);
        expect(body.match(/data-verdict-label="([^"]+)"/)?.[1], path).toBe(
          grade === "Failing" ? "Action needed" : grade,
        );
        expect(body, path).not.toMatch(/install checks pass|class="verdict-band verdict-healthy/);
        expect(body.match(/data-rail-checks[^>]*>([^<]+)/)?.[1], path).toContain(grade);
        if (path === "/" || path === "/needs")
          expect(body, path).toMatch(/<li class="item need urgency-now" data-key="health"/);
        if (mode === "gate" && path === "/") {
          expect(body).toContain(
            "Install window state could not be read. The console role lacks permission. Check the install window in Parameters to confirm setup access has ended.",
          );
          expect(body).toContain('href="/install/reference/parameters">Review Parameters</a>');
        }
        if (path === "/install" && !mode.startsWith("behind")) {
          expect(body).toMatch(/data-check="assurance.drift"[^>]*><span class="need-status">Cannot tell/);
          expect(body).toContain("GateBootstrap");
        }
      }
    },
  );

  it("does not claim a first scan is pending over a finished board without a verdict", async () => {
    const h = await checked();
    h.deps.health = async () => null;
    h.deps.store.state.listRuns = async () => [];
    for (const path of ["/", "/install", "/needs", "/rules"]) {
      const { body } = await h.get(VIEWER, path);
      expect(body, path).toContain('data-verdict-label="Cannot tell"');
      expect(body, path).not.toContain("health-waiting");
    }
  });

  it.each(["denied", "starting"])("handles the first scan while the full scan alarm is %s", async (mode) => {
    const h = await checked(1);
    h.deps.health = async () => null;
    h.deps.store.dashboard = async () => null;
    h.deps.store.state.listRuns = async () => [];
    h.deps.installAlarms = async () => ({
      at: iso(T0),
      alarms:
        mode === "denied"
          ? null
          : [{ name: alarmNameOf("deadman_full"), pages: true, state: "ALARM", condition: null, since: iso(T0) }],
    });
    for (const path of ["/", "/needs", "/install", "/install/reference/health", "/overview", "/rules"]) {
      const { body } = await h.get(VIEWER, path);
      const failed = mode === "denied";
      expect(body.match(/data-verdict-label="([^"]+)"/)?.[1], path).toBe(failed ? "Action needed" : "Not yet watching");
      expect(body.includes("health-waiting"), path).toBe(!failed);
      if (failed) expect(body).toContain(">Failing</a>");
      if (path === "/" || path === "/needs") expect(body.includes('data-key="health"'), path).toBe(failed);
    }
  });

  it("keeps a confirmed Pager green on both Delivery tiles without masking failed CloudWatch reads", async () => {
    const h = await checked(1);
    for (const path of ["/install", "/install/reference/health"]) {
      const { body } = await h.get(VIEWER, path);
      expect(body).toMatch(/tile-name">Delivery<\/span><span class="tile-state">OK/);
      expect(body).not.toContain('data-check="alarms.pager"');
    }
    h.deps.installAlarms = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
    for (const path of ["/", "/needs"]) {
      const { body } = await h.get(VIEWER, path);
      const actions = body.match(/<li class="item need\b[^>]*>[\s\S]*?<\/li>/g) ?? [];
      expect(actions).toHaveLength(1);
      expect(actions[0]).toContain("1 Failing");
      expect(actions[0]).toContain('href="/install#check-alarms.pager"');
      expect(body).toContain("Confirmed (1 active)");
    }
  });

  it.each(Array.from({ length: 12 }, (_, i) => i + 1))(
    "keeps one pending-only action for %i pending addresses",
    async (pending) => {
      const h = await checked(0, pending);
      const install = (await h.get(VIEWER, "/install")).body;
      expect(install).toContain(`Pager has 0 confirmed and ${pending} pending`);
      expect(install).not.toContain("No paging subscription");
      for (const path of ["/", "/needs"]) {
        const { body } = await h.get(VIEWER, path);
        const actions = body.match(/<li class="item need\b[^>]*>[\s\S]*?<\/li>/g) ?? [];
        expect(actions).toHaveLength(1);
        expect(actions[0]).toContain("Confirmation pending");
        expect(actions[0]?.match(/<a /g)).toHaveLength(1);
        expect(actions[0]).toContain('href="/settings#alerts"');
        expect(body).not.toContain("data-confirmed-pager");
      }
    },
  );

  it.each([0, 1])("counts just the actionable Pager item with %i confirmed", async (confirmed) => {
    const h = await checked(confirmed);
    for (const path of ["/", "/needs"]) {
      const { body } = await h.get(VIEWER, path);
      const main = body.split("<main")[1]?.split("</main>")[0] ?? "";
      const items = main.match(/<li class="item need\b[^>]*>[\s\S]*?<\/li>/g) ?? [];
      expect(items, path).toHaveLength(1 - confirmed);
      expect(items.join(""), path).not.toMatch(/Self checks|check-alarms\.pager/);
      if (confirmed) {
        expect(main).toContain("Confirmed (1 active)");
        expect(body).not.toContain("Self checks · 1 open · 1 Look");
      } else {
        expect(items[0]).toContain("No paging subscription");
        const summary = body.match(/data-rail-checks[^>]*>([^<]+)/)?.[1];
        expect(summary).toBeDefined();
        expect(main).toContain(summary);
      }
    }
  });
});
