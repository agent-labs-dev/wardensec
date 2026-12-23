import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildRunbooks } from "../../../tools/build-runbooks.js";
import { summarizeRegionalCoverage } from "../../install/regional-audit.js";
import { cycleId, isoSeconds, ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { baseDraft, healthVerdict, iso, T0 } from "../../obs/__fixtures__/telemetry.js";
import { buildTelemetry, type HealthVerdict } from "../../obs/telemetry.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { VerdictReadError } from "../../state/verdict-read.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import type { LiveAudit } from "../model/live-audit.js";
import type { ConsoleHealthRead } from "../types.js";
import { HEALTH_UNREAD_WORDS, OBSERVED_WORDS, OWN_LIMIT_WORDS } from "../words/install.js";
import { auditMeasuresHtml } from "../words/live-audit.js";
import { dumpViolations } from "../words/plain.js";
import {
  afterNeeds,
  alarmsBlock,
  consoleHeadline,
  HEALTH_TILES,
  healthChrome,
  healthRows,
  installNeedRows,
  needRows,
  needsPerson,
  readsBlock,
  selfCodeWords,
  tileRow,
  validDetail,
  verdictLine,
} from "./health.js";
import { groupClusterEndpoints } from "./health-readback.js";
import { type InstallView, installBody } from "./install.js";
import { featureTable, liveHead } from "./now.js";
import { LANE_HEALTH_HREF, laneCoverageHtml } from "./rules.js";
import { markdownHtml } from "./runbook.js";

// Install's health readback as a person reads it: each tile and row names its source, its scope and where it goes, and
// Install's own reads agree with the tiles from the first minute.

type Full = Extract<HealthVerdict, { scope: "full" }>;
type Check = Full["checks"][number];

function full(over: Partial<Full> = {}, rows: Partial<Record<Check["id"], Partial<Check>>> = {}): Full {
  const base = healthVerdict("full");
  return { ...base, ...over, checks: base.checks.map((c) => ({ ...c, since: null, ...(rows[c.id] ?? {}) })) };
}

function read(over: Partial<ConsoleHealthRead> = {}): ConsoleHealthRead {
  return {
    full: full(),
    integrity: healthVerdict("integrity"),
    reads: { ok: 10, wanted: 10, unwatched: 0 },
    defend_on: false,
    self_codes: [],
    license: { state: "valid", days_left: 300 },
    unanswered: [],
    ...over,
  };
}

const NOW = T0 + 3_600_000;
const tileOf = (row: string, label: string): string =>
  new RegExp(`<a class="tile [^>]*><span class="tile-name">${label}</span>[\\s\\S]*?</a>`).exec(row)?.[0] ?? "";
const labelOf = (tile: string): string => /aria-label="([^"]*)"/.exec(tile)?.[1] ?? "";

describe("Install's own reads and the tiles agree before and after the first verdict", () => {
  it("draws the Delivery tile from the alarm read the list names, before, after and without a verdict", () => {
    const observed = installNeedRows({ at: iso(T0), alarms: [] }, null, null, undefined, true);
    expect(observed.some((r) => r.check === "alarms.pager" && r.kind === "look")).toBe(true);
    const before = tileRow("none", "pass", null, false, null, null, NOW, false, null, observed);
    expect(tileOf(before, "Delivery")).toContain('data-state="look"');
    expect(tileOf(before, "Full run")).toContain('data-state="due"');
    const after = tileRow(read(), "pass", null, false, null, null, NOW, false, null, observed);
    expect(tileOf(after, "Delivery")).toContain('data-state="look"');
    const unread = tileRow(null, "pass", null, false, null, null, NOW, false, null, observed);
    expect(tileOf(unread, "Delivery")).toContain('class="tile tile-look"');
    expect(tileOf(unread, "Delivery")).toContain('data-state="look"');
  });

  it("shows Failing with data-state for a failed live read, and checks observed reads before returning no data", () => {
    const failed = installNeedRows({ at: iso(T0), alarms: null }, null, null, undefined, false);
    const unread = tileRow(null, "pass", null, false, null, null, NOW, false, null, failed);
    const deliveryUnread = tileOf(unread, "Delivery");
    expect(deliveryUnread).toContain('class="tile tile-fail"');
    expect(deliveryUnread).toContain('data-state="fail"');
    expect(deliveryUnread).toContain("Failing");
    expect(deliveryUnread).not.toContain("no data");
    expect(tileOf(unread, "License")).toContain('data-state="ok"');
    expect(tileOf(unread, "Full run")).toContain("no data");
    // Verdict omits delivery checks (kinds empty), yet observed failed alarm read still produces Failing, not no data.
    const f = full();
    const withoutDelivery = read({
      full: { ...f, checks: f.checks.filter((c) => !["delivery.notify", "export.lag", "alarms.pager"].includes(c.id)) },
    });
    const after = tileRow(withoutDelivery, "pass", null, false, null, null, NOW, false, null, failed);
    const deliveryAfter = tileOf(after, "Delivery");
    expect(deliveryAfter).toContain('class="tile tile-fail"');
    expect(deliveryAfter).toContain('data-state="fail"');
    expect(deliveryAfter).toContain("Failing");
    expect(deliveryAfter).not.toContain("no data");
  });
});

describe("each row says where its answer is", () => {
  it("sends a stack problem to the install's stacks, a run chain failure to Integrity, and a signed chain failure to Ledger", () => {
    const observed = installNeedRows(
      { at: iso(T0), alarms: null },
      { at: iso(T0), pager: null, notice: { confirmed: 1, pending: 0 } },
      null,
      null,
      false,
      { at_ms: T0, states: { hub: "UPDATE_ROLLBACK_FAILED" } },
    );
    expect(observed.length).toBeGreaterThan(2);
    for (const r of observed) expect(r.act, r.text).not.toBeNull();
    const stack = observed.find((r) => r.text.includes("CloudFormation reported a stack problem"));
    expect(stack?.act?.href).toBe("/install/pieces");
    const runChain = needRows(read({ full: full({}, { "chain.run": { status: "fail" } }) })).find(
      (r) => r.check === "chain.run",
    );
    expect(runChain?.act?.href).toBe("/install/reference/health#integrity");
    const authChain = needRows(read({ full: full({}, { "chain.authority": { status: "fail" } }) })).find(
      (r) => r.check === "chain.authority",
    );
    expect(authChain?.act?.href).toBe("/ledger");
  });

  it("sends a stopped scan to Runs, where its cause and next step are, not to the general guide", () => {
    const died = needRows(read({ full: full({}, { "run.died": { status: "fail" } }) })).find(
      (r) => r.check === "run.died",
    );
    expect(died?.act?.href).toBe("/runs");
  });

  it("describes the verdict read alarm truthfully and links the existing R-obs-run heading", async () => {
    const failed = new VerdictReadError("unreadable", "2026-10-01T02-00-00Z-aaaa" as never, iso(T0), iso(NOW));
    const verdict = needsPerson(failed);
    expect(verdict).toContain("data-unread-owner");
    expect(verdict).toContain("wardensec-verdict-read-failed");
    expect(verdict).toContain("does not name the cause");
    expect(verdict).not.toContain("alarm names the cause");
    expect(verdict).toContain(`href="${HEALTH_UNREAD_WORDS.act.href}"`);
    expect(HEALTH_UNREAD_WORDS.act.href).toBe("/runbooks/R-obs-run#the-health-verdict-could-not-be-read");
    expect(needsPerson(null)).toContain("Reload to read it again");
    // The linked runbook section exists on disk and renders its anchor heading on /runbooks/R-obs-run.
    const root = fileURLToPath(new URL("../../..", import.meta.url));
    const md = readFileSync(join(root, "runbooks/R-obs-run.md"), "utf8");
    expect(md).toContain("## The health verdict could not be read");
    const rendered = markdownHtml(md, () => true);
    expect(rendered).toContain(
      '<h2 id="the-health-verdict-could-not-be-read">The health verdict could not be read</h2>',
    );
    const h = await consoleHarness();
    const book = buildRunbooks(join(root, "runbooks"));
    h.deps.runbooks = () => ({ ...book, pages: [...book.pages] });
    const res = await h.get(ALICE, "/runbooks/R-obs-run");
    expect(res.status).toBe(200);
    expect(res.body).toContain(
      '<h2 id="the-health-verdict-could-not-be-read">The health verdict could not be read</h2>',
    );
  });

  it("groups resident and remote-enrolled clusters by failure reason with singular/plural copy and counts them in verdictLine", async () => {
    const grouped = groupClusterEndpoints({
      run: { finished: iso(T0) },
      coverage: {
        cluster_rows: [
          { name: "prod-a", observation: "resident", inside_reason: "ServiceEndpointRefused" },
          { name: "prod-b", observation: "resident", inside_reason: "ServiceEndpointRefused" },
          { name: "edge", observation: "resident", inside_reason: "AccessDenied" },
          {
            name: "remote-eks",
            observation: "aws",
            inside_attempted_at: iso(T0),
            inside_reason: "EksEndpointUnreachable",
          },
          {
            name: "remote-ok",
            observation: "aws",
            inside_attempted_at: iso(T0),
            inside_read_at: iso(T0),
            inside_reason: "EksEndpointUnreachable",
          },
          { name: "aws-only", observation: "aws_only", inside_reason: "ServiceEndpointRefused" },
        ],
      },
    } as never);
    expect(grouped?.groups).toEqual([
      { reason: "ServiceEndpointRefused", names: ["prod-a", "prod-b"] },
      { reason: "AccessDenied", names: ["edge"] },
      { reason: "EksEndpointUnreachable", names: ["remote-eks"] },
    ]);
    const html = needsPerson(read(), null, [], [], null, grouped ?? null);
    expect(html).toContain(
      "cluster API endpoints of prod-a and prod-b: the egress allow list does not name their hosts",
    );
    expect(html).toContain("keep these clusters watched from AWS only");
    expect(html).toContain("The in-cluster read was denied in edge");
    expect(html).toContain("Could not reach the EKS API endpoint of remote-eks.");
    expect(html.match(/keep this cluster watched from AWS only/g)).toHaveLength(2);
    expect(html).not.toContain("aws-only");
    expect(html).not.toContain("remote-ok");
    // verdictLine counts notes.endpoints in #needs, both after a verdict and before one.
    const status = verdictLine(read(), [], null, [], [], false, null, NOW, [], grouped ?? null);
    expect(status).toContain('<a href="#needs">3 to look at</a>');
    expect(status).toContain("verdict-attention");
    expect(verdictLine("none", [], null, [], [], false, null, NOW, [], grouped ?? null)).toContain(
      '<a href="#needs">3 to look at</a>',
    );
    // End-to-end through /install: verdictLine and #needs agree on the cluster endpoint count.
    const h = await consoleHarness();
    const base = dashboardInput();
    const withRemote = {
      ...base,
      coverage: {
        ...base.coverage,
        cluster_rows: [
          {
            account: "111122223333",
            region: "us-east-1",
            name: "remote-eks",
            observation: "aws",
            observed_from_aws: true,
            inside_attempted_at: iso(T0),
            inside_reason: "EksEndpointUnreachable",
          },
        ],
      },
    };
    h.deps.store.dashboard = async () => withRemote;
    h.deps.health = async () => read();
    const page = (await h.get(ALICE, "/install")).body;
    const needsHref = /<a href="#needs">([^<]*)<\/a>/.exec(page)?.[1] ?? "";
    expect(needsHref).toBe("Self checks · 3 open · 1 Cannot tell · 2 Look");
    expect(page).toContain("Could not reach the EKS API endpoint of remote-eks.");
    h.deps.store.dashboard = async () => ({ ...base, coverage: { ...base.coverage, cluster_rows: [] } });
    const without = (await h.get(ALICE, "/install")).body;
    expect(/<a href="#needs">([^<]*)<\/a>/.exec(without)?.[1] ?? "").toBe(
      "Self checks · 2 open · 1 Cannot tell · 1 Look",
    );
  });

  it("keeps critical starvation beside an expiring license in Needs a person, headline, verdict line and Self checks tile", () => {
    const v = read({
      full: full(
        { verdict: "failing", driver: "scanner", headline: "failing", slots: { check: "self.critical" } },
        { "self.critical": { status: "fail" }, license: { status: "attention" } },
      ),
      self_codes: [{ code: "EVENT_READ_STARVED", band: "critical" }],
      license: { state: "expiring", days_left: 5 },
    });
    const [needs, rest] = afterNeeds(needsPerson(v));
    expect(needs).toContain('data-code="EVENT_READ_STARVED"');
    expect(needs).toContain('class="need need-fail"');
    expect(rest).not.toContain('id="own-limits"');
    const headline = consoleHeadline(v);
    expect(headline).toContain("1 failing; 1 to look at");
    expect(headline).toContain(selfCodeWords("EVENT_READ_STARVED"));
    expect(headline).not.toContain("license expires");
    const status = verdictLine(v);
    expect(status).toContain('<a href="#needs">1 failing; 1 to look at</a>');
    expect(status).toContain("First check · Warden&#39;s checks on its own install");
    expect(status).not.toContain("First check · the license");
    const selfTile = tileOf(tileRow(v), "Self checks");
    expect(selfTile).toContain('class="tile tile-fail"');
    expect(selfTile).toContain('href="#needs"');
  });

  it("keeps tamper-grade floods in Needs a person while separating non-tamper capacity limits", () => {
    const tamper = read({
      full: full(
        { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 1, check: "self.critical" } },
        { "self.critical": { status: "attention" } },
      ),
      self_codes: [
        { code: "EVENT_READ_FLOODED", band: "high" },
        { code: "LANE_FLOODED", band: "high" },
      ],
    });
    const [tamperNeeds, tamperRest] = afterNeeds(needsPerson(tamper));
    expect(tamperNeeds).toContain('data-code="EVENT_READ_FLOODED"');
    expect(tamperNeeds).toContain('data-code="LANE_FLOODED"');
    expect(tamperRest).not.toContain('id="own-limits"');
    expect(tileOf(tileRow(tamper), "Self checks")).toContain('data-state="look"');
    expect(verdictLine(tamper)).toContain('<a href="#needs">2 to look at</a>');
    // Non-tamper medium flood and budget caps go to #own-limits, whose lead is true for every row.
    const cap = read({
      look_codes: [{ code: "EVENT_READ_FLOODED" }, { code: "SCAN_BUDGET_TRUNCATED" }],
    });
    const [capNeeds, capRest] = afterNeeds(needsPerson(cap));
    expect(capNeeds).not.toContain('data-code="EVENT_READ_FLOODED"');
    expect(capNeeds).not.toContain('data-code="SCAN_BUDGET_TRUNCATED"');
    expect(capRest).toContain('<section class="card" id="own-limits">');
    expect(capRest).toContain('data-code="EVENT_READ_FLOODED"');
    expect(capRest).toContain('data-code="SCAN_BUDGET_TRUNCATED"');
    expect(OWN_LIMIT_WORDS.lead).not.toContain("how to raise it");
  });

  it("keeps steps.budget fail (cut reads) and memory fail in Needs a person while moving attention-only limits apart", () => {
    const cutSteps = read({
      full: full(
        { verdict: "failing", driver: "scanner", headline: "failing", slots: { check: "steps.budget" } },
        { "steps.budget": { status: "fail" }, license: { status: "attention" } },
      ),
      overruns: [{ step: "collect_aws", duration_ms: 612_000, wall_ms: 600_000, cut: true, missing: 14 }],
      license: { state: "expiring", days_left: 5 },
    });
    const [cutNeeds, cutRest] = afterNeeds(needsPerson(cutSteps));
    expect(cutNeeds).toContain('data-check="steps.budget"');
    expect(cutRest).not.toContain('id="own-limits"');
    expect(consoleHeadline(cutSteps)).toContain("stopped with 14 reads not made");
    expect(verdictLine(cutSteps)).toContain('<a href="#needs">1 failing; 1 to look at</a>');

    const memFail = read({
      full: full(
        { verdict: "failing", driver: "scanner", headline: "failing", slots: { check: "memory" } },
        { memory: { status: "fail" }, license: { status: "attention" } },
      ),
      license: { state: "expiring", days_left: 5 },
    });
    const [memFailNeeds, memFailRest] = afterNeeds(needsPerson(memFail));
    expect(memFailNeeds).toContain('data-check="memory"');
    expect(memFailRest).not.toContain('id="own-limits"');
    expect(consoleHeadline(memFail)).toContain("Memory use reached its limit.");
    expect(verdictLine(memFail)).toContain('<a href="#needs">1 failing; 1 to look at</a>');

    const memLook = read({
      full: full(
        { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 2, check: "memory" } },
        { memory: { status: "attention" }, license: { status: "attention" } },
      ),
      license: { state: "expiring", days_left: 5 },
    });
    const [memLookNeeds, memLookRest] = afterNeeds(needsPerson(memLook));
    expect(memLookNeeds).not.toContain('data-check="memory"');
    expect(memLookRest).toContain('<section class="card" id="own-limits">');
    expect(memLookRest).toContain('data-check="memory"');
    expect(verdictLine(memLook)).toContain('<a href="#needs">1 to look at</a>');
  });
});

describe("the tiles name their check, state, source and destination", () => {
  it("keeps the full run's partial state visible beside an unread check", () => {
    const v = read({
      full: full({}, { "run.state": { status: "attention" }, "run.died": { status: "unknown" } }),
    });
    const tile = tileOf(tileRow(v), "Full run");
    expect(tile).toContain('data-state="unknown"');
    expect(tile).toContain("how the newest full run ended: Look");
  });

  it("names what each chain destination verifies and routes run-chain failures to Integrity", () => {
    const row = tileRow(read(), "pass", null, false, null, null, NOW);
    const chains = tileOf(row, "Run and signed-record chains");
    const chainsLabel = labelOf(chains);
    expect(chains).toContain('href="/ledger"');
    expect(chainsLabel).toContain("opens Ledger for the signed-record chain");
    expect(chainsLabel).toContain("Integrity verifies the run record chain");
    expect(chainsLabel).not.toContain("opens Ledger, where the run record chain");
    const runFail = tileRow(
      read({ full: full({}, { "chain.run": { status: "fail" } }) }),
      "pass",
      null,
      false,
      null,
      null,
      NOW,
    );
    const runFailTile = tileOf(runFail, "Run and signed-record chains");
    expect(runFailTile).toContain('href="/install/reference/health#integrity"');
    expect(labelOf(runFailTile)).toContain("Integrity for the run record chain");
    const names = HEALTH_TILES.map((t) => labelOf(tileOf(row, t.label))).filter((x) => x !== "");
    expect(names.length).toBeGreaterThan(8);
    expect(new Set(names).size).toBe(names.length);
    for (const t of HEALTH_TILES) {
      const name = labelOf(tileOf(row, t.label));
      if (name !== "") expect(name, t.label).toContain(t.dest);
    }
  });

  it("judges the License tile from the live read after the first scan and names only sources the tiles used", () => {
    const scan = { made: 10, tried: 10, finished: iso(T0 - 7_200_000) };
    const row = tileRow(read(), "attention", scan, false, null, null, NOW);
    const lic = tileOf(row, "License");
    expect(lic).toContain('class="tile tile-look"');
    expect(lic).toContain('data-state="look"');
    expect(lic).not.toContain(">OK<");
    const line = (/<p class="muted" data-tile-sources>([\s\S]*?)<\/p>/.exec(row)?.[1] ?? "").replace(/<[^>]+>/g, "");
    expect(line).toContain("Health evaluation ·");
    expect(line).toContain("full scan record from 3 hours ago");
    expect(line).toContain("license read now");
    // No duplicate evaluation timestamp beside data-tile-sources.
    expect(row.match(/Health evaluation/g)).toHaveLength(1);
    // Without a live license read, the sources line omits license read; before first scan, it omits scan record.
    const noLic = tileRow(read(), null, scan, false, null, null, NOW);
    expect(noLic).not.toContain("license read now");
    expect(tileOf(noLic, "License")).toContain('data-state="ok"');
    // Verdict fail + live pass keeps the worse of the two.
    const verdictFail = tileRow(
      read({ full: full({}, { license: { status: "fail" } }) }),
      "pass",
      scan,
      false,
      null,
      null,
      NOW,
    );
    expect(tileOf(verdictFail, "License")).toContain('data-state="fail"');
    const first = tileRow("none", "pass", scan, false, null, null, NOW);
    expect(first).toContain("license read now");
    expect(first).not.toContain("full scan record");
    // VerdictReadError reads naturally in the tile sources line ("full scan that finished 2 hours ago").
    const failed = new VerdictReadError(
      "unreadable",
      "2026-10-01T02-00-00Z-aaaa" as never,
      iso(NOW - 7_200_000),
      iso(NOW),
    );
    const failedRow = tileRow(failed, "pass", null, false, null, null, NOW);
    expect(failedRow).toContain("full scan that finished 2 hours ago");
    expect(failedRow).not.toContain("full scan finished from");
  });

  it("counts the Reads tile in collector reads and names the cell unit and scan seal time in its detail", () => {
    const row = tileRow(read(), "pass", { made: 9, tried: 10, finished: iso(T0) }, false, null, null, NOW);
    expect(tileOf(row, "Reads")).toContain("9 of 10 collector reads made");
    const run = buildTelemetry(baseDraft(), { scopeSize: 50 });
    const detail = readsBlock(validDetail({ runs: [run], self: null }));
    expect(detail).toContain("data-reads-basis");
    expect(detail).toContain("planned read cells: one collector in one account and Region, or cluster");
    expect(detail).toContain("Read cells OK of planned");
    expect(detail).toContain(`datetime="${run.sealed_at}"`);
  });

  it("names whether the alarm table is this console's CloudWatch read, failed read, or the newest full scan's stored read", () => {
    const draft = baseDraft();
    draft.alarms = [{ alarm: "deadman_full", state: "OK", since: null }];
    draft.alarms_read_at = iso(T0 + 300_000);
    const run = buildTelemetry(draft, { scopeSize: 50 });
    const scanAlarms = alarmsBlock(validDetail({ runs: [run], self: null }));
    expect(scanAlarms).toContain('data-alarm-source="scan"');
    expect(scanAlarms).toContain("Stored by the newest full scan, which read the alarms at");
    const rowsWithAlarms = (alarms: { at: string; alarms: [] | null }) =>
      healthRows(
        read(),
        null,
        "24h",
        { runs: [run], self: null },
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        "pass",
        null,
        null,
        false,
        { notes: [], looks: [] },
        null,
        null,
        NOW,
        false,
        undefined,
        null,
        [],
        alarms,
      );
    const consoleHtml = rowsWithAlarms({ at: iso(NOW), alarms: [] });
    expect(consoleHtml).toContain('data-alarm-source="console"');
    expect(consoleHtml).toContain("Read by this console from CloudWatch at");
    const failedHtml = rowsWithAlarms({ at: iso(NOW), alarms: null });
    expect(failedHtml).toContain(
      "This console could not read the install&#39;s alarms from CloudWatch. The result is incomplete. Check cloudwatch:DescribeAlarms access on the console role. If access is allowed, check for throttling in CloudWatch. Last attempt at",
    );
    expect(failedHtml).not.toContain("Read by this console from CloudWatch at");
  });
});

describe("the live-event reader, the scan and the install each name their measure and scope", () => {
  function laneReceipt(nowMs: number, ageS: number, eventAgoMs = 60_000) {
    const ended = nowMs - 30_000;
    const t = new ReceiptTally(cycleId(ended - 20_000, "11111111"), ended - 20_000);
    t.received(1, ageS * 1000);
    t.persisted(1);
    t.accepted("111122223333", "us-east-1", isoSeconds(nowMs - eventAgoMs), "iam.amazonaws.com");
    return serialiseReceipt(t.finish(ended));
  }

  it("shows the newest event, the reader's cycle and its queue wait together, and keeps Last AWS event when behind", () => {
    const ended = iso(NOW - 30_000);
    const audit: LiveAudit = {
      now: NOW,
      receipts: [{ ended } as never],
      newestEvent: iso(NOW - 60_000),
      oldestAgeS: 4,
      ready: true,
      scopeRead: true,
      scopes: [],
      regionalSummary: summarizeRegionalCoverage([]),
    };
    const head = liveHead({} as never, NOW, false, undefined, null, audit);
    expect(head).toContain("Last AWS event");
    expect(head).toContain(`<span>Reader cycle <time datetime="${ended}"`);
    expect(head).toContain("<span>Queue wait 4 s</span>");
    expect(auditMeasuresHtml({ ...audit, receipts: [] })).toEqual([]);
    const behind = liveHead({} as never, NOW, false, undefined, null, { ...audit, oldestAgeS: 685, ready: false });
    expect(behind).toContain("Last AWS event");
    expect(behind).toContain(`<span>Reader cycle <time datetime="${ended}"`);
    expect(behind).toContain("<span>Queue wait 11 min (behind)</span>");
  });

  it("carries the same reader audit in the header on /cases and keeps Last AWS event on / when behind", async () => {
    const h = await consoleHarness();
    h.deps.live = new DemoScenario("quiet");
    const nowMs = h.clock.now.getTime();
    h.deps.laneHealth = async () => ({ now_ms: nowMs, receipts: [laneReceipt(nowMs, 4)], latency: [] });
    const liveHeadOf = (body: string) =>
      /<span class="livehead[^"]*" data-livehead>[\s\S]*?<time class="clock" data-clock>[^<]*<\/time><\/span>/.exec(
        body,
      )?.[0] ?? "";
    for (const path of ["/cases", "/posture", "/agents"]) {
      const body = (await h.get(ALICE, path)).body;
      const head = liveHeadOf(body);
      expect(head, path).toContain("Last AWS event");
      expect(head, path).toContain("Reader cycle");
      expect(head, path).toContain("Queue wait 4 s");
    }
    // Behind on Home: Last AWS event stays visible and queue wait is labelled plainly in minutes.
    h.deps.laneHealth = async () => ({ now_ms: nowMs, receipts: [laneReceipt(nowMs, 685)], latency: [] });
    const homeBody = (await h.get(ALICE, "/")).body;
    const homeHead = liveHeadOf(homeBody);
    expect(homeHead).toContain("Last AWS event");
    expect(homeHead).toContain("Reader cycle");
    expect(homeHead).toContain("Queue wait 11 min (behind)");
  });

  it("names the scope of the account watch and of the install's own checks in the rail", () => {
    const healthy = read({
      full: full({ verdict: "healthy", headline: "healthy", slots: { full_ago_s: 300 } as Full["slots"] }),
    });
    const line = healthChrome(healthy).healthHeadline;
    expect(line).toContain("your accounts");
    expect(line).toContain("Warden's install checks pass");
  });
});

describe("Rules, Install and the feature list point at the record they answer from", () => {
  it("opens the live-event reader's health record from a live rule's coverage, and keeps #alarms, #lane and #integrity visible without scripts", async () => {
    expect(LANE_HEALTH_HREF).toBe("/install/reference/health#lane");
    const cell = laneCoverageHtml({ audit: { missing: [] } } as never);
    expect(cell).toContain(`href="${LANE_HEALTH_HREF}"`);
    const h = await consoleHarness();
    h.deps.config.installedScanner = true;
    h.deps.laneHealth = async () => ({ now_ms: h.clock.now.getTime(), receipts: [], latency: [] });
    h.deps.installAlarms = async () => ({
      at: h.clock.now.toISOString(),
      alarms: [{ name: "wardensec-deadman", state: "OK", since: null, pages: true, condition: "Threshold >= 1" }],
    });
    const res = await h.get(ALICE, "/install/reference/health");
    expect(res.status).toBe(200);
    // Targets land outside any closed <details> fold so they are visible on arrival without scripts.
    expect(res.body).toContain('<div class="health-detail" id="health-detail">');
    expect(res.body).not.toContain('<details class="card health-detail"');
    const detailPart = res.body.slice(res.body.indexOf('id="health-detail"'));
    for (const id of ["integrity", "alarms", "lane"]) {
      expect(detailPart, id).toContain(`id="${id}"`);
    }
    expect(dumpViolations(res.body).filter((v) => v.kind === "nested_disclosure")).toEqual([]);
  });

  it("draws the optional features as one table with their explanations folded once, including on installed consoles", async () => {
    const feature = (id: string, state: "on" | "off") => ({
      feature_id: id,
      title: `Feature ${id}`,
      state,
      adds: "Adds a thing.",
      how: "How.",
      price_basis: "basis",
      usd_month: { low: 1, high: 1 },
    });
    const html = featureTable({ features: [feature("a", "off"), feature("b", "on")] } as never);
    expect(html).toContain('<table class="feature-table">');
    expect(html.match(/<tr data-key=/g)).toHaveLength(2);
    expect(html.match(/<details/g)).toHaveLength(1);
    expect(html).not.toContain("f-more");
    for (const installedScanner of [false, true]) {
      const h = await consoleHarness();
      if (installedScanner) h.deps.config.installedScanner = true;
      h.deps.live = new DemoScenario("quiet");
      const footprint = (await h.get(ALICE, "/install/reference/footprint")).body;
      expect(footprint, `installed=${installedScanner}`).toContain('<table class="feature-table">');
      expect(footprint, `installed=${installedScanner}`).not.toContain("f-more");
      expect(footprint, `installed=${installedScanner}`).toContain("<summary>What each feature adds</summary>");
      if (installedScanner) expect(footprint).not.toContain('data-key="bedrock-access"');
    }
  });

  it("opens Install on health and needs, with the reference sections folded under it", () => {
    const v = {
      verdict: '<section id="status"></section>',
      health: '<section class="card" id="needs"></section>',
      state: { genesis: { params: [], hub: { home_region: "us-east-1" } } },
      checks: { installedScanner: true },
      footprintRead: { kind: "none" },
      footprintCosts: null,
    } as unknown as InstallView;
    const body = installBody(v);
    expect(body.indexOf('id="needs"')).toBeLessThan(body.indexOf('<details class="fold install-reference-links">'));
    const folded = body.slice(body.indexOf('<details class="fold install-reference-links">'));
    // Every section is a single click from the heading's row, outside any fold, under its own anchor; the fold below
    // says what each holds.
    const head = body.slice(0, body.indexOf(v.verdict as string));
    expect(head).not.toContain("<details");
    for (const id of ["where", "footprint", "version", "checks", "door", "placement", "parameters", "uninstall"]) {
      const page = id === "where" ? "/install/pieces" : `/install/reference/${id}`;
      expect(head, id).toMatch(new RegExp(`id="${id}">(?:<span id="features">)?<a href="${page}">`));
    }
    expect(folded.match(/class="install-ref-item"/g)).toHaveLength(8);
  });
});

describe("Install's first health action", () => {
  it("comes before Defend context, the tiles, the live-event reader and the delivery evidence", async () => {
    const h = await consoleHarness();
    const body = (await h.get(ALICE, "/install")).body;
    const needs = body.indexOf('<section class="card" id="needs">');
    expect(needs).toBeGreaterThan(-1);
    expect(needs).toBeLessThan(body.indexOf(OBSERVED_WORDS.defend_unread));
    expect(needs).toBeLessThan(body.indexOf('class="tile-row"'));
    expect(needs).toBeLessThan(body.indexOf("<summary>Live-event reader</summary>"));
  });
});

it.each(HEALTH_TILES)("matches the worst linked body row on the $id tile", (tile) => {
  const code = tile.id === "release" ? "IMAGE_UNVERIFIED" : "LANE_STALLED";
  const id = tile.checks[0];
  if (!id) throw new Error("unbound tile");
  const v = read({
    defend_on: true,
    full: full({}, { [id]: { status: tile.selfCodes ? "attention" : "fail" } }),
    self_codes: tile.selfCodes ? [{ code, band: tile.id === "release" ? "critical" : "high" }] : [],
  });
  const body = needsPerson(v);
  const linked = [
    ...body.matchAll(/<li class="need need-(\w+)" data-check="([^"]+)"[^>]*><span class="need-status">([^<]+)/g),
  ].filter((m) => tile.checks.some((key) => key === m[2]));
  expect(linked.map((m) => m[3])).toContain("Failing");
  expect(tileOf(tileRow(v), tile.label)).toContain('class="tile-state">Failing');
});

it.each(HEALTH_TILES)("preserves Look and Cannot tell in the $id tile and linked rows", (tile) => {
  const v = read({ defend_on: true });
  const check = tile.checks[0];
  if (!check) throw new Error("unbound tile");
  const code = tile.id === "release" ? ("IMAGE_UNVERIFIED" as const) : null;
  for (const [kind, word] of [
    ["look", "Look"],
    ["unknown", "Cannot tell"],
  ] as const) {
    const rows = [{ check, kind, text: "Observed check.", act: null, since: null, due: null, code }];
    const body = needsPerson(v, false, [], [], null, null, null, rows);
    expect(body).toContain(`class="need-status">${word}</span> <span class="need-text">Observed check.`);
    const tiles = tileRow(v, null, null, false, null, null, undefined, false, null, rows);
    expect(tileOf(tiles, tile.label)).toContain(`class="tile-state">${word}`);
  }
});

it.each(HEALTH_TILES)("selects the worst of mixed grades in either order on $id", (tile) => {
  const check = tile.checks[0];
  if (!check) throw new Error("missing tile binding");
  const code = tile.id === "release" ? ("IMAGE_UNVERIFIED" as const) : null;
  const v = read({ defend_on: true });
  const mixed = (["look", "unknown", "fail"] as const).map((kind) => ({
    check,
    kind,
    code,
    text: "Observed check.",
    act: null,
    since: null,
    due: null,
  }));
  for (const rows of [mixed, [...mixed].reverse(), mixed.slice(0, 2), mixed.slice(0, 2).reverse()]) {
    const expected = rows.length === 3 ? "Failing" : "Cannot tell";
    expect(needsPerson(v, false, [], [], null, null, null, rows)).toContain(`class="need-status">${expected}`);
    expect(tileOf(tileRow(v, null, null, false, null, null, undefined, false, null, rows), tile.label)).toContain(
      `class="tile-state">${expected}`,
    );
  }
});
