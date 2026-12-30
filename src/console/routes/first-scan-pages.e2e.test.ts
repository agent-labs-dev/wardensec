import { describe, expect, it, vi } from "vitest";
import { stateKeys } from "../../model/manifest.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { liveRun } from "../../run/__fixtures__/live-runs.js";
import { manifestFor } from "../../state/__fixtures__/fakes.js";
import type { TrustedTime } from "../../time/trusted.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { recordsChat } from "../code-chat.js";
import { liveSourceOf } from "../live-source.js";
import type { AdvisoryStatus } from "../model/vulns.js";
import { findingPath } from "../pages/findings.js";
import { consoleReaders } from "../readers.js";
import { START_WORDS } from "../words/start.js";
import { dateTimeWords } from "../words/when.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A fresh install six minutes after its first full scan started, read through the console's own readers and routes:
// Install, Runs, the run's page, Vulnerabilities and Settings say what Now says (the first full scan is running, since
// when, nothing has failed), and the same pages keep their words for a scan that stopped or an install that has read.

const awsAt = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: ms,
  skew_ms: 0,
  now: { early: ms, late: ms },
  skewed: false,
  slow_readings: 0,
});

const MIN = 60_000;
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function runIdAt(ms: number): string {
  let t = ms;
  let head = "";
  for (let i = 0; i < 10; i++) {
    head = CROCKFORD[t % 32] + head;
    t = Math.floor(t / 32);
  }
  return `${head}0000000000000000`;
}

async function consoleOn(estate: ReturnType<typeof makeOfflineEstate>, jobs: () => number) {
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true, edge: true });
  h.clock.now = new Date(estate.clock.now());
  const readers = consoleReaders({
    state: h.state,
    defendOn: () => Promise.resolve(false),
    dashboard: () => h.deps.store.dashboard(),
    nowMs: () => h.clock.now.getTime(),
    awsTime: () => Promise.resolve(awsAt(h.clock.now.getTime())),
    witnessBound: () => Promise.resolve(false),
  });
  h.deps.health = readers.health;
  h.deps.healthDetail = readers.healthDetail;
  h.deps.live = liveSourceOf(h.state);
  h.deps.kube = {
    cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: false, lastScheduleTime: null }),
    activeJobs: () =>
      Promise.resolve(Array.from({ length: jobs() }, (_, i) => ({ name: `wardensec-${i}`, startTime: null }))),
  };
  return h;
}

const text = (html: string) =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, " ");

type H = Awaited<ReturnType<typeof consoleOn>>;

async function startMarker(h: H, at: number): Promise<string> {
  const run_id = runIdAt(at);
  await h.state.putRunStart({
    v: 1,
    run_id: run_id as never,
    instance_id: h.deps.config.config.instance_id,
    started: new Date(at).toISOString(),
    trigger: "scheduled",
    pod_name: "wardensec-29000000-abcde",
  });
  return run_id;
}

// The fetch function tried once, at the scan's start, and the feed's signing authority was refused.
function refusedOnce(at: number): AdvisoryStatus {
  return {
    last_fetch_ms: null,
    source: "wardensec_ai",
    delegation_until_ms: null,
    failing_since_ms: at,
    last_error: "rejected",
    last_attempt_ms: at,
    mode: "live",
    rejected: { kind: "delegation", check: "delegation_key", since_ms: at },
  };
}

/** The starting state: one start marker, an active Job, six and a half minutes in. */
async function starting(jobs: () => number = () => 1) {
  const estate = makeOfflineEstate();
  const h = await consoleOn(estate, jobs);
  const started = h.clock.now.getTime() + 2 * MIN;
  const runId = await startMarker(h, started);
  h.clock.now = new Date(started + 6.5 * MIN);
  h.deps.advisoryStatus = () => Promise.resolve(refusedOnce(started + 30_000));
  const clock = `${new Date(started).toISOString().slice(11, 16)} UTC`;
  return { h, started, runId, clock };
}

it("keeps the timed start and a GET retry when run history is denied", async () => {
  const { h, runId, clock } = await starting();
  h.state.getDashboardHistory = () => Promise.reject(new Error("Denied"));
  for (const viewer of [VIEWER, ALICE]) {
    const page = await h.get(viewer, "/runs");
    expect(page.status).toBe(200);
    expect(page.body).toContain(`href="/runs/${runId}"`);
    expect(text(page.body)).toContain(clock);
    expect(text(page.body)).toContain("The run history read failed at");
    expect(page.body).toContain('href="/runs">Retry runs</a>');
    expect(page.body).not.toContain("No scans yet");
  }
});

it("keeps the time of a confirmed first start when later listing is denied", async () => {
  const { h, started } = await starting();
  await h.get(VIEWER, "/cases");
  h.state.listRuns = () => Promise.reject(Object.assign(new Error("Denied"), { name: "AccessDenied" }));
  const page = await h.get(VIEWER, "/cases");
  const display = text(page.body);
  expect(page.status).toBe(200);
  expect(display).toContain("The run list read failed at");
  expect(display).toContain("The source denied the read.");
  expect(display).toContain(`Last confirmed start. First scan started at ${dateTimeWords(started)}`);
  expect(page.body).toContain('href="/cases">Retry cases</a>');
  expect(display).not.toContain("No case yet");
});

it("keeps the earlier scan board and its end time when the latest read fails", async () => {
  const { h } = await starting();
  const input = dashboardInput();
  const board = { ...input, run: { ...input.run, instance_id: h.state.instance_id } };
  let failed = false;
  h.deps.store.dashboard = () => (failed ? Promise.reject(new Error("Denied")) : Promise.resolve(board));
  expect((await h.get(VIEWER, "/overview")).status).toBe(200);
  failed = true;
  const page = await h.get(VIEWER, "/overview");
  expect(page.status).toBe(200);
  expect(text(page.body)).toContain("Showing the earlier board from the scan that ended at 10 Sep 2026, 06:04 UTC.");
  expect(page.body).toContain('href="/overview">Retry this page</a>');
  expect(page.body).not.toContain("has not finished a scan");
});

it("shows a known run from an older history and counts a malformed row once", async () => {
  const { h, runId } = await starting();
  const saved = dashboardInput().history.runs[0];
  if (saved === undefined) throw new Error("missing saved summary");
  const { estate: _estate, shadow: _shadow, ...counts } = saved.counts;
  const historical = { ...saved, run_id: runId, counts: { ...counts, later_field: true } };
  await h.state.putBytes(
    stateKeys.dashboardHistory(h.state.scope),
    Buffer.from(JSON.stringify({ schema_version: 1, runs: [historical, { run_id: "" }] })),
    "application/json",
  );
  const page = await h.get(VIEWER, "/runs");
  expect(page.status).toBe(200);
  expect(page.body).toContain(`href="/runs/${runId}"`);
  expect(text(page.body).match(/1 record could not be shown/g)).toHaveLength(1);
  expect(page.body).not.toContain("The run history read failed");
});

it("keeps known finding rows in both published board shapes beside a malformed row", async () => {
  const { h } = await starting();
  const input = dashboardInput();
  const first = input.findings[0];
  if (first === undefined) throw new Error("missing sample finding");
  const { console_dns_unchecked: _dns, ...older } = input;
  for (const board of [older, { ...older, console_dns_unchecked: true }]) {
    await h.state.putBytes(
      stateKeys.dashboardCurrent(h.state.scope),
      Buffer.from(
        JSON.stringify({
          ...board,
          run: { ...input.run, instance_id: h.state.instance_id },
          findings: [{ ...first, later_field: true }, { fid: "invalid" }],
        }),
      ),
      "application/json",
    );
    const page = await h.get(VIEWER, "/findings");
    expect(page.status).toBe(200);
    expect(page.body).toContain(`href="${findingPath(first.fid)}"`);
    expect(text(page.body).match(/1 record could not be shown/g)).toHaveLength(1);
  }
});

it("reads the published case snapshots with and without the optional exposure counts", async () => {
  const { h, started } = await starting();
  const scenario = new DemoScenario("suspected", { wall: () => started });
  const snapshot = await scenario.snapshot();
  const first = snapshot.cases[0];
  if (first === undefined) throw new Error("missing sample case");
  const { exposed_count: _exposed, blast_radius, ...older } = first;
  const { observed_count: _observed, ...radius } = blast_radius;
  for (const one of [
    { ...older, blast_radius: radius },
    { ...older, blast_radius: { ...radius, observed_count: 1 }, exposed_count: 1 },
  ]) {
    h.deps.live = {
      version: () => Promise.resolve(snapshot.version),
      snapshot: () => Promise.resolve({ ...snapshot, cases: [one] }),
    };
    const response = await h.get(VIEWER, "/cases");
    expect(response.status).toBe(200);
    expect(response.body).toContain(one.case_id);
    expect(text(response.body)).not.toContain("Record of cases not read");
  }
});

it("keeps the first scan's wait on Home, Cases and Vulnerabilities", async () => {
  const { h, clock } = await starting();
  for (const path of ["/", "/cases", "/vulnerabilities"]) {
    const page = await h.get(ALICE, path);
    expect(page.status, path).toBe(200);
    const main = text(page.body.slice(page.body.indexOf("<main"), page.body.indexOf("</main>")));
    expect(main, path).toContain(clock);
    expect(main, path).not.toMatch(/nothing found|all quiet|top risks/i);
  }
});

describe("the first full scan running, on Install", () => {
  it("opens with the start Now names: running since when, nothing failed, the verdict written when it ends", {
    timeout: 120_000,
  }, async () => {
    const { h, clock } = await starting();
    const page = text((await h.get(ALICE, "/install")).body);
    expect(page).toContain(`Warden is starting: its first full scan has been running since ${clock}, for 6 min 30 s.`);
    expect(page).toContain("Nothing has failed. The first health result is written when it ends.");
    expect(page).toContain("The first full scan fills this in when it ends.");
    expect(page).not.toContain("Warden cannot tell yet whether it is watching");
  });

  it("says the full run is running since its start, and the change check is not due yet", {
    timeout: 120_000,
  }, async () => {
    const { h, clock } = await starting();
    const body = (await h.get(ALICE, "/install")).body;
    const full = /<a class="tile[^"]*"[^>]*><span class="tile-name">Full run<\/span>(.*?)<\/a>/.exec(body)?.[1] ?? "";
    expect(text(full)).toContain("Running");
    expect(text(full)).toContain(`since ${clock}`);
    expect(text(full)).not.toContain("Not due yet");
    const change = /<span class="tile-name">Change check<\/span>(.*?)<\/a>/.exec(body)?.[1] ?? "";
    expect(text(change)).toContain("Not due yet");
  });

  it("asks nothing of the person on This console while the first scan runs, and names the running scan", {
    timeout: 120_000,
  }, async () => {
    const { h, clock } = await starting();
    const body = (await h.get(ALICE, "/install")).body;
    const row = (id: string) => text(new RegExp(`<tr data-row="${id}">(.*?)</tr>`).exec(body)?.[1] ?? "");
    for (const id of ["S3", "S4"]) {
      expect(row(id), id).not.toContain("needs you");
      expect(row(id), id).toContain(`running since ${clock}`);
    }
    expect(row("S3")).not.toContain("No run has written a record yet");
    expect(row("S4")).not.toContain("No run has finished yet");
  });

  it("says a refused fetch once, as a fact with what it means, and not under Needs a person", {
    timeout: 120_000,
  }, async () => {
    const { h, clock } = await starting();
    const body = (await h.get(ALICE, "/install")).body;
    const page = text(body);
    const needs = text(/<section class="card" id="needs">(.*?)<\/section>/.exec(body)?.[1] ?? "");
    expect(needs).not.toContain("advisory list");
    expect(needs).not.toContain("cannot say what needs a person");
    expect(needs).toContain("Nothing has failed");
    const fetch = `Warden tried to fetch the advisory list once, at ${clock}`;
    expect(page.split(fetch).length - 1).toBe(1);
    expect(page).toContain(
      "Until a list is accepted, vulnerability findings are not matched against the vendor's list of known flaws.",
    );
    const intel = /<span class="tile-name">Intelligence<\/span>(.*?)<\/a>/.exec(body)?.[1] ?? "";
    expect(text(intel)).not.toContain("Look");
  });
});

describe("the first full scan running, on Runs and its page", () => {
  it("lists the running scan with one plain status, and says a scan is running beside Run a scan now", {
    timeout: 120_000,
  }, async () => {
    const { h, clock } = await starting();
    const body = (await h.get(ALICE, "/runs")).body;
    const page = text(body);
    expect(page).not.toContain("Job");
    expect(page).not.toContain("has not written its record yet");
    const row = /<tbody><tr>(.*?)<\/tr>/.exec(body)?.[1] ?? "";
    // The state column says running; the sentence spans the columns it speaks for, Alerts among them.
    expect(text(/<td data-label="State">(<span class="state[^"]*">.*?<\/span>)<\/td>/.exec(row)?.[1] ?? "")).toContain(
      "running",
    );
    expect(row).toMatch(/colspan="4"/);
    const card = text(/<h2>Run a scan now<\/h2>(.*?)<\/section>/.exec(body)?.[1] ?? "");
    expect(card).toContain("A full scan is running now, since ");
    expect(card).toContain(`${clock}.`);
  });

  it("describes the running scan in the present tense, with no failure words", { timeout: 120_000 }, async () => {
    const { h, runId, clock } = await starting();
    const page = text((await h.get(ALICE, `/runs/${runId}`)).body);
    expect(page).toContain(`It started at`);
    expect(page).toContain(`is running: for 6 min 30 s so far.`);
    expect(page).toContain("(the first full scan after install)");
    expect(page).not.toContain("(scheduled)");
    for (const word of [
      "manifest",
      "CronJob",
      "Job",
      "pod",
      "push",
      "This run left no record of its coverage",
      "No post record",
      "did not finish writing its record",
    ]) {
      expect(page, word).not.toContain(word);
    }
    expect(page).toContain(clock);
  });
});

describe("the first full scan running, on Vulnerabilities", () => {
  it("Vulnerabilities says the first scan reads the software", { timeout: 120_000 }, async () => {
    const { h, clock } = await starting();
    const page = text((await h.get(ALICE, "/vulnerabilities")).body);
    expect(page).not.toContain("The next scheduled run reads it");
    expect(page).toContain(`The first full scan, running since ${clock}, reads it`);
  });
});

// Outside the starting state every one of these pages keeps its words.
describe("a scan that stopped, and an install that has read, keep their words", () => {
  it("shows a saved terminal failure without a board even while the runtime still reports an active task", async () => {
    const { h, runId } = await starting(() => 1);
    await h.state.putManifest(manifestFor(runId as never, { instance_id: h.state.instance_id, state: "FAILED" }));
    const saved = dashboardInput().history.runs[0];
    if (saved === undefined) throw new Error("missing saved summary");
    await h.state.putDashboardHistory({
      schema_version: 1,
      runs: [{ ...saved, run_id: runId, state: "FAILED" }],
    });
    for (const url of ["/install", "/runs", `/runs/${runId}`]) {
      const page = text((await h.get(ALICE, url)).body);
      expect(page, url).not.toContain("Warden is starting");
      expect(page, url).not.toContain("A full scan is running now");
      if (url !== "/install") expect(page.toLowerCase(), url).toContain("failed");
    }
  });

  it("a stopped first scan: the cannot-tell line, the failure words on Runs and the run's page", {
    timeout: 120_000,
  }, async () => {
    const { h, runId } = await starting(() => 0);
    const install = text((await h.get(ALICE, "/install")).body);
    expect(install).toContain("No health result has been recorded.");
    expect(install).not.toContain("Warden is starting");
    expect(install).toContain("needs you");
    const runs = text((await h.get(ALICE, "/runs")).body);
    expect(runs).toContain("Stopped before it wrote its run summary");
    expect(runs).not.toContain("A full scan is running now");
    const run = text((await h.get(ALICE, `/runs/${runId}`)).body);
    expect(run).toContain("stopped before it wrote its run summary");
    expect(run).toContain("No run summary: the scan did not finish writing its record.");
  });

  it("keeps scan history distinct from waiting when a completed run has no board", async () => {
    const { h, runId } = await starting(() => 0);
    await h.state.putManifest(manifestFor(runId as never, { instance_id: h.state.instance_id, state: "COMPLETE" }));
    for (const path of ["/cases", "/chat", "/findings", "/overview"]) {
      const page = await h.get(VIEWER, path);
      expect(page.status, path).toBe(200);
      expect(text(page.body), path).toContain("Runs has scan records.");
      expect(text(page.body), path).not.toContain("No full scan has finished yet");
    }
  });

  it("past the Job's deadline the marker is a run that stopped, whatever the cluster says", {
    timeout: 120_000,
  }, async () => {
    const { h, started } = await starting();
    h.clock.now = new Date(started + 61 * MIN);
    const install = text((await h.get(ALICE, "/install")).body);
    expect(install).not.toContain("Warden is starting");
    expect(text((await h.get(ALICE, "/vulnerabilities")).body)).toContain("The next scheduled run reads it");
  });

  it("an install whose first full scan finished: no start words on Install, Runs or Vulnerabilities", {
    timeout: 120_000,
  }, async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    const h = await consoleOn(estate, () => 0);
    h.clock.now = new Date(estate.clock.now() + 2 * MIN);
    for (const url of ["/install", "/runs"]) {
      const page = text((await h.get(ALICE, url)).body);
      expect(page, url).not.toContain("Warden is starting");
      expect(page, url).not.toContain("running since");
      expect(page, url).not.toContain("A full scan is running now");
    }
  });
});

it("gives Chat the same running first scan as Cases and Findings", {
  timeout: 120_000,
}, async () => {
  const { h, clock } = await starting();
  h.deps.recordsChat = recordsChat(h.deps);
  const [chat, cases, findings] = await Promise.all(["/chat", "/cases", "/findings"].map((url) => h.get(ALICE, url)));
  for (const page of [chat, cases]) expect(text(page?.body ?? "")).toContain(START_WORDS.page(clock));
  // Findings says the same start in its own short words.
  expect(text(findings?.body ?? "")).toContain(
    `Your first scan is running. Findings appear when it ends. It started at ${clock}.`,
  );
  const panel = chat?.body.match(/<section class="chat chat-page[\s\S]*?<\/section>/)?.[0] ?? "";
  expect(text(panel)).toContain(`${START_WORDS.page(clock)} ${START_WORDS.chat_running}`);
  expect(panel).toContain('class="chat-form"');
  expect(panel).toContain("data-ask");
  expect(panel).toContain("first full scan has been running");
  expect(panel).not.toContain("did not publish");
  expect(panel).not.toContain('href="/findings"');
});
