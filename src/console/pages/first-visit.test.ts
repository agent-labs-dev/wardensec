import { AsyncLocalStorage } from "node:async_hooks";
import { describe, expect, it } from "vitest";
import { type FreshOptions, freshConsole } from "../../../tools/console-fresh.js";
import { stateKeys } from "../../model/manifest.js";
import { RunId } from "../../model/primitives.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { alarmNameOf } from "../../obs/plane.js";
import { baselineFacts } from "../../posture/__fixtures__/posture.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import {
  demoContainRead,
  demoEstateChange,
  demoInventory,
  demoLaneRead,
  demoTelemetry,
} from "../__fixtures__/demo-install.js";
import { demoUlid } from "../__fixtures__/demo-plans.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { everySection } from "../__fixtures__/settings-pages.js";
import { NOW } from "../__fixtures__/signing.js";
import { unit as matrixUnit, model as matrixVulns } from "../__fixtures__/vulns.js";
import { FIRST_RUN_FAILED_READ_WORDS } from "../first-scan.js";
import { NOT_RUNNING_WORDS } from "../model/cases.js";
import { codeOfTitle } from "../model/own-health.js";
import { CONSOLE_READ_BY_ID, registeredMethodsForGroup } from "../model/read-model.js";
import { FIRST_RUN_SENTENCES, START_WORDS } from "../words/start.js";
import { dateTimeWords, dateWords } from "../words/when.js";

// What a customer sees the first time they open the console: the first signature is done, one approver is in, and
// nothing has run. Every reader is the deployed console's own over an empty state bucket (tools/console-fresh.ts).

async function visit(defend = false) {
  const c = await freshConsole({ defend, wall: () => NOW.getTime() });
  const get = async (who: "alice" | "viewer", url: string) => {
    const r = await c.serve({ method: "GET", url, headers: { cookie: `wardensec_local_as=${who}` }, body: "" });
    return { status: r.status, body: typeof r.body === "string" ? r.body : Buffer.from(r.body).toString("utf8") };
  };
  return { c, get };
}

const PAGES = [
  "/",
  "/cases",
  "/defend",
  "/chat",
  "/posture",
  "/vulnerabilities",
  "/vulnerabilities/where",
  "/findings",
  "/rules",
  "/agents",
  "/runs",
  "/ledger",
  "/settings",
  "/install",
  "/harden",
  "/needs",
  "/pending",
  "/overview",
  "/assurance",
];

const text = (html: string): string =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ");

const FIRST_RUN_PAGES = [
  "/",
  "/cases",
  "/chat",
  "/findings",
  "/vulnerabilities",
  "/vulnerabilities/where",
  "/runs",
  "/install",
  "/needs",
  "/assurance",
  "/settings",
  "/overview",
];

it("shows no failed-read wording on the healthy first-run pages", { timeout: 120_000 }, async () => {
  const states: Record<string, FreshOptions> = {
    empty: {},
    running: { startedAgoMs: 6 * 60_000 },
    completed: { ended: { agoMs: 3 * 60_000, reported: true } },
  };
  const matches: string[] = [];
  for (const [state, options] of Object.entries(states)) {
    const console = await freshConsole({ ...options, wall: () => NOW.getTime() });
    const { deps, clock } = console.harness;
    const at = clock.now.toISOString();
    const now = clock.now.getTime();
    const confirmed = { confirmed: 1, pending: 0 };
    deps.installAlarms = () =>
      Promise.resolve({
        at,
        alarms: [{ name: alarmNameOf("deadman_full"), state: "OK", since: null, pages: true, condition: null }],
      });
    deps.installTopics = () => Promise.resolve({ at, pager: confirmed, notice: confirmed });
    deps.defendDeployment = () => Promise.resolve({ at_ms: now, record: null, stacks: "absent", since_ms: null });
    deps.hubParameterStack = () =>
      Promise.resolve({
        retryAt: now + 30_000,
        checks: {
          hub: { verified: true },
          edge: { verified: true },
          gate: { verified: true },
          cluster: { verified: true },
        },
      });
    deps.advisoryStatus = () => Promise.resolve({ last_fetch_ms: null, source: null, delegation_until_ms: null });
    // The offline estate also supplies a configured-CRD failure scenario. This walk uses a healthy first scan.
    if (options.ended !== undefined) {
      const board = await deps.store.dashboard();
      if (board === null) throw new Error("the completed scan did not publish a board");
      deps.store.dashboard = () =>
        Promise.resolve({
          ...board,
          findings: board.findings.filter((row) => codeOfTitle(row.title) !== "CRD_GROUPS_UNREADABLE"),
        });
    }
    for (const path of FIRST_RUN_PAGES) {
      const page = await console.serve({
        method: "GET",
        url: path,
        headers: { cookie: "wardensec_local_as=alice" },
        body: "",
      });
      expect(page.status, `${state} ${path}`).toBe(200);
      const rendered = text(page.body.toString());
      for (const hit of rendered.matchAll(new RegExp(FIRST_RUN_FAILED_READ_WORDS.source, "gi"))) {
        const at = hit.index;
        matches.push(`${state} ${path}: ${rendered.slice(Math.max(0, at - 65), at + 70)}`);
      }
    }
  }
  expect(matches).toEqual([]);
});

// Reader labels and watched methods are generated directly from CONSOLE_READ_REGISTRY (model/read-model.ts).
// Adding a read to the registry automatically adds a fault-injection cell without editing a list here.

// Fixture evidence can be visible as a name, an identifier or a formatted record time.
const EVIDENCE_KEYS =
  /^(?:title|name|label|subject|run_id|case_id|started|finished|as_of|started_at|updated_at|expires_at|signed_on|observed_at|scannerMemoryRequest)$/;

function collectEvidence(value: unknown, evidence: Set<string>, key = "", seen = new WeakSet<object>()): void {
  if (typeof value === "string" && EVIDENCE_KEYS.test(key) && value.length >= 7) {
    evidence.add(value);
    if (/^\d{4}-\d{2}-\d{2}T/.test(value)) {
      const ms = Date.parse(value);
      if (Number.isFinite(ms)) evidence.add(dateTimeWords(ms));
    }
  } else if (typeof value === "object" && value !== null && !seen.has(value)) {
    seen.add(value);
    for (const [field, entry] of Object.entries(value)) collectEvidence(entry, evidence, field, seen);
  }
}

/**
 * Discover the fixture's asynchronous display reads while the real routes render. A reader added
 * to a display port is picked up without adding a page/reader pair here.
 */
function observeDisplayReads(deps: Awaited<ReturnType<typeof freshConsole>>["harness"]["deps"]) {
  const called = new Set<string>();
  let fail: string | undefined;
  let errorName: "AccessDenied" | "TimeoutError" = "AccessDenied";
  const failed = new Set<string>();
  const evidence = new Map<string, Set<string>>();
  const insideRead = new AsyncLocalStorage<boolean>();

  function watch(group: string, target: object | undefined, keys: readonly string[]) {
    if (target === undefined) return;
    for (const key of keys) {
      const read = Reflect.get(target, key);
      if (typeof read !== "function") continue;
      Reflect.set(target, key, function (this: object, ...args: unknown[]) {
        if (key === "getJson" && args[1] !== stateKeys.dashboardCurrent(deps.store.state.scope)) {
          return Reflect.apply(read, this ?? target, args);
        }
        const name = group + (key === "getJson" ? "recoverBoard" : key);
        if (insideRead.getStore()) return Reflect.apply(read, this ?? target, args);
        if (fail === name) {
          failed.add(name);
          return Promise.reject(Object.assign(new Error("Fixture read failed"), { name: errorName }));
        }
        const result = insideRead.run(true, () => Reflect.apply(read, this ?? target, args));
        if (!(result instanceof Promise)) return result;
        called.add(name);
        return result.then((value: unknown) => {
          if (fail === undefined) {
            const words = evidence.get(name) ?? new Set<string>();
            collectEvidence(value, words);
            evidence.set(name, words);
          }
          return value;
        });
      });
    }
  }

  // Generated from CONSOLE_READ_REGISTRY: every display read registered in the read model is watched here.
  watch("", deps, registeredMethodsForGroup(""));
  watch("store.", deps.store, registeredMethodsForGroup("store."));
  watch("state.", deps.store.state, [
    ...registeredMethodsForGroup("state.").filter((m) => m !== "recoverBoard"),
    "getJson",
  ]);
  watch("kube.", deps.kube, registeredMethodsForGroup("kube."));
  watch("live.", deps.live, registeredMethodsForGroup("live."));
  watch("vulnerability.", deps.vulnDetail, registeredMethodsForGroup("vulnerability."));
  watch("uninstall.", deps.uninstall, registeredMethodsForGroup("uninstall."));
  watch("authority.", deps.authority, registeredMethodsForGroup("authority."));
  return {
    called,
    failed,
    evidence,
    failOn(name: string | undefined, cause: "AccessDenied" | "TimeoutError" = "AccessDenied") {
      fail = name;
      errorName = cause;
    },
  };
}

it("keeps independent reads when a first-run page loses one display source", { timeout: 900000 }, async () => {
  const failures: string[] = [];
  const coverage = new Set<string>();
  let cells = 0;
  let timeoutCells = 0;
  let retainedChecks = 0;
  const sentinelReads = new Set<string>();
  for (const state of ["empty", "ordinary", "running", "setup", "historical", "completed"] as const) {
    const c = await freshConsole({
      wall: () => NOW.getTime(),
      ...(state === "completed"
        ? { ended: { agoMs: 3 * 60_000, reported: true }, firstScan: { liveRecord: true } }
        : {}),
    });
    const { deps, state: stored } = c.harness;
    const planted = new Map<string, readonly string[]>();
    const product = { key: `p-${"d".repeat(32)}`, label: "Cardamom web server", ecosystem: "platform", resources: 1 };
    if (state === "ordinary" || state === "setup") {
      const sample = dashboardInput();
      const finding = sample.findings.find((row) => row.severity === "high");
      if (finding === undefined) throw new Error("missing matrix finding");
      const board = {
        ...sample,
        findings: [{ ...finding, title: "The Amber storage finding" }],
        run: { ...sample.run, state: "COMPLETE", finished: "2026-09-12T09:56:00Z", instance_id: stored.instance_id },
        ...(state === "setup" ? { setup_open_since: "2026-09-12T09:03:00Z" } : {}),
      };
      const history = {
        ...sample.history,
        runs: sample.history.runs.map((row) => ({ ...row, coverage_line: "Basil history record" })),
      };
      deps.store.dashboard = () => Promise.resolve(board);
      if (state === "ordinary") {
        const changeRunId = RunId.parse(demoUlid(Date.parse("2026-09-12T09:58:00Z"), "matrix change check"));
        const firstRun = sample.history.runs[0];
        if (firstRun === undefined) throw new Error("missing matrix history run");
        const changeBoard = {
          ...board,
          run: {
            ...board.run,
            run_id: changeRunId,
            started: "2026-09-12T09:58:00Z",
            finished: "2026-09-12T09:59:00Z",
            state: "COMPLETE" as const,
          },
          findings: [
            {
              ...finding,
              fid: "f/2222222222",
              severity: "medium" as const,
              state: "NEW" as const,
              title: "The Clove change-check finding",
              first_seen: "2026-09-12T09:58:00Z",
              last_seen: "2026-09-12T09:59:00Z",
            },
          ],
        };
        deps.store.hourly = () =>
          Promise.resolve({
            history: {
              schema_version: 1,
              runs: [{ ...firstRun, run_id: changeRunId, started: "2026-09-12T09:58:00Z", state: "COMPLETE" }],
            },
            board: changeBoard,
          });
        planted.set("store.hourly", ["Clove change-check finding"]);
      }
      stored.getDashboardHistory = () => Promise.resolve(history);
      stored.listRuns = () =>
        Promise.resolve([{ run_id: RunId.parse(board.run.run_id), started: true, manifest: true, post: false }]);
      deps.assurance = () => Promise.resolve(baselineFacts({ signed_on: "2026-09-04" }));
      const inventory = demoInventory(NOW.getTime() - 19 * 60_000, false);
      deps.footprint = () =>
        Promise.resolve({
          ...inventory,
          at: "2026-09-12T09:41:00Z",
          totals: { ...inventory.totals, usd_month_fixed: 41.27 },
        });
      deps.vulnsState = () =>
        Promise.resolve({
          kind: "model",
          model: matrixVulns({ units: [matrixUnit(1, { subject: "Saffron worker image" })] }),
        });
      deps.vulnDetail = {
        advisory: () => Promise.resolve(null),
        resource: () => Promise.resolve(null),
        products: () =>
          Promise.resolve([product, { ...product, key: `p-${"e".repeat(32)}`, label: "Cinnamon utility image" }]),
        where: (key) =>
          Promise.resolve(
            key === product.key
              ? {
                  product,
                  rows: [
                    {
                      handle: null,
                      name: "Nutmeg product host",
                      kind: "instance",
                      version: "6.4.89",
                      reported_by: "Package manager",
                      matched: 1,
                    },
                  ],
                  unread: 0,
                }
              : null,
          ),
      };
      planted.set("store.dashboard", ["Amber storage finding", "12 Sep 2026, 09:56 UTC"]);
      planted.set("state.getDashboardHistory", ["Basil history record"]);
      planted.set("assurance", ["2026-09-04"]);
      planted.set("footprint", ["41.27", "12 Sep 2026, 09:41 UTC"]);
      planted.set("vulnsState", ["Saffron worker image"]);
      // The product name also belongs to the location answer. Its own distinct inventory evidence is the picker entry.
      planted.set("vulnerability.products", ["Cinnamon utility image"]);
      planted.set("vulnerability.where", ["Nutmeg product host", "6.4.89"]);
    }
    if (state === "setup") {
      const at = "2026-09-12T09:22:00Z";
      const initial = await new DemoScenario("suspected", { wall: () => NOW.getTime() }).snapshot();
      const snapshot = {
        ...initial,
        features: initial.features.map((feature, i) => ({ ...feature, title: `Juniper runtime feature ${i + 1}` })),
      };
      planted.set(
        "live.snapshot",
        snapshot.features.map((feature) => feature.title),
      );
      deps.live = {
        version: () => Promise.resolve(snapshot.version),
        snapshot: () => Promise.resolve(snapshot),
      };
      const lane = demoLaneRead(Date.parse(at), snapshot);
      deps.laneHealth = () => Promise.resolve(lane);
      deps.containTimelines = () => Promise.resolve(demoContainRead(Date.parse("2026-09-12T09:33:00Z"), snapshot));
      deps.estateChange = (window) => Promise.resolve({ ...demoEstateChange(window), first_privileged_uses: 197 });
      deps.healthDetail = () =>
        Promise.resolve({
          scannerMemoryRequest: "193Mi",
          runs: demoTelemetry(Date.parse("2026-09-12T09:48:00Z")),
          self: null,
        });
      planted.set("healthDetail", ["193Mi"]);
      planted.set("estateChange", ["197"]);
      deps.installAlarms = () =>
        Promise.resolve({
          at,
          alarms: [{ name: alarmNameOf("deadman_full"), state: "OK", since: null, pages: true, condition: null }],
        });
      deps.installTopics = () =>
        Promise.resolve({
          at: "2026-09-12T09:23:00Z",
          pager: { confirmed: 2, pending: 0 },
          notice: { confirmed: 3, pending: 0 },
        });
      planted.set("installAlarms", ["12 Sep 2026, 09:22 UTC"]);
      planted.set("installTopics", ["12 Sep 2026, 09:23 UTC"]);
      planted.set("defendDeployment", ["2026-09-12T09:26:00.000Z", "12 Sep 2026, 09:26 UTC"]);
      deps.defendDeployment = () =>
        Promise.resolve({ at_ms: Date.parse("2026-09-12T09:26:00Z"), stacks: "absent", record: null, since_ms: null });
      deps.hubParameterStack = () =>
        Promise.resolve({ retryAt: NOW.getTime() + 30_000, checks: { hub: { verified: true } } });
    }
    const started = NOW.getTime() - 6 * 60_000;
    if (state === "running") {
      const at = new Date(started).toISOString();
      await stored.putRunStart({
        v: 1,
        run_id: RunId.parse(demoUlid(started - 21_000, "matrix first full scan")),
        instance_id: stored.instance_id,
        started: at,
        trigger: "scheduled",
      });
      if (deps.kube === undefined) throw new Error("missing scan runtime fixture");
      deps.kube.activeJobs = () =>
        Promise.resolve([{ name: "wardensec-scan", startTime: new Date(started - 43_000).toISOString() }]);
    }
    const sample = dashboardInput();
    const firstFinding = sample.findings[0];
    // A row names the thing and says what is wrong with it, and does not repeat the title of the check.
    const earlierName = "rosemary-archived";
    const earlierFinding =
      firstFinding === undefined
        ? undefined
        : { ...firstFinding, resources: [{ type: "AWS::S3::Bucket", handle: "h9", name: earlierName }] };
    if (state === "historical") {
      if (earlierFinding === undefined) throw new Error("missing historical finding fixture");
      planted.set("state.recoverBoard", [earlierName, dateTimeWords(Date.parse(sample.run.finished))]);
      await stored.putBytes(
        stateKeys.dashboardCurrent(stored.scope),
        Buffer.from(
          JSON.stringify({
            ...sample,
            run: { ...sample.run, instance_id: stored.instance_id },
            findings: [{ ...earlierFinding, later_field: true }],
          }),
        ),
        "application/json",
      );
    }

    const asOf = "2026-09-12T09:00:00.000Z";
    if (state !== "completed")
      deps.health = () =>
        Promise.resolve(
          state !== "ordinary" && state !== "setup"
            ? null
            : {
                full: { ...healthVerdict("full"), as_of: asOf },
                integrity: { ...healthVerdict("integrity"), as_of: asOf },
                reads: { ok: 900, wanted: 900, unwatched: 0 },
                defend_on: false,
              },
        );
    // In the recorded fixture, hold the stored record times for assertions about dated earlier evidence.
    const completedBoard = state === "completed" ? await deps.store.dashboard() : null;
    if (completedBoard !== null) {
      const finding = completedBoard.findings[0];
      if (finding === undefined) throw new Error("missing recorded finding fixture");
      const board = {
        ...completedBoard,
        findings: [{ ...finding, title: "The Marjoram recorded finding" }, ...completedBoard.findings.slice(1)],
      };
      deps.store.dashboard = () => Promise.resolve(board);
      planted.set("store.dashboard", ["Marjoram recorded finding", dateTimeWords(Date.parse(board.run.finished))]);
      const footprint = demoInventory(NOW.getTime() - 16 * 60_000, false);
      deps.footprint = () =>
        Promise.resolve({
          ...footprint,
          at: "2026-09-12T09:44:00Z",
          totals: { ...footprint.totals, usd_month_fixed: 59.37 },
        });
      planted.set("footprint", ["59.37", "12 Sep 2026, 09:44 UTC"]);
      const licence = await deps.license?.();
      if (licence?.status.license !== undefined) {
        const expires_at = "2027-02-17T08:16:00.000Z";
        const owned = { ...licence.status.license, expires_at };
        deps.license = () => Promise.resolve({ ...licence, status: { ...licence.status, license: owned } });
        planted.set("license", [dateWords(Date.parse(expires_at))]);
      }
    }
    const completedHealth = state === "completed" ? await deps.health?.() : null;
    const boardTime =
      state === "historical"
        ? dateTimeWords(Date.parse(sample.run.finished))
        : completedBoard == null
          ? "12 Sep 2026, 09:56 UTC"
          : dateTimeWords(Date.parse(completedBoard.run.finished));
    const healthTime =
      completedHealth == null ? "12 Sep 2026, 09:00 UTC" : dateTimeWords(Date.parse(completedHealth.full.as_of));
    const reads = observeDisplayReads(deps);
    const get = (url: string) =>
      c.serve({
        method: "GET",
        url,
        headers: { cookie: `wardensec_local_as=${state === "setup" || state === "completed" ? "alice" : "viewer"}` },
        body: "",
      });
    const pages = state === "historical" ? ["/findings"] : FIRST_RUN_PAGES;
    for (const path of pages) {
      reads.called.clear();
      reads.evidence.clear();
      reads.failOn(undefined);
      const url = state === "ordinary" && path === "/vulnerabilities/where" ? `${path}?p=${product.key}` : path;
      const baseline = await get(url);
      expect(baseline.status, `${state} ${path}`).toBe(200);
      expect(baseline.body.toString(), `${state} ${path} baseline`).not.toContain('aria-label="Read failures"');
      const original = text(baseline.body.toString());
      if (state === "running" && path === "/overview")
        expect(original).toContain("first full scan has been running since 09:54 UTC");
      if (state === "historical") expect(original).toContain(earlierName);
      const currentHealthy = baseline.body.toString().includes('data-shell-state="working"');
      const sources = [...reads.called].sort();
      const visible = new Map<string, string[]>();
      for (const [source, words] of reads.evidence) {
        const others = [...reads.evidence].filter(([name]) => name !== source).map(([, values]) => values);
        visible.set(
          source,
          [...(planted.get(source) ?? words)].filter(
            (word) => original.includes(word) && !others.some((values) => values.has(word)),
          ),
        );
      }
      for (const [source, words] of visible) {
        if (words.length !== 0) sentinelReads.add(source);
      }
      for (const name of sources) {
        reads.failed.clear();
        const timedOut = state === "ordinary" && path === "/overview" && name === "footprint";
        reads.failOn(name, timedOut ? "TimeoutError" : "AccessDenied");
        if (timedOut) timeoutCells++;
        const response = await get(url);
        if (name === "store.earlierChangeBoards" && !reads.failed.has(name)) {
          // A change check never changes once it ended, so what an earlier page read of it stands: the same number.
          const needs = (html: string) => /data-needs-you="(\d+)"/.exec(html)?.[1];
          expect(needs(response.body.toString()), `${path} ${name}`).toBe(needs(baseline.body.toString()));
          continue;
        }
        cells++;
        coverage.add(name);
        const cell = `${state} ${path} ${name}`;
        const html = response.body.toString();
        const display = text(html);
        const mainHtml = html.slice(html.indexOf("<main"), html.indexOf("</main>"));
        const mainText = text(mainHtml);
        const firstRunClaim = FIRST_RUN_SENTENCES.find(
          (sentence) => (state === "running" || sentence !== START_WORDS.no_scans) && mainText.includes(sentence),
        );
        const label = CONSOLE_READ_BY_ID.get(name)?.label;
        const cause = timedOut ? "The read timed out." : "The console role lacks permission.";
        if (
          label === undefined ||
          !display.includes(`${label} read failed. ${cause}`) ||
          !html.includes(`href="${url}">Retry this page</a>`)
        ) {
          failures.push(`${cell}: missing named failure and GET retry`);
        }
        for (const [other, words] of visible) {
          // Change-check finding rows overlay the full-scan board and are withheld from current views when store.dashboard fails.
          if (other === name || (name === "store.dashboard" && other === "store.hourly")) continue;
          retainedChecks += words.length;
          if (words.some((word) => !display.includes(word))) {
            failures.push(
              `${cell}: lost ${other} evidence ${JSON.stringify(words.filter((word) => !display.includes(word)))}`,
            );
          }
        }
        const ownVisible = (visible.get(name) ?? []).some((word) => display.includes(word));
        const datedBoard = [
          "Showing the earlier board from the scan that ended at",
          "Showing findings from the earlier scan that ended at",
        ].some((intro) => display.includes(`${intro} ${boardTime}`));
        const datedHealth = display.includes(
          `Last confirmed verdict: ${completedHealth?.full.verdict ?? "healthy"} at ${healthTime}`,
        );
        const datedStart = display.includes(`Last confirmed start. ${START_WORDS.rail(dateTimeWords(started))}`);
        const historicalEvidence =
          ((name === "store.dashboard" || name === "state.recoverBoard") && datedBoard) ||
          (name === "health" && datedHealth) ||
          (name === "state.listRuns" && datedStart);
        if (ownVisible && !historicalEvidence) {
          failures.push(
            `${cell}: failed source evidence still current ${JSON.stringify(visible.get(name)?.filter((word) => display.includes(word)))}`,
          );
        }
        if (!reads.failed.has(name)) failures.push(`${cell}: fault was not reached`);
        if (response.status !== 200) failures.push(`${cell}: status ${response.status}`);
        if (name === "store.dashboard" && firstRunClaim !== undefined) {
          failures.push(`${cell}: unread board presented as first-run data: ${firstRunClaim}`);
        }
        if (name === "state.listRuns" && firstRunClaim !== undefined) {
          failures.push(`${cell}: unread listing presented as first-run data: ${firstRunClaim}`);
        }
        if (name === "vulnsState" && path === "/vulnerabilities" && display.includes(START_WORDS.nextReadsSoftware)) {
          failures.push(`${cell}: unread vulnerability match presented as first-run data`);
        }
        if (
          name === "vulnerability.products" &&
          path === "/vulnerabilities/where" &&
          !display.includes("Retry inventory")
        ) {
          failures.push(`${cell}: missing inventory retry`);
        }
        if (name === "assurance" && path === "/assurance" && !display.includes("Retry setup record")) {
          failures.push(`${cell}: missing setup record retry`);
        }
        if (state === "running" && path === "/overview" && name === "store.dashboard") {
          const main = text(html.slice(html.indexOf("<main"), html.indexOf("</main>")));
          if (
            !main.includes(START_WORDS.rail("09:54 UTC")) ||
            !main.includes("After this scan, the next scheduled scan starts at")
          ) {
            failures.push(`${cell}: confirmed start or schedule lost`);
          }
        }
        if (
          state === "historical" &&
          name === "store.dashboard" &&
          (!display.includes(earlierName) ||
            !display.includes(
              `Showing the earlier board from the scan that ended at ${dateTimeWords(Date.parse(sample.run.finished))}`,
            ))
        ) {
          failures.push(`${cell}: confirmed older board or its time lost`);
        }
        if (name === "health" && !display.includes("Retry health")) {
          failures.push(`${cell}: missing health retry`);
        }
        if (name === "store.dashboard" || name === "state.recoverBoard") {
          if ((display.match(/scan results read failed/gi) ?? []).length !== 1) {
            failures.push(`${cell}: duplicate board notice`);
          }
          if (datedBoard && !mainText.includes(`As of ${boardTime}:`))
            failures.push(`${cell}: earlier counts lost their date`);
          const main = mainHtml;
          if (/class="[^"]*(?:status-pill|card stat|pill sev-)|class="n sev-/.test(main)) {
            failures.push(`${cell}: earlier board in a current indicator`);
          }
        }
        if (state === "ordinary" && path === "/overview" && name === "license") {
          if (!html.includes('class="card stat"') || !display.includes("1 open high")) {
            failures.push(`${cell}: confirmed finding count cards lost`);
          }
          if (display.includes("Nothing expires within 30 days"))
            failures.push(`${cell}: unknown licence treated as no expiry`);
        }
        // The last state may stand in for a failed read only with the time it was read.
        if (
          name === "health" &&
          html.includes('data-shell-state="working"') &&
          !/read at \d\d:\d\d UTC/.test(display)
        ) {
          failures.push(`${cell}: earlier verdict marked current`);
        }
        if (name === "health" && currentHealthy && !display.includes(healthTime)) {
          failures.push(`${cell}: earlier verdict lost`);
        }
        if (name === "store.hourly") {
          if (/href="\/findings"[^>]*>Findings\s*<span class="count">/.test(html)) {
            failures.push(`${cell}: rail showed unqualified findings count when hourly failed`);
          }
          if (path === "/findings" && display.includes("· 0 new")) {
            failures.push(`${cell}: findings claimed 0 new when hourly failed`);
          }
          if (path === "/overview" && (state === "ordinary" || state === "completed")) {
            if (!mainText.includes("Last full scan:")) {
              failures.push(`${cell}: overview presented full-scan counts as current when hourly failed`);
            }
          }
          if (html.includes('data-live="next_run"') && !html.includes('data-live="hourly_failure"')) {
            failures.push(`${cell}: status bar missing hourly failure notice`);
          }
        }
      }
    }
  }
  process.stdout.write(
    `first-run read matrix: ${cells} cells (pages ${FIRST_RUN_PAGES.length}, reads ${coverage.size}), ${sentinelReads.size} sources with visible evidence, ${retainedChecks} retention checks\n`,
  );
  expect(timeoutCells).toBe(1);
  expect(failures).toEqual([]);
});

describe("viewer regressions for retained board and licence reads", () => {
  const denied = () => Promise.reject(Object.assign(new Error("Fixture read failed"), { name: "AccessDenied" }));

  async function earlierBoard(path: "/" | "/runs") {
    const { c, get } = await visit();
    const { deps, state } = c.harness;
    const sample = dashboardInput();
    const finding = sample.findings.find((row) => row.severity === "high" && row.state === "PERSISTING");
    const summary = sample.history.runs.find((row) => row.run_id === sample.run.run_id);
    if (finding === undefined || summary === undefined) throw new Error("missing earlier scan fixture");
    const title = "Juniper bucket finding from the earlier scan";
    const finished = "2026-09-12T09:37:00Z";
    const board = {
      ...sample,
      run: { ...sample.run, instance_id: state.instance_id, state: "COMPLETE" as const, finished },
      findings: [{ ...finding, title }],
      setup_open_since: "2026-09-12T09:03:00Z",
      suppressions_expiring: [],
    };
    state.getDashboardHistory = () =>
      Promise.resolve({
        ...sample.history,
        runs: [{ ...summary, counts: { ...summary.counts, open_critical: 27, open_high: 38 } }],
      });
    state.listRuns = () =>
      Promise.resolve([{ run_id: RunId.parse(board.run.run_id), started: true, manifest: true, post: false }]);
    deps.store.dashboard = () => Promise.resolve(board);
    expect((await get("viewer", path)).status).toBe(200);
    deps.store.dashboard = denied;
    const page = await get("viewer", path);
    expect(page.status).toBe(200);
    const main = page.body.slice(page.body.indexOf("<main"), page.body.indexOf("</main>"));
    const previous = main.match(/<section aria-label="Earlier scan results">.*?<\/section>/s)?.[0] ?? "";
    expect(text(previous)).toContain(`As of ${dateTimeWords(Date.parse(finished))}: 1 open finding`);
    expect(previous).toContain("<table data-earlier-board>");
    expect(text(previous)).toContain(title);
    const current = main.replace(previous, "");
    return { current, title };
  }

  it("keeps Home’s setup notice and finding out of the current view when the board fails", async () => {
    const { current, title } = await earlierBoard("/");
    expect(text(current)).not.toContain("Setup is still open.");
    expect(text(current)).not.toContain(title);
    expect(text(current)).toContain("Scan results read failed.");
  });

  it("names Overview’s unread licence without declaring an empty expiry window", async () => {
    const { c, get } = await visit();
    const { deps, state } = c.harness;
    const sample = dashboardInput();
    deps.store.dashboard = () =>
      Promise.resolve({
        ...sample,
        run: { ...sample.run, instance_id: state.instance_id },
        suppressions_expiring: [],
      });
    deps.license = denied;
    const page = await get("viewer", "/overview");
    expect(page.status).toBe(200);
    expect(text(page.body)).not.toContain("Nothing expires within 30 days");
    expect(text(page.body)).toContain("License status read failed.");
    expect(page.body).toContain('class="card stat"');
  });

  it("uses the independently read Runs row counts when the board fails", async () => {
    const { current, title } = await earlierBoard("/runs");
    expect(text(current)).not.toContain("0 critical, 1 high");
    expect(current).toContain('<td data-label="Open">27 critical, 38 high</td>');
    expect(text(current)).not.toContain(title);
    expect(text(current)).toContain("Scan results read failed.");
  });
});

describe("viewer-facing read notices", () => {
  it.each([
    ["AccessDenied", "The console role lacks permission"],
    ["TimeoutError", "The read timed out"],
  ])("names the %s cause on the Install alias", async (name, cause) => {
    const { c, get } = await visit();
    c.harness.deps.gateAdoption = () => Promise.reject(Object.assign(new Error("private provider detail"), { name }));
    const page = await get("viewer", "/install/");
    expect(page.status).toBe(200);
    expect(text(page.body)).toContain("Release adoption read failed.");
    expect(text(page.body)).toContain(cause);
    expect(page.body).not.toContain("private provider detail");
  });

  it("shows one board failure notice and keeps the cold Overview readings", async () => {
    const { c, get } = await visit();
    const { deps, state } = c.harness;
    const started = NOW.getTime() - 6 * 60_000;
    const at = new Date(started).toISOString();
    await state.putRunStart({
      v: 1,
      run_id: RunId.parse(demoUlid(started, "cold overview")),
      instance_id: state.instance_id,
      started: at,
      trigger: "scheduled",
    });
    if (deps.kube === undefined) throw new Error("missing runtime fixture");
    deps.kube.activeJobs = () => Promise.resolve([{ name: "wardensec-scan", startTime: at }]);
    let wall = NOW.getTime() - 120_000;
    const demo = new DemoScenario("attack", { wall: () => wall });
    wall = NOW.getTime();
    const snapshot = await demo.snapshot();
    deps.live = { version: () => Promise.resolve(snapshot.version), snapshot: () => Promise.resolve(snapshot) };
    const inventory = demoInventory(NOW.getTime(), false);
    deps.footprint = () => Promise.resolve(inventory);
    const lic = await deps.license?.();
    const summary = lic?.status.license;
    if (lic === undefined || lic === null || summary === undefined) throw new Error("missing licence fixture");
    deps.license = () =>
      Promise.resolve({
        ...lic,
        status: {
          ...lic.status,
          license: {
            ...summary,
            expires_at: "2026-09-22T00:00:00Z",
          },
        },
      });
    deps.store.dashboard = () => Promise.reject(Object.assign(new Error("Denied"), { name: "AccessDenied" }));
    const page = await get("viewer", "/overview");
    const main = text(page.body.slice(page.body.indexOf("<main"), page.body.indexOf("</main>")));
    expect(page.status).toBe(200);
    expect(main).toContain("1 open critical case");
    expect(main).toContain(inventory.totals.usd_month_fixed.toFixed(2));
    expect(main).toContain("First scan started at 09:54 UTC");
    expect(main).toContain("13 Sep 2026, 06:00 UTC");
    expect(main).toContain("22 Sep 2026");
    for (const sentence of FIRST_RUN_SENTENCES) expect(main).not.toContain(sentence);
    expect((main.match(/scan results read failed/gi) ?? []).length).toBe(1);
  });

  it("treats a denied run list as unknown while software awaits its first scan", async () => {
    const { c, get } = await visit();
    const state = c.harness.state;
    const started = NOW.getTime() - 6 * 60_000;
    await state.putRunStart({
      v: 1,
      run_id: RunId.parse(demoUlid(started, "vulnerability wait")),
      instance_id: state.instance_id,
      started: new Date(started).toISOString(),
      trigger: "scheduled",
    });
    state.listRuns = () => Promise.reject(new Error("Denied"));
    const page = await get("viewer", "/vulnerabilities");
    expect(text(page.body)).not.toContain(START_WORDS.noSoftware);
    expect(text(page.body)).not.toContain(START_WORDS.nextReadsSoftware);
  });

  it("does not prime earlier board memory from a status request", async () => {
    const { c, get } = await visit();
    const sample = dashboardInput();
    c.harness.deps.store.dashboard = () =>
      Promise.resolve({
        ...sample,
        run: { ...sample.run, instance_id: c.harness.state.instance_id },
      });
    for (const path of ["/api/status", "/api/now"]) expect((await get("viewer", path)).status).toBe(200);
    c.harness.deps.store.dashboard = () => Promise.reject(new Error("Denied"));
    expect(text((await get("viewer", "/findings")).body)).not.toContain("Showing the earlier board");
  });
});

describe("the console right after the first signature (empty install)", () => {
  it("opens every page for an approver and a reader, with one h1 and no stray values", async () => {
    const { get } = await visit();
    for (const who of ["alice", "viewer"] as const) {
      for (const url of PAGES) {
        const r = await get(who, url);
        expect(r.status, `${who} ${url}`).toBe(200);
        expect(r.body.match(/<h1[ >]/g)?.length ?? 0, `${who} ${url} h1`).toBe(1);
        expect(text(r.body), `${who} ${url}`).not.toMatch(/\bundefined\b|\bNaN\b|\[object /);
      }
    }
  });

  it("says a first scan is what is missing, in words a new customer can act on", async () => {
    const { get } = await visit();
    const home = (await get("alice", "/")).body;
    expect(home).toContain("Warden has not read your accounts yet.");
    expect(home).toContain("Until its first full scan finishes, it cannot tell you whether anything is happening.");
    // One line of facts, with the next scan in it, and one primary action: Runs, where the scan shows.
    expect(text(home)).toContain("No scan has run on this install yet · The next scheduled scan starts at");
    expect(home).toContain('<a class="button primary" href="/runs">Open Runs</a>');
    expect(home.match(/class="button primary"/g)?.length).toBe(1);
    // Nothing repeats the hero: no Overview card, and the status chip is neutral, not an unknown to look at.
    expect(home).not.toContain("<h2>Overview</h2>");
    expect(home).not.toContain("health-unknown");
    // The bookmarked Chat URL remains available, with no Ask entry on Home before a case is open.
    expect((await get("alice", "/chat")).status).toBe(200);
    expect(home).not.toContain('<a href="/chat">Full chat</a>');
    // One calm band, not an alarm: no role="alert", no "Not watching", no second "Agent not running" block.
    expect(home).toContain("Waiting for your first scan.");
    expect(home).not.toContain('role="alert"');
    expect(home).not.toContain("Nothing below claims quiet");
    expect(home).not.toContain('class="band-word">Agent not running');
    expect(home).not.toContain("now-ember");
    expect(home).not.toContain('<form class="chat-form" method="post" action="/chat">');
    expect(home).not.toContain("Block them");
    // A path is not a link label.
    expect(home).not.toContain(">/install</a>");
    expect(text(home)).not.toContain("handed this console");
    expect(NOT_RUNNING_WORDS).not.toContain("handed this console");
    // The empty-state words claim no scan history: a missing live record is not "no scan has finished".
    expect(NOT_RUNNING_WORDS).not.toMatch(/No scan has finished|no scan/i);
  });

  it("says at the foot of a new install that Warden is starting, not the words of a failed read", async () => {
    const { get } = await visit();
    for (const url of ["/", "/settings", "/runs"]) {
      const body = (await get("alice", url)).body;
      expect(text(body), url).toContain("Warden: starting");
      if (url !== "/settings") expect(text(body), url).toMatch(/Next full scan \d/);
      expect(text(body), url).not.toContain("Health not read.");
    }
    const needs = text((await get("alice", "/needs")).body);
    expect(needs).not.toContain("Health was not read");
  });

  it("draws the Watch home without Defend's time to contain", async () => {
    const watch = await visit(false);
    expect((await watch.get("alice", "/")).body).not.toContain("Time to contain");
    // Defend's figure waits for a plan: a fresh Defend install has none, so the card is not drawn yet either.
    const defend = await visit(true);
    expect((await defend.get("alice", "/")).body).not.toContain("Time to contain");
  });

  it("shows the gate and the checks as a real fresh install does", async () => {
    const { get } = await visit();
    const settings = text((await everySection({ get: get }, "alice")).body);
    expect(settings).not.toContain("waiting for the install service");
    expect(settings).not.toContain("cannot run checks");
    const install = text((await get("alice", "/install")).body);
    expect(install).not.toContain("This console cannot run");
    expect(install).not.toContain("ask the checks function");
  });

  it("does not call an empty install a failed read", async () => {
    const { get } = await visit();
    const needs = text((await get("alice", "/needs")).body);
    expect(needs).toContain("Critical problems appear here when the first full scan has finished.");
    expect(needs).not.toMatch(/could not read the findings|Nothing needs you/);
    expect(text((await get("alice", "/assurance")).body)).toContain("Warden has no setup record to show.");
    expect(text((await get("alice", "/vulnerabilities/where")).body)).toContain(
      "No scan has written the inventory yet",
    );
    expect(text((await get("alice", "/install")).body)).toContain("No health result has been recorded.");
  });

  it("links a reader to nothing that answers Approvers only", async () => {
    const { get } = await visit();
    expect((await everySection({ get: get }, "alice")).body).toContain('href="/passkeys"');
    expect((await everySection({ get: get }, "viewer")).body).not.toContain('href="/passkeys"');
  });

  it("Watch only says nothing about what Defend holds", async () => {
    const watch = await visit(false);
    expect(text((await everySection(watch, "alice")).body)).not.toContain("What Defend holds now could not be read");
  });

  it("with Defend on, a new install holds nothing; it does not say the holds could not be read", async () => {
    const defend = await visit(true);
    for (const who of ["alice", "viewer"] as const) {
      const settings = text((await everySection(defend, who)).body);
      expect(settings, who).toContain("Defend holds nothing right now.");
      expect(settings, who).not.toContain("could not be read");
    }
  });

  it("keeps the old addresses as 301s to where their content lives now", async () => {
    const { c } = await visit();
    for (const [from, to] of [
      ["/coverage", "/settings#watching"],
      ["/clusters", "/settings#w-clusters"],
      ["/keepers", "/settings#people"],
      ["/release", "/install#version"],
    ] as const) {
      const r = await c.serve({ method: "GET", url: from, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
      expect(r.status, from).toBe(301);
      expect(r.headers.location, from).toBe(to);
    }
  });

  it("sends a refused form back to the page it was on", async () => {
    const { c } = await visit();
    const page = await c.serve({
      method: "GET",
      // Settings opens as an index now; this form stands on its People page.
      url: "/settings?tab=people",
      headers: { cookie: "wardensec_local_as=alice" },
      body: "",
    });
    const body = typeof page.body === "string" ? page.body : "";
    const form = /<form[^>]*action="(\/authority\/people\.set\/draft)"[^>]*>([\s\S]*?)<\/form>/.exec(body);
    expect(form).not.toBeNull();
    const intent = /<input[^>]*name="intent"[^>]*value="([^"]*)"/.exec(form?.[2] ?? "")?.[1] ?? "";
    const fields = new URLSearchParams({ intent });
    const host = c.harness.deps.config.config.console.hostname ?? "";
    const r = await c.serve({
      method: "POST",
      url: "/authority/people.set/draft",
      headers: { cookie: "wardensec_local_as=alice", referer: `https://${host}/settings` },
      body: fields.toString(),
    });
    const out = typeof r.body === "string" ? r.body : "";
    expect(r.status).toBe(422);
    expect(out).toContain('href="/settings">Back to Settings</a>');
    expect(out).not.toContain("Back to Now");
  });

  it("sends a refused form back to the page it was on, not to Now", async () => {
    const { c } = await visit();
    const host = c.harness.deps.config.config.console.hostname ?? "";
    for (const [page, label] of [
      ["/install", "Back to Install"],
      ["/harden", "Back to Harden"],
      ["/rules", "Back to Rules"],
      ["/pending", "Back to Pending"],
    ] as const) {
      const r = await c.serve({
        method: "POST",
        url: "/authority/people.set/draft",
        headers: { cookie: "wardensec_local_as=alice", referer: `https://${host}${page}` },
        body: "",
      });
      const out = typeof r.body === "string" ? r.body : "";
      expect(r.status, page).toBe(400);
      expect(out, page).toContain(`href="${page}">${label}</a>`);
      expect(out, page).not.toContain("Back to Now");
    }
  });
});

// A read that FAILS is never the words of a read that found nothing. Each reader below is made to throw (or to hand back
// an object that is not the shape) on an install that has run for weeks, and its page must still say "could not read".
describe("a failed read is not a first scan", () => {
  const boom = () => Promise.reject(new Error("S3 denied"));

  it("Needs you says that the findings could not be read, and never that nothing needs you", async () => {
    const { c, get } = await visit();
    c.harness.deps.store.dashboard = boom;
    const body = (await get("alice", "/needs")).body;
    expect(text(body)).toContain("Scan results read failed.");
    expect(body).toContain('href="/needs">Retry this page</a>');
    expect(text(body)).not.toMatch(/No full scan has finished yet|Nothing needs you/);
  });

  it("Assurance says could not read for a throw and for an object that is not the shape", async () => {
    const { c, get } = await visit();
    for (const read of [boom, () => Promise.resolve({ not: "posture" })]) {
      c.harness.deps.assurance = read;
      const page = text((await get("alice", "/assurance")).body);
      expect(page).toContain("The setup record read failed.");
      expect(page).not.toContain("Warden has no setup record to show.");
      expect(text((await get("alice", "/install")).body)).not.toContain("Warden has no setup record to show.");
    }
  });

  it("Install and Health say could not read for a health read that threw or is malformed", async () => {
    const { c, get } = await visit();
    for (const read of [boom, () => Promise.resolve({ full: "nope" } as never)]) {
      c.harness.deps.health = read;
      const install = text((await get("alice", "/install")).body);
      expect(install).toContain("Health result read failed.");
      expect(install).toContain("Retry health");
      expect(install).not.toContain("The first scan writes one");
      const rail = text((await get("alice", "/")).body);
      expect(rail).toContain("Health result read failed.");
      expect(rail).not.toContain("No scans yet");
    }
  });

  it("dates the earlier verified verdict in the rail when the current verdict is malformed", async () => {
    const { c, get } = await visit();
    const asOf = new Date(NOW.getTime() - 3600_000).toISOString();
    c.harness.deps.health = () =>
      Promise.resolve({
        full: { ...healthVerdict("full"), as_of: asOf },
        integrity: { ...healthVerdict("integrity"), as_of: asOf },
        reads: { ok: 10, wanted: 10, unwatched: 0 },
        defend_on: false,
      });
    await get("viewer", "/");
    c.harness.deps.health = () => Promise.resolve({ full: "invalid" } as never);
    const page = await everySection({ get: get }, "viewer");
    expect(page.status).toBe(200);
    expect(text(page.body)).toContain("Last attempt at 12 Sep 2026, 10:00 UTC");
    expect(text(page.body)).toContain("Last confirmed verdict: healthy at 12 Sep 2026, 09:00 UTC");
    expect(page.body).toContain('href="/install#health">Retry health</a>');
  });

  it("Where do we run says could not be read when the inventory read threw, and first scan only when none is stored", async () => {
    const { c, get } = await visit();
    expect(text((await get("alice", "/vulnerabilities/where")).body)).toContain(
      "No scan has written the inventory yet",
    );
    c.harness.deps.vulnDetail = {
      advisory: boom,
      resource: boom,
      products: boom,
      where: boom,
    } as never;
    const page = text((await get("alice", "/vulnerabilities/where")).body);
    expect(page).toContain("The inventory read failed at");
    expect(page).toContain("Retry inventory");
    expect(page).not.toContain("No scan has written the inventory yet");
  });

  it("Now says scans ran and none read every account when runs exist but none completed", async () => {
    const { c, get } = await visit();
    c.harness.deps.store.state.listRuns = () => Promise.resolve([{ run_id: "01J9Q7000000000000000000A1" }] as never);
    const home = await get("alice", "/");
    expect(home.body).toContain('data-warden-state="not-watching"');
    expect(text(home.body)).toContain("The last full scan did not finish");
    expect(text(home.body)).not.toMatch(/Warden is starting|No problems|No critical problems/);
    // and a run list that could not be read is said, not mistaken for a first scan
    c.harness.deps.store.state.listRuns = boom;
    const unread = text((await get("alice", "/")).body);
    expect(unread).toContain("The run list read failed at");
    expect(unread).not.toMatch(/Warden is starting|Your first scan is running/);
  });
});
