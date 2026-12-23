import { describe, expect, it } from "vitest";
import { manifest as sampleManifest } from "../../model/__fixtures__/samples.js";
import { ulid } from "../../model/ulid.js";
import { dashboardHistory } from "../../render/__fixtures__/dashboard.js";
import { ALICE, consoleHarness, INSTANCE } from "../__fixtures__/signing.js";
import { run as foldLedger, K1, Ledger, newKey } from "../pages/__fixtures__/authority.js";
import type { StockedRead } from "../stocked-releases.js";
import type { ConsoleDeps, KubeReads } from "../types.js";
import { BOOK_WORDS } from "../words/rules.js";
import { RUN_BEFORE_SIGNATURE, RUN_SCOPE_UNREAD, RUN_SIGNED_SCOPE } from "../words/run-now.js";
import { liveStatus } from "./read.js";

// The rail and Runs read one definition of a run in progress; Rules names the source of the release this console runs.

describe("a run in progress, before any board", () => {
  it("is said in progress by the rail when the cluster cannot be read and the first full scan is inside its deadline", async () => {
    const h = await consoleHarness([], { empty: true });
    const now = new Date("2026-09-10T08:00:00Z");
    const started = now.getTime() - 5 * 60_000;
    h.deps.kube = undefined;
    h.deps.store.state.listRuns = async () => [{ run_id: ulid(started), started: true, manifest: false, post: false }];
    const status = await liveStatus({ deps: h.deps, now }, null);
    expect(status.running).toMatch(/^A run is in progress, started /);
    h.deps.store.state.listRuns = async () => [];
    expect((await liveStatus({ deps: h.deps, now }, null)).running).toBe("Run status unknown");
  });
});

describe("GET /runs carries the rail's in-progress state in every history state", () => {
  const activeJobKube: KubeReads = {
    cronJob: () => Promise.resolve({ schedule: "0 6 * * *", suspend: false, lastScheduleTime: null }),
    activeJobs: () => Promise.resolve([{ name: "warden-scan-1", startTime: "2026-09-12T09:55:00Z" }]),
  };
  const EXPECTED_LINE = "<p data-run-state>A run is in progress, started 12 Sep 2026, 09:55 UTC</p>";

  it("shows the in-progress line when history is empty on a fresh install", async () => {
    const h = await consoleHarness([], { empty: true });
    h.deps.kube = activeJobKube;
    const res = await h.get(ALICE, "/runs");
    expect(res.status).toBe(200);
    expect(res.body).toContain(EXPECTED_LINE);
    expect(res.body).toContain("No scans yet.");
  });

  it("shows the in-progress line when run history cannot be read", async () => {
    const h = await consoleHarness([], { empty: true });
    h.deps.kube = activeJobKube;
    h.state.getDashboardHistory = () => Promise.reject(new Error("history unreadable"));
    const res = await h.get(ALICE, "/runs");
    expect(res.status).toBe(200);
    expect(res.body).toContain(EXPECTED_LINE);
    expect(res.body).toContain("The run history read failed");
  });

  it("shows the in-progress line alongside finished history when no table row carries it", async () => {
    const h = await consoleHarness();
    await h.state.putDashboardHistory(dashboardHistory());
    h.deps.kube = activeJobKube;
    const res = await h.get(ALICE, "/runs");
    expect(res.status).toBe(200);
    expect(res.body).toContain(EXPECTED_LINE);
    expect(res.body).toContain("<table>");
    h.deps.kube = { ...activeJobKube, activeJobs: () => Promise.resolve([]) };
    expect((await h.get(ALICE, "/runs")).body).not.toContain("data-run-state");
  });
});

describe("GET /runs/:id names the scope a full scan used", () => {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const folded = foldLedger(L);
  const genesisMs = folded.install?.genesis_lm;
  if (genesisMs === undefined) throw new Error("genesis_lm missing");

  async function runPageFor(startedMs: number, authority: ConsoleDeps["authority"]) {
    const h = await consoleHarness();
    const base = sampleManifest();
    const { watching_since: _w, ...withoutWatch } = base;
    await h.state.putManifest({
      ...withoutWatch,
      instance_id: INSTANCE,
      started: new Date(startedMs).toISOString(),
      finished: new Date(startedMs + 30_000).toISOString(),
    });
    h.deps.authority = authority;
    return await h.get(ALICE, `/runs/${base.run_id}`);
  }

  it("marks a scan before genesis as using the installed scope when viewed after genesis", async () => {
    const res = await runPageFor(genesisMs - 60_000, { fold: async () => folded } as ConsoleDeps["authority"]);
    expect(res.status).toBe(200);
    expect(res.body).toContain(RUN_BEFORE_SIGNATURE);
    expect(res.body).not.toContain(RUN_SIGNED_SCOPE);
    expect(res.body).not.toContain(RUN_SCOPE_UNREAD);
  });

  it("marks a scan after genesis as using the signed scope", async () => {
    const res = await runPageFor(genesisMs + 60_000, { fold: async () => folded } as ConsoleDeps["authority"]);
    expect(res.status).toBe(200);
    expect(res.body).toContain(RUN_SIGNED_SCOPE);
    expect(res.body).not.toContain(RUN_BEFORE_SIGNATURE);
    expect(res.body).not.toContain(RUN_SCOPE_UNREAD);
  });

  it("marks the scope unread when the ledger cannot be read", async () => {
    const res = await runPageFor(genesisMs + 60_000, {
      fold: () => Promise.reject(new Error("ledger unreadable")),
    } as ConsoleDeps["authority"]);
    expect(res.status).toBe(200);
    expect(res.body).toContain(RUN_SCOPE_UNREAD);
    expect(res.body).not.toContain(RUN_SIGNED_SCOPE);
    expect(res.body).not.toContain(RUN_BEFORE_SIGNATURE);
  });
});

describe("GET /rules/:id reports unread quick-look records only where they apply", () => {
  async function harnessWithQuickLooksUnread(failRuns = false) {
    const h = await consoleHarness();
    const origListKeys = h.state.listKeys.bind(h.state);
    h.state.listKeys = (prefix, opts) =>
      prefix.endsWith("/obs/quick-looks/")
        ? Promise.reject(new Error("quick-looks unreadable"))
        : origListKeys(prefix, opts);
    if (failRuns) {
      h.state.listRunsPartial = async () => ({ runs: [], failure: { page: 1, reason: "read failed" } });
      h.state.withProfile = () => h.state;
    }
    return h;
  }

  it("warns on a scan rule when runs were read and quick looks were unreadable", async () => {
    const h = await harnessWithQuickLooksUnread(false);
    const res = await h.get(ALICE, "/rules/V-002");
    expect(res.status).toBe(200);
    expect(res.body).toContain(BOOK_WORDS.history_looks_unread);
  });

  it("omits the quick-look warning on a lane rule and when scan runs were unread", async () => {
    const laneRes = await (await harnessWithQuickLooksUnread(false)).get(ALICE, "/rules/LR-01");
    expect(laneRes.status).toBe(200);
    expect(laneRes.body).not.toContain(BOOK_WORDS.history_looks_unread);

    const unreadRunsRes = await (await harnessWithQuickLooksUnread(true)).get(ALICE, "/rules/V-002");
    expect(unreadRunsRes.status).toBe(200);
    expect(unreadRunsRes.body).not.toContain(BOOK_WORDS.history_looks_unread);
  });
});

describe("the Rules page's release source", () => {
  const sha = "a".repeat(64);
  const commit = "16c857ba11bc";
  const stock = {
    running: { release_sha256: sha, kernel_sha256: "b".repeat(64) },
    releases: [{ release_sha256: sha, sourceCommit: `${commit}${"0".repeat(28)}` }],
    refused: [],
  } as unknown as StockedRead;

  async function rulesWith(stocked: () => Promise<StockedRead | null>): Promise<string> {
    const h = await consoleHarness();
    h.deps.authority = { ...(h.deps.authority as NonNullable<typeof h.deps.authority>), stocked };
    return (await h.get(ALICE, "/rules")).body;
  }

  it("shows the signed product source commit of the verified running release", async () => {
    expect(await rulesWith(async () => stock)).toContain(`<code>${commit}</code>`);
  });

  it("omits the source line when the running release cannot be verified", async () => {
    const unverified = await rulesWith(async () => ({ ...stock, running: null }));
    expect(unverified).not.toContain(commit);
    const unread = await rulesWith(() => Promise.reject(new Error("stock unreadable")));
    expect(unread).not.toContain(commit);
  });
});
