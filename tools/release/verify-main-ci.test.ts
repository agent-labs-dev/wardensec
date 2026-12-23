import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { type MainCiHttp, runVerifyMainCi, verifyMainCi } from "./verify-main-ci.js";

// release-build.yml reuses main's ci.yml verdict only when that run is a push to main on the exact tagged commit,
// finished and passed, with every job of one attempt passed, and main still holds the commit. Anything else, an API
// error included, is verified=false, and the release build runs ci.yml itself.

const API = "https://api.github.test";
const REPO = "acme/warden";
const SHA = "0123456789abcdef0123456789abcdef01234567";
const MAIN = "89abcdef0123456789abcdef0123456789abcdef";
const OTHER = "fedcba9876543210fedcba9876543210fedcba98";
const WORKFLOW_ID = 77;
const RUN_ID = 9001;
const R = `${API}/repos/${REPO}`;

const JOB_NAMES = [
  "changed paths",
  "test stage part static (offline)",
  "test stage part 1/3 (offline)",
  "typecheck, lint, vitest (Dockerfile test stage, offline)",
  "chart VAP CEL + NetworkPolicy set on kind (§8.9)",
  "ci",
];

type Json = Record<string, unknown>;

function run(over: Json = {}): Json {
  return {
    id: RUN_ID,
    workflow_id: WORKFLOW_ID,
    path: ".github/workflows/ci.yml",
    event: "push",
    head_branch: "main",
    head_sha: SHA,
    status: "completed",
    conclusion: "success",
    run_attempt: 1,
    repository: { full_name: REPO },
    head_repository: { full_name: REPO },
    ...over,
  };
}

function job(name: string, i: number, over: Json = {}): Json {
  return {
    id: 100 + i,
    run_id: RUN_ID,
    run_attempt: 1,
    head_sha: SHA,
    name,
    status: "completed",
    conclusion: "success",
    ...over,
  };
}

interface World {
  mainSha: string;
  compare: Json;
  workflow: Json;
  runs: Json[];
  jobs: Json[];
  fail?: string;
}

function world(over: Partial<World> = {}): World {
  return {
    mainSha: MAIN,
    compare: { status: "ahead", ahead_by: 3, behind_by: 0, merge_base_commit: { sha: SHA } },
    workflow: { id: WORKFLOW_ID, path: ".github/workflows/ci.yml" },
    runs: [run()],
    jobs: JOB_NAMES.map((n, i) => job(n, i)),
    ...over,
  };
}

// The API as the job's token sees it: each URL the verifier may read, answered from the world.
function answer(w: World, url: string, token: string): unknown {
  expect(token).toBe("tok");
  if (w.fail !== undefined && url.includes(w.fail)) throw new Error("GitHub API 502");
  if (url === `${R}/git/ref/heads/main`) return { object: { type: "commit", sha: w.mainSha } };
  if (url === `${R}/compare/${SHA}...${w.mainSha}?per_page=1`) return w.compare;
  if (url === `${R}/actions/workflows/ci.yml`) return w.workflow;
  if (url === `${R}/actions/workflows/${WORKFLOW_ID}/runs?event=push&branch=main&head_sha=${SHA}&per_page=100`)
    return { total_count: w.runs.length, workflow_runs: w.runs };
  const jobs = `${R}/actions/runs/${RUN_ID}/jobs?filter=latest&per_page=100&page=`;
  if (url.startsWith(jobs) && /^[1-9][0-9]*$/.test(url.slice(jobs.length))) {
    const n = Number(url.slice(jobs.length));
    return { total_count: w.jobs.length, jobs: w.jobs.slice((n - 1) * 100, n * 100) };
  }
  throw new Error(`unexpected ${url}`);
}

function http(w: World): MainCiHttp & { urls: string[] } {
  const urls: string[] = [];
  return {
    urls,
    getJson(url, token) {
      urls.push(url);
      return Promise.resolve().then(() => answer(w, url, token));
    },
  };
}

const input = { api: API, repository: REPO, commit: SHA, token: "tok" };
const verify = (w: World) => verifyMainCi(input, http(w));

describe("verify-main-ci: main's ci.yml verdict on the tagged commit", () => {
  it("passes a push to main on the commit whose every job passed in one attempt", async () => {
    expect(await verify(world())).toEqual({ verified: true, runId: RUN_ID, attempt: 1, jobs: JOB_NAMES.length });
  });

  it("passes when the tagged commit is main's head", async () => {
    const h = http(world({ mainSha: SHA }));
    expect((await verifyMainCi(input, h)).verified).toBe(true);
    expect(h.urls.some((u) => u.includes("/compare/"))).toBe(false);
  });

  it("passes a later attempt that re-ran every job and passed", async () => {
    const w = world({
      runs: [run({ run_attempt: 2 })],
      jobs: JOB_NAMES.map((n, i) => job(n, i, { run_attempt: 2 })),
    });
    expect(await verify(w)).toMatchObject({ verified: true, attempt: 2 });
  });

  it("reads every page of a long job list", async () => {
    const jobs = Array.from({ length: 230 }, (_, i) => job(i === 229 ? "ci" : `shard ${i}`, i));
    expect(await verify(world({ jobs }))).toMatchObject({ verified: true, jobs: 230 });
    jobs[150] = job("shard 150", 150, { conclusion: "failure" });
    expect((await verify(world({ jobs }))).verified).toBe(false);
  });

  it("refuses a run on another commit", async () => {
    const r = await verify(world({ runs: [run({ head_sha: OTHER })] }));
    expect(r).toEqual({ verified: false, reason: `no ci.yml run from a push to main on ${SHA}` });
    const jobs = JOB_NAMES.map((n, i) => job(n, i, i === 2 ? { head_sha: OTHER } : {}));
    expect((await verify(world({ jobs }))).verified).toBe(false);
  });

  it("refuses a pull request run, a dispatch, another branch, a fork and another workflow", async () => {
    for (const over of [{ event: "pull_request" }, { event: "workflow_dispatch" }, { head_branch: "release" }]) {
      expect((await verify(world({ runs: [run(over)] }))).verified, JSON.stringify(over)).toBe(false);
    }
    for (const over of [
      { head_repository: { full_name: "mallory/warden" } },
      { repository: { full_name: "mallory/warden" } },
      { path: ".github/workflows/release-build.yml" },
      { workflow_id: WORKFLOW_ID + 1 },
    ]) {
      expect(await verify(world({ runs: [run(over)] })), JSON.stringify(over)).toEqual({
        verified: false,
        reason: `ci.yml run ${RUN_ID} is not a completed successful full run on ${SHA}`,
      });
    }
    expect((await verify(world({ workflow: { id: WORKFLOW_ID, path: ".github/workflows/x.yml" } }))).verified).toBe(
      false,
    );
  });

  it("refuses a run that failed, was cancelled or has not finished", async () => {
    for (const over of [
      { conclusion: "failure" },
      { conclusion: "cancelled" },
      { status: "in_progress", conclusion: null },
    ]) {
      expect((await verify(world({ runs: [run(over)] }))).verified, JSON.stringify(over)).toBe(false);
    }
  });

  it("refuses a failed, cancelled or unfinished job", async () => {
    for (const over of [
      { conclusion: "failure" },
      { conclusion: "cancelled" },
      { conclusion: "timed_out" },
      { status: "in_progress", conclusion: null },
    ]) {
      const jobs = JOB_NAMES.map((n, i) => job(n, i, i === 3 ? over : {}));
      const r = await verify(world({ jobs }));
      expect(r.verified, JSON.stringify(over)).toBe(false);
    }
  });

  // A push to main is a light run: its gate passes with every heavy job skipped, and that shape must never be
  // reused for a tag, so the release build falls back to running ci.yml in full on the tagged commit.
  it("refuses a light main push run whose heavy jobs skipped and whose gate passed", async () => {
    const light = new Set(["changed paths", "test stage part static (offline)", "ci"]);
    const jobs = JOB_NAMES.map((n, i) => job(n, i, light.has(n) ? {} : { conclusion: "skipped" }));
    const r = await verify(world({ jobs }));
    expect(r.verified).toBe(false);
    if (!r.verified) expect(r.reason).toContain("every job of a push to main must pass");
  });

  // On a full run ci.yml's gate expects every job to pass, so no skipped job proves a tag either.
  it("refuses a skipped required job, path-gated jobs included", async () => {
    for (const k of JOB_NAMES.keys()) {
      const jobs = JOB_NAMES.map((n, i) => job(n, i, i === k ? { conclusion: "skipped" } : {}));
      const r = await verify(world({ jobs }));
      expect(r.verified, JOB_NAMES[k]).toBe(false);
      if (!r.verified) expect(r.reason).toContain("every job of a push to main must pass");
    }
  });

  it("refuses a run with no gate job, or two", async () => {
    expect((await verify(world({ jobs: JOB_NAMES.slice(0, -1).map((n, i) => job(n, i)) }))).verified).toBe(false);
    const two = [...JOB_NAMES, "ci"].map((n, i) => job(n, i));
    expect((await verify(world({ jobs: two }))).verified).toBe(false);
  });

  it("refuses mixed attempts: a re-run of failed jobs only", async () => {
    const w = world({
      runs: [run({ run_attempt: 2 })],
      jobs: JOB_NAMES.map((n, i) => job(n, i, { run_attempt: i === 2 ? 2 : 1 })),
    });
    const r = await verify(w);
    expect(r.verified).toBe(false);
    if (!r.verified) expect(r.reason).toContain("mixes attempts");
    // A stale job list: the run says attempt 1 but a job is from attempt 2 (a re-run started while it was read).
    const stale = world({ jobs: JOB_NAMES.map((n, i) => job(n, i, { run_attempt: i === 0 ? 2 : 1 })) });
    expect((await verify(stale)).verified).toBe(false);
  });

  it("refuses when no run exists, and when two runs match", async () => {
    expect(await verify(world({ runs: [] }))).toEqual({
      verified: false,
      reason: `no ci.yml run from a push to main on ${SHA}`,
    });
    expect((await verify(world({ runs: [run(), run({ id: RUN_ID + 1 })] }))).verified).toBe(false);
  });

  it("refuses a commit main does not hold", async () => {
    for (const compare of [
      { status: "diverged", ahead_by: 2, behind_by: 1, merge_base_commit: { sha: OTHER } },
      { status: "behind", ahead_by: 0, behind_by: 4, merge_base_commit: { sha: MAIN } },
      { status: "ahead", ahead_by: 1, behind_by: 0, merge_base_commit: { sha: OTHER } },
      {},
    ]) {
      const r = await verify(world({ compare }));
      expect(r.verified, JSON.stringify(compare)).toBe(false);
    }
  });

  it("is false on any API error or unexpected shape, never true", async () => {
    for (const fail of ["/git/ref/heads/main", "/compare/", "/actions/workflows/ci.yml", "/runs?", "/jobs?"]) {
      const r = await verify(world({ fail }));
      expect(r.verified, fail).toBe(false);
    }
    expect((await verify(world({ jobs: [] }))).verified).toBe(false);
    const broken: MainCiHttp = { getJson: () => Promise.resolve(null) };
    expect((await verifyMainCi(input, broken)).verified).toBe(false);
    const listOnly: MainCiHttp = {
      getJson: (url, token) =>
        url.includes("/runs?")
          ? Promise.resolve({ total_count: 3, workflow_runs: [run()] })
          : http(world()).getJson(url, token),
    };
    expect((await verifyMainCi(input, listOnly)).verified).toBe(false);
    for (const bad of [{ commit: "HEAD" }, { repository: "acme" }, { token: "" }, { api: "http://api.github.test" }]) {
      expect((await verifyMainCi({ ...input, ...bad }, http(world()))).verified, JSON.stringify(bad)).toBe(false);
    }
  });

  it("writes verified=true or verified=false to the step output", async () => {
    const dir = makeTempDir("verify-main-ci-");
    try {
      const out = join(dir, "out");
      const env = {
        GITHUB_API_URL: API,
        GITHUB_REPOSITORY: REPO,
        GITHUB_SHA: SHA,
        GITHUB_TOKEN: "tok",
        GITHUB_OUTPUT: out,
      };
      const lines: string[] = [];
      expect(await runVerifyMainCi(env, (s) => lines.push(s), http(world()))).toBe(0);
      expect(await runVerifyMainCi(env, (s) => lines.push(s), http(world({ runs: [] })))).toBe(0);
      expect(readFileSync(out, "utf8")).toBe("verified=true\nverified=false\n");
      expect(lines[0]).toContain(`main-ci: verified: ci.yml run ${RUN_ID} attempt 1`);
      expect(lines[1]).toContain("the ci job runs ci.yml on the tagged commit instead");
      expect(await runVerifyMainCi({ ...env, GITHUB_OUTPUT: "" }, () => undefined, http(world()))).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
