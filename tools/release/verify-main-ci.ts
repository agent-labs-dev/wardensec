import { appendFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

// release-build.yml's first job. A release tag is cut only on a commit main already holds, and a push to main runs
// ci.yml on that commit, so the tag's build reuses that run's verdict when it was a full run instead of running the
// whole gate again. This proves, through the GitHub API with the job's own read-only token, that main's ci.yml passed
// in full on the exact tagged commit and that main still holds it. Its one answer is verified=true or verified=false:
// false sends the build back to running ci.yml on the tagged commit itself (the `ci` job), so an API error, an
// unexpected shape or more than one candidate run is false, never true.
//
// A push to main is a light run (ci.yml: only `changes`, `test-static` and the gate run; every heavy job is
// skipped), so its verdict never proves a tag: a skipped job is never a pass here, and neither is a failed,
// cancelled or unfinished one. The usual release path is therefore the fallback, ci.yml in full on the tagged
// commit through workflow_call, where every gated job runs.

export const CI_PATH = ".github/workflows/ci.yml";
// The name ci.yml's `gate` job reports under on every event.
export const GATE_JOB = "ci";
const MAX_JOB_PAGES = 10;

export interface MainCiHttp {
  getJson: (url: string, token: string) => Promise<unknown>;
}

export interface MainCiInput {
  api: string;
  repository: string;
  commit: string;
  token: string;
}

export type MainCiVerdict =
  | { verified: true; runId: number; attempt: number; jobs: number }
  | { verified: false; reason: string };

class NotVerified extends Error {}

const githubHttp: MainCiHttp = {
  async getJson(url, token) {
    const res = await fetch(url, {
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
      },
      redirect: "error",
    });
    if (!res.ok) throw new NotVerified(`GitHub API ${res.status} reading ${url}`);
    return await res.json();
  },
};

function record(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new NotVerified(`${what} is not an object`);
  return value as Record<string, unknown>;
}

function positiveInt(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1)
    throw new NotVerified(`${what} is not a positive integer`);
  return value;
}

function fullName(value: unknown): unknown {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>).full_name : undefined;
}

export async function verifyMainCi(input: MainCiInput, http: MainCiHttp = githubHttp): Promise<MainCiVerdict> {
  try {
    return await check(input, http);
  } catch (e) {
    return { verified: false, reason: e instanceof NotVerified ? e.message : `unexpected error: ${String(e)}` };
  }
}

async function check(input: MainCiInput, http: MainCiHttp): Promise<MainCiVerdict> {
  const { commit, repository, token } = input;
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new NotVerified("commit must be 40 lowercase hex");
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository))
    throw new NotVerified("repository must be <owner>/<name>");
  if (token === "") throw new NotVerified("no token to read the API with");
  const api = input.api.replace(/\/+$/, "");
  if (!/^https:\/\/[^/?#\s]+(\/[^?#\s]*)?$/.test(api)) throw new NotVerified("the API URL is not https");
  const repoUrl = `${api}/repos/${repository}`;
  const get = async (path: string, what: string) => record(await http.getJson(`${repoUrl}${path}`, token), what);

  // Main holds the tagged commit: main's head descends from it (the merge base of the two is the commit itself).
  const mainRef = record((await get("/git/ref/heads/main", "main's ref")).object, "main's ref object");
  const mainSha = mainRef.sha;
  if (mainRef.type !== "commit" || typeof mainSha !== "string" || !/^[0-9a-f]{40}$/.test(mainSha)) {
    throw new NotVerified("main's ref names no commit");
  }
  if (mainSha !== commit) {
    const cmp = await get(`/compare/${commit}...${mainSha}?per_page=1`, "the comparison with main");
    const base = record(cmp.merge_base_commit, "the merge base").sha;
    if (!(cmp.status === "ahead" && cmp.behind_by === 0 && base === commit)) {
      throw new NotVerified(`${commit} is not on main: a release is tagged on a commit main already holds`);
    }
  }

  // ci.yml itself, in this repository.
  const workflow = await get(`/actions/workflows/ci.yml`, "the ci.yml workflow");
  const workflowId = positiveInt(workflow.id, "the ci.yml workflow id");
  if (workflow.path !== CI_PATH) throw new NotVerified(`workflow ci.yml has path ${String(workflow.path)}`);

  // Exactly one ci.yml run from a push to main on this commit.
  const list = await get(
    `/actions/workflows/${workflowId}/runs?event=push&branch=main&head_sha=${commit}&per_page=100`,
    "the ci.yml run list",
  );
  if (!Array.isArray(list.workflow_runs)) throw new NotVerified("the ci.yml run list has no runs array");
  const total = list.total_count;
  if (typeof total !== "number" || total !== list.workflow_runs.length) {
    throw new NotVerified("the ci.yml run list is incomplete");
  }
  const runs = list.workflow_runs.map((r) => record(r, "a ci.yml run"));
  const pushRuns = runs.filter((r) => r.event === "push" && r.head_branch === "main" && r.head_sha === commit);
  if (pushRuns.length === 0) throw new NotVerified(`no ci.yml run from a push to main on ${commit}`);
  if (pushRuns.length > 1) throw new NotVerified(`${pushRuns.length} ci.yml runs from a push to main on ${commit}`);
  const run = pushRuns[0] as Record<string, unknown>;
  const runId = positiveInt(run.id, "the run id");
  const attempt = positiveInt(run.run_attempt, "the run attempt");
  if (
    run.path !== CI_PATH ||
    run.workflow_id !== workflowId ||
    run.event !== "push" ||
    run.head_branch !== "main" ||
    run.head_sha !== commit ||
    fullName(run.repository) !== repository ||
    fullName(run.head_repository) !== repository ||
    run.status !== "completed" ||
    run.conclusion !== "success"
  ) {
    throw new NotVerified(`ci.yml run ${runId} is not a completed successful full run on ${commit}`);
  }

  // Every job of the latest attempt ran in that attempt and passed. A re-run of failed jobs only mixes attempts: the
  // jobs it did not re-run keep their earlier attempt, and that is refused.
  const jobs: Record<string, unknown>[] = [];
  let jobTotal: unknown;
  for (let page = 1; ; page++) {
    if (page > MAX_JOB_PAGES) throw new NotVerified(`ci.yml run ${runId} has more jobs than this reads`);
    const body = await get(`/actions/runs/${runId}/jobs?filter=latest&per_page=100&page=${page}`, "the job list");
    if (!Array.isArray(body.jobs)) throw new NotVerified("the job list has no jobs array");
    if (page === 1) jobTotal = body.total_count;
    else if (body.total_count !== jobTotal) throw new NotVerified("the job list changed while it was read");
    jobs.push(...body.jobs.map((j) => record(j, "a job")));
    if (typeof jobTotal !== "number") throw new NotVerified("the job list has no total");
    if (body.jobs.length === 0 || jobs.length >= jobTotal) break;
  }
  if (jobs.length === 0 || jobs.length !== jobTotal)
    throw new NotVerified(`ci.yml run ${runId} job list is incomplete`);
  if (new Set(jobs.map((j) => j.id)).size !== jobs.length) throw new NotVerified("the job list repeats a job");
  for (const job of jobs) {
    const name = typeof job.name === "string" ? job.name : String(job.id);
    if (job.run_id !== runId || job.head_sha !== commit) {
      throw new NotVerified(`job ${name} is not of ci.yml run ${runId} on ${commit}`);
    }
    if (job.run_attempt !== attempt) {
      throw new NotVerified(
        `ci.yml run ${runId} mixes attempts: job ${name} is from attempt ${String(job.run_attempt)}, not ${attempt}`,
      );
    }
    if (job.status !== "completed" || job.conclusion !== "success") {
      throw new NotVerified(
        `ci.yml run ${runId} job ${name} is ${String(job.status)}/${String(job.conclusion)}: every job of a push to main must pass`,
      );
    }
  }
  if (jobs.filter((j) => j.name === GATE_JOB).length !== 1) {
    throw new NotVerified(`ci.yml run ${runId} has no single gate job ${GATE_JOB}`);
  }
  return { verified: true, runId, attempt, jobs: jobs.length };
}

export async function runVerifyMainCi(
  env: Readonly<Record<string, string | undefined>>,
  write: (s: string) => void,
  http?: MainCiHttp,
): Promise<number> {
  const verdict = await verifyMainCi(
    {
      api: env.GITHUB_API_URL ?? "https://api.github.com",
      repository: env.GITHUB_REPOSITORY ?? "",
      commit: env.GITHUB_SHA ?? "",
      token: env.GITHUB_TOKEN ?? "",
    },
    http,
  );
  if (verdict.verified) {
    write(
      `main-ci: verified: ci.yml run ${verdict.runId} attempt ${verdict.attempt}, a push to main on ${env.GITHUB_SHA ?? ""}, passed all ${verdict.jobs} jobs\n`,
    );
  } else {
    write(`main-ci: not verified (${verdict.reason}); the ci job runs ci.yml on the tagged commit instead\n`);
  }
  const output = env.GITHUB_OUTPUT;
  if (!output) {
    write("main-ci: GITHUB_OUTPUT is not set\n");
    return 1;
  }
  appendFileSync(output, `verified=${verdict.verified ? "true" : "false"}\n`);
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await runVerifyMainCi(process.env, (line) => process.stdout.write(line));
}
