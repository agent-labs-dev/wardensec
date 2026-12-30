// biome-ignore lint/style/noRestrictedImports: the scheduling fixture runs the workflow's shell and Git commands.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { wallTimeFiles } from "./vitest-wall-time-files.js";

type GateStep = {
  id?: string;
  if?: string;
  run?: string;
  uses?: string;
  env?: Record<string, string>;
  "continue-on-error"?: unknown;
};
export type CiJob = {
  name?: string;
  strategy?: { matrix?: { part?: string } };
  "continue-on-error"?: unknown;
  outputs?: Record<string, string>;
  needs?: string | string[];
  if?: string;
  "runs-on"?: string;
  steps?: GateStep[];
};

type Workflow = { on: Record<string, { types?: string[]; branches?: string[] } | null>; jobs: Record<string, CiJob> };
// What the `affected` step of `changes` reports when it runs on a PR update: the fixture
// cannot run vitest's graph over a temporary tree, so the schedule is evaluated for a selection that holds tests and
// changes no policy input. tools/ci-affected.test.ts covers the selection itself.
const ASSUMED_SELECTION: Record<string, string> = {
  run: "true",
  policy: "false",
  console_layout: "false",
  affected_all: "false",
  affected_parts: '["1/1"]',
};

// One operand of a `changes` output mapping: a step output, a comparison of one, or a quoted literal.
type Value = string | boolean;
function evaluateOutput(expr: string, steps: Record<string, Record<string, string>>): string {
  const body = /^\$\{\{ (.+) \}\}$/.exec(expr)?.[1];
  if (!body) throw new Error(`unsupported changes output: ${expr}`);
  const operands = body.split(" || ").map((part): Value => {
    const literal = /^'([^']*)'$/.exec(part);
    if (literal) return literal[1] ?? "";
    const m = /^steps\.([\w-]+)\.outputs\.(\w+)(?: (==|!=) '([^']*)')?$/.exec(part);
    if (!m) throw new Error(`unsupported changes output term: ${part}`);
    const value = steps[m[1] ?? ""]?.[m[2] ?? ""] ?? "";
    return m[3] ? (value === m[4]) === (m[3] === "==") : value;
  });
  // GitHub's `||` yields its first truthy operand, else its last.
  const picked = operands.find((v) => v !== false && v !== "") ?? operands.at(-1) ?? "";
  return String(picked);
}

export function evaluateSchedule(workflow: Workflow): Record<string, string[]> {
  const { jobs } = workflow;
  const dir = makeTempDir("warden-schedule-");
  // The caller's GIT_* variables (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, ...) would point git at another repository,
  // so every call here runs with them removed: the fixture only ever writes inside its own temporary directory.
  const gitEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));
  const git = (...args: string[]) => execFileSync("git", args, { cwd: dir, encoding: "utf8", env: gitEnv }).trim();
  try {
    git("init", "-q", "-b", "main");
    // A clean CI runner may have no Git identity.
    for (const [field, fallback] of [
      ["user.name", "Fixture"],
      ["user.email", "fixture@example.invalid"],
    ] as const) {
      if (!git("config", "--default", "", "--get", field)) git("config", field, fallback);
    }
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src/index.ts"), "export {};\n");
    git("add", "src");
    git("commit", "-qm", "Main");
    const mainSha = git("rev-parse", "HEAD");
    git("update-ref", "refs/remotes/origin/main", mainSha);
    git("tag", "v1");
    const schedule: Record<string, string[]> = {};
    function record(
      name: string,
      ref: string,
      action?: string,
      branch?: string,
      draft = false,
      label = "",
      cutover = false,
    ) {
      const key = [name, ref, action, branch, draft ? "draft" : "", label, cutover ? "cutover" : ""]
        .filter(Boolean)
        .join(" ");
      const trigger = workflow.on[name];
      if (
        !(name in workflow.on) ||
        (action && !trigger?.types?.includes(action)) ||
        (name === "push" && !trigger?.branches?.includes(ref.slice("refs/heads/".length)))
      ) {
        schedule[key] = [];
        return;
      }
      const changesSteps = jobs.changes?.steps ?? [];
      const step = changesSteps.find((s) => s.run?.includes("GITHUB_OUTPUT"));
      if (
        !step?.id ||
        !step.run ||
        step.env?.PR_BASE_SHA !== `\${{ github.event.pull_request.base.sha }}` ||
        step.env?.PR_ACTION !== `\${{ github.event.action }}` ||
        step.env?.PR_LABEL !== `\${{ github.event.label.name }}`
      ) {
        throw new Error("missing path step or PR event mapping");
      }
      const output = join(dir, "outputs");
      writeFileSync(output, "");
      execFileSync("bash", ["-c", step.run], {
        cwd: dir,
        env: {
          PATH: process.env.PATH,
          // A workflow_call inherits its caller's event and ref: the release build calls this gate from a push of a
          // tag, so its event name is "push" on a tag ref, never on refs/heads/main.
          GITHUB_EVENT_NAME: name === "workflow_call" ? "push" : name,
          GITHUB_REF: ref,
          PR_BASE_SHA: name === "pull_request" ? mainSha : "",
          PR_ACTION: action ?? "",
          PR_LABEL: label,
          LEGACY_CUTOVER: String(cutover),
          EXPECTED_HEAD: name === "workflow_dispatch" ? git("rev-parse", "HEAD") : "",
          GITHUB_OUTPUT: output,
        },
      });
      const steps: Record<string, Record<string, string>> = {
        [step.id]: Object.fromEntries(
          readFileSync(output, "utf8")
            .trim()
            .split("\n")
            .map((line) => line.split("=")),
        ),
      };
      // The other steps that set outputs run on a condition over the path step's outputs.
      const selection =
        branch === "wall-time"
          ? { ...ASSUMED_SELECTION, run: "false", wall_time: "true" }
          : branch === "console"
            ? { ...ASSUMED_SELECTION, console_layout: "true" }
            : branch === "selection-fallback" || branch === "alb-workflow"
              ? {
                  ...ASSUMED_SELECTION,
                  policy: String(branch === "selection-fallback"),
                  console_layout: String(branch === "selection-fallback"),
                  affected_all: "true",
                  wall_time: "true",
                }
              : ASSUMED_SELECTION;
      for (const other of changesSteps) {
        if (!other.id || other === step) continue;
        const cond = /^steps\.([\w-]+)\.outputs\.(\w+) == '(true|false)'$/.exec(other.if ?? "");
        if (!cond) throw new Error(`unsupported condition on changes step ${other.id}: ${other.if}`);
        const ran = steps[cond[1] ?? ""]?.[cond[2] ?? ""] === cond[3];
        if (other.id !== "affected") throw new Error(`no assumed outputs for changes step ${other.id}`);
        steps[other.id] = ran ? selection : {};
      }
      const outputs = new Map<string, string>();
      const outputOf = (key: string): string => {
        let v = outputs.get(key);
        if (v === undefined) {
          const mapping = jobs.changes?.outputs?.[key];
          if (!mapping) throw new Error(`changes has no output ${key}`);
          v = evaluateOutput(mapping, steps);
          outputs.set(key, v);
        }
        return v;
      };
      function runs(name: string): boolean {
        const job = jobs[name];
        if (!job) throw new Error(`missing CI job: ${name}`);
        const admit =
          "github.event_name != 'pull_request' || github.event.action != 'labeled' || github.event.label.name == 'full-ci'";
        if (name === "changes" || name === "gate") {
          const expected =
            name === "changes" ? `github.event.pull_request.draft != true && (${admit})` : `always() && (${admit})`;
          if (job.if !== expected) throw new Error(`unsupported admission condition: ${job.if}`);
          return (name !== "changes" || !draft) && (action !== "labeled" || label === "full-ci");
        }
        const terms = job.if?.split(" && ") ?? [];
        const needs = typeof job.needs === "string" ? [job.needs] : (job.needs ?? []);
        return (
          (terms.includes("always()") || needs.every(runs)) &&
          terms.every((term) => {
            if (term === "always()") return true;
            const compare = /^needs\.changes\.outputs\.(\w+) (==|!=) '(true|false)'$/.exec(term);
            if (!compare) throw new Error(`unsupported CI condition: ${term}`);
            if (!needs.includes("changes")) throw new Error(`${name} reads changes outputs without needing changes`);
            const value = runs("changes") ? outputOf(compare[1] ?? "") : "";
            return (value === compare[3]) === (compare[2] === "==");
          })
        );
      }
      schedule[key] = Object.keys(jobs).filter(runs).sort();
    }
    record("push", "refs/heads/main");
    record("workflow_dispatch", "refs/heads/main");
    git("checkout", "-q", "--detach", "v1");
    record("workflow_dispatch", "refs/tags/v1");
    record("workflow_call", "refs/tags/v1");
    function fixtureBranch(branch: string, path: string) {
      git("checkout", "-q", "-b", branch, "main");
      const file = join(dir, path);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, "changed\n");
      git("add", path);
      git("commit", "-qm", branch);
    }
    for (const [branch, path] of [
      ["docs", "CONTRIBUTING.md"],
      ["code", "src/index.ts"],
    ] as const) {
      fixtureBranch(branch, path);
      record("workflow_dispatch", `refs/heads/${branch}`);
      for (const action of ["ready_for_review", "opened", "synchronize", "reopened"]) {
        record("pull_request", "refs/pull/1/merge", action, branch, false, "full-ci");
      }
      record("pull_request", "refs/pull/1/merge", "synchronize", branch, false, "", true);
      record("pull_request", "refs/pull/1/merge", "labeled", branch, false, "full-ci");
      record("pull_request", "refs/pull/1/merge", "labeled", branch, true, "full-ci");
      record("pull_request", "refs/pull/1/merge", "labeled", branch, false, "review");
      // Draft updates retain the gate alone.
      for (const action of ["opened", "synchronize", "reopened"]) {
        record("pull_request", "refs/pull/1/merge", action, branch, true);
      }
    }
    const wallTimeFixture = wallTimeFiles.find((file) => file.startsWith("src/"));
    if (!wallTimeFixture) throw new Error("missing a source timing file for the affected fixture");
    for (const [branch, path] of [
      ["alb-workflow", ".github/workflows/alb-policy-groups.yml"],
      ["alb-tests", "src/collectors/aws/pq-alb.test.ts"],
      ["wall-time", wallTimeFixture],
      ["console", "src/console/css-now.ts"],
      ["selection-fallback", "infra/fixture.txt"],
    ] as const) {
      fixtureBranch(branch, path);
      record("pull_request", "refs/pull/1/merge", "synchronize", branch);
    }
    return schedule;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Print the full labelled PR job graph without running any workflow shell:
// npx --no-install tsx tools/ci-schedule.ts --full-jobs < .github/workflows/ci.yml
export function fullJobNames(workflow: Workflow): string[] {
  const { jobs } = workflow;
  const paths = jobs.changes?.steps?.find((step) => step.id === "paths")?.run ?? "";
  const fullCase = /^ +full\)\n([\s\S]+?);;/m.exec(paths)?.[1] ?? "";
  const dependencies = jobs.gate?.needs;
  if (
    !Array.isArray(dependencies) ||
    new Set([...dependencies, "gate"]).size !== Object.keys(jobs).length ||
    Object.keys(jobs).some((id) => id !== "gate" && !dependencies.includes(id))
  ) {
    throw new Error("the full gate must account for every CI job");
  }
  const names = Object.entries(jobs).flatMap(([id, job]) => {
    const name = job.name ?? id;
    if (id === "gate") {
      if (!name.endsWith("&& 'ci-full' || 'ci' }}")) throw new Error("missing full gate name");
      return ["ci-full"];
    }
    const matrix = job.strategy?.matrix;
    if (!matrix && !name.includes("${{")) return [name];
    const output = /^\$\{\{ fromJSON\(needs\.changes\.outputs\.(\w+)\) \}\}$/.exec(matrix?.part ?? "")?.[1];
    const mapping = output && jobs.changes?.outputs?.[output];
    const variable = mapping && /^\$\{\{ steps\.paths\.outputs\.(\w+) /.exec(mapping)?.[1];
    const literal = variable && new RegExp(`\\b${variable}='([^']+)'`).exec(fullCase)?.[1];
    if (!literal || Object.keys(matrix ?? {}).length !== 1 || !name.includes(`\${{ matrix.part }}`)) {
      throw new Error(`unsupported full matrix for ${id}`);
    }
    const parts: unknown = JSON.parse(literal);
    if (!Array.isArray(parts) || !parts.length || parts.some((part) => typeof part !== "string")) {
      throw new Error(`invalid full matrix for ${id}`);
    }
    return parts.map((part: string) => {
      const expanded = name.replace(`\${{ matrix.part }}`, part);
      if (expanded.includes("${{")) throw new Error(`unsupported full job name for ${id}`);
      return expanded;
    });
  });
  if (new Set(names).size !== names.length) throw new Error("duplicate full job names");
  return names.sort();
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv[2] !== "--full-jobs") throw new Error("expected --full-jobs");
  process.stdout.write(`${JSON.stringify(fullJobNames(parse(readFileSync(0, "utf8"))))}\n`);
}
