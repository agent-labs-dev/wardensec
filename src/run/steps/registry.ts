import type { BudgetId } from "../../obs/contract.js";
import { STEP_NAMES, STEP_WALL_MS, type StepName } from "../budgets.js";
import type { BaselineStage, RunStages, Stage, StageName } from "../lifecycle.js";
import * as agents from "./agents.js";
import * as cases from "./cases.js";
import * as collect_aws from "./collect_aws.js";
import * as collect_k8s from "./collect_k8s.js";
import type { StageDeps } from "./common.js";
import * as diff from "./diff.js";
import * as graph from "./graph.js";
import * as investigate from "./investigate.js";
import * as late_meta from "./late_meta.js";
import * as learn from "./learn.js";
import * as normalise from "./normalise.js";
import * as persist_post from "./persist_post.js";
import * as render from "./render.js";
import * as rules from "./rules.js";
import * as scope from "./scope.js";
import * as selfcheck from "./selfcheck.js";
import * as vulns from "./vulns.js";

// The run steps registry. One line per step, in run order.

interface EntryBase<N extends StepName> {
  name: N;
  wall_ms: number | null;
  budgets: readonly BudgetId[];
}

export type StepEntry =
  | (EntryBase<"boot" | "exit"> & { kind: "runner" })
  | (EntryBase<"scope"> & { kind: "scope"; baseline: (deps: StageDeps) => BaselineStage })
  | (EntryBase<StageName> & { kind: "stage"; stage: (deps: StageDeps) => Stage });

export const STEP_REGISTRY: readonly StepEntry[] = [
  { name: "boot", wall_ms: STEP_WALL_MS.boot, budgets: [], kind: "runner" },
  { name: "selfcheck", wall_ms: STEP_WALL_MS.selfcheck, budgets: [], kind: "stage", stage: selfcheck.stage },
  { name: "scope", wall_ms: STEP_WALL_MS.scope, budgets: [], kind: "scope", baseline: scope.baseline },
  { name: "collect_aws", wall_ms: STEP_WALL_MS.collect_aws, budgets: [], kind: "stage", stage: collect_aws.stage },
  { name: "collect_k8s", wall_ms: STEP_WALL_MS.collect_k8s, budgets: [], kind: "stage", stage: collect_k8s.stage },
  // the scanner sweep's vulnerability chain.
  { name: "vulns", wall_ms: STEP_WALL_MS.vulns, budgets: [], kind: "stage", stage: vulns.stage },
  {
    name: "normalise",
    wall_ms: STEP_WALL_MS.normalise,
    budgets: ["nameform_ops"],
    kind: "stage",
    stage: normalise.stage,
  },
  { name: "diff", wall_ms: STEP_WALL_MS.diff, budgets: [], kind: "stage", stage: diff.stage },
  {
    name: "graph",
    wall_ms: STEP_WALL_MS.graph,
    budgets: ["graph_ops", "glob_ops"],
    kind: "stage",
    stage: graph.stage,
  },
  { name: "rules", wall_ms: STEP_WALL_MS.rules, budgets: [], kind: "stage", stage: rules.stage },
  {
    name: "investigate",
    wall_ms: STEP_WALL_MS.investigate,
    budgets: ["phase_a_rows"],
    kind: "stage",
    stage: investigate.stage,
  },
  { name: "late_meta", wall_ms: STEP_WALL_MS.late_meta, budgets: [], kind: "stage", stage: late_meta.stage },
  { name: "learn", wall_ms: STEP_WALL_MS.learn, budgets: [], kind: "stage", stage: learn.stage },
  { name: "cases", wall_ms: STEP_WALL_MS.cases, budgets: [], kind: "stage", stage: cases.stage },
  { name: "render", wall_ms: STEP_WALL_MS.render, budgets: [], kind: "stage", stage: render.stage },
  { name: "persist_post", wall_ms: STEP_WALL_MS.persist_post, budgets: [], kind: "stage", stage: persist_post.stage },
  // the agents, after the run is recorded and posted.
  { name: "agents", wall_ms: STEP_WALL_MS.agents, budgets: [], kind: "stage", stage: agents.stage },
  { name: "exit", wall_ms: STEP_WALL_MS.exit, budgets: [], kind: "runner" },
];

// Why a registry is not a run order, as sentences; empty when it is one.
export function registryProblems(registry: readonly StepEntry[]): string[] {
  const problems: string[] = [];
  const names = registry.map((e) => e.name);
  if (names.join(",") !== STEP_NAMES.join(",")) {
    problems.push(`the registry runs ${names.join(", ")}; STEP_NAMES is ${STEP_NAMES.join(", ")}`);
  }
  for (const e of registry) {
    if (e.wall_ms !== STEP_WALL_MS[e.name]) {
      problems.push(`step ${e.name}: wall ${e.wall_ms} is not STEP_WALL_MS.${e.name} (${STEP_WALL_MS[e.name]})`);
    }
    if (new Set(e.budgets).size !== e.budgets.length) problems.push(`step ${e.name} names a budget twice`);
  }
  return problems;
}

// The stages and the baseline load the runner injects, built from the registry. Refuses a registry that is not a run
// order rather than running a partial pipeline.
export function stagesFrom(
  deps: StageDeps,
  registry: readonly StepEntry[] = STEP_REGISTRY,
): { stages: RunStages; baseline: BaselineStage } {
  const problems = registryProblems(registry);
  if (problems.length > 0) throw new Error(`steps registry: ${problems.join("; ")}`);
  const stages: Partial<Record<StageName, Stage>> = {};
  let baseline: BaselineStage | undefined;
  for (const e of registry) {
    if (e.kind === "stage") stages[e.name] = e.stage(deps);
    else if (e.kind === "scope") baseline = e.baseline(deps);
  }
  const missing = STEP_NAMES.filter(
    (n): n is StageName => n !== "boot" && n !== "scope" && n !== "exit" && stages[n as StageName] === undefined,
  );
  if (baseline === undefined || missing.length > 0) {
    throw new Error(
      `steps registry: no work for ${[...missing, ...(baseline === undefined ? ["scope"] : [])].join(", ")}`,
    );
  }
  return { stages: stages as RunStages, baseline };
}
