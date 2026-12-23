import type { BaselineStage, RunStages, Stage, StageName } from "../lifecycle.js";

/** A stage double that does nothing and reports nothing. */
export const idleStage: Stage = () => Promise.resolve({});

/** Every stage, as a test gives it: the ones named, and an idle double for each other one. */
export function testStages(over: Partial<RunStages> = {}): RunStages {
  const names: Record<StageName, true> = {
    selfcheck: true,
    collect_aws: true,
    collect_k8s: true,
    vulns: true,
    normalise: true,
    diff: true,
    graph: true,
    rules: true,
    late_meta: true,
    learn: true,
    investigate: true,
    cases: true,
    render: true,
    persist_post: true,
    agents: true,
  };
  return Object.fromEntries((Object.keys(names) as StageName[]).map((n) => [n, over[n] ?? idleStage])) as Record<
    StageName,
    Stage
  >;
}

/** A baseline double: no prior run. */
export const idleBaseline: BaselineStage = () => Promise.resolve({});
