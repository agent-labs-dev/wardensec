import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import { EKSClient, ListClustersCommand } from "@aws-sdk/client-eks";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import ts from "typescript";
import { beforeEach, describe, expect, it } from "vitest";
import { CONTRACT as AGENTS } from "../../agent/obs.contract.js";
import { CONTRACT as AUTHORITY } from "../../authority/obs.contract.js";
import { limitsOf } from "../../collectors/budget.js";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { kernelDefaultPolicy } from "../../config/ledger-policy.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { CONTRACT as DEFEND } from "../../defend/obs.contract.js";
import { CONTRACT as INTELLIGENCE } from "../../intel/obs.contract.js";
import { createObsLogger } from "../../log.js";
import { MINIMAL_CONFIG_YAML } from "../../model/__fixtures__/samples.js";
import type { ContractStep } from "../../obs/contract.js";
import { CONTRACT as DISTRIBUTION } from "../../release/obs.contract.js";
import { CONTRACT as RESILIENCE } from "../../witness/obs.contract.js";
import { testStages } from "../__fixtures__/stages.js";
import { FULL_SCAN_COLLECT_WALL_MS, STEP_NAMES, STEP_WALL_MS, stepBudgets } from "../budgets.js";
import type { StepRecord } from "../exit.js";
import { type RunStages, runLifecycle, type Stage } from "../lifecycle.js";
import { STATIC_REGIONS } from "../scope.js";
import { buildStages } from "../stages.js";
import { registryProblems, STEP_REGISTRY, type StepEntry, stagesFrom } from "./registry.js";

// The run steps were one 2,100-line file that sixteen slices edit. Each step now has its own file under src/run/steps/
// and one line in the registry, and this test holds the shape:
//
//   1. the registry is the run order: every step of STEP_NAMES once, in order, with its wall from STEP_WALL_MS;
//   2. every registered step is declared in exactly one subsystem contract, with the registry's wall and budgets;
//   3. each line's work is the `stage` (or, for scope, `baseline`) its own step file exports, and the directory holds
//      exactly those files, the registry and the shared module;
//   4. no step file imports another step file, and the old path holds no step;
//   5. every step the run reaches yields one StepRecord through the single `onStep` hook, in order, equal to the
//      record the run returns; a hook that throws changes nothing.

const STEPS_DIR = fileURLToPath(new URL(".", import.meta.url));
const RUN_DIR = join(STEPS_DIR, "..");

const RUNNER_STEPS = ["boot", "exit"];

describe("the registry is the run order", () => {
  it("lists every step of STEP_NAMES once, in order, with the wall the step budgets use", () => {
    expect(STEP_REGISTRY.map((e) => e.name)).toEqual([...STEP_NAMES]);
    expect(registryProblems(STEP_REGISTRY)).toEqual([]);
    const limits = limitsOf(kernelDefaultPolicy().policy);
    const budgets = stepBudgets(limits);
    const full = stepBudgets(limits, "full");
    for (const e of STEP_REGISTRY) {
      expect(e.wall_ms, e.name).toBe(STEP_WALL_MS[e.name]);
      // Vulnerability matching runs only on full scans.
      expect((e.name === "vulns" ? full : budgets).find((b) => b.name === e.name)?.wall_ms, e.name).toBe(e.wall_ms);
    }
    expect(budgets.map((b) => b.name)).toEqual([...STEP_NAMES]);
  });

  it("declares budgets per entry, each a known budget id, none twice", () => {
    for (const e of STEP_REGISTRY) {
      expect(Array.isArray(e.budgets), e.name).toBe(true);
      expect(new Set(e.budgets).size, e.name).toBe(e.budgets.length);
    }
  });

  it("refuses a registry that skips, repeats or reorders a step, or times one against another wall", () => {
    const [first, second, ...rest] = STEP_REGISTRY as [StepEntry, StepEntry, ...StepEntry[]];
    expect(registryProblems([first, ...rest])).not.toEqual([]);
    expect(registryProblems([first, second, second, ...rest])).not.toEqual([]);
    expect(registryProblems([second, first, ...rest])).not.toEqual([]);
    const slow = STEP_REGISTRY.map((e) => (e.name === "rules" ? { ...e, wall_ms: 99_000 } : e));
    expect(registryProblems(slow)).toEqual([expect.stringContaining("step rules: wall 99000")]);
    const twice = STEP_REGISTRY.map((e) => (e.name === "rules" ? { ...e, budgets: ["a", "a"] as never[] } : e));
    expect(registryProblems(twice)).toEqual(["step rules names a budget twice"]);
    // The stages are built from the registry alone, so a broken one builds nothing.
    expect(() => stagesFrom({}, [first, ...rest])).toThrow(/steps registry/);
    // A stage line missing its work is caught too: here the rules line claims to be the runner's own.
    const orphan = STEP_REGISTRY.map((e) =>
      e.name === "rules" ? ({ name: "rules", wall_ms: e.wall_ms, budgets: [], kind: "runner" } as never) : e,
    );
    expect(() => stagesFrom({}, orphan)).toThrow(/no work for rules/);
  });

  it("builds a stage for every step the runner does not run itself, and the baseline load for scope", () => {
    const composed = buildStages();
    const stageNames = Object.keys(testStages()).sort();
    expect(Object.keys(composed.stages).sort()).toEqual(stageNames);
    for (const name of stageNames) expect(typeof composed.stages[name as keyof RunStages], name).toBe("function");
    expect(typeof composed.baseline).toBe("function");
    expect(typeof composed.gate).toBe("function");
    expect(
      STEP_REGISTRY.filter((e) => e.kind === "stage")
        .map((e) => e.name)
        .sort(),
    ).toEqual(stageNames);
  });
});

describe("every registered step is declared in exactly one contract", () => {
  const contracts: readonly { subsystem: string; steps: readonly ContractStep[] }[] = [
    DEFEND,
    INTELLIGENCE,
    AUTHORITY,
    DISTRIBUTION,
    RESILIENCE,
    // the agents' own contract declares the agents step.
    AGENTS,
  ];

  it("once, with the registry's wall and budgets", () => {
    for (const e of STEP_REGISTRY) {
      const declared = contracts.flatMap((c) =>
        c.steps.filter((s) => s.name === e.name).map((s) => ({ subsystem: c.subsystem, ...s })),
      );
      expect(declared, e.name).toHaveLength(1);
      expect(declared[0]?.wall_ms, e.name).toBe(e.wall_ms);
      expect([...(declared[0]?.budgets ?? [])].sort(), e.name).toEqual([...e.budgets].sort());
    }
  });

  it("and no contract declares a run step the registry does not run", () => {
    const registered = new Set<string>(STEP_REGISTRY.map((e) => e.name));
    const runSteps = new Set<string>(STEP_NAMES);
    for (const c of contracts) {
      for (const s of c.steps) if (runSteps.has(s.name)) expect(registered.has(s.name), s.name).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The files.

function source(path: string): ts.SourceFile {
  return ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.ES2022, true);
}

function moduleSpecifiers(file: ts.SourceFile): string[] {
  return file.statements.flatMap((s) =>
    (ts.isImportDeclaration(s) || ts.isExportDeclaration(s)) &&
    s.moduleSpecifier !== undefined &&
    ts.isStringLiteral(s.moduleSpecifier)
      ? [s.moduleSpecifier.text]
      : [],
  );
}

// A module by its path on disk: Vite cannot follow a variable import of a .js name that is really a .ts file.
async function load(path: string): Promise<Record<string, unknown>> {
  return (await import(/* @vite-ignore */ pathToFileURL(path).href)) as Record<string, unknown>;
}

const STEP_FILES = STEP_REGISTRY.filter((e) => e.kind !== "runner").map((e) => e.name);
// A step's file that lands before its step is registered. registered the agents step (its follow-up executor moved to
// src/run/agents/followup.ts), so none is pending.
const PENDING_STEP_FILES: string[] = [];

describe("one file per step", () => {
  it("holds exactly one file per step the runner does not run itself, the registry and the shared module", () => {
    const files = readdirSync(STEPS_DIR)
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
      .map((f) => f.slice(0, -3))
      .sort();
    expect(files).toEqual([...STEP_FILES, ...PENDING_STEP_FILES, "common", "registry"].sort());
    for (const p of PENDING_STEP_FILES) expect(STEP_FILES).not.toContain(p);
    expect(
      STEP_REGISTRY.filter((e) => e.kind === "runner")
        .map((e) => e.name)
        .sort(),
    ).toEqual([...RUNNER_STEPS].sort());
  });

  it("registers the very function each step file exports", async () => {
    for (const e of STEP_REGISTRY) {
      if (e.kind === "runner") continue;
      const mod = await load(join(STEPS_DIR, `${e.name}.ts`));
      if (e.kind === "scope") expect(e.baseline, e.name).toBe(mod.baseline);
      else expect(e.stage, e.name).toBe(mod.stage);
    }
  });

  it("never imports another step file: only the shared module, so one step's edit stays in one file", () => {
    const siblings = new Set([...STEP_FILES, "registry"].map((n) => `./${n}.js`));
    for (const name of STEP_FILES) {
      const imported = moduleSpecifiers(source(join(STEPS_DIR, `${name}.ts`)));
      expect(
        imported.filter((m) => siblings.has(m)),
        name,
      ).toEqual([]);
    }
    const common = moduleSpecifiers(source(join(STEPS_DIR, "common.ts")));
    expect(common.filter((m) => siblings.has(m))).toEqual([]);
    // The registry imports every step file, once each, and nothing else from this directory but the shared types.
    const registry = moduleSpecifiers(source(join(STEPS_DIR, "registry.ts"))).filter((m) => m.startsWith("./"));
    expect(registry.sort()).toEqual([...STEP_FILES.map((n) => `./${n}.js`), "./common.js"].sort());
  });

  it("leaves run/stages.ts holding no step: re-exports, the composed stages and the tick gate's wiring", () => {
    const file = source(join(RUN_DIR, "stages.ts"));
    const allowed = new Set(["ComposedStages", "runGate", "buildStages"]);
    const extra: string[] = [];
    for (const s of file.statements) {
      if (ts.isImportDeclaration(s)) continue;
      if (ts.isExportDeclaration(s) && s.moduleSpecifier !== undefined) continue;
      const name =
        ts.isFunctionDeclaration(s) || ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s)
          ? s.name?.text
          : undefined;
      if (name === undefined || !allowed.has(name)) extra.push(s.getText(file).split("\n")[0] ?? "");
    }
    expect(extra).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The hook.

const HUB = "123456789012";
const HUB_ARN = `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/eks-reference-wardensec-abc123`;
const ISSUER = "https://oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE";
const ENV = { AWS_REGION: "us-west-2", AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials" };
const SINGLE_ACCOUNT = `${MINIMAL_CONFIG_YAML}org:\n  mode: none\naccounts:\n  - id: "${HUB}"\n`;

const sts = mockClient(STSClient);
const account = mockClient(AccountClient);
const eks = mockClient(EKSClient);

beforeEach(() => {
  sts.reset();
  account.reset();
  eks.reset();
  sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
  account.on(ListRegionsCommand).resolves({
    Regions: STATIC_REGIONS.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" as const })),
  });
  eks.on(ListClustersCommand).resolves({ clusters: [] });
});

function loaded() {
  const paths = makeEstate({ config: SINGLE_ACCOUNT, namespace: "wardensec" });
  const payload = Buffer.from(JSON.stringify({ iss: ISSUER })).toString("base64url");
  writeFileSync(join(dirname(paths.namespaceFile), "token"), `eyJhbGciOiJSUzI1NiJ9.${payload}.sig`);
  return { paths, config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }) };
}

function stages(overrides: Partial<RunStages> = {}): RunStages {
  const ok: Stage = () => Promise.resolve({});
  const base = testStages(Object.fromEntries(Object.keys(testStages()).map((k) => [k, ok])));
  return { ...base, ...overrides };
}

function run(overrides: Partial<RunStages>, onStep?: (r: Readonly<StepRecord>) => void) {
  const { paths, config: loadedConfig } = loaded();
  return runLifecycle({
    config: loadedConfig,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    stages: stages(overrides),
    baseline: () => Promise.resolve({ note: "BOOTSTRAP" }),
    ...(onStep === undefined ? {} : { onStep }),
  });
}

describe("every step yields one StepRecord through onStep", () => {
  it("a whole run: one record per registered step, in registry order, equal to the run's own", async () => {
    const seen: StepRecord[] = [];
    const result = await run({}, (r) => seen.push({ ...r }));
    expect(seen.map((r) => r.name)).toEqual(STEP_REGISTRY.map((e) => e.name));
    expect(seen).toEqual(result.steps);
    // Each record carries the wall its registry entry declares (the full scan's own for its collection), and a
    // measured duration.
    for (const r of seen) {
      const declared = STEP_REGISTRY.find((e) => e.name === r.name)?.wall_ms;
      expect(r.wall_ms, r.name).toBe(r.name === "collect_aws" ? FULL_SCAN_COLLECT_WALL_MS : declared);
      expect(r.duration_ms, r.name).toBeGreaterThanOrEqual(0);
    }
  });

  it("a run that stops: one record per step reached, the failed one included, then exit; none twice", async () => {
    const seen: StepRecord[] = [];
    const result = await run({ rules: () => Promise.reject(new Error("boom")) }, (r) => seen.push({ ...r }));
    expect(result.state).toBe("FAILED");
    expect(seen).toEqual(result.steps);
    const upTo = STEP_NAMES.slice(0, STEP_NAMES.indexOf("rules") + 1);
    expect(seen.map((r) => r.name)).toEqual([...upTo, "exit"]);
    expect(seen.find((r) => r.name === "rules")?.outcome).toBe("failed");
  });

  it("a skipped step still yields its record", async () => {
    const seen: StepRecord[] = [];
    const { paths } = loaded();
    const base = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const off = { ...base, config: { ...base.config, kubernetes: { ...base.config.kubernetes, enabled: false } } };
    const result = await runLifecycle({
      config: off,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: stages(),
      baseline: () => Promise.resolve({}),
      onStep: (r) => seen.push({ ...r }),
    });
    expect(seen).toEqual(result.steps);
    expect(seen.map((r) => r.name)).toEqual([...STEP_NAMES]);
    expect(seen.find((r) => r.name === "collect_k8s")).toMatchObject({
      outcome: "skipped",
      note: "KubernetesDisabled",
    });
  });

  it("a hook that throws, or tries to change the record, changes nothing about the run", async () => {
    const quiet = await run({});
    const loud = await run({}, (r) => {
      (r as StepRecord).outcome = "failed";
      throw new Error("observer broke");
    });
    expect(loud.state).toBe(quiet.state);
    expect(loud.summary.exit_code).toBe(quiet.summary.exit_code);
    expect(loud.steps.map((s) => [s.name, s.outcome, s.state])).toEqual(
      quiet.steps.map((s) => [s.name, s.outcome, s.state]),
    );
  });
});

// The run step `model` is retired. The run is rules-only until the agents step lands, and nothing can put a model step
// back without this test changing: not in the registry, the step names, the stages the registry builds, nor the step
// files.
describe("the retired model step", () => {
  it("is in no registry entry, no step name, no built stage and no step file", () => {
    expect(STEP_REGISTRY.map((e) => e.name as string)).not.toContain("model");
    expect([...STEP_NAMES] as string[]).not.toContain("model");
    expect(Object.keys(stagesFrom({}).stages)).not.toContain("model");
    const here = dirname(fileURLToPath(import.meta.url));
    expect(readdirSync(here)).not.toContain("model.ts");
  });
});
