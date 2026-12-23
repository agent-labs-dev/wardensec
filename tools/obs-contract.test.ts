import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { ROUTES } from "../src/console/routes/index.js";
import { LAMBDA_ENTRIES, TRUST_FUNCTIONS } from "../src/install/contract.js";
import { SEV_ORDER, type Sev } from "../src/model/primitives.js";
import { CATALOG } from "../src/obs/catalog.js";
import {
  BUDGET_IDS,
  CONTRACT_DIRS,
  type ContractMetric,
  HEALTH_ROUTE,
  LEGACY_UNDECLARED,
  metricReaderProblem,
  NEVER_ORACLE_SAFE_CODES,
  ObsContractSchema,
  TILE_OF,
} from "../src/obs/contract.js";
import { SELF_CODES } from "../src/rules/selfcodes/index.js";
import { STEP_NAMES } from "../src/run/budgets.js";
import { STEP_REGISTRY } from "../src/run/steps/registry.js";

// The observability contract. Every subsystem declares its signals in src/<subsystem>/obs.contract.ts, and this file
// is the one test that holds those declarations to the code, so labels, codes and log lines are closed from the first
// line written. A check whose index does not exist yet (the oracle test, the Witness code classes) refuses a
// declaration that needs it rather than waving it through.
//
// It works in both directions wherever an index exists. From a declaration to the code: what a contract names must
// exist, with the same shape. From the code to a declaration: every self code, registered step, catalogue metric, log
// event and console route is declared in exactly one contract, or frozen in a shrink-only legacy list as it stood when
// this test landed. So a change that adds a signal and no contract line fails here.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SRC = join(ROOT, "src");

// ---------------------------------------------------------------------------------------------------------------
// The world the contracts are checked against. Built from the repository for the real run, by hand for the cases.

interface SelfCodeIndexEntry {
  band: readonly [Sev, Sev];
  runbook?: unknown;
  channel?: unknown;
}

interface RegisteredStep {
  name: string;
  wall_ms: number | null;
  budgets: readonly string[];
}

// The catalogue fields a contract metric repeats (src/obs/catalog.ts MetricDef, less the tuple function).
interface CatalogEntry {
  kind: string;
  unit: string;
  labels: readonly string[];
  family: string;
  oracleSafe: boolean;
  optIn?: string;
  buckets?: string;
  emf?: string;
  help: string;
}

const CATALOG_FIELDS = [
  "kind",
  "unit",
  "labels",
  "family",
  "oracleSafe",
  "optIn",
  "buckets",
  "emf",
  "help",
] as const satisfies readonly (keyof CatalogEntry)[];

interface World {
  selfCodes: Readonly<Record<string, SelfCodeIndexEntry>>;
  legacySelfCodes: readonly string[];
  // src/obs/catalog.ts by source name, and the entries frozen as undeclared.
  catalog: ReadonlyMap<string, CatalogEntry>;
  legacyMetrics: readonly string[];
  // LOG_EVENTS members and console route templates frozen as undeclared.
  legacyLogEvents: readonly string[];
  legacyRoutes: readonly string[];
  runbooks: ReadonlySet<string>;
  routes: readonly { method: string; template: string }[];
  stepNames: ReadonlySet<string>;
  // src/run/steps/registry.ts, in run order.
  registry: readonly RegisteredStep[];
  lambdaNames: ReadonlySet<string>;
  budgetIds: ReadonlySet<string>;
  // null while the index does not exist yet (LOG_EVENTS:; WITNESS_CODE_CLASS:; oracle test:).
  logEvents: ReadonlySet<string> | null;
  witnessCodeClass: Readonly<Record<string, string>> | null;
  oracleText: string | null;
  // A repository file's text by its repo-relative path, or null when there is no such file.
  source(path: string): string | null;
}

interface ContractFile {
  dir: string;
  path: string;
  text: string;
  contract: unknown;
}

const escaped = (name: string): string => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// The oracle test proves a name only as a string literal; a producer may name a metric bare, as a template does.
const quoted = (name: string): RegExp => new RegExp(`["'\`]${escaped(name)}["'\`]`);
const whole = (name: string): RegExp => new RegExp(`(?<![A-Za-z0-9_.])${escaped(name)}(?![A-Za-z0-9_.])`);

const PRODUCER_ROOTS = ["src/", "infra/", "deploy/", "charts/"];

// The enum values a contract counts are imported from the module that owns them, never restated (section 4 rule 2).
// An array literal under `enums` in the contract file is a copy.
function copiedEnums(text: string): string[] {
  const sf = ts.createSourceFile("contract.ts", text, ts.ScriptTarget.ES2022, true);
  const unwrap = (e: ts.Expression): ts.Expression => {
    let cur = e;
    while (
      ts.isAsExpression(cur) ||
      ts.isSatisfiesExpression(cur) ||
      ts.isParenthesizedExpression(cur) ||
      ts.isTypeAssertionExpression(cur)
    ) {
      cur = cur.expression;
    }
    return cur;
  };
  const out: string[] = [];
  const visit = (node: ts.Node): void => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === "CONTRACT" &&
      node.initializer
    ) {
      const obj = unwrap(node.initializer);
      if (!ts.isObjectLiteralExpression(obj)) return;
      for (const p of obj.properties) {
        if (!ts.isPropertyAssignment(p) || p.name.getText(sf) !== "enums") continue;
        const enums = unwrap(p.initializer);
        if (!ts.isObjectLiteralExpression(enums)) continue;
        for (const e of enums.properties) {
          if (ts.isPropertyAssignment(e) && ts.isArrayLiteralExpression(unwrap(e.initializer))) {
            out.push(e.name.getText(sf));
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function undeclared(
  problems: string[],
  kind: string,
  list: string,
  existing: readonly string[],
  declared: ReadonlySet<string>,
  legacyList: readonly string[],
): void {
  const legacy = new Set(legacyList);
  for (const name of existing) {
    if (declared.has(name) && legacy.has(name)) {
      problems.push(`${kind} ${name} is declared; remove it from LEGACY_UNDECLARED.${list}`);
    } else if (!declared.has(name) && !legacy.has(name)) {
      problems.push(`${kind} ${name} is declared in no contract`);
    }
  }
  const present = new Set(existing);
  for (const name of legacy) {
    if (!present.has(name)) problems.push(`LEGACY_UNDECLARED.${list} names ${name}, which no longer exists`);
  }
}

function checkContracts(files: readonly ContractFile[], world: World): string[] {
  const problems: string[] = [];
  const owner = new Map<string, string>();
  const once = (kind: string, key: string, where: string): void => {
    const k = `${kind}:${key}`;
    const prev = owner.get(k);
    if (prev !== undefined) problems.push(`${where}: ${kind} ${key} is already declared in ${prev}`);
    else owner.set(k, where);
  };
  const proven = (name: string): boolean => world.oracleText !== null && quoted(name).test(world.oracleText);
  const declaredCodes = new Map<string, { runbook: string; owner_channel: string }>();
  const legacy = new Set(world.legacySelfCodes);
  const routeTemplates = new Set(world.routes.map((r) => r.template));
  const declaredSteps = new Map<string, { wall_ms: number | null; budgets: readonly string[]; where: string }>();
  const declaredMetrics = new Set<string>();
  const declaredEvents = new Set<string>();
  const declaredRoutes = new Set<string>();

  const seenDirs = new Set<string>();
  for (const f of files) {
    const where = f.path;
    const expected = (CONTRACT_DIRS as Record<string, string>)[f.dir];
    if (expected === undefined) {
      problems.push(`${where}: src/${f.dir} is not one of the five contract directories`);
      continue;
    }
    seenDirs.add(f.dir);
    const parsed = ObsContractSchema.safeParse(f.contract);
    if (!parsed.success) {
      for (const issue of parsed.error.issues) problems.push(`${where}: ${issue.path.join(".")}: ${issue.message}`);
      continue;
    }
    const c = parsed.data;
    if (c.subsystem !== expected) problems.push(`${where}: subsystem is ${c.subsystem}, expected ${expected}`);

    for (const name of copiedEnums(f.text)) {
      problems.push(`${where}: enum ${name} is copied as an array literal; import it from the module that owns it`);
    }
    for (const [name, members] of Object.entries(c.enums)) {
      once("enum", name, where);
      if (new Set(members).size !== members.length) problems.push(`${where}: enum ${name} repeats a member`);
    }

    for (const m of c.metrics) {
      once("metric", m.otel, where);
      declaredMetrics.add(m.otel);
      const entry = world.catalog.get(m.otel);
      if (entry === undefined) {
        problems.push(`${where}: metric ${m.otel} has no catalog entry in src/obs/catalog.ts`);
      } else {
        for (const field of CATALOG_FIELDS) {
          if (JSON.stringify(m[field]) !== JSON.stringify(entry[field])) {
            problems.push(`${where}: metric ${m.otel}: ${field} differs from its catalog entry`);
          }
        }
      }
      const reader = metricReaderProblem(m);
      if (reader !== null) problems.push(`${where}: metric ${m.otel}: ${reader}`);
      const needsProof = m.family === "liveness" || m.family === "process" || m.emf === "summary";
      if (needsProof && !m.oracleSafe) {
        problems.push(
          `${where}: metric ${m.otel} is ${m.emf === "summary" ? "EMF summary" : m.family} but not oracleSafe`,
        );
      }
      if (m.oracleSafe && !proven(m.otel)) {
        problems.push(`${where}: metric ${m.otel} claims oracleSafe but src/obs/oracle.test.ts does not exercise it`);
      }
      if (c.subsystem === "defend" && (m.oracleSafe || needsProof)) {
        problems.push(`${where}: metric ${m.otel}: no Defend number is default-visible (oracleSafe false throughout)`);
      }
      if (m.family === "defend" && m.oracleSafe)
        problems.push(`${where}: metric ${m.otel}: defend family is never oracleSafe`);
      const producerText =
        PRODUCER_ROOTS.some((r) => m.producer.startsWith(r)) &&
        !m.producer.endsWith(".test.ts") &&
        !m.producer.endsWith("obs.contract.ts")
          ? world.source(m.producer)
          : null;
      const names = [m.otel, ...("metric_name" in m.source ? [m.source.metric_name] : [])];
      if (producerText === null || !names.some((n) => whole(n).test(producerText))) {
        problems.push(`${where}: metric ${m.otel} has no producer (${m.producer} does not name it)`);
      }
    }

    for (const s of c.steps) {
      once("step", s.name, where);
      if (!declaredSteps.has(s.name)) declaredSteps.set(s.name, { ...s, where });
      if (!world.stepNames.has(s.name) && !world.lambdaNames.has(s.name)) {
        problems.push(`${where}: step ${s.name} is neither a StepName nor a LambdaName`);
      }
      for (const b of s.budgets)
        if (!world.budgetIds.has(b)) problems.push(`${where}: step ${s.name}: unknown budget ${b}`);
    }

    for (const r of c.records) once("record", r.key_pattern, where);

    for (const sc of c.self_codes) {
      once("self code", sc.code, where);
      const spec = world.selfCodes[sc.code];
      if (spec === undefined) {
        problems.push(`${where}: self code ${sc.code} is not in the self-code index`);
        continue;
      }
      declaredCodes.set(sc.code, sc);
      const [floor, ceiling] = spec.band;
      if (SEV_ORDER[sc.band] < SEV_ORDER[floor] || SEV_ORDER[sc.band] > SEV_ORDER[ceiling]) {
        problems.push(`${where}: self code ${sc.code}: band ${sc.band} is outside its index band ${floor}..${ceiling}`);
      }
      if (!world.runbooks.has(sc.runbook))
        problems.push(`${where}: self code ${sc.code} has no runbook (runbooks/${sc.runbook}.md)`);
      if (legacy.has(sc.code))
        problems.push(`${where}: self code ${sc.code} is declared; remove it from LEGACY_UNDECLARED`);
      if (NEVER_ORACLE_SAFE_CODES.includes(sc.code) && sc.oracleSafe) {
        problems.push(`${where}: self code ${sc.code} can be triggered by hostile input and is never oracleSafe`);
      }
      if (sc.oracleSafe && !proven(sc.code)) {
        problems.push(
          `${where}: self code ${sc.code} claims oracleSafe but src/obs/oracle.test.ts does not exercise it`,
        );
      }
    }

    for (const wc of c.witness_codes ?? []) {
      once("watchdog code", wc.code, where);
      if (world.witnessCodeClass === null) {
        problems.push(`${where}: watchdog code ${wc.code} declared before src/witness/codes.ts exists`);
        continue;
      }
      const cls = world.witnessCodeClass[wc.code];
      if (cls === undefined) problems.push(`${where}: watchdog code ${wc.code} is not in WITNESS_CODE_CLASS`);
      else if (cls !== wc.class)
        problems.push(`${where}: watchdog code ${wc.code} is ${wc.class} here, ${cls} in WITNESS_CODE_CLASS`);
      if (!world.runbooks.has(wc.runbook))
        problems.push(`${where}: watchdog code ${wc.code} has no runbook (runbooks/${wc.runbook}.md)`);
    }

    if (c.health.length > 1) problems.push(`${where}: one Health tile per subsystem, found ${c.health.length}`);
    for (const h of c.health) {
      if (h.tile !== TILE_OF[c.subsystem]) problems.push(`${where}: tile ${h.tile} is not ${c.subsystem}'s own tile`);
      once("tile", h.tile, where);
      if (!world.routes.some((r) => r.method === "GET" && r.template === HEALTH_ROUTE)) {
        problems.push(`${where}: tile ${h.tile} has no route (no GET ${HEALTH_ROUTE} in the console routes)`);
      }
    }

    for (const e of c.log_events) {
      once("log event", e, where);
      declaredEvents.add(e);
      if (world.logEvents === null) problems.push(`${where}: log event ${e} declared before LOG_EVENTS exists`);
      else if (!world.logEvents.has(e)) problems.push(`${where}: log event ${e} is not in LOG_EVENTS`);
    }

    for (const t of c.console_routes) {
      once("console route", t, where);
      if (t === HEALTH_ROUTE)
        problems.push(`${where}: console route ${t} is observability's own (src/obs/contract.ts)`);
      declaredRoutes.add(t);
      if (!routeTemplates.has(t)) problems.push(`${where}: console route ${t} is not a console route template`);
    }
  }
  for (const dir of Object.keys(CONTRACT_DIRS)) {
    if (!seenDirs.has(dir)) problems.push(`src/${dir}/obs.contract.ts is missing`);
  }

  // The steps registry (OBSERVABILITY-FIT): every registered step is declared in exactly one contract (the `once` check
  // above refuses a second), with the wall and budgets the registry runs it under; a run step that is declared must be
  // one the registry runs. A Lambda is declared by its function name and is not a run step.
  const registered = new Map(world.registry.map((r) => [r.name, r]));
  for (const r of world.registry) {
    const d = declaredSteps.get(r.name);
    if (d === undefined) {
      problems.push(`step ${r.name} is in the steps registry but declared in no contract`);
      continue;
    }
    if (d.wall_ms !== r.wall_ms) {
      problems.push(`${d.where}: step ${r.name}: wall ${d.wall_ms} here, ${r.wall_ms} in the steps registry`);
    }
    if ([...d.budgets].sort().join(",") !== [...r.budgets].sort().join(",")) {
      const here = d.budgets.join(", ");
      const there = r.budgets.join(", ");
      problems.push(`${d.where}: step ${r.name}: budgets [${here}] here, [${there}] in the steps registry`);
    }
  }
  for (const [name, d] of declaredSteps) {
    if (world.stepNames.has(name) && !registered.has(name)) {
      problems.push(`${d.where}: step ${name} is declared but not in the steps registry`);
    }
  }

  // Every self code is fully declared (runbook and owning channel, in a contract or on its own index entry) or frozen
  // in LEGACY_UNDECLARED, never both and never neither.
  for (const [code, spec] of Object.entries(world.selfCodes)) {
    const onEntry = typeof spec.runbook === "string" && typeof spec.channel === "string";
    const inContract = declaredCodes.get(code);
    if (onEntry && typeof spec.runbook === "string" && !world.runbooks.has(spec.runbook)) {
      problems.push(`self code ${code} has no runbook (runbooks/${spec.runbook}.md)`);
    }
    if (onEntry && inContract && (inContract.runbook !== spec.runbook || inContract.owner_channel !== spec.channel)) {
      problems.push(`self code ${code}: its contract and its index entry disagree on runbook or channel`);
    }
    const declared = onEntry || inContract !== undefined;
    if (declared && legacy.has(code) && inContract === undefined) {
      problems.push(`self code ${code} is declared; remove it from LEGACY_UNDECLARED`);
    }
    if (!declared && !legacy.has(code)) problems.push(`self code ${code} has no runbook or owning channel`);
  }
  for (const code of legacy) {
    if (world.selfCodes[code] === undefined) problems.push(`LEGACY_UNDECLARED names ${code}, which no longer exists`);
  }

  // From the code to a declaration: every catalogue metric, log event and console route is declared in exactly one
  // contract (the `once` check above refuses a second), or frozen in its legacy list, never both and never neither.
  undeclared(problems, "metric", "metrics", [...world.catalog.keys()], declaredMetrics, world.legacyMetrics);
  if (world.logEvents !== null) {
    undeclared(problems, "log event", "log_events", [...world.logEvents], declaredEvents, world.legacyLogEvents);
  }
  // The Health page is observability's own route, declared once by the contract module itself (HEALTH_ROUTE), where
  // every subsystem's tile is drawn; no subsystem contract may claim it.
  declaredRoutes.add(HEALTH_ROUTE);
  undeclared(problems, "console route", "console_routes", [...routeTemplates], declaredRoutes, world.legacyRoutes);
  return problems;
}

// ---------------------------------------------------------------------------------------------------------------
// The repository.

function walk(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === "node_modules" || ent.name === "__fixtures__") continue;
    const p = join(dir, ent.name);
    if (ent.isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

const posix = (p: string): string => p.split(sep).join("/");

async function loadContractFiles(): Promise<ContractFile[]> {
  const paths = walk(SRC).filter((p) => p.endsWith(`${sep}obs.contract.ts`));
  const out: ContractFile[] = [];
  for (const p of paths.sort()) {
    const rel = posix(relative(ROOT, p));
    const dir = rel.slice("src/".length, -"/obs.contract.ts".length);
    const mod = (await import(pathToFileURL(p).href)) as { CONTRACT?: unknown };
    out.push({ dir, path: rel, text: readFileSync(p, "utf8"), contract: mod.CONTRACT });
  }
  return out;
}

async function optionalExport(rel: string, name: string): Promise<unknown> {
  const p = join(ROOT, rel);
  if (!existsSync(p)) return null;
  const mod = (await import(pathToFileURL(p).href)) as Record<string, unknown>;
  return mod[name] ?? null;
}

async function repoWorld(): Promise<World> {
  const logEvents = await optionalExport("src/obs/events.ts", "LOG_EVENTS");
  const witness = await optionalExport("src/witness/codes.ts", "WITNESS_CODE_CLASS");
  const oracle = join(ROOT, "src/obs/oracle.test.ts");
  return {
    selfCodes: SELF_CODES as unknown as Record<string, SelfCodeIndexEntry>,
    legacySelfCodes: LEGACY_UNDECLARED.self_codes,
    catalog: new Map(CATALOG.map((m) => [m.otel, m])),
    legacyMetrics: LEGACY_UNDECLARED.metrics,
    legacyLogEvents: LEGACY_UNDECLARED.log_events,
    legacyRoutes: LEGACY_UNDECLARED.console_routes,
    runbooks: new Set(readdirSync(join(ROOT, "runbooks")).flatMap((f) => (f.endsWith(".md") ? [f.slice(0, -3)] : []))),
    routes: ROUTES.map((r) => ({ method: r.method, template: r.template })),
    stepNames: new Set(STEP_NAMES),
    registry: STEP_REGISTRY.map((e) => ({ name: e.name, wall_ms: e.wall_ms, budgets: e.budgets })),
    lambdaNames: new Set([...Object.keys(LAMBDA_ENTRIES), ...Object.keys(TRUST_FUNCTIONS)]),
    budgetIds: new Set(BUDGET_IDS),
    logEvents: Array.isArray(logEvents) ? new Set(logEvents as string[]) : null,
    witnessCodeClass: witness === null ? null : (witness as Record<string, string>),
    oracleText: existsSync(oracle) ? readFileSync(oracle, "utf8") : null,
    source: (path) => {
      const p = join(ROOT, path);
      return !path.includes("..") && existsSync(p) ? readFileSync(p, "utf8") : null;
    },
  };
}

// Direct pino calls in the product tree, found by type rather than by name, so a renamed variable cannot hide one.
// A call through obsLog has another receiver type and is not counted.
const LEVELS = new Set(["trace", "debug", "info", "warn", "error", "fatal"]);

function legacyLogCalls(): { total: number; byFile: Map<string, number>; pinoImports: string[] } {
  const host = { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined };
  const roots = new Set<string>();
  for (const cfg of ["tsconfig.json", "tsconfig.setup.json"]) {
    const parsed = ts.getParsedCommandLineOfConfigFile(join(ROOT, cfg), {}, host);
    for (const f of parsed?.fileNames ?? []) roots.add(f);
  }
  const options = ts.getParsedCommandLineOfConfigFile(join(ROOT, "tsconfig.json"), {}, host)?.options ?? {};
  const program = ts.createProgram({ rootNames: [...roots], options: { ...options, noEmit: true } });
  const checker = program.getTypeChecker();
  const byFile = new Map<string, number>();
  const pinoImports: string[] = [];
  let total = 0;
  for (const sf of program.getSourceFiles()) {
    if (sf.isDeclarationFile) continue;
    const rel = posix(relative(ROOT, sf.fileName));
    if (!rel.startsWith("src/")) continue;
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        if (spec === "pino" || /(^|\/)log\.js$/.test(spec)) pinoImports.push(rel);
      }
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        LEVELS.has(node.expression.name.text)
      ) {
        const decl = checker.getSymbolAtLocation(node.expression.name)?.declarations?.[0];
        if (decl !== undefined && posix(decl.getSourceFile().fileName).includes("/node_modules/pino/")) {
          total += 1;
          byFile.set(rel, (byFile.get(rel) ?? 0) + 1);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return { total, byFile, pinoImports };
}

// ---------------------------------------------------------------------------------------------------------------
// LEGACY_UNDECLARED as frozen when this test landed. It may only shrink: a code or a log call that exists
// after this point is declared in full, never added here.

const CEILING_SELF_CODES: readonly string[] = [
  "ADMISSION_MANAGERS_UNSET",
  "ADMISSION_MANAGER_IS_HUMAN",
  "BASELINE_SUSPECT",
  "BASELINE_UNREADABLE",
  "BASELINE_UNVERIFIED",
  "CONFIG_INVALID",
  "CONSOLE_EDGE_BINDING",
  "CONSOLE_EDGE_SUBNET",
  "CONTROL_FAILED",
  "COVERAGE_GAP",
  "COVERAGE_PROVISIONAL",
  "COVERAGE_SCOPE_GREW",
  "CRD_GROUPS_UNREADABLE",
  "CREDENTIAL_FIRST_ENROLMENT",
  "DEADMAN_FILTER_MISMATCH",
  "DEADMAN_PERIOD_MISMATCH",
  "DEADMAN_UNSUBSCRIBED",
  "DELIVERY_LAG",
  "EDGE_DELEGATION_DRIFT",
  "ENROLMENTS_CHAIN_BROKEN",
  "ENROLMENT_REFUSED",
  "EXPECTED_PERMISSION_MISSING",
  "IDENTITY_MODE_IRSA",
  "IMAGE_UNVERIFIED",
  "LEDGER_MISMATCH",
  "LEDGER_PARTIAL_WRITE",
  "LLM_CANARY_HIT",
  "LLM_ENDPOINT_DRIFT",
  "LLM_KEY_EXHAUSTED",
  "LLM_KEY_INVALID",
  "LLM_TIER_UNROUTABLE",
  "LLM_VERIFIER_FAIL",
  "NODE_NOT_DEDICATED",
  "ORG_DELEGATION_MISSING",
  "POLICY_DEMOTES_CRITICAL",
  "PROXY_ALLOWLIST_DRIFT",
  "RULE_ERROR",
  "RUN_CHAIN_BROKEN",
  "RUN_REQUEST_REFUSED",
  "RUN_STOPPED",
  "SECRET_STORE_SHARED",
  "SELF_DRIFT",
  "SETUP_PLANE_OPEN",
  "SINK_PIN_MISMATCH",
  "SUPPRESSION_ORPHAN",
  "TICK_SCHEDULE_UNEXPECTED",
  "VPCE_POLICY_UNPINNED",
  "WARMUP",
];
const CEILING_LOG_CALLS = 154;

// The log events, console route templates and catalogue metrics that existed when the contract landed (M0), as
// written by hand. A member outside these is declared in a contract; a member inside may only leave.
const words = (text: string): readonly string[] => text.split(/\s+/).filter((w) => w.length > 0);
const CEILING_LOG_EVENTS = words(`
run.tick.skipped run.tick.due run.step.finished run.step.breached run.step.degraded run.step.failed run.summary
process.loop.drained process.unhandled process.failed config.invalid config.warning aws.session.hub aws.session.spoke
aws.session.spoke_failed scope.planned scope.abandoned collect.state.read collect.budget.reserved
collect.cells.unbuilt collect.deadline.in_flight collect.pages.unkinded collect.api.failed collect.item.rejected
collect.totals collect.cluster.read collect.ec2.pin_refused collect.eks_audit.incomplete collect.eks_audit.narrowed
collect.flowlogs.incomplete collect.flowlogs.over_share collect.orgs.mode_stale collect.s3.account_pab_unread
cluster.preflight normalise.totals normalise.schema.rejected canary.lane diff.started diff.totals graph.finished
rules.totals investigate.finished model.off model.finished model.failed model.cache.stale model.rung.recovered
model.rung.refused model.answer.truncated model.answer.filtered model.batch.split selfcheck.preflight
selfcheck.finished selfcheck.egress.closed selfcheck.egress.open selfcheck.fingerprints.absent baseline.selected
baseline.unparsed baseline.history.read baseline.image.unknown baseline.ledger.unreadable
baseline.resident.unavailable chain.unverified died.found died.in_flight died.unledgered died.marker.unreadable
died.markers.truncated deadman.read ledger.heads.read ledger.head.repair_failed ledger.credentials.read
ledger.credentials.unreadable ledger.credentials.unverified ledger.decisions.read ledger.decisions.unreadable
ledger.decisions.unverified ledger.witness.reconciled ledger.witness.unreadable ledger.witness.truncated
policy.quorum.short gate.runs.unreadable gate.runs.truncated gate.credentials.unreadable gate.requests.unlisted
gate.requests.truncated gate.requests.uncounted gate.requests.unverified gate.request.unreadable gate.request.untaken
gate.verdict.unreadable gate.verdict.unwritten gate.marker.unwritten gate.schedule gate.schedule.unread render.digest.built render.digest.refused
render.failure.refused dashboard.rendered dashboard.unbuilt dashboard.history.unreadable dashboard.sweep.elided
persist.finished persist.step.failed persist.history.unreadable persist.dashboard.failed persist.ledger.failed
persist.post.failed push.unconfigured push.quiet push.digest.failed push.digest.continuation_failed
push.digest.replies_short push.notify.refused push.notify.undelivered state.object.written state.key.unexpected
sink.unassembled sink.preflight sink.preflight.unavailable sink.identity.mismatch sink.digest.posted
sink.digest.refused sink.digest.walled sink.thread.posted sink.reply.refused sink.completion.sent
sink.completion.refused sink.completion.walled console.listening console.request console.request.unverified
console.request.crashed console.route.failed console.route.unformed console.read.failed console.download
console.edge.read console.intent_key console.decision.recorded console.decision.unrecorded
console.decision.unwitnessed console.passkey.recorded console.passkey.unrecorded console.run_request.recorded
console.run_request.unrecorded console.secret.pending console.secret.replaced console.secret.unwritten
console.secret.value_unwritten suppress.drafted suppress.renewed setup.request setup.request.cross_site
setup.request.failed signer.listening signer.request signer.request.failed egress.refused authority.record.landed
authority.record.refused authority.fold telemetry.written telemetry.unwritten analytics.step export.rendered
export.refused obs.scrape obs.read.failed obs.push.failed obs.push.refused relay.delivered relay.failed label.refused
stdout.foreign log.event.refused
`);
const CEILING_CONSOLE_ROUTES = words(`
/ /api/status /clusters /config /config/admin/decide /config/admin/draft /config/admin/secret /config/decide
/config/draft /coverage /decisions /decisions/:id/decide /decisions/:id/draft /f/:id /f/:id/decide /f/:id/draft
/findings /findings/rows /install /passkeys /passkeys/register /passkeys/revoke /runs /runs/:run_id /runs/decide
/runs/request /setup /signout
`);
const CEILING_METRICS = words(`
wardensec.build_info wardensec.up wardensec.obs.projection_age wardensec.telemetry.age
wardensec.run.last_finished_timestamp wardensec.run.last_complete_timestamp wardensec.run.interval
wardensec.run.last_state wardensec.runs wardensec.runs_died wardensec.receipt.coverage wardensec.chain_ok
wardensec.witness.statement_age wardensec.witness.integrity_ok wardensec.license.state
wardensec.license.expiry_timestamp wardensec.health.status wardensec.health.driver wardensec.slo
wardensec.slo.budget_remaining wardensec.slo.target wardensec.obs.start_time wardensec.obs.read_errors
wardensec.obs.label_refused wardensec.scrapes wardensec.process.up wardensec.process.heap_used
wardensec.eventloop.lag wardensec.process.start_time wardensec.run.last_duration wardensec.run.boot_delay
wardensec.step.last_duration wardensec.step.last_wall wardensec.step.outcomes wardensec.memory.peak
wardensec.memory.limit wardensec.receipts wardensec.collector.cells wardensec.collector.last_duration
wardensec.collector.api_calls wardensec.collector.bytes wardensec.collector.errors wardensec.ratelimit.wait
wardensec.api.throttles wardensec.queue.depth wardensec.event_family.observed wardensec.freshness
wardensec.model.state wardensec.model.calls wardensec.model.latency wardensec.model.tokens
wardensec.model.cost_reported wardensec.model.spend_day wardensec.model.spend_cap wardensec.canary.planted
wardensec.canary.hits wardensec.gate.discards wardensec.claims wardensec.budget.used wardensec.graph.jewels
wardensec.self_codes.open wardensec.alarm_state wardensec.alarm_state.read_timestamp wardensec.witness.check
wardensec.witness.open_alarms wardensec.witness.placement wardensec.delivery.last
wardensec.export.last_delivered_timestamp wardensec.export.backlog_records wardensec.http.requests
wardensec.http.request_duration wardensec.egress.connects wardensec.egress.bytes wardensec.sign.outcomes
wardensec.scope.cell_ok wardensec.findings.open wardensec.findings.opened wardensec.findings.resolved
wardensec.time_to_detect wardensec.time_to_resolve wardensec.exposure.open wardensec.attack_paths.open
wardensec.technique.coverage wardensec.rule.precision wardensec.defend.armed wardensec.defend.paused
wardensec.defend.tick_age wardensec.defend.acts_live wardensec.defend.acts wardensec.defend.time_to_contain
wardensec.standing_order.matches
`);

// ---------------------------------------------------------------------------------------------------------------

describe("the five subsystem contracts", () => {
  it("exist, one per subsystem directory, and nowhere else", async () => {
    const files = await loadContractFiles();
    expect(files.map((f) => f.dir).sort()).toEqual(Object.keys(CONTRACT_DIRS).sort());
    for (const f of files) {
      expect(f.contract, `${f.path} exports CONTRACT`).toBeDefined();
      const parsed = ObsContractSchema.parse(f.contract);
      expect(parsed.subsystem).toBe((CONTRACT_DIRS as Record<string, string>)[f.dir]);
    }
  });

  it("hold to the code: every declaration has its producer, runbook, route, index and owner", async () => {
    expect(checkContracts(await loadContractFiles(), await repoWorld())).toEqual([]);
  });

  it("give every subsystem its own Health tile name and no other", () => {
    expect(new Set(Object.values(TILE_OF)).size).toBe(Object.keys(TILE_OF).length);
    expect(Object.keys(TILE_OF).sort()).toEqual(Object.values(CONTRACT_DIRS).sort());
  });
});

// (OBSERVABILITY-FIT 1.4): the event-read codes are declared by intelligence, with a runbook and a channel, and neither
// is default-visible: a member principal can starve or flood the read at will.
describe("the intelligence event-read codes", () => {
  it("declare the agents' ceiling codes AGENT_BUDGET_REACHED and AGENT_STEP_SKIPPED", async () => {
    const intel = (await loadContractFiles()).find((f) => f.dir === "intel");
    const codes = ObsContractSchema.parse(intel?.contract).self_codes;
    for (const code of ["AGENT_BUDGET_REACHED", "AGENT_STEP_SKIPPED"]) {
      expect(codes.find((c) => c.code === code)).toEqual({
        code,
        band: "low",
        runbook: "R-01",
        owner_channel: "page",
        oracleSafe: false,
      });
    }
  });

  it("declare EVENT_READ_STARVED and EVENT_READ_FLOODED with runbook R-14 and their channels", async () => {
    const intel = (await loadContractFiles()).find((f) => f.dir === "intel");
    const codes = ObsContractSchema.parse(intel?.contract).self_codes;
    expect(codes.find((c) => c.code === "EVENT_READ_STARVED")).toEqual({
      code: "EVENT_READ_STARVED",
      band: "critical",
      runbook: "R-14",
      owner_channel: "pager",
      oracleSafe: false,
    });
    expect(codes.find((c) => c.code === "EVENT_READ_FLOODED")).toEqual({
      code: "EVENT_READ_FLOODED",
      band: "high",
      runbook: "R-14",
      owner_channel: "page",
      oracleSafe: false,
    });
  });
});

describe("the distribution contract's self codes", () => {
  it("declare VPCE_PATH_FOREIGN_INTERFACE: high, R-01, on the page, never oracle-safe", async () => {
    const release = (await loadContractFiles()).find((f) => f.dir === "release");
    const codes = ObsContractSchema.parse(release?.contract).self_codes;
    expect(codes).toEqual([
      { code: "VPCE_PATH_FOREIGN_INTERFACE", band: "high", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    ]);
  });
});

describe("LEGACY_UNDECLARED is shrink-only", () => {
  it("names only codes frozen when the contract landed", () => {
    const ceiling = new Set(CEILING_SELF_CODES);
    const grown = LEGACY_UNDECLARED.self_codes.filter((c) => !ceiling.has(c));
    expect(grown, "a new self code is declared in full in a contract, never added to the legacy list").toEqual([]);
    expect(new Set(LEGACY_UNDECLARED.self_codes).size).toBe(LEGACY_UNDECLARED.self_codes.length);
  });

  it("names only log events, console routes and metrics frozen when the contract landed", () => {
    for (const [list, ceiling] of [
      ["log_events", CEILING_LOG_EVENTS],
      ["console_routes", CEILING_CONSOLE_ROUTES],
      ["metrics", CEILING_METRICS],
    ] as const) {
      const live: readonly string[] = LEGACY_UNDECLARED[list];
      const frozen = new Set(ceiling);
      expect(
        live.filter((m) => !frozen.has(m)),
        `a new member of ${list} is declared in full in a contract, never added to the legacy list`,
      ).toEqual([]);
      expect(new Set(live).size, `${list} repeats a member`).toBe(live.length);
    }
  });

  it("counts every direct logger call that is left, and no more", { timeout: 120_000 }, () => {
    const { total, byFile, pinoImports } = legacyLogCalls();
    expect(LEGACY_UNDECLARED.log_calls).toBeLessThanOrEqual(CEILING_LOG_CALLS);
    // Equal, not at most: when calls move to obsLog the number comes down with them, so it can never be spent again.
    expect(
      total,
      total > LEGACY_UNDECLARED.log_calls ? "log through obsLog" : "lower LEGACY_UNDECLARED.log_calls",
    ).toBe(LEGACY_UNDECLARED.log_calls);
    // The five subsystem directories are new code: no direct logger at all.
    const inSubsystems = (p: string): boolean => Object.keys(CONTRACT_DIRS).some((d) => p.startsWith(`src/${d}/`));
    expect([...byFile.keys()].filter(inSubsystems)).toEqual([]);
    expect(pinoImports.filter(inSubsystems)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The checker refuses what the design says it must (section 4: "the test fails the build when ...").

const RUNBOOK = "R-01";

function fixtureWorld(over: Partial<World> = {}): World {
  const files: Record<string, string> = {
    "src/intel/producer.ts": 'export const NAME = "wardensec.intel.cases";',
    "src/notary/handler.ts": 'const metric = "NotaryRefused";',
    "src/defend/obs.contract.ts": '"wardensec.defend.applied"',
    "infra/cloudformation/wardensec-hub.yaml": "      MetricName: Errors\n      Namespace: AWS/Lambda\n",
  };
  return {
    selfCodes: {
      LLM_CANARY_HIT: { band: ["high", "high"] },
      COVERAGE_GAP: { band: ["info", "high"] },
      WARMUP: { band: ["info", "info"] },
    },
    legacySelfCodes: ["COVERAGE_GAP", "WARMUP"],
    catalog: new Map(),
    legacyMetrics: [],
    legacyLogEvents: [],
    legacyRoutes: ["/"],
    runbooks: new Set([RUNBOOK]),
    routes: [{ method: "GET", template: "/" }],
    stepNames: new Set(["rules"]),
    registry: [],
    lambdaNames: new Set(["helper"]),
    budgetIds: new Set<string>(),
    logEvents: null,
    witnessCodeClass: null,
    oracleText: null,
    source: (p) => files[p] ?? null,
    ...over,
  };
}

const EMPTY = {
  metrics: [],
  enums: {},
  steps: [],
  records: [],
  self_codes: [],
  witness_codes: [],
  health: [],
  log_events: [],
  console_routes: [],
};

const SUBSYSTEMS = Object.entries(CONTRACT_DIRS) as [string, string][];

function files(over: Record<string, Record<string, unknown>> = {}, text: Record<string, string> = {}): ContractFile[] {
  return SUBSYSTEMS.map(([dir, subsystem]) => ({
    dir,
    path: `src/${dir}/obs.contract.ts`,
    text: text[dir] ?? "",
    contract: { subsystem, ...EMPTY, ...(over[dir] ?? {}) },
  }));
}

// A full declaration of LLM_CANARY_HIT, the one code the fixture world does not freeze.
const CANARY = { code: "LLM_CANARY_HIT", band: "high", runbook: RUNBOOK, owner_channel: "page", oracleSafe: false };

const metric = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  otel: "wardensec.intel.cases",
  kind: "counter",
  unit: "1",
  labels: [],
  family: "detail",
  oracleSafe: false,
  help: "Cases opened by the planner.",
  source: { kind: "listener", component: "console" },
  readers: ["dashboard"],
  producer: "src/intel/producer.ts",
  ...over,
});

// The catalogue entry a contract metric repeats: the metric less where it comes from, who reads it and who makes it.
function catalogEntry(m: Record<string, unknown>): CatalogEntry {
  const { source: _s, readers: _r, producer: _p, otel: _o, validTuples: _v, ...entry } = m;
  return entry as unknown as CatalogEntry;
}

// By default the fixture catalogue holds exactly the metrics the contracts declare, and every log event and console
// route the contracts do not declare is frozen as legacy, so each case below tests one rule. The cases for the
// catalogue and the legacy lists set those parts of the world themselves.
function check(over: Record<string, Record<string, unknown>>, world: Partial<World> = {}, text = {}): string[] {
  const fs = files(over, text);
  const declared = (key: string): Set<string> =>
    new Set(
      fs.flatMap((f) => ((f.contract as Record<string, unknown>)[key] as unknown[] | undefined) ?? []) as string[],
    );
  const metrics = fs.flatMap(
    (f) => ((f.contract as Record<string, unknown>).metrics as Record<string, unknown>[] | undefined) ?? [],
  );
  const base = fixtureWorld({ catalog: new Map(metrics.map((m) => [String(m.otel), catalogEntry(m)])), ...world });
  const events = declared("log_events");
  const routes = declared("console_routes");
  return checkContracts(fs, {
    ...base,
    legacyLogEvents: world.legacyLogEvents ?? [...(base.logEvents ?? [])].filter((e) => !events.has(e)),
    legacyRoutes:
      world.legacyRoutes ?? base.routes.map((r) => r.template).filter((t) => !routes.has(t) && t !== HEALTH_ROUTE),
  });
}

describe("the checker", () => {
  it("passes a world where everything is declared", () => {
    expect(check({ intel: { self_codes: [CANARY], metrics: [metric()] } })).toEqual([]);
  });

  it("fails a declared metric with no producer", () => {
    const missing = check({ intel: { self_codes: [CANARY], metrics: [metric({ producer: "src/intel/nothing.ts" })] } });
    expect(missing).toEqual([expect.stringContaining("has no producer")]);
    const silent = check({ intel: { self_codes: [CANARY], metrics: [metric({ producer: "src/notary/handler.ts" })] } });
    expect(silent).toEqual([expect.stringContaining("has no producer")]);
    // A contract or a test cannot be its own metric's producer.
    const self = check({
      defend: {
        metrics: [
          metric({ otel: "wardensec.defend.applied", family: "defend", producer: "src/defend/obs.contract.ts" }),
        ],
      },
      intel: { self_codes: [CANARY] },
    });
    expect(self).toEqual([expect.stringContaining("has no producer")]);
  });

  it("fails a declared metric with no catalog entry, or one that differs from its entry", () => {
    const over = { intel: { self_codes: [CANARY], metrics: [metric()] } };
    expect(check(over, { catalog: new Map() })).toEqual([
      "src/intel/obs.contract.ts: metric wardensec.intel.cases has no catalog entry in src/obs/catalog.ts",
    ]);
    const entry = catalogEntry(metric());
    for (const [field, value] of [
      ["kind", "gauge"],
      ["unit", "{finding}"],
      ["labels", ["severity"]],
      ["family", "estate"],
      ["oracleSafe", true],
      ["optIn", "scope"],
      ["buckets", "lat_s"],
      ["emf", "detailed"],
      ["help", "Cases opened."],
    ] as const) {
      const catalog = new Map([["wardensec.intel.cases", { ...entry, [field]: value }]]);
      expect(check(over, { catalog }), field).toEqual([
        `src/intel/obs.contract.ts: metric wardensec.intel.cases: ${field} differs from its catalog entry`,
      ]);
    }
    // A bucket set the catalogue does not have is refused by the shape before it is compared.
    expect(check({ intel: { self_codes: [CANARY], metrics: [metric({ buckets: "lat_ms" })] } })).toContainEqual(
      expect.stringContaining("src/intel/obs.contract.ts: metrics.0.buckets"),
    );
  });

  it("fails a catalog metric, log event or console route that no contract declares", () => {
    const catalog = new Map([["wardensec.intel.cases", catalogEntry(metric())]]);
    expect(check({ intel: { self_codes: [CANARY] } }, { catalog })).toEqual([
      "metric wardensec.intel.cases is declared in no contract",
    ]);
    expect(check({ intel: { self_codes: [CANARY] } }, { catalog, legacyMetrics: ["wardensec.intel.cases"] })).toEqual(
      [],
    );
    const logEvents = new Set(["intel.case.opened"]);
    expect(check({ intel: { self_codes: [CANARY] } }, { logEvents, legacyLogEvents: [] })).toEqual([
      "log event intel.case.opened is declared in no contract",
    ]);
    const routes = [{ method: "GET", template: "/intel" }];
    expect(check({ intel: { self_codes: [CANARY] } }, { routes, legacyRoutes: [] })).toEqual([
      "console route /intel is declared in no contract",
    ]);
    // Declared in exactly one contract, each passes.
    const declared = { intel: { self_codes: [CANARY], log_events: ["intel.case.opened"], console_routes: ["/intel"] } };
    expect(check(declared, { logEvents, legacyLogEvents: [], routes, legacyRoutes: [] })).toEqual([]);
  });

  it("keeps the legacy lists to what is undeclared and still exists", () => {
    const logEvents = new Set(["intel.case.opened"]);
    const declared = { intel: { self_codes: [CANARY], log_events: ["intel.case.opened"] } };
    expect(check(declared, { logEvents, legacyLogEvents: ["intel.case.opened"] })).toEqual([
      "log event intel.case.opened is declared; remove it from LEGACY_UNDECLARED.log_events",
    ]);
    expect(check({ intel: { self_codes: [CANARY] } }, { legacyRoutes: ["/", "/gone"] })).toEqual([
      "LEGACY_UNDECLARED.console_routes names /gone, which no longer exists",
    ]);
    expect(check({ intel: { self_codes: [CANARY] } }, { legacyMetrics: ["wardensec.gone"] })).toEqual([
      "LEGACY_UNDECLARED.metrics names wardensec.gone, which no longer exists",
    ]);
  });

  it("fails a code with no runbook", () => {
    const out = check({ intel: { self_codes: [{ ...CANARY, runbook: "R-99" }] } });
    expect(out).toEqual([expect.stringContaining("has no runbook (runbooks/R-99.md)")]);
  });

  it("fails a code that is neither declared nor frozen, and one that is both", () => {
    expect(check({})).toEqual(["self code LLM_CANARY_HIT has no runbook or owning channel"]);
    const both = check({ intel: { self_codes: [CANARY, { ...CANARY, code: "WARMUP", band: "info" }] } });
    expect(both).toEqual([expect.stringContaining("WARMUP is declared; remove it from LEGACY_UNDECLARED")]);
  });

  it("reads a runbook and channel carried on the self-code entry itself", () => {
    const selfCodes = {
      LLM_CANARY_HIT: { band: ["high", "high"] as const, runbook: RUNBOOK, channel: "page" },
      COVERAGE_GAP: { band: ["info", "high"] as const },
      WARMUP: { band: ["info", "info"] as const },
    };
    expect(check({}, { selfCodes })).toEqual([]);
    const lost = { ...selfCodes, LLM_CANARY_HIT: { ...selfCodes.LLM_CANARY_HIT, runbook: "R-99" } };
    expect(check({}, { selfCodes: lost })).toEqual([expect.stringContaining("has no runbook (runbooks/R-99.md)")]);
    const disagree = check({ intel: { self_codes: [{ ...CANARY, owner_channel: "pager" }] } }, { selfCodes });
    expect(disagree).toEqual([expect.stringContaining("disagree on runbook or channel")]);
  });

  it("fails a code band outside the index band, and a hostile-triggered code marked oracleSafe", () => {
    expect(check({ intel: { self_codes: [{ ...CANARY, band: "critical" }] } })).toEqual([
      expect.stringContaining("outside its index band high..high"),
    ]);
    const safe = check({ intel: { self_codes: [{ ...CANARY, oracleSafe: true }] } });
    expect(safe).toContain(
      "src/intel/obs.contract.ts: self code LLM_CANARY_HIT can be triggered by hostile input and is never oracleSafe",
    );
  });

  it("takes the Health page as observability's own route, which no subsystem contract may claim", () => {
    const routes = [{ method: "GET", template: HEALTH_ROUTE }];
    expect(check({ intel: { self_codes: [CANARY] } }, { routes, legacyRoutes: [] })).toEqual([]);
    expect(check({ intel: { self_codes: [CANARY], console_routes: [HEALTH_ROUTE] } }, { routes })).toContainEqual(
      expect.stringContaining("console route /health is observability's own"),
    );
  });

  it("fails a tile with no route", () => {
    const tile = { tile: "intelligence", states: { off: "intel.off" }, checks: ["model.canary"] };
    expect(check({ intel: { self_codes: [CANARY], health: [tile] } })).toEqual([
      expect.stringContaining("tile intelligence has no route (no GET /health in the console routes)"),
    ]);
    const routes = [{ method: "GET", template: HEALTH_ROUTE }];
    expect(check({ intel: { self_codes: [CANARY], health: [tile] } }, { routes })).toEqual([]);
  });

  it("fails a tile fed by a check that is not one of the closed Health check ids", () => {
    const routes = [{ method: "GET", template: HEALTH_ROUTE }];
    const tile = { tile: "intelligence", states: { off: "intel.off" }, checks: ["model.canaries"] };
    expect(check({ intel: { self_codes: [CANARY], health: [tile] } }, { routes })).toContainEqual(
      expect.stringContaining("src/intel/obs.contract.ts: health.0.checks.0"),
    );
  });

  it("fails a tile that is another subsystem's, and two tiles in one contract", () => {
    const routes = [{ method: "GET", template: HEALTH_ROUTE }];
    const tile = { tile: "authority", states: { off: "intel.off" }, checks: ["model.canary"] };
    expect(check({ intel: { self_codes: [CANARY], health: [tile] } }, { routes })).toEqual([
      expect.stringContaining("tile authority is not intelligence's own tile"),
    ]);
    const own = { ...tile, tile: "intelligence" };
    expect(check({ intel: { self_codes: [CANARY], health: [own, own] } }, { routes })).toEqual([
      expect.stringContaining("one Health tile per subsystem"),
      expect.stringContaining("tile intelligence is already declared"),
    ]);
  });

  it("holds the source-group rule: embedded metrics feed dashboards and presence alarms only", () => {
    const emf = {
      kind: "emf",
      group: "/aws/lambda/wardensec-authority-notary",
      guarded: false,
      namespace: "Wardensec/Notary",
      metric_name: "NotaryRefused",
    };
    const ok = metric({ source: emf, readers: ["dashboard", "alarm_presence"], producer: "src/notary/handler.ts" });
    expect(check({ intel: { self_codes: [CANARY], metrics: [ok] } })).toEqual([]);
    for (const reader of ["alarm_convenience", "health_check", "verdict", "slo"]) {
      const bad = { ...ok, readers: ["dashboard", reader] };
      expect(check({ intel: { self_codes: [CANARY], metrics: [bad] } }), reader).toEqual([
        expect.stringContaining(`may not feed ${reader}`),
      ]);
    }
    // The group's guard is recorded, and a group outside /wardensec/ledger* is not guarded whatever it claims.
    const claimed = { ...ok, source: { ...emf, guarded: true } };
    expect(check({ intel: { self_codes: [CANARY], metrics: [claimed] } })).toEqual([
      expect.stringContaining("is not a guarded group"),
    ]);
    // A filter on an unguarded group is as forgeable as an embedded line in it.
    const filter = { ...ok, source: { ...emf, kind: "filter" }, readers: ["alarm_convenience"] };
    expect(check({ intel: { self_codes: [CANARY], metrics: [filter] } })).toEqual([
      expect.stringContaining("may not feed alarm_convenience"),
    ]);
    // A filter on a guarded ledger group may back a convenience alarm, never a verdict.
    const ledger = {
      ...emf,
      kind: "filter",
      group: "/wardensec/ledger-defend",
      guarded: true,
      namespace: "Wardensec",
    };
    const guarded = { ...ok, source: ledger, readers: ["dashboard", "alarm_convenience"] };
    expect(check({ intel: { self_codes: [CANARY], metrics: [guarded] } })).toEqual([]);
    expect(check({ intel: { self_codes: [CANARY], metrics: [{ ...guarded, readers: ["verdict"] }] } })).toEqual([
      expect.stringContaining("may not feed verdict"),
    ]);
    // Only an AWS-published metric, which nothing in the estate can add points to, may feed a health check.
    const aws = metric({
      source: { kind: "aws", namespace: "AWS/Lambda", metric_name: "Errors" },
      readers: ["health_check", "alarm_convenience"],
      producer: "infra/cloudformation/wardensec-hub.yaml",
    });
    expect(check({ intel: { self_codes: [CANARY], metrics: [aws] } })).toEqual([]);
    const listener = metric({ readers: ["slo"] });
    expect(check({ intel: { self_codes: [CANARY], metrics: [listener] } })).toEqual([
      expect.stringContaining("may not feed slo"),
    ]);
  });

  it("holds the oracleSafe stub: liveness, process and EMF summary need proof in the oracle test", () => {
    const live = metric({ family: "liveness" });
    expect(check({ intel: { self_codes: [CANARY], metrics: [live] } })).toEqual([
      expect.stringContaining("is liveness but not oracleSafe"),
    ]);
    const claimed = metric({ family: "liveness", oracleSafe: true });
    expect(check({ intel: { self_codes: [CANARY], metrics: [claimed] } })).toEqual([
      expect.stringContaining("src/obs/oracle.test.ts does not exercise it"),
    ]);
    const oracleText = 'it("is byte-identical", () => { exercised("wardensec.intel.cases"); });';
    expect(check({ intel: { self_codes: [CANARY], metrics: [claimed] } }, { oracleText })).toEqual([]);
    const summary = metric({ emf: "summary" });
    expect(check({ intel: { self_codes: [CANARY], metrics: [summary] } })).toEqual([
      expect.stringContaining("is EMF summary but not oracleSafe"),
    ]);
  });

  it("keeps every Defend number out of the default-visible families", () => {
    const d = metric({ otel: "wardensec.intel.cases", family: "defend", oracleSafe: true });
    expect(
      check({ defend: { metrics: [d] }, intel: { self_codes: [CANARY] } }, { oracleText: '"wardensec.intel.cases"' }),
    ).toEqual([
      expect.stringContaining("no Defend number is default-visible"),
      expect.stringContaining("defend family is never oracleSafe"),
    ]);
  });

  it("fails a duplicate declaration across two contracts", () => {
    expect(check({ intel: { self_codes: [CANARY], metrics: [metric()] }, authority: { metrics: [metric()] } })).toEqual(
      [expect.stringContaining("metric wardensec.intel.cases is already declared in src/intel/obs.contract.ts")],
    );
  });

  it("fails a log event while LOG_EVENTS does not exist, or is not in it", () => {
    const over = { intel: { self_codes: [CANARY], log_events: ["intel.case.opened"] } };
    expect(check(over)).toEqual([expect.stringContaining("declared before LOG_EVENTS exists")]);
    expect(check(over, { logEvents: new Set(["run.started"]) })).toEqual([
      expect.stringContaining("is not in LOG_EVENTS"),
    ]);
    expect(check(over, { logEvents: new Set(["intel.case.opened"]) })).toEqual([]);
  });

  it("fails a Watchdog code with no class index, a wrong class, or no runbook", () => {
    const wc = { code: "RECEIPT_WITHOUT_FOOTPRINT", class: "integrity", runbook: RUNBOOK };
    const over = { witness: { witness_codes: [wc] }, intel: { self_codes: [CANARY] } };
    expect(check(over)).toEqual([expect.stringContaining("declared before src/witness/codes.ts exists")]);
    expect(check(over, { witnessCodeClass: { RECEIPT_WITHOUT_FOOTPRINT: "detection" } })).toEqual([
      expect.stringContaining("is integrity here, detection in WITNESS_CODE_CLASS"),
    ]);
    const lost = { witness: { witness_codes: [{ ...wc, runbook: "R-99" }] }, intel: { self_codes: [CANARY] } };
    expect(check(lost, { witnessCodeClass: { RECEIPT_WITHOUT_FOOTPRINT: "integrity" } })).toEqual([
      expect.stringContaining("has no runbook"),
    ]);
  });

  it("fails an unknown step, budget or console route", () => {
    expect(check({ intel: { self_codes: [CANARY], steps: [{ name: "graph", wall_ms: 1000, budgets: [] }] } })).toEqual([
      expect.stringContaining("step graph is neither a StepName nor a LambdaName"),
    ]);
    expect(
      check({ intel: { self_codes: [CANARY], steps: [{ name: "helper", wall_ms: null, budgets: ["graph_ops"] }] } }),
    ).toEqual([expect.stringContaining("unknown budget graph_ops")]);
    expect(check({ intel: { self_codes: [CANARY], console_routes: ["/runs/:id/intel"] } })).toEqual([
      expect.stringContaining("console route /runs/:id/intel is not a console route template"),
    ]);
    expect(
      check(
        {
          intel: {
            self_codes: [CANARY],
            steps: [{ name: "rules", wall_ms: 1000, budgets: [] }],
            console_routes: ["/"],
          },
        },
        { registry: [{ name: "rules", wall_ms: 1000, budgets: [] }] },
      ),
    ).toEqual([]);
  });

  it("holds the steps registry and the contracts to each other", () => {
    const rules = { name: "rules", wall_ms: 1000, budgets: [] };
    const registry = { registry: [rules] };
    // A registered step that no contract declares.
    expect(check({ intel: { self_codes: [CANARY] } }, registry)).toEqual([
      "step rules is in the steps registry but declared in no contract",
    ]);
    // Declared in two contracts.
    expect(check({ intel: { self_codes: [CANARY], steps: [rules] }, authority: { steps: [rules] } }, registry)).toEqual(
      [expect.stringContaining("step rules is already declared in src/intel/obs.contract.ts")],
    );
    // Declared under another wall, or other budgets, than the registry runs it with.
    expect(check({ intel: { self_codes: [CANARY], steps: [{ ...rules, wall_ms: 2000 }] } }, registry)).toEqual([
      expect.stringContaining("step rules: wall 2000 here, 1000 in the steps registry"),
    ]);
    expect(
      check(
        { intel: { self_codes: [CANARY], steps: [{ ...rules, budgets: ["graph_ops"] }] } },
        { ...registry, budgetIds: new Set(["graph_ops"]) },
      ),
    ).toEqual([expect.stringContaining("step rules: budgets [graph_ops] here, [] in the steps registry")]);
    // A run step declared that the registry does not run.
    expect(check({ intel: { self_codes: [CANARY], steps: [rules] } })).toEqual([
      expect.stringContaining("step rules is declared but not in the steps registry"),
    ]);
    // A Lambda is declared by its function name and is never a registry step.
    expect(check({ intel: { self_codes: [CANARY], steps: [{ name: "helper", wall_ms: null, budgets: [] }] } })).toEqual(
      [],
    );
  });

  it("fails a record that is not sealed or has no schema", () => {
    const rec = { key_pattern: "runs/<run_id>/intel.json", schema: z.strictObject({}), sealed_by: "objects" };
    expect(check({ intel: { self_codes: [CANARY], records: [rec] } })).toEqual([]);
    // A contract that fails its shape is reported line by line and checked no further.
    expect(
      check({ intel: { self_codes: [CANARY] }, authority: { records: [{ ...rec, sealed_by: "nobody" }] } }),
    ).toEqual([expect.stringContaining("src/authority/obs.contract.ts: records.0.sealed_by")]);
    expect(
      check({ intel: { self_codes: [CANARY] }, authority: { records: [{ ...rec, schema: { type: "object" } }] } }),
    ).toEqual([expect.stringContaining("src/authority/obs.contract.ts: records.0.schema")]);
  });

  it("fails an enum copied into the contract instead of imported", () => {
    const text = {
      intel: [
        'import { CANARY_CLASSES } from "./canary.js";',
        "export const CONTRACT = {",
        '  subsystem: "intelligence",',
        '  enums: { CanaryClass: CANARY_CLASSES, ClaimStatus: ["confirmed", "rejected"] as const },',
        "} as const satisfies ObsContract;",
      ].join("\n"),
    };
    const enums = { CanaryClass: ["projector", "lane"], ClaimStatus: ["confirmed", "rejected"] };
    expect(check({ intel: { self_codes: [CANARY], enums } }, {}, text)).toEqual([
      expect.stringContaining("enum ClaimStatus is copied as an array literal"),
    ]);
  });

  it("fails a contract in the wrong directory, a missing one, and a wrong subsystem name", () => {
    const stray: ContractFile = { dir: "obs", path: "src/obs/obs.contract.ts", text: "", contract: {} };
    const all = files({ intel: { self_codes: [CANARY] } });
    expect(checkContracts([...all, stray], fixtureWorld())).toEqual([
      expect.stringContaining("src/obs is not one of the five contract directories"),
    ]);
    expect(checkContracts(all.slice(1), fixtureWorld())).toEqual(
      expect.arrayContaining([expect.stringMatching(/obs\.contract\.ts is missing$/)]),
    );
    expect(check({ intel: { self_codes: [CANARY] }, release: { subsystem: "resilience" } })).toEqual([
      "src/release/obs.contract.ts: subsystem is resilience, expected distribution",
    ]);
  });

  it("names a legacy code that no longer exists", () => {
    expect(check({ intel: { self_codes: [CANARY] } }, { legacySelfCodes: ["COVERAGE_GAP", "WARMUP", "GONE"] })).toEqual(
      ["LEGACY_UNDECLARED names GONE, which no longer exists"],
    );
  });
});

// (OBSERVABILITY-FIT 1.2): the notary's signals. Two log events through obsLine, the closed refusal enum imported from
// the notary, and two embedded counts in its own log group that feed dashboards and one presence alarm only.
// (OBSERVABILITY-FIT 1.1): the signer function is declared in the authority contract as a LambdaName, with its timeout
// as its wall, and it has no metrics listener and no log event of its own.
describe("the signer function's declaration", () => {
  it("is a LambdaName step in the signed records contract whose wall is the console endpoint template's timeout", async () => {
    const { CONTRACT } = (await import("../src/authority/obs.contract.js")) as {
      CONTRACT: { steps: readonly { name: string; wall_ms: number | null; budgets: readonly string[] }[] };
    };
    expect(CONTRACT.steps).toContainEqual({ name: "signer", wall_ms: 10_000, budgets: [] });
    expect(Object.keys(TRUST_FUNCTIONS)).toContain("signer");
    const edge = readFileSync(join(ROOT, "infra", "cloudformation", "wardensec-edge.yaml"), "utf8");
    const block = /\n {2}SignerFunction:\n([\s\S]*?)\n\n/.exec(edge)?.[1] ?? "";
    expect(/\n {6}FunctionName: "([^"]+)"/.exec(block)?.[1]).toBe(TRUST_FUNCTIONS.signer.name);
    expect(Number(/\n {6}Timeout: ([0-9]+)/.exec(block)?.[1]) * 1000).toBe(10_000);
    expect(TRUST_FUNCTIONS.signer.timeout_s * 1000).toBe(10_000);
  });

  it("has no listener component and no signer log event", async () => {
    const { LISTENER_COMPONENTS } = await import("../src/obs/contract.js");
    expect(LISTENER_COMPONENTS as readonly string[]).not.toContain("signer");
    const { LOG_EVENTS } = await import("../src/obs/events.js");
    expect((LOG_EVENTS as readonly string[]).filter((e) => e.startsWith("signer."))).toEqual([]);
  });
});

describe("the graph's declarations", () => {
  it("declares MechanismId and Certainty from the module that owns them", async () => {
    const { CONTRACT } = (await import("../src/intel/obs.contract.js")) as {
      CONTRACT: { enums: Record<string, readonly string[]> };
    };
    const { CERTAINTIES, MECHANISM_IDS } = await import("../src/graph/mechanisms.js");
    expect(CONTRACT.enums.MechanismId).toBe(MECHANISM_IDS);
    expect(CONTRACT.enums.Certainty).toBe(CERTAINTIES);
  });
});

describe("the ledger writer's declarations", () => {
  it("declares its log events, its refusal enum and its two embedded counts, each by the source-group rule", async () => {
    const { CONTRACT } = (await import("../src/authority/obs.contract.js")) as {
      CONTRACT: {
        log_events: readonly string[];
        enums: Record<string, readonly string[]>;
        metrics: readonly ContractMetric[];
      };
    };
    const { NOTARY_REFUSALS } = await import("../src/notary/admit.js");
    // The door address's one line: kind and outcome, never the address. The console's genesis draft line: the refusal
    // word, the kernel's word and a field name, never a value.
    expect(CONTRACT.log_events).toEqual([
      "authority.record.landed",
      "authority.record.refused",
      "authority.door.stored",
      "genesis.draft.refused",
      "genesis.draft.unchecked",
      "authority.decide.unreached",
    ]);
    expect(CONTRACT.enums.NotaryRefusal).toBe(NOTARY_REFUSALS);
    const byName = new Map(CONTRACT.metrics.map((m) => [m.otel, m]));
    const refused = byName.get("wardensec.notary.refused");
    const written = byName.get("wardensec.notary.written");
    for (const [m, name] of [
      [refused, "NotaryRefused"],
      [written, "NotaryWritten"],
    ] as const) {
      expect(m?.source).toEqual({
        kind: "emf",
        group: "/aws/lambda/wardensec-authority-notary",
        guarded: false,
        namespace: "Wardensec/Notary",
        metric_name: name,
      });
      expect(m?.labels).toEqual([]);
      expect(m?.producer).toBe("src/notary/handler.ts");
      for (const r of m?.readers ?? []) expect(["dashboard", "alarm_presence"]).toContain(r);
    }
    expect(refused?.readers).toEqual(["dashboard", "alarm_presence"]);
    expect(written?.readers).toEqual(["dashboard"]);
  });
});

// (observability fit 1.6): the Defend Health tile is declared once, by Defend, with the fixed-word states the `/defend`
// page draws, and every Defend console route it names is a real route.
describe("the Defend Health tile (DF-S54)", () => {
  it("is declared by the defend contract with exactly the states /defend draws, and its routes exist", async () => {
    const { CONTRACT } = await import("../src/defend/obs.contract.js");
    const { DEFEND_TILE_STATES } = await import("../src/console/pages/defend.js");
    expect(CONTRACT.health).toEqual([
      { tile: "defend", states: DEFEND_TILE_STATES, checks: ["chain.defend", "defend.sweep"] },
    ]);
    for (const id of Object.values(DEFEND_TILE_STATES)) expect(id).toMatch(/^defend\.tile\.[a-z_]+$/);
    const templates = new Set(ROUTES.map((r) => r.template));
    for (const t of ["/defend", "/defend/a/:act", "/defend/r/:act", "/defend/r/:act/paste"]) {
      expect(templates.has(t), t).toBe(true);
      expect(CONTRACT.console_routes as readonly string[]).toContain(t);
    }
  });
});

// A stale deploy window is told twice by the gate's head, and both are declared: one DeployWindowStale count, which
// feeds wardensec-gate-deploy-window-stale as a presence alarm, and one warn line naming the marked stacks.
describe("the deploy window's stale signals", () => {
  it("declares the stale count by the source-group rule and its warn line in the distribution contract", async () => {
    const { CONTRACT } = await import("../src/release/obs.contract.js");
    // The head's module refuses to load outside its function's environment, so its constant is read from its text.
    const handler = readFileSync(join(ROOT, "src/gate/handler.ts"), "utf8");
    expect(handler).toContain('export const DEPLOY_WINDOW_STALE = "DeployWindowStale";');
    const stale = CONTRACT.metrics.find((m) => m.otel === "wardensec.gate.deploy_window_stale");
    expect(stale?.source).toEqual({
      kind: "emf",
      group: "/wardensec/gate",
      guarded: false,
      namespace: "Wardensec/Gate",
      metric_name: "DeployWindowStale",
    });
    expect(stale?.labels).toEqual([]);
    expect(stale?.producer).toBe("src/gate/handler.ts");
    expect(stale?.readers).toEqual(["dashboard", "alarm_presence"]);
    expect(CONTRACT.log_events as readonly string[]).toContain("install_gate.deploy_window_stale");
  });
});
