import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { DescribeAddressesCommand, DescribeInstancesCommand, EC2Client } from "@aws-sdk/client-ec2";
import { DescribeTasksCommand, ECSClient } from "@aws-sdk/client-ecs";
import { DescribeNodegroupCommand, EKSClient } from "@aws-sdk/client-eks";
import { KMSClient, ListAliasesCommand, ListKeysCommand } from "@aws-sdk/client-kms";
import { mockClient } from "aws-sdk-client-mock";
import ts from "typescript";
import { afterAll, describe, expect, it, vi } from "vitest";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker } from "../aws/identity.js";
import { RateLimits } from "../aws/ratelimit.js";
import { footprintText } from "../cli/footprint-view.js";
import { renderRun } from "../cli/show.js";
import { scanLimits } from "../collectors/budget.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { scanReadOf } from "../console/model/scan-read.js";
import { footprintSections } from "../console/pages/footprint.js";
import { createObsLogger } from "../log.js";
import type { ClusterRef, CollectorReceipt } from "../model/index.js";
import { RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH, SnapshotManifest, stateKeys } from "../model/manifest.js";
import { createRequestHandler } from "../net/http.js";
import { seededRng } from "../normalise/__fixtures__/ctx.js";
import { HandleTable } from "../normalise/handles.js";
import { dashboardLinks } from "../render/__fixtures__/dashboard.js";
import { coverageInput } from "../render/__fixtures__/digest.js";
import { coverageCounts } from "../render/layouts.js";
import { deadmanAlarmName } from "../selfcheck/deadman.js";
import { BUCKET, INSTANCE, ledgerFor, manifestFor, RUN_A, RUN_B, silentLog } from "../state/__fixtures__/fakes.js";
import { StateError } from "../state/errors.js";
import { Ledger } from "../state/ledger.js";
import { objectsListBytes, sealRun } from "../state/rc.js";
import { RunWrites } from "../state/run-writes.js";
import { type ListedObject, StateStore } from "../state/s3.js";
import { VERSION } from "../version.js";
import {
  CLUSTER,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  HUB_ROLE_ARN,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { readMeasureAsks } from "./analyse.js";
import { Deadline, stepBudgets } from "./budgets.js";
import { readBaselineShown } from "./carried.js";
import { hasHeldCasePublication } from "./case-publication.js";
import { collectK8sStage, permissionSetsMemory } from "./collect.js";
import { compositionOf } from "./composition.js";
import { buildDashboardInput } from "./digest.js";
import { footprintOwners } from "./footprint-owners.js";
import { runFootprint } from "./footprint-step.js";
import { fullAnnounced } from "./full-announced.js";
import { evaluateGate } from "./gate.js";
import { readLaneCustomHits } from "./lane-custom-hits.js";
import { queueAges } from "./lane-health.js";
import { emptyArtifacts, type RunContext, runLifecycle, type StepContext, ulid } from "./lifecycle.js";
import { logAnnounced } from "./log-announced.js";
import { agentsLoggingOf } from "./posture-live.js";
import { lastLookupRead } from "./read-continuity.js";
import {
  absentReadReceipt,
  failedReadReceipt,
  SCAN_READ_IDS,
  SCAN_READ_REGISTRY,
  type ScanReadEntry,
  type ScanReadId,
  scanRead,
  scanReadPass,
  scanReadSync,
  scanReadTrust,
} from "./scan-read.js";
import { defaultSchedule } from "./schedule.js";
import { scheduledReadsAfter } from "./scheduled-reads.js";
import type { ScopeCell, ScopePlan } from "./scope.js";
import { buildStages, coverageOf, type StageDeps } from "./stages.js";
import { consoleEdgeReadsAfter, deadmanReadsAfter } from "./steps/collect_aws.js";
import { readHeld } from "./steps/rules.js";
import { readScanChain, stoppedRuns } from "./steps/scope.js";
import { runCadence } from "./tick.js";
import { readTickVulnHits } from "./tick-vuln-hits.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const OTHER_REGION = "us-west-2";
const REGIONS = [HOME_REGION, OTHER_REGION];
const FALSE_CLEAN =
  /drift:\s*none|nothing (?:has )?drifted|every self-check passed|coverage is clean|all reads complete|0 gaps/i;

const STATE_READ_METHOD = /^(get[A-Z]|list[A-Z]|head[A-Z]|verifyLock)/;
const LEDGER_READ_METHOD = /^(readHeads|recordFor|latestCwlRecord|chainedSince|readStream)/;
const AWS_WRITE_COMMAND =
  /^(Put|Create|Delete|Update|Publish|Send|Tag|Untag|Attach|Detach|Associate|Disassociate|Modify|Set|Stop|Start|Invoke|Revoke|Authorize)/;
const WRAP_CALLS = new Set(["scanRead", "scanReadSync", "scanReadPass", "scanReadTrust"]);
const STRUCTURAL_STORES = new Set([
  "StateStore",
  "LogBoardReader",
  "LookupWalkStore",
  "LaneHitsStore",
  "TickRecordsStore",
  "TickVulnHitsStore",
]);
const SYNTACTIC_STORE_NAMES = new Set(["state", "store", "full", "log", "consoleStore", "s3"]);
const SYNTACTIC_STORE_READS = new Set([
  "getBytes",
  "getBytesWithEtag",
  "getJson",
  "getGzJson",
  "getManifest",
  "getFindings",
  "getBaselineSnapshot",
  "getDashboardRunInput",
  "getDashboardAccountReads",
  "getDashboardCurrent",
  "getDashboardHistory",
  "getLedgerHead",
  "getObjectsList",
  "getPost",
  "getRunStart",
  "getDied",
  "getRunRequest",
  "getRunRequestRecord",
  "getMeasureRequest",
  "listRuns",
  "listRunsSince",
  "listKeys",
  "listMeasureRequests",
  "listRunRequests",
  "listRunRequestRecords",
  "verifyLock",
]);

function posixRel(absPath: string): string {
  return relative(ROOT, absPath).split(sep).join("/");
}

function productionRunFiles(dir = join(ROOT, "src/run")): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const abs = join(dir, name);
    if (statSync(abs).isDirectory()) {
      if (name !== "__fixtures__" && name !== "__tests__") out.push(...productionRunFiles(abs));
    } else if (name.endsWith(".ts") && !/\.(test|typecheck)\.ts$/.test(name)) {
      out.push(posixRel(abs));
    }
  }
  return out;
}

interface UnregisteredRead {
  readonly file: string;
  readonly line: number;
  readonly call: string;
}

interface AuditResult {
  readonly filesWalked: number;
  readonly sitesWalked: number;
  readonly unregistered: readonly UnregisteredRead[];
  readonly invalidIds: readonly string[];
  readonly staleEntries: readonly string[];
  readonly invalidTrustStops: readonly string[];
}

function enclosingScanRead(node: ts.Node): string | null {
  let cur: ts.Node | undefined = node.parent;
  while (cur !== undefined) {
    if (ts.isCallExpression(cur) && ts.isIdentifier(cur.expression) && WRAP_CALLS.has(cur.expression.text)) {
      const arg0 = cur.arguments[0];
      if (arg0 !== undefined && ts.isStringLiteral(arg0)) return arg0.text;
      if (arg0 !== undefined && ts.isIdentifier(arg0)) return `<param:${arg0.text}>`;
    }
    cur = cur.parent;
  }
  return null;
}

interface WalkState {
  sitesWalked: number;
  readonly unregistered: UnregisteredRead[];
  readonly invalidIds: string[];
  readonly usedByFile: Map<string, Set<string>>;
}

function walkSourceFile(
  sf: ts.SourceFile,
  relPath: string,
  checker: ts.TypeChecker | null,
  registry: Readonly<Record<string, ScanReadEntry>>,
  state: WalkState,
): void {
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      if (ts.isIdentifier(node.expression) && WRAP_CALLS.has(node.expression.text)) {
        const arg0 = node.arguments[0];
        if (arg0 !== undefined && ts.isStringLiteral(arg0)) {
          const id = arg0.text;
          const entry = registry[id];
          const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
          if (entry === undefined) {
            state.invalidIds.push(`${relPath}:${line + 1} references unknown scanRead id "${id}"`);
          } else {
            if (!entry.files.includes(relPath)) {
              state.invalidIds.push(`${relPath}:${line + 1} uses id "${id}" which is not declared for ${relPath}`);
            }
            const used = state.usedByFile.get(id) ?? new Set<string>();
            used.add(relPath);
            state.usedByFile.set(id, used);
          }
        }
      }

      let callLabel: string | null = null;
      if (ts.isPropertyAccessExpression(node.expression)) {
        const prop = node.expression.name.text;
        const recv = node.expression.expression;
        if (ts.isIdentifier(recv) && SYNTACTIC_STORE_NAMES.has(recv.text) && SYNTACTIC_STORE_READS.has(prop)) {
          callLabel = node.getText(sf);
        } else if (prop === "send" && node.arguments.length >= 1) {
          const firstArg = node.arguments[0];
          const cmdMatch =
            firstArg === undefined ? null : /new\s+([A-Z][A-Za-z0-9]+)Command/.exec(firstArg.getText(sf));
          if (cmdMatch !== null && cmdMatch[1] !== undefined && !AWS_WRITE_COMMAND.test(cmdMatch[1])) {
            callLabel = node.getText(sf);
          }
        } else if (checker !== null) {
          const recvType = checker.getTypeAtLocation(recv);
          const typeStr = checker.typeToString(recvType);
          const symName = recvType.symbol?.name ?? "";

          if (
            (STRUCTURAL_STORES.has(symName) ||
              typeStr.includes("StateStore") ||
              (typeStr.includes("getBytes") && (typeStr.includes("listKeys") || typeStr.includes("getObjectsList")))) &&
            STATE_READ_METHOD.test(prop)
          ) {
            callLabel = node.getText(sf);
          } else if ((symName === "Ledger" || typeStr.includes("Ledger")) && LEDGER_READ_METHOD.test(prop)) {
            callLabel = node.getText(sf);
          } else if (
            (symName === "CredentialBroker" || typeStr.includes("CredentialBroker")) &&
            (/^(hub|spoke|spokes)$/.test(prop) ||
              (prop === "scope" && (relPath === "src/run/collect.ts" || relPath === "src/run/steps/collect_aws.ts")))
          ) {
            callLabel = node.getText(sf);
          } else if (symName === "CadenceStore" && prop === "read") {
            callLabel = node.getText(sf);
          } else if (symName === "InClusterTransport" && prop === "fromEnv") {
            callLabel = node.getText(sf);
          } else {
            const decl = recvType.symbol?.valueDeclaration ?? recvType.symbol?.declarations?.[0];
            const declFile = decl === undefined ? "" : posixRel(decl.getSourceFile().fileName);
            if (declFile.startsWith("src/awslite/svc/") && /^(get|list|describe|head)/i.test(prop)) {
              callLabel = node.getText(sf);
            }
          }
        }
      } else if (ts.isIdentifier(node.expression) && node.expression.text === "listAll") {
        callLabel = node.getText(sf);
      }

      if (callLabel !== null) {
        state.sitesWalked += 1;
        if (enclosingScanRead(node) === null) {
          const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
          state.unregistered.push({ file: relPath, line: line + 1, call: callLabel.replace(/\s+/g, " ") });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

function validateRegistryEntries(
  usedByFile: ReadonlyMap<string, ReadonlySet<string>>,
  registry: Readonly<Record<string, ScanReadEntry>>,
): { staleEntries: string[]; invalidTrustStops: string[] } {
  const staleEntries: string[] = [];
  const invalidTrustStops: string[] = [];
  for (const entry of Object.values(registry)) {
    const used = usedByFile.get(entry.id) ?? new Set<string>();
    for (const f of entry.files) {
      if (!used.has(f)) staleEntries.push(`${entry.id} declared for ${f} has no call site there`);
    }
    if (entry.class === "trust_stop") {
      if (entry.trustStopReason === undefined || entry.trustStopReason.trim().length < 40) {
        invalidTrustStops.push(`${entry.id} is trust_stop without a complete attack/loss sentence`);
      }
    }
  }
  return { staleEntries, invalidTrustStops };
}

function auditScanReads(
  registry: Readonly<Record<string, ScanReadEntry>> = SCAN_READ_REGISTRY,
): AuditResult & { readonly usedByFile: ReadonlyMap<string, ReadonlySet<string>> } {
  const files = productionRunFiles();
  const absByRel = new Map(files.map((f) => [f, resolve(ROOT, f)]));
  const parsed = ts.getParsedCommandLineOfConfigFile(
    join(ROOT, "tsconfig.json"),
    {},
    { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined },
  );
  const options: ts.CompilerOptions = { ...(parsed?.options ?? {}), noEmit: true };
  const program = ts.createProgram({
    rootNames: files.map((f) => absByRel.get(f) ?? resolve(ROOT, f)),
    options,
  });
  const checker = program.getTypeChecker();
  const state: WalkState = { sitesWalked: 0, unregistered: [], invalidIds: [], usedByFile: new Map() };

  for (const relPath of files) {
    if (relPath === "src/run/scan-read.ts") continue;
    const sf = program.getSourceFile(absByRel.get(relPath) ?? resolve(ROOT, relPath));
    if (sf === undefined) continue;
    walkSourceFile(sf, relPath, checker, registry, state);
  }

  const { staleEntries, invalidTrustStops } = validateRegistryEntries(state.usedByFile, registry);
  return {
    filesWalked: files.length,
    sitesWalked: state.sitesWalked,
    unregistered: state.unregistered,
    invalidIds: state.invalidIds,
    staleEntries,
    invalidTrustStops,
    usedByFile: state.usedByFile,
  };
}

function auditInjectedSource(relPath: string, content: string): readonly UnregisteredRead[] {
  const sf = ts.createSourceFile(resolve(ROOT, relPath), content, ts.ScriptTarget.Latest, true);
  const state: WalkState = { sitesWalked: 0, unregistered: [], invalidIds: [], usedByFile: new Map() };
  walkSourceFile(sf, relPath, null, SCAN_READ_REGISTRY, state);
  return state.unregistered;
}

describe("scan-read AST source-walking guard", () => {
  let baseWalk: (AuditResult & { readonly usedByFile: ReadonlyMap<string, ReadonlySet<string>> }) | undefined;

  afterAll(() => {
    baseWalk = undefined;
    (globalThis as { gc?: () => void }).gc?.();
  });

  it("walks every production file under src/run with 0 unregistered reads and 0 stale registry entries", () => {
    const audit = auditScanReads();
    baseWalk = audit;
    expect(audit.filesWalked).toBeGreaterThan(100);
    expect(audit.sitesWalked).toBeGreaterThan(200);
    expect(
      audit.unregistered.map((u) => `${u.file}:${u.line} ${u.call}`),
      "Unregistered external or state reads found under src/run/",
    ).toEqual([]);
    expect(audit.invalidIds).toEqual([]);
    expect(audit.staleEntries).toEqual([]);
    expect(audit.invalidTrustStops).toEqual([]);
    for (const entry of Object.values(SCAN_READ_REGISTRY)) {
      expect(entry.surface.length, entry.id).toBeGreaterThan(10);
      expect(entry.gapCode.length, entry.id).toBeGreaterThan(3);
      expect(entry.onGap.length, entry.id).toBeGreaterThan(20);
      expect(entry.files.length, entry.id).toBeGreaterThan(0);
    }
  }, 60_000);

  it("fails naming file, line, and call expression when an unregistered state.getBytes call is added to src/run/collect.ts", () => {
    const original = readFileSync(resolve(ROOT, "src/run/collect.ts"), "utf8");
    const injectedLine = "\nexport async function __probe(state: StateStore) { return await state.getBytes('k'); }\n";
    const expectedLine = original.split("\n").length + 1;
    const unregistered = auditInjectedSource("src/run/collect.ts", `${original}${injectedLine}`);
    expect(unregistered).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          file: "src/run/collect.ts",
          line: expectedLine,
          call: expect.stringContaining("state.getBytes"),
        }),
      ]),
    );
  });

  it("fails naming file, line, and call expression when an unregistered AWS SDK read is added to src/run/digest.ts", () => {
    const original = readFileSync(resolve(ROOT, "src/run/digest.ts"), "utf8");
    const injected =
      '\nimport { GetObjectCommand, type S3Client } from "@aws-sdk/client-s3";\nexport async function __probeAws(s3: S3Client) { return await s3.send(new GetObjectCommand({ Bucket: "b", Key: "k" })); }\n';
    const expectedLine = original.split("\n").length + 2;
    const unregistered = auditInjectedSource("src/run/digest.ts", `${original}${injected}`);
    expect(unregistered).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          file: "src/run/digest.ts",
          line: expectedLine,
          call: expect.stringContaining("GetObjectCommand"),
        }),
      ]),
    );
  });

  it("fails when a trust_stop entry omits its attack/loss sentence or a registry entry is stale", () => {
    const badRegistry: Record<string, ScanReadEntry> = {
      ...SCAN_READ_REGISTRY,
      state_lock_verify: {
        ...SCAN_READ_REGISTRY.state_lock_verify,
        trustStopReason: "too short",
      },
      stale_unused: {
        id: "aws_collector",
        files: ["src/run/digest.ts"],
        surface: "Stale unused entry",
        api: "s3:GetObject",
        class: "recoverable_gap",
        onGap: "Never invoked anywhere in digest.ts.",
        gapCode: "STALE_UNUSED",
      },
    };
    const usedByFile = (baseWalk ?? auditScanReads()).usedByFile;
    const { invalidTrustStops, staleEntries } = validateRegistryEntries(usedByFile, badRegistry);
    expect(invalidTrustStops).toEqual(["state_lock_verify is trust_stop without a complete attack/loss sentence"]);
    expect(staleEntries).toEqual(["aws_collector declared for src/run/digest.ts has no call site there"]);
  });
});

const FAULT_MODES = [
  {
    mode: "denied",
    code: "AccessDenied",
    makeError: () =>
      Object.assign(new Error("AccessDenied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
  },
  {
    mode: "throttled",
    code: "ThrottlingException",
    makeError: () =>
      Object.assign(new Error("ThrottlingException"), {
        name: "ThrottlingException",
        $metadata: { httpStatusCode: 429 },
      }),
  },
  {
    mode: "timeout",
    code: "TimeoutError",
    makeError: () => Object.assign(new Error("TimeoutError"), { name: "TimeoutError" }),
  },
  {
    mode: "malformed",
    code: "STATE_OBJECT_INVALID",
    makeError: () => new StateError("STATE_OBJECT_INVALID", "corrupt object payload"),
  },
  {
    mode: "page_2",
    code: "PaginationIncomplete",
    makeError: () => Object.assign(new Error("second page failed"), { name: "PaginationIncomplete" }),
  },
] as const;

type FaultSpec = (typeof FAULT_MODES)[number];

describe("scanRead typed union and trust-stop fail-closed semantics", () => {
  it("returns closed ok, absent, and gap union variants without collapsing gap into absent", async () => {
    const ok = await scanRead("baseline_snapshot", () => Promise.resolve({ items: 3 }), {
      isAbsent: (v) => v.items === 0,
    });
    expect(ok).toEqual({ kind: "ok", value: { items: 3 } });

    const absent = await scanRead("baseline_snapshot", () => Promise.resolve(null), { isAbsent: (v) => v === null });
    expect(absent).toEqual({ kind: "absent" });

    for (const fault of FAULT_MODES) {
      const res = await scanRead("baseline_snapshot", () => Promise.reject(fault.makeError()), {
        isAbsent: () => true,
      });
      expect(res.kind, fault.mode).toBe("gap");
      if (res.kind !== "gap") throw new Error("unreachable");
      expect(res.gap.id).toBe("baseline_snapshot");
      expect(res.gap.gapCode).toBe("BASELINE_UNREAD");
      expect(res.gap.accessDenied).toBe(fault.mode === "denied");
    }

    const syncGap = scanReadSync("broker_session", () => {
      throw FAULT_MODES[0].makeError();
    });
    expect(syncGap.kind).toBe("gap");
  });

  it("refuses every trust_stop id at the pass-through door without running the read", () => {
    const trustStops = Object.values(SCAN_READ_REGISTRY).filter((e) => e.class === "trust_stop");
    expect(trustStops.length).toBeGreaterThan(0);
    for (const entry of trustStops) {
      let ran = false;
      expect(
        () =>
          scanReadPass(entry.id, () => {
            ran = true;
            return "read";
          }),
        entry.id,
      ).toThrow();
      expect(ran, entry.id).toBe(false);
    }
    // A recoverable id still passes its read through untouched.
    expect(scanReadPass("lane_checks", () => "read")).toBe("read");
  });

  it("returns the original trust-stop promise and propagates its rejection", async () => {
    const error = new Error("hub session denied");
    const rejected = Promise.reject(error);
    const read = vi.fn(() => rejected);
    expect(scanReadTrust("hub_session", read)).toBe(rejected);
    await expect(rejected).rejects.toBe(error);
    expect(() => scanReadTrust("lane_checks", read)).toThrow();
    expect(read).toHaveBeenCalledOnce();
  });

  it("fails closed on every trust_stop entry and never returns a recoverable gap", async () => {
    const trustStops = Object.values(SCAN_READ_REGISTRY).filter((e) => e.class === "trust_stop");
    expect(trustStops.map((e) => e.id).sort()).toEqual(["hub_session", "ledger_heads", "state_lock_verify"]);
    for (const entry of trustStops) {
      for (const fault of FAULT_MODES) {
        await expect(
          scanRead(entry.id, () => Promise.reject(fault.makeError())),
          `${entry.id} / ${fault.mode}`,
        ).rejects.toThrow();
        expect(
          () =>
            scanReadSync(entry.id, () => {
              throw fault.makeError();
            }),
          `${entry.id} sync / ${fault.mode}`,
        ).toThrow();
      }
    }
  });
});

class FixedDeadline extends Deadline {
  override remaining(): number {
    return 120_000;
  }
}

function makePlan(runId: string, cells: ScopeCell[]): ScopePlan {
  return {
    run_id: runId,
    hub_account: HUB,
    home_region: HOME_REGION,
    org: {
      configured: "none",
      mode: "none",
      org_id: null,
      management_account: null,
      accounts: null,
      api_calls: 0,
      errors: [],
      issues: [],
    },
    accounts: [{ account: HUB, session: "hub", status: "OK", in_org: false, regions: REGIONS, provisional: false }],
    regions_by_account: { [HUB]: REGIONS },
    clusters: [],
    resident: null,
    watched: [],
    cells,
    receipts: [],
    controls: [],
    issues: [],
    provisional: false,
    api_calls: 0,
    used_regions: [...REGIONS],
    known_places: { regions: [], clusters: [] },
  };
}

async function buildStepHarness(
  step: "collect_aws" | "collect_k8s",
  cells: ScopeCell[],
  extra: (estate: ReturnType<typeof makeOfflineEstate>) => Partial<StageDeps> = () => ({}),
) {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  const deadline = new FixedDeadline(step, 60_000, estate.clock);
  const log = createObsLogger({ level: "silent" });
  const run_id = ulid(estate.clock.now());
  const limits = new RateLimits(
    {
      api_calls_per_account: scanLimits(config).api_calls_per_account,
      region_concurrency: scanLimits(config).region_concurrency,
    },
    estate.clock,
  );
  const clients = new ClientFactory({
    runId: run_id,
    env: ENV,
    requestHandler: createRequestHandler(ENV),
    limits,
    log,
  });
  const broker = new CredentialBroker({
    runId: run_id,
    partition: config.config.partition,
    stsRegion: HOME_REGION,
    spokeRoleName: config.config.spoke_role_name,
    clients,
    log,
    clock: estate.clock,
    env: ENV,
  });
  await broker.hub();
  const run: RunContext = {
    run_id,
    instance_id: config.config.instance_id,
    started: estate.clock.iso(),
    version: VERSION,
    config,
    home_region: HOME_REGION,
    salt: new Uint8Array(32).fill(1),
    canary_nonces: ["00", "01", "02", "03"],
    state_writes: new RunWrites(),
    env: ENV,
    clock: estate.clock,
    paths,
  };
  const budget = stepBudgets(scanLimits(config)).find((b) => b.name === step);
  if (budget === undefined) throw new Error(`missing budget for ${step}`);
  const ctx: StepContext = {
    run,
    budget,
    deadline,
    signal: deadline.signal,
    log,
    clients,
    broker,
    limits,
    state: "COMPLETE",
  };
  const a = emptyArtifacts();
  a.plan = makePlan(run_id, cells);
  a.hub = await broker.hub();
  const built = buildStages({ ...estate.deps(1), ...extra(estate) });
  await built.stages.selfcheck(ctx, a);
  return {
    estate,
    ctx,
    a,
    built,
    cleanup: () => {
      deadline.dispose();
      clients.destroy();
    },
  };
}

function assertReceiptNotFalseClean(plan: ScopePlan, receipt: CollectorReceipt): void {
  expect(receipt.status).not.toBe("OK");
  const all = coverageOf(plan, [receipt], []);
  const coverage = { ...all, planned_collectors: [receipt.collector] };
  expect(
    coverageCounts(coverage, { table: {}, accounts: {}, packs: ["core"], detector_packs: ["core"] }).collectors[0],
  ).toBe(0);
  const manifest = manifestFor(plan.run_id, { coverage, state: "PARTIAL" });
  const cli = renderRun({ manifest, run_id: manifest.run_id, latest: true, post: null, board: null });
  expect(cli).toContain(receipt.status);
  expect(cli).not.toMatch(FALSE_CLEAN);
  const digest = { ...coverageInput(), coverage };
  const board = buildDashboardInput({
    digest,
    coverage,
    findings: [],
    handles: new HandleTable({ rng: seededRng(8) }),
    accounts: [{ id: receipt.account }],
    verdicts: null,
    suppressions: [],
    finished: manifest.finished,
    links: dashboardLinks(),
    history: null,
  });
  const readSummary = scanReadOf(board);
  expect(readSummary.made).toBeLessThan(readSummary.tried);
  expect(readSummary.gaps.length).toBeGreaterThan(0);
}

type MatrixRunner = (fault: FaultSpec) => Promise<void>;

const RESIDENT_CLUSTER: ClusterRef = {
  account: HUB,
  region: HOME_REGION,
  name: CLUSTER,
  resident: true,
  observation: "resident",
};
const WATCHED_CLUSTER: ClusterRef = {
  account: HUB,
  region: OTHER_REGION,
  name: "reports",
  resident: false,
  observation: "aws",
};
const HEALTHY_STACK_ROW = {
  logical_id: "StateBucket",
  physical_id: "wardensec-state-123456789012-abcdefgh",
  type: "AWS::S3::Bucket",
  status: "CREATE_COMPLETE",
};

async function runFootprintFault(
  kind:
    | "stacks"
    | "resources"
    | "tagSearch"
    | "ecsEgress"
    | "ec2Subnet"
    | "ec2Addresses"
    | "ec2Instances"
    | "eksNodegroup"
    | "ecsTasks",
  fault: FaultSpec,
): Promise<void> {
  const place = { account: HUB, region: HOME_REGION };
  const other = { account: HUB, region: OTHER_REGION };
  const err = fault.makeError();
  const ec2Mock = mockClient(EC2Client);
  const ecsMock = mockClient(ECSClient);
  const eksMock = mockClient(EKSClient);
  try {
    ec2Mock.on(DescribeAddressesCommand).callsFake(() => {
      if (kind === "ec2Addresses") return Promise.reject(err);
      return Promise.resolve({ Addresses: [] });
    });
    ec2Mock.on(DescribeInstancesCommand).callsFake(() => {
      if (kind === "ec2Instances") return Promise.reject(err);
      if (kind === "eksNodegroup") {
        return Promise.resolve({
          Reservations: [
            {
              Instances: [
                {
                  InstanceId: "i-12345678",
                  Tags: [
                    { Key: "eks:cluster-name", Value: "wardensec" },
                    { Key: "eks:nodegroup-name", Value: "ng-1" },
                    { Key: "aws:autoscaling:groupName", Value: "asg-1" },
                  ],
                },
              ],
            },
          ],
        });
      }
      return Promise.resolve({ Reservations: [] });
    });
    eksMock.on(DescribeNodegroupCommand).callsFake(() => {
      if (kind === "eksNodegroup") return Promise.reject(err);
      return Promise.resolve({ nodegroup: { resources: { autoScalingGroups: [{ name: "asg-1" }] } } });
    });
    ecsMock.on(DescribeTasksCommand).callsFake(() => {
      if (kind === "ecsTasks") return Promise.reject(err);
      return Promise.resolve({ tasks: [] });
    });

    const ownerArn =
      kind === "ec2Addresses"
        ? `arn:aws:ec2:${HOME_REGION}:${HUB}:elastic-ip/eipalloc-1234`
        : kind === "ec2Instances" || kind === "eksNodegroup"
          ? `arn:aws:ec2:${HOME_REGION}:${HUB}:instance/i-12345678`
          : `arn:aws:ecs:${HOME_REGION}:${HUB}:task/wardensec/${"a".repeat(32)}`;

    const result = await runFootprint({
      sources: {
        stacks: (at) => {
          if (at.region === OTHER_REGION) return Promise.resolve(["wardensec-hub"]);
          if (kind === "stacks") return Promise.reject(err);
          return Promise.resolve(["wardensec-ecs"]);
        },
        resources: (_stack, at) => {
          if (at.region === HOME_REGION && kind === "resources") return Promise.reject(err);
          return Promise.resolve(at.region === OTHER_REGION ? [HEALTHY_STACK_ROW] : []);
        },
        tagSearch: async (at, _id, onFailure) => {
          if (at.region !== HOME_REGION) return [];
          if (kind === "tagSearch") throw err;
          if (kind === "ec2Subnet") return [{ arn: `arn:aws:ec2:${HOME_REGION}:${HUB}:subnet/subnet-12345678` }];
          if (kind === "ec2Addresses" || kind === "ec2Instances" || kind === "eksNodegroup" || kind === "ecsTasks") {
            return await footprintOwners(
              at,
              [ownerArn],
              {
                ec2: () => new EC2Client({}),
                ecs: () => new ECSClient({}),
                eks: () => new EKSClient({}),
              },
              onFailure,
            );
          }
          return [];
        },
        store: { putIfAbsent: () => Promise.resolve("written") },
        ...(kind === "ecsEgress" ? { ecsRuntimeFacts: () => Promise.reject(err) } : {}),
        ...(kind === "ec2Subnet" ? { subnetPresent: () => Promise.reject(err) } : {}),
      },
      install_id: "abcdefgh",
      run_id: RUN_B,
      at: "2026-10-20T08:00:00Z",
      places: [other, place],
      signal: new AbortController().signal,
      remaining: () => 1_000,
      roleOf: () => HUB_ROLE_ARN,
    });
    expect(result.inventory.rows.some((row) => row.origin === "stack:wardensec-hub" && row.state === "present")).toBe(
      true,
    );
    expect(result.receipts.some((r) => r.status !== "OK")).toBe(true);
    const failedReceipt = result.receipts.find((r) => r.status !== "OK");
    if (failedReceipt === undefined) throw new Error("expected failed footprint receipt");
    assertReceiptNotFalseClean(makePlan(RUN_B, []), failedReceipt);
    const cli = footprintText(result.inventory).join("\n");
    const consoleHtml = footprintSections({ kind: "inventory", inventory: result.inventory });
    expect(cli).not.toMatch(FALSE_CLEAN);
    expect(consoleHtml).not.toMatch(FALSE_CLEAN);
    expect(result.inventory.unread.length).toBeGreaterThan(0);
  } finally {
    ec2Mock.restore();
    ecsMock.restore();
    eksMock.restore();
  }
}

async function runDeadmanFault(
  target: "hub_scope" | "filters" | "alarms" | "subscriptions",
  fault: FaultSpec,
): Promise<void> {
  const h = await buildStepHarness("collect_aws", []);
  const err = fault.makeError();
  const topic = `arn:aws:sns:${HOME_REGION}:${HUB}:wardensec-pager`;
  let subCalls = 0;
  const ports = {
    describeMetricFilters: () => (target === "filters" ? Promise.reject(err) : Promise.resolve({ metricFilters: [] })),
    describeAlarms: () =>
      target === "alarms"
        ? Promise.reject(err)
        : Promise.resolve({ MetricAlarms: [{ AlarmName: deadmanAlarmName(""), AlarmActions: [topic] }] }),
    listSubscriptionsByTopic: () => {
      subCalls += 1;
      if (target === "subscriptions") {
        if (fault.mode === "page_2" && subCalls === 1) {
          return Promise.resolve({ Subscriptions: [], NextToken: "page-2" });
        }
        return Promise.reject(err);
      }
      return Promise.resolve({ Subscriptions: [] });
    },
  };
  try {
    if (target === "hub_scope") {
      vi.spyOn(h.ctx.broker, "scope").mockImplementationOnce(() => {
        throw err;
      });
    }
    const outcome = await deadmanReadsAfter(() => Promise.resolve({}), { deadmanReads: () => ports })(h.ctx, h.a);
    expect(outcome.state).toBe("PARTIAL");
    const failed = h.a.receipts.find((r) => r.status !== "OK");
    if (failed === undefined || h.a.plan === undefined) throw new Error("missing deadman gap receipt");
    assertReceiptNotFalseClean(h.a.plan, failed);
    if (target === "filters") expect(compositionOf(h.a).deadman?.alarm.status).toBe("read");
    if (target === "alarms" || target === "subscriptions") {
      expect(compositionOf(h.a).deadman?.filters.status).toBe("read");
    }
  } finally {
    h.cleanup();
  }
}

async function runBaselineFault(target: "listing" | "snapshot" | "board" | "shown", fault: FaultSpec): Promise<void> {
  const estate = makeOfflineEstate();
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const stages = buildStages(estate.deps(1));
  const err = fault.makeError();
  try {
    if (target === "listing") {
      vi.spyOn(StateStore.prototype, "listRuns").mockRejectedValue(err);
    } else {
      const prior = await runLifecycle({ config, env: ENV, paths, clock: estate.clock, log: silentLog, ...stages });
      expect(prior.state).toBe("COMPLETE");
      estate.clock.advance(86_400_000);
      const priorId = prior.run_id;
      if (target === "snapshot") {
        const orig = StateStore.prototype.getBaselineSnapshot;
        vi.spyOn(StateStore.prototype, "getBaselineSnapshot").mockImplementation(function (
          this: StateStore,
          run,
          pin,
          sig,
        ) {
          return run === priorId && pin === undefined ? Promise.reject(err) : orig.call(this, run, pin, sig);
        });
      } else if (target === "board") {
        const orig = StateStore.prototype.getFindings;
        vi.spyOn(StateStore.prototype, "getFindings").mockImplementation(function (this: StateStore, run, sig) {
          return run === priorId ? Promise.reject(err) : orig.call(this, run, sig);
        });
      } else {
        const orig = StateStore.prototype.getDashboardRunInput;
        vi.spyOn(StateStore.prototype, "getDashboardRunInput").mockImplementation(function (
          this: StateStore,
          run,
          sig,
        ) {
          return run === priorId ? Promise.reject(err) : orig.call(this, run, sig);
        });
      }
    }
    const result = await runLifecycle({ config, env: ENV, paths, clock: estate.clock, log: silentLog, ...stages });
    expect(result.artifacts.receipts.some((r) => r.collector === "ec2" && r.status === "OK")).toBe(true);
    if (fault.mode === "malformed" && target !== "listing") {
      expect(result.steps.find((s) => s.name === "scope")?.note).toBe("BOOTSTRAP");
      expect(result.artifacts.findings).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            facts: expect.objectContaining({ code: "COVERAGE_GAP", subject: "state_bucket" }),
          }),
        ]),
      );
    } else {
      expect(result.state).toBe("PARTIAL");
      expect(result.artifacts.changes).toEqual([]);
      const failed = result.artifacts.receipts.find((r) => r.status !== "OK");
      if (failed === undefined || result.artifacts.plan === undefined) throw new Error("missing baseline gap receipt");
      assertReceiptNotFalseClean(result.artifacts.plan, failed);
    }
  } finally {
    vi.restoreAllMocks();
    (globalThis as { gc?: () => void }).gc?.();
  }
}

async function runOverlayOrSidecarFault(target: "list" | "get" | "sidecar", fault: FaultSpec): Promise<void> {
  const h = await buildStepHarness("collect_aws", []);
  const err = fault.makeError();
  try {
    const store = new StateStore({ s3: h.estate.bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const c = compositionOf(h.a);
    c.store = store;
    const {
      rc: _rc,
      schema: _schema,
      ...head
    } = ledgerFor(RUN_B, GENESIS_CHAIN_HASH, {
      started: new Date(h.ctx.run.clock.now() - 7_200_000).toISOString(),
      finished: new Date(h.ctx.run.clock.now() - 3_600_000).toISOString(),
    });
    const objects: ListedObject[] = [];
    const sink = (object: ListedObject) => objects.push(object);
    const manifest = manifestFor(RUN_B);
    if (target === "sidecar") {
      manifest.coverage.receipts.push(absentReadReceipt({ account: HUB, region: HOME_REGION }, "tick_overlay"));
    }
    await store.putSnapshot(
      { schema_version: "1.0", run_id: RUN_B, instance_id: INSTANCE, evidence: [], events: [] },
      sink,
    );
    await store.putManifest(manifest, sink);
    const sealed = objectsListBytes(objects);
    await store.putObjectsList(RUN_B, sealed);
    c.fullHead = RunLedgerRecord.parse(sealRun(head, sealed, null));
    h.ctx.run.config = {
      ...h.ctx.run.config,
      config: { ...h.ctx.run.config.config, scan: { ...h.ctx.run.config.config.scan, profile: "log" } },
    };
    const origGet = StateStore.prototype.getBytes;
    const tickPrefix = `${store.prefix}/tick/`;
    const obsKey = stateKeys.readObservations(store.scope, RUN_B);
    if (target === "list") {
      vi.spyOn(StateStore.prototype, "listKeys").mockRejectedValue(err);
    } else if (target === "get") {
      vi.spyOn(StateStore.prototype, "listKeys").mockImplementation((prefix) =>
        Promise.resolve({ keys: [`${prefix}cycle.json`], complete: true }),
      );
      vi.spyOn(StateStore.prototype, "getBytes").mockImplementation(function (this: StateStore, key, max, sig) {
        return key.startsWith(tickPrefix) ? Promise.reject(err) : origGet.call(this, key, max, sig);
      });
    } else {
      vi.spyOn(StateStore.prototype, "getBytes").mockImplementation(function (this: StateStore, key, max, sig) {
        return key === obsKey ? Promise.reject(err) : origGet.call(this, key, max, sig);
      });
    }
    expect(await readHeld(h.ctx, h.a)).toBe(true);
    const failed = h.a.receipts.find((r) => r.status !== "OK");
    if (failed === undefined || h.a.plan === undefined) throw new Error(`missing gap receipt for ${target}`);
    assertReceiptNotFalseClean(h.a.plan, failed);
    if (target !== "sidecar") {
      expect(failed.read_observations?.some((o) => o.subject === "tick_overlay" && o.status !== "absent")).toBe(true);
    }
  } finally {
    vi.restoreAllMocks();
    h.cleanup();
  }
}

async function assertScanReadContract(id: ScanReadId, fault: FaultSpec): Promise<void> {
  const entry = SCAN_READ_REGISTRY[id];
  const err = fault.makeError();
  if (entry.class === "trust_stop") {
    await expect(scanRead(id, () => Promise.reject(err))).rejects.toThrow();
    return;
  }
  const res = await scanRead(id, () => Promise.reject(err), { isAbsent: () => true });
  expect(res.kind).toBe("gap");
  if (res.kind !== "gap") throw new Error("unreachable");
  expect(res.gap.id).toBe(id);
  expect(res.gap.gapCode).toBe(entry.gapCode);
  expect(res.gap.accessDenied).toBe(fault.mode === "denied");
}

const MATRIX_RUNNERS: Readonly<Record<ScanReadId, MatrixRunner>> = {
  aws_collector: async (fault) => {
    const h = await buildStepHarness("collect_aws", [
      { collector: "kms", account: HUB, region: HOME_REGION, session: "hub" },
      { collector: "kms", account: HUB, region: OTHER_REGION, session: "hub" },
    ]);
    const kms = mockClient(KMSClient);
    let otherPage = 0;
    kms.on(ListAliasesCommand).resolves({ Aliases: [], Truncated: false });
    kms.on(ListKeysCommand).callsFake(async (_input: unknown, getClient: () => KMSClient) => {
      if ((await getClient().config.region()) === HOME_REGION) return { Keys: [], Truncated: false };
      otherPage += 1;
      if (fault.mode === "page_2" && otherPage === 1) {
        return { Keys: [{ KeyId: "k-1" }], Truncated: true, NextMarker: "m-2" };
      }
      throw fault.makeError();
    });
    try {
      const outcome = await h.built.stages.collect_aws(h.ctx, h.a);
      expect(outcome.state).toBe("PARTIAL");
      expect(h.a.receipts.some((r) => r.collector === "kms" && r.region === HOME_REGION && r.status === "OK")).toBe(
        true,
      );
      const failed = h.a.receipts.find((r) => r.collector === "kms" && r.region === OTHER_REGION);
      if (failed === undefined || h.a.plan === undefined) throw new Error("missing failed KMS receipt");
      assertReceiptNotFalseClean(h.a.plan, failed);
    } finally {
      kms.restore();
      h.cleanup();
    }
  },
  broker_session: async (fault) => {
    const h = await buildStepHarness("collect_aws", [
      { collector: "accessanalyzer", account: HUB, region: OTHER_REGION, session: "hub" },
      { collector: "kms", account: HUB, region: HOME_REGION, session: "hub" },
    ]);
    const actual = h.ctx.broker.scope.bind(h.ctx.broker);
    vi.spyOn(h.ctx.broker, "scope").mockImplementation((account, region) => {
      if (region !== OTHER_REGION) return actual(account, region);
      throw fault.makeError();
    });
    try {
      const outcome = await h.built.stages.collect_aws(h.ctx, h.a);
      expect(outcome.state).toBe("PARTIAL");
      expect(h.a.receipts.some((r) => r.collector === "kms" && r.region === HOME_REGION && r.status === "OK")).toBe(
        true,
      );
      const failed = h.a.receipts.find((r) => r.collector === "accessanalyzer" && r.region === OTHER_REGION);
      if (failed === undefined || h.a.plan === undefined) throw new Error("missing broker session receipt");
      assertReceiptNotFalseClean(h.a.plan, failed);
    } finally {
      h.cleanup();
    }
  },
  hub_session: async (fault) => {
    await assertScanReadContract("hub_session", fault);
    const h = await buildStepHarness("collect_aws", []);
    try {
      vi.spyOn(h.ctx.broker, "hub").mockRejectedValueOnce(fault.makeError());
      await expect(scanRead("hub_session", () => h.ctx.broker.hub())).rejects.toThrow();
    } finally {
      h.cleanup();
    }
  },
  resident_k8s_connect: async (fault) => {
    const transport = vi.fn<NonNullable<StageDeps["k8sTransport"]>>();
    const h = await buildStepHarness(
      "collect_k8s",
      [
        {
          collector: "k8s",
          account: HUB,
          region: OTHER_REGION,
          cluster: WATCHED_CLUSTER.name,
          session: "hub",
          via: "in_process",
        },
        { collector: "k8s", account: HUB, region: HOME_REGION, cluster: CLUSTER, session: "hub", via: "in_process" },
      ],
      (estate) => ({ k8sTransport: transport.mockResolvedValue(estate.transport) }),
    );
    try {
      compositionOf(h.a).k8s = null;
      let left = fault.mode === "throttled" || fault.mode === "timeout" ? 3 : 1;
      transport.mockImplementation(() =>
        left-- > 0 ? Promise.reject(fault.makeError()) : Promise.resolve(h.estate.transport),
      );
      if (h.a.plan !== undefined)
        h.a.plan = { ...h.a.plan, clusters: [WATCHED_CLUSTER, RESIDENT_CLUSTER], resident: RESIDENT_CLUSTER };
      const outcome = await collectK8sStage({ k8sTransport: transport })(h.ctx, h.a);
      expect(outcome.state).toBe("PARTIAL");
      expect(h.a.receipts.some((r) => r.collector === "k8s" && r.cluster === CLUSTER && r.status === "OK")).toBe(true);
      const failed = h.a.receipts.find((r) => r.collector === "k8s" && r.cluster === WATCHED_CLUSTER.name);
      if (failed === undefined || h.a.plan === undefined) throw new Error("missing k8s connect receipt");
      assertReceiptNotFalseClean(h.a.plan, failed);
    } finally {
      h.cleanup();
    }
  },
  remote_eks_describe: async (fault) => {
    const h = await buildStepHarness("collect_k8s", [
      {
        collector: "k8s",
        account: HUB,
        region: OTHER_REGION,
        cluster: WATCHED_CLUSTER.name,
        session: "hub",
        via: "in_process",
        remote_eks_arn: `arn:aws:eks:${OTHER_REGION}:${HUB}:cluster/${WATCHED_CLUSTER.name}`,
      },
    ]);
    try {
      vi.spyOn(h.ctx.clients, "lite").mockImplementation(() => {
        throw fault.makeError();
      });
      const outcome = await collectK8sStage({})(h.ctx, h.a);
      expect(outcome.state).toBe("PARTIAL");
      const failed = h.a.receipts.find((r) => r.collector === "k8s" && r.cluster === WATCHED_CLUSTER.name);
      if (failed === undefined || h.a.plan === undefined) throw new Error("missing remote EKS receipt");
      expect(failed.status).toBe("FAILED");
    } finally {
      h.cleanup();
    }
  },
  permission_sets_history: async (fault) => {
    await assertScanReadContract("permission_sets_history", fault);
    const manifest = manifestFor(RUN_B);
    const mem = await permissionSetsMemory(
      {
        baseline: {
          mode: "BASELINE",
          run_id: RUN_B,
          manifest,
          status: "OK",
          partial: false,
          ok_scopes: "all",
          unconfirmed_post: false,
          repost: false,
          skipped: [],
          issues: [],
        },
        baselineSnapshot: null,
        keyed: (v) => v,
        rekey: undefined,
      },
      {
        listRuns: () => Promise.reject(fault.makeError()),
        getManifest: () => Promise.resolve(null),
        getBaselineSnapshot: () => Promise.resolve(null),
      },
      HUB,
      HOME_REGION,
    );
    expect(mem.denied_before).toBe(true);
  },
  console_edge_reads: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      h.ctx.run.config = {
        ...h.ctx.run.config,
        config: {
          ...h.ctx.run.config.config,
          console: {
            ...h.ctx.run.config.config.console,
            enabled: true,
            provider: "alb-cognito",
            hostname: "console.example.com",
            edge: {
              ...h.ctx.run.config.config.console.edge,
              setup_secret_name: "wardensec/setup",
            },
          },
        },
      };
      const outcome = await consoleEdgeReadsAfter(() => Promise.resolve({}), {
        lookupDelegation: () => Promise.reject(fault.makeError()),
        setupSecretReads: () => ({
          describeSecret: () => Promise.reject(fault.makeError()),
        }),
      })(h.ctx, h.a);
      expect(outcome.state).toBe("PARTIAL");
      const failed = h.a.receipts.find((r) => r.status !== "OK");
      if (failed === undefined || h.a.plan === undefined) throw new Error("missing console edge gap receipt");
      assertReceiptNotFalseClean(h.a.plan, failed);
    } finally {
      h.cleanup();
    }
  },
  observe_plane: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    const err = fault.makeError();
    const listMetricStreams = vi.fn(() => Promise.resolve({ Entries: [] }));
    const listLinks = vi.fn(({ nextToken }: { nextToken?: string }) =>
      fault.mode === "page_2" && nextToken === undefined
        ? Promise.resolve({ Items: [], NextToken: "page-2" })
        : Promise.reject(err),
    );
    const unused = () => Promise.reject(new Error("unexpected call"));
    try {
      const outcome = await scheduledReadsAfter(() => Promise.resolve({}), {
        observeReads: () => ({
          describeAlarms: () => Promise.resolve({ MetricAlarms: [] }),
          describeMetricFilters: () => Promise.resolve({ metricFilters: [] }),
          listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [] }),
          listMetricStreams,
          listLinks,
          getMetricStream: unused,
          getLink: unused,
          listRules: unused,
          listTargetsByRule: unused,
          getMetricData: unused,
        }),
      })(h.ctx, h.a);
      expect(outcome.state).toBe("PARTIAL");
      expect(listMetricStreams).toHaveBeenCalledOnce();
      expect(listLinks).toHaveBeenCalled();
      if (fault.mode === "page_2") expect(listLinks).toHaveBeenCalledWith({ nextToken: "page-2" });
      expect(compositionOf(h.a).observeReceipts).toContainEqual(
        expect.objectContaining({ code: "OBS_METRICS_FORWARDED", status: "partial" }),
      );
      const gap = h.a.receipts.find((r) => r.status !== "OK");
      if (!gap || !h.a.plan) throw new Error("missing observability gap");
      assertReceiptNotFalseClean(h.a.plan, gap);
    } finally {
      h.cleanup();
    }
  },
  deadman_hub_scope: (fault) => runDeadmanFault("hub_scope", fault),
  deadman_filters: (fault) => runDeadmanFault("filters", fault),
  deadman_alarms: (fault) => runDeadmanFault("alarms", fault),
  deadman_subscriptions: (fault) => runDeadmanFault("subscriptions", fault),
  footprint_list_stacks: (fault) => runFootprintFault("stacks", fault),
  footprint_list_stack_resources: (fault) => runFootprintFault("resources", fault),
  footprint_tag_search: (fault) => runFootprintFault("tagSearch", fault),
  ecs_egress_output: (fault) => runFootprintFault("ecsEgress", fault),
  footprint_ec2_addresses: (fault) => runFootprintFault("ec2Addresses", fault),
  footprint_ec2_subnet: (fault) => runFootprintFault("ec2Subnet", fault),
  footprint_ec2_instances: (fault) => runFootprintFault("ec2Instances", fault),
  footprint_eks_nodegroup: (fault) => runFootprintFault("eksNodegroup", fault),
  footprint_ecs_tasks: (fault) => runFootprintFault("ecsTasks", fault),
  state_lock_verify: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      vi.spyOn(StateStore.prototype, "verifyLock").mockRejectedValueOnce(fault.makeError());
      await expect(h.built.baseline(h.ctx, h.a)).rejects.toThrow();
    } finally {
      vi.restoreAllMocks();
      h.cleanup();
    }
  },
  ledger_heads: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      vi.spyOn(Ledger.prototype, "readHeads").mockRejectedValueOnce(fault.makeError());
      await expect(h.built.baseline(h.ctx, h.a)).rejects.toThrow();
    } finally {
      vi.restoreAllMocks();
      h.cleanup();
    }
  },
  baseline_listing: (fault) => runBaselineFault("listing", fault),
  baseline_snapshot: (fault) => runBaselineFault("snapshot", fault),
  baseline_board: (fault) => runBaselineFault("board", fault),
  baseline_shown: (fault) => runBaselineFault("shown", fault),
  manifest_chain_get: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      const store = new StateStore({
        s3: h.estate.bucket.client,
        bucket: BUCKET,
        instance_id: INSTANCE,
        log: silentLog,
      });
      await store.putManifest(manifestFor(RUN_B));
      await store.putManifest(manifestFor(RUN_A));
      const orig = store.getBytes.bind(store);
      vi.spyOn(store, "getBytes").mockImplementation((key, max, sig) =>
        key === stateKeys.manifest(store.scope, RUN_B) ? Promise.reject(fault.makeError()) : orig(key, max, sig),
      );
      const listing = [RUN_B, RUN_A].map((run_id) => ({ run_id, manifest: true, post: false, started: true }));
      const chain = await readScanChain(h.ctx, store, listing, null);
      expect(chain.unread.some((u) => u.run_id === RUN_B)).toBe(true);
      expect(chain.walk.unreadable).toContain(RUN_B);
    } finally {
      h.cleanup();
    }
  },
  manifest_observations_sidecar: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      const store = new StateStore({
        s3: h.estate.bucket.client,
        bucket: BUCKET,
        instance_id: INSTANCE,
        log: silentLog,
      });
      const manifest = manifestFor(RUN_B);
      manifest.coverage.receipts.push(absentReadReceipt({ account: HUB, region: HOME_REGION }, "tick_overlay"));
      await store.putManifest(manifest);
      const orig = store.getBytes.bind(store);
      vi.spyOn(store, "getBytes").mockImplementation((key, max, sig) =>
        key === stateKeys.readObservations(store.scope, RUN_B)
          ? Promise.reject(fault.makeError())
          : orig(key, max, sig),
      );
      const listing = [{ run_id: RUN_B, manifest: true, post: false, started: true }];
      const chain = await readScanChain(h.ctx, store, listing, null);
      expect(chain.unread.some((u) => u.run_id === RUN_B && u.observations === true)).toBe(true);
    } finally {
      h.cleanup();
    }
  },
  namespace_pods: (fault) => assertScanReadContract("namespace_pods", fault),
  enrolments_read: (fault) => assertScanReadContract("enrolments_read", fault),
  sibling_ledger_read: (fault) => assertScanReadContract("sibling_ledger_read", fault),
  scope_ancillary_state: async (fault) => {
    await assertScanReadContract("scope_ancillary_state", fault);
    const out = await stoppedRuns(
      { getRunStart: () => Promise.reject(fault.makeError()) },
      [{ run_id: RUN_A, started: true, manifest: false, post: false }],
      { own: RUN_B, ownTrigger: "scheduled", newestRecorded: null, now: Date.now() + 86_400_000, log: silentLog },
    );
    expect(out.map((r) => r.run_id)).toEqual([RUN_A]);
  },
  tick_overlay_list: (fault) => runOverlayOrSidecarFault("list", fault),
  tick_overlay_get: (fault) => runOverlayOrSidecarFault("get", fault),
  held_observations_sidecar: (fault) => runOverlayOrSidecarFault("sidecar", fault),
  measurement_list: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      const store = new StateStore({
        s3: h.estate.bucket.client,
        bucket: BUCKET,
        instance_id: INSTANCE,
        log: silentLog,
      });
      const c = compositionOf(h.a);
      c.store = store;
      c.authority = { state: { degraded: null } } as NonNullable<typeof c.authority>;
      vi.spyOn(store, "listMeasureRequests").mockRejectedValue(fault.makeError());
      const res = await readMeasureAsks(h.ctx, h.a);
      expect(res.unread).toBe(true);
      const failed = h.a.receipts.find((r) => r.status !== "OK");
      if (failed === undefined || h.a.plan === undefined) throw new Error("missing measurement list receipt");
      assertReceiptNotFalseClean(h.a.plan, failed);
    } finally {
      h.cleanup();
    }
  },
  measurement_request: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      const store = new StateStore({
        s3: h.estate.bucket.client,
        bucket: BUCKET,
        instance_id: INSTANCE,
        log: silentLog,
      });
      const c = compositionOf(h.a);
      c.store = store;
      c.authority = { state: { degraded: null } } as NonNullable<typeof c.authority>;
      vi.spyOn(store, "listMeasureRequests").mockResolvedValue({ ids: [RUN_B, RUN_A], truncated: false });
      vi.spyOn(store, "getMeasureRequest").mockImplementation((id) =>
        id === RUN_B
          ? Promise.reject(fault.makeError())
          : Promise.resolve({
              v: 1,
              kind: "measure",
              instance_id: INSTANCE,
              created: h.estate.clock.iso(),
              actor: "fixture",
              change: { id },
            }),
      );
      const res = await readMeasureAsks(h.ctx, h.a);
      expect(res.unread).toBe(true);
      expect(res.asks).toHaveLength(1);
      const failed = h.a.receipts.find((r) => r.status !== "OK");
      if (failed === undefined || h.a.plan === undefined) throw new Error("missing measurement request receipt");
      assertReceiptNotFalseClean(h.a.plan, failed);
    } finally {
      h.cleanup();
    }
  },
  rules_upgrade_read: (fault) => assertScanReadContract("rules_upgrade_read", fault),
  scheduled_listing: async (fault) => {
    const h = await buildStepHarness("collect_aws", []);
    try {
      const store = new StateStore({
        s3: h.estate.bucket.client,
        bucket: BUCKET,
        instance_id: INSTANCE,
        log: silentLog,
      });
      vi.spyOn(store, "listRunsSince").mockRejectedValue(fault.makeError());
      const verdict = await evaluateGate({
        config: h.ctx.run.config,
        schedule: defaultSchedule("ledger"),
        store,
        run_id: h.ctx.run.run_id,
        now: new Date(h.ctx.run.clock.now()),
        clock: h.ctx.run.clock,
        signal: h.ctx.signal,
        log: silentLog,
        hostname: undefined,
      });
      expect(verdict).toMatchObject({ run: false, reason: "unreadable" });
      expect(verdict.sentence).not.toMatch(FALSE_CLEAN);
    } finally {
      h.cleanup();
    }
  },
  gate_enrolments: (fault) => assertScanReadContract("gate_enrolments", fault),
  gate_run_start: (fault) => assertScanReadContract("gate_run_start", fault),
  gate_run_requests: (fault) => assertScanReadContract("gate_run_requests", fault),
  cadence_store_read: async (fault) => {
    const estate = makeOfflineEstate();
    const res = await runCadence({
      clock: estate.clock,
      items: ["tick"],
      tick: () => Promise.resolve("ok"),
      run: () => Promise.resolve({ outcome: "not_due" }),
      store: {
        read: () => Promise.reject(fault.makeError()),
        write: () => Promise.resolve(undefined),
      },
    });
    expect(res.store.read).toBe("failed");
    expect(res.ticks).toHaveLength(1);
  },
  authority_fold: (fault) => assertScanReadContract("authority_fold", fault),
  scope_discovery: (fault) => assertScanReadContract("scope_discovery", fault),
  lane_checks: async (fault) => {
    await assertScanReadContract("lane_checks", fault);
    const hits = await readLaneCustomHits(
      {
        prefix: "wardensec/test",
        listKeys: () => Promise.reject(fault.makeError()),
        getBytes: () => Promise.resolve(null),
      },
      0,
      3_600_000,
    );
    expect(hits.unread).toBe(true);
    const ages = await queueAges({ getMetricData: () => Promise.reject(fault.makeError()) }, 3_600_000);
    expect(ages).toEqual({ lane: null, priority: null });
  },
  defend_checks: async (fault) => {
    await assertScanReadContract("defend_checks", fault);
    const logging = await agentsLoggingOf(
      { getModelInvocationLoggingConfiguration: () => Promise.reject(fault.makeError()) },
      () => Promise.resolve(undefined),
    );
    expect(logging).toBe("unknown");
  },
  board_continuity: async (fault) => {
    await assertScanReadContract("board_continuity", fault);
    const full = await fullAnnounced(
      { getPost: () => Promise.reject(fault.makeError()), getFindings: () => Promise.resolve(null) },
      RUN_B,
      INSTANCE,
    );
    expect(full).toBeNull();
    const log = await logAnnounced(
      {
        listRunsSince: () => Promise.reject(fault.makeError()),
        getPost: () => Promise.resolve(null),
        getFindings: () => Promise.resolve(null),
      },
      INSTANCE,
      0,
    );
    expect(log.truncated).toBe(true);
    const lookup = await lastLookupRead(
      {
        listRunsSince: () => Promise.reject(fault.makeError()),
        getRunStart: () => Promise.resolve(null),
        getManifest: () => Promise.resolve(null),
      },
      manifestFor(RUN_B, { profile: "log" }),
    );
    expect(lookup).toBeNull();
  },
  cases_and_render_state: async (fault) => {
    await assertScanReadContract("cases_and_render_state", fault);
    const held = await hasHeldCasePublication(
      {
        scope: INSTANCE,
        getBytes: () => Promise.reject(fault.makeError()),
        getObjectsList: () => Promise.resolve(null),
        putCasesCurrent: () => Promise.resolve(undefined),
      },
      {
        status: "OK",
        head: ledgerFor(RUN_B, GENESIS_CHAIN_HASH),
        cwl: ledgerFor(RUN_B, GENESIS_CHAIN_HASH),
        s3: ledgerFor(RUN_B, GENESIS_CHAIN_HASH),
        prev_chain_hash: GENESIS_CHAIN_HASH,
        repaired: false,
        issues: [],
      },
      silentLog,
    );
    expect(held).toBe(false);
    await expect(
      readBaselineShown(
        {
          scope: INSTANCE,
          getDashboardRunInput: () => Promise.reject(fault.makeError()),
          getJson: () => Promise.resolve(null),
        },
        RUN_B,
      ),
    ).rejects.toThrow();
  },
  agents_reads: (fault) => assertScanReadContract("agents_reads", fault),
  vulns_state: async (fault) => {
    await assertScanReadContract("vulns_state", fault);
    const hits = await readTickVulnHits(
      {
        prefix: "wardensec/test",
        listKeys: () => Promise.reject(fault.makeError()),
        getBytes: () => Promise.resolve(null),
      },
      0,
      3_600_000,
    );
    expect(hits.unread).toBe(true);
  },
  tick_runtime: (fault) => assertScanReadContract("tick_runtime", fault),
};

it("keeps the scope usable with an explicit hub gap when the optional daily listing is denied", async () => {
  const h = await buildStepHarness("collect_aws", []);
  try {
    h.ctx.run.config.config.console.enabled = true;
    const denied = Object.assign(new Error("refused"), { name: "AccessDenied" });
    vi.spyOn(StateStore.prototype, "listRunRequestRecords").mockRejectedValue(denied);
    await h.built.baseline(h.ctx, h.a);
    const receipt = h.a.receipts.find((r) => r.read_observations?.[0]?.subject === "run_request_records");
    expect(receipt).toMatchObject({
      account: HUB,
      status: "FAILED",
      reason: "AccessDenied",
      read_observations: [{ status: "unread", denial: { permission: "s3:ListBucket" } }],
    });
    expect(compositionOf(h.a).state).toBe("PARTIAL");
  } finally {
    h.cleanup();
  }
});

describe("registry-driven scan-read failure matrix", () => {
  it("covers every entry in SCAN_READ_REGISTRY with no omissions or hand-only paths", () => {
    expect(Object.keys(MATRIX_RUNNERS).sort()).toEqual([...SCAN_READ_IDS].sort());
  });

  const matrixCells = Object.values(SCAN_READ_REGISTRY).flatMap((entry) =>
    FAULT_MODES.map((fault) => ({ entry, fault })),
  );

  it.each(matrixCells)(
    "$entry.id ($entry.class) / $fault.mode",
    async ({ entry, fault }) => {
      await MATRIX_RUNNERS[entry.id](fault);
    },
    60_000,
  );
});

describe("stored manifest and receipt byte compatibility", () => {
  it("reads prior-release manifest bytes cleanly and keeps gap-carrying writes readable by strict prior readers", async () => {
    const estate = makeOfflineEstate();
    const store = new StateStore({ s3: estate.bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });

    const priorManifest = manifestFor(RUN_A);
    const priorBytes = Buffer.from(JSON.stringify(priorManifest), "utf8");
    estate.bucket.objects.set(stateKeys.manifest(store.scope, RUN_A), priorBytes);
    expect(SnapshotManifest.safeParse(JSON.parse(priorBytes.toString("utf8"))).success).toBe(true);
    const readPrior = await store.getManifest(RUN_A);
    expect(readPrior?.run_id).toBe(RUN_A);
    expect(readPrior?.observations_unread).toBeUndefined();

    const failed = failedReadReceipt(
      "selfcheck",
      { account: HUB, region: HOME_REGION },
      "s3:GetObject",
      Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
      { subject: "baseline_snapshot", role: HUB_ROLE_ARN, permission: "s3:GetObject" },
    );
    const absent = absentReadReceipt({ account: HUB, region: HOME_REGION }, "tick_overlay");
    const gapManifest = manifestFor(RUN_B, {
      state: "PARTIAL",
      coverage: {
        ...priorManifest.coverage,
        receipts: [...priorManifest.coverage.receipts, failed, absent],
      },
    });
    await store.putManifest(gapManifest);

    const rawManifestBytes = estate.bucket.objects.get(stateKeys.manifest(store.scope, RUN_B));
    const rawSidecarBytes = estate.bucket.objects.get(stateKeys.readObservations(store.scope, RUN_B));
    expect(rawManifestBytes).toBeDefined();
    expect(rawSidecarBytes).toBeDefined();
    if (rawManifestBytes === undefined) throw new Error("missing stored manifest bytes");

    const rawParsed = JSON.parse(Buffer.from(rawManifestBytes).toString("utf8")) as {
      coverage: { receipts: Record<string, unknown>[] };
    };
    for (const receipt of rawParsed.coverage.receipts) {
      expect("read_observations" in receipt).toBe(false);
    }
    expect(SnapshotManifest.safeParse(rawParsed).success).toBe(true);

    const rehydrated = await store.getManifest(RUN_B);
    expect(rehydrated?.observations_unread).toBeUndefined();
    expect(
      rehydrated?.coverage.receipts.some((r) =>
        r.read_observations?.some(
          (o) =>
            o.subject === "baseline_snapshot" &&
            o.status === "unread" &&
            o.denial?.permission === "s3:GetObject" &&
            o.denial?.role === HUB_ROLE_ARN,
        ),
      ),
    ).toBe(true);

    estate.bucket.objects.set(stateKeys.readObservations(store.scope, RUN_B), Buffer.from("{bad json", "utf8"));
    const withBrokenSidecar = await store.getManifest(RUN_B);
    expect(withBrokenSidecar?.observations_unread).toBeDefined();
    expect(
      withBrokenSidecar?.coverage.receipts.some(
        (r) =>
          r.status !== "OK" &&
          r.read_observations?.some((o) => o.subject === "receipt_observations" && o.status === "unread"),
      ),
    ).toBe(true);
  });
});
