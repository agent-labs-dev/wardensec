import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import type { AwsCaller } from "../install/aws-call.js";
import { AwsCallError, failedWith, type SdkLoader } from "../install/aws-call.js";
import {
  type BundlePaths,
  type BundleRemedy,
  bundleFileAt,
  bundleFiles,
  CAPABILITIES_FILE,
} from "../install/bundle.js";
import { runChecklist } from "../install/checks/index.js";
import type { CheckResult, InstallContext, ReadOnlyAws, RowId } from "../install/checks/types.js";
import { readOnlyAws } from "../install/checks/types.js";
import type { ResponderSettings, RowDeps } from "../install/context.js";
import { CONSOLE_CHECKS_SIGNING, edgeStackFacts, readStack, responderSettings } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import { publicDns } from "../install/dns.js";
import type { ControllersRead } from "../install/kube/controllers.js";
import type { ClusterApiReader } from "../install/kube/prerequisites.js";
import { edgeProbe } from "../install/probe.js";
import { PSL_FILE, pslCandidates } from "../model/psl.js";
import { BOOTSTRAP_ROW, EDGE_PROTECTION_ROW, GATE_HUB_ROW, PREFLIGHT_ROW, SETUP_ROW, STOCK_ROW } from "./act.js";
import { ACT } from "./act-record.js";
import { proxiedHttpsGet, rowsPublicDns } from "./doh.js";
import { MAX_DNS_WAIT_MS, verifyConsoleAlias } from "./edge-alias.js";
import { globalWatcherZones } from "./global-watcher-zones.js";
import { unreadRelease } from "./release.js";
import type { ActResult, ActRunner } from "./verify.js";

// The verification half. **An act's verification is the checklist row's own run, one implementation and two front
// ends** — so `warden setup` and the hosted /install page cannot disagree about whether something is true. THE
// THING THIS FILE MUST NEVER DO IS GUESS.

// The two deadlines this front end gives the rows, and they are NOT the responder's.
export const SETUP_ROW_BUDGET_MS = 30_000;
const PROBE_SETTLE_MS = 120_000;
export const SETUP_AWS_TIMEOUT_MS = 15_000;

// Where the image keeps the two files the rows read beside themselves: the Dockerfile's setup-build stage puts
// capabilities.json and public-suffix-list.dat next to this module at /opt/wardensec/setup, and the Node permission
// flags admit no other path.
export function setupBundleDir(): string {
  return dirname(fileURLToPath(import.meta.url));
}

// And where they are the rest of the time, which is somewhere else entirely.
export function setupBundlePaths(opts: { dir: string; capabilitiesFile?: string }): BundlePaths {
  return {
    // The file the operator named is the file that is read, and no other: deriving a directory from it and joining the
    // standard name back on would read /tmp/capabilities.json for a --capabilities /tmp/release-caps.json, which is the
    // same trap src/setup/dispatch.ts already refuses for the hash.
    capabilities: [opts.capabilitiesFile ?? join(opts.dir, CAPABILITIES_FILE)],
    // The image's copy first, then the two places src/model/psl.ts looks when nothing names one: dist/data beside the
    // compiled model, and data/ at the repository root.
    psl: [join(opts.dir, PSL_FILE), ...pslCandidates({ env: {} })],
  };
}

// What the CLI says about a file that would not load.
export const SETUP_BUNDLE_REMEDY: BundleRemedy = {
  capabilities: `Build this release and name its manifest: npm run -s up, then re-run with --capabilities out/release/${CAPABILITIES_FILE}. The image carries a copy beside the setup entry point; a checkout does not.`,
  psl: `The pinned list ships as data/${PSL_FILE} in the repository and beside the setup entry point in the image. Run this from a checkout that carries it, or from the image.`,
};

export interface SetupRowDeps {
  aliasAws?: AwsCaller;
  auditRegionOptOut?: string | undefined;
  waitForAlias?: boolean;
  beforeDnsPoll?: (ms: number) => Promise<void>;
  region: string;
  now: () => Date;
  loader?: SdkLoader;
  // R0's whole read (src/setup/release.ts readReleaseRow). Absent in the callers that only ever verify a stack act — the
  // runner then says R0 was not read rather than answering for it, because silence is never health.
  release?: { unread: string } | { read: () => Promise<ActResult> };
  // What P0 reads: A00's preflight (src/setup/preflight.ts), run once per command. Absent, P0 says it was not read.
  preflight?: () => Promise<ActResult>;
  // R9's read of the cluster's API discovery, with the installer's own EKS token. Absent, R9 says it did not
  // read it.
  clusterApis?: ClusterApiReader;
  // R13's read of the install's pods, with the installer's own EKS token. Absent, R13 says it did not read them.
  workloads?: RowDeps["workloads"];
  chartRelease?: RowDeps["chartRelease"];
  // Where Warden runs and, on Fargate, setup's read of ECS (R9, R11 and R13 read ECS instead of Kubernetes).
  hosting?: RowDeps["hosting"];
  putBack?: RowDeps["putBack"];
  ecs?: RowDeps["ecs"];
  // R11's read of the live images policy through the install service. Absent, R11 never reads A11 done.
  imagesPolicy?: RowDeps["imagesPolicy"];
  genesis?: RowDeps["genesis"];
  // R11's read of the gate's cluster record, through setup's own door. Absent, R11 says it did not read it.
  controllers?: () => Promise<ControllersRead>;
  // What R0b reads: A02's two bootstrap stacks (src/setup/a02.ts readBootstrapRow). Absent, R0b says it was not read.
  bootstrap?: () => Promise<ActResult>;
  // R0d: the gate and base stacks against the hub's and the cluster's outputs, read with setup's own door.
  gateHub?: () => Promise<ActResult>;
  // What R0c reads: A03's stock manifest in the base's release bucket (src/setup/a03.ts readStockRow).
  stock?: () => Promise<ActResult>;
  // The capability manifest `--capabilities` named, when the operator named one. Without it R3 looks only beside the
  // entry point, which from a checkout is a directory that has never held the file.
  capabilitiesFile?: string;
  // Injected whole in tests. In production these are the responder's own implementations, unchanged.
  aws?: ReadOnlyAws;
  bundleDir?: string;
  budgetMs?: number;
}

export type ContextState =
  | { ready: true; settings: ResponderSettings; ctx: InstallContext }
  // firstRun: no edge stack yet; otherwise a read that failed.
  | { ready: false; reason: string; firstRun: boolean };

const MISSING_VARIABLE: Readonly<Record<string, string>> = {
  WARDEN_ALB_ARN: "its AlbArn output",
  WARDEN_USER_POOL_ID: "its UserPoolId output",
  WARDEN_CLIENT_ID: "its UserPoolClientId output",
  WARDEN_COGNITO_DOMAIN: "its CognitoDomain output",
  WARDEN_CONSOLE_HOSTNAME: "its ConsoleHostname parameter",
  WARDEN_SIGNING_HOSTNAME: "its SigningHostname parameter",
  WARDEN_FOUNDER_EMAIL: "its FirstOperatorEmail parameter",
  WARDEN_CLUSTER_NAME: "its ClusterName parameter",
  WARDEN_EDGE_STACK_NAME: "its own name",
  WARDEN_PASSKEY_SIGN_IN: "its PasskeySignIn parameter",
  WARDEN_PSL_PATH: "the public suffix list this image should carry beside the setup entry point",
};

// The edge stack's parameters and outputs, in the shape responderSettings already validates. One validator, so a value
// that would be refused inside the front door is refused here too, and the sentence names the output or the parameter
// rather than an environment variable the operator has never seen.
export function settingsFromEdge(
  stack: { name: string; parameters: Readonly<Record<string, string>>; outputs: Readonly<Record<string, string>> },
  pslPath: string,
): { ok: true; settings: ResponderSettings } | { ok: false; missing: readonly string[] } {
  const p = stack.parameters;
  const o = stack.outputs;
  const parsed = responderSettings({
    WARDEN_EDGE_STACK_NAME: stack.name,
    WARDEN_ALB_ARN: o.AlbArn,
    WARDEN_USER_POOL_ID: o.UserPoolId,
    WARDEN_CLIENT_ID: o.UserPoolClientId,
    WARDEN_COGNITO_DOMAIN: o.CognitoDomain,
    WARDEN_CONSOLE_HOSTNAME: p.ConsoleHostname,
    WARDEN_SIGNING_HOSTNAME: p.SigningHostname,
    WARDEN_FOUNDER_EMAIL: p.FirstOperatorEmail ?? "",
    WARDEN_CLUSTER_NAME: p.ClusterName,
    WARDEN_PASSKEY_SIGN_IN: p.PasskeySignIn,
    WARDEN_PSL_PATH: pslPath,
  });
  if (parsed.ok) return { ok: true, settings: parsed.settings };
  return { ok: false, missing: parsed.invalid.map((name) => MISSING_VARIABLE[name] ?? name) };
}

// What every row says when there is nothing to read it through. `waiting`, never `problem` and never `done`: the estate
// has not answered, and an act whose row has not answered is not done.
export function unreadRow(id: RowId, reason: string, now: Date): CheckResult {
  return {
    id,
    status: "waiting",
    summary: reason,
    evidence: [],
    observedAt: now.toISOString(),
    retryAfterSec: 300,
  };
}

export interface RowsUnavailable {
  reason: string;
  firstRun: boolean;
}

export interface SetupRows {
  run: ActRunner;
  // What the walk prints once, above the act list, when nothing could be read. Null when the checklist ran.
  unavailable(): Promise<RowsUnavailable | null>;
}

export function setupRowRunner(deps: SetupRowDeps): SetupRows {
  const aws =
    deps.aws ??
    readOnlyAws({
      region: deps.region,
      timeoutMs: SETUP_AWS_TIMEOUT_MS,
      ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    });
  const bundleDir = deps.bundleDir ?? setupBundleDir();
  const paths = setupBundlePaths({
    dir: bundleDir,
    ...(deps.capabilitiesFile === undefined ? {} : { capabilitiesFile: deps.capabilitiesFile }),
  });
  // The path responderSettings is told about is the one that will actually be read, not the first place this looked: a
  // settings field naming a file the rows will not open is a fact about nothing.
  const pslPath = bundleFileAt(paths.psl) ?? join(bundleDir, PSL_FILE);
  const edgeName = STACK_NAMES.edge;
  let pending: Promise<{ state: ContextState; results: ReadonlyMap<RowId, CheckResult> }> | undefined;

  const build = async (): Promise<{ state: ContextState; results: ReadonlyMap<RowId, CheckResult> }> => {
    const now = deps.now();
    let state: ContextState;
    try {
      const stack = await readStack(aws, edgeName);
      if (stack === null) {
        state = {
          ready: false,
          reason: `there is no stack named ${edgeName} in ${deps.region} yet. Every row of the install checklist is read through the console endpoint's own settings — which user pool, which client, which hostnames — so until step ${ACT.frontDoor} has run there is nothing to read them through. This is the ordinary state of a first install and not a problem.`,
          firstRun: true,
        };
      } else {
        const settings = settingsFromEdge(stack, pslPath);
        state = settings.ok
          ? {
              ready: true,
              settings: settings.settings,
              ctx: {
                aws,
                dns: rowsPublicDns(publicDns()),
                probe: edgeProbe({
                  hosts: [settings.settings.consoleHostname, settings.settings.signingHostname],
                  get: proxiedHttpsGet(),
                }),
                release: {
                  v: 1,
                  release: stack.parameters.Release ?? "",
                  commit: "",
                  created: "",
                  region: settings.settings.region,
                  files: {},
                  capabilities_sha256: stack.parameters.ReviewedCapabilities ?? "",
                } as InstallContext["release"],
                stack: edgeStackFacts(stack),
                now,
              },
            }
          : {
              ready: false,
              reason: `${edgeName} is ${stack.status} and does not yet report ${settings.missing.join(", ")}. The checklist reads every row through those, so nothing can be verified until the stack settles.`,
              firstRun: false,
            };
      }
    } catch (e) {
      state = {
        ready: false,
        // The code, not the class name: `AwsCallError` tells a reader nothing, and the two codes they will actually
        // meet here say two different things — `SdkUnavailable` is this build having no CloudFormation client on its
        // path, which is what a run from a repository checkout looks like, and an AWS code is the estate answering.
        reason: `Warden could not read ${edgeName}: ${e instanceof AwsCallError ? `${e.service}:${e.action} ${failedWith(e)}${e.detail === null ? "" : ` (${e.detail})`}` : e instanceof Error ? e.name : "the call failed"}. No row was run and nothing is claimed about any step.`,
        firstRun: false,
      };
    }
    const results = new Map<RowId, CheckResult>();
    if (state.ready) {
      const aliasAws = deps.aliasAws;
      const rows = await runChecklist(
        {
          settings: state.settings,
          ...(deps.waitForAlias === true
            ? {
                probeSettle: {
                  maxWaitMs: PROBE_SETTLE_MS,
                  ...(deps.beforeDnsPoll && { beforeRetry: deps.beforeDnsPoll }),
                },
              }
            : {}),
          ...(aliasAws
            ? {
                watcherZones: (zone: string) =>
                  globalWatcherZones(aliasAws, deps.region, zone, undefined, deps.auditRegionOptOut, deps.putBack),
                verifyConsoleAlias: (ctx: InstallContext) =>
                  verifyConsoleAlias(
                    aliasAws,
                    ctx,
                    ctx.stack.outputs.AlbArn ?? "",
                    deps.waitForAlias === true,
                    undefined,
                    undefined,
                    deps.beforeDnsPoll,
                    deps.putBack,
                  ),
              }
            : {}),
          bundle: bundleFiles(paths, SETUP_BUNDLE_REMEDY),
          signing: CONSOLE_CHECKS_SIGNING,
          ...(deps.clusterApis === undefined ? {} : { clusterApis: deps.clusterApis }),
          ...(deps.controllers === undefined ? {} : { controllers: deps.controllers }),
          ...(deps.workloads === undefined ? {} : { workloads: deps.workloads }),
          ...(deps.chartRelease === undefined ? {} : { chartRelease: deps.chartRelease }),
          ...(deps.hosting === undefined ? {} : { hosting: deps.hosting }),
          ...(deps.putBack === undefined ? {} : { putBack: deps.putBack }),
          ...(deps.ecs === undefined ? {} : { ecs: deps.ecs }),
          ...(deps.imagesPolicy === undefined ? {} : { imagesPolicy: deps.imagesPolicy }),
          ...(deps.genesis === undefined ? {} : { genesis: deps.genesis }),
        },
        state.ctx,
        // Setup mode never withholds the acts by the clock: the fourteen-day lock exists so the hosted page stops
        // offering a setup surface to the internet, and this surface is a terminal on the operator's own machine.
        { onlyFinish: false, openDays: 0 },
        deps.budgetMs ?? SETUP_ROW_BUDGET_MS,
        deps.waitForAlias ? MAX_DNS_WAIT_MS + PROBE_SETTLE_MS + 3 * SETUP_ROW_BUDGET_MS : undefined,
      );
      for (const row of rows) results.set(row.id, row);
    }
    return { state, results };
  };

  const once = (): Promise<{ state: ContextState; results: ReadonlyMap<RowId, CheckResult> }> => {
    pending ??= build();
    return pending;
  };

  let release: Promise<ActResult> | undefined;
  let preflight: Promise<ActResult> | undefined;
  let bootstrap: Promise<ActResult> | undefined;
  let gateHub: Promise<ActResult> | undefined;
  let stock: Promise<ActResult> | undefined;

  return {
    run: async (row) => {
      if (row === SETUP_ROW) {
        const wanted = deps.release;
        if (wanted === undefined) {
          return unreadRelease(
            `${SETUP_ROW} reads your release bucket, and this command was not given one to read. Nothing is claimed about whether the release is published.`,
            deps.now(),
          );
        }
        if ("unread" in wanted)
          return unreadRelease(`${SETUP_ROW} has no release bucket to read: ${wanted.unread}.`, deps.now());
        release ??= wanted.read();
        return release;
      }
      if (row === STOCK_ROW) {
        const read = deps.stock;
        if (read === undefined) {
          return {
            ...unreadRelease(
              `${STOCK_ROW} reads your release bucket's load manifest, and this command did not read it. Nothing is claimed.`,
              deps.now(),
            ),
            id: STOCK_ROW,
          };
        }
        stock ??= read();
        return stock;
      }
      if (row === BOOTSTRAP_ROW) {
        const read = deps.bootstrap;
        if (read === undefined) {
          return {
            ...unreadRelease(
              `${BOOTSTRAP_ROW} reads your base and gate stacks, and this command did not read them. Nothing is claimed about either.`,
              deps.now(),
            ),
            id: BOOTSTRAP_ROW,
          };
        }
        bootstrap ??= read();
        return bootstrap;
      }
      if (row === EDGE_PROTECTION_ROW) {
        const observedAt = deps.now().toISOString();
        const result = (status: ActResult["status"], summary: string): ActResult => ({
          id: EDGE_PROTECTION_ROW,
          status,
          summary,
          evidence: [],
          observedAt,
        });
        const stack = await readStack(aws, edgeName);
        if (
          !stack ||
          !["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(stack.status) ||
          stack.parameters.EdgeDeletionProtection !== "on"
        )
          return result(
            "waiting",
            "Load balancer protection is pending. Setup resumes at the protection step after the console endpoint is created.",
          );
        const { InstallId: install, EdgeGeneration: generation } = stack.parameters;
        const account = stack.id.split(":")[4];
        const arn = stack.outputs.AlbArn ?? "";
        if (
          !/^[a-z2-7]{8}$/.test(install ?? "") ||
          !/^[1-9][0-9]{0,11}$/.test(generation ?? "") ||
          !/^[0-9]{12}$/.test(account ?? "") ||
          !arn.startsWith(
            `arn:aws:elasticloadbalancing:${deps.region}:${account}:loadbalancer/app/wardensec-${install}-e${generation}/`,
          ) ||
          !/^[0-9a-f]{16}$/.test(arn.split("/").at(-1) ?? "") ||
          arn.split("/").length !== 4
        )
          return result(
            "problem",
            "The console endpoint stack did not identify the approved load balancer generation.",
          );
        const read = await aws.call(
          "elasticloadbalancing",
          "DescribeLoadBalancerAttributes",
          { LoadBalancerArn: arn },
          z.object({ Attributes: z.array(z.object({ Key: z.string(), Value: z.string() })) }),
        );
        const protection = read.Attributes.filter((a) => a.Key === "deletion_protection.enabled");
        if (protection.length !== 1 || protection[0]?.Value !== "true")
          return result(
            "waiting",
            "The load balancer has not reported deletion protection on. Resume the protection step.",
          );
        return result("done", `Deletion protection is enabled on load balancer generation ${generation}.`);
      }
      if (row === GATE_HUB_ROW) {
        const read = deps.gateHub;
        if (read === undefined) {
          return {
            ...unreadRelease(
              `${GATE_HUB_ROW} reads your gate and base stacks, and this command did not read them. Nothing is claimed about either.`,
              deps.now(),
            ),
            id: GATE_HUB_ROW,
          };
        }
        gateHub ??= read();
        return gateHub;
      }
      if (row === PREFLIGHT_ROW) {
        const read = deps.preflight;
        if (read === undefined) {
          return {
            ...unreadRelease(
              `${PREFLIGHT_ROW} is the preflight, and this command did not run it. Nothing is claimed about the account or the cluster.`,
              deps.now(),
            ),
            id: PREFLIGHT_ROW,
          };
        }
        preflight ??= read();
        return preflight;
      }
      const { state, results } = await once();
      const found = results.get(row);
      if (found !== undefined) return found;
      return unreadRow(row, state.ready ? `the checklist did not answer for ${row}` : state.reason, deps.now());
    },
    unavailable: async () => {
      const { state } = await once();
      return state.ready ? null : { reason: state.reason, firstRun: state.firstRun };
    },
  };
}
