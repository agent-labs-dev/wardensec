#!/usr/bin/env node

// First import: the kernel captures its crypto and buffer references before any third-party module evaluates
// (tools/entry-order.test.ts); then src/obs/boot.ts refuses debug variables and guards stdout and stderr.
import "../authority/kernel/intrinsics.js";
import "../obs/boot.js";
import { randomUUID } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { runtimeAwsCaller, sdkCredentials } from "../install/aws-call.js";
import { callerWindowPort } from "../install/deploy-window-caller.js";
import { readServedApis } from "../install/kube/prerequisites.js";
import { judgeWorkloads, kubeWorkloads } from "../install/kube/workloads.js";
import { signedClientOf } from "../install/retained.js";
import { closeCredentialDigest } from "../install/window-close-authority.js";
import { callerWindowJournal, sharedAdministratorWindow } from "../install/window-journal-caller.js";
import { systemDnsEnv } from "../launch/dns.js";
import { ownOutput, ownStderr, ownStdout } from "../obs/stdio-guard.js";
import { statusBuildLabel } from "../release/build-kind.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import {
  approvedBootstrapReads,
  bootstrapAws,
  bootstrapPortOf,
  ledgerAliasExists,
  releaseDirPortOf,
  setupSerialWindow,
  sharedDetails,
} from "./a02.js";
import { readClosingAdmission } from "./admission.js";
import { releasesPage } from "./adoption.js";
import { probeExists } from "./context.js";
import {
  APPROVED_SETUP_EXPIRY_ENV,
  APPROVED_SETUP_SESSION,
  approvedSetupCredentials,
  BOOTSTRAP_MFA_ENV,
  credentialsFor,
  launcherExpiry,
  SESSION_EXPIRES_ENV,
  setupCredentialScope,
} from "./credentials.js";
import { MAX_CONFIRM_PASTE } from "./defend.js";
import { DEPLOYMENT_REVIEW_READ_ACTIONS } from "./deployment-review.js";
import { releaseSetupCommand, reportCrash } from "./dispatch.js";
import { administratorDoorOf } from "./doors.js";
import { exitWhenWritten } from "./exit.js";
import {
  headGateClient,
  headReadbackPort,
  headUpgradePort,
  lambdaGateInvoke,
  setupCredentialSource,
} from "./gate-client.js";
import { GO_RUN_ENV } from "./go-output.js";
import { interruptLines, newProgress } from "./interactive.js";
import { administratorKubeDeleter, installerKubeClient } from "./kube-apply.js";
import { readLauncherTrust, type TrustIo } from "./launcher-trust.js";
import { MEMBER_REVIEW_READ_ACTIONS } from "./member-deployment.js";
import { MODE } from "./mode.setup.js";
import { submitFoundingRecord } from "./pairing-aws.js";
import { recoverInstallerWindow } from "./recover-window.js";
import { sessionHandoff } from "./session-handoff.js";
import { SHARED_READS } from "./shared-observations.js";
import { bootstrapWindowClosure } from "./window-closure.js";

// The SETUP entry point (A00): the real terminal and signal, one adapter each over a tested function.

if (MODE !== "setup") throw new Error("the setup entry point was built with the wrong mode constant");

// Where the walk is, so Ctrl-C says something true: after a change set executes, AWS keeps going, and a message
// claiming otherwise would be the one lie this product cannot afford.
const progress = newProgress();
const interrupted = async (): Promise<void> => {
  if (progress.cancelHeld?.()) {
    ownStdout("\nStopping at the next safe point. Setup will verify the deploy window close before exiting.\n");
    return;
  }
  const timer = setTimeout(() => {
    ownStdout(
      `\nStopped watching setup. The stack status could not be read.\n${progress.resume ? `Next:\n  ${progress.resume}\n` : ""}`,
    );
    process.exit(130);
  }, 3000);
  ownStdout(`${(await interruptLines(progress)).join("\n")}\n`);
  clearTimeout(timer);
  // The shell's code for "ended by SIGINT".
  process.exit(130);
};
process.once("SIGINT", interrupted);

// The launcher's release directory, verified once from the built-in root, for A02 and A03.
let loaded: ReturnType<typeof releaseDirPortOf> | undefined;
const releaseDir = (): ReturnType<typeof releaseDirPortOf> => {
  loaded ??= releaseDirPortOf({
    builtInRoot: builtInRootBytes(),
    // Named once, where an operator sees it: which root and why.
    refused: (why) => ownStderr(`The release directory was refused: ${why}.\n`),
    dir: {
      read: (path) => {
        try {
          return readFileSync(path);
        } catch {
          return null;
        }
      },
      list: (dir) => {
        try {
          return readdirSync(dir);
        } catch {
          return [];
        }
      },
    },
  });
  return loaded;
};

// src/setup/gate-client.ts: one invoke per region, signed per call.
const { credentials, withInstaller } = setupCredentialScope(setupCredentialSource());
const gateInvoke = (region: string) => lambdaGateInvoke({ region, credentials });
function approvedSetupSession() {
  try {
    return approvedSetupCredentials(readFileSync(APPROVED_SETUP_SESSION, "utf8"));
  } catch {
    return null;
  }
}
// Where keepers sign release.adopt (src/setup/adoption.ts holds the words setup's plan uses too).
const consoleLink = (release: { version: string }): string => releasesPage(release.version);

// The launcher's read-only trust/ and the root it pinned on the run line.
const trustIo: TrustIo = {
  read: (path) => {
    try {
      return new Uint8Array(readFileSync(path));
    } catch {
      return null;
    }
  },
  list: (dir) => {
    try {
      return readdirSync(dir);
    } catch {
      return [];
    }
  },
};

const serialExecution = randomUUID();
const argv = process.argv.slice(2);
const buildLabel = statusBuildLabel(argv);
if (buildLabel) ownStderr(buildLabel);
// Errors thrown outside setupDispatch (src/setup/crash.ts).
const crashDeps = { env: process.env, stderr: ownStderr, progress };
process.on("uncaughtException", (e) => process.exit(reportCrash(e, argv, crashDeps)));
process.on("unhandledRejection", (e) => process.exit(reportCrash(e, argv, crashDeps)));

async function hiddenReply(question: string): Promise<string> {
  const hidden = createInterface({ input: process.stdin, terminal: process.stdin.isTTY === true });
  hidden.on("SIGINT", interrupted);
  try {
    ownStdout(question);
    return await hidden.question("");
  } finally {
    hidden.close();
    ownStdout("\n");
  }
}

const launcherTrust = readLauncherTrust(process.env, trustIo, builtInRootBytes());
function handoffStatus(): number | Promise<number> {
  if (launcherTrust.kind !== "verified") return 1;
  return sessionHandoff(argv.slice(2), {
    dir: "/journal",
    exchange: "/tmp/warden-handoff",
    credentials: "/session/credentials",
    region: process.env.AWS_REGION ?? "",
    run: process.env[GO_RUN_ENV] ?? "",
    expiry: process.env[SESSION_EXPIRES_ENV] ?? "",
    proof: process.env[BOOTSTRAP_MFA_ENV] ?? "",
    now: Date.now,
    error: ownStderr,
    askCode: hiddenReply,
  });
}
const code =
  argv[0] === "setup" && argv[1] === "session-handoff"
    ? await handoffStatus()
    : await releaseSetupCommand(argv, {
        env: process.env,
        launcherTrust,
        withInstaller,
        // The hand-off's roots: the same mounted trust.
        trustFiles: trustIo,
        // Setup's own words bypass the stdout guard (boot.ts).
        stdout: ownStdout,
        stderr: ownStderr,
        exists: probeExists(existsSync),
        // setup answers asks the parent of a DNS-elsewhere zone on port 53 through the machine's own resolvers.
        delegationDns: systemDnsEnv(),
        isTTY: process.stdin.isTTY === true,
        stdoutIsTTY: process.stdout.isTTY === true,
        stdoutColumns: () => process.stdout.columns || 100,
        stdoutRows: () => process.stdout.rows || 24,
        progress,
        // A02's own door, and the launcher's release directory verified from the built-in root.
        bootstrap: (ctx) => {
          const port = bootstrapPortOf({ ...ctx, releaseDir: releaseDir() });
          if (!port) return null;
          const snapshot = ctx.credentials;
          const signed = signedClientOf({
            credentials: snapshot ? () => Promise.resolve(sdkCredentials(snapshot)) : credentials,
          });
          return { ...port, ledgerAliasExists: (alias) => ledgerAliasExists(signed, ctx.region, alias) };
        },
        bootstrapSource: ({ region, account, partition }) => {
          const snapshot = approvedSetupSession();
          if (snapshot === null) return null;
          const bootstrap = bootstrapAws({ region, credentials: snapshot });
          const approvedExpiry = launcherExpiry({ [SESSION_EXPIRES_ENV]: process.env[APPROVED_SETUP_EXPIRY_ENV] });
          const expiresAt = approvedExpiry?.from === "session" ? approvedExpiry.at.getTime() : undefined;
          const raw = callerWindowPort({ aws: bootstrap, account, partition });
          return {
            sharedDetails: sharedDetails({ region, credentials: () => snapshot }),
            sharedReads: runtimeAwsCaller({ region, credentials: snapshot, allow: SHARED_READS }),
            issuedAt: Math.trunc(statSync(APPROVED_SETUP_SESSION).mtimeMs),
            ...(expiresAt === undefined
              ? {}
              : {
                  expiresAt,
                  serialExecution,
                  serialWindow: (install, approval) =>
                    setupSerialWindow(bootstrap, { account, partition, region, install }, raw, {
                      ...approval,
                      execution: serialExecution,
                    }),
                }),
            ...(snapshot.sessionToken
              ? { credentialDigest: closeCredentialDigest(snapshot.accessKeyId, snapshot.sessionToken) }
              : {}),
            deploymentReads: (at) => approvedBootstrapReads(at, snapshot),
            recoverShells: (at) => bootstrapAws({ region: at, credentials: snapshot }),
            closure: (directory) => bootstrapWindowClosure({ aws: bootstrap, directory, account, partition }),
            aws: runtimeAwsCaller({
              region,
              credentials: snapshot,
              allow: [
                ["s3", "HeadObject"],
                ["cloudformation", "GetTemplateSummary"],
                ["sts", "GetCallerIdentity"],
                ["sts", "AssumeRole"],
              ],
            }),
            recoverReservation: async (install, session, receipt) => {
              const journal = callerWindowJournal(bootstrap, account, install, region);
              if ((await journal.read())?.state.pending)
                await recoverInstallerWindow(raw, journal, session, receipt, undefined, (lines) => receipt([...lines]));
            },
            serialReadback: callerWindowPort({ aws: bootstrap, account, partition, roleGeneration: "2" }),
            window: sharedAdministratorWindow(raw, bootstrap, account, partition, region),
          };
        },
        approvedSetupSession,
        signingCustody: ({ session, ...scope }) => {
          const snapshot = session ?? approvedSetupSession();
          if (snapshot === null) return null;
          const aws = runtimeAwsCaller({
            region: scope.region,
            credentials: snapshot,
            allow: [
              ["ec2", "DescribeRegions"],
              ...DEPLOYMENT_REVIEW_READ_ACTIONS,
              ...MEMBER_REVIEW_READ_ACTIONS,
              ["s3", "DeleteObject"],
              ["s3", "GetObject"],
              ["s3", "HeadObject"],
              ["s3", "ListObjectVersions"],
              ["s3", "PutObject"],
              ["signer", "StartSigningJob"],
              ["signer", "DescribeSigningJob"],
            ],
          });
          return {
            ...scope,
            aws,
            applierUpdate: () =>
              bootstrapPortOf({ ...scope, partition: "aws", credentials: snapshot, releaseDir: releaseDir() }),
          };
        },
        releaseDir,
        // Wiring audit 2, B3: one Lambda Invoke on wardensec-gate:live with the operator's session.
        gate: ({ region }) => headGateClient(gateInvoke(region)),
        submitFirstSignature: (region) => submitFoundingRecord(region, credentials),
        gateInvoke: ({ region, credentials: snapshot }) =>
          snapshot === undefined
            ? gateInvoke(region)
            : lambdaGateInvoke({ region, credentials: () => Promise.resolve(snapshot) }),
        // A00 and R9, with the installer's own EKS token.
        eksAccessRemoval: (c) =>
          administratorKubeDeleter({ clusterArn: c.arn, endpoint: c.endpoint, caBase64: c.caBase64, credentials }),
        eksAccessAdmin: (c) =>
          installerKubeClient({ clusterArn: c.arn, endpoint: c.endpoint, caBase64: c.caBase64, credentials }),
        eksAccessReader: (c, session) => {
          const client = installerKubeClient({
            clusterArn: c.arn,
            endpoint: c.endpoint,
            caBase64: c.caBase64,
            credentials: session === undefined ? credentials : async () => session,
          });
          return (ref) => client.get(ref);
        },
        embeddedDns: (c) =>
          installerKubeClient({
            clusterArn: c.arn,
            endpoint: c.endpoint,
            caBase64: c.caBase64,
            credentials,
          }).embeddedDnsObjects(),
        nodeLeaseRenewal: (c, node) =>
          installerKubeClient({
            clusterArn: c.arn,
            endpoint: c.endpoint,
            caBase64: c.caBase64,
            credentials,
          }).nodeLeaseRenewal(node),
        installPods: (c) =>
          installerKubeClient({
            clusterArn: c.arn,
            endpoint: c.endpoint,
            caBase64: c.caBase64,
            credentials,
          }).installPods(),
        nodeScheduling: (c) =>
          installerKubeClient({
            clusterArn: c.arn,
            endpoint: c.endpoint,
            caBase64: c.caBase64,
            credentials,
          }).nodeScheduling(),
        clusterApis: () => async (c) =>
          readServedApis(
            installerKubeClient({ clusterArn: c.arn, endpoint: c.endpoint, caBase64: c.caBase64, credentials }),
          ),
        controllerAccountReader: (c, session) => {
          const snapshot = credentialsFor(session);
          const client = installerKubeClient({
            clusterArn: c.arn,
            endpoint: c.endpoint,
            caBase64: c.caBase64,
            credentials: snapshot === undefined ? credentials : async () => snapshot,
          });
          return (ref) => client.get(ref);
        },
        controllerPods: (c, session) => {
          const snapshot = credentialsFor(session);
          return installerKubeClient({
            clusterArn: c.arn,
            endpoint: c.endpoint,
            caBase64: c.caBase64,
            credentials: snapshot === undefined ? credentials : async () => snapshot,
          }).controllerPodBindings();
        },
        // R13, with the same token.
        workloads: () => async (c) =>
          judgeWorkloads(
            kubeWorkloads(
              installerKubeClient({ clusterArn: c.arn, endpoint: c.endpoint, caBase64: c.caBase64, credentials }),
            ),
          ),
        // After genesis, for A18's new generation and A06c's recovery alone.
        administratorDoor: ({ region, account, partition }) => administratorDoorOf({ region, account, partition }),
        upgradeGate: ({ region }) => {
          const dir = releaseDir();
          if (dir === null) return null;
          const t = dir.release.verified.text;
          return {
            port: headUpgradePort(gateInvoke(region)),
            target: {
              release_sha256: dir.release.verified.release_sha256,
              version: t.release,
              seq: t.seq,
              rollback_floor: t.rollback_floor,
            },
            consoleLink,
          };
        },
        refreshGate: ({ region, account }) => ({
          port: {
            ...headUpgradePort(gateInvoke(region)),
            admissionReadback: () =>
              readClosingAdmission(runtimeAwsCaller({ region, allow: [["cloudformation", "DescribeStacks"]] }), {
                region,
                account,
              }),
          },
          readback: headReadbackPort(gateInvoke(region)),
          consoleLink,
        }),
        async readAlertLinks() {
          // Keep subscription tokens out of the shell history, terminal echo and logs.
          const input = createInterface({ input: process.stdin, terminal: process.stdin.isTTY === true });
          input.on("SIGINT", interrupted);
          let paste = "";
          try {
            for await (const line of input) {
              // A paste at a terminal ends at a blank line; a pipe or a --url-file is read to its end.
              if (line.trim() === "") {
                if (process.stdin.isTTY === true) break;
                continue;
              }
              if (paste.length + line.length + 1 > MAX_CONFIRM_PASTE) throw new Error("alert links over 64 KiB");
              paste += `${line}\n`;
            }
            return paste;
          } finally {
            input.close();
          }
        },
        prompt: () => {
          let rl: ReturnType<typeof createInterface> | undefined;
          return {
            ask(question, hideReply, signal) {
              if (hideReply !== true) {
                if (rl === undefined) {
                  rl = createInterface({ input: process.stdin, output: ownOutput(process.stdout) });
                  rl.on("SIGINT", interrupted);
                }
                return rl.question(question, signal === undefined ? {} : { signal });
              }
              rl?.close();
              rl = undefined;
              return hiddenReply(question);
            },
            close: () => rl?.close(),
          };
        },
      });
await exitWhenWritten(code, { streams: [process.stdout, process.stderr], exit: (c) => process.exit(c) });
