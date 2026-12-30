import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { buildCatalogue } from "../../tools/acts/index.js";
import { requestAsks, stackAsk } from "../../tools/adoption-asks.js";
import { parseTemplate } from "../../tools/cfn.js";
import {
  ACCOUNT as INSTALLER_ACCOUNT,
  INSTALL as INSTALLER_ID,
  P,
  REGION,
  verdict,
} from "../../tools/installer-session-fixture.js";
import { packChart } from "../../tools/release/chart-pack.js";
import { applierRelease } from "../applier/release.js";
import type { HttpRequest } from "../awslite/http.js";
import type { AdoptionProof } from "../gate/adoption-proof.js";
import { loadRelease } from "../gate/release-load.js";
import { valuesForRender } from "../install/__fixtures__/value-env.js";
import { AwsCallError } from "../install/aws-call.js";
import { KubeClientError, type KubeObject, type KubeRef, refOf } from "../install/kube/client.js";
import { chartObjectKey } from "../install/kube/identity.js";
import { KubeTokenError } from "../install/kube/token.js";
import { consoleTargetPrefix } from "../model/console-target.js";
import { ExitCode } from "../model/exit.js";
import { CHAIN_ROOT1 } from "../release/__fixtures__/chain.js";
import { sampleRelease } from "../release/__fixtures__/release.js";
import { canonTemplate } from "../release/canon.js";
import { releaseCommand } from "../release/command.js";
import { stockKey } from "../release/stock.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { ISSUED, mounted, NEWER, OLDER, writeOnceAws } from "./__fixtures__/restocked.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { sha256, verifiedWith } from "./__fixtures__/verified.js";
import { ALPHA2_NO_UPGRADE, ALPHA2_RELEASE, ALPHA2_RELEASE_SHA256 } from "./alpha2.js";
import { answersPath } from "./answers.js";
import { offerProtectedIndex, protectedReleaseProof, publishDeploymentRelease } from "./bootstrap/release-proof.js";
import { CREDENTIALS_PKG } from "./credentials.js";
import {
  moveGateStack,
  moveInstallImageGate,
  publishWithCause,
  type SetupDeps,
  setupDispatch,
  type UpgradeGate,
} from "./dispatch.js";
import {
  accessReceipts,
  bindBootstrapInstallId,
  createEksAccess,
  eksAccessFile,
  eksAccessSha256,
  localEksAccessManifest,
  seedIdentities,
} from "./eks-access.js";
import * as registry from "./registry.js";
import type { ReleaseRef, UpgradePort, UpgradeStatus } from "./upgrade.js";

// `warden setup` routes `upgrade` and `rollback` to the upgrade engine, through the real dispatch, the
// real credential resolution and the real STS identity read. `status` and `doctor` stay out of the launch terminal.

const ARN = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin/you@example.com";
const ACCOUNT = "123456789012";
const h = (c: string) => c.repeat(64);

function loader() {
  return vi.fn((pkg: string) => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve({}) });
    }
    if (pkg === "@aws-sdk/client-sts") {
      class GetCallerIdentityCommand {
        constructor(readonly input: unknown) {}
      }
      class STSClient {
        send() {
          return Promise.resolve({ Arn: ARN, Account: ACCOUNT });
        }
      }
      return Promise.resolve({ STSClient, GetCallerIdentityCommand });
    }
    return Promise.reject(new Error(`setup mode asked for ${pkg}`));
  });
}

const R1: ReleaseRef = { release_sha256: h("1"), version: "v1.1.0", seq: 1, rollback_floor: 0 };
const R2: ReleaseRef = { release_sha256: h("2"), version: "v1.2.0", seq: 2, rollback_floor: 0 };

/** A gate whose estate runs R1 with R2 effectively adopted; it records what it was asked to apply. */
function gate(target: ReleaseRef, applied: string[]): UpgradeGate {
  let scanner = R1;
  const port: UpgradePort = {
    status: async () => ({
      mode: "post_genesis",
      running: [
        { component: "scanner", release: scanner },
        { component: "console", release: scanner },
        { component: "egress", release: scanner },
      ],
      adopted: R2,
      adoptions: [
        { release_sha256: R1.release_sha256, lane: "effective", earliest_effective_ms: null },
        { release_sha256: R2.release_sha256, lane: "effective", earliest_effective_ms: null },
      ],
      stacks: [],
      rollout: "settled",
    }),
    planStack: async () => ({ ok: false, refusals: [{ code: "GATE_REQUEST_INVALID", detail: "no stacks" }] }),
    planKube: async (rel) => ({
      ok: true,
      plan: {
        plan_sha256: h("a"),
        changed: rel !== scanner.release_sha256,
        executable: true,
        needs: [],
        blockers: [],
        grants: "none",
        scanner_only: false,
        card: [],
      },
    }),
    applyStack: async () => ({ ok: true }),
    applyKube: (_p, phase) => {
      applied.push(phase);
      if (phase === "union") scanner = R2;
      return Promise.resolve({ ok: true as const });
    },
    readback: async (rel) => rel === scanner.release_sha256,
  };
  return { port, target, consoleLink: (r) => `https://console.example.invalid/adopt/${r.release_sha256}` };
}

function liveAliasFixture(req: HttpRequest) {
  if (!req.host.startsWith("lambda.")) throw new Error("unexpected upgrade fixture request");
  const name = req.path.split("/")[3] ?? "";
  const answer = req.path.endsWith("/versions")
    ? {
        Versions: [{ FunctionName: name, Version: "3", CodeSha256: Buffer.from(h("a"), "hex").toString("base64") }],
      }
    : {
        AliasArn: `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:${name}:live`,
        Name: "live",
        FunctionVersion: "3",
        RevisionId: "r1",
      };
  return Promise.resolve({
    status: 200,
    headers: { "content-type": "application/json" },
    body: Buffer.from(JSON.stringify(answer)),
  });
}

function harness(over: Partial<SetupDeps> = {}, typed: string[] = []) {
  const out: string[] = [];
  const err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: "eu-central-1" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: true,
    now: () => Date.parse("2026-10-20T09:00:00.000Z"),
    loader: loader(),
    prompt: () => ({ ask: async () => typed.shift() ?? "", close: () => undefined }),
    ...over,
  };
  return { deps, text: () => out.join(""), errors: () => err.join("") };
}

describe("warden setup upgrade and rollback", () => {
  it.each(["plan", "apply"])("names the requested release on a rollback %s mismatch", async (phase) => {
    const target = gate(R2, []);
    const t = harness(
      {
        upgradeGate: () => ({
          ...target,
          port: {
            ...target.port,
            rollback: async (_sha, step) => ({ ok: true, release: step === phase ? R2 : R1, hosting: "eks" }),
            readback: async () => false,
          },
        }),
      },
      ["kubernetes"],
    );
    expect(
      await setupDispatch(["setup", "rollback", "--to", R1.version, "--target-sha", R1.release_sha256], t.deps),
    ).toBe(1);
    expect(t.text()).toContain(R1.version);
    expect(t.text()).toContain(phase === "plan" ? "preview" : "was attempted");
    expect(t.text()).toContain("Check the running version");
  });

  it("offers the same rollback target for a stale plan and explains an empty refusal", async () => {
    const target = gate(R2, []);
    for (const refusals of [[], [{ code: "GATE_PLAN_STALE" as const, detail: "expired" }]]) {
      const t = harness({
        upgradeGate: () => ({ ...target, port: { ...target.port, rollback: async () => ({ ok: false, refusals }) } }),
      });
      expect(
        await setupDispatch(
          ["setup", "rollback", "--to", R1.version, "--target-sha", R1.release_sha256, "--plan"],
          t.deps,
        ),
      ).toBe(1);
      expect(t.text()).toContain(
        refusals.length ? releaseCommand("rollback", undefined, ["--plan"], R1.version) : "gave no reason",
      );
    }
  });
  it("asks the live gate for the launcher-pinned target before allowing a newer installer to roll back", async () => {
    const target = gate(R2, []);
    const rollback = vi.fn((sha: string, phase: "plan" | "apply") => {
      expect(sha).toBe(R1.release_sha256);
      return Promise.resolve(
        phase === "plan"
          ? { ok: true as const, release: R1, hosting: "eks" as const }
          : {
              ok: false as const,
              refusals: [{ code: "ROLLBACK_BELOW_FLOOR" as const, detail: "the adoption changed" }],
            },
      );
    });
    const t = harness(
      {
        upgradeGate: () => ({ ...target, port: { ...target.port, rollback, readback: () => Promise.resolve(false) } }),
      },
      ["kubernetes"],
    );
    const args = ["setup", "rollback", "--to", R1.version, "--target-sha", R1.release_sha256];
    expect(await setupDispatch([...args, "--plan"], t.deps)).toBe(0);
    expect(rollback.mock.calls).toEqual([[R1.release_sha256, "plan"]]);
    expect(await setupDispatch(args, t.deps)).not.toBe(0);
    expect(rollback.mock.calls.at(-1)).toEqual([R1.release_sha256, "apply"]);
    expect(t.text()).toContain("ROLLBACK_BELOW_FLOOR");
  });

  it.each([true, false])("uses ECS rollback wording when already restored: %s", async (alreadyRestored) => {
    const target = gate(R2, []);
    let restored = alreadyRestored;
    const rollback = vi.fn((_sha: string, phase: "plan" | "apply") => {
      if (phase === "apply") restored = true;
      return Promise.resolve({ ok: true as const, release: R1, hosting: "ecs" as const });
    });
    const ask = vi.fn(async () => "rollback");
    const t = harness({
      prompt: () => ({ ask, close: () => undefined }),
      upgradeGate: () => ({ ...target, port: { ...target.port, rollback, readback: async () => restored } }),
    });
    expect(
      await setupDispatch(["setup", "rollback", "--to", R1.version, "--target-sha", R1.release_sha256], t.deps),
    ).toBe(0);
    if (alreadyRestored) expect(ask).not.toHaveBeenCalled();
    else expect(ask).toHaveBeenCalledWith(expect.stringContaining("Type rollback to apply it"));
    expect(rollback).toHaveBeenCalledTimes(alreadyRestored ? 1 : 2);
    expect(t.text()).toContain("The install service verified the rollback.");
    expect(t.text()).not.toMatch(/kubernetes|image admission/i);
  });

  it("reaches the engine: one step summary, the typed word, union then narrow, read back", async () => {
    const applied: string[] = [];
    const ask = vi.fn(async (_question: string) => "aaaaaaaa");
    const t = harness({ upgradeGate: () => gate(R2, applied), prompt: () => ({ ask, close: () => undefined }) });
    const journal = makeTempDir("wd-upgrade-");
    expect(await setupDispatch(["setup", "upgrade", "--to", "v1.2.0", "--journal", journal], t.deps), t.errors()).toBe(
      0,
    );
    expect(ask).toHaveBeenCalledWith(expect.stringContaining("type aaaaaaaa"));
    expect(applied).toEqual(["union", "narrow"]);
    expect(t.text()).toContain("warden upgrade: kubernetes -> v1.2.0");
    expect(t.text()).toContain("Done.");
  });

  // The installed release (the launcher's pin) moves only when the install service confirms the move is done.
  it("moves the installed release only on a done upgrade: not on a plan, a decline or a move the service refuses", async () => {
    const journal = makeTempDir("wd-upgrade-pin-");
    const pin = join(journal, "installer-release");
    writeFileSync(pin, `${R1.version}\n`);
    const upgrade = async (args: string[], typed: string[], over: Partial<SetupDeps>) =>
      setupDispatch(["setup", "upgrade", ...args, "--journal", journal], harness(over, typed).deps);
    const refusing = (): UpgradeGate => {
      const g = gate(R2, []);
      const refusals = [{ code: "GATE_NEEDS_ADOPTION" as const, detail: "not adopted" }];
      return { ...g, port: { ...g.port, planKube: async () => ({ ok: false as const, refusals }) } };
    };
    expect(await upgrade(["--plan"], [], { isTTY: false, upgradeGate: () => gate(R2, []) })).toBe(0);
    expect(readFileSync(pin, "utf8")).toBe(`${R1.version}\n`);
    expect(await upgrade([], ["yes"], { upgradeGate: () => gate(R2, []) })).toBe(0);
    expect(readFileSync(pin, "utf8")).toBe(`${R1.version}\n`);
    expect(await upgrade([], ["aaaaaaaa"], { upgradeGate: refusing })).not.toBe(0);
    expect(readFileSync(pin, "utf8")).toBe(`${R1.version}\n`);
    expect(await upgrade([], ["aaaaaaaa"], { upgradeGate: () => gate(R2, []) })).toBe(0);
    expect(readFileSync(pin, "utf8")).toBe(`${R2.version}\n`);
  });

  it.each([
    "yes",
    "A03",
    "REPAIR",
    "wardensec-hub",
    "base-update",
    "kubernetes",
    "aaaaaaaa0",
    "aaaaaaa",
    "AAAAAAAA",
    "aaaaaaab",
  ])("declines %s instead of the exact upgrade plan ID", async (answer) => {
    const applied: string[] = [];
    const t = harness({ upgradeGate: () => gate(R2, applied) }, [answer]);
    expect(await setupDispatch(["setup", "upgrade"], t.deps)).toBe(0);
    expect(applied).toEqual([]);
    expect(t.text()).toContain("Stopped before kubernetes");
  });

  it("--plan prints the step summaries with no terminal and applies nothing", async () => {
    const applied: string[] = [];
    const t = harness({ isTTY: false, upgradeGate: () => gate(R2, applied) });
    expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(0);
    expect(applied).toEqual([]);
    expect(t.text()).toContain("kubernetes");
    expect(t.text()).toContain("Publication age");
    expect(t.text()).toContain("Adoption lock: already effective.");
  });

  it("passes the matching publication receipt to a legacy upgrade preview", async () => {
    const base = verifiedWith({});
    const verified = {
      ...base,
      release_sha256: R2.release_sha256,
      text: { ...base.text, release: R2.version, min_launcher: 2 },
    };
    const t = harness({
      isTTY: false,
      upgradeGate: () => gate(R2, []),
      releaseDir: () => ({
        release: { verified, read: () => null },
        bytes: {
          text: new Uint8Array(),
          json: new Uint8Array(),
          roots: [],
          indexes: [],
          sigs: [],
          publishedAt: "2026-10-01T00:00:00Z",
        },
      }),
    });
    expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps), t.errors()).toBe(0);
    expect(t.text()).toContain("published 2026-10-01T00:00:00.000Z");
    expect(t.text()).not.toContain("publication time unknown");
  });

  it("refuses a launcher 3 upgrade plan before asking the older gate to plan an unstocked release", async () => {
    const base = verifiedWith({});
    const verified = { ...base, release_sha256: R2.release_sha256, text: { ...base.text, min_launcher: 3 } };
    const target = gate(R2, []);
    const stackPlan = vi.spyOn(target.port, "planStack");
    const kubePlan = vi.spyOn(target.port, "planKube");
    const load = loader();
    const t = harness({
      isTTY: false,
      upgradeGate: () => target,
      releaseDir: () => ({
        release: { verified, read: () => null },
        bytes: { text: new Uint8Array(), json: new Uint8Array(), roots: [], indexes: [], sigs: [] },
      }),
      loader: (pkg) => {
        if (pkg === "@aws-sdk/client-cloudformation") {
          class DescribeStacksCommand {}
          class CloudFormationClient {
            send() {
              return Promise.resolve({
                Stacks: [
                  {
                    StackId: `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/wardensec-base/fixture`,
                    StackName: "wardensec-base",
                    StackStatus: "UPDATE_COMPLETE",
                    CreationTime: new Date(0),
                    Parameters: [{ ParameterKey: "OrgId", ParameterValue: "" }],
                    Outputs: [
                      { OutputKey: "InstallId", OutputValue: "abcd2345" },
                      { OutputKey: "ReleaseBucketName", OutputValue: `wardensec-release-${ACCOUNT}-abcd2345` },
                    ],
                  },
                ],
              });
            }
          }
          return Promise.resolve({ CloudFormationClient, DescribeStacksCommand });
        }
        if (pkg === "@aws-sdk/client-s3") {
          class HeadObjectCommand {}
          class S3Client {
            send() {
              return Promise.reject(Object.assign(new Error("missing"), { name: "NotFound" }));
            }
          }
          return Promise.resolve({ S3Client, HeadObjectCommand });
        }
        return load(pkg);
      },
    });
    expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(0);
    expect(t.text()).toMatch(/A03 +imports the release image/);
    expect(t.text()).toContain("publication time unknown");
    expect(t.text()).toContain("ordinary at once");
    expect(t.text()).toContain("widening 1 hour");
    expect(stackPlan).not.toHaveBeenCalled();
    expect(kubePlan).not.toHaveBeenCalled();
  });

  // alpha.3 does not upgrade alpha.2 in place: on an alpha.2 hub, upgrade stops with one sentence before it stages,
  // plans or asks anything. An earlier build of this release moves on to the ordinary stocking step.
  function heldUpgrade(
    hub: Record<string, string>,
    plan: boolean,
    gateParams: Record<string, string> = {},
    applier = false,
    publishedAt?: string,
    reviewRead?: () => Promise<unknown>,
  ) {
    const bytes = Buffer.from("signed fixture bytes");
    const hubTemplate = Buffer.from("Parameters: {InstallId: {Type: String}}");
    const base = verifiedWith({
      "authority-kernel.js": { bytes },
      "wardensec-hub.yaml": { bytes: hubTemplate },
      "wardensec-gate.yaml": { bytes },
      "wardensec-gate.zip": { bytes },
      ...(applier ? { "wardensec-applier.zip": { bytes } } : {}),
    });
    const verified = {
      ...base,
      release_sha256: R2.release_sha256,
      text: { ...base.text, min_launcher: 3, release: "v0.1.0-alpha.3" },
    };
    const target = gate({ ...R2, version: verified.text.release }, []);
    const planStack = vi.spyOn(target.port, "planStack");
    const status = vi.spyOn(target.port, "status");
    const ask = vi.fn(async () => "A03");
    const load = loader();
    const installId = gateParams.InstallId ?? "abcd2345";
    const bucket = `wardensec-release-${ACCOUNT}-${installId}`;
    const describe = vi.fn((name: string) => {
      const pairs =
        name === "wardensec-gate"
          ? { InstallId: installId, ReleaseBucket: bucket, GateZipKey: "stock", GateZipSha256: h("a"), ...gateParams }
          : { InstallId: installId, ...hub };
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/${name}/fixture`,
            StackName: name,
            CreationTime: new Date("2026-10-01T00:00:00Z"),
            StackStatus: "UPDATE_COMPLETE",
            Parameters: Object.entries(pairs).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
            Outputs: [
              { OutputKey: "InstallId", OutputValue: installId },
              { OutputKey: "ReleaseBucketName", OutputValue: bucket },
            ],
          },
        ],
      };
    });
    class HeadObjectCommand {
      constructor(readonly input: Record<string, unknown>) {}
    }
    class GetObjectCommand {
      constructor(readonly input: Record<string, unknown>) {}
    }
    class ListObjectsV2Command {
      constructor(readonly input: Record<string, unknown>) {}
    }
    class S3Client {
      send(cmd: HeadObjectCommand | ListObjectsV2Command | GetObjectCommand) {
        if (reviewRead && cmd instanceof GetObjectCommand)
          return Promise.resolve({
            VersionId: "v-2",
            ContentLength: bytes.length,
            Body: { transformToByteArray: () => Promise.resolve(bytes) },
          });
        if (
          reviewRead !== undefined &&
          cmd instanceof HeadObjectCommand &&
          cmd.input.Key === `stock/${R2.release_sha256}.txt`
        )
          return Promise.resolve({});
        if (reviewRead !== undefined && cmd instanceof ListObjectsV2Command) {
          expect(cmd.input).toEqual({
            Bucket: bucket,
            Prefix: `stock/deployment-review/${R2.release_sha256}/`,
            ExpectedBucketOwner: ACCOUNT,
            MaxKeys: 1,
          });
          return reviewRead();
        }
        return Promise.reject(Object.assign(new Error("missing"), { name: "NotFound" }));
      }
    }
    const sdk = vi.fn((pkg: string) => {
      if (pkg === CREDENTIALS_PKG) {
        const keys = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "fixture".repeat(6), sessionToken: "t" };
        return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(keys) });
      }
      if (pkg === "@aws-sdk/client-s3")
        return Promise.resolve({ S3Client, HeadObjectCommand, GetObjectCommand, ListObjectsV2Command });
      if (pkg !== "@aws-sdk/client-cloudformation") return load(pkg);
      class DescribeStacksCommand {
        constructor(readonly input: { StackName: string }) {}
      }
      class CloudFormationClient {
        send(command: DescribeStacksCommand) {
          return Promise.resolve(describe(command.input.StackName));
        }
      }
      return Promise.resolve({ CloudFormationClient, DescribeStacksCommand });
    });
    const journal = makeTempDir("wd-upgrade-estate-");
    if (gateParams.Hosting === "ecs") {
      writeFileSync(
        answersPath(journal),
        JSON.stringify({
          v: 3,
          hosting: "ecs",
          region: "eu-central-1",
          zone: "wardensec.example.com",
          firstOperatorEmail: "owner@example.com",
          stateRetentionDays: "30",
          watchScope: "this-account",
        }),
      );
    }
    const t = harness({
      env: { AWS_REGION: "eu-central-1", WARDEN_JOURNAL_DIR: journal },
      awsTransport: () => Promise.reject(new Error("unexpected upgrade fixture request")),
      isTTY: !plan,
      upgradeGate: () => target,
      releaseDir: () => ({
        release: { verified, read: (name) => (name === "wardensec-hub.yaml" ? hubTemplate : null) },
        bytes: {
          text: new Uint8Array(),
          json: new Uint8Array(),
          roots: [],
          indexes: [],
          sigs: [],
          ...(publishedAt === undefined ? {} : { publishedAt }),
        },
      }),
      prompt: () => ({ ask, close: () => undefined }),
      loader: sdk,
      ...(applier ? { signingCustody: () => null } : {}),
    });
    return { t, describe, sdk, planStack, status, ask, journal, target };
  }

  describe("EKS upgrade access", () => {
    const chart = packChart(join("charts", "wardensec"), 1);
    const id = INSTALLER_ID;
    const cluster = {
      name: "prod-eks",
      arn: `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/prod-eks`,
      endpoint: "https://cluster.example.com",
      certificateAuthority: { data: "Y2E=" },
      status: "ACTIVE",
      version: "1.35",
    };
    const admin = { accessKeyId: "admin", secretAccessKey: "fixture", sessionToken: "session" };
    const prefix = consoleTargetPrefix("aws", REGION, ACCOUNT, id);
    const installer = `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Installer/upgrade`;

    async function estate(plan: boolean, adopted = true) {
      const gateParams = { Hosting: "eks", InstallId: id, ClusterName: cluster.name, BootstrapObjectUIDs: "" };
      const {
        t,
        describe: stack,
        sdk,
        status,
        journal,
        target: gate,
      } = heldUpgrade({ OrgId: "" }, plan, gateParams, true);
      const dir = t.deps.releaseDir?.();
      if (!dir) throw new Error("Missing release");
      const { verified, read } = dir.release;
      const release = {
        verified: {
          ...verified,
          text: {
            ...verified.text,
            chart: { ...verified.text.chart, version: chart.version, tgz_sha256: chart.tgzSha256 },
          },
        },
        read: (name: string) => (name === chart.name ? chart.tgz : read(name)),
      };
      const outgoing = sampleRelease({ minLauncher: 3 }).text;
      const prior = { ...R1, release_sha256: sha256(outgoing) };
      const current = await gate.port.status();
      if (!current) throw new Error("Missing gate status");
      status.mockResolvedValue({ ...current, install_id: id, adopted: adopted ? gate.target : prior });
      const readback = vi.spyOn(gate.port, "readback").mockResolvedValue(true);
      const manifest = localEksAccessManifest(
        adopted ? release : { ...release, verified: { ...release.verified, release_sha256: prior.release_sha256 } },
        id,
        cluster.version,
        ACCOUNT,
        REGION,
        undefined,
        prefix,
        { namespace: "kube-system", name: "aws-load-balancer-controller" },
        ["sg-12345678", "sg-87654321"],
      );
      if (!manifest) throw new Error("Missing manifest");
      bindBootstrapInstallId(journal, id);
      writeFileSync(join(journal, eksAccessFile(id)), manifest);
      const digest = eksAccessSha256(manifest);
      const receipts = accessReceipts(journal, cluster.arn, digest);
      receipts.offer();
      const live = new Map<string, KubeObject>();
      const get = (ref: KubeRef) => Promise.resolve(live.get(chartObjectKey(ref)) ?? null);
      const store = (object: KubeObject, uid: string, resourceVersion: string) => {
        const stored = {
          ...object,
          metadata: { ...(object.metadata as object), uid, resourceVersion, generation: 1 },
          ...(object.kind === "ValidatingAdmissionPolicy"
            ? { status: { observedGeneration: 1, typeChecking: {} } }
            : {}),
        };
        live.set(chartObjectKey(refOf(object)), stored);
        return Promise.resolve(stored);
      };
      const createAccessObject = (object: KubeObject) => store(object, `uid-${live.size}`, "1");
      expect(await createEksAccess(manifest, digest, receipts, { get, createAccessObject })).toBeNull();
      gateParams.BootstrapObjectUIDs = seedIdentities(manifest, receipts) ?? "";
      const identity = { Account: ACCOUNT, Arn: installer };
      const aws = sdkLoader(
        {
          "cloudformation:DescribeStacks": ({ StackName }) => {
            const response = stack(String(StackName));
            if (StackName === "wardensec-edge")
              response.Stacks[0]?.Outputs.push({
                OutputKey: "ValuesForRender",
                OutputValue: JSON.stringify({
                  ...valuesForRender,
                  tg_console_arn: `${prefix}0123456789abcdef`,
                }).replaceAll(valuesForRender.account, ACCOUNT),
              });
            return response;
          },
          "eks:DescribeCluster": () => ({ cluster }),
          "s3:HeadObject": () => {
            throw new SdkError("NotFound", 404);
          },
          "s3:GetObject": () => ({
            ContentLength: outgoing.length,
            Body: { transformToByteArray: async () => outgoing },
          }),
        },
        identity,
      );
      const reads: KubeRef[] = [];
      const reader = vi.fn<NonNullable<SetupDeps["eksAccessReader"]>>((_, session) => (ref) => {
        reads.push(ref);
        if (identity.Arn === installer && session !== admin && ref.kind === "Role" && ref.namespace !== "wardensec")
          return Promise.reject(new KubeClientError("KUBE_FORBIDDEN", "GET Role was forbidden"));
        return get(ref);
      });
      const replace = vi.fn((object: KubeObject, uid: string) => store(object, uid, "2"));
      const writer = vi.fn(() => ({ get, createAccessObject, replaceAccessObject: replace }));
      const deps: SetupDeps = {
        ...t.deps,
        loader: (pkg) => (pkg === CREDENTIALS_PKG ? sdk(pkg) : aws.loader(pkg)),
        releaseDir: () => ({ ...dir, release }),
        awsTransport: liveAliasFixture,
        approvedSetupSession: () => admin,
        eksAccessReader: reader,
        eksAccessAdmin: writer,
      };
      const upgrade = () =>
        setupDispatch(["setup", "upgrade", ...(plan ? ["--plan"] : []), "--to", gate.target.version], deps);
      return {
        errors: t.errors,
        text: t.text,
        deps,
        upgrade,
        reads,
        reader,
        writer,
        replace,
        readback,
        identity,
        journal,
        version: gate.target.version,
      };
    }

    describe.each([true, false])("installer upgrade (plan: %s)", (plan) => {
      it("uses only the approved administrator for the namespace and both cross-namespace Roles", async () => {
        const w = await estate(plan);
        expect(await w.upgrade(), w.errors() + w.text()).toBe(ExitCode.OK);
        expect(w.reader.mock.calls.every(([, session]) => session === admin)).toBe(true);
        expect(w.reads[0]?.kind).toBe("Namespace");
        expect(w.reads.filter((r) => r.kind === "Role").map((r) => r.namespace)).toEqual(
          expect.arrayContaining(["kube-system", "kube-node-lease"]),
        );
        expect(w.writer).not.toHaveBeenCalled();
        expect(w.readback).toHaveBeenCalledTimes(plan ? 0 : 1);
        expect(w.text()).toContain(plan ? "signed deployment plan is effective" : "verified the deployed release");
      });

      it.each(["missing", "same"])("refuses a %s administrator session before any cluster read", async (which) => {
        const w = await estate(plan);
        if (which === "missing") delete w.deps.approvedSetupSession;
        else w.deps.approvedSetupSession = () => ({ ...admin, accessKeyId: "ASIAEXAMPLEEXAMPLE01" });
        expect(await w.upgrade(), w.errors()).toBe(ExitCode.CONFIG_INVALID);
        expect(w.errors()).toContain("approved administrator session");
        expect(w.reader).not.toHaveBeenCalled();
        expect(w.writer).not.toHaveBeenCalled();
        expect(w.readback).not.toHaveBeenCalled();
      });
    });

    it("cannot skip the cluster check if the installer has no reader", async () => {
      const w = await estate(true);
      delete w.deps.eksAccessReader;
      expect(await w.upgrade(), w.errors()).toBe(ExitCode.CONFIG_INVALID);
      expect(w.errors()).toContain("Cannot verify the embedded release and cluster");
    });

    it.each([
      [new KubeClientError("KUBE_FORBIDDEN", "GET forbidden"), "KUBE_FORBIDDEN"],
      [new KubeTokenError("invalid token"), "EKS token unavailable"],
    ] as const)("reports reader creation failures without a crash (%s)", async (error, reason) => {
      const w = await estate(false);
      w.deps.eksAccessReader = () => {
        throw error;
      };
      expect(await w.upgrade(), w.errors()).toBe(ExitCode.CONFIG_INVALID);
      expect(w.errors()).toContain(reason);
      expect(w.readback).not.toHaveBeenCalled();
    });

    it.each(["Namespace", "kube-system", "kube-node-lease"])(
      "reports denied %s reads without a crash",
      async (where) => {
        const w = await estate(true);
        w.deps.eksAccessReader = (cluster, session) => (ref) => {
          if (ref.kind === where || ref.namespace === where)
            return Promise.reject(new KubeClientError("KUBE_FORBIDDEN", "GET forbidden"));
          return w.reader(cluster, session)(ref);
        };
        expect(await w.upgrade(), w.errors()).toBe(ExitCode.CONFIG_INVALID);
        expect(w.errors()).toContain("KUBE_FORBIDDEN");
        expect(w.errors()).not.toContain("did not expect");
        expect(w.writer).not.toHaveBeenCalled();
      },
    );

    it("applies and rechecks the reviewed change only in the cluster administrator's own session", async () => {
      const w = await estate(false, false);
      expect(await w.upgrade(), w.errors()).toBe(ExitCode.CONFIG_INVALID);
      const sha = /eks-access-\w+-([a-f0-9]{64})\.yaml/.exec(w.errors())?.[1];
      if (!sha) throw new Error(w.errors());
      expect(w.writer).not.toHaveBeenCalled();
      w.reader.mockClear();
      const steps = join(w.journal, "acts.json");
      writeFileSync(steps, JSON.stringify(buildCatalogue({ release: w.version })));
      writeFileSync(
        answersPath(w.journal),
        JSON.stringify({
          v: 2,
          region: REGION,
          cluster: cluster.name,
          zone: "wardensec.example.com",
          whereDnsLives: "elsewhere",
          firstOperatorEmail: "owner@example.com",
          stateRetentionDays: "30",
          watchScope: "this-account",
        }),
      );
      const apply = () =>
        setupDispatch(["setup", "eks-access", "--to", w.version, "--plan-sha", sha, "--steps", steps], w.deps);
      expect(await apply(), w.errors()).toBe(ExitCode.CONFIG_INVALID);
      expect(w.errors()).toContain("Wardensec-Installer");
      expect(w.writer).not.toHaveBeenCalled();
      expect(w.reader).not.toHaveBeenCalled();
      w.identity.Arn = ARN;
      w.reads.length = 0;
      expect(await apply(), w.errors()).toBe(ExitCode.OK);
      expect(w.replace).toHaveBeenCalled();
      expect(w.reads.filter((ref) => ref.kind === "Namespace")).toHaveLength(2);
      expect(w.reader.mock.calls.every(([, session]) => session === undefined)).toBe(true);
      expect(w.text()).toContain("Cluster access update verified");
    });
  });

  // A release carrying the protected deployment moves only an install the install service reports past its first
  // signature. Each refusal says whether running the command again can help.
  describe("a protected deployment's upgrade, by what the install service reports", () => {
    const held = () =>
      heldUpgrade({ Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" }, true, {}, true);
    const said = (over: Partial<UpgradeStatus>): UpgradeStatus => ({
      mode: "post_genesis",
      running: [],
      adopted: null,
      adoptions: [],
      stacks: [],
      rollout: "settled",
      install_id: "abcd2345",
      ...over,
    });
    const retry = `Could not verify deployment now. Check Install › Health and Runs › Ledger for read failures before retrying. Run ${releaseCommand("upgrade", undefined, [], "v0.1.0-alpha.3")} again.\n`;

    it("directs an unsigned install to the console before upgrading", async () => {
      const { t, status, planStack, ask } = held();
      status.mockResolvedValue(said({ mode: "pre_genesis" }));
      expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(1);
      expect(t.text()).toBe(
        `UPGRADE_BEFORE_FIRST_SIGNATURE: finish the first signature in the console on the installed release before upgrading. Run \`warden status\` to find the console.\n`,
      );
      expect(t.text()).not.toMatch(/again|genesis/);
      expect(planStack).not.toHaveBeenCalled();
      expect(ask).not.toHaveBeenCalled();
    });

    it("names both installs when the install service answers for another one, and asks no retry", async () => {
      const { t, status } = held();
      status.mockResolvedValue(said({ install_id: "zzzz2345" }));
      expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(1);
      expect(t.text()).toBe(
        "UPGRADE_OTHER_INSTALL: the install service in this account answered for install zzzz2345, and this account's wardensec-base belongs to install abcd2345.\n",
      );
    });

    it("keeps the retry when the status could not be read or the service cannot read its ledger", async () => {
      for (const answer of [() => Promise.reject(new Error("timeout")), async () => said({ mode: "degraded" })]) {
        const { t, status } = held();
        status.mockImplementation(answer);
        expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(2);
        expect(t.text()).toBe(
          retry +
            "If you used a bundle, add the same `--bundle <file>` to the upgrade command. Keep `--now` only if you used it for this release.\n",
        );
      }
    });

    it.each([
      ["online", "2026-10-01T00:00:00Z"],
      ["bundle", undefined],
    ])("inspects the ECS applier with installer reads only for a protected %s plan", async (_source, publishedAt) => {
      const { t, describe, status, planStack, ask } = heldUpgrade(
        { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" },
        true,
        { Hosting: "ecs" },
        true,
        publishedAt,
      );
      status.mockResolvedValue(said({}));
      Object.assign(t.deps, { awsTransport: liveAliasFixture });
      expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps), t.text()).toBe(0);
      const scope = { partition: P, region: REGION, account: INSTALLER_ACCOUNT };
      expect(verdict(stackAsk("DescribeStacks", "wardensec-applier", scope))).toBe("allow");
      expect(describe.mock.calls.filter(([name]) => name === "wardensec-applier")).toEqual([["wardensec-applier"]]);
      expect(t.text()).toContain("Update wardensec-applier for ECS before the release deployment.");
      expect(t.text()).toContain(publishedAt ? "published 2026-10-01T00:00:00.000Z" : "publication time unknown");
      expect(t.text().includes("If you used a bundle")).toBe(publishedAt === undefined);
      expect(t.text()).toContain("ordinary at once");
      expect(t.text()).toContain("widening 1 hour");
      expect(t.text()).toContain("Upgrading to v0.1.0-alpha.3 moves, in order:");
      expect(planStack).not.toHaveBeenCalled();
      expect(ask).not.toHaveBeenCalled();
    });

    it.each([0, 1, null])("reads the staged review in an ECS upgrade plan (objects: %s)", async (count) => {
      const list = vi.fn(() =>
        count === null
          ? Promise.reject(
              Object.assign(new Error("private provider detail"), {
                name: "AccessDenied",
                $metadata: { httpStatusCode: 403 },
              }),
            )
          : Promise.resolve({ KeyCount: count, IsTruncated: false }),
      );
      const stock = vi.spyOn(registry, "readStockedImage").mockResolvedValue(undefined);
      const { t, status, planStack, ask } = heldUpgrade(
        { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" },
        true,
        { Hosting: "ecs" },
        true,
        undefined,
        list,
      );
      const custody = vi.fn(() => null);
      Object.assign(t.deps, { awsTransport: liveAliasFixture, signingCustody: custody });
      status.mockResolvedValue(said({}));
      try {
        expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps), t.text()).toBe(count === null ? 2 : 0);
      } finally {
        stock.mockRestore();
      }
      expect(list).toHaveBeenCalledTimes(1);
      expect(t.text().includes("A deployment review is staged.")).toBe(count === 1);
      expect(t.text().includes("from the administrator setup session")).toBe(count === 0);
      if (count === null) {
        expect(t.text()).toContain("s3:ListObjectsV2 (HTTP 403, AccessDenied)");
        expect(t.text()).not.toContain("private provider detail");
      }
      expect(
        verdict({
          action: "s3:ListBucket",
          resource: `arn:aws:s3:::wardensec-release-${INSTALLER_ACCOUNT}-${INSTALLER_ID}`,
        }),
      ).toBe("allow");
      expect(custody).not.toHaveBeenCalled();
      expect(planStack).not.toHaveBeenCalled();
      expect(ask).not.toHaveBeenCalled();
    });

    it("shows the legacy ECS applier update before the effective deployment plan", async () => {
      const { t, status, ask } = heldUpgrade(
        { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" },
        true,
        { Hosting: "ecs" },
        true,
      );
      Object.assign(t.deps, { awsTransport: liveAliasFixture });
      status.mockResolvedValue(said({ adopted: R2 }));
      expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps), t.text()).toBe(0);
      expect(t.text()).toBe(
        "Publication age (72 hours): publication time unknown. It gates only the default un-pinned selection, never an explicitly adopted release.\n" +
          "Adoption lock: already effective.\n" +
          "Update wardensec-applier for ECS before the release deployment.\nThe signed deployment plan is effective.\n",
      );
      expect(ask).not.toHaveBeenCalled();
    });

    it("goes on past the status for the same install after its first signature", async () => {
      const { t, status } = held();
      status.mockResolvedValue(said({}));
      expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(0);
      expect(t.text()).not.toContain(retry);
      expect(t.text()).toContain("Upgrading to v0.1.0-alpha.3 moves, in order:");
    });
  });

  it.each([
    [false, { Release: ALPHA2_RELEASE, ReleaseSha256: ALPHA2_RELEASE_SHA256 }],
    [true, { ReleaseSha256: ALPHA2_RELEASE_SHA256, KernelSha256: h("b"), OrgId: "o-abcdefghij" }],
  ])("stops on an alpha.2 install with one sentence and changes nothing (plan: %s)", async (plan, hub) => {
    const { t, describe, sdk, planStack, ask } = heldUpgrade(hub, plan);
    expect(await setupDispatch(["setup", "upgrade", ...(plan ? ["--plan"] : [])], t.deps)).toBe(1);
    expect(t.text()).toContain(ALPHA2_NO_UPGRADE);
    expect(t.text()).not.toContain("GATE_ZIP_AUTHORITY_UNREADY");
    expect(t.text()).not.toMatch(/approve A03|adopt\/|first sign/i);
    expect(describe.mock.calls.map(([name]) => name)).toEqual(["wardensec-base", "wardensec-hub"]);
    expect(sdk.mock.calls.map(([pkg]) => pkg)).not.toContain("@aws-sdk/client-s3");
    expect(planStack).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
  });

  it.each(["base-update", "upgrade"])(
    "stops %s in the launcher's credential-free pass on saved alpha.3 scope",
    async (command) => {
      const journal = makeTempDir("wd-org-scope-");
      writeFileSync(answersPath(journal), JSON.stringify({ v: 2, region: "eu-central-1", watchScope: "organization" }));
      const sdk = loader();
      const t = harness({ env: { WARDEN_JOURNAL_DIR: journal }, loader: sdk });
      expect(await setupDispatch(["setup", command, "--plan", "--launcher-local-only"], t.deps)).toBe(1);
      expect(t.errors()).toContain("ORG_SCOPE:");
      expect(t.errors()).not.toContain("warden uninstall");
      expect(sdk).not.toHaveBeenCalled();
    },
  );

  it.each(["missing", "denied"])("refuses an upgrade when the live scope is %s", async (reason) => {
    const { t, describe, planStack, status, ask } = heldUpgrade(
      { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256 },
      true,
    );
    if (reason === "denied") {
      describe.mockImplementationOnce(() => {
        throw Object.assign(new Error("not allowed"), { name: "AccessDenied" });
      });
    }
    expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(1);
    expect(t.errors() + t.text()).toContain("UPGRADE_SCOPE_UNREAD:");
    expect(describe.mock.calls.map(([name]) => name)).not.toContain("wardensec-gate");
    expect(status).not.toHaveBeenCalled();
    expect(planStack).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
  });

  it.each([true, false])("refuses an organization-scoped upgrade before probing the gate (plan: %s)", async (plan) => {
    const { t, describe, planStack, status, ask } = heldUpgrade(
      {
        Release: "v0.1.0-alpha.3",
        ReleaseSha256: R1.release_sha256,
        OrgId: "o-abcdefghij",
      },
      plan,
    );
    expect(await setupDispatch(["setup", "upgrade", ...(plan ? ["--plan"] : [])], t.deps)).toBe(1);
    expect(t.errors()).toBe(
      "UPGRADE_ORG_SCOPE: In-place upgrades are unavailable for organization-scoped installs. Keep the current installation running and plan the migration with your AWS Organizations administrator.\n",
    );
    expect(t.text()).toBe("");
    expect(describe.mock.calls).toEqual([["wardensec-base"], ["wardensec-hub"]]);
    expect(status).not.toHaveBeenCalled();
    expect(planStack).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
  });

  it("shows waits for a stocked unprotected upgrade after reading gate status", async () => {
    const { t, status, ask } = heldUpgrade(
      { Release: R1.version, ReleaseSha256: R1.release_sha256, OrgId: "" },
      true,
      { Hosting: "ecs" },
      false,
      "2026-10-01T00:00:00Z",
      async () => ({}),
    );
    Object.assign(t.deps, { awsTransport: liveAliasFixture });
    status.mockResolvedValue({
      mode: "post_genesis",
      running: [],
      adopted: R1,
      adoptions: [],
      stacks: [],
      rollout: "settled",
      install_id: "abcd2345",
    });
    const stock = vi.spyOn(registry, "readStockedImage").mockResolvedValue(undefined);
    try {
      expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps), t.text()).toBe(1);
      expect(t.text()).toContain("GATE_NEEDS_ADOPTION");
      expect(t.text()).toContain("published 2026-10-01T00:00:00.000Z");
      expect(t.text()).toContain("ordinary at once");
      expect(t.text()).toContain("widening 1 hour");
      expect(ask).not.toHaveBeenCalled();
    } finally {
      stock.mockRestore();
    }
  });

  it("moves an install of an earlier alpha.3 build on to the ordinary stocking step, with no alpha.2 bridge", async () => {
    const { t, planStack, ask } = heldUpgrade(
      { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" },
      true,
    );
    expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(0);
    expect(t.text()).not.toContain(ALPHA2_NO_UPGRADE);
    expect(t.text()).not.toContain("GATE_ZIP_AUTHORITY_UNREADY");
    // The plan names every move before anything is written or signed, and the command that makes them.
    expect(t.text()).toContain("Upgrading to v0.1.0-alpha.3 moves, in order:");
    expect(t.text()).toMatch(/A03 +imports the release image/);
    expect(t.text()).toMatch(/release\.adopt +approvers sign it/);
    expect(t.text()).toMatch(/wardensec-gate +to the release's install service/);
    expect(t.text()).toContain(`Run \`${releaseCommand("upgrade", undefined, [], "v0.1.0-alpha.3")}\` to make them.`);
    expect(t.text()).not.toContain("RELEASE_IMAGE_MISSING");
    expect(planStack).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
  });

  // An in-place upgrade from a prior base grants the installer GetAlias on the alias ARN, which AWS
  // does not check, so the read is refused. Setup says so, with the administrator's command, before any write or
  // signature, and never calls the refusal a mismatch.
  it.each([
    ["eks", true],
    ["eks", false],
    ["ecs", true],
    ["ecs", false],
  ])("sends a refused %s alias read to the base update before A03 or a signature (plan: %s)", async (hosting, plan) => {
    const { t, planStack, ask } = heldUpgrade(
      { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" },
      plan,
      {
        Hosting: hosting,
      },
    );
    const lambda: string[] = [];
    Object.assign(t.deps, {
      awsTransport: (req: { host: string; path: string }) => {
        if (!req.host.startsWith("lambda.")) return Promise.reject(new Error(`unexpected ${req.host}`));
        lambda.push(req.path);
        const body = JSON.stringify({ Message: "no identity-based policy allows the lambda:GetAlias action" });
        return Promise.resolve({
          status: 403,
          headers: { "x-amzn-errortype": "AccessDeniedException", "content-type": "application/json" },
          body: Buffer.from(body),
        });
      },
    });
    expect(await setupDispatch(["setup", "upgrade", ...(plan ? ["--plan"] : [])], t.deps)).toBe(1);
    // Each hosting's aliases are asked, so a refusal on one cannot hide a mismatch on another.
    const names =
      hosting === "ecs"
        ? ["wardensec-gate", "wardensec-gate-retire"]
        : ["wardensec-gate", "wardensec-gate-kube", "wardensec-gate-retire", "wardensec-gate-retire-kube"];
    expect(lambda).toEqual(names.map((name) => `/2015-03-31/functions/${name}/aliases/live`));
    expect(t.text()).toContain(
      `BASE_UPDATE_FIRST: AWS refused the installer's alias read. An AWS administrator runs \`${releaseCommand("base-update", undefined, [], "v0.1.0-alpha.3")}\`, then you rerun \`${releaseCommand("upgrade", undefined, [], "v0.1.0-alpha.3")}\` (both with \`--bundle <file>\` if you used one).`,
    );
    expect(t.text()).not.toMatch(/MISMATCH|did not all verify/);
    expect(planStack).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
  });

  // The probe reads the live aliases against the live stack's own ZIP. An alias at other code is the loud refusal,
  // before the import or a signature, and --plan says so too.
  it.each([true, false])(
    "stops at the probe when a live alias runs code other than its stack's ZIP (plan: %s)",
    async (plan) => {
      const { t, planStack, ask } = heldUpgrade(
        { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" },
        plan,
        {
          Hosting: "eks",
        },
      );
      const lambda: string[] = [];
      Object.assign(t.deps, {
        awsTransport: (req: { host: string; path: string }) => {
          if (!req.host.startsWith("lambda.")) return Promise.reject(new Error(`unexpected ${req.host}`));
          lambda.push(req.path);
          const name = req.path.split("/")[3] ?? "";
          const answer = req.path.endsWith("/versions")
            ? {
                Versions: [{ FunctionName: name, Version: "3", CodeSha256: Buffer.alloc(32, 0xee).toString("base64") }],
              }
            : {
                AliasArn: `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:${name}:live`,
                Name: "live",
                FunctionVersion: "3",
                RevisionId: "r1",
              };
          return Promise.resolve({
            status: 200,
            headers: { "content-type": "application/json" },
            body: Buffer.from(JSON.stringify(answer)),
          });
        },
      });
      expect(await setupDispatch(["setup", "upgrade", ...(plan ? ["--plan"] : [])], t.deps)).toBe(1);
      expect(lambda.length).toBeGreaterThan(0);
      expect(t.text()).toContain("GATE_CODE_MISMATCH: the live Lambda aliases did not all verify at the live ZIP.");
      expect(t.text()).not.toContain("moves, in order");
      expect(planStack).not.toHaveBeenCalled();
      expect(ask).not.toHaveBeenCalled();
    },
  );

  // The installer's reads during an upgrade, as AWS authorizes them: each stack the plan describes and each Lambda
  // request the probe sends, read off the calls setup's own clients make and asked of Wardensec-Installer's policy and
  // boundary as the base template renders them (tools/installer-session-fixture.ts).
  it.each(["eks", "ecs"])("makes only %s stack and Lambda reads the installer's role may make", async (hosting) => {
    const { t, describe } = heldUpgrade(
      { Release: "v0.1.0-alpha.3", ReleaseSha256: R1.release_sha256, OrgId: "" },
      true,
      { Hosting: hosting },
    );
    const sent: HttpRequest[] = [];
    Object.assign(t.deps, {
      awsTransport: (req: HttpRequest) => {
        sent.push(req);
        return liveAliasFixture(req);
      },
    });
    expect(await setupDispatch(["setup", "upgrade", "--plan"], t.deps)).toBe(0);
    const at = { partition: P, region: REGION, account: INSTALLER_ACCOUNT };
    const asks = [
      ...describe.mock.calls.map(([name]) => stackAsk("DescribeStacks", name, at)),
      ...sent.flatMap((req) => requestAsks(req, at)),
    ];
    expect(new Set(asks.map((a) => a.action))).toEqual(
      new Set(["cloudformation:DescribeStacks", "lambda:GetAlias", "lambda:ListVersionsByFunction"]),
    );
    expect(describe.mock.calls.map(([name]) => name)).toContain("wardensec-gate");
    const refused = asks
      .map((a) => `${a.action} on ${a.resource}: ${verdict(a)}`)
      .filter((v) => !v.endsWith(": allow"));
    expect(refused).toEqual([]);
  });

  it("without a terminal and without --plan it refuses", async () => {
    const t = harness({ isTTY: false, upgradeGate: () => gate(R2, []) });
    expect(await setupDispatch(["setup", "upgrade"], t.deps)).toBe(64);
    expect(t.errors()).toContain("needs a terminal");
  });

  it("without an install service it refuses and changes nothing", async () => {
    const t = harness();
    expect(await setupDispatch(["setup", "upgrade"], t.deps)).toBe(1);
    expect(t.errors()).toContain("cannot reach the install service");
  });

  it("--to must name the release this setup belongs to", async () => {
    const t = harness({ upgradeGate: () => gate(R2, []) });
    expect(await setupDispatch(["setup", "upgrade", "--to", "v1.9.0"], t.deps)).toBe(64);
    expect(t.errors()).toContain("belongs to v1.2.0, not v1.9.0");
  });

  it("rollback needs --to, and refuses a release that is not below what runs", async () => {
    const t = harness({ upgradeGate: () => gate(R2, []) });
    expect(await setupDispatch(["setup", "rollback"], t.deps)).toBe(64);
    const u = harness({ upgradeGate: () => gate(R2, []) });
    expect(await setupDispatch(["setup", "rollback", "--to", "v1.2.0"], u.deps)).toBe(1);
    expect(u.text()).toContain("ROLLBACK_NOT_BELOW");
  });

  it("status and doctor stay out of v1.0's terminal", async () => {
    for (const word of ["status", "doctor"]) {
      const t = harness();
      expect(await setupDispatch(["setup", word], t.deps)).toBe(64);
      expect(t.errors()).toContain("unknown argument");
    }
  });
});

// After the typed word the gate stack is applied and read back, and the live aliases are proved at the new ZIP. Only
// an alias seen at other code, or a stack that has not settled at the pin, is a mismatch; a read that failed is said
// as it is said before the apply.
describe("the gate stack's move", () => {
  const zip = { sha256: h("e") };
  const template = { sha256: h("f") };
  const pin = { GateZipKey: "stock", GateZipSha256: zip.sha256, GateZipVersion: "v-2" };
  const hashed = (v: string) => createHash("sha256").update(v).digest("hex");

  function move(
    afterApply: AdoptionProof,
    settled = true,
    reconcile?: () => Promise<{ ok: boolean }>,
    options: {
      timed?: boolean;
      gateStatuses?: string[];
      gateCurrent?: boolean;
      wrongTemplate?: boolean;
      stale?: boolean;
      readback?: UpgradePort["readback"];
      planOnly?: boolean;
      hub?: "update" | "rollback" | "foreign" | "policy" | "params" | "actions" | "replacement" | "removed" | "already";
      hosting?: "eks" | "ecs";
      hubAlarm?: string;
    } = {},
  ) {
    const base = verifiedWith({});
    const release = { ...base, release_sha256: R2.release_sha256, text: { ...base.text, release: "v0.1.0-alpha.4" } };
    const target = gate(R2, []);
    const hubName = "wardensec-hub";
    const hubFile = `${hubName}.yaml`;
    const hubStackId = `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/${hubName}/fixture`;
    const changeSetArn = `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:changeSet/test/fixture`;
    const alarmBody = (setting: string) =>
      JSON.stringify({
        Resources: { DeadmanAlarm: { Type: "AWS::CloudWatch::Alarm", Properties: { TreatMissingData: setting } } },
      });
    const hubBody = options.hubAlarm === undefined ? "Resources: {}\n" : alarmBody(options.hubAlarm);
    const previousHub = options.hubAlarm === undefined ? "Resources: {Old: {}}\n" : alarmBody("missing");
    const hosting = options.hosting ?? "eks";
    const hubParams = { InstallId: "abcd2345", Hosting: hosting };
    const change = {
      Action: options.hub === "removed" ? "Remove" : "Modify",
      LogicalResourceId: options.hub === "policy" ? "HubRole" : "DeadmanAlarm",
      ResourceType: options.hub === "policy" ? "AWS::IAM::Role" : "AWS::CloudWatch::Alarm",
      Replacement: options.hub === "replacement" ? "Conditional" : "False",
      Details: [
        { Target: { Attribute: "Properties", Name: options.hub === "actions" ? "AlarmActions" : "TreatMissingData" } },
      ],
    };
    let hubUpdated = options.hub === "already";
    let clock = 0;
    const applyStack = vi.fn((sha: string) => {
      if (options.timed) clock += sha === h("8") ? 4000 : 7000;
      if (options.stale)
        return Promise.resolve({
          ok: false as const,
          refusals: [{ code: "GATE_PLAN_STALE" as const, detail: "no plan by that hash" }],
        });
      if (sha === h("8")) hubUpdated = true;
      return Promise.resolve({ ok: true as const });
    });
    const planStack = vi.fn<UpgradePort["planStack"]>(async (stack) => ({
      ok: true,
      plan: {
        plan_sha256: stack === "hub" ? h("8") : h("9"),
        changed: stack !== "hub" || !hubUpdated,
        executable: true,
        needs: [],
        blockers: [],
        grants: "none",
        scanner_only: false,
        card: ["wardensec-gate: GateZipSha256 changes"],
        stackBinding: {
          release: R2.release_sha256,
          template: stack === "hub" ? h("a") : options.wrongTemplate ? h("d") : template.sha256,
          changeSetArn,
          parameters: Object.fromEntries(
            Object.entries(stack === "hub" ? hubParams : pin).map(([k, v]) => [k, hashed(v)]),
          ),
          changes:
            stack === "hub"
              ? [
                  `${change.Action} ${change.LogicalResourceId} (${change.ResourceType}), replacement ${change.Replacement}`,
                ]
              : [],
        },
      },
    }));
    const port: UpgradePort = {
      ...target.port,
      planStack,
      applyStack,
      readback: options.timed
        ? (sha) => {
            clock += 3000;
            return options.readback?.(sha) ?? Promise.resolve(true);
          }
        : (options.readback ?? (async () => false)),
      ...(reconcile === undefined ? {} : { reconcile }),
    };
    const params = settled ? { Hosting: hosting, ...pin } : { Hosting: hosting, ...pin, GateZipVersion: "v-1" };
    const hubLiveParams = options.hub === "params" ? { ...hubParams, Defaulted: "yes" } : hubParams;
    const rollback = options.hub === "rollback";
    const gateStatuses = options.gateStatuses ?? [];
    const reads = {
      call: (_s: string, _a: string, input: { StackName: string }, schema: { parse: (v: unknown) => unknown }) =>
        Promise.resolve(
          schema.parse({
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/${input.StackName}/fixture`,
                StackName: input.StackName,
                StackStatus:
                  input.StackName === "wardensec-hub"
                    ? hubUpdated
                      ? rollback
                        ? "UPDATE_ROLLBACK_COMPLETE"
                        : "UPDATE_COMPLETE"
                      : "CREATE_COMPLETE"
                    : gateStatuses.length > 1
                      ? gateStatuses.shift()
                      : (gateStatuses[0] ?? "UPDATE_COMPLETE"),
                CreationTime: new Date(0),
                Parameters: Object.entries(input.StackName === hubName ? hubLiveParams : params).map(
                  ([ParameterKey, ParameterValue]) => ({
                    ParameterKey,
                    ParameterValue,
                  }),
                ),
              },
            ],
          }),
        ),
    } as unknown as Parameters<typeof moveGateStack>[0]["reads"];
    const hubAws = {
      call: (_s: string, action: string, input: Record<string, string>, schema: { parse: (v: unknown) => unknown }) => {
        if (action === "GetTemplate") {
          expect(input.StackName).toBe(hubStackId);
          return Promise.resolve(schema.parse({ TemplateBody: hubUpdated && !rollback ? hubBody : previousHub }));
        }
        expect(input.ChangeSetName).toBe(changeSetArn);
        return Promise.resolve(
          schema.parse({
            ChangeSetId: changeSetArn,
            StackId: options.hub === "foreign" ? `${hubStackId}-other` : hubStackId,
            ExecutionStatus: "AVAILABLE",
            Changes: [{ Type: "Resource", ResourceChange: { Scope: ["Properties"], ...change } }],
          }),
        );
      },
    } as unknown as NonNullable<Parameters<typeof moveGateStack>[0]["hub"]>["aws"];
    const proofs: AdoptionProof[] = [{ kind: "proven" }, afterApply];
    const out: string[] = [];
    const approve = vi.fn((_card: readonly string[], _word: string) => {
      if (options.timed) clock += 90000;
      return Promise.resolve(true);
    });
    const sleep = vi.fn(async () => undefined);
    const io = {
      out: (lines: readonly string[]) => void out.push(...lines),
      approve,
      consoleLink: target.consoleLink,
      now: () => clock,
      sleep,
    };
    const run = moveGateStack({
      reads,
      verifyLive: async () => proofs.shift() ?? { kind: "proven" },
      gate: { ...target, port },
      io,
      planOnly: options.planOnly ?? false,
      release: release as Parameters<typeof moveGateStack>[0]["release"],
      bucket: `wardensec-release-${ACCOUNT}-abcd2345`,
      hosting,
      stack: {
        parameters:
          options.planOnly || options.gateCurrent
            ? { Hosting: hosting, ...pin }
            : { Hosting: hosting, GateZipKey: "stock", GateZipSha256: h("d"), GateZipVersion: "v-1" },
      },
      ...(options.hub
        ? {
            hub: {
              aws: hubAws,
              installId: hubParams.InstallId,
              file: { name: hubFile, sha256: h("a"), bytes: hubBody.length },
              canon: {
                name: hubFile,
                sha256: createHash("sha256")
                  .update(canonTemplate(Buffer.from(hubBody)))
                  .digest("hex"),
              },
            },
          }
        : {}),
      pin,
      zip,
      template,
    });
    return { run, out, applyStack, planStack, approve, sleep };
  }

  it("names a local gate template mismatch before asking to apply", async () => {
    const t = move({ kind: "proven" }, true, undefined, { wrongTemplate: true });
    expect(await t.run).toBe(1);
    expect(t.approve).not.toHaveBeenCalled();
    expect(t.applyStack).not.toHaveBeenCalled();
    expect(t.out.join(" ")).toContain(
      "The gate template differs from the verified release. Confirm the release adoption is effective in Version, then rerun.",
    );
    expect(t.out.join(" ")).not.toMatch(/gave no reason|Check the running version/);
  });

  it("reopens the requested upgrade plan after a stale stack apply", async () => {
    const t = move({ kind: "proven" }, true, undefined, { stale: true });
    expect(await t.run).toBe(1);
    expect(t.out.join(" ")).toContain("no plan by that hash");
    expect(t.out).toContain(releaseCommand("upgrade", undefined, ["--plan"], "v0.1.0-alpha.4"));
  });

  it.each([false, true])("measures the gate move without approval time (gate current %s)", async (gateCurrent) => {
    const t = move({ kind: "proven" }, true, undefined, { timed: true, hub: "update", gateCurrent });
    expect(await t.run, t.out.join(" ")).toBe(0);
    expect(t.approve).toHaveBeenCalledOnce();
    expect(t.out).toEqual(
      expect.arrayContaining([
        gateCurrent ? "Recorded step work: 7s across 2 steps." : "Recorded step work: 14s across 3 steps.",
        "  wardensec-hub: 4s",
        ...(gateCurrent ? [] : ["  wardensec-gate: 7s"]),
        "  Workload readback: 3s",
      ]),
    );
  });
  it.each(["alias", "readback"])("suppresses timing on a failed gate move (%s)", async (fault) => {
    const t = move(
      fault === "alias"
        ? { kind: "mismatch", read: "function alias", expected: h("e"), observed: h("d") }
        : { kind: "proven" },
      true,
      undefined,
      {
        timed: true,
        hub: "update",
        readback: () =>
          Promise.reject(
            Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }),
          ),
      },
    );
    expect(await t.run).not.toBe(0);
    expect(t.applyStack).toHaveBeenCalled();
    expect(t.out.join(" ")).not.toMatch(/Recorded step work|Workload readback:|wardensec-gate: [0-9]+s/);
  });

  it("keeps timing off an unsettled gate rollout even when reconciliation was requested", async () => {
    const t = move({ kind: "proven" }, true, async () => ({ ok: true }), { timed: true, readback: async () => false });
    expect(await t.run).toBe(0);
    expect(t.out.join(" ")).toContain("reconcile ran");
    expect(t.out.join(" ")).not.toContain("Recorded step work");
  });

  it("confirms the hub plan alone when the gate already matches the release", async () => {
    const t = move({ kind: "proven" }, true, undefined, {
      gateCurrent: true,
      hub: "update",
      readback: () => Promise.resolve(true),
    });
    expect(await t.run, t.out.join("\n")).toBe(0);
    expect(t.approve).toHaveBeenCalledExactlyOnceWith(
      expect.arrayContaining([expect.stringContaining("DeadmanAlarm")]),
      "88888888",
    );
    expect(t.applyStack.mock.calls).toEqual([[h("8")]]);
  });

  it("waits for CloudFormation cleanup and verifies the aliases in the same upgrade", async () => {
    const reconcile = vi.fn(async () => ({ ok: true }));
    const t = move({ kind: "proven" }, true, reconcile, {
      gateStatuses: ["UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS", "UPDATE_COMPLETE"],
    });
    expect(await t.run).toBe(0);
    expect(t.sleep).toHaveBeenCalledTimes(2);
    expect(t.out.filter((line) => line.startsWith("Waiting"))).toEqual([
      "Waiting for CloudFormation to finish updating wardensec-gate.",
    ]);
    expect(t.applyStack).toHaveBeenCalledOnce();
    expect(reconcile).toHaveBeenCalledOnce();
  });

  it("reports an update still in progress after the bounded wait without calling it a code mismatch", async () => {
    const t = move({ kind: "proven" }, true, undefined, { gateStatuses: ["UPDATE_IN_PROGRESS"] });
    expect(await t.run).toBe(1);
    expect(t.sleep).toHaveBeenCalledTimes(360);
    expect(t.out.at(-1)).toMatch(/^GATE_DEPLOY_NOT_SETTLED:.*Rerun the same upgrade command/);
  });

  it.each(["eks", "ecs"] as const)(
    "verifies the signed hub update before moving the gate on %s, with one approval",
    async (hosting) => {
      const shipped = parseTemplate(readFileSync("infra/cloudformation/wardensec-hub.yaml", "utf8"));
      const {
        Resources: {
          DeadmanAlarm: {
            Properties: { TreatMissingData: hubAlarm },
          },
        },
      } = z
        .object({
          Resources: z.object({ DeadmanAlarm: z.object({ Properties: z.object({ TreatMissingData: z.string() }) }) }),
        })
        .parse(shipped);
      expect(hubAlarm).toBe("breaching");
      const t = move({ kind: "proven" }, true, undefined, { hub: "update", hosting, hubAlarm });
      expect(await t.run).toBe(0);
      expect(t.planStack).toHaveBeenNthCalledWith(2, "hub", R2.release_sha256, false);
      expect(t.approve).toHaveBeenCalledExactlyOnceWith(
        expect.arrayContaining([expect.stringContaining("DeadmanAlarm")]),
        "99999999",
      );
      expect(t.applyStack.mock.calls).toEqual([[h("8")], [h("9")]]);
      expect(t.sleep).not.toHaveBeenCalled();
    },
  );

  it.each(["foreign", "policy", "params", "actions", "replacement", "removed"] as const)(
    "refuses the %s hub change before asking for approval or executing either plan",
    async (hub) => {
      const t = move({ kind: "proven" }, true, undefined, { hub });
      expect(await t.run).toBe(1);
      expect(t.approve).not.toHaveBeenCalled();
      expect(t.applyStack).not.toHaveBeenCalled();
      expect(t.out.at(-1)).toMatch(/^HUB_PLAN_UNVERIFIED:/);
      expect(t.out.join(" ")).not.toMatch(/gave no reason|Check the running version/);
      if (hub === "foreign" || hub === "actions") expect(t.out.at(-1)).toContain("CloudFormation change set");
    },
  );

  it("leaves the gate and runtime on the current release when the hub rolls back", async () => {
    const reconcile = vi.fn(async () => ({ ok: true }));
    const t = move({ kind: "proven" }, true, reconcile, { hub: "rollback" });
    expect(await t.run).toBe(1);
    expect(t.applyStack.mock.calls).toEqual([[h("8")]]);
    expect(reconcile).not.toHaveBeenCalled();
    expect(t.out.at(-1)).toMatch(/^HUB_UPDATE_UNVERIFIED:.*Rerun the same upgrade command/);
  });

  it("skips the hub plan and wait when the signed template is already installed", async () => {
    const t = move({ kind: "proven" }, true, undefined, { hub: "already" });
    expect(await t.run).toBe(0);
    expect(t.planStack).toHaveBeenCalledExactlyOnceWith("gate", R2.release_sha256, false);
    expect(t.applyStack.mock.calls).toEqual([[h("9")]]);
    expect(t.sleep).not.toHaveBeenCalled();
  });

  it("reports settled workloads on a plan without asking for refresh or reconciliation", async () => {
    const reconcile = vi.fn(async () => ({ ok: true }));
    const readback = vi.fn(async () => true);
    const t = move({ kind: "proven" }, true, reconcile, { planOnly: true, readback });
    expect(await t.run).toBe(0);
    expect(readback).toHaveBeenCalledWith(R2.release_sha256);
    expect(t.out.join("\n")).toContain("workloads have settled");
    expect(t.out.join("\n")).not.toContain("warden refresh");
    expect(reconcile).not.toHaveBeenCalled();
    expect(t.applyStack).not.toHaveBeenCalled();
  });

  it("calls a refused read after the apply a refusal, with the base update, never a mismatch", async () => {
    const { run, out, applyStack } = move({ kind: "unread", read: "function alias", refused: true });
    expect(await run).toBe(1);
    expect(applyStack).toHaveBeenCalledOnce();
    expect(out.join("\n")).toContain("BASE_UPDATE_FIRST:");
    expect(out.join("\n")).not.toContain("MISMATCH");
  });

  it("calls a read that failed after the apply unread, and asks for a rerun", async () => {
    const { run, out } = move({ kind: "unread", read: "function alias" });
    expect(await run).toBe(1);
    expect(out.at(-1)).toBe("GATE_ALIAS_UNREAD: The live aliases could not be read just now. Rerun.");
    expect(out.join("\n")).not.toContain("MISMATCH");
  });

  it("asks the install service to reconcile once the gate runs the new ZIP, so nobody runs warden refresh for it", async () => {
    const reconcile = vi.fn(async () => ({ ok: true }));
    const rung = move({ kind: "proven" }, true, reconcile);
    expect(await rung.run).toBe(0);
    expect(reconcile).toHaveBeenCalledOnce();
    expect(rung.out.at(-1)).toBe(
      "The live installation service aliases verified at the adopted ZIP, and the install service's reconcile ran.",
    );
    // A ring that fails, or a gate that offers none, leaves the command to the person.
    const refused = move({ kind: "proven" }, true, async () => ({ ok: false }));
    expect(await refused.run).toBe(0);
    expect(refused.out.at(-1)).toBe(
      "The live installation service aliases verified at the adopted ZIP. Rerun the same upgrade command to request reconciliation.",
    );
    const thrown = move({ kind: "proven" }, true, () => Promise.reject(new Error("late")));
    expect(await thrown.run).toBe(0);
    expect(thrown.out.at(-1)).toMatch(/Rerun the same upgrade command to request reconciliation\.$/);
  });

  it("keeps the mismatch for an alias at other code and for a stack not settled at the pin", async () => {
    const seen = move({ kind: "mismatch", read: "function alias", expected: h("e"), observed: h("d") });
    expect(await seen.run).toBe(1);
    expect(seen.out.at(-1)).toMatch(/^GATE_CODE_MISMATCH: the stack and live Lambda aliases have not verified/);
    const unsettled = move({ kind: "proven" }, false);
    expect(await unsettled.run).toBe(1);
    expect(unsettled.out.at(-1)).toMatch(/^GATE_CODE_MISMATCH: the stack and live Lambda aliases have not verified/);
  });
});

// The older release was stocked in both buckets under index 1, which has expired. The install moved on to a newer one
// under index 2, and returns.
describe("a return to a protected release stocked under an earlier index", () => {
  const at = {
    bucket: "wardensec-release-111122223333-abcd2345",
    installId: "abcd2345",
    release: OLDER.m.release,
    region: "us-east-1",
    owner: "111122223333",
  };
  const templates = `wardensec-templates-${at.owner}-${at.region}-${at.installId}`;
  const refOf = (r: typeof OLDER): ReleaseRef => ({
    release_sha256: r.sha,
    version: r.m.release,
    seq: r.m.seq,
    rollback_floor: 0,
  });

  type Back = {
    present?: boolean;
    /** Approvers signed the older release's adoption under the first index, and it has not been deployed yet. */
    signed?: boolean;
    approve?: boolean;
    planOnly?: boolean;
    refuse?: string;
    /** The approved administrator session is missing. */
    unapproved?: boolean;
    mount?: number;
  };
  async function back(o: Back = {}) {
    const s3 = writeOnceAws();
    const first = mounted(1);
    for (const { key, bytes } of protectedReleaseProof(first.release.verified, first.release.read, first.bytes) ?? [])
      for (const bucket of [at.bucket, templates]) s3.put(`${bucket}/${key}`, bytes);
    const load = (now: number) =>
      loadRelease(s3.bucket(at.bucket), {
        release_sha256: OLDER.sha,
        index_chain: [],
        builtInRoot: CHAIN_ROOT1,
        now,
        allowCandidate: false,
      });
    /** What the applier decides about the older release from its own store. */
    const permitted = (now: number) =>
      applierRelease(
        s3.bucket(templates),
        { release_sha256: OLDER.sha, builtInRoot: CHAIN_ROOT1, now, allowCandidate: false },
        OLDER.m.seq,
      );
    expect(await permitted(ISSUED(1) + 60_000)).toMatchObject({ release_sha256: OLDER.sha });
    expect(await permitted(ISSUED(2) + 60_000)).toBeNull();
    // The install service adopted the release under the first index, and stored that index.
    expect(await load(ISSUED(1) + 60_000)).toMatchObject({ ok: true });
    const kept = [at.bucket, templates].map((bucket) => `${bucket}/${stockKey(OLDER.sha)}`);
    const manifests = kept.map((key) => s3.held.get(key));
    const call = s3.aws.call.bind(s3.aws);
    s3.aws.call = (service, action, input, ...rest) =>
      action === "PutObject" && o.refuse !== undefined && String(input.Bucket) === o.refuse
        ? Promise.reject(new AwsCallError("s3", "PutObject", "AccessDenied", 403))
        : call(service, action, input, ...rest);
    const dir = mounted(o.mount ?? 2);
    const custody = { account: at.owner, region: at.region, installId: at.installId, aws: s3.aws };
    const stack = {
      StackId: `arn:aws:cloudformation:${at.region}:${at.owner}:stack/wardensec-gate/fixture`,
      StackName: "wardensec-gate",
      StackStatus: "UPDATE_COMPLETE",
      CreationTime: new Date(0),
      Parameters: Object.entries({ InstallId: at.installId, ReleaseBucket: at.bucket, Hosting: "ecs" }).map(
        ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
      ),
    };
    const reads = {
      call: async (_s: string, _a: string, _i: unknown, out: z.ZodType) => out.parse({ Stacks: [stack] }),
    };
    const current = refOf(o.signed ? OLDER : NEWER);
    const adopted = { ...current, lane: "effective" as const, earliest_effective_ms: null };
    const out: string[] = [];
    const approve = vi.fn(() => {
      expect(s3.puts()).toEqual([]);
      return Promise.resolve(o.approve ?? true);
    });
    const publish = vi.fn(() =>
      publishDeploymentRelease(custody, dir.release.verified, dir.release.read, dir.bytes, undefined, {
        builtInRoot: CHAIN_ROOT1,
      }),
    );
    const image = vi.spyOn(registry, "readStockedImage").mockResolvedValue(undefined);
    try {
      const exit = await moveInstallImageGate(
        s3.aws,
        reads as unknown as Parameters<typeof moveInstallImageGate>[1],
        async () => ({ kind: "proven" }),
        dir,
        at,
        {
          port: {
            status: async (): Promise<UpgradeStatus> => ({
              mode: "post_genesis",
              running: [],
              adopted: current,
              adoptions: [adopted],
              stacks: [],
              rollout: "settled",
              install_id: at.installId,
            }),
            readback: async () => false,
          } as unknown as UpgradePort,
          target: refOf(OLDER),
          consoleLink: () => "https://console.example.invalid/adopt",
        },
        {
          out: (l) => void out.push(...l),
          approve,
          consoleLink: () => "https://console.example.invalid/adopt",
          now: () => ISSUED(2),
          sleep: async () => undefined,
        },
        o.planOnly ?? false,
        () => undefined,
        {
          present: async () => o.present ?? false,
          publish,
          offerIndex: publishWithCause(o.unapproved ? null : custody, (held) =>
            offerProtectedIndex(held, dir.release.verified, dir.bytes),
          ),
        },
      );
      expect(kept.map((key) => s3.held.get(key))).toEqual(manifests);
      const offers = async (bucket: string) => (await s3.bucket(bucket).list("stock/index/")).length;
      return {
        exit,
        text: out.join("\n"),
        approve,
        publish,
        puts: s3.puts().length,
        templates: await offers(templates),
        release: await offers(at.bucket),
        loaded: await load(ISSUED(2) + 60_000),
        applier: await permitted(ISSUED(2) + 60_000),
      };
    } finally {
      image.mockRestore();
    }
  }

  it("offers the later index in both buckets once approved, and the install service reads the release under it", async () => {
    const r = await back();
    expect(r.exit, r.text).toBe(0);
    expect(r.approve).toHaveBeenCalledTimes(1);
    expect(r).toMatchObject({ templates: 1, release: 1, loaded: { ok: true, entry: { seq: OLDER.m.seq } } });
    expect(r.applier).toMatchObject({ release_sha256: OLDER.sha });
    expect(r.text).toContain("https://console.example.invalid/adopt");
  });

  it.each([
    ["the review is already staged", { present: true }, 0],
    ["the adoption was signed before the first index expired", { signed: true }, 2],
  ])("offers it in both buckets when %s, and asks nothing", async (_what, o, exit) => {
    const r = await back(o);
    expect(r.exit, r.text).toBe(exit);
    expect(r).toMatchObject({ templates: 1, release: 1, loaded: { ok: true } });
    expect(r.applier).toMatchObject({ release_sha256: OLDER.sha });
    expect(r.text).not.toContain("could not be offered");
    expect(r.approve).not.toHaveBeenCalled();
    expect(r.publish).not.toHaveBeenCalled();
  });

  it.each([{ present: true }, { signed: true }])("writes nothing while the first index is current (%o)", async (o) => {
    expect(await back({ ...o, mount: 1 })).toMatchObject({ puts: 0, templates: 0, release: 0 });
  });

  it.each([
    ["a plan", { planOnly: true }, 0],
    ["a plan over a staged review", { planOnly: true, present: true }, 0],
    ["a plan over a signed adoption", { planOnly: true, signed: true }, 0],
    ["a declined approval", { approve: false }, 1],
  ])("writes nothing on %s", async (_what, o, exit) => {
    const r = await back(o);
    expect(r.exit, r.text).toBe(exit);
    expect(r).toMatchObject({ puts: 0, templates: 0, release: 0, loaded: { ok: false }, applier: null });
  });

  it("stops with the reason when the install service's bucket refuses the index", async () => {
    const r = await back({ refuse: at.bucket });
    expect(r.exit).toBe(1);
    expect(r.text).toContain("The signed release index could not be offered to the installation service.");
    expect(r.text).not.toContain("https://console.example.invalid/adopt");
    expect(r).toMatchObject({ templates: 1, release: 0 });
  });

  it.each([
    ["refuses the index", { refuse: templates }, "s3:PutObject (AccessDenied)"],
    [
      "needs an administrator session that is missing",
      { unapproved: true },
      "the approved administrator session (/session/approved-setup) is missing",
    ],
  ])("stops with the reason when the applier's bucket %s", async (_what, o, cause) => {
    for (const [state, exit] of [
      [{ present: true }, 1],
      [{ signed: true }, 2],
    ] as const) {
      const r = await back({ ...o, ...state });
      expect(r.exit, r.text).toBe(exit);
      expect(r.text).toContain(`The signed release index could not be offered to the deployment store: ${cause}.`);
      expect(r.text).not.toContain("https://console.example.invalid/adopt");
      expect(r).toMatchObject({ templates: 0, release: 1, applier: null });
    }
  });
});
