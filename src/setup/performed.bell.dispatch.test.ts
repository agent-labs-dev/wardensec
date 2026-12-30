import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { PINNED } from "../../tools/pinned.js";
import { packChart } from "../../tools/release/chart-pack.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { A17_READBACK_TAG, a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import { GENESIS_TAG } from "../authority/kernel/read.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { DefendPlanAnswer } from "../gate/api.js";
import { type KubeObject, refOf } from "../install/kube/client.js";
import { chartObjectKey } from "../install/kube/identity.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { keeperId, Ledger, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import { defendTestLicense, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { defendNetworkFixture } from "./__fixtures__/defend-network.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { ACTS_FILE, catalogueSha256 } from "./catalogue.js";
import { approvedSetupCredentials } from "./credentials.js";
import { releaseSetupCommand, type SetupDeps, setupDispatch } from "./dispatch.js";
import { accessReceipts, eksAccessFile, eksAccessManifest, eksAccessSha256, reviewedAccess } from "./eks-access.js";
import { embeddedNetworkStack } from "./eks-network-stack.js";
import { verifiedNetworkReceipt } from "./network/administrator.js";
import { LEDGER_READ_REMEDY } from "./reader.js";

// Every checklist row reads done, so only the stacks hold A17b and A17c.
const rows = vi.hoisted(() => ({ allDone: false, hubWaiting: false }));
vi.mock("./verify.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./verify.js")>();
  return {
    ...real,
    surveyActs: (...a: Parameters<typeof real.surveyActs>) =>
      rows.allDone
        ? real.surveyActs(
            a[0],
            async (id) =>
              ({
                id,
                status: rows.hubWaiting && id === "R5" ? "waiting" : "done",
                summary: `${id} read`,
                evidence: [],
                observedAt: "",
              }) as never,
            a[2],
          )
        : real.surveyActs(...a),
  };
});
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// A17b and A17c after genesis, without a terminal: `setup show` folds the operator's own read of the authority ledger
// into the facts the bell is rung on and the stacks the readback holds the act to, and hashes them; `setup do` rings
// the gate's bell only under that hash. Over the real setup dispatch with only AWS and the gate's transport replaced.

// The catalogue every founded install reads its steps from, built once at import: the first build pays seconds of
// deploy-policy generation, which must not land inside whichever test founds the first install (tools/acts/index.ts
// builds once per process; this pays it before any test's timeout starts).
const { sha256: _catalogueSha, ...CATALOGUE_BODY } = buildCatalogue({ release: "v0.4.1" }) as { sha256?: string };
const ACTS_JSON = JSON.stringify({ ...CATALOGUE_BODY, sha256: catalogueSha256(CATALOGUE_BODY as never) });

const DEFEND_TEMPLATE = "wardensec-defend.yaml";
const chart = packChart("charts/wardensec", 1);
const CURRENT_DEFEND = readFileSync("infra/cloudformation/" + DEFEND_TEMPLATE);

const REGION = "eu-central-1";
const ACCOUNT = "123456789012";
const INSTALL = "abcd2345";
const BUCKET = `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`;
const HUB_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-hub/0000`;
const OWN = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/demo-cluster`;
const EDGE = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/edge-eks`;

const ANSWERS = {
  v: 2,
  region: REGION,
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
};

const SNS_SUBSCRIPTIONS = {
  "sns:ConfirmSubscription": (input: Record<string, unknown>) => ({
    SubscriptionArn: `${String(input.TopicArn)}:6a1b2c3d-1111-4222-8333-444455556666`,
  }),
  "sns:GetSubscriptionAttributes": (input: Record<string, unknown>) => ({
    Attributes: {
      TopicArn: String(input.SubscriptionArn).replace(/:6a1b2c3d-1111-4222-8333-444455556666$/, ""),
      Protocol: "email",
      ConfirmationWasAuthenticated: "true",
    },
  }),
};

/** A founded install whose genesis chose Defend over `clusters`, read back by A17. */
function founded(
  clusters: string[],
  o: {
    refuse?: string;
    sha?: string;
    noHub?: boolean;
    hasBase?: boolean;
    hosting?: "ecs";
    noGate?: boolean;
    noReadback?: boolean;
    hubStatus?: string;
    ledgerError?: "AccessDenied" | "NoSuchBucket";
    genesisError?: "AccessDenied";
    stacks?: Record<string, string | Error>;
    network?: ReturnType<typeof defendNetworkFixture>;
    access?: Map<string, KubeObject>;
    defendTemplate?: Uint8Array;
    mountedTemplate?: Uint8Array | null;
    installer?: "missing" | "malformed" | "same";
    staged?: { plan: DefendPlanAnswer; calls: string[] };
  } = {},
) {
  const L = new Ledger(ACCOUNT, INSTALL);
  const key = newKey(keeperId(1));
  const base = new Ledger(ACCOUNT, INSTALL).genesis([key]).body.install as Record<string, Json>;
  L.genesis([key], undefined, {
    install:
      o.noHub || o.hosting === "ecs"
        ? base
        : { ...base, hub: { account_id: ACCOUNT, home_region: REGION, cluster_arn: OWN, install_id: INSTALL } },
    defend: {
      classes: ["identity", "contain"],
      scope: { accounts: [ACCOUNT], clusters },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings: {},
    },
    license: defendTestLicense(ACCOUNT, L.t - 86_400_000),
  });
  const records = L.hub.filter((v) => /^r\/[0-9]{12}\.json$/.test(v.key));
  // What the gate's bell stands up, once rung.
  let rung = 0;
  const deployed = (name: string): boolean => rung > 0 && name !== "wardensec-hub";
  const installer = sdkLoader({
    ...(o.installer
      ? {
          "sts:GetCallerIdentity": () => ({
            Account: ACCOUNT,
            Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Installer/install`,
          }),
        }
      : {}),
    ...o.network?.handlers,
    "cloudformation:DescribeStacks": (input) => {
      const name = String(input.StackName);
      if (o.network && (name === "wardensec-defend" || name === "wardensec-cluster"))
        return { Stacks: [o.network.stack(name)] };
      if (name === "wardensec-boundaries" && o.access) {
        return {
          Stacks: [
            {
              StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-boundaries/00000000-0000-4000-8000-000000000002`,
              StackName: name,
              StackStatus: "CREATE_COMPLETE",
              CreationTime: new Date(0),
              Parameters: [
                { ParameterKey: "InstallId", ParameterValue: INSTALL },
                { ParameterKey: "Hosting", ParameterValue: "eks" },
                { ParameterKey: "DefendProduct", ParameterValue: "defend" },
              ],
            },
          ],
        };
      }
      if (name === "wardensec-base" && o.hasBase) {
        return {
          Stacks: [
            {
              Outputs: [
                { OutputKey: "InstallId", OutputValue: INSTALL },
                { OutputKey: "ReleaseBucketName", OutputValue: `wardensec-release-${ACCOUNT}-${INSTALL}` },
              ],
            },
          ],
        };
      }
      if (name === "wardensec-hub" || name === HUB_ID) {
        return {
          Stacks: [
            {
              StackId: HUB_ID,
              StackName: "wardensec-hub",
              StackStatus: o.hubStatus ?? "UPDATE_COMPLETE",
              CreationTime: new Date("2026-08-01T00:00:00.000Z"),
              Parameters: [
                ...(o.access ? [{ ParameterKey: "ReleaseSha256", ParameterValue: o.sha }] : []),
                { ParameterKey: "InstallId", ParameterValue: INSTALL },
                { ParameterKey: "AuthorityGeneration", ParameterValue: "01" },
              ],
              Outputs: [{ OutputKey: "AuthorityBucketName", OutputValue: BUCKET }],
            },
          ],
        };
      }
      // A console-founded install: the gate stack names the resident cluster.
      if (name === "wardensec-gate" && o.noHub && !o.noGate)
        return {
          Stacks: [
            {
              StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-gate/0002`,
              StackName: name,
              StackStatus: "UPDATE_COMPLETE",
              CreationTime: new Date("2026-08-01T00:00:00.000Z"),
              Parameters: [{ ParameterKey: "ClusterName", ParameterValue: "demo-cluster" }],
            },
          ],
        };
      // A stack as the account holds it before any ring a status, or a read that fails.
      const held = o.stacks?.[name];
      if (held instanceof Error) throw held;
      if (!deployed(name) && held === undefined) {
        const notFound = new SdkError("ValidationError", 400);
        notFound.message = `Stack with id ${name} does not exist`;
        throw notFound;
      }
      const stackRegion = name === "wardensec-defend-cluster-edge-eks" ? "us-east-1" : REGION;
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:${stackRegion}:${ACCOUNT}:stack/${name}/00000000-0000-4000-8000-000000000001`,
            StackName: name,
            StackStatus: held ?? "CREATE_COMPLETE",
            CreationTime: new Date("2026-10-30T09:00:00.000Z"),
            Parameters: [
              { ParameterKey: "InstallId", ParameterValue: INSTALL },
              { ParameterKey: "DefendEnabled", ParameterValue: "yes" },
              { ParameterKey: "VerifierSecurityGroupId", ParameterValue: "sg-0fedcba9876543210" },
            ],
          },
        ],
      };
    },
    ...SNS_SUBSCRIPTIONS,
    "iam:ListRoleTags": () => ({
      Tags: [
        { Key: GENESIS_TAG, Value: setupCommitment(SETUP_CODE) as string },
        ...(o.noReadback === true
          ? []
          : [{ Key: A17_READBACK_TAG, Value: a17ReadbackRecord(L.genesisHash as string) as string }]),
      ],
      IsTruncated: false,
    }),
    "s3:ListObjectVersions": (input) => {
      if (input.Bucket === BUCKET && o.ledgerError !== undefined)
        throw new SdkError(o.ledgerError, o.ledgerError === "AccessDenied" ? 403 : 404);
      return {
        Versions: (input.Bucket === BUCKET ? records : []).map((v) => ({
          Key: v.key,
          VersionId: v.version_id,
          LastModified: new Date(v.lm),
          Size: (v.bytes as Uint8Array).byteLength,
          ETag: '"e"',
          StorageClass: "STANDARD",
          IsLatest: true,
        })),
        IsTruncated: false,
      };
    },
    "s3:GetObject": (input) => {
      if (input.Bucket === BUCKET && o.genesisError !== undefined) throw new SdkError(o.genesisError, 403);
      const v = records.find(
        (r) => input.Bucket === BUCKET && r.key === input.Key && (input.VersionId ?? r.version_id) === r.version_id,
      );
      if (v === undefined) throw new SdkError("NoSuchKey", 404);
      const bytes = v.bytes as Uint8Array;
      return { ContentLength: bytes.byteLength, Body: { transformToByteArray: async () => bytes } };
    },
  });
  const dir = makeTempDir("warden-bell-");
  const { cluster: _cluster, ...common } = ANSWERS;
  const answers = o.hosting === "ecs" ? { ...common, v: 3, hosting: "ecs" } : ANSWERS;
  writeFileSync(join(dir, "answers.json"), JSON.stringify(answers), "utf8");
  const acts = join(dir, "acts.json");
  writeFileSync(acts, ACTS_JSON, "utf8");
  const out: string[] = [];
  const err: string[] = [];
  const clusterApis = vi.fn(() => null);
  const workloads = vi.fn(() => null);
  const deps: SetupDeps = {
    env: { AWS_REGION: REGION, AWS_PROFILE: "example" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: o.staged !== undefined,
    ...(o.staged === undefined
      ? {}
      : {
          prompt: () => ({ ask: async () => "", close: () => undefined }),
          gateInvoke: () => (request: unknown) => {
            const { op } = request as { op: string };
            o.staged?.calls.push(op);
            if (op !== "defend.plan") throw new Error("verification must be read-only");
            return Promise.resolve({ ok: true, op, plan: o.staged?.plan });
          },
        }),
    now: () => Date.parse("2026-10-30T09:00:00.000Z"),
    sleep: () => Promise.resolve(),
    loader: installer.loader,
    ...(o.installer === "missing" || !o.installer
      ? {}
      : {
          approvedSetupSession: () =>
            o.installer === "same"
              ? { accessKeyId: "ASIAEXAMPLE", secretAccessKey: "fixture" }
              : approvedSetupCredentials("[warden-session]\naws_session_token = malformed\n"),
        }),
    clusterApis,
    workloads,
    eksAccessReader: () => (ref) => Promise.resolve(o.access?.get(chartObjectKey(ref)) ?? null),
    eksAccessAdmin: () => ({
      get: (ref) => Promise.resolve(o.access?.get(chartObjectKey(ref)) ?? null),
      dryRunApply: () =>
        Promise.resolve({
          ok: false,
          why: "refused",
          status: 403,
          reason: "Forbidden",
          fenced: "",
          admission: {
            policy: "wardensec-defend-guard",
            binding: "wardensec-defend-guard",
            message: "Defend requires the authenticated Kubernetes role for this account.",
          },
        } as const),
      createAccessObject(object) {
        const key = chartObjectKey(refOf(object));
        const live = {
          ...object,
          metadata: { ...(object.metadata as object), generation: 1, uid: `uid-${o.access?.size}` },
          status: { observedGeneration: 1, typeChecking: {} },
        };
        o.access?.set(key, live);
        return Promise.resolve(live);
      },
    }),
    releaseDir: () =>
      ({
        release: {
          verified: {
            ...verifiedWith(
              o.staged === undefined
                ? {}
                : {
                    "wardensec-applier.zip": { bytes: Buffer.from("applier") },
                    [ACTS_FILE]: { bytes: Buffer.from(ACTS_JSON) },
                    [DEFEND_TEMPLATE]: { bytes: o.defendTemplate ?? CURRENT_DEFEND },
                  },
              o.staged === undefined ? {} : { release: "v0.4.1" },
            ),
            ...(o.sha === undefined ? {} : { release_sha256: o.sha }),
            ...(o.access
              ? {
                  text: {
                    ...verifiedWith(
                      { [DEFEND_TEMPLATE]: { bytes: CURRENT_DEFEND }, [ACTS_FILE]: { bytes: Buffer.from(ACTS_JSON) } },
                      { release: "v0.4.1" },
                    ).text,
                    chart: { version: "1.4.2", tgz_sha256: chart.tgzSha256 },
                  },
                }
              : {}),
          },
          read: (name: string) => {
            if (!o.staged) return null;
            if (name === "warden-1.4.2.tgz") return chart.tgz;
            if (name === ACTS_FILE) return Buffer.from(ACTS_JSON);
            if (name !== DEFEND_TEMPLATE) return null;
            return o.mountedTemplate === undefined ? (o.defendTemplate ?? CURRENT_DEFEND) : o.mountedTemplate;
          },
        },
        bytes: { indexes: [{ serial: 1, bytes: Buffer.from("verified index") }], bootstrapEligible: true },
      }) as never,
    // the install service as it answers a plan for a release it has not adopted.
    ...(o.refuse === undefined
      ? {}
      : {
          gate: () =>
            clientShaped({
              executor: "gate" as const,
              send: () =>
                Promise.resolve({ ok: false as const, code: o.refuse as never, detail: "the gate's own words" }),
            }),
        }),
    refreshGate: () => ({
      consoleLink: () => "https://console.example.invalid/",
      port: {
        reconcile: () => {
          rung += 1;
          return Promise.resolve({ ok: true, seq: rung, notices: [] });
        },
      } as never,
    }),
  };
  const cmd = (...rest: string[]) => {
    out.length = 0;
    err.length = 0;
    const dispatch = o.network ? releaseSetupCommand : setupDispatch;
    return dispatch(["setup", ...rest, "--journal", dir, "--steps", acts], deps);
  };
  return {
    cmd,
    dir,
    text: () => out.join(""),
    errors: () => err.join(""),
    rung: () => rung,
    calls: installer.calls,
    clusterApis,
    workloads,
  };
}

it("confirms pasted links with authentication before the first signature", async () => {
  const links = ["wardensec-notice", "wardensec-pager", "wardensec-pager-global"].map((name, i) => {
    const region = name.endsWith("-global") ? "us-east-1" : REGION;
    const topic = `arn:aws:sns:${region}:${ACCOUNT}:${name}`;
    const token = (i + 1).toString().repeat(64);
    return {
      topic,
      token,
      href: `https://sns.${region}.amazonaws.com/?Action=ConfirmSubscription&TopicArn=${encodeURIComponent(topic)}&Token=${token}`,
    };
  });
  const dir = makeTempDir("warden-alert-links-");
  const { cluster: _cluster, ...common } = ANSWERS;
  writeFileSync(join(dir, "answers.json"), JSON.stringify({ ...common, v: 3, hosting: "ecs" }));
  const aws = sdkLoader({
    ...SNS_SUBSCRIPTIONS,
    // No stack stands yet beyond what the answers name: setup's own addresses are the approved ones.
    "cloudformation:DescribeStacks": (input) => {
      throw Object.assign(new SdkError("ValidationError", 400), {
        message: `Stack with id ${String(input.StackName)} does not exist`,
      });
    },
    "sns:ListSubscriptionsByTopic": (input) => ({
      Subscriptions: [
        {
          Endpoint: ANSWERS.firstOperatorEmail,
          Protocol: "email",
          SubscriptionArn: String(input.TopicArn).endsWith(":wardensec-defend-confirm")
            ? "PendingConfirmation"
            : SNS_SUBSCRIPTIONS["sns:ConfirmSubscription"](input).SubscriptionArn,
        },
      ],
    }),
  });
  const out: string[] = [];
  const errors: string[] = [];
  const cmd = (paste: string, region = REGION) =>
    setupDispatch(["setup", "alerts", "confirm", "--journal", dir], {
      env: { AWS_REGION: region, AWS_PROFILE: "example" },
      stdout: (text) => out.push(text),
      stderr: (text) => errors.push(text),
      exists: () => false,
      isTTY: false,
      loader: aws.loader,
      readAlertLinks: async () => paste,
      sleep: () => Promise.resolve(),
    });
  expect(await cmd(links.map((link) => link.href).join("\n")), errors.join("")).toBe(0);
  const confirmations = () => aws.calls.filter((c) => c.action === "ConfirmSubscription").map((c) => c.input);
  expect(confirmations()).toEqual(
    links.map(({ topic, token }) => ({ TopicArn: topic, Token: token, AuthenticateOnUnsubscribe: "true" })),
  );
  expect(out.join("")).toContain("wardensec-notice");
  expect(out.join("")).not.toContain(links[0]?.token ?? "missing");
  expect(errors).toEqual([]);
  // One status line per route, the same on every run: the Defend confirmation still awaits its own mail.
  expect(out.join("")).toContain(
    "wardensec-defend-confirm: 0 confirmed email subscriptions, 1 awaiting confirmation. Inbox: you@example.com.",
  );
  const defendLink = links[1]?.href.replace("wardensec-pager", "wardensec-defend-confirm");
  expect(await cmd(`${links[1]?.href}\n${defendLink}`)).toBe(0);
  expect(
    confirmations()
      .slice(-2)
      .map((c) => c.TopicArn),
  ).toEqual([
    `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
    `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-defend-confirm`,
  ]);
  const emailLink = `${links[1]?.href.replace("/?Action=ConfirmSubscription&", "/confirmation.html?")}&Endpoint=you%40example.com`;
  expect(await cmd(emailLink), errors.join("")).toBe(0);
  expect(confirmations().at(-1)).toEqual({
    TopicArn: links[1]?.topic,
    Token: links[1]?.token,
    AuthenticateOnUnsubscribe: "true",
  });
  for (const invalid of [
    emailLink.replace("amazonaws.com", "amazonaws.com.example.net"),
    emailLink.replace(`sns.${REGION}.`, "sns.us-west-2."),
    emailLink.replace("wardensec-pager", "another-topic"),
    emailLink.replace("/confirmation.html?", "/other.html?"),
    emailLink.replace(ACCOUNT, "999988887777"),
    `${emailLink}&Action=Unsubscribe`,
    `${emailLink}&Unexpected=1`,
    `${emailLink}&Endpoint=other%40example.com`,
    `${links[1]?.href}&Unexpected=1`,
    `${emailLink}&Token=${links[1]?.token}`,
  ]) {
    expect(await cmd(invalid)).toBe(64);
    expect(errors.at(-1)).toMatch(/^ALERT_LINKS: /);
  }
  const otherAccount = links[1]?.href.replace(ACCOUNT, "999988887777");
  expect(await cmd(`${links[0]?.href}\n${otherAccount}`)).toBe(64);
  expect(confirmations()).toHaveLength(6);

  const liveRegion = "us-east-1";
  const endpoint = `${"a".repeat(34)}@example.com`;
  // The link's address is bound to the approved answers: the pager's is the alert address chosen at setup.
  writeFileSync(
    join(dir, "answers.json"),
    JSON.stringify({ ...common, v: 3, hosting: "ecs", region: liveRegion, alertEmail: endpoint }),
  );
  const liveTopic = `arn:aws:sns:${liveRegion}:${ACCOUNT}:wardensec-pager`;
  const liveToken = "a1".repeat(128);
  const pair = `TopicArn=${encodeURIComponent(liveTopic)}&Token=${liveToken}`;
  const v2 = `https://sns.${liveRegion}.amazonaws.com/confirmation-v2.html?${pair}&Endpoint=${encodeURIComponent(endpoint)}`;
  expect(await cmd(v2, liveRegion)).toBe(0);
  expect(confirmations().at(-1)).toEqual({
    TopicArn: liveTopic,
    Token: liveToken,
    AuthenticateOnUnsubscribe: "true",
  });
  for (const invalid of [
    v2.replace("/confirmation-v2.html", "/confirmation-v3.html"),
    v2.replace("https:", "http:"),
    v2.replace("amazonaws.com", "amazonaws.com.example.net"),
    v2.replace(`sns.${liveRegion}.`, "sns.us-west-2."),
    v2.replace(ACCOUNT, "999988887777"),
    v2.replace("wardensec-pager", "other-topic"),
    v2.replace(/&Endpoint=.*$/, ""),
    v2.replace(/&Endpoint=.*$/, "&Endpoint=not-an-email"),
    v2.replace(liveToken, "a".repeat(2049)),
    `${v2}&Endpoint=${encodeURIComponent(endpoint)}`,
    `${v2}&Token=${liveToken}`,
    `${v2}&Action=ConfirmSubscription`,
    pair,
    `${pair}&Endpoint=${encodeURIComponent(endpoint)}`,
  ]) {
    expect(await cmd(invalid, liveRegion)).toBe(64);
    expect(errors.at(-1)).toMatch(/^ALERT_LINKS: .*(complete confirmation links|outside this install)/);
    expect(errors.at(-1)).toContain("Next:\n  warden alerts confirm --url-file <file>\n");
  }
  const unapproved = v2.replace(encodeURIComponent(endpoint), "other%40example.com");
  expect(await cmd(unapproved, liveRegion)).toBe(64);
  expect(errors.at(-1)?.replace(/\s+/g, " ")).toContain(
    "A link for wardensec-pager names other@example.com, an address neither the approved setup nor the install's stacks name for it.",
  );
  expect(confirmations()).toHaveLength(7);
  expect(out.join("") + errors.join("")).not.toContain(liveToken);
  // The link is never echoed; the approved alert address may appear only as the status line reads it from AWS.
  expect(out.join("") + errors.join("")).not.toContain("Endpoint=");
  expect(out.join("") + errors.join("")).not.toContain("amazonaws.com/");
});

it("accepts defend on --full and keeps --verbose for setup go", async () => {
  const dir = makeTempDir("warden-defend-full-");
  const errors: string[] = [];
  const cmd = (...args: string[]) =>
    setupDispatch(["setup", "defend", "on", ...args, "--journal", dir], {
      env: { AWS_REGION: REGION, AWS_PROFILE: "example" },
      stdout: () => undefined,
      stderr: (text) => errors.push(text),
      exists: () => false,
      isTTY: false,
    });
  expect(await cmd("--full")).toBe(65);
  expect(errors.join("")).toContain("TERMINAL_REQUIRED");
  expect(errors.join("")).not.toContain("belong to setup go");
  errors.length = 0;
  expect(await cmd("--verbose")).toBe(64);
  expect(errors.join("")).toContain("--full belongs to setup go and defend on");
});

it.each(["missing", "malformed", "same"] as const)(
  "refuses a %s administrator session before signing as the installer",
  async (installer) => {
    const calls: string[] = [];
    const w = founded([], { hosting: "ecs", hasBase: true, installer, staged: { plan: { state: "archives" }, calls } });
    expect(await w.cmd("defend", "on", "--region", REGION)).toBe(65);
    expect(w.errors()).toContain("approved administrator session is missing or invalid");
    expect(calls).toEqual([]);
    expect(w.calls.some((c) => c.service === "signer" || c.action === "PutObject")).toBe(false);
  },
);

it("describes an approved Defend deployment awaiting its receipt as work in progress", async () => {
  const w = founded([], {
    hosting: "ecs",
    hasBase: true,
    staged: { plan: { state: "waiting", stage: "prepare", target: "wardensec-defend", reason: "receipt" }, calls: [] },
  });
  expect(await w.cmd("defend", "on", "--full", "--region", REGION), w.errors()).toBe(2);
  expect(w.text()).toContain("Defend deployment is in progress");
  expect(w.text()).toContain("warden defend on");
  expect(w.errors()).not.toMatch(/unresolved|reconcile|correct the reported cause/i);
});

it.each(["ecs", "eks"] as const)(
  "reports a pending signed Defend activation with a non-success exit on %s",
  async (hosting) => {
    for (const plan of [
      { state: "waiting", stage: "activate", target: "wardensec-hub", reason: "in-progress" },
      { state: "inconclusive" },
    ] satisfies DefendPlanAnswer[]) {
      const calls: string[] = [];
      const w = founded([OWN], {
        ...(hosting === "ecs" ? { hosting } : {}),
        hasBase: true,
        staged: { plan, calls },
      });
      expect(await w.cmd("defend", "on", "--region", REGION), w.errors()).toBe(2);
      if (plan.state === "waiting") {
        expect(w.text()).toContain("Defend activation is pending for wardensec-hub.");
        expect(w.text()).toContain("CloudFormation reports that the stack update is in progress.");
      } else {
        expect(w.errors()).toContain("Warden could not confirm the Defend deployment yet.");
        expect(w.errors()).toContain("warden setup window-status");
        expect(w.errors()).toContain("warden defend on");
        expect(w.errors()).not.toMatch(/evidence is permanently lost|signed removal/i);
      }
      expect(w.text() + w.errors()).not.toMatch(/Defend is active|expired|uninstall|sign again/i);
      expect(calls).toEqual(["defend.plan"]);
    }
  },
  60_000,
);

const planShaOf = (text: string, act: string): string => {
  const m = new RegExp(`${PINNED("setup do")} --step ${act} --plan-sha ([0-9a-f]{64}) --yes`).exec(
    text.replace(/\\\n */g, ""),
  );
  if (m === null) throw new Error(`no do line for ${act} in:\n${text}`);
  return m[1] as string;
};

describe("A17c after the first signature, without a terminal", () => {
  it("shows the stacks the reconcile trigger is asked for and the plan hash, and rings nothing", async () => {
    const w = founded([OWN, EDGE]);
    expect(await w.cmd("show", "--step", "A17c"), w.errors()).toBe(0);
    const text = w.text();
    expect(text).not.toContain("there is no step id to type");
    expect(text).toContain("wardensec-defend-cluster-edge-eks in us-east-1");
    expect(text).toContain(`wardensec-cluster in ${REGION}, with DefendEnabled yes`);
    planShaOf(text, "A17c");
    expect(w.rung()).toBe(0);
  });

  it("rings the reconcile trigger under the hash and reads back, and rings nothing under a stale one", async () => {
    const w = founded([OWN, EDGE], { hasBase: true });
    await w.cmd("show", "--step", "A17c");
    const planSha = planShaOf(w.text(), "A17c");
    expect(await w.cmd("do", "--step", "A17c", "--plan-sha", "5".repeat(64), "--yes")).toBe(65);
    expect(w.errors()).toContain("The plan changed since that hash was taken");
    expect(await w.cmd("do", "--step", "A17c")).toBe(64);
    expect(w.rung()).toBe(0);
    expect(await w.cmd("do", "--step", "A17c", "--plan-sha", planSha, "--yes"), w.errors()).toBe(0);
    expect(w.rung()).toBe(1);
    expect(w.text()).toContain("wardensec-defend-cluster-edge-eks stands in us-east-1");
  });

  it("is another plan when first signature's scope is another scope", async () => {
    const one = founded([OWN, EDGE]);
    await one.cmd("show", "--step", "A17c");
    const other = founded([OWN]);
    await other.cmd("show", "--step", "A17c");
    expect(planShaOf(other.text(), "A17c")).not.toBe(planShaOf(one.text(), "A17c"));
    expect(await other.cmd("do", "--step", "A17c", "--plan-sha", planShaOf(one.text(), "A17c"), "--yes")).toBe(65);
    expect(other.rung()).toBe(0);
  });
});

describe("A17b after the first signature, without a terminal", () => {
  it("shows the member stack the reconcile trigger is asked for, and neither signs nor rings under a stale hash", async () => {
    const w = founded([OWN]);
    expect(await w.cmd("show", "--step", "A17b"), w.errors()).toBe(0);
    expect(w.text()).toContain(`wardensec-member-defend in ${REGION}, with DefendEnabled yes`);
    const planSha = planShaOf(w.text(), "A17b");
    expect(await w.cmd("do", "--step", "A17b", "--plan-sha", "6".repeat(64), "--yes")).toBe(65);
    expect(w.calls.map((c) => c.service)).not.toContain("signer");
    expect(w.rung()).toBe(0);
    // Under the hash it goes on to sign the fence writer's zip, which this estate has no release bucket for yet: it
    // says so and rings nothing.
    expect(await w.cmd("do", "--step", "A17b", "--plan-sha", planSha, "--yes")).toBe(65);
    expect(w.errors()).toContain("A17b is refused: the base stack wardensec-base does not exist yet");
    expect(w.errors()).not.toContain("The plan changed");
    expect(w.rung()).toBe(0);
  });
});

// the founded ledger adopted 1.0.0 at genesis, and setup runs another verified release.
describe("show after the first signature on a release that is not adopted", () => {
  it("says the step waits on release adoption and names the console page, with no internal code; exit unchanged", async () => {
    const w = founded([OWN], { refuse: "GATE_OP_UNAVAILABLE" });
    expect(await w.cmd("show", "--step", "A06")).toBe(1);
    const said = w.errors();
    expect(said).toMatch(/^A06 waits on release adoption\. Setup runs .*; your environment runs v1\.0\.0 \(aaaaaaaa\)/);
    expect(said).toContain("Install › Version page, where approvers sign release.adopt for");
    expect(said).not.toContain("GATE_OP_UNAVAILABLE");
    expect(said).toContain("The install service said: the gate's own words.");
  });

  // After the first signature A11 is never setup's; it names the step that moves the scanner.
  it("A11 names the adoption on a release that is not adopted, and `warden upgrade` on one that is", async () => {
    const waits = founded([OWN]);
    expect(await waits.cmd("show", "--step", "A11")).not.toBe(0);
    expect(waits.errors()).toMatch(/A11 waits on release adoption\. Setup runs /);
    const adopted = founded([OWN], { sha: "a".repeat(64) });
    expect(await adopted.cmd("show", "--step", "A11")).not.toBe(0);
    const said = adopted.errors();
    expect(said).toMatch(
      new RegExp(`A11 does not move the scanner after the first signature: \`${PINNED("upgrade")}\` does\\.`),
    );
    expect(said).not.toMatch(/GATE_|release\.adopt\b/);
  });

  it("keeps the install service's own words for any other refusal", async () => {
    const w = founded([OWN], { refuse: "GATE_BOOTSTRAP_CLOSED" });
    expect(await w.cmd("show", "--step", "A06")).toBe(1);
    expect(w.errors()).toContain(
      "A06: the install service refused to plan: GATE_BOOTSTRAP_CLOSED. the gate's own words.",
    );
  });
});

// a console-founded genesis carries no hub facts; the bell reads them from the install's own gate stack.
describe("Defend after a first signature with no hub facts", () => {
  it("A17c names the resident cluster from the gate stack's ClusterName", async () => {
    const w = founded([OWN, EDGE], { noHub: true });
    expect(await w.cmd("show", "--step", "A17c"), w.errors()).toBe(0);
    const text = w.text();
    expect(text).toContain(`wardensec-cluster in ${REGION}, with DefendEnabled yes`);
    expect(text).toContain("wardensec-defend-cluster-edge-eks in us-east-1");
    expect(text).not.toContain("wardensec-defend-cluster-demo-cluster");
  });

  it("refuses with words when the gate stack cannot be read either", async () => {
    const w = founded([OWN, EDGE], { noHub: true, noGate: true });
    expect(await w.cmd("show", "--step", "A17c")).not.toBe(0);
    expect(w.errors()).toContain("Neither the first signature nor the install service's stack names the hub account");
  });
});

// with Defend in effect, `setup plan` holds A17b and A17c to their own stacks; R3 reads only the stacks that exist.
describe("plan after the first signature, with Defend in effect", () => {
  beforeEach(() => {
    rows.allDone = true;
  });
  afterEach(() => {
    rows.allDone = false;
    rows.hubWaiting = false;
  });
  it("offers A17 and A17b after ECS genesis and reports the missing AWS stacks", async () => {
    const w = founded([], { hosting: "ecs", sha: "a".repeat(64) });
    const result = await w.cmd("plan");
    const text = w.text() + w.errors();
    expect(result, text).toBe(0);
    const ids = [...text.matchAll(/^ {2}(A[0-9]{2}[bce]?) {2}/gm)].map(([, id]) => id);
    expect(ids.indexOf("A13"), text).toBeGreaterThanOrEqual(0);
    expect(ids.indexOf("A17")).toBeGreaterThan(ids.indexOf("A13"));
    expect(ids.indexOf("A17b")).toBeGreaterThan(ids.indexOf("A17"));
    expect(ids).not.toContain("A17c");

    const shown = await w.cmd("show", "--step", "A17b");
    expect(shown, w.errors()).toBe(0);
    expect(w.text()).toContain(`wardensec-member-defend in ${REGION}, with DefendEnabled yes`);
    expect(w.calls.filter((c) => c.service === "eks")).toEqual([]);
    expect(w.clusterApis).not.toHaveBeenCalled();
    expect(w.workloads).not.toHaveBeenCalled();
  });

  it("the normal ECS setup survey keeps A06 unfinished while the hub is updating", async () => {
    rows.hubWaiting = true;
    const w = founded([], { hosting: "ecs", sha: "a".repeat(64), hubStatus: "UPDATE_IN_PROGRESS" });
    expect(await w.cmd("plan"), w.errors()).toBe(0);
    const text = w.text() + w.errors();
    const hub = text.split("\n").find((l) => /^ {2}A06 +/.test(l));
    expect(hub, text).toContain("running");
    expect(w.calls).toContainEqual({
      service: "cloudformation",
      action: "DescribeStacks",
      input: { StackName: "wardensec-hub" },
    });
    expect(w.rung()).toBe(0);
    expect(w.calls.filter((c) => c.service === "eks")).toEqual([]);
    expect(w.calls.some((c) => /^(Create|Update|Execute|Subscribe|Publish)/.test(c.action))).toBe(false);
    const settled = founded([], { hosting: "ecs", sha: "a".repeat(64) });
    expect(await settled.cmd("plan"), settled.errors()).toBe(0);
    expect(
      settled
        .text()
        .split("\n")
        .find((l) => /^ {2}A06 +/.test(l)),
    ).toContain("unverified");
  });

  // Ensure this row preserves the provider error. Exercise both possible provider
  // outcomes without pretending either was observed in that proof.
  for (const ledgerError of ["AccessDenied", "NoSuchBucket"] as const) {
    it(`keeps post-genesis ECS readiness unread on ${ledgerError} and preserves the safe code`, async () => {
      const w = founded([], { hosting: "ecs", ledgerError });
      expect(await w.cmd("plan"), w.errors()).toBe(0);
      const text = w.text() + w.errors();
      for (const id of ["A17", "A17b"]) {
        const line = text
          .split("\n\n")
          .find((l) => l.includes(`${id} is not finished yet`))
          ?.replace(/\s+/g, " ");
        expect(line, text).toContain(`could not be listed (s3:ListObjectVersions: ${ledgerError})`);
      }
      expect(w.rung()).toBe(0);
      expect(w.calls).toContainEqual({
        service: "s3",
        action: "ListObjectVersions",
        input: { Bucket: BUCKET, ExpectedBucketOwner: ACCOUNT },
      });
      expect(w.calls.filter((c) => c.service === "eks")).toEqual([]);
      expect(w.workloads).not.toHaveBeenCalled();
    });
  }

  it("names the reads and the rerun when the caller's session cannot read the ledger", async () => {
    const w = founded([OWN], { ledgerError: "AccessDenied" });
    await w.cmd("do", "--step", "A17b", "--plan-sha", "6".repeat(64), "--yes");
    const said = (w.text() + w.errors()).replace(/\s+/g, " ");
    expect(said).toContain("A17b is refused: the ledger could not be read:");
    expect(said).toContain(`${LEDGER_READ_REMEDY}. Nothing was submitted.`);
    expect(said).not.toContain("warden setup go");
    expect(w.rung()).toBe(0);
  });

  it("names the ledger remedy when reading position 0 cannot tell whether a first signature exists", async () => {
    const w = founded([OWN], { genesisError: "AccessDenied" });
    await w.cmd("show", "--step", "A17b");
    const said = (w.text() + w.errors()).replace(/\s+/g, " ");
    expect(said).toContain("A17b is refused: whether the ledger holds a first signature was not read (");
    expect(said).toContain(`${LEDGER_READ_REMEDY}. Nothing was submitted.`);
    expect(said).not.toContain("warden setup go");
    expect(w.rung()).toBe(0);
  });

  it("can authenticate A17b's confirmation subscription on ECS", async () => {
    const w = founded([], { hosting: "ecs" });
    expect(await w.cmd("defend", "confirm", "f".repeat(64)), w.errors()).toBe(0);
    expect(w.calls).toContainEqual(
      expect.objectContaining({
        service: "sns",
        action: "ConfirmSubscription",
        input: expect.objectContaining({
          TopicArn: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-defend-confirm`,
          AuthenticateOnUnsubscribe: "true",
        }),
      }),
    );
  });

  const lineOf = (text: string, id: string): string =>
    text
      .split("\n\n")
      .find((l) => new RegExp(`\\b${id}\\b.*NOT done`).test(l))
      ?.replace(/\s+/g, " ") ?? "";
  const cases: [string, Record<string, string | Error>, RegExp][] = [
    [
      "a rolled-back create",
      { "wardensec-member-defend": "ROLLBACK_COMPLETE", "wardensec-defend-cluster-edge-eks": "ROLLBACK_COMPLETE" },
      /wardensec-(member-defend|defend-cluster-edge-eks in us-east-1) failed to deploy\. See its AWS stack events/,
    ],
    ["no stack", {}, /does not exist yet/],
    [
      "a read that fails",
      {
        "wardensec-member-defend": new SdkError("AccessDenied", 403),
        "wardensec-defend-cluster-edge-eks": new SdkError("AccessDenied", 403),
      },
      /could not be read/,
    ],
  ];
  for (const [what, stacks, why] of cases) {
    it(`keeps A17b and A17c to do on ${what}, with why`, async () => {
      const w = founded([OWN, EDGE], {
        sha: "a".repeat(64),
        hasBase: true,
        stacks: { "wardensec-defend": "CREATE_COMPLETE", ...stacks },
      });
      await w.cmd("plan");
      const text = w.text() + w.errors();
      for (const id of ["A17b", "A17c"]) {
        const line = lineOf(text, id);
        expect(line, text).toContain(`${id} is NOT done. `);
        expect(line).toMatch(why);
      }
      expect(text).not.toMatch(/A17[bc]\b[^\n]*done, verified by R3/);
    });
  }
  it("prices Defend in the monthly figure because the ledger has it on, before any Defend stack stands", async () => {
    const w = founded([OWN, EDGE], { sha: "a".repeat(64) });
    await w.cmd("plan");
    const text = w.text() + w.errors();
    expect(text).toMatch(/About \$[0-9.]+ a month including Defend\./);
    expect(text).not.toContain("only if you turn it on");
  });
  it("prices Defend in the monthly figure once the first signature chose it, before A17 reads it back", async () => {
    const w = founded([OWN, EDGE], { sha: "a".repeat(64), noReadback: true });
    await w.cmd("plan");
    const text = w.text() + w.errors();
    expect(text).toContain("A17 is not finished yet. Your terminal check has not read your signature back.");
    expect(text).toMatch(/About \$[0-9.]+ a month including Defend\./);
    expect(text).not.toContain("only if you turn it on");
  });
});

const changedDefend = (from: string, to: string) => {
  const text = CURRENT_DEFEND.toString();
  if (!text.includes(from)) throw new Error("missing template fixture field");
  return Buffer.from(text.replace(from, to));
};
it.each([
  ["pre-peering release", { defendTemplate: changedDefend("  HubPeeringId:", "  OtherPeerId:") }],
  [
    "peering only at activation",
    {
      defendTemplate: changedDefend(
        "  HasClusterNetwork: !Equals [!Ref Hosting, eks]",
        "  HasClusterNetwork: !And [!Condition DefendActive, !Equals [!Ref Hosting, eks]]",
      ),
    },
  ],
  [
    "late verifier subnets",
    {
      defendTemplate: changedDefend(
        "  VerifierSubnetIds:\n    Condition: PrivateRoutes",
        "  VerifierSubnetIds:\n    Condition: DefendActive",
      ),
    },
  ],
  ["wrong peer output", { defendTemplate: changedDefend("    Value: !Ref HubPeering", "    Value: !Ref DefendVpc") }],
  ["literal peer name", { defendTemplate: changedDefend("    Value: !Ref HubPeering", "    Value: HubPeering") }],
  [
    "wrong verifier source",
    {
      defendTemplate: changedDefend(
        "    Value: !Ref VerifierSecurityGroup",
        "    Value: !Ref StsEndpointSecurityGroup",
      ),
    },
  ],
  ["missing return route", { defendTemplate: changedDefend("  ReturnRoute1:", "  OtherRoute:") }],
  ["unread template", { mountedTemplate: null }],
  ["changed signed bytes", { mountedTemplate: Buffer.concat([CURRENT_DEFEND, Buffer.from("\n")]) }],
  ["malformed template", { defendTemplate: Buffer.from("Resources: [") }],
] as const)("refuses EKS before the first draft even with an applier archive for %s", async (_, files) => {
  const staged = { plan: { state: "archives" } as DefendPlanAnswer, calls: [] as string[] };
  const w = founded([OWN], {
    hasBase: true,
    staged,
    network: defendNetworkFixture({ account: ACCOUNT, region: REGION, install: INSTALL, cluster: ANSWERS.cluster }),
    ...files,
  });
  expect(await w.cmd("defend", "on", "--region", REGION)).toBe(65);
  expect(w.errors()).toContain("Upgrade Warden before enabling Defend");
  expect(staged.calls).toEqual([]);
  expect(w.calls.some((c) => c.service === "signer")).toBe(false);
});
it("reads the prepared EKS rule before signing archives and rechecks it before confirming activation", async () => {
  const network = defendNetworkFixture({
    account: ACCOUNT,
    region: REGION,
    install: INSTALL,
    cluster: ANSWERS.cluster,
  });
  network.clusterGroup.IpPermissions = [];
  const staged = { plan: { state: "archives" } as DefendPlanAnswer, calls: [] as string[] };
  const release = "a".repeat(64);
  const access = new Map<string, KubeObject>();
  const w = founded([OWN], { hasBase: true, network, staged, sha: release, access });
  const scope = {
    clusterArn: OWN,
    installId: INSTALL,
    release,
    vpcId: network.parameters.HubVpcId,
    apiGroup: network.api,
    s3PrefixList: "pl-01234567",
    verifier: false,
  };
  const review = embeddedNetworkStack(scope);
  const groups = {
    NodeSecurityGroupId: "sg-00000011",
    HandsSecurityGroupId: "sg-00000012",
    ConsoleSecurityGroupId: "sg-00000013",
    AlbSecurityGroupId: "sg-00000014",
    ChecksSecurityGroupId: "sg-00000015",
  };
  const receipt = JSON.stringify({
    ...scope,
    network_sha256: review.sha256,
    rules_verified_at: "2026-10-20T10:00:00.000Z",
    stack: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${review.name}/00000000-0000-4000-8000-000000000098`,
    groups,
    rules: ["node", "hands"].map((caller, i) => ({
      caller,
      source: i === 0 ? groups.NodeSecurityGroupId : groups.HandsSecurityGroupId,
      destination: scope.apiGroup,
      owner: ACCOUNT,
      ruleId: "sgr-0000000" + i,
      direction: "ingress",
      protocol: "tcp",
      port: 443,
    })),
    subnets: network.endpoint.resourcesVpcConfig.subnetIds,
    endpoints: [
      {
        subnet: network.eni.SubnetId,
        address: network.eni.PrivateIpAddress,
        interface: network.eni.NetworkInterfaceId,
      },
    ],
  });
  expect(verifiedNetworkReceipt(receipt, OWN, INSTALL, release)?.verifier).toBe(false);
  writeFileSync(join(w.dir, "install-id"), INSTALL);
  writeFileSync(join(w.dir, "eks-network-" + INSTALL + ".receipt.json"), receipt);
  const on = () => w.cmd("defend", "on", "--region", REGION);
  expect(await on()).not.toBe(0);
  for (const word of [REGION, network.api, network.source, "TCP 443", "warden defend on"])
    expect(w.errors()).toContain(word);
  expect(staged.calls).toEqual(["defend.plan"]);
  expect(w.calls.some((c) => c.service === "signer")).toBe(false);
  staged.plan = { state: "complete" };
  expect(await on()).not.toBe(0);
  expect(w.text()).not.toContain("CloudFormation confirmed");
  network.clusterGroup.IpPermissions = [network.ingress];
  network.parameters.DeploymentStage = "active";
  network.resident.DefendEnabled = "yes";
  network.resident.VerifierSecurityGroupId = network.source;
  expect(await on()).not.toBe(0);
  expect(w.errors()).toContain("setup eks-access");
  const seed = eksAccessManifest(chart.tgz, chart.tgzSha256, INSTALL, "1.35");
  writeFileSync(join(w.dir, eksAccessFile(INSTALL)), seed);
  accessReceipts(w.dir, OWN, eksAccessSha256(seed)).offer();
  const add = (...args: string[]) => w.cmd("eks-access", "--region", REGION, ...args);
  expect(await add(), w.errors()).toBe(0);
  const digest = /--plan-sha ([0-9a-f]{64})/.exec(w.text())?.[1];
  if (!digest) throw new Error("No Defend manifest review.");
  expect(await add("--plan-sha", "0".repeat(64))).not.toBe(0);
  expect(access.size).toBe(0);
  expect(await add("--plan-sha", digest), w.errors()).toBe(0);
  expect(access.size).toBe(4);
  const saved = reviewedAccess(w.dir);
  expect(saved?.original).toBe(seed);
  expect(saved?.manifest).toContain("wardensec-defend-guard");
  expect(await on(), w.errors()).toBe(0);
  expect(w.text()).toContain("CloudFormation confirmed");
  for (const [key, obj] of [...access]) {
    access.delete(key);
    expect(await on(), key).not.toBe(0);
    expect(w.text()).not.toContain("CloudFormation confirmed");
    access.set(key, obj);
  }
});
