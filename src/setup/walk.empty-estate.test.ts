import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assert, describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { outsideCommands, PINNED } from "../../tools/pinned.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { AWS_RETRY, AwsCallError, type CredentialSnapshot } from "../install/aws-call.js";
import { markerKey, markerValue, windowPolicySets } from "../install/deploy-window.js";
import { stockKey } from "../release/stock.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_BUCKET } from "./__fixtures__/bootstrap-estate.js";
import { sdkLoader } from "./__fixtures__/sdk.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import { type A02Values, bootstrapPortOf, readA02Values, walkA02 } from "./a02.js";
import { readStockRow, walkA03 } from "./a03.js";
import { Answers } from "./answers.js";
import { BOOTSTRAP_ACTIONS, BOOTSTRAP_READ_ACTIONS } from "./bootstrap/door.js";
import { catalogueSha256 } from "./catalogue.js";
import { objectSha256 } from "./code-signing.js";
import { hubPrivateDnsServices } from "./cost.js";
import { BOOTSTRAP_MFA_ENV, CREDENTIALS_PKG, SESSION_EXPIRES_ENV } from "./credentials.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { dnsChangeJournal } from "./dns-change-journal.js";
import type { SetupPrompt } from "./interactive.js";
import { JournalLine } from "./journal.js";
import { TRUST_ROOT_ENV } from "./launcher-trust.js";
import { isIamUser, OPERATOR_ROLE_NAMES } from "./operator-roles.js";
import { readReleaseFileSha256, readReleaseVersions, releaseLocation } from "./release.js";

// A first install, from an account with nothing in it, through the real dispatcher and this release's own act
// catalogue (A00 to A03). No fixture answers R0: A01 is held to the release the launcher verified while there is no
// base stack and no stock, and to the release bucket's stock once A03 has put it there. Only AWS is replaced, by an
// estate whose stacks and objects are made by the acts themselves; the terminal is a script.

const enc = (s: string) => new TextEncoder().encode(s);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const b64 = (b: Uint8Array) => createHash("sha256").update(b).digest("base64");

const REGION = "eu-central-1";
const ADMIN = `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com`;
const INSTALLER = `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Wardensec-Installer/you@example.com`;
const NODE_SUBNET = "subnet-0123456789abcdef1";
const VPC = "vpc-0123456789abcdef0";

// The release directory the launcher mounted: the two bootstrap templates, the gate zip and the zips later acts load
// or sign are the release's own bytes; every other file in the sample release is an image layout, which stocking
// leaves to the registry.
const ZIPS = [
  "wardensec-gate.zip",
  "wardensec-signer.zip",
  "wardensec-verifier.zip",
  "wardensec-fence-writer.zip",
] as const;
const FILES: Record<string, Uint8Array> = {
  "wardensec-base.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base\nResources: {}\n"),
  "wardensec-base-sign-in.yaml": enc("Resources: {}\n"),
  "wardensec-boundaries.yaml": enc("Resources: {}\n"),
  "wardensec-base-deploy.yaml": enc(
    "AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy\nResources: {}\n",
  ),
  "wardensec-base-deploy-ecs.yaml": enc(
    "AWSTemplateFormatVersion: '2010-09-09'\nDescription: Fargate base deploy\nResources: {}\n",
  ),
  "wardensec-release.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: store\nResources: {}\n"),
  "wardensec-gate.yaml": readFileSync("infra/cloudformation/wardensec-gate.yaml"),
  ...Object.fromEntries(ZIPS.map((z) => [z, enc(`PK ${z}`)])),
};
const RELEASE_TXT = enc("wardensec-release 15\nrelease v1.4.2\nend\n");
const RELEASE_JSON = enc('{"v":2,"release":"v1.4.2"}');

function releaseDir() {
  const base = verifiedWith({
    "wardensec-base.yaml": { bytes: FILES["wardensec-base.yaml"] as Uint8Array, delivery: ["inline"] },
    "wardensec-base-sign-in.yaml": { bytes: FILES["wardensec-base-sign-in.yaml"] as Uint8Array, delivery: ["inline"] },
    "wardensec-boundaries.yaml": { bytes: FILES["wardensec-boundaries.yaml"] as Uint8Array, delivery: ["inline"] },
    "wardensec-base-deploy.yaml": { bytes: FILES["wardensec-base-deploy.yaml"] as Uint8Array, delivery: ["inline"] },
    "wardensec-base-deploy-ecs.yaml": {
      bytes: FILES["wardensec-base-deploy-ecs.yaml"] as Uint8Array,
      delivery: ["inline"],
    },
    "wardensec-release.yaml": { bytes: FILES["wardensec-release.yaml"] as Uint8Array, delivery: ["inline"] },
    "wardensec-gate.yaml": { bytes: FILES["wardensec-gate.yaml"] as Uint8Array, delivery: ["bucket"] },
    ...Object.fromEntries(ZIPS.map((z) => [z, { bytes: FILES[z] as Uint8Array, delivery: ["bucket" as const] }])),
  });
  const verified = {
    ...base,
    release_sha256: sha(RELEASE_TXT),
    manifest: {
      ...base.manifest,
      files: Object.fromEntries(
        Object.entries(base.manifest.files).map(([n, f]) => [
          n,
          FILES[n] !== undefined ? f : { ...f, delivery: ["registry" as const] },
        ]),
      ),
    },
  };
  return {
    release: { verified, read: (n: string) => FILES[n] ?? null },
    bytes: {
      text: RELEASE_TXT,
      json: RELEASE_JSON,
      sigs: [
        { file: "release.txt" as const, kid: "wdr-0000000000000000", bytes: enc("sig") },
        { file: "index.txt" as const, kid: "wdr-0000000000000000", bytes: enc("index sig") },
      ],
      roots: [],
      indexes: [{ serial: 2, bytes: enc("index 2") }],
    },
  };
}
const DIR = releaseDir();
const RELEASE = DIR.release.verified.text.release;
const RELEASE_SHA = DIR.release.verified.release_sha256;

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

/**
 * The account: the bootstrap tree's estate (stacks from executed change sets, one versioned add-only bucket), the
 * cluster and its network as reads, and who is acting. The administrator may put nothing into the release bucket once
 * A02 has removed their session from the base; the installer may stock it. Neither holds s3:ListBucket on it, the
 * installer by the base's own policy, so to the installer a key that is not there answers 403, as S3 answers it (a
 * HEAD has no error body, so its 403 is Forbidden).
 */
interface EstateOptions {
  bootstrap?: Parameters<typeof bootstrapEstate>[0];
  caller?: string;
  credential?: Record<string, unknown>;
  sdkBootstrap?: boolean;
  sourceSdk?(handlers: Record<string, (input: Record<string, unknown>) => unknown>): void;
  windowSdk?(handlers: Record<string, (input: Record<string, unknown>) => unknown>): void;
}

function account(opts: EstateOptions, window: WindowWorld) {
  // This file's sample release predates the applier, so the fuse lock's bucket stands from the gate on.
  const e = bootstrapEstate({
    ...opts.bootstrap,
    eksAudit: true,
    journalClock: () => window.nowMs,
    artifactsAtGate: true,
  });
  e.home(REGION);
  const state = { who: opts.caller ?? ADMIN };
  const body = (bytes: Uint8Array) => ({
    transformToByteArray: () => Promise.resolve(bytes),
    transformToString: () => Promise.resolve(new TextDecoder().decode(bytes)),
  });
  const estate = (service: string, action: string) => (input: Record<string, unknown>) =>
    e.aws.call(service as never, action, input, { parse: (v: unknown) => v } as never);
  const handlers: Record<string, (input: Record<string, unknown>) => unknown> = {
    "sns:ListSubscriptionsByTopic": ({ TopicArn }) => {
      const endpoint = e.stacks.get("wardensec-gate")?.parameters.PagerEmail;
      return {
        Subscriptions: endpoint
          ? [
              {
                Protocol: "email",
                Endpoint: endpoint,
                SubscriptionArn: `${TopicArn}:11111111-1111-4111-8111-111111111111`,
              },
            ]
          : [],
      };
    },
    "cloudformation:DescribeStacks": estate("cloudformation", "DescribeStacks"),
    "cloudformation:DescribeStackEvents": estate("cloudformation", "DescribeStackEvents"),
    "cloudformation:GetTemplate": estate("cloudformation", "GetTemplate"),
    "logs:DescribeResourcePolicies": estate("logs", "DescribeResourcePolicies"),
    "cloudtrail:DescribeTrails": () => ({ trailList: [] }),
    "s3:HeadObject": (input) => {
      if (input.ExpectedBucketOwner !== ESTATE_ACCOUNT) throw new AwsCallError("s3", "HeadObject", "AccessDenied", 403);
      if (state.who === INSTALLER && !e.objects.has(String(input.Key)))
        throw new AwsCallError("s3", "HeadObject", "Forbidden", 403);
      return estate("s3", "HeadObject")(input);
    },
    "s3:GetObject": (input) => {
      if (
        (input.Key === "fuse-lock/eks.json" || input.Key === "fuse-lock/ecs.json") &&
        String(input.Bucket ?? "").startsWith(`wardensec-templates-${ESTATE_ACCOUNT}-`) &&
        input.ExpectedBucketOwner === ESTATE_ACCOUNT &&
        state.who !== INSTALLER
      )
        return estate("s3", "GetObject")(input);
      if (
        input.Key === "deploy-window.json" &&
        input.Bucket === ESTATE_BUCKET &&
        input.ExpectedBucketOwner === ESTATE_ACCOUNT &&
        state.who !== INSTALLER
      )
        return estate("s3", "GetObject")(input);
      if (input.ExpectedBucketOwner !== ESTATE_ACCOUNT || input.Bucket !== ESTATE_BUCKET)
        throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
      const o = e.objects.get(String(input.Key));
      if (o === undefined) {
        if (state.who === INSTALLER) throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
        throw new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
      }
      return { Body: body(o.bytes), VersionId: o.version };
    },
    "s3:ListObjectsV2": estate("s3", "ListObjectsV2"),
    "s3:PutObject": (input) => {
      if (state.who !== INSTALLER) return estate("s3", "PutObject")(input);
      const key = String(input.Key);
      if (input.ExpectedBucketOwner !== ESTATE_ACCOUNT || input.Bucket !== ESTATE_BUCKET)
        throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
      if (e.objects.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      const bytes = input.Body as Uint8Array;
      if (b64(bytes) !== input.ChecksumSHA256) throw new AwsCallError("s3", "PutObject", "BadDigest", 400);
      const version = `v${e.objects.size + 1}`;
      e.objects.set(key, { bytes, checksum: b64(bytes), version, sse: "AES256" });
      return { VersionId: version };
    },
    "iam:GetRole": ({ RoleName }) => {
      if (isIamUser(opts.caller ?? ADMIN) && OPERATOR_ROLE_NAMES.some((name) => name === RoleName)) {
        return {
          Role: {
            Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/${String(RoleName)}`,
            RoleName,
            AssumeRolePolicyDocument: encodeURIComponent(
              JSON.stringify({
                Statement: [{ Effect: "Allow", Principal: { AWS: opts.caller ?? ADMIN }, Action: "sts:AssumeRole" }],
              }),
            ),
          },
        };
      }

      if ((opts.bootstrap?.heldRoles ?? []).includes(String(RoleName)))
        return { Role: { Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/${String(RoleName)}`, RoleName } };
      if (opts.sdkBootstrap && RoleName === "Wardensec-Deploy" && e.stacks.has("wardensec-base")) {
        return {
          Role: {
            Arn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`,
            RoleId: "AROAFIXTURE123",
            Tags: [...window.tags].map(([Key, Value]) => ({ Key, Value })),
          },
        };
      }
      throw new AwsCallError("iam", "GetRole", "NoSuchEntity", 404);
    },
    "iam:ListRoles": () => ({
      Roles: [
        { RoleName: "AWSReservedSSO_Admin_0123456789abcdef", Path: "/aws-reserved/sso.amazonaws.com/eu-west-1/" },
      ],
      IsTruncated: false,
    }),
    "eks:DescribeCluster": () => ({
      cluster: {
        name: "demo-cluster",
        version: "1.32",
        arn: `arn:aws:eks:${REGION}:${ESTATE_ACCOUNT}:cluster/demo-cluster`,
        accessConfig: { authenticationMode: "API" },
        resourcesVpcConfig: {
          vpcId: VPC,
          clusterSecurityGroupId: "sg-0123456789abcdef0",
          subnetIds: [NODE_SUBNET],
          endpointPrivateAccess: true,
        },
      },
    }),
    "eks:DescribeAddon": (input) => {
      if (input.addonName !== "vpc-cni")
        throw new AwsCallError("eks", "DescribeAddon", "ResourceNotFoundException", 404);
      return { addon: { addonName: "vpc-cni", configurationValues: '{"enableNetworkPolicy":"true"}' } };
    },
    "ec2:DescribeSubnets": () => ({
      Subnets: [
        {
          SubnetId: NODE_SUBNET,
          VpcId: VPC,
          CidrBlock: "10.0.128.0/20",
          AvailabilityZone: "eu-central-1a",
          MapPublicIpOnLaunch: false,
        },
      ],
    }),
    "ec2:DescribeRouteTables": () => ({
      RouteTables: [
        {
          RouteTableId: "rtb-0abcdef012345678b",
          Associations: [{ SubnetId: NODE_SUBNET }],
          Routes: [{ DestinationCidrBlock: "0.0.0.0/0", NatGatewayId: "nat-0123456789abcdef0", State: "active" }],
        },
      ],
    }),
    "ec2:DescribeNatGateways": () => ({
      NatGateways: [
        {
          NatGatewayId: "nat-0123456789abcdef0",
          State: "available",
          NatGatewayAddresses: [{ PublicIp: "198.51.100.10" }],
        },
      ],
    }),
    "ec2:DescribeManagedPrefixLists": () => ({
      PrefixLists: [{ PrefixListId: "pl-6ea54007", PrefixListName: `com.amazonaws.${REGION}.s3`, OwnerId: "AWS" }],
    }),
    "organizations:DescribeOrganization": () => {
      throw new AwsCallError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException", 400);
    },
  };
  if (opts.sdkBootstrap) {
    const windowHandlers = window.sdk();
    opts.windowSdk?.(windowHandlers);
    for (const [service, action] of [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS]) {
      const key = `${service}:${action}`;
      handlers[key] ??= windowHandlers[key] ?? estate(service, action);
    }
  }
  opts.sourceSdk?.(handlers);
  const sdk = sdkLoader(handlers);
  let resolved = 0;
  const credentials = new Map<string, CredentialSnapshot | undefined>();
  const loader = async (pkg: string): Promise<unknown> => {
    const spec = await sdk.loader(pkg);
    if (pkg === CREDENTIALS_PKG && opts.credential !== undefined) {
      return {
        fromNodeProviderChain: () => () => {
          resolved += 1;
          return Promise.resolve(opts.credential);
        },
      };
    }
    const className = ["STSClient", "IAMClient", "CloudFormationClient", "S3Client"].find(
      (name) => typeof Reflect.get(spec as object, name) === "function",
    );
    if (className === undefined) return spec;
    const clientKey: string = className;
    const Client = Reflect.get(spec as object, clientKey) as new (config: unknown) => object;
    return new Proxy(spec as object, {
      get(target, name) {
        if (name !== className) return Reflect.get(target, name);
        return class extends Client {
          constructor(config: { credentials?: CredentialSnapshot }) {
            super(config);
            credentials.set(clientKey, config.credentials);
          }
          send(command: unknown) {
            if (className === "STSClient") return Promise.resolve({ Arn: state.who, Account: ESTATE_ACCOUNT });
            return Reflect.get(Client.prototype, "send").call(this, command);
          }
        };
      },
    });
  };
  // The same reads and writes as one AWS door, for the acts this file performs without the walk.
  const door = recordingAws(Object.fromEntries(Object.entries(handlers).map(([k, h]) => [k, (i) => h(i)])));
  return { e, state, loader, door, credentials, sdkCalls: sdk.calls, resolves: () => resolved };
}

// The terminal: answers in order, and fails rather than inventing one.
function scripted(answers: readonly string[]): SetupPrompt & { asked: string[] } {
  const asked: string[] = [];
  let at = 0;
  return {
    asked,
    ask(question: string): Promise<string> {
      asked.push(question);
      const answer = answers[at];
      at += 1;
      if (answer === undefined) return Promise.reject(new Error(`setup asked "${question}" and the script ended`));
      return Promise.resolve(answer);
    },
    close(): void {
      /* nothing to close */
    },
  };
}

const full = buildCatalogue({ release: RELEASE });

function harness(opts: EstateOptions = {}) {
  const dir = makeTempDir("warden-empty-");
  const answers = isIamUser(opts.caller ?? ADMIN) ? { ...ANSWERS, operatorRoles: "existing" } : ANSWERS;
  writeFileSync(join(dir, "answers.json"), JSON.stringify(answers), "utf8");
  const body = {
    v: 1 as const,
    release: RELEASE,
    acts: full.acts.filter((a) => ["A00", "A01", "A02", "A03"].includes(a.id)),
  };
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  const window = new WindowWorld(ESTATE_ACCOUNT);
  const a = account(opts, window);
  let out: string[] = [];
  let err: string[] = [];
  const run = async (argv: readonly string[], over: Partial<SetupDeps> = {}) => {
    out = [];
    err = [];
    const code = await setupDispatch(
      [
        "setup",
        ...argv,
        "--journal",
        dir,
        "--steps",
        acts,
        "--capabilities",
        "tools/__fixtures__/capabilities.golden.json",
      ],
      {
        env: { AWS_REGION: REGION, AWS_PROFILE: "example" },
        stdout: (s) => void out.push(s),
        stderr: (s) => void err.push(s),
        exists: () => false,
        isTTY: false,
        // Inside the session the fake SDK chain hands out, which expires at 18:00 UTC that day.
        now: () => Date.parse("2026-10-23T10:00:00.000Z"),
        loader: a.loader,
        sleep: () => Promise.resolve(),
        drawBytes: (n) =>
          opts.sdkBootstrap && n === 8 ? Uint8Array.of(0, 1, 2, 3, 26, 27, 28, 29) : new Uint8Array(n),
        releaseDir: () => DIR,
        bootstrap: (ctx) =>
          opts.sdkBootstrap
            ? bootstrapPortOf({
                ...ctx,
                releaseDir: DIR,
                loader: a.loader,
                now: () => window.nowMs,
                sleep: window.port().sleep,
              })
            : { aws: a.e.aws, window: window.port(), region: REGION, release: DIR.release },
        ...over,
      },
    );
    return { code, text: out.join(""), errors: err.join("") };
  };
  const journal = () =>
    (existsSync(join(dir, "journal.ndjson")) ? readFileSync(join(dir, "journal.ndjson"), "utf8") : "")
      .split("\n")
      .filter((l) => l !== "")
      .map((l) => JournalLine.parse(JSON.parse(l)));
  return { ...a, dir, run, journal, window };
}

const lineOf = (text: string, id: string): string =>
  text.split("\n").find((l) => l.startsWith(`  ${id}  `)) ?? `(no line for ${id})`;

describe("a first install from an empty environment, at the terminal", () => {
  it("plans IAM-user role creation without Identity Center, disclosing the exact-user MFA trust (E3)", async () => {
    const h = harness({ caller: "arn:aws:iam::111122223333:user/installer" });
    writeFileSync(join(h.dir, "answers.json"), JSON.stringify({ ...ANSWERS, operatorRoles: "create" }), "utf8");
    const result = await h.run(["show", "--step", "A02"], { isTTY: true, prompt: () => scripted([]) });
    expect(result.errors).not.toContain("IAM_USER_PEOPLE_ROLES");
    expect(result.text).toContain("arn:aws:iam::111122223333:user/installer");
    expect(result.text).toContain("MultiFactorAuthPresent");
    expect(h.e.stacks.size).toBe(0);
    expect(h.journal().some(({ event }) => event === "approved")).toBe(false);
  });

  it.each([{ argv: ["go"] }, { argv: [] }])(
    "names all denied inventory reads before approval ($argv)",
    async ({ argv }) => {
      const asked = scripted([]);
      const attempted = new Set<string>();
      const denied = ["wardensec-applier", "wardensec-base-deploy"];
      const h = harness({
        sourceSdk(handlers) {
          const describe = handlers["cloudformation:DescribeStacks"];
          handlers["cloudformation:DescribeStacks"] = (input) => {
            const name = String(input.StackName);
            attempted.add(name);
            if (denied.includes(name)) throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
            return describe?.(input);
          };
        },
      });
      const result = await h.run(argv, { isTTY: true, stdoutIsTTY: true, prompt: () => asked });
      expect(result.errors).toContain("SOURCE_READ_DENIED");
      for (const name of denied) {
        expect(attempted.has(name), name).toBe(true);
        expect(result.errors).toContain("cloudformation:DescribeStacks for " + name + " was denied");
      }
      for (const name of [
        "wardensec-base",
        "wardensec-base-sign-in",
        "wardensec-boundaries",
        "wardensec-release",
        "wardensec-gate",
        "wardensec-hub",
      ])
        expect(attempted.has(name), name).toBe(true);
      expect(asked.asked).toEqual([]);
      expect(h.journal().some(({ event }) => event === "approved")).toBe(false);
      expect(h.e.stacks.size).toBe(0);
    },
  );

  const inventory = [
    "wardensec-base",
    "wardensec-base-sign-in",
    "wardensec-base-deploy",
    "wardensec-boundaries",
    "wardensec-release",
    "wardensec-gate",
    "wardensec-hub",
    "wardensec-applier",
  ];

  it.each(inventory.flatMap((stack) => [true, false].map((key) => ({ stack, key }))))(
    "names a denied $stack read before approval (long-term key: $key)",
    async ({ stack, key }) => {
      const h = harness({
        ...(key
          ? {
              caller: `arn:aws:iam::${ESTATE_ACCOUNT}:user/installer`,
              credential: { accessKeyId: "AKIAFIXTUREKEY", secretAccessKey: "fixture-secret" },
            }
          : {}),
        sourceSdk(handlers) {
          const describe = handlers["cloudformation:DescribeStacks"];
          handlers["cloudformation:DescribeStacks"] = (input) => {
            if (input.StackName === stack)
              throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
            return describe?.(input);
          };
        },
      });
      const prompt = scripted([]);
      const result = await h.run(["go"], {
        env: { AWS_REGION: REGION, AWS_PROFILE: "example", WARDEN_SETUP_RUN: "tmp.source:plan" },
        isTTY: true,
        stdoutIsTTY: true,
        prompt: () => prompt,
      });
      expect(result.code, result.errors).toBe(key ? 72 : 65);
      expect(result.errors).toContain(`cloudformation:DescribeStacks for ${stack} was denied`);
      expect(result.errors.replace(/\s+/g, " ")).toContain(key ? "needs an authenticated IAM MFA session" : "setup go");
      expect(prompt.asked).toEqual([]);
    },
  );

  const retryableReads = [
    ["Throttling", 429],
    ["ServiceUnavailable", 503],
    ["TimeoutError", 0],
    ["ECONNRESET", 0],
  ] as const;

  it.each(
    inventory.flatMap((stack) =>
      [...retryableReads, ["InvalidResponse", null] as const].flatMap(([failure, status]) =>
        [[], ["go"]].map((argv) => ({ stack, failure, status, argv })),
      ),
    ),
  )("holds an unread $stack after $failure ($argv)", async ({ stack, failure, status, argv }) => {
    const h = harness({
      sourceSdk(handlers) {
        const describe = handlers["cloudformation:DescribeStacks"];
        handlers["cloudformation:DescribeStacks"] = (input) => {
          if (input.StackName !== stack) return describe?.(input);
          if (status === null) return { Stacks: [] };
          throw new AwsCallError("cloudformation", "DescribeStacks", failure, status);
        };
      },
    });
    const prompt = scripted([]);
    const random = vi.spyOn(Math, "random").mockReturnValue(0);
    const result = await h
      .run(argv, { isTTY: true, stdoutIsTTY: true, prompt: () => prompt })
      .finally(() => random.mockRestore());
    expect(result.code, result.errors).toBe(65);
    expect(result.errors).toContain("SOURCE_READ_UNREAD");
    expect(result.errors).toContain(stack);
    expect(result.errors).toContain(failure);
    expect(result.errors).toMatch(/Nothing was approved or changed/);
    expect(prompt.asked).toEqual([]);
    expect(h.e.stacks.size).toBe(0);
  });

  it.each(
    inventory.flatMap((stack) =>
      retryableReads.flatMap(([failure, status]) => [[], ["go"]].map((argv) => ({ stack, failure, status, argv }))),
    ),
  )(
    "allows a conclusive $stack read on the last retry after $failure ($argv)",
    async ({ stack, failure, status, argv }) => {
      let attempts = 0;
      const h = harness({
        sourceSdk(handlers) {
          const describe = handlers["cloudformation:DescribeStacks"];
          handlers["cloudformation:DescribeStacks"] = (input) => {
            if (input.StackName === stack && ++attempts < AWS_RETRY.maxAttempts)
              throw new AwsCallError("cloudformation", "DescribeStacks", failure, status);
            return describe?.(input);
          };
          handlers["ec2:DescribeRegions"] = () => ({ Regions: [{ RegionName: REGION }] });
          const cidr = "10.0.0.0/16";
          const group = "sg-0123456789abcdef0";
          handlers["ec2:DescribeVpcs"] = () => ({
            Vpcs: [{ VpcId: VPC, CidrBlockAssociationSet: [{ CidrBlock: cidr }] }],
          });
          handlers["ec2:DescribeAddresses"] = () => ({ Addresses: [] });
          handlers["ec2:DescribeVpcEndpoints"] = () => ({
            VpcEndpoints: [...hubPrivateDnsServices(REGION)].map((service, i) => ({
              VpcEndpointId: `vpce-${i.toString(16).padStart(17, "0")}`,
              VpcId: VPC,
              ServiceName: `com.amazonaws.${REGION}.${service}`,
              VpcEndpointType: "Interface",
              State: "available",
              PrivateDnsEnabled: true,
              PolicyDocument: JSON.stringify({
                Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
              }),
              Groups: [{ GroupId: group }],
            })),
          });
          handlers["ec2:DescribeSecurityGroups"] = () => ({
            SecurityGroups: [{ GroupId: group, IpPermissions: [{ IpProtocol: "-1", IpRanges: [{ CidrIp: cidr }] }] }],
          });
        },
      });
      const prompt = scripted(["q"]);
      const random = vi.spyOn(Math, "random").mockReturnValue(0);
      const result = await h
        .run(argv, { isTTY: true, stdoutIsTTY: true, prompt: () => prompt })
        .finally(() => random.mockRestore());
      expect(attempts).toBeGreaterThanOrEqual(AWS_RETRY.maxAttempts);
      expect(result.errors).not.toContain("SOURCE_READ_UNREAD");
      expect(
        prompt.asked.some((question) =>
          argv.length === 0 ? question.startsWith("Type approve") : question.startsWith("Approve:"),
        ),
        result.errors,
      ).toBe(true);
      expect(h.e.stacks.size).toBe(0);
    },
  );

  it("asks the launcher to authenticate only an IAM source denied a required read", async () => {
    const h = harness({
      caller: `arn:aws:iam::${ESTATE_ACCOUNT}:user/installer`,
      credential: { accessKeyId: "AKIAFIXTUREKEY", secretAccessKey: "fixture-secret" },
      sourceSdk(handlers) {
        const describe = handlers["cloudformation:DescribeStacks"];
        handlers["cloudformation:DescribeStacks"] = (input) => {
          if (input.StackName === "wardensec-applier")
            throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
          return describe?.(input);
        };
      },
    });
    const prompt = scripted([]);
    const env = { AWS_REGION: REGION, AWS_PROFILE: "example", WARDEN_SETUP_RUN: "tmp.source:plan" };
    const options = { isTTY: true, stdoutIsTTY: true, prompt: () => prompt };
    const read = await h.run(["go"], { ...options, env });
    expect(read.code, read.errors).toBe(72);
    expect(read.errors).toContain("cloudformation:DescribeStacks for wardensec-applier was denied");
    expect(read.errors.replace(/\s+/g, " ")).toContain("needs an authenticated IAM MFA session before the plan");
    const noDevice = await h.run(["go"], { ...options, env: { ...env, WARDEN_MFA_DEVICE_PROBLEM: "missing" } });
    expect(noDevice.code, noDevice.errors).toBe(65);
    expect(noDevice.errors).toContain("cloudformation:DescribeStacks for wardensec-applier was denied");
    expect(noDevice.errors).toMatch(/^INSTALLER_MFA: The selected IAM user has no MFA device/m);
    expect(noDevice.errors).toMatch(/Next:\n {2}warden .*setup go/m);
    expect(prompt.asked).toEqual([]);
    expect(h.e.stacks.size).toBe(0);
  });

  it("stops before approval when a required read is still denied with a launcher MFA session", async () => {
    const key = "ASIAFIXTUREKEY";
    const h = harness({
      caller: `arn:aws:iam::${ESTATE_ACCOUNT}:user/installer`,
      credential: { accessKeyId: key, secretAccessKey: "fixture-secret", sessionToken: "fixture-session" },
      sourceSdk(handlers) {
        const describe = handlers["cloudformation:DescribeStacks"];
        handlers["cloudformation:DescribeStacks"] = (input) => {
          if (input.StackName === "wardensec-applier")
            throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
          return describe?.(input);
        };
      },
    });
    const prompt = scripted([]);
    const result = await h.run(["go"], {
      env: {
        AWS_REGION: REGION,
        AWS_PROFILE: "warden-session",
        AWS_SHARED_CREDENTIALS_FILE: "/session/credentials",
        AWS_CONFIG_FILE: "/session/config",
        WARDEN_SETUP_RUN: "tmp.source:plan",
        [SESSION_EXPIRES_ENV]: "2026-10-23T11:00:00Z",
        [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}`,
        [BOOTSTRAP_MFA_ENV]: createHash("sha256").update(key).digest("hex"),
      },
      isTTY: true,
      stdoutIsTTY: true,
      prompt: () => prompt,
    });
    expect(result.code, result.errors).toBe(65);
    expect(result.errors).toContain("cloudformation:DescribeStacks for wardensec-applier was denied");
    expect(result.errors.replace(/\s+/g, " ")).toContain("The source identity needs read access");
    expect(result.errors).toContain("setup go");
    expect(prompt.asked).toEqual([]);
    expect(h.e.stacks.size).toBe(0);
  });

  it("finds a foreign bootstrap name in the source survey before a walk prompt", async () => {
    const h = harness();
    h.e.stacks.set("wardensec-base", { status: "CREATE_COMPLETE", outputs: {}, parameters: {} });
    const prompt = scripted([]);
    const result = await h.run([], { isTTY: true, stdoutIsTTY: true, prompt: () => prompt });
    expect(result.code, result.errors).toBe(65);
    expect(result.errors).toContain("BOOTSTRAP_STACK_EXISTS");
    expect(result.errors).toContain("wardensec-base exists");
    expect(prompt.asked).toEqual([]);
  });

  it("walks A00 through A03 with no fixture answering R0", async () => {
    const h = harness();
    // The administrator: A00 and A01 read as done, A02 runs on the typed id, and A03 is refused by the bucket's own
    // policy once the administrator's session is removed from it.
    const first = scripted(["A02", "A02", "A02", "A02", "A02", "A02", "q"]);
    const one = await h.run(["--verbose"], { isTTY: true, prompt: () => first });
    expect(one.errors, one.text).toBe("");
    expect(one.code, one.errors || one.text).toBe(0);
    expect(lineOf(one.text, "A00")).toContain("done");
    expect(lineOf(one.text, "A01")).toContain("done");
    expect(one.text).toContain("NOW — A02");
    expect(first.asked.slice(0, 5).every((q) => q.startsWith("Type A02"))).toBe(true);
    expect(h.e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe("");
    expect(h.e.stacks.get("wardensec-gate")?.status).toBe("CREATE_COMPLETE");
    // A01's verification is the launcher's, recorded once in the journal by its release.txt hash.
    const recorded = h.journal().filter((l) => l.act_id === "A01" && l.event === "verified");
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).toMatchObject({ row: "R0", release_sha256: RELEASE_SHA });

    // The installer: A03 stocks the release, and R0 then reads the stock and holds it to the same release.
    h.state.who = INSTALLER;
    const preview = await h.run(["show", "--step", "A03"]);
    const id = /--plan-sha ([a-f0-9]{8})[a-f0-9]{56}/.exec(preview.text)?.[1];
    assert(id, preview.errors || preview.text);
    const second = scripted([id]);
    const two = await h.run(["--verbose"], { isTTY: true, prompt: () => second });
    expect(two.errors).toBe("");
    expect(two.code).toBe(0);
    expect(second.asked).toHaveLength(1);
    expect(second.asked[0]).toBe(`Approve: type ${id} `);
    expect(h.e.objects.has(stockKey(RELEASE_SHA))).toBe(true);
    expect(two.text).toContain("A03 is done");
    expect(two.text).toContain("Every step is done or skipped.");
    expect(h.journal().filter((l) => l.act_id === "A01" && l.event === "verified")).toHaveLength(1);
  });
});

// ECS hosting: the same A02 as EKS through the real setup entry, from saved ECS answers. It reads no
// cluster and makes the one install service, wardensec-gate, with Hosting=ecs and no Kubernetes half; no second
// service, no closer of its own.
describe("A02 with saved ECS answers, by show and do", () => {
  const ECS_ANSWERS = {
    v: 3,
    hosting: "ecs",
    region: REGION,
    zone: "wardensec.example.com",
    firstOperatorEmail: "you@example.com",
    stateRetentionDays: "30",
    watchScope: "this-account",
  };

  it("states the fixed-name limit on the A02 card", async () => {
    const h = harness();
    writeFileSync(join(h.dir, "answers.json"), JSON.stringify(ECS_ANSWERS), "utf8");
    const show = await h.run(["show", "--step", "A02"], {
      releaseDir: () => ({ ...DIR, bytes: { ...DIR.bytes, bootstrapEligible: true } }),
    });
    expect(show.code, show.errors).toBe(0);
    expect(show.text).toContain(
      "One AWS account holds one Warden install, in one Region, because its resource names are fixed.",
    );
  });

  it("stops before approval, with its code, when another install's roles hold the account", async () => {
    const h = harness({ bootstrap: { heldRoles: ["Wardensec-Deploy"] } });
    writeFileSync(join(h.dir, "answers.json"), JSON.stringify(ECS_ANSWERS), "utf8");
    const show = await h.run(["show", "--step", "A02"], {
      releaseDir: () => ({ ...DIR, bytes: { ...DIR.bytes, bootstrapEligible: true } }),
    });
    expect(show.code).not.toBe(0);
    const said = `${show.text}${show.errors}`;
    expect(said).toContain("A02 cannot run (BOOTSTRAP_ACCOUNT_HELD): role/Wardensec-Deploy exists in this account");
    expect(said).toContain(
      "One AWS account holds one Warden install, in one Region, because its resource names are fixed.",
    );
    expect(h.e.stacks.size).toBe(0);
  });

  it("makes the base, the store and the one install service with ECS hosting, reading no cluster", async () => {
    const h = harness({ sdkBootstrap: true });
    h.window.tags.set("wardensec:hosting", "ecs");
    writeFileSync(join(h.dir, "answers.json"), JSON.stringify(ECS_ANSWERS), "utf8");
    // The signed index admits the release, as the launcher's placement of it says (release-dir.ts).
    const eligible = { releaseDir: () => ({ ...DIR, bytes: { ...DIR.bytes, bootstrapEligible: true } }) };
    const show = await h.run(["show", "--step", "A02"], eligible);
    expect(show.errors, show.text).toBe("");
    expect(show.code).toBe(0);
    expect(show.text).toContain("ECS hosting: no cluster is read");
    expect(show.text).toMatch(/Hosting\s+ecs/);
    const sha = /Plan SHA-256 ([0-9a-f]{64})/.exec(show.text)?.[1];
    expect(sha).toBeDefined();
    expect(h.e.stacks.size).toBe(0);
    // A hash that is not the shown plan's executes nothing.
    const wrong = await h.run(["do", "--step", "A02", "--plan-sha", "0".repeat(64), "--yes"], eligible);
    expect(wrong.code).not.toBe(0);
    expect(h.e.stacks.size).toBe(0);

    const done = await h.run(["do", "--step", "A02", "--plan-sha", sha as string, "--yes"], eligible);
    // Without the index's admission, nothing is read or written.
    expect((await h.run(["show", "--step", "A02"])).errors).toContain("BOOTSTRAP_RELEASE_INELIGIBLE");
    expect(done.errors, done.text).toBe("");
    expect(done.code, done.text).toBe(0);
    expect(done.text).toContain("ECS foundations for");
    expect(done.text).toContain("A02 is done");
    expect(done.text).toContain("wardensec-gate-retire: published version unread.");
    expect(done.text).not.toContain("wardensec-gate-kube: published version");
    expect(done.text).not.toContain("wardensec-gate-retire-kube: published version");
    const gate = h.e.stacks.get("wardensec-gate");
    expect(gate?.status).toBe("CREATE_COMPLETE");
    expect(gate?.parameters).toMatchObject({
      Hosting: "ecs",
      ClusterName: "",
      ClusterSecurityGroupId: "",
      VpcId: "",
      PrivateSubnetIds: "",
      GateBootstrap: "yes",
    });
    expect(h.e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe("");
    expect(h.e.stacks.get("wardensec-base")?.parameters).not.toHaveProperty("EcsWindowCloser");
    expect([...h.e.stacks.keys()].sort()).toEqual([
      "wardensec-base",
      "wardensec-base-deploy",
      "wardensec-base-sign-in",
      "wardensec-boundaries",
      "wardensec-gate",
      "wardensec-release",
    ]);
    const firstTag = h.sdkCalls.findIndex((c) => c.service === "iam" && c.action === "TagRole");
    const firstShared = h.sdkCalls.findIndex((c) => c.service === "s3" && c.input.Key === "deploy-window.json");
    expect(firstTag).toBeGreaterThanOrEqual(0);
    expect(firstShared).toBeGreaterThan(firstTag);
    expect(existsSync(join(h.dir, `deploy-window-writes-aws-${ESTATE_ACCOUNT}`))).toBe(true);
    expect(h.window.leases()).toEqual([]);
    expect(h.window.attached.size).toBe(0);
    expect(h.sdkCalls.some((c) => c.service === "eks")).toBe(false);
  });
});

// ECS hosting reaches setup's own path: `setup plan` from saved ECS answers walks this release's whole catalogue, with
// A05e and A11e where EKS has A05 and A11, and asks nothing of a cluster.
describe("the ECS walk's plan, through the real setup entry", () => {
  it("lists the ECS steps in the walk's order, names A02 next, and reads no cluster", async () => {
    const h = harness();
    writeFileSync(
      join(h.dir, "answers.json"),
      JSON.stringify({
        v: 3,
        hosting: "ecs",
        region: REGION,
        zone: "wardensec.example.com",
        whereDnsLives: "elsewhere",
        firstOperatorEmail: "you@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
      }),
      "utf8",
    );
    const body = { v: 1 as const, release: RELEASE, acts: full.acts };
    writeFileSync(join(h.dir, "acts.json"), JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }));
    const eligible = { releaseDir: () => ({ ...DIR, bytes: { ...DIR.bytes, bootstrapEligible: true } }) };
    const plan = await h.run(["plan"], eligible);
    expect(plan.errors, plan.text).toBe("");
    expect(plan.code).toBe(0);
    expect(plan.text).toContain("NEXT: A02");
    const listed = [...plan.text.matchAll(/^\s*\S*\s*(A[0-9]{2}[a-z]?)\b/gm)].map((m) => m[1]);
    for (const id of ["A05e", "A11e"]) expect(listed, id).toContain(id);
    for (const id of ["A05", "A11", "A17c"]) expect(listed, id).not.toContain(id);
    expect(listed.indexOf("A05e")).toBeLessThan(listed.indexOf("A06"));
    expect(listed.indexOf("A10")).toBeLessThan(listed.indexOf("A11e"));
    expect(h.sdkCalls.some((c) => c.service === "eks")).toBe(false);
  });
});

describe("a first install from an empty environment, by plan and do", () => {
  const values = async (h: ReturnType<typeof harness>) =>
    (await readA02Values({
      aws: h.door,
      privateSubnets: async () => NODE_SUBNET,
      answers: Answers.parse(ANSWERS),
      orgId: "",
      region: REGION,
      callerArn: ADMIN,
    })) as Extract<A02Values, { ok: true }>;

  it("names A02 next on an empty account, then A03, then nothing, with A01 verified throughout", async () => {
    const h = harness();
    const empty = await h.run(["plan"]);
    expect(empty.errors).toBe("");
    expect(empty.code).toBe(0);
    expect(lineOf(empty.text, "A00")).toContain("done");
    expect(lineOf(empty.text, "A01")).toContain("done");
    expect(empty.text).toContain("NEXT: A02");

    // A02 as the bootstrap tree performs it, with the administrator's session.
    const a02 = await walkA02({
      port: { aws: h.e.aws, window: new WindowWorld(ESTATE_ACCOUNT).port(), region: REGION, release: DIR.release },
      dnsChanges: dnsChangeJournal(h.dir),
      values: await values(h),
      account: ESTATE_ACCOUNT,
      ask: async () => "A02",
      say: () => undefined,
      drawBytes: (n) => new Uint8Array(n),
      sleep: () => Promise.resolve(),
    });
    expect(a02.state).toBe("done");
    h.state.who = INSTALLER;
    const based = await h.run(["plan"]);
    expect(based.code).toBe(0);
    expect(lineOf(based.text, "A01")).toContain("done");
    expect(lineOf(based.text, "A02")).toContain("done");
    expect(based.text).toContain("NEXT: A03");

    // A03 as the installer performs it.
    const a03 = await walkA03({
      aws: h.door,
      dir: DIR,
      bucket: ESTATE_BUCKET,
      account: ESTATE_ACCOUNT,
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(a03).toMatchObject({ ok: true });
    const stocked = await h.run(["plan"]);
    expect(stocked.code).toBe(0);
    expect(lineOf(stocked.text, "A01")).toContain("done");
    expect(lineOf(stocked.text, "A03")).toContain("done");
    expect(stocked.text).toContain("Every step is done or skipped.");
    expect(h.journal().filter((l) => l.act_id === "A01" && l.event === "verified")).toEqual([
      expect.objectContaining({ row: "R0", release_sha256: RELEASE_SHA }),
    ]);

    // The gate updates its own stack after A02 (A06c's AuthorityBucket, the 72-hour sweep's GateBootstrap, genesis's
    // GenesisHash): A02 stays verified and the walk does not go back to it.
    const updates: Record<string, string>[] = [
      { AuthorityBucket: `wardensec-authority-${ESTATE_ACCOUNT}-abcd2345` },
      { GateBootstrap: "no" },
      { GenesisHash: "a".repeat(64) },
    ];
    for (const [n, set] of updates.entries()) {
      const gate = h.e.stacks.get("wardensec-gate");
      if (gate === undefined) throw new Error("no install service");
      h.e.stacks.set("wardensec-gate", {
        ...gate,
        status: "UPDATE_COMPLETE",
        changeSetId: `arn:aws:cloudformation:${REGION}:${ESTATE_ACCOUNT}:changeSet/wd-gate-${n}/9`,
        parameters: { ...gate.parameters, ...set },
      });
      const after = await h.run(["plan"]);
      expect(after.code, JSON.stringify(set)).toBe(0);
      expect(lineOf(after.text, "A02"), JSON.stringify(set)).toContain("done");
      expect(after.text, JSON.stringify(set)).toContain("Every step is done or skipped.");
    }
  });

  it("walks A00 through A03 by show and do alone, with no terminal", async () => {
    const h = harness();
    const planShaOf = (text: string, act: string): string =>
      new RegExp(`${PINNED("setup do")} --step ${act} --plan-sha ([0-9a-f]{64}) --yes`).exec(
        text.replace(/\\\n */g, ""),
      )?.[1] ?? `(no do line for ${act})`;
    const empty = await h.run(["plan"]);
    expect(empty.code).toBe(0);
    expect(lineOf(empty.text, "A01")).toContain("done");
    expect(empty.text).toContain("NEXT: A02");

    const showA02 = await h.run(["show", "--step", "A02"]);
    expect(showA02.code, showA02.errors).toBe(0);
    expect(showA02.text.replace(/\s+/g, " ")).toContain("cannot establish the active session's policies");
    const doA02 = await h.run(["do", "--step", "A02", "--plan-sha", planShaOf(showA02.text, "A02"), "--yes"]);
    expect(doA02.code, doA02.errors).toBe(0);
    expect(h.e.stacks.get("wardensec-gate")?.status).toBe("CREATE_COMPLETE");

    h.state.who = INSTALLER;
    const based = await h.run(["plan"]);
    expect(lineOf(based.text, "A01")).toContain("done");
    expect(based.text).toContain("NEXT: A03");
    const showA03 = await h.run(["show", "--step", "A03"]);
    expect(showA03.code, showA03.errors).toBe(0);
    expect(h.e.objects.has(stockKey(RELEASE_SHA))).toBe(false);
    const doA03 = await h.run(["do", "--step", "A03", "--plan-sha", planShaOf(showA03.text, "A03"), "--yes"]);
    expect(doA03.code, doA03.errors).toBe(0);
    expect(h.e.objects.has(stockKey(RELEASE_SHA))).toBe(true);

    const stocked = await h.run(["plan"]);
    expect(stocked.code).toBe(0);
    expect(lineOf(stocked.text, "A01")).toContain("done");
    expect(stocked.text).toContain("Every step is done or skipped.");
    expect(h.journal().filter((l) => l.act_id === "A01" && l.event === "verified")).toEqual([
      expect.objectContaining({ row: "R0", release_sha256: RELEASE_SHA }),
    ]);
  });

  it("refuses A01 when the bucket's load is not the release the launcher verified, and A01 is next again", async () => {
    const h = harness();
    await walkA02({
      port: { aws: h.e.aws, window: new WindowWorld(ESTATE_ACCOUNT).port(), region: REGION, release: DIR.release },
      values: await values(h),
      account: ESTATE_ACCOUNT,
      ask: async () => "A02",
      say: () => undefined,
      drawBytes: (n) => new Uint8Array(n),
      sleep: () => Promise.resolve(),
    });
    h.state.who = INSTALLER;
    // A stock manifest at this release's key whose release.json is another one.
    const other = enc(`json sha256:${"9".repeat(64)}\n`);
    h.e.objects.set(stockKey(RELEASE_SHA), { bytes: other, checksum: b64(other), version: "v90", sse: "AES256" });
    const plan = await h.run(["plan"]);
    expect(plan.code).toBe(0);
    expect(lineOf(plan.text, "A01")).not.toContain("done");
    expect(plan.text).toContain("NEXT: A01");
    expect(plan.text).not.toContain("Every step is done");
    expect(h.journal().filter((l) => l.act_id === "A01" && l.event === "verified")).toEqual([]);
  });
});

// What A03 puts is what every later read of the release finds: R0c, the code versions a card fills, and the digest and
// object version A17 signs its verifier zip by. The bucket holds exactly A03's objects; nothing else is put there.
describe("from A03 to the reads A17 makes, against the bucket A03 loaded", () => {
  it("finds the load, the code versions and the verifier's digest and version where A03 put them", async () => {
    const h = harness();
    const planShaOf = (text: string, act: string): string =>
      new RegExp(`${PINNED("setup do")} --step ${act} --plan-sha ([0-9a-f]{64}) --yes`).exec(
        text.replace(/\\\n */g, ""),
      )?.[1] ?? "";
    const showA02 = await h.run(["show", "--step", "A02"]);
    expect((await h.run(["do", "--step", "A02", "--plan-sha", planShaOf(showA02.text, "A02"), "--yes"])).code).toBe(0);
    h.state.who = INSTALLER;
    const at = { bucket: ESTATE_BUCKET, account: ESTATE_ACCOUNT, releaseSha256: RELEASE_SHA };
    const before = await readStockRow(h.door, at, new Date(0));
    expect(before).toMatchObject({ id: "R0c", status: "needs_you" });
    expect(before.summary).not.toContain("could not read");

    const keys = new Set(h.e.objects.keys());
    const showA03 = await h.run(["show", "--step", "A03"]);
    expect((await h.run(["do", "--step", "A03", "--plan-sha", planShaOf(showA03.text, "A03"), "--yes"])).code).toBe(0);
    const put = [...h.e.objects.keys()].filter((k) => !keys.has(k));
    expect(await readStockRow(h.door, at, new Date(0))).toMatchObject({ status: "done" });

    const where = releaseLocation({ bucket: ESTATE_BUCKET, release: RELEASE }, REGION, ESTATE_ACCOUNT);
    const verified = DIR.release.verified;
    const versionOf = (zip: string) => h.e.objects.get(`releases/${RELEASE}/${zip}`)?.version;
    const reads = h.door.calls.length;
    expect(await readReleaseVersions(h.door, where, verified)).toEqual({
      signerCodeVersion: versionOf("wardensec-signer.zip"),
    });
    for (const zip of ["wardensec-verifier.zip", "wardensec-fence-writer.zip", "wardensec-signer.zip"] as const) {
      const file = await readReleaseFileSha256(h.door, where, verified, zip);
      expect(file, zip).toEqual({ sha256: sha(FILES[zip] as Uint8Array), versionId: versionOf(zip) });
      if ("unread" in file) continue;
      // The object a signing job is pointed at, by that version, is the release's bytes.
      expect(
        await objectSha256(h.door as never, {
          bucket: ESTATE_BUCKET,
          key: `releases/${RELEASE}/${zip}`,
          owner: ESTATE_ACCOUNT,
          versionId: file.versionId,
        }),
      ).toEqual({ sha256: file.sha256 });
    }
    const gets = h.door.calls.slice(reads).filter((c) => c.action === "GetObject");
    expect(gets.length).toBeGreaterThan(0);
    for (const c of gets) {
      expect(put, String(c.input.Key)).toContain(String(c.input.Key));
      expect(c.input.ExpectedBucketOwner).toBe(ESTATE_ACCOUNT);
    }
  });
});

describe("a first install behind an inspecting proxy", () => {
  it("names the proxy and the CA bundle in use on A00's step summary, never the proxy's credentials", async () => {
    const h = harness();
    const env = {
      AWS_REGION: REGION,
      AWS_PROFILE: "example",
      HTTPS_PROXY: "http://someone:hunter2@proxy.example.com:3128/",
      NODE_EXTRA_CA_CERTS: "/ca/extra-ca.pem",
    };
    const shown = await h.run(["show", "--step", "A00"], { env });
    expect(shown.code, shown.errors).toBe(0);
    expect(shown.text).toContain("HTTPS_PROXY http://proxy.example.com:3128");
    expect(shown.text).toContain("/ca/extra-ca.pem (NODE_EXTRA_CA_CERTS)");
    expect(shown.text).not.toMatch(/someone|hunter2/);
    const plain = await h.run(["show", "--step", "A00"]);
    expect(plain.text).not.toMatch(/HTTPS_PROXY|NODE_EXTRA_CA_CERTS/);
  });
});

describe("the EKS installer's session-aware A02 preflight and execution", () => {
  const user = `arn:aws:iam::${ESTATE_ACCOUNT}:user/ExampleInstaller`;
  const deploy = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`;
  const fixtureKeyId = "fixture-key-identifier";
  const session = {
    accessKeyId: fixtureKeyId,
    secretAccessKey: "fixture-signing-material",
    sessionToken: "fixture-token-marker",
  };
  const mounted = {
    AWS_REGION: REGION,
    AWS_PROFILE: "warden-session",
    AWS_SHARED_CREDENTIALS_FILE: "/session/credentials",
    AWS_CONFIG_FILE: "/session/config",
    [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}`,
    [SESSION_EXPIRES_ENV]: "2026-10-23T10:14:59Z",
    [BOOTSTRAP_MFA_ENV]: sha(enc(fixtureKeyId)),
  };
  const present = "aws:MultiFactorAuthPresent";
  const age = "aws:MultiFactorAuthAge";
  const statement = {
    SourcePolicyId: "ExampleInstallerGuard",
    SourcePolicyType: "user-managed",
    StartPosition: { Line: 2, Column: 3 },
    EndPosition: { Line: 5, Column: 8 },
    Sid: "RequireMfa",
  };
  const mutation = /^(Create|Execute|Delete|Put|Tag|Untag|Attach|Detach|Continue)/;
  const shown = ["show", "--step", "A02"] as const;
  const approved = (text: string) => [
    "do",
    "--step",
    "A02",
    "--plan-sha",
    /warden --root-sha256=\S+ setup do --to \S+ --step A02 --plan-sha ([0-9a-f]{64}) --yes/.exec(
      text.replace(/\\\n */g, ""),
    )?.[1] ?? "a".repeat(64),
    "--yes",
  ];
  const simulation = (decision: string, other: Record<string, unknown> = {}) => ({
    EvaluationResults: [
      {
        EvalActionName: "iam:PassRole",
        EvalResourceName: deploy,
        EvalDecision: decision,
        ...other,
      },
    ],
  });

  it("uses the matched same-user launcher's MFA evidence through show and do", async () => {
    const h = harness({
      caller: user,
      credential: session,
      bootstrap: {
        contextKeys: [present],
        simulatePassRole: ({ ContextEntries }) => {
          const entries = ContextEntries as {
            ContextKeyName: string;
            ContextKeyType: string;
            ContextKeyValues: string[];
          }[];
          const attested = entries.some(
            (c) => c.ContextKeyName === present && c.ContextKeyType === "boolean" && c.ContextKeyValues[0] === "true",
          );
          const decision = attested ? "allowed" : "explicitDeny";
          return simulation(decision, {
            EvalResourceName: "*",
            ResourceSpecificResults: [
              { EvalResourceName: deploy, EvalResourceDecision: decision, MatchedStatements: [statement] },
            ],
          });
        },
      },
    });
    const who = await h.run(["whoami"], { env: mounted });
    expect(who.text).toContain("the launcher supplied a local MFA hint for this credential");
    const show = await h.run(shown, { env: mounted });
    expect(show.code, show.errors).toBe(0);
    expect(show.text).toContain("with the local MFA hint");
    expect(h.e.aws.calls.some((c) => mutation.test(c.action))).toBe(false);
    const result = await h.run(approved(show.text), { env: mounted });
    expect(result.code, result.errors).toBe(0);
    expect(h.e.stacks.get("wardensec-gate")?.status).toBe("CREATE_COMPLETE");
    const calls = h.e.aws.calls.filter((c) => c.action === "SimulatePrincipalPolicy");
    expect(calls.length).toBeGreaterThan(1);
    for (const call of calls) {
      expect(call.input.ContextEntries).toContainEqual({
        ContextKeyName: present,
        ContextKeyType: "boolean",
        ContextKeyValues: ["true"],
      });
      expect(JSON.stringify(call.input)).not.toContain(age);
    }
  });

  it("stops a known non-MFA IAM user's contextual denial before any AWS write", async () => {
    const h = harness({
      caller: user,
      credential: { accessKeyId: fixtureKeyId, secretAccessKey: session.secretAccessKey },
      bootstrap: {
        simulatePassRole: () =>
          simulation("explicitDeny", {
            MissingContextValues: [present, age],
            MatchedStatements: [statement],
          }),
      },
    });
    const show = await h.run(shown);
    expect(show.code).not.toBe(0);
    expect(show.errors + show.text).toContain("an explicit deny");
    expect((show.errors + show.text).replace(/\s+/g, " ")).toContain(
      "ExampleInstallerGuard (user-managed) Sid RequireMfa at 2:3–5:8",
    );
    expect(show.errors + show.text).toContain("Nothing was written");
    expect((show.errors + show.text).replace(/\s+/g, " ")).toContain(
      `This IAM access key omits ${present}, ${age} in AWS.`,
    );
    expect((await h.run(approved(show.text))).code).not.toBe(0);
    expect(h.e.aws.calls.filter((c) => mutation.test(c.action))).toEqual([]);
    expect(h.e.aws.calls.find((c) => c.action === "SimulatePrincipalPolicy")?.input.ContextEntries).toEqual([
      {
        ContextKeyName: "iam:PassedToService",
        ContextKeyType: "string",
        ContextKeyValues: ["cloudformation.amazonaws.com"],
      },
    ]);
  });

  it.each(["allowed", "explicitDeny"])(
    "marks only an explicit deny (%s) before approval and leaves authorization to AWS",
    async (decision) => {
      const h = harness({
        caller: user,
        credential: { ...session, accessKeyId: "different-fixture-identifier" },
        bootstrap: {
          simulatePassRole: () => simulation(decision, { MatchedStatements: [statement] }),
          beforeCreate: (input) => {
            if (input.StackName === "wardensec-release")
              throw new AwsCallError(
                "cloudformation",
                "CreateChangeSet",
                "AccessDenied",
                403,
                undefined,
                "service control policy",
                {
                  action: "iam:PassRole",
                  noAllowIn: null,
                },
              );
          },
        },
      });
      const show = await h.run(shown, { env: mounted });
      expect(show.code, show.errors).toBe(0);
      const readable = show.text.replace(/\s+/g, " ");
      expect(readable).toContain("incomplete");
      expect(readable).toContain("AWS does not expose MFA for the imported session");
      expect(readable).toContain("Sid RequireMfa");
      const lines = show.text.trimEnd().split("\n");
      const warning = lines.findIndex((line) => line.startsWith("! "));
      const approval = lines.findIndex((line) => line.startsWith("To do this, type the step id"));
      expect(approval).toBeGreaterThan(0);
      expect(lines.filter((line) => outsideCommands(line).length > 100)).toEqual([]);
      expect(lines.at(-1)).toMatch(/--yes$/);
      if (decision === "explicitDeny") {
        expect(warning).toBeGreaterThan(0);
        expect(warning).toBeLessThan(approval);
        expect(lines.slice(warning, approval).join(" ").replace(/\s+/g, " ")).toContain("ExampleInstallerGuard");
        expect(lines.slice(warning, approval).join(" ").replace(/\s+/g, " ")).toContain(
          "warden setup go to authenticate with a device code",
        );
      } else expect(warning).toBe(-1);
      const result = await h.run(approved(show.text), { env: mounted });
      expect(result.code).not.toBe(0);
      expect(result.text + result.errors).toContain("AWS refused iam:PassRole during cloudformation:CreateChangeSet");
      expect(result.text + result.errors).toContain("explicit deny in a service control policy");
      const calls = h.e.aws.calls;
      const denied = calls.findIndex(
        (c) => c.action === "CreateChangeSet" && c.input.StackName === "wardensec-release",
      );
      expect(denied).toBeGreaterThanOrEqual(0);
      expect(calls.slice(denied + 1).filter((c) => mutation.test(c.action))).toEqual([]);
      expect(h.e.stacks.has("wardensec-release")).toBe(false);
      expect(h.e.stacks.has("wardensec-gate")).toBe(false);
      expect(h.e.objects.size).toBe(0);
      expect(h.window.open()).toBe(false);
      expect(
        calls
          .filter((c) => c.action === "SimulatePrincipalPolicy")
          .every((c) => !JSON.stringify(c.input).includes(present)),
      ).toBe(true);
    },
  );

  it.each(["DetachRolePolicy", "UntagRole", "stale readback"])(
    "preserves the AWS denial when %s prevents verified cleanup and blocks writes on retry",
    async (fault) => {
      let denied = true;
      const h = harness({
        caller: user,
        credential: session,
        bootstrap: {
          simulatePassRole: () => simulation("allowed"),
          beforeCreate: (input) => {
            if (!denied || input.StackName !== "wardensec-release") return;
            if (fault === "stale readback") h.window.readBack = () => h.window.policyArns;
            else h.window.failing.set(fault, "AccessDenied");
            throw new AwsCallError("cloudformation", "CreateChangeSet", "AccessDenied", 403, undefined, null, {
              action: "iam:PassRole",
              noAllowIn: "session policy",
            });
          },
        },
      });
      const show = await h.run(shown, { env: mounted });
      const outcome = await h.run(approved(show.text), { env: mounted });
      expect(outcome.code).not.toBe(0);
      expect(outcome.text + outcome.errors).toContain("AWS refused iam:PassRole");
      expect(outcome.text + outcome.errors).toContain(
        "Deploy-window cleanup on role/Wardensec-Deploy could not be verified",
      );
      expect(outcome.text + outcome.errors).toContain(
        fault === "UntagRole" ? "lease is still present" : "temporary policies still attached",
      );
      if (fault === "UntagRole") expect(h.window.attached.size).toBe(0);
      expect(outcome.text + outcome.errors).toContain("refreshed administrator profile");
      expect(h.window.calls.at(-1)).toBe("ListAttachedRolePolicies");
      expect(h.e.stacks.has("wardensec-release")).toBe(false);

      const renewed = { env: { AWS_DEFAULT_PROFILE: "renewed-admin", AWS_DEFAULT_REGION: REGION } };
      const before = h.e.aws.calls.length;
      const beforeWindow = h.window.calls.length;
      denied = false;
      const blocked = await h.run(approved(show.text), renewed);
      expect(blocked.code).not.toBe(0);
      expect(blocked.text + blocked.errors).toContain(
        fault === "UntagRole" ? "live lease" : "temporary policies still attached",
      );
      expect(h.e.aws.calls.slice(before).filter((call) => mutation.test(call.action))).toEqual([]);
      expect(h.window.calls.slice(beforeWindow).filter((call) => mutation.test(call))).toEqual([]);

      // Simulate the administrator's verified recovery without any release store or gate to close the window.
      h.window.failing.clear();
      h.window.readBack = null;
      h.window.tags.clear();
      h.window.attached.clear();
      const freshShow = await h.run(shown, renewed);
      const recovered = await h.run(approved(freshShow.text), renewed);
      expect(recovered.code, recovered.errors + recovered.text).toBe(0);
      expect(h.e.stacks.get("wardensec-release")?.status).toBe("UPDATE_COMPLETE");
      expect(h.window.attached.size).toBe(0);
    },
  );

  it("keeps another Region's in-progress marker and reports its attached policies after a denial", async () => {
    const concurrent = { region: "eu-west-2", stack: "wardensec-gate", token: "other-operation" };
    let denied = false;
    let beforeClose = 0;
    const h = harness({
      caller: user,
      credential: session,
      bootstrap: {
        beforeExecute: (stack) => {
          if (stack !== "wardensec-release") return;
          denied = true;
          beforeClose = h.window.calls.length;
          h.window.tags.set(markerKey(concurrent), markerValue(concurrent));
          h.window.stack(concurrent.region, concurrent.stack, "UPDATE_IN_PROGRESS");
          h.window.op(concurrent.region, concurrent.stack, null);
          throw new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403);
        },
      },
    });
    const show = await h.run(shown);
    const outcome = await h.run(approved(show.text));
    expect(denied).toBe(true);
    expect(outcome.code).not.toBe(0);
    expect(outcome.text + outcome.errors).toContain("cloudformation:ExecuteChangeSet");
    expect(outcome.text + outcome.errors).toContain("2 CloudFormation operation marker");
    expect(h.window.calls.slice(beforeClose)).toContain("DescribeStacks eu-west-2 wardensec-gate");
    expect(h.window.calls.slice(beforeClose).some((call) => call.startsWith("DetachRolePolicy"))).toBe(false);
    expect(h.window.markers()).toContain(markerKey(concurrent));
    expect(h.window.markers()).toHaveLength(2);
    expect(h.window.open()).toBe(true);
  });

  it("retains its operation marker when a denied retry may follow an accepted execute", async () => {
    const h = harness({
      caller: user,
      credential: session,
      bootstrap: {
        beforeExecute: (stack) => {
          if (stack === "wardensec-release")
            throw new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403, undefined, null, null, {
              attempts: 2,
              elapsedMs: 1000,
            });
        },
      },
    });
    const show = await h.run(shown);
    const result = await h.run(approved(show.text));
    expect(result.code).not.toBe(0);
    expect(result.text + result.errors).toContain("AWS refused cloudformation:ExecuteChangeSet");
    expect(result.text + result.errors).toContain("its lease and marker were retained");
    expect(h.window.markers()).toHaveLength(1);
    expect(h.window.leases()).toHaveLength(1);
    expect(h.window.open()).toBe(true);
    expect(h.e.objects.size).toBe(0);
  });

  it("pins STS and the production bootstrap clients to one snapshot while AWS rejects a claimed MFA session", async () => {
    const h = harness({
      caller: user,
      credential: session,
      sdkBootstrap: true,
      bootstrap: {
        simulatePassRole: () => simulation("allowed"),
        beforeCreate: (input) => {
          if (input.StackName === "wardensec-release")
            throw new AwsCallError("cloudformation", "CreateChangeSet", "AccessDenied", 403);
        },
      },
    });
    const show = await h.run(shown, { env: mounted });
    expect(show.code, show.errors).toBe(0);
    expect(show.text).toContain("the local MFA hint");
    const result = await h.run(approved(show.text), { env: mounted });
    expect(result.code).not.toBe(0);
    expect(result.text + result.errors).toContain("AWS refused cloudformation:CreateChangeSet");
    expect(h.resolves()).toBe(2);
    const signedAs = h.credentials.get("STSClient");
    expect(signedAs).toEqual(session);
    // One snapshot, resolved once per invocation (above), and each client holds its own copy of it: the SDK writes
    // onto the credential object it is given, so no client is handed the snapshot or another client's copy.
    for (const client of ["CloudFormationClient", "IAMClient"]) {
      expect(h.credentials.get(client), client).toEqual(signedAs);
      expect(h.credentials.get(client), client).not.toBe(signedAs);
    }
    expect(h.window.attached.size).toBe(0);
  });

  it.each(["stale empty", "false with marker", "truncated without marker", "lost detach reply"])(
    "requires scoped closure across SDK invocations with %s IAM evidence",
    async (fault) => {
      let failed = false;
      const h = harness({
        caller: user,
        credential: session,
        sdkBootstrap: true,
        bootstrap: {
          beforeCreate(input) {
            if (input.StackName !== "wardensec-release" || failed) return;
            failed = true;
            throw new AwsCallError("cloudformation", "CreateChangeSet", "AccessDenied", 403, undefined, null, {
              action: "iam:PassRole",
              noAllowIn: null,
            });
          },
        },
        windowSdk(handlers) {
          const list = handlers["iam:ListAttachedRolePolicies"];
          const detach = handlers["iam:DetachRolePolicy"];
          handlers["iam:ListAttachedRolePolicies"] = (input) => {
            if (!failed) return list?.(input);
            return {
              AttachedPolicies: [],
              IsTruncated: fault === "truncated without marker",
              ...(fault === "false with marker" ? { Marker: "next-page" } : {}),
            };
          };
          handlers["iam:DetachRolePolicy"] = (input) => {
            if (!failed) return detach?.(input);
            if (fault === "stale empty") throw new AwsCallError("iam", "DetachRolePolicy", "AccessDenied", 403);
            const out = detach?.(input);
            if (fault === "lost detach reply") throw new AwsCallError("iam", "DetachRolePolicy", "Timeout", null);
            return out;
          };
        },
      });
      const show = await h.run(shown);
      const first = await h.run(approved(show.text));
      expect(first.code).not.toBe(0);
      expect(first.text + first.errors).toContain("AWS refused iam:PassRole");
      expect(first.text + first.errors).toContain("closure receipt ");
      // A refused or unanswered grant detach, or an unread/truncated attachment listing, keeps the fuse attached, so
      // the fuse's own detach is never sent until empty grants are proven by readback.
      expect(h.sdkCalls.filter((c) => c.action === "DetachRolePolicy").map((c) => c.input.PolicyArn)).toEqual(
        h.window.policyArns,
      );
      if (fault === "stale empty")
        expect(h.window.attached.size).toBe(windowPolicySets(h.window.policyArns).eks.length);
      const proof = [...h.window.tags.keys()].find((key) => key.startsWith("wardensec:window:proof:"));
      expect(proof).toBeDefined();
      if (proof === undefined) throw new Error("missing open receipt");
      expect(h.window.tags.get(proof)).toBe("open");
      const boundary = h.sdkCalls.length;
      const renewed = { env: { AWS_DEFAULT_PROFILE: "renewed", AWS_DEFAULT_REGION: REGION } };
      const retry = await h.run(approved(show.text), renewed);
      expect(retry.code).not.toBe(0);
      expect(retry.text + retry.errors).toContain(proof);
      expect(h.sdkCalls.slice(boundary).filter((c) => mutation.test(c.action))).toEqual([]);

      // Model independently acknowledged administrator recovery of that exact window.
      h.window.attached.clear();
      h.window.tags.clear();
      h.window.tags.set(proof, "closed");
      const ready = await h.run(shown, renewed);
      // An unreconciled pagination error also blocks on readback in show.
      if (fault === "stale empty" || fault === "lost detach reply") expect(ready.code, ready.errors).toBe(0);
    },
  );

  it("uses the exact positive role receipt when the close receipt write reply was lost", async () => {
    let lost = 0;
    const h = harness({
      caller: user,
      credential: session,
      sdkBootstrap: true,
      windowSdk(handlers) {
        const tag = handlers["iam:TagRole"];
        handlers["iam:TagRole"] = (input) => {
          const result = tag?.(input);
          if (
            (input.Tags as { Key: string; Value: string }[]).some(
              (entry) => entry.Key.startsWith("wardensec:window:proof:") && entry.Value === "closed",
            )
          ) {
            lost += 1;
            throw new AwsCallError("iam", "TagRole", "Timeout", null);
          }
          return result;
        };
      },
    });
    const show = await h.run(shown);
    const result = await h.run(approved(show.text));
    expect(result.code, result.text + result.errors).toBe(0);
    expect(lost).toBeGreaterThan(1);
    expect(h.window.attached.size).toBe(0);
  });

  it("uses the independent role read to protect a concurrent window hidden by paginated listings", async () => {
    let denied = false;
    const other = "wardensec:window:admin:0123456789abcdef";
    const otherProof = "wardensec:window:proof:0123456789abcdef";
    const h = harness({
      caller: user,
      credential: session,
      sdkBootstrap: true,
      bootstrap: {
        beforeCreate(input) {
          if (input.StackName !== "wardensec-release") return;
          denied = true;
          h.window.tags.set(other, String(Math.floor(Date.now() / 1000) + 600));
          h.window.tags.set(otherProof, "open");
          throw new AwsCallError("cloudformation", "CreateChangeSet", "AccessDenied", 403);
        },
      },
      windowSdk(handlers) {
        const tags = handlers["iam:ListRoleTags"];
        const policies = handlers["iam:ListAttachedRolePolicies"];
        handlers["iam:ListRoleTags"] = (input) => (denied ? { Tags: [], IsTruncated: false } : tags?.(input));
        handlers["iam:ListAttachedRolePolicies"] = (input) =>
          denied ? { AttachedPolicies: [], IsTruncated: false } : policies?.(input);
      },
    });
    const show = await h.run(shown);
    const result = await h.run(approved(show.text));
    expect(result.code).not.toBe(0);
    expect(result.text + result.errors).toContain("unresolved deploy-window receipt");
    expect(h.sdkCalls.filter((c) => c.action === "DetachRolePolicy")).toEqual([]);
    expect(h.window.tags.get(otherProof)).toBe("open");
    expect(h.window.open()).toBe(true);
  });

  it("retains the scoped intent after an attach applied but its reply was lost", async () => {
    const h = harness({
      caller: user,
      credential: session,
      sdkBootstrap: true,
      windowSdk(handlers) {
        const attach = handlers["iam:AttachRolePolicy"];
        handlers["iam:AttachRolePolicy"] = (input) => {
          attach?.(input);
          throw new AwsCallError("iam", "AttachRolePolicy", "Timeout", null);
        };
      },
    });
    const show = await h.run(shown);
    const first = await h.run(approved(show.text));
    expect(first.code).not.toBe(0);
    expect(first.text + first.errors).toContain("an attach reply was uncertain");
    expect(h.sdkCalls.filter((c) => c.action === "DetachRolePolicy").map((c) => c.input.PolicyArn)).toEqual(
      windowPolicySets(h.window.policyArns).eks,
    );
    const boundary = h.sdkCalls.length;
    expect((await h.run(approved(show.text))).code).not.toBe(0);
    expect(h.sdkCalls.slice(boundary).filter((c) => mutation.test(c.action))).toEqual([]);
  });

  it("keeps the exact redacted failed stack event when asynchronous execution and detach both fail", async () => {
    let rolledBack = false;
    let detachDenied = false;
    let stackId = "";
    const h = harness({
      caller: user,
      credential: session,
      sdkBootstrap: true,
      bootstrap: {
        beforeEventRead() {
          if (detachDenied) throw new AwsCallError("cloudformation", "DescribeStackEvents", "ExpiredToken", 403);
        },
        afterExecute(stack, input) {
          if (stack !== "wardensec-release") return;
          const live = h.e.stacks.get(stack);
          if (live === undefined) throw new Error("missing executed stack");
          live.status = "ROLLBACK_COMPLETE";
          rolledBack = true;
          const token = String(input.ClientRequestToken);
          stackId = h.e.changeSets.get(String(input.ChangeSetName))?.stackId ?? "";
          if (!stackId) throw new Error("the mocked service has no exact stack UUID");
          const failed = {
            LogicalResourceId: "ReleaseBucket",
            ResourceType: "AWS::S3::Bucket",
            ResourceStatus: "CREATE_FAILED",
            ClientRequestToken: token,
          };
          h.e.events.set(stack, [
            {
              ...failed,
              StackId: stackId,
              ResourceStatusReason:
                "caller fixture-private-detail is not authorized to perform: s3:CreateBucket with an explicit deny in a service control policy",
            },
            { ...failed, StackId: stackId, ClientRequestToken: "different-token", ResourceStatusReason: "wrong-token" },
            { ...failed, StackId: `${stackId}abcdef`, ResourceStatusReason: "wrong-stack" },
          ]);
        },
      },
      windowSdk(handlers) {
        const detach = handlers["iam:DetachRolePolicy"];
        handlers["iam:DetachRolePolicy"] = (input) => {
          if (rolledBack) {
            detachDenied = true;
            throw new AwsCallError("iam", "DetachRolePolicy", "AccessDenied", 403);
          }
          return detach?.(input);
        };
      },
    });
    const shownResult = await h.run(shown);
    const result = await h.run(approved(shownResult.text));
    const text = result.text + result.errors;
    expect(result.code).not.toBe(0);
    expect(text).toContain(
      "ReleaseBucket (AWS::S3::Bucket) CREATE_FAILED: AWS refused s3:CreateBucket (explicit deny in a service control policy)",
    );
    expect(text).toContain("iam:DetachRolePolicy failed (AccessDenied)");
    expect(text).not.toMatch(/fixture-private-detail|wrong-token|wrong-stack/);
    expect(h.sdkCalls.some((c) => c.action === "DescribeStackEvents" && c.input.StackName === stackId)).toBe(true);
    expect(h.e.objects.size).toBe(0);
  });

  it("treats a refusal to read the simulator as incomplete evidence before approval", async () => {
    const h = harness({
      caller: user,
      credential: session,
      bootstrap: {
        simulatePassRole: () => {
          throw new AwsCallError("iam", "SimulatePrincipalPolicy", "AccessDenied", 403);
        },
      },
    });
    const show = await h.run(shown);
    expect(show.code, show.errors).toBe(0);
    expect(show.text).toContain("iam:SimulatePrincipalPolicy could not run (AccessDenied)");
    expect(show.text).toContain("AWS does not expose MFA for the imported session");
    expect(h.e.aws.calls.some((c) => mutation.test(c.action))).toBe(false);
  });

  it("names a simulated SCP refusal as incomplete when Organizations withholds its context", async () => {
    const h = harness({
      caller: user,
      credential: { accessKeyId: fixtureKeyId, secretAccessKey: session.secretAccessKey },
      bootstrap: {
        simulatePassRole: () =>
          simulation("explicitDeny", {
            OrganizationsDecisionDetail: { AllowedByOrganizations: false },
          }),
      },
    });
    const show = await h.run(shown);
    expect(show.code, show.errors).toBe(0);
    expect(show.text.replace(/\s+/g, " ")).toContain("The simulated SCP decision refused the action");
    expect(show.text.replace(/\s+/g, " ")).toContain("AWS withholds its missing context and statements");
    expect(h.e.aws.calls.some((c) => mutation.test(c.action))).toBe(false);
  });

  it.each([
    { EvalResourceName: "*" },
    { EvalResourceName: `${deploy}-other` },
    { ResourceSpecificResults: [{ EvalResourceName: `${deploy}-other`, EvalResourceDecision: "explicitDeny" }] },
  ])("treats a simulated denial without an exact requested role as incomplete", async (row) => {
    const h = harness({
      caller: user,
      credential: { accessKeyId: fixtureKeyId, secretAccessKey: session.secretAccessKey },
      bootstrap: { simulatePassRole: () => simulation("explicitDeny", row) },
    });
    const show = await h.run(shown);
    expect(show.code, show.errors).toBe(0);
    expect(show.text).toContain("AWS did not return a decision specific to the requested role");
    expect(h.e.aws.calls.some((c) => mutation.test(c.action))).toBe(false);
  });

  it("uses a single exact nested decision without aggregate context from other resources", async () => {
    const h = harness({
      caller: user,
      credential: { accessKeyId: fixtureKeyId, secretAccessKey: session.secretAccessKey },
      bootstrap: {
        simulatePassRole: () =>
          simulation("allowed", {
            EvalResourceName: "*",
            MissingContextValues: ["aws:SourceVpce"],
            ResourceSpecificResults: [
              { EvalResourceName: `${deploy}-other`, EvalResourceDecision: "allowed" },
              { EvalResourceName: deploy, EvalResourceDecision: "explicitDeny" },
            ],
          }),
      },
    });
    const show = await h.run(shown);
    expect(show.code).not.toBe(0);
    expect(show.text + show.errors).toContain("an explicit deny");
    expect(show.text + show.errors).not.toContain("aws:SourceVpce");
    expect(h.e.aws.calls.some((c) => mutation.test(c.action))).toBe(false);
  });

  it("shows unproved context from resource-specific results and refuses to guess MFA age", async () => {
    const h = harness({
      caller: user,
      credential: session,
      bootstrap: {
        contextKeys: [age],
        simulatePassRole: () =>
          simulation("allowed", {
            EvalResourceName: "*",
            ResourceSpecificResults: [
              {
                EvalResourceName: deploy,
                EvalResourceDecision: "explicitDeny",
                MissingContextValues: ["aws:SourceVpce"],
                MatchedStatements: [statement],
              },
            ],
          }),
      },
    });
    const show = await h.run(shown, { env: mounted });
    expect(show.code, show.errors).toBe(0);
    expect(show.text).toContain("Missing context keys include aws:SourceVpce, aws:MultiFactorAuthAge");
    expect(show.text).toContain("Sid RequireMfa");
    expect(show.text).not.toContain("with the recorded session context");
    expect(h.e.aws.calls.some((c) => mutation.test(c.action))).toBe(false);
  });
});
