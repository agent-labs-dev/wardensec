import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { type HttpRequest, TransportError } from "../awslite/http.js";
import { setupAws } from "../setup/aws.js";
import { bootstrapAws } from "../setup/bootstrap/door.js";
import { CREDENTIALS_PKG, credentialsFor, resolveSetupCredentials } from "../setup/credentials.js";
import { lambdaGateInvoke, setupCredentialSource } from "../setup/gate-client.js";
import { uninstallCredentials } from "../setup/uninstall-entry.js";
import { callerIdentityXml, realSdkLoader, realSdkPath, stubRequestHandler } from "./__fixtures__/real-sdk.js";
import {
  AWS_SDK_CLIENTS,
  AwsCallError,
  type AwsCaller,
  type CredentialSnapshot,
  runtimeAwsCaller,
  sdkCredentials,
} from "./aws-call.js";
import { readOnlyAws } from "./checks/types.js";
import { UNINSTALL_ACTIONS } from "./uninstall-ports.js";

// The install path's AWS doors against the REAL SDK, offline. The first live install of the alpha.3 candidate stopped
// at its first AWS call: the setup snapshot is frozen, @aws-sdk/core tags the credential object a client is given
// ($source.CREDENTIALS_CODE), and on a frozen object that write threw a TypeError before any request left. Every
// offline test had passed, because they all handed Warden a fake SDK. Here the snapshot comes from the real credential
// chain, each client is the real one constructed with the configuration Warden builds, and the only stand-in is the
// SDK's own requestHandler option, which records the signed request instead of sending it.

const KEY = "ASIAEXAMPLESNAPSHOT";
const SECRET = "example/secret/for/an/offline/test/only";
const TOKEN = "example-session-token-for-an-offline-test";
const REGION = "us-east-1";
const ARN = "arn:aws:sts::123456789012:assumed-role/Admin/you";
const ACCOUNT = "123456789012";

const CHAIN_ENV = [
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AWS_CREDENTIAL_EXPIRATION",
  "AWS_PROFILE",
  "AWS_DEFAULT_PROFILE",
  "AWS_CONFIG_FILE",
  "AWS_SHARED_CREDENTIALS_FILE",
] as const;
const saved = new Map<string, string | undefined>();

beforeAll(() => {
  for (const name of CHAIN_ENV) saved.set(name, process.env[name]);
  for (const name of CHAIN_ENV) delete process.env[name];
  // The chain's first provider, fromEnv: the session a user exports, as the launcher's session file also carries it.
  process.env.AWS_ACCESS_KEY_ID = KEY;
  process.env.AWS_SECRET_ACCESS_KEY = SECRET;
  process.env.AWS_SESSION_TOKEN = TOKEN;
  // Nothing on this machine may answer instead.
  process.env.AWS_CONFIG_FILE = "/nonexistent/warden-test/config";
  process.env.AWS_SHARED_CREDENTIALS_FILE = "/nonexistent/warden-test/credentials";
});

afterAll(() => {
  for (const [name, value] of saved) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

/** The snapshot exactly as `warden setup` takes it: the real chain, resolved once, through resolveSetupCredentials. */
async function realSnapshot(): Promise<CredentialSnapshot> {
  const { loader } = realSdkLoader(null);
  const outcome = await resolveSetupCredentials({ env: { AWS_REGION: REGION }, loader, isTTY: false });
  if (!outcome.ok) throw new Error(`the real chain did not resolve: ${outcome.failure.reason}`);
  const snapshot = credentialsFor(outcome.session);
  if (snapshot === undefined) throw new Error("no snapshot");
  return snapshot;
}

const CallerIdentity = z.object({ Account: z.string(), Arn: z.string() });

class NoNetwork extends Error {
  override readonly name = "StubbedNoNetwork";
}

/** The signature's credential scope must name the snapshot's key; the session token must ride along. */
function expectSignedWith(headers: Record<string, string>, service: string) {
  expect(headers.authorization ?? "", service).toMatch(
    new RegExp(`^AWS4-HMAC-SHA256 Credential=${KEY}/[0-9]{8}/[a-z0-9-]+/[a-z0-9-]+/aws4_request, `),
  );
  expect(headers["x-amz-security-token"], service).toBe(TOKEN);
}

describe("the setup credential snapshot reaches the real SDK", () => {
  it("is resolved by the real chain and stays frozen for Warden's own code", async () => {
    const snapshot = await realSnapshot();
    expect(snapshot).toEqual({ accessKeyId: KEY, secretAccessKey: SECRET, sessionToken: TOKEN });
    expect(Object.isFrozen(snapshot)).toBe(true);
    const copy = sdkCredentials(snapshot);
    expect(copy).toEqual(snapshot);
    expect(copy).not.toBe(snapshot);
    expect(Object.isFrozen(copy)).toBe(false);
  });

  it("asks AWS who you are through the real STS client: signed with the snapshot, parsed, and the snapshot untouched", async () => {
    const snapshot = await realSnapshot();
    const { handler, sent } = stubRequestHandler(() => ({
      status: 200,
      headers: { "content-type": "text/xml" },
      body: callerIdentityXml(ARN, ACCOUNT),
    }));
    const { loader, constructed } = realSdkLoader(handler);
    // The call that failed on the first live install (src/setup/dispatch.ts, who-am-I), through setup's own door.
    const aws = setupAws({ region: REGION, credentials: snapshot, loader });
    const identity = await aws.call("sts", "GetCallerIdentity", {}, CallerIdentity);
    expect(identity).toEqual({ Account: ACCOUNT, Arn: ARN });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.hostname).toBe("sts.us-east-1.amazonaws.com");
    expect(sent[0]?.body).toContain("Action=GetCallerIdentity");
    expectSignedWith(sent[0]?.headers ?? {}, "sts");
    // The client was handed its own copy, which the SDK may tag; the snapshot is neither handed over nor changed.
    expect(constructed).toHaveLength(1);
    expect(constructed[0]?.config.credentials).not.toBe(snapshot);
    expect(Object.isFrozen(snapshot)).toBe(true);
    expect(Object.keys(snapshot).sort()).toEqual(["accessKeyId", "secretAccessKey", "sessionToken"]);
  });

  it("tells the caller AWS's time, and what the client adds to this clock when it signs the next request", async () => {
    const snapshot = await realSnapshot();
    const awsAheadMs = 3_600_000;
    const { handler, sent } = stubRequestHandler(() => ({
      status: 200,
      headers: { "content-type": "text/xml", date: new Date(Date.now() + awsAheadMs).toUTCString() },
      body: callerIdentityXml(ARN, ACCOUNT),
    }));
    const aws = setupAws({ region: REGION, credentials: snapshot, loader: realSdkLoader(handler).loader });
    const offsets: number[] = [];
    const dates: unknown[] = [];
    const opts = {
      onSend: (offset: number) => void offsets.push(offset),
      responseDate: (date: unknown) => void dates.push(date),
    };
    await aws.call("sts", "GetCallerIdentity", {}, CallerIdentity, opts);
    const before = Date.now();
    await aws.call("sts", "GetCallerIdentity", {}, CallerIdentity, opts);
    expect(offsets[0]).toBe(0);
    expect(Math.abs((offsets[1] ?? 0) - awsAheadMs)).toBeLessThan(60_000);
    const signed = (sent[1]?.headers["x-amz-date"] ?? "").replace(
      /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/,
      "$1-$2-$3T$4:$5:$6Z",
    );
    expect(Math.abs(Date.parse(signed) - (before + (offsets[1] ?? 0)))).toBeLessThan(60_000);
    expect(dates).toHaveLength(2);
    for (const date of dates) expect(Math.abs(Date.parse(String(date)) - (before + awsAheadMs))).toBeLessThan(60_000);
  });

  it("gives each client its own copy, so one client's tag never reaches another", async () => {
    const snapshot = await realSnapshot();
    const { handler } = stubRequestHandler(() => ({ throws: new NoNetwork("offline") }));
    const { loader, constructed } = realSdkLoader(handler);
    const aws = setupAws({ region: REGION, credentials: snapshot, loader });
    for (const region of ["us-east-1", "eu-west-1"]) {
      await aws.call("sts", "GetCallerIdentity", {}, CallerIdentity, { region }).catch(() => undefined);
    }
    const [a, b] = constructed.map((c) => c.config.credentials);
    expect(constructed).toHaveLength(2);
    expect(a).not.toBe(b);
    expect(a).not.toBe(snapshot);
  });
});

// One read per SDK client the install path constructs, through the door that constructs it in production. The stub
// refuses the connection after recording the request: what is proven is that the real client took Warden's
// configuration and the snapshot, built the request and signed it, which is where the frozen snapshot failed.
type Door = "setup" | "bootstrap" | "checks" | "uninstall";
type Probe = { door: Door; action: string; input: object };
const PROBES: Readonly<Record<keyof typeof AWS_SDK_CLIENTS, Probe>> = {
  accessanalyzer: { door: "setup", action: "ListAnalyzers", input: {} },
  acm: {
    door: "setup",
    action: "DescribeCertificate",
    input: { CertificateArn: "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000" },
  },
  cloudformation: { door: "checks", action: "DescribeStacks", input: { StackName: "wardensec-hub" } },
  cloudtrail: { door: "setup", action: "DescribeTrails", input: {} },
  cloudwatch: {
    door: "setup",
    action: "GetMetricData",
    input: { MetricDataQueries: [], StartTime: new Date(0), EndTime: new Date(60_000) },
  },
  "cognito-idp": { door: "setup", action: "DescribeUserPool", input: { UserPoolId: "us-east-1_example" } },
  ec2: { door: "setup", action: "DescribeAccountAttributes", input: {} },
  ecr: { door: "setup", action: "DescribeImages", input: { repositoryName: "wardensec/example" } },
  eks: { door: "setup", action: "ListClusters", input: {} },
  elasticloadbalancing: { door: "setup", action: "DescribeLoadBalancers", input: {} },
  iam: { door: "setup", action: "ListRoles", input: {} },
  logs: { door: "setup", action: "DescribeLogGroups", input: { logGroupNamePrefix: "/trail/approved" } },
  inspector2: { door: "uninstall", action: "GetSbomExport", input: { reportId: "example-report" } },
  lambda: { door: "setup", action: "GetAccountSettings", input: {} },
  organizations: { door: "setup", action: "DescribeOrganization", input: {} },
  route53: { door: "setup", action: "ListHostedZones", input: {} },
  route53domains: { door: "setup", action: "ListDomains", input: {} },
  s3: { door: "setup", action: "ListObjectsV2", input: { Bucket: "wardensec-example-bucket" } },
  secretsmanager: { door: "setup", action: "DescribeSecret", input: { SecretId: "wardensec/example" } },
  signer: { door: "setup", action: "DescribeSigningJob", input: { jobId: "00000000-0000-0000-0000-000000000000" } },
  sns: { door: "setup", action: "ListTopics", input: {} },
  sts: { door: "setup", action: "GetCallerIdentity", input: {} },
  wafv2: {
    door: "setup",
    action: "GetWebACLForResource",
    input: { ResourceArn: "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_example" },
  },
};

function doorOf(door: Door, credentials: CredentialSnapshot, loader: ReturnType<typeof realSdkLoader>["loader"]) {
  const opts = { region: REGION, credentials, loader };
  if (door === "uninstall") return runtimeAwsCaller({ ...opts, allow: UNINSTALL_ACTIONS });
  return (
    door === "setup" ? setupAws(opts) : door === "bootstrap" ? bootstrapAws(opts) : readOnlyAws(opts)
  ) as AwsCaller;
}

// The setup tree (setup/node_modules) carries every client; the deployed tree, which CI's test stage installs, carries
// most. WD_SETUP_TREE_REQUIRED=1 turns a client neither tree has into a failure instead of a skip.
const REQUIRED = process.env.WD_SETUP_TREE_REQUIRED === "1";

describe("every install-path SDK client signs with the snapshot (real clients, stubbed handler)", () => {
  const probes = Object.entries(PROBES) as [keyof typeof AWS_SDK_CLIENTS, Probe][];
  probes.push([
    "cloudformation",
    { door: "bootstrap", action: "DescribeStacks", input: { StackName: "wardensec-gate" } },
  ]);
  for (const [service, probe] of probes) {
    const pkg = AWS_SDK_CLIENTS[service].pkg;
    const present = realSdkPath(pkg) !== null;
    it.skipIf(!present && !REQUIRED)(`${service} (${probe.action} through the ${probe.door} door)`, async () => {
      expect(present, `${pkg} is installed in neither tree`).toBe(true);
      const snapshot = await realSnapshot();
      const { handler, sent } = stubRequestHandler(() => ({ throws: new NoNetwork("offline") }));
      const { loader, constructed } = realSdkLoader(handler);
      const failure = await doorOf(probe.door, snapshot, loader)
        .call(service, probe.action, probe.input as Record<string, unknown>, z.unknown())
        .then(
          () => null,
          (e: unknown) => e,
        );
      // The request reached the handler, signed: the stub's own refusal is what came back, not a TypeError.
      expect(failure).toBeInstanceOf(AwsCallError);
      expect((failure as AwsCallError).code).toBe("StubbedNoNetwork");
      expect(sent.length).toBeGreaterThanOrEqual(1);
      expectSignedWith(sent[0]?.headers ?? {}, service);
      expect(constructed[0]?.client).toBe(AWS_SDK_CLIENTS[service].client);
      expect(constructed[0]?.config.credentials).not.toBe(snapshot);
      expect(Object.isFrozen(snapshot)).toBe(true);
    });
  }

  it("probes every client the doors can construct", () => {
    expect(Object.keys(PROBES).sort()).toEqual(Object.keys(AWS_SDK_CLIENTS).sort());
    // The credential chain itself is real in every test here.
    expect(realSdkPath(CREDENTIALS_PKG)).not.toBeNull();
  });
});

// Where setup signs with its own client (awslite) instead of the SDK: the uninstall's ports take the same snapshot.
describe("the snapshot through Warden's own signer (awslite)", () => {
  it("resolves the gate invoke's own source through the real chain", async () => {
    const { loader } = realSdkLoader(null);
    const c = await setupCredentialSource(loader)();
    expect(c).toEqual({ accessKeyId: KEY, secretAccessKey: SECRET, sessionToken: TOKEN });
    const expiry = "2026-12-01T22:00:00.000Z";
    process.env.AWS_CREDENTIAL_EXPIRATION = expiry;
    try {
      const expiring = await setupCredentialSource(realSdkLoader(null).loader)();
      expect(expiring).toEqual({
        accessKeyId: KEY,
        secretAccessKey: SECRET,
        sessionToken: TOKEN,
        expiration: new Date(expiry),
      });
    } finally {
      delete process.env.AWS_CREDENTIAL_EXPIRATION;
    }
  });

  it("signs the uninstall's awslite calls with the snapshot, from a fresh copy each time", async () => {
    const snapshot = await realSnapshot();
    const source = uninstallCredentials({ credentials: snapshot });
    const [one, two] = [await source(), await source()];
    expect(one).toEqual(snapshot);
    expect(one).not.toBe(snapshot);
    expect(one).not.toBe(two);
    const sent: HttpRequest[] = [];
    const invoke = lambdaGateInvoke({
      region: REGION,
      credentials: source,
      transport: (req) => {
        sent.push(req);
        return Promise.reject(new TransportError("network", "offline", req.host));
      },
    });
    await expect(invoke({ op: "status" })).rejects.toBeInstanceOf(Error);
    expect(sent.length).toBeGreaterThanOrEqual(1);
    expect(sent[0]?.host).toBe("lambda.us-east-1.amazonaws.com");
    expectSignedWith(
      Object.fromEntries(Object.entries(sent[0]?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])),
      "lambda (awslite)",
    );
    expect(Object.isFrozen(snapshot)).toBe(true);
  });
});
