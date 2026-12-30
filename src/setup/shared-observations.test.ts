import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ZodError } from "zod";
import { AwsError, TransportError } from "../awslite/http.js";
import type { AwsCaller } from "../install/aws-call.js";
import { AwsCallError } from "../install/aws-call.js";
import { KubeClientError } from "../install/kube/client.js";
import * as dnsModule from "../launch/dns.js";
import { canonicalJson } from "../normalise/canonical.js";
import { delegationDns, PARENT, RESOLVER } from "./__fixtures__/delegation-dns.js";
import {
  approvedBaseline,
  baselineSha256,
  captureSharedBaseline,
  foundingBaseline,
  SharedReadError,
  SharedSessionUnavailable,
  type SharedTarget,
} from "./shared-baseline.js";
import { DelegationReadError, observeShared, sharedTargets, UnexpectedAnswer } from "./shared-observations.js";
import {
  answersDelegationStop,
  ClusterAccessUnavailable,
  changedBaselineStop,
  sharedReadStop,
} from "./shared-read-stop.js";
import { sharedRestoration } from "./shared-restoration.js";

const zone = "wardensec.example.com";
const delegation: SharedTarget = { kind: "delegation", id: "external/" + zone };
const at = {
  schemaVersion: 1,
  installId: "abcdefgh",
  account: "123456789012",
  region: "us-east-1",
  hosting: "ecs",
  capturedAt: "2026-10-23T10:00:00.000Z",
} as const;
const noAws = { call: () => Promise.reject(new Error("no AWS read expected")) } as unknown as AwsCaller;
const noKube = () => Promise.reject(new Error("no cluster read expected"));
const noDetails = () => Promise.reject(new Error("no detail read expected"));
const SECRET = "SECRET-MARKER User: arn:aws:iam::123456789012:user/someone";

async function captureDelegation(mode: Parameters<typeof delegationDns>[0]) {
  const dns = delegationDns(mode);
  const error = await captureSharedBaseline(at, [delegation], (t) =>
    observeShared(noAws, noKube, t, noDetails, dns.env),
  )
    .then(() => null)
    .catch((e: unknown) => e);
  return { error, asked: dns.asked };
}

describe("an external delegation read", () => {
  // Every read here goes to the injected resolvers; the machine's own DNS is never asked.
  beforeEach(() => {
    vi.spyOn(dnsModule, "systemDnsEnv").mockImplementation(() => {
      throw new Error("system DNS asked");
    });
  });
  afterEach(() => vi.restoreAllMocks());

  it("names the parent's name servers and port 53 when they do not answer, and asks no resolver instead", async () => {
    const { error, asked } = await captureDelegation("timeout");
    expect(error).toBeInstanceOf(SharedReadError);
    const cause = (error as SharedReadError).cause;
    expect(cause).toBeInstanceOf(DelegationReadError);
    expect(cause).toMatchObject({ zone, parent: PARENT, reason: "unreachable", resolvers: [RESOLVER] });
    const words = sharedReadStop(error, "before").join(" ");
    for (const part of [
      "delegation:external/" + zone,
      PARENT,
      "ns-1.awsdns-01.org (192.0.2.53)",
      "ns-4.awsdns-04.net (192.0.2.56)",
      "did not answer on UDP or TCP port 53 (no answer, refused or blocked)",
      "--where-dns-lives route53-here",
      "removal reads it",
    ])
      expect(words).toContain(part);
    expect(words).not.toMatch(/read access/i);
    expect(words.endsWith("Nothing was submitted.")).toBe(true);
    expect(asked.filter((q) => q.name === zone && q.recursive)).toEqual([]);
    expect(asked.filter((q) => q.name === zone).map((q) => q.host)).toEqual([
      "192.0.2.53",
      "192.0.2.54",
      "192.0.2.55",
      "192.0.2.56",
    ]);
  });

  it.each([
    ["disagree", ["gave different answers", "ns-4.awsdns-04.net (192.0.2.56) gave answer 2", "Wait until they agree"]],
    ["no-parent", ["could not find the zone above " + zone, RESOLVER, "port 53"]],
  ] as const)("names the cause when the parent's answers %s", async (reason, parts) => {
    const { error, asked } = await captureDelegation(reason);
    expect((error as SharedReadError).cause).toMatchObject({ reason });
    const words = sharedReadStop(error, "before").join(" ");
    for (const part of parts) expect(words).toContain(part);
    expect(words).not.toMatch(/read access/i);
    expect(asked.filter((q) => q.name === zone && q.recursive)).toEqual([]);
  });

  it("names only the silent server and port 53 when the others answered", async () => {
    const { error } = await captureDelegation("one-silent");
    expect((error as SharedReadError).cause).toMatchObject({ reason: "unreachable" });
    const words = sharedReadStop(error, "before").join(" ");
    expect(words).toContain(
      `Of the name servers of ${PARENT}, ns-4.awsdns-04.net (192.0.2.56) did not answer on UDP or TCP port 53 (no answer, refused or blocked); the others answered.`,
    );
    expect(words).not.toContain("ns-1.awsdns-01.org");
    expect(words).not.toMatch(/usable delegation|read access/i);
  });

  it("names the resolvers asked when no name server of the parent has an address", async () => {
    const { error, asked } = await captureDelegation("no-address");
    expect((error as SharedReadError).cause).toMatchObject({ reason: "no-address", resolvers: [RESOLVER] });
    const words = sharedReadStop(error, "before").join(" ");
    expect(words).toContain(
      `Setup could not resolve the addresses of the name servers of ${PARENT}, ns-1.awsdns-01.org, ns-2.awsdns-02.co.uk, ns-3.awsdns-03.com, ns-4.awsdns-04.net: the resolvers ${RESOLVER} gave none.`,
    );
    expect(words).not.toContain("did not answer on UDP or TCP port 53");
    expect(words).not.toMatch(/read access/i);
    expect(asked.filter((q) => q.name === zone)).toEqual([]);
  });

  it("records the parent's referral exactly as before, TTL included", async () => {
    const dns = delegationDns("referral");
    const baseline = await captureSharedBaseline(at, [delegation], (t) =>
      observeShared(noAws, noKube, t, noDetails, dns.env),
    );
    expect(canonicalJson(baseline.settings[0]?.before ?? null)).toBe(
      canonicalJson(["a", "b"].map((n) => ({ data: `ns-${n}.example.com`, name: zone, ttl: 172800, type: "NS" }))),
    );
  });

  it("refuses a zone answer that is not a DNS name before asking about it", async () => {
    for (const bad of [`${zone}.`, `${zone}..`, `.${zone}`, "wardensec..example.com", "."]) {
      const dns = delegationDns("referral");
      expect(await answersDelegationStop(bad, dns.env), bad).toEqual([
        "zone: expected a DNS name like wardensec.example.com. Nothing was written.",
      ]);
      expect(dns.asked, bad).toEqual([]);
    }
    for (const good of [zone, "Wardensec.Example.com"]) {
      const dns = delegationDns("referral");
      expect(await answersDelegationStop(good, dns.env), good).toBeNull();
      expect(
        dns.asked.some((q) => q.name === zone && !q.recursive),
        good,
      ).toBe(true);
    }
  });

  it("says port 53 when removal cannot read the parent's name servers", async () => {
    const dns = delegationDns("timeout");
    const baseline = await captureSharedBaseline(at, [delegation], () => Promise.resolve([]));
    const run = sharedRestoration({ baseline, hub: "hub", applied: [[]] }, (t) =>
      observeShared(noAws, noKube, t, noDetails, dns.env),
    );
    expect((await run.readback()).join(" ")).toContain(
      "unread (the parent's name servers did not answer on UDP or TCP port 53)",
    );
  });
});

const network = { vpcId: "vpc-01234567", securityGroupId: "sg-01234567", subnets: [], routes: ["rtb-01234567"] };
const plan = {
  watch_scope: "this-account",
  organization_id: "",
  acts: [
    {
      id: "A02",
      committed: {
        "wardensec-base ApprovedEksNetwork": JSON.stringify(network),
        "wardensec-base ExistingPublicZoneId": "ZEXAMPLE",
      },
    },
    { id: "A06", committed: { TrailLogGroupName: "/example/log", TrailLogGroupInAccount: "true" } },
  ],
} as const;
const targets = sharedTargets(plan, "demo", "eks", "", zone);
const target = (kind: SharedTarget["kind"]) => targets.find((t) => t.kind === kind) as SharedTarget;

async function stopFor(failed: SharedTarget, cause: unknown, when: "before" | "installed" = "before") {
  const error = await captureSharedBaseline(at, targets, (t) =>
    t === failed ? Promise.reject(cause) : Promise.resolve(null),
  ).catch((e: unknown) => e);
  return sharedReadStop(error, when, "dev").join("\n");
}

const denied = new AwsCallError(
  "ec2",
  "DescribeSecurityGroups",
  "UnauthorizedOperation",
  403,
  undefined,
  null,
  null,
  undefined,
  SECRET,
);

describe("an AWS shared settings read", () => {
  it("names the target and the denied action, and only then says read access", async () => {
    const words = await stopFor(target("security-group"), denied);
    expect(words).toContain("security-group:sg-01234567");
    expect(words).toContain("ec2:DescribeSecurityGroups (HTTP 403, UnauthorizedOperation) was denied");
    expect(words).toContain("Grant the setup session read access to ec2:DescribeSecurityGroups");
    expect(words).not.toContain("port 53");
    expect(words).not.toContain("SECRET-MARKER");
  });

  it("names the operation and code of a denied direct read", async () => {
    const words = await stopFor(
      target("filters"),
      // CloudWatch Logs answers a denial with HTTP 400.
      new AwsError("logs", "DescribeMetricFilters", "denied", 400, "AccessDeniedException", null, SECRET),
    );
    expect(words).toContain("filters:/example/log");
    expect(words).toContain("logs:DescribeMetricFilters (HTTP 400, AccessDeniedException) was denied");
    expect(words).not.toContain("Unknown");
    expect(words).not.toContain("SECRET-MARKER");
  });

  it("names an explicit deny without telling the person to add a grant", async () => {
    const words = await stopFor(
      target("routes"),
      new AwsCallError("ec2", "DescribeRouteTables", "AccessDenied", 403, undefined, "service control policy"),
    );
    expect(words).toContain("explicit deny in a service control policy");
    expect(words).not.toContain("Grant the setup session");
  });

  it("asks for a new session when the session expired", async () => {
    const words = await stopFor(
      target("delegation"),
      new AwsCallError("route53", "ListResourceRecordSets", "ExpiredToken", 403),
    );
    expect(words).toContain("Your AWS session expired");
    expect(words).toContain("renew the credentials for AWS profile dev");
    expect(words).not.toMatch(/read access|denied/i);
  });
});

const notDenied: [string, SharedTarget | null, unknown, string][] = [
  [
    "unreachable parent",
    target("delegation"),
    new DelegationReadError(zone, PARENT, [RESOLVER], [], "unreachable"),
    "port 53",
  ],
  [
    "unusable parent answer",
    target("delegation"),
    new DelegationReadError(
      zone,
      PARENT,
      [RESOLVER],
      [{ ns: "ns.example.com", ip: "192.0.2.9", outcome: "REFUSED" }],
      "answered-unusably",
    ),
    "ns.example.com (192.0.2.9) answered REFUSED",
  ],
  [
    "throttled",
    target("routes"),
    new AwsCallError("ec2", "DescribeRouteTables", "ThrottlingException", 400),
    "AWS throttled ec2:DescribeRouteTables",
  ],
  [
    "EC2 request limit",
    target("routes"),
    new AwsCallError("ec2", "DescribeRouteTables", "RequestLimitExceeded", 503),
    "AWS throttled ec2:DescribeRouteTables",
  ],
  [
    "server error",
    target("routes"),
    new AwsError("ec2", "DescribeRouteTables", "server", 503, "ServiceUnavailable", null, SECRET),
    "server error",
  ],
  ["timeout", target("routes"), new AwsCallError("ec2", "DescribeRouteTables", "Timeout", null), "failed or timed out"],
  ["network", target("filters"), new TransportError("network", "connection reset"), "failed or timed out"],
  [
    "malformed AWS answer",
    target("routes"),
    new AwsError("ec2", "DescribeRouteTables", "malformed", 200, "MalformedResponse", null),
    "shape setup does not expect",
  ],
  ["unexpected shape", target("routes"), new UnexpectedAnswer("Missing or ambiguous setting"), "shape setup expects"],
  ["schema", target("routes"), new ZodError([]), "shape setup expects"],
  [
    "no cluster access",
    target("namespace"),
    new ClusterAccessUnavailable("Cluster access unavailable"),
    "setup eks-access",
  ],
  ["cluster refused", target("namespace"), new KubeClientError("KUBE_FORBIDDEN", "forbidden"), "KUBE_FORBIDDEN"],
  [
    "expired",
    target("routes"),
    new AwsError("ec2", "DescribeRouteTables", "client", 400, "ExpiredTokenException", null),
    "session expired",
  ],
  ["session unavailable", null, new SharedSessionUnavailable(), "approved administrator session is unavailable"],
  ["local state", null, new Error("Missing setup parameters"), "saved state"],
  ["unknown", target("routes"), new Error(SECRET), "could not tell why"],
];

describe("every shared settings stop", () => {
  it.each(notDenied)("%s names its cause without blaming read access", async (_name, failed, cause, part) => {
    for (const when of ["before", "installed"] as const) {
      const words = failed === null ? sharedReadStop(cause, when).join("\n") : await stopFor(failed, cause, when);
      expect(words).toContain(part);
      expect(words).not.toMatch(/read access|Check read/i);
      expect(words).not.toContain("SECRET-MARKER");
      if (failed !== null) expect(words).toContain(failed.kind + ":" + failed.id);
      expect(words.endsWith("Nothing was submitted.")).toBe(when === "before");
    }
  });
});

it("lets a missing administrator session through whole, so setup can finish without a receipt", async () => {
  const missing = new SharedSessionUnavailable();
  const fail = () => Promise.reject(missing);
  await expect(captureSharedBaseline(at, [delegation], fail)).rejects.toBe(missing);
  const baseline = await captureSharedBaseline(at, [delegation], () => Promise.resolve([]));
  await expect(foundingBaseline(baseline, "hub", fail)).rejects.toBe(missing);
  await expect(foundingBaseline(baseline, "hub", () => Promise.reject(denied))).rejects.toBeInstanceOf(SharedReadError);
});

it("refuses a saved baseline that is gone or not the approved one, in words about the plan", async () => {
  const baseline = await captureSharedBaseline(at, [delegation], () => Promise.resolve([]));
  const text = canonicalJson(baseline);
  const sha = baselineSha256(baseline);
  expect(approvedBaseline(text, at.installId, sha)).toEqual(baseline);
  for (const [saved, install, approved] of [
    ["", at.installId, sha],
    ["{", at.installId, sha],
    [text, "bcdefghi", sha],
    [text, at.installId, "0".repeat(64)],
    [text, at.installId, undefined],
    [canonicalJson({ ...baseline, capturedAt: "2026-10-23T09:00:00.000Z" }), at.installId, sha],
  ] as const)
    expect(approvedBaseline(saved, install, approved)).toBeUndefined();
  const words = changedBaselineStop("go-1.baseline");
  expect(words).toContain("go-1.baseline is missing or does not match the approved plan");
  expect(words).toContain("Run warden setup go again to review a new plan.");
  expect(words).not.toMatch(/read access/i);
  expect(words.endsWith("Nothing was submitted.")).toBe(true);
});
