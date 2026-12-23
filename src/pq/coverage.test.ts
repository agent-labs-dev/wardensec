import { expect, it } from "vitest";
import { GENESIS_DOMAIN, OWNER_DOMAIN } from "../authority/kernel/genesis.js";
import { SETUP_V1_BYTES } from "../authority/setup-words.js";
import { assessCoverage, type CollectorOutcome, coverageSurfaces, coverageVersion } from "./coverage.js";
import register from "./data/coverage.json" with { type: "json" };

it("records the setup commitment separately from scanned surfaces", () => {
  expect(register.setupCommitment).toEqual({
    entropyBits: SETUP_V1_BYTES * 8,
    derivation: "SHA-256",
    domains: [GENESIS_DOMAIN, OWNER_DOMAIN].map((domain) => domain.slice(0, -1)),
    memoryHard: false,
  });
});

it("registers exactly the 58 inventory surfaces", () => {
  expect(coverageVersion).toBe(1);
  expect(coverageSurfaces.map(({ id }) => id)).toEqual([
    "01",
    "02",
    "03",
    "04",
    "05",
    "06",
    "07",
    "08",
    "09",
    "10",
    "11",
    "12",
    "13",
    "14",
    "15",
    "16",
    "17",
    "18",
    "19",
    "20",
    "21",
    "22",
    "23",
    "24",
    "25",
    "26",
    "27",
    "28",
    "29",
    "30",
    "31",
    "32",
    "33",
    "34",
    "35",
    "36",
    "37",
    "38",
    "39",
    "40",
    "41",
    "42",
    "43",
    "44",
    "45",
    "46",
    "47",
    "48",
    "49",
    "50",
    "51",
    "52",
    "53",
    "54",
    "55",
    "56",
    "57",
    "58",
  ]);
});

const account = "000000000123";
const region = "us-east-1";
const regional = { scope: "regional", region } as const;
const global = { scope: "global" } as const;
const cluster = { scope: "cluster", cluster: "requested", region } as const;
const request = { account, regions: [region], clustersRequested: [], eligibility: [], outcomes: [] } as const;

function receipt(
  operation: string,
  status: CollectorOutcome["status"],
  service = "ELBv2",
  surfaceId = "01",
): CollectorOutcome {
  return { surfaceId, account, service, location: regional, operation, status };
}

const listenerReads = [
  "DescribeLoadBalancers",
  "DescribeListeners",
  "DescribeSSLPolicies",
  "DescribeTags",
  "DescribeListenerCertificates",
];

it("seeds unreachable requested clusters independently of service discovery", () => {
  const result = assessCoverage({ ...request, requestedSurfaceIds: ["16"], clustersRequested: [cluster, cluster] });
  expect(result.denominator).toBe(1);
  expect(result.surfaces[0]).toMatchObject({ status: "not-looked-at" });
  expect(result.surfaces[0]?.cells.filter(({ operation }) => operation === "list:Ingresses")).toMatchObject([
    { location: cluster, eligibility: "unknown" },
  ]);
});

it("keeps recorded denials without positive service eligibility and returns unmatched outcomes", () => {
  const denied = receipt("DescribeListeners", "access-denied");
  const unmatched = [
    receipt("UnregisteredOperation", "covered"),
    { ...denied, surfaceId: "99" },
    { ...denied, account: "000000000124" },
    { ...denied, location: { scope: "regional", region: "us-west-1" } as const },
  ];
  const result = assessCoverage({ ...request, requestedSurfaceIds: ["01"], outcomes: [denied, ...unmatched] });
  expect(result.surfaces).toHaveLength(1);
  expect(result.denominator).toBe(1);
  expect(result.surfaces[0]?.status).toBe("access-denied");
  expect(result.unmatchedOutcomes).toEqual(unmatched);
});

it("removes only affirmatively ineligible scopes and keeps eligibility scoped to the account and region", () => {
  const eligibility = [
    { account, service: "ELBv2", location: regional, status: "ineligible", evidence: "Service disabled in region" },
  ] as const;
  const only = { ...request, requestedSurfaceIds: ["01"], eligibility };
  expect(assessCoverage(only)).toMatchObject({ denominator: 0, surfaces: [{ status: "not-applicable" }] });
  for (const scope of [{ account: "000000000124" }, { regions: [region, "us-west-2"] }]) {
    expect(assessCoverage({ ...only, ...scope })).toMatchObject({
      denominator: 1,
      surfaces: [{ status: "not-looked-at" }],
    });
  }
  expect(assessCoverage({ ...only, eligibility: [{ ...eligibility[0], evidence: "" }] }).denominator).toBe(1);
  const conflicting = receipt("DescribeListeners", "access-denied");
  expect(assessCoverage({ ...only, outcomes: [conflicting] }).surfaces[0]?.status).toBe("access-denied");
});

it("requires every listener read and retains partial pages, denials and algorithm gaps", () => {
  const only = { ...request, requestedSurfaceIds: ["01"] };
  const outcomes = listenerReads.map((operation) => receipt(operation, "covered"));
  expect(assessCoverage({ ...only, outcomes })).toMatchObject({ denominator: 1, surfaces: [{ status: "covered" }] });
  expect(assessCoverage({ ...only, outcomes: outcomes.slice(0, 2) }).surfaces[0]).toMatchObject({
    status: "not-looked-at",
    gaps: [
      { operation: "DescribeSSLPolicies" },
      { operation: "DescribeTags" },
      { operation: "DescribeListenerCertificates" },
    ],
  });
  for (const [status, expected] of [
    ["partial", "not-looked-at"],
    ["unavailable", "not-looked-at"],
    ["access-denied", "access-denied"],
    ["visible-but-algorithm-unknown", "visible-but-algorithm-unknown"],
  ] as const) {
    expect(
      assessCoverage({ ...only, outcomes: [...outcomes, receipt("DescribeSSLPolicies", status)] }).surfaces[0]?.status,
    ).toBe(expected);
  }
});

it("keeps certificate lookup dependencies until every applicable source is accounted for", () => {
  const only = { ...request, requestedSurfaceIds: ["05"] };
  const surface = coverageSurfaces.find(({ id }) => id === "05");
  if (!surface) throw new Error("Missing fixture surface");
  const outcomes = surface.inputs
    .filter(({ service }) => service === "ELBv2")
    .map(({ operation }) => receipt(operation, "covered", "ELBv2", "05"));
  expect(assessCoverage({ ...only, outcomes }).surfaces[0]).toMatchObject({
    status: "not-looked-at",
    gaps: expect.arrayContaining([
      expect.objectContaining({ service: "ACM", operation: "GetCertificate", requirement: "alternative" }),
      expect.objectContaining({ service: "IAM", operation: "GetServerCertificate", requirement: "alternative" }),
    ]),
  });
  const acm = receipt("GetCertificate", "covered", "ACM", "05");
  const iam = {
    ...receipt("GetServerCertificate", "not-applicable", "IAM", "05"),
    reason: "No IAM certificate references",
  };
  const metadata = {
    ...receipt("DescribeCertificate", "not-applicable", "ACM", "05"),
    reason: "No separate metadata join needed",
  };
  expect(assessCoverage({ ...only, outcomes: [...outcomes, acm, metadata] }).surfaces[0]?.status).toBe("not-looked-at");
  expect(assessCoverage({ ...only, outcomes: [...outcomes, acm, metadata, iam] }).surfaces[0]?.status).toBe("covered");
});

it("preserves scoped row labels, typed inputs and endpoint evidence granularity", () => {
  const row = (id: string) => coverageSurfaces.find((surface) => surface.id === id);
  expect(row("15")).toMatchObject({
    evidenceKinds: expect.arrayContaining(["public-material"]),
    inputs: expect.arrayContaining([
      expect.objectContaining({ service: "EKS", scope: "regional", operation: "ListClusters" }),
    ]),
  });
  expect(row("20")).toMatchObject({
    fields: expect.arrayContaining(["eventName = SendSSHPublicKey", "eventTime"]),
    inputs: expect.arrayContaining([
      expect.objectContaining({ service: "CloudTrail", operation: "BoundedLogCursor", requirement: "conditional" }),
    ]),
  });
  expect(row("23")?.fields).toContain("SecurityPolicy.{SshKexs,SshCiphers,SshMacs,TlsCiphers}");
  expect(row("39")).toMatchObject({
    fields: expect.arrayContaining(["ProtocolType,ApiEndpoint,DisableExecuteApiEndpoint"]),
    inputs: expect.arrayContaining([
      expect.objectContaining({ service: "AppSync", operation: "ListDomainNames" }),
      expect.objectContaining({ service: "APIGWv2", operation: "GetDomainNames" }),
    ]),
  });
  expect(row("42")?.remedy).toBe("guided");
  expect(row("58")).toMatchObject({ surface: ["Backup", "storage CMKs"].join("/"), role: ["Backup", "KMS"].join("/") });
  for (const [id, service, operation] of [
    ["46", "Signer", "GetSigningProfile"],
    ["47", "KMS", "DescribeKey"],
    ["56", "KMS", "DescribeKey"],
    ["56", "PCA", "DescribeCertificateAuthority"],
    ["58", "KMS", "DescribeKey"],
  ]) {
    expect(row(id ?? "")?.inputs).toContainEqual(
      expect.objectContaining({ service, operation, requirement: "conditional" }),
    );
  }

  const endpointsRequested = [
    { service: "ACM", region, partition: "aws", host: "acm.example.test", operation: "ListCertificates" },
    { service: "ACM", region, partition: "aws-cn", host: "acm.cn.example.test", operation: "DescribeCertificate" },
    { service: "Other", region, partition: "aws", host: "api.example.test", operation: "Get" },
  ];
  const results = assessCoverage({ ...request, requestedSurfaceIds: ["06", "28"], endpointsRequested });
  expect(results.denominator).toBe(2);
  expect(results.surfaces[0]?.cells.every(({ location }) => location.scope === global.scope)).toBe(true);
  expect(
    results.surfaces[1]?.cells
      .filter(({ operation }) => operation === "BoundedLogCursor")
      .map(({ location }) => location),
  ).toEqual(endpointsRequested.map((endpoint) => ({ ...endpoint, scope: "endpoint" })));
});
