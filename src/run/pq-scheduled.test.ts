import { expect, it, vi } from "vitest";
import { cloudFrontInventoryClient } from "../awslite/svc/cloudfront-inventory.js";
import type { CloudFrontReads } from "../collectors/aws/pq-cloudfront.js";
import { PqReadiness } from "../console/model/cases.js";
import { ACCOUNT, OTHER_ACCOUNT, T1 } from "../model/__fixtures__/samples.js";
import { sha256Hex } from "../model/primitives.js";
import { CollectorReceipt } from "../model/receipt.js";
import { Fake, serviceOptions, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import type { RunArtifacts } from "./lifecycle.js";
import { cloudFrontReadsFrom } from "./pq-cloudfront.js";
import { pqReadinessReportText, recordPqReadiness, saveScheduledCloudFront } from "./pq-readiness-record.js";
import { scheduledCloudFront } from "./pq-scheduled.js";

const keyed = (s: string) => sha256Hex(s).slice(0, 32);
const account = { account: ACCOUNT, status: "OK" } as const;
const empty = async () => ({ items: [], complete: true, outcome: { status: "covered" as const } });
const unexpected = (): Promise<never> => Promise.reject(new Error("unexpected detail read"));
const reads: CloudFrontReads = {
  partition: "commercial",
  listDistributions: async () => ({ ...(await empty()), items: ["EPRIVATE"] }),
  listDistributionTenants: empty,
  listConnectionGroups: empty,
  getDistribution: async (id) => ({
    value: {
      id,
      domain: "private.example",
      aliases: ["alias.example"],
      status: "Deployed",
      mode: "direct",
      enabled: true,
      staging: false,
      continuousDeploymentPolicyId: null,
      certificate: {
        CloudFrontDefaultCertificate: false,
        ACMCertificateArn: "private-certificate",
        IAMCertificateId: null,
        MinimumProtocolVersion: "TLSv1.3_2025",
        SSLSupportMethod: "sni-only",
      },
      origins: [
        {
          id: "private-origin",
          kind: "custom",
          domain: "origin.example",
          accessControlId: null,
          vpcOriginId: null,
          policy: "https-only",
          protocols: ["TLSv1.2"],
        },
      ],
      groups: [],
      routes: [{ path: null, target: "private-origin", viewerProtocolPolicy: "https-only" }],
    },
  }),
  getOriginAccessControl: unexpected,
  getVpcOrigin: unexpected,
};

async function report(accounts: Parameters<typeof scheduledCloudFront>[0], get: () => CloudFrontReads | null) {
  const a = { extra: new Map() } as unknown as RunArtifacts;
  saveScheduledCloudFront(a, await scheduledCloudFront(accounts, T1, keyed, get));
  return PqReadiness.parse(recordPqReadiness(a, []));
}

it("adds both CloudFront legs once per account, with only keyed identities in the saved report", async () => {
  const get = vi.fn(() => reads);
  const view = await report([account, { ...account, account: OTHER_ACCOUNT }], get);
  expect(get).toHaveBeenCalledTimes(2);
  expect(view.counts?.observed).toBe(4);
  expect(new Set(view.items.map((row) => row.resource)).size).toBe(4);
  expect(view.items.slice(0, 2)).toMatchObject([
    { rule: "pq-cloudfront-viewer", algorithm: "TLSv1.3_2025", status: "observed" },
    { rule: "pq-cloudfront-origin", algorithm: "TLS, TLSv1.2", status: "observed" },
  ]);
  expect(view.unread.map((row) => row.surface)).not.toContain("CloudFront");
  expect(pqReadinessReportText(view)).not.toMatch(/EPRIVATE|private-|\.example|123456789012/);
});

it("keeps a gap for a refused, incomplete or unvisited distribution inventory but accepts a proven empty one", async () => {
  for (const client of [
    null,
    { ...reads, getDistribution: async () => ({ outcome: { status: "access-denied" as const } }) },
    { ...reads, listConnectionGroups: async () => ({ items: [], complete: false }) },
  ]) {
    const view = await report([account], () => client);
    expect(view.unread.map((row) => row.surface)).toContain("CloudFront");
  }
  const partial = await report([account, { account: OTHER_ACCOUNT, status: "FAILED" }], () => reads);
  expect(partial.items).toHaveLength(2);
  expect(partial.unread.map((row) => row.surface)).toContain("CloudFront");
  const none = await report([account], () => ({ ...reads, listDistributions: empty }));
  expect(none.items).toEqual([]);
  expect(none.unread.map((row) => row.surface)).not.toContain("CloudFront");
});

it("attributes each failed API to its account once, even when both TLS legs depend on it", async () => {
  const role = `arn:aws:iam::${OTHER_ACCOUNT}:role/Wardensec-Spoke-ReadOnly`;
  const result = await scheduledCloudFront(
    [account, { ...account, account: OTHER_ACCOUNT }],
    T1,
    keyed,
    (id) =>
      id === ACCOUNT
        ? reads
        : {
            ...reads,
            listDistributions: async () => ({ ...(await empty()), items: ["EONE", "ETWO"] }),
            getDistribution: async () => ({ outcome: { status: "access-denied" } }),
          },
    () => role,
  );
  expect(result.coverage).toBe("partial");
  expect(result.items).toHaveLength(2);
  expect(result.receipts).toHaveLength(1);
  const api = "cloudfront:GetDistribution";
  expect(CollectorReceipt.parse(result.receipts[0])).toMatchObject({
    collector: "cloudfront",
    account: OTHER_ACCOUNT,
    region: "global",
    status: "PARTIAL",
    reason: "AccessDenied",
    next_token_exhausted: false,
    expected_actions_denied: [api],
    errors: [{ api, code: "AccessDenied", count: 2 }],
    read_observations: [{ status: "unread", subject: api, cause: "AccessDenied", denial: { role, permission: api } }],
  });
  expect(JSON.stringify(result.receipts)).not.toMatch(/EONE|ETWO/);
});

it("preserves observed TLS rows and records one denied listing if the next page is refused", async () => {
  const fake = new Fake((_, index) =>
    index === 0
      ? xmlAnswer(
          "<DistributionList><Quantity>1</Quantity><IsTruncated>true</IsTruncated><NextMarker>EONE</NextMarker><Items><DistributionSummary><Id>EONE</Id></DistributionSummary></Items></DistributionList>",
        )
      : xmlAnswer("<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>", 403),
  );
  const { listDistributions } = cloudFrontReadsFrom(cloudFrontInventoryClient(serviceOptions(fake.transport)), () =>
    Promise.resolve(),
  );
  const result = await scheduledCloudFront([account], T1, keyed, () => ({ ...reads, listDistributions }));
  expect(fake.requests).toHaveLength(2);
  expect(result.items).toHaveLength(2);
  expect(result.coverage).toBe("partial");
  expect(result.receipts).toMatchObject([
    {
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      errors: [{ api: "cloudfront:ListDistributions", count: 1 }],
      expected_actions_denied: ["cloudfront:ListDistributions"],
    },
  ]);
});

it("records an interrupted listing, an unavailable session and a thrown API error separately", async () => {
  const first = await scheduledCloudFront([account], T1, keyed, () => ({
    ...reads,
    listConnectionGroups: async () => ({ items: [], complete: false, outcome: { status: "partial" } }),
  }));
  expect(first.receipts).toMatchObject([{ status: "PARTIAL", errors: [{ api: "cloudfront:ListConnectionGroups" }] }]);
  const missing = await scheduledCloudFront([account], T1, keyed, () => null);
  expect(missing.receipts).toMatchObject([
    { status: "FAILED", errors: [{ api: "sts:AssumeRole", code: "SessionUnavailable" }] },
  ]);
  const thrown = await scheduledCloudFront([account], T1, keyed, () => ({
    ...reads,
    listDistributionTenants: () => Promise.reject(Object.assign(new Error("private"), { name: "RequestTimeout" })),
  }));
  expect(thrown.receipts).toMatchObject([
    {
      status: "FAILED",
      reason: "Timeout",
      errors: [{ api: "cloudfront:ListDistributionTenants", code: "RequestTimeout" }],
    },
  ]);
  expect(JSON.stringify(thrown.receipts)).not.toContain("private");
});

it("does not treat a provider limitation or a proven empty inventory as an API failure", async () => {
  for (const client of [reads, { ...reads, listDistributions: empty }]) {
    const result = await scheduledCloudFront([account], T1, keyed, () => client);
    expect(result.receipts).toEqual([]);
    expect(result.coverage).toBe("complete");
  }
});
