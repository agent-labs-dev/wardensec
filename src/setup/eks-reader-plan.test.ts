import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { recordedReleaseCommand } from "../release/command.js";
import { eksReaderGrant } from "./eks-reader.js";
import {
  applyApprovedEksReaderPlan,
  eksReaderPlanLines,
  readEksReaderPlan,
  readerPrediction,
} from "./eks-reader-plan.js";

import { actionNames, EKS_READER_ACTIONS } from "./step-actions.js";

const account = "123456789012";
const RELEASE = "0.4.0-alpha.4";
const arn = `arn:aws:eks:us-east-1:${account}:cluster/example`;
const open = {
  arn,
  endpoint: "https://example.gr7.us-east-1.eks.amazonaws.com",
  certificateAuthority: { data: "Y2E=" },
  accessConfig: { authenticationMode: "API" },
  resourcesVpcConfig: {
    endpointPublicAccess: true,
    endpointPrivateAccess: false,
    publicAccessCidrs: ["0.0.0.0/0"],
  },
};
const restricted = { ...open, resourcesVpcConfig: { ...open.resourcesVpcConfig, publicAccessCidrs: ["192.0.2.1/32"] } };
const privateOnly = {
  ...open,
  resourcesVpcConfig: { ...open.resourcesVpcConfig, endpointPublicAccess: false, endpointPrivateAccess: true },
};

describe("own-network EKS reader preflight", () => {
  it("refuses a receipt naming a different cluster before enrollment", async () => {
    const [row] = await readEksReaderPlan({
      selected: arn,
      partition: "aws",
      account,
      installId: "abcd2345",
      release: RELEASE,
      regionalRead: () => ({ call: vi.fn().mockResolvedValue({ cluster: open }) }),
      proof: () => ({
        arn: arn + "-other",
        endpoint: open.endpoint,
        caSha256: "a".repeat(64),
        accessPlan: "b".repeat(64),
        installId: "abcd2345",
        roleUid: "first",
        bindingUid: "second",
      }),
    });
    expect(row?.proof).toBeUndefined();
    expect(row?.administrator?.apply).toContain(
      recordedReleaseCommand("setup", "eks-access", ["--parameter", `WatchInsideEks=${arn}`, "--plan-sha"], RELEASE),
    );
  });

  it("predicts the public, restricted, private and administrator-mapped cases from EKS", () => {
    expect(readerPrediction(open)).toBe("public");
    expect(readerPrediction(restricted)).toBe("restricted");
    expect(readerPrediction(privateOnly)).toBe("private");
    expect(readerPrediction({ ...open, accessConfig: { authenticationMode: "CONFIG_MAP" } })).toBe("authentication");
  });

  it("shows the cluster change, operator command and verified manifest before approval", async () => {
    const call = vi.fn().mockResolvedValue({ cluster: restricted });
    const regionalRead = vi.fn((): ReadOnlyAws => ({ call }));
    const rows = await readEksReaderPlan({
      selected: `${arn},${arn}`,
      partition: "aws",
      account,
      installId: "abcd2345",
      release: RELEASE,
      regionalRead,
    });
    expect(regionalRead).toHaveBeenCalledExactlyOnceWith("us-east-1");
    expect(call).toHaveBeenCalledExactlyOnceWith("eks", "DescribeCluster", { name: "example" }, expect.anything());
    expect(rows).toHaveLength(1);
    const lines = eksReaderPlanLines(rows).join("\n");
    expect(lines).toContain("Planning read · eks:DescribeCluster");
    expect(lines).toContain("not available in this release");
    expect(lines).toContain("allow Warden’s address, then verify a scanner read");
    expect(lines).toContain("gains one administrator-managed reader access entry");
    expect(lines).toContain('publicAccessCidrs=192.0.2.1/32,"$WARDEN_EGRESS_CIDR"');
    expect(lines).toContain(recordedReleaseCommand("setup", "eks-access", ["--parameter", "WatchInsideEks="], RELEASE));
    expect(lines).toContain('"clusterrolebindings"');
    expect(lines).not.toContain('"secrets"');
  });

  it("refuses a returned cluster whose ARN does not match the selection", async () => {
    const regionalRead = (): ReadOnlyAws => ({
      call: vi.fn().mockResolvedValue({ cluster: { ...open, arn: `${arn}-other` } }),
    });
    await expect(
      readEksReaderPlan({
        selected: arn,
        partition: "aws",
        account,
        installId: undefined,
        release: RELEASE,
        regionalRead,
      }),
    ).rejects.toThrow("different cluster");
  });
});

it("shows the digest-checked administrator command for a CONFIG_MAP-only cluster", async () => {
  const regionalRead = (): ReadOnlyAws => ({
    call: vi.fn().mockResolvedValue({ cluster: { ...open, accessConfig: { authenticationMode: "CONFIG_MAP" } } }),
  });
  const rows = await readEksReaderPlan({
    selected: arn,
    partition: "aws",
    account,
    installId: "abcd2345",
    release: RELEASE,
    regionalRead,
  });
  const output = eksReaderPlanLines(rows).join("\n");
  expect(output).toContain("AWS-side only");
  expect(output).toContain(recordedReleaseCommand("setup", "eks-access", ["--parameter", "WatchInsideEks="], RELEASE));
  expect(output).toContain("eksctl create iamidentitymapping");
  expect(output).toContain("--group wardensec-reader-abcd2345 --no-duplicate-arns");
  expect(output).not.toContain("gains one administrator-managed reader access entry");
});

it("refuses a changed administrator manifest before opening the scoped write client", async () => {
  const regionalRead = (): ReadOnlyAws => ({
    call: vi
      .fn()
      .mockResolvedValue({ cluster: { ...open, endpoint: "https://example.gr7.us-east-1.eks.amazonaws.com" } }),
  });
  const rows = await readEksReaderPlan({
    selected: arn,
    partition: "aws",
    account,
    installId: "abcd2345",
    release: RELEASE,
    regionalRead,
  });
  const client = vi.fn();
  const keep = vi.fn();
  await expect(
    applyApprovedEksReaderPlan({
      rows,
      account,
      installId: "bbbb2345",
      release: RELEASE,
      client,
      prepare: vi.fn(),
      keep,
      enroll: vi.fn(),
    }),
  ).rejects.toThrow("differs from the approved plan");
  const edited = rows.map((row) => {
    if (!row.administrator) throw new Error("Missing fixture manifest");
    return { ...row, administrator: { ...row.administrator, manifest: "{}" } };
  });
  await expect(
    applyApprovedEksReaderPlan({
      rows: edited,
      account,
      installId: "abcd2345",
      release: RELEASE,
      client,
      prepare: vi.fn(),
      keep,
      enroll: vi.fn(),
    }),
  ).rejects.toThrow("differs from the approved plan");
  expect(client).not.toHaveBeenCalled();
  expect(keep).not.toHaveBeenCalled();
});

it("records the exact entry created by an approved managed plan", async () => {
  const regionalRead = (): ReadOnlyAws => ({
    call: vi
      .fn()
      .mockResolvedValue({ cluster: { ...open, endpoint: "https://example.gr7.us-east-1.eks.amazonaws.com" } }),
  });
  const rows = await readEksReaderPlan({
    selected: arn,
    partition: "aws",
    account,
    installId: "abcd2345",
    release: RELEASE,
    regionalRead,
  });
  const grant = eksReaderGrant(arn, account, "abcd2345");
  const entryArn = `arn:aws:eks:us-east-1:${account}:access-entry/example/role/${account}/Wardensec-Hub-ReadOnly/1234`;
  const install = {
    describeAccessEntry: vi
      .fn()
      .mockRejectedValue(
        new AwsError("eks", "DescribeAccessEntry", "not_found", 404, "ResourceNotFoundException", null),
      ),
    createApprovedEntry: vi.fn().mockResolvedValue({
      accessEntryArn: entryArn,
      principalArn: grant.principalArn,
      kubernetesGroups: [grant.group],
      username: grant.username,
      type: "STANDARD",
      tags: { "wardensec:install": grant.installId },
    }),
    listAssociatedAccessPolicies: vi.fn().mockResolvedValue({ items: [], next: null }),
  };
  const keep = vi.fn().mockResolvedValue(undefined);
  const input = {
    account,
    installId: grant.installId,
    release: RELEASE,
    client: () => install,
    prepare: vi.fn().mockResolvedValue(null),
    keep,
    verifyGrant: vi.fn().mockResolvedValue(true),
    enroll: vi.fn().mockResolvedValue(undefined),
  };
  await applyApprovedEksReaderPlan({ ...input, rows });
  expect(keep).toHaveBeenCalledExactlyOnceWith({ grant, entryArn });
  const manual = await readEksReaderPlan({
    manual: arn,
    partition: "aws",
    account,
    installId: grant.installId,
    release: RELEASE,
    regionalRead,
  });
  expect(eksReaderPlanLines(manual).join("\n")).toContain("aws eks create-access-entry");
  install.createApprovedEntry.mockClear();
  await expect(
    applyApprovedEksReaderPlan({ ...input, rows: manual, verifyGrant: () => Promise.resolve(false) }),
  ).rejects.toThrow(
    `differs from live access. Run ${recordedReleaseCommand("setup", "eks-access", ["--parameter", `WatchInsideEks=${arn}`, "--plan-sha"], RELEASE)}`,
  );
  expect(input.enroll).toHaveBeenCalledTimes(1);
  await applyApprovedEksReaderPlan({ ...input, rows: manual });
  expect(install.createApprovedEntry).not.toHaveBeenCalled();
  expect(input.enroll).toHaveBeenCalledTimes(2);
});

it("lists the EKS reader receipt runtime actions separately from the EKS planning read", () => {
  expect(actionNames(EKS_READER_ACTIONS)).toEqual([
    "cloudformation:DescribeStacks",
    "cloudformation:GetTemplate",
    "s3:HeadObject",
    "s3:GetObject",
    "s3:ListObjectVersions",
    "s3:PutObject",
  ]);
});
