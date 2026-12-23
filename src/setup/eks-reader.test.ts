import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { AccessEntry } from "../awslite/svc/eks.js";
import {
  createVerifiedReader,
  eksReaderGrant,
  readEksReaderSurvivors,
  removeVerifiedReader,
  supportsReaderAccessEntry,
} from "./eks-reader.js";

const ACCOUNT = "123456789012";
const GRANT = eksReaderGrant(`arn:aws:eks:us-east-1:${ACCOUNT}:cluster/test`, ACCOUNT, "abcd2345");
const ARN = `arn:aws:eks:us-east-1:${ACCOUNT}:access-entry/test/role/${ACCOUNT}/Wardensec-Hub-ReadOnly/aaaa-1234`;
const ENTRY: AccessEntry = {
  principalArn: GRANT.principalArn,
  accessEntryArn: ARN,
  kubernetesGroups: [GRANT.group],
  username: GRANT.username,
  type: "STANDARD",
  createdAt: null,
  modifiedAt: null,
  tags: { "wardensec:install": GRANT.installId },
};
const absent = new AwsError("eks", "DescribeAccessEntry", "not_found", 404, "ResourceNotFoundException", null);

const client = () => ({
  describeAccessEntry: vi.fn().mockResolvedValue(ENTRY),
  listAssociatedAccessPolicies: vi.fn().mockResolvedValue({ items: [], next: null }),
  createApprovedEntry: vi.fn().mockResolvedValue(ENTRY),
  deleteApprovedEntry: vi.fn().mockResolvedValue(true),
});

describe("approved EKS reader mapping", () => {
  it("requires administrator mapping for CONFIG_MAP and an unread mode", () => {
    expect(supportsReaderAccessEntry("API")).toBe(true);
    expect(supportsReaderAccessEntry("API_AND_CONFIG_MAP")).toBe(true);
    expect(supportsReaderAccessEntry("CONFIG_MAP")).toBe(false);
    expect(supportsReaderAccessEntry(null)).toBe(false);
  });

  it("refuses to assume access when EKS refuses entry creation", async () => {
    const aws = client();
    aws.describeAccessEntry.mockRejectedValue(absent);
    aws.createApprovedEntry.mockRejectedValue(
      new AwsError("eks", "CreateAccessEntry", "denied", 403, "AccessDeniedException", null),
    );
    await expect(createVerifiedReader(GRANT, aws)).rejects.toThrow("denied");
    expect(aws.listAssociatedAccessPolicies).not.toHaveBeenCalled();
  });

  it("returns the exact created entry identity from a verified mapping", async () => {
    const aws = client();
    aws.describeAccessEntry.mockRejectedValue(absent);
    await expect(createVerifiedReader(GRANT, aws)).resolves.toBe(ARN);
    expect(aws.createApprovedEntry).toHaveBeenCalledWith(GRANT);
  });

  it("leaves a pre-existing entry untouched", async () => {
    const aws = client();
    await expect(createVerifiedReader(GRANT, aws)).rejects.toThrow("already maps");
    expect(aws.createApprovedEntry).not.toHaveBeenCalled();
  });

  it("removes only the signed entry and remains idempotent after deletion", async () => {
    const aws = client();
    await expect(removeVerifiedReader(GRANT, ARN, aws)).resolves.toBe(true);
    expect(aws.deleteApprovedEntry).toHaveBeenCalledWith(ARN, "test", GRANT.principalArn);
    aws.describeAccessEntry.mockRejectedValue(absent);
    await expect(removeVerifiedReader(GRANT, ARN, aws)).resolves.toBe(false);
    expect(aws.deleteApprovedEntry).toHaveBeenCalledTimes(1);
  });

  it("refuses a replacement or an entry with any unread associated policy page", async () => {
    const aws = client();
    await expect(removeVerifiedReader(GRANT, ARN.replace("aaaa", "bbbb"), aws)).rejects.toThrow("approved removal");
    for (const next of ["more", ""]) {
      aws.listAssociatedAccessPolicies.mockResolvedValue({ items: [], next });
      await expect(removeVerifiedReader(GRANT, ARN, aws)).rejects.toThrow("incomplete policy reading");
    }
    expect(aws.deleteApprovedEntry).not.toHaveBeenCalled();
  });
});

it("leaves an entry with a modified Kubernetes username in place", async () => {
  const aws = client();
  aws.describeAccessEntry.mockResolvedValue({ ...ENTRY, username: "altered-user" });
  await expect(removeVerifiedReader(GRANT, ARN, aws)).rejects.toThrow("approved removal");
  expect(aws.deleteApprovedEntry).not.toHaveBeenCalled();
});

it("names a surviving, replaced or unread entry after removal", async () => {
  const aws = client();
  const saved = [{ grant: GRANT, entryArn: ARN }];
  await expect(readEksReaderSurvivors(saved, () => aws)).resolves.toEqual([{ arn: ARN, state: "present" }]);
  aws.describeAccessEntry.mockResolvedValue({ ...ENTRY, username: "changed" });
  await expect(readEksReaderSurvivors(saved, () => aws)).resolves.toEqual([{ arn: ARN, state: "replaced" }]);
  aws.describeAccessEntry.mockRejectedValue(new Error("unread"));
  await expect(readEksReaderSurvivors(saved, () => aws)).resolves.toEqual([{ arn: ARN, state: "unread" }]);
  aws.describeAccessEntry.mockRejectedValue(absent);
  await expect(readEksReaderSurvivors(saved, () => aws)).resolves.toEqual([]);
});
