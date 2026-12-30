import { expect, it } from "vitest";
import { readRetainedAuthority, SURVIVOR_READS } from "../../footprint/survivor-report.js";
import { AUTHORITY_ACCESS_AFTER_HUB } from "../../footprint/uninstall-words.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import { SDK_ACCOUNT, SdkError, sdkLoader } from "../__fixtures__/sdk.js";

const scope = { account: SDK_ACCOUNT, partition: "aws", region: "us-east-1", install: "q2r3s4t5" };
const bucket = `wardensec-authority-${scope.account}-${scope.install}-g01`;
const now = () => Date.parse("2026-11-30T14:00:00Z");
const first = "2036-11-30T14:00:00.000Z";
const later = "2036-11-30T15:00:00.000Z";
const version = (id: string) => ({ Key: `records/${id}`, VersionId: id });

function reader(table: Parameters<typeof sdkLoader>[0]) {
  const fake = sdkLoader(table);
  return {
    report: () =>
      readRetainedAuthority(
        runtimeAwsCaller({ region: scope.region, loader: fake.loader, allow: SURVIVOR_READS }),
        scope,
        bucket,
        now,
      ),
    calls: fake.calls,
  };
}

it("reads every page, summarizes legal holds and both compliance deadlines", async () => {
  const fixture = reader({
    "s3:ListObjectVersions": ({ KeyMarker }) =>
      KeyMarker
        ? { IsTruncated: false, Versions: [version("held")] }
        : {
            IsTruncated: true,
            NextKeyMarker: "records/first",
            NextVersionIdMarker: "first",
            Versions: [version("first")],
          },
    "s3:GetObjectRetention": ({ VersionId }) => ({
      Retention: { Mode: "COMPLIANCE", RetainUntilDate: VersionId === "first" ? first : later },
    }),
    "s3:GetObjectLegalHold": ({ VersionId }) => ({ LegalHold: { Status: VersionId === "held" ? "ON" : "OFF" } }),
  });
  expect(await fixture.report()).toEqual([
    `${bucket} is kept.`,
    AUTHORITY_ACCESS_AFTER_HUB,
    "Signed records have a 10-year compliance lock. At $0.023 per GiB per month, holding 1 GiB for 10 years costs $2.76 in storage.",
    "2 object versions listed. 1 on legal hold.",
    `Object Lock protects all kept versions from deletion or changes until at least ${first}.`,
    `Latest verified compliance retention ends at ${later}.`,
  ]);
  expect(fixture.calls.filter(({ action }) => action === "ListObjectVersions")).toHaveLength(2);
  expect(fixture.calls.filter(({ action }) => action === "GetObjectRetention")).toHaveLength(2);
  expect(fixture.calls.filter(({ action }) => action === "GetObjectLegalHold")).toHaveLength(2);
  expect(
    fixture.calls.every(({ input }) => input.Bucket === bucket && input.ExpectedBucketOwner === scope.account),
  ).toBe(true);
});

it("summarizes a thousand locked versions and keeps the exact ID of an unread version", async () => {
  const opaqueId = "Nf2mY6ZOJaBC1NrVQsiP5wuLqEt8dbxGS3Uog9zy";
  const fixture = reader({
    "s3:ListObjectVersions": () => ({
      IsTruncated: false,
      Versions: [
        ...Array.from({ length: 999 }, (_, i) => version(String(i))),
        { Key: `records/${opaqueId}`, VersionId: opaqueId },
      ],
    }),
    "s3:GetObjectRetention": () => ({ Retention: { Mode: "COMPLIANCE", RetainUntilDate: later } }),
    "s3:GetObjectLegalHold": ({ VersionId }) => {
      if (VersionId === opaqueId) throw new SdkError("AccessDenied", 403);
      return { LegalHold: { Status: "OFF" } };
    },
  });
  const lines = await fixture.report();
  expect(lines).toContain("1000 object versions listed. 0 on legal hold.");
  expect(lines.filter((line) => line.startsWith("Object "))).toEqual([
    `Object "[REDACTED:high_entropy]", version "${opaqueId}": legal hold could not be read.`,
  ]);
  expect(lines.length).toBeLessThan(10);
});

it("reads a version with no lock configuration as unprotected, not unread (the genesis claim)", async () => {
  const fixture = reader({
    "s3:ListObjectVersions": () => ({
      IsTruncated: false,
      Versions: [{ Key: "uninstall/genesis-claim.json", VersionId: "claim1" }],
    }),
    "s3:GetObjectRetention": () => {
      throw new SdkError("NoSuchObjectLockConfiguration", 404);
    },
    "s3:GetObjectLegalHold": () => {
      throw new SdkError("NoSuchObjectLockConfiguration", 404);
    },
  });
  const lines = await fixture.report();
  expect(lines).toContain(
    'Object "uninstall/genesis-claim.json", version "claim1" is not protected by an active compliance lock.',
  );
  expect(lines.join(" ")).not.toContain("could not be read");
});

it("names unprotected versions and keeps denied reads inconclusive", async () => {
  const ids = ["governance", "expired", "unlocked", "denied"];
  const fixture = reader({
    "s3:ListObjectVersions": () => ({ IsTruncated: false, Versions: ids.map(version) }),
    "s3:GetObjectRetention": ({ VersionId }) => {
      if (VersionId === "denied") throw new SdkError("AccessDenied", 403);
      if (VersionId === "unlocked") return {};
      return {
        Retention: {
          Mode: VersionId === "governance" ? "GOVERNANCE" : "COMPLIANCE",
          RetainUntilDate: VersionId === "expired" ? new Date(now() - 1) : later,
        },
      };
    },
    "s3:GetObjectLegalHold": ({ VersionId }) => {
      if (VersionId === "denied") throw new SdkError("AccessDenied", 403);
      return { LegalHold: { Status: "OFF" } };
    },
  });
  const lines = await fixture.report();
  for (const id of ids.slice(0, 2))
    expect(lines).toContain(`Object "records/${id}", version "${id}" is not protected by an active compliance lock.`);
  expect(lines).toContain('Object "records/unlocked", version "unlocked": retention could not be read.');
  expect(lines).toContain('Object "records/denied", version "denied": retention could not be read.');
  expect(lines).toContain('Object "records/denied", version "denied": legal hold could not be read.');
  expect(lines.join(" ")).not.toContain("protects all kept versions");
  expect(lines.every((line) => !line.includes('"denied" is not protected'))).toBe(true);
});

const completeVersion = {
  ...version("first"),
  IsLatest: true,
  LastModified: new Date("2026-11-29T10:30:00Z"),
  Owner: { ID: "owner", DisplayName: "display" },
  ETag: '"tag"',
  Size: 42,
  StorageClass: "STANDARD",
  ChecksumAlgorithm: ["SHA256"],
  ChecksumType: "FULL_OBJECT",
  RestoreStatus: { IsRestoreInProgress: false, RestoreExpiryDate: new Date(later) },
};
const completeMarker = {
  ...version("marker"),
  IsLatest: true,
  LastModified: new Date("2026-11-29T10:30:00Z"),
  Owner: { ID: "owner" },
};
const completePage = {
  IsTruncated: true,
  Versions: [completeVersion],
  DeleteMarkers: [completeMarker],
  NextKeyMarker: completeMarker.Key,
  NextVersionIdMarker: completeMarker.VersionId,
  KeyMarker: "",
  VersionIdMarker: "",
  Name: bucket,
  Prefix: "",
  Delimiter: "",
  MaxKeys: 2,
  CommonPrefixes: [],
  RequestCharged: "requester",
};
const malformedPages = [
  ...Object.keys(completePage).map((key) => [`page ${key}`, { ...completePage, [key]: null }] as const),
  ...Object.keys(completeVersion).map(
    (key) => [`version ${key}`, { ...completePage, Versions: [{ ...completeVersion, [key]: null }] }] as const,
  ),
  ...Object.keys(completeMarker).map(
    (key) =>
      [`delete marker ${key}`, { ...completePage, DeleteMarkers: [{ ...completeMarker, [key]: null }] }] as const,
  ),
  ...Object.keys(completeVersion.Owner).map(
    (key) =>
      [
        `version owner ${key}`,
        { ...completePage, Versions: [{ ...completeVersion, Owner: { ...completeVersion.Owner, [key]: null } }] },
      ] as const,
  ),
  ...Object.keys(completeVersion.RestoreStatus).map(
    (key) =>
      [
        `restore status ${key}`,
        {
          ...completePage,
          Versions: [{ ...completeVersion, RestoreStatus: { ...completeVersion.RestoreStatus, [key]: null } }],
        },
      ] as const,
  ),
  ["missing truncation flag", { ...completePage, IsTruncated: undefined }],
  ["missing version key", { ...completePage, Versions: [{ ...completeVersion, Key: undefined }] }],
  ["missing version ID", { ...completePage, Versions: [{ ...completeVersion, VersionId: undefined }] }],
  ["empty version key", { ...completePage, Versions: [{ ...completeVersion, Key: "" }] }],
  ["oversized key", { ...completePage, Versions: [{ ...completeVersion, Key: "é".repeat(513) }] }],
  ["empty delete marker ID", { ...completePage, DeleteMarkers: [{ ...completeMarker, VersionId: "" }] }],
  [
    "duplicate identity",
    {
      ...completePage,
      DeleteMarkers: [{ ...completeMarker, Key: completeVersion.Key, VersionId: completeVersion.VersionId }],
    },
  ],
  ["missing next key", { ...completePage, NextKeyMarker: undefined }],
  ["missing next version", { ...completePage, NextVersionIdMarker: undefined }],
  ["terminal page with cursor", { ...completePage, IsTruncated: false }],
  ["backwards next key", { ...completePage, NextKeyMarker: "earlier" }],
  ["nonmatching current cursor", { ...completePage, KeyMarker: "earlier" }],
  ["too many items", { ...completePage, MaxKeys: 1 }],
  ["different bucket", { ...completePage, Name: "different" }],
  ["unexpected response field", { ...completePage, Extra: true }],
] as const;

it.each(malformedPages)("refuses a malformed authority listing with %s before using any row", async (_label, page) => {
  const fixture = reader({
    "s3:ListObjectVersions": ({ KeyMarker }) =>
      KeyMarker ? { IsTruncated: false, Versions: [version("next")] } : page,
    "s3:GetObjectRetention": () => ({ Retention: { Mode: "COMPLIANCE", RetainUntilDate: later } }),
    "s3:GetObjectLegalHold": () => ({ LegalHold: { Status: "OFF" } }),
  });
  const lines = (await fixture.report()).join("\n");
  expect(lines).toContain("The version listing is incomplete. Object versions read before it stopped: 0.");
  expect(lines).not.toContain("protects all kept versions");
  expect(fixture.calls.map(({ action }) => action)).toEqual(["ListObjectVersions"]);
});

it("counts only complete pages if a later page is malformed", async () => {
  const fixture = reader({
    "s3:ListObjectVersions": ({ KeyMarker }) =>
      KeyMarker
        ? { IsTruncated: false, Versions: [version("next")], DeleteMarkers: [{ ...completeMarker, Key: "" }] }
        : completePage,
  });
  expect((await fixture.report()).join("\n")).toContain(
    "The version listing is incomplete. Object versions read before it stopped: 1. No version lock records were fully read.",
  );
  expect(fixture.calls.map(({ action }) => action)).toEqual(["ListObjectVersions", "ListObjectVersions"]);
});

it("accepts the full SDK listing shape including delete markers", async () => {
  const fixture = reader({
    "s3:ListObjectVersions": ({ KeyMarker }) =>
      KeyMarker ? { IsTruncated: false, Versions: [version("next")] } : completePage,
    "s3:GetObjectRetention": () => ({ Retention: { Mode: "COMPLIANCE", RetainUntilDate: later } }),
    "s3:GetObjectLegalHold": () => ({ LegalHold: { Status: "OFF" } }),
  });
  expect((await fixture.report()).join("\n")).toContain("Object Lock protects all kept versions");
  expect(fixture.calls.filter(({ action }) => action === "GetObjectRetention")).toHaveLength(2);
});

it.each([100, 101, 1000])("reads every version of the exact generation %i bucket", async (generation) => {
  const name = bucket.replace("g01", "g" + generation);
  const fake = sdkLoader({
    "s3:ListObjectVersions": ({ KeyMarker }) =>
      KeyMarker
        ? { IsTruncated: false, Versions: [version("second")] }
        : {
            IsTruncated: true,
            Versions: [version("first")],
            NextKeyMarker: "records/first",
            NextVersionIdMarker: "first",
          },
    "s3:GetObjectRetention": () => ({ Retention: { Mode: "COMPLIANCE", RetainUntilDate: later } }),
    "s3:GetObjectLegalHold": () => ({ LegalHold: { Status: "OFF" } }),
  });
  const report = await readRetainedAuthority(
    runtimeAwsCaller({ region: scope.region, loader: fake.loader, allow: SURVIVOR_READS }),
    scope,
    name,
    now,
  );
  expect(report[0]).toBe(name + " is kept.");
  expect(fake.calls.filter((c) => c.action === "ListObjectVersions")).toHaveLength(2);
  for (const c of fake.calls) expect(c.input).toMatchObject({ Bucket: name, ExpectedBucketOwner: scope.account });
});
