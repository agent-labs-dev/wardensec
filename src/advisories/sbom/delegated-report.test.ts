import { CreateSbomExportCommand, GetSbomExportCommand, Inspector2Client } from "@aws-sdk/client-inspector2";
import { GetObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { AssumeRoleCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, expect, it, vi } from "vitest";
import { sbom } from "./handler.js";

const bucket = "wardensec-advisories-123456789012-wdexampl";
const admin = "222222222222";
const role = "arn:aws:iam::" + admin + ":role/Wardensec-Sbom-Export";
const reportId = "8b5f-report";
const sts = mockClient(STSClient);
const storage = mockClient(S3Client);
const inspector = mockClient(Inspector2Client);

afterEach(() => {
  sts.reset();
  storage.reset();
  inspector.reset();
  vi.unstubAllEnvs();
});

function delegated() {
  vi.stubEnv("AWS_REGION", "eu-west-1");
  vi.stubEnv("WARDEN_SBOM_BUCKET", bucket);
  vi.stubEnv("WARDEN_SBOM_KEY_ARN", "arn:aws:kms:eu-west-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef");
  vi.stubEnv("WARDEN_SBOM_ADMIN_ROLE", role);
  sts.on(AssumeRoleCommand).resolves({
    Credentials: {
      AccessKeyId: "example",
      SecretAccessKey: "example",
      SessionToken: "example",
      Expiration: new Date(),
    },
  });
}

it("marks new delegated report records with the account that must check them", async () => {
  delegated();
  storage.on(PutObjectCommand).resolves({ ETag: "reservation" });
  inspector.on(CreateSbomExportCommand).resolves({ reportId });
  inspector.on(GetSbomExportCommand).resolves({ reportId, status: "IN_PROGRESS" });
  await expect(sbom({})).resolves.toMatchObject({ outcome: "started", reportId });
  expect(storage.commandCalls(PutObjectCommand).at(-1)?.args[0].input).toMatchObject({
    Bucket: bucket,
    Key: "sbom/report-state.json",
    IfMatch: "reservation",
    Metadata: { "sbom-admin": admin },
    Body: JSON.stringify({ state: "started", reportId }),
  });
});

it.each(["SUCCEEDED", "IN_PROGRESS", "mismatch"] as const)(
  "checks only the recorded report in the configured delegated account (%s)",
  async (status) => {
    delegated();
    const bytes = Buffer.from(JSON.stringify({ state: "started", reportId }));
    storage.on(GetObjectCommand).callsFake(() => ({
      Body: { transformToByteArray: () => Promise.resolve(bytes) },
      ETag: "first",
      ContentLength: bytes.length,
      Metadata: { "sbom-admin": admin },
    }));
    storage.on(PutObjectCommand).resolves({ ETag: "second" });
    inspector.on(GetSbomExportCommand).resolves({
      reportId: status === "mismatch" ? "other" : reportId,
      status: status === "mismatch" ? "SUCCEEDED" : status,
    });
    const check = sbom({ reportId: "other", bucket: "other" }, { clientContext: { custom: { check: "sbom" } } });
    if (status === "mismatch") await expect(check).rejects.toThrow("status is unreadable");
    else await expect(check).resolves.toEqual({ outcome: "checked" });
    expect(sts.commandCalls(AssumeRoleCommand)[0]?.args[0].input.RoleArn).toBe(role);
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(0);
    expect(inspector.commandCalls(GetSbomExportCommand).map((c) => c.args[0].input)).toEqual([{ reportId }]);
    const puts = storage.commandCalls(PutObjectCommand).map((c) => c.args[0].input);
    expect(puts).toEqual(
      status === "SUCCEEDED"
        ? [
            {
              Bucket: bucket,
              Key: "sbom/report-state.json",
              Body: bytes,
              IfMatch: "first",
              Metadata: { "sbom-admin": admin, "sbom-report": reportId, "sbom-status": status },
            },
          ]
        : [],
    );
  },
);
