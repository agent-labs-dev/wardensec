import { CreateSbomExportCommand, GetSbomExportCommand, Inspector2Client } from "@aws-sdk/client-inspector2";
import { GetObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { AssumeRoleCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ACCOUNT, OTHER_ACCOUNT } from "../../model/__fixtures__/samples.js";
import { sbom } from "./handler.js";

const storage = mockClient(S3Client);
const inspector = mockClient(Inspector2Client);
const sts = mockClient(STSClient);
const error = (name: string) => Object.assign(new Error("private service detail"), { name });

describe("export recovery", () => {
  beforeEach(() => {
    vi.stubEnv("AWS_REGION", "eu-west-1");
    vi.stubEnv("WARDEN_SBOM_BUCKET", `wardensec-advisories-${ACCOUNT}-wdexampl`);
    vi.stubEnv("WARDEN_SBOM_KEY_ARN", `arn:aws:kms:eu-west-1:${ACCOUNT}:key/01234567-89ab-cdef-0123-456789abcdef`);
    vi.stubEnv("WARDEN_SBOM_ADMIN_ROLE", "");
    storage.reset();
    inspector.reset();
    sts.reset();
    const bytes = Buffer.from(JSON.stringify({ state: "started", reportId: "previous" }));
    storage.on(PutObjectCommand).rejectsOnce(error("PreconditionFailed")).resolves({ ETag: "next" });
    storage.on(GetObjectCommand).resolves({
      ETag: "prior",
      ContentLength: bytes.length,
      Body: { transformToByteArray: async () => bytes } as never,
    });
    inspector.on(CreateSbomExportCommand).resolves({ reportId: "new" });
    inspector.on(GetSbomExportCommand).resolves({ status: "IN_PROGRESS" });
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("reserves against the precise old record after Inspector expires its report", async () => {
    inspector.on(GetSbomExportCommand, { reportId: "previous" }).rejects(error("ResourceNotFoundException"));
    expect(await sbom()).toEqual({ outcome: "started", reportId: "new", status: "IN_PROGRESS" });
    expect(storage.commandCalls(PutObjectCommand).map((c) => c.args[0].input.IfMatch)).toEqual([
      undefined,
      "prior",
      "next",
    ]);
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(1);
  });

  it.each(["AccessDeniedException", "ThrottlingException", "TimeoutError"])(
    "preserves the reservation on %s",
    async (name) => {
      inspector.on(GetSbomExportCommand).rejects(error(name));
      expect(await sbom()).toEqual({ outcome: "refused", error: name });
      expect(storage.commandCalls(PutObjectCommand)).toHaveLength(1);
      expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(0);
    },
  );

  it("does not interpret an unread status as an expired report", async () => {
    inspector.on(GetSbomExportCommand).resolves({});
    expect(await sbom()).toEqual({ outcome: "refused", error: "ReportUnsettled" });
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(0);
  });

  it("does not treat a missing newly requested export as an expired previous one", async () => {
    inspector.on(GetSbomExportCommand).rejects(error("ResourceNotFoundException"));
    expect(await sbom()).toEqual({ outcome: "refused", error: "ResourceNotFoundException" });
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(1);
    expect(storage.commandCalls(PutObjectCommand)).toHaveLength(3);
  });

  it("leaves a racing owner alone and does not submit another report", async () => {
    inspector.on(GetSbomExportCommand).rejects(error("ResourceNotFoundException"));
    storage.on(PutObjectCommand).rejects(error("PreconditionFailed"));
    expect(await sbom()).toEqual({ outcome: "refused", error: "PreconditionFailed" });
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(0);
  });

  it.each(["AccessDenied", "TimeoutError", "SbomConfigError"])(
    "returns only a safe code for setup failure %s",
    async (name) => {
      vi.stubEnv("WARDEN_SBOM_ADMIN_ROLE", `arn:aws:iam::${OTHER_ACCOUNT}:role/Wardensec-Sbom-Export`);
      if (name === "SbomConfigError") sts.on(AssumeRoleCommand).resolves({});
      else sts.on(AssumeRoleCommand).rejects(error(name));
      expect(await sbom()).toEqual({ outcome: "refused", error: name });
      expect(storage.calls()).toHaveLength(0);
      expect(inspector.calls()).toHaveLength(0);
    },
  );
});
