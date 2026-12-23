import { readFileSync } from "node:fs";
import { CreateSbomExportCommand, GetSbomExportCommand, Inspector2Client } from "@aws-sdk/client-inspector2";
import { GetObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  configFromEnvironment,
  createExportCommand,
  SBOM_FORMAT,
  SBOM_KEY_PREFIX,
  type SbomConfig,
  type SbomPorts,
  sbom,
  startExport,
} from "./handler.js";

// the optional SBOM export reads no input and sends every export to one constant destination, which the template sets.

const CONFIG: SbomConfig = {
  region: "eu-west-1",
  bucket: "wardensec-advisories-123456789012-wdexampl",
  kmsKeyArn: "arn:aws:kms:eu-west-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef",
  adminRoleArn: "",
};

function ports(o: { fail?: Error } = {}) {
  const calls: unknown[] = [];
  const p: SbomPorts = {
    reserve: () =>
      Promise.resolve((result) => {
        calls.push({ recorded: result });
        return Promise.resolve();
      }),
    create(input) {
      calls.push(input);
      if (o.fail !== undefined) return Promise.reject(o.fail);
      return Promise.resolve({ reportId: "8b5f-report" });
    },
    get(reportId) {
      calls.push({ get: reportId });
      return Promise.resolve({ status: "IN_PROGRESS" });
    },
  };
  return { p, calls };
}

describe("the SBOM export function", () => {
  it("starts one CycloneDX export to the constant destination and reads its status", async () => {
    const t = ports();
    expect(await startExport(CONFIG, t.p)).toEqual({
      outcome: "started",
      reportId: "8b5f-report",
      status: "IN_PROGRESS",
    });
    expect(t.calls).toEqual([
      {
        reportFormat: SBOM_FORMAT,
        s3Destination: {
          bucketName: CONFIG.bucket,
          keyPrefix: SBOM_KEY_PREFIX,
          kmsKeyArn: CONFIG.kmsKeyArn,
          expectedBucketOwner: "123456789012",
        },
      },
      { recorded: { state: "started", reportId: "8b5f-report" } },
      { get: "8b5f-report" },
    ]);
    expect(SBOM_KEY_PREFIX).toBe("sbom/raw/");
  });

  it("serializes the hub owner before signing, even for a delegated export", async () => {
    let body = "";
    let length = "";
    const client = new Inspector2Client({
      region: CONFIG.region,
      credentials: { accessKeyId: "test", secretAccessKey: "test" },
      maxAttempts: 1,
      requestHandler: {
        handle: (req: { body?: unknown; headers: Record<string, string> }) => {
          body = String(req.body);
          length = req.headers["content-length"] ?? "";
          return Promise.reject(new Error("captured"));
        },
      },
    });
    const result = await startExport(
      { ...CONFIG, adminRoleArn: "arn:aws:iam::210987654321:role/Wardensec-Sbom-Export" },
      {
        ...ports().p,
        create: (input) => client.send(createExportCommand(input)),
      },
    );
    expect(result.outcome).toBe("refused");
    expect(JSON.parse(body).s3Destination).toEqual({
      bucketName: CONFIG.bucket,
      keyPrefix: SBOM_KEY_PREFIX,
      kmsKeyArn: CONFIG.kmsKeyArn,
      expectedBucketOwner: "123456789012",
    });
    expect(Number(length)).toBe(Buffer.byteLength(body));
  });

  it("ignores any input: the entry never reads its event, so no caller can move the destination", async () => {
    const source = readFileSync(new URL("./handler.ts", import.meta.url), "utf8");
    const entry = source.slice(source.indexOf("export async function sbom(")).replace(/\s+/g, " ");
    expect(entry).toMatch(/^export async function sbom\( ?_event\?: unknown, context\?: /);
    expect(entry.includes("_event", entry.indexOf(")"))).toBe(false);
    // Whatever it is handed, without its configuration it refuses, and says only that.
    const saved = process.env.WARDEN_SBOM_BUCKET;
    delete process.env.WARDEN_SBOM_BUCKET;
    try {
      for (const event of [undefined, {}, { bucket: "attacker-bucket", kmsKeyArn: "x" }, "s3://elsewhere"])
        expect(await sbom(event)).toEqual({ outcome: "refused", error: "Configuration" });
    } finally {
      if (saved !== undefined) process.env.WARDEN_SBOM_BUCKET = saved;
    }
  });

  it("names a refusal by AWS's error code alone", async () => {
    const e = Object.assign(new Error("Export already running for account 123456789012"), {
      name: "ConflictException",
    });
    expect(await startExport(CONFIG, ports({ fail: e }).p)).toEqual({ outcome: "refused", error: "ConflictException" });
    const odd = Object.assign(new Error("x"), { name: "<script>" });
    expect(await startExport(CONFIG, ports({ fail: odd }).p)).toEqual({ outcome: "refused", error: "Error" });
  });

  it("takes only a Warden bucket name, a KMS key ARN and the administrator's Wardensec-Sbom-Export role", () => {
    const env = {
      AWS_REGION: "eu-west-1",
      WARDEN_SBOM_BUCKET: CONFIG.bucket,
      WARDEN_SBOM_KEY_ARN: CONFIG.kmsKeyArn,
      WARDEN_SBOM_ADMIN_ROLE: "arn:aws:iam::210987654321:role/Wardensec-Sbom-Export",
    };
    expect(configFromEnvironment(env).adminRoleArn).toBe(env.WARDEN_SBOM_ADMIN_ROLE);
    expect(() =>
      configFromEnvironment({ ...env, WARDEN_SBOM_ADMIN_ROLE: "arn:aws:iam::210987654321:role/Admin" }),
    ).toThrow(/ADMIN_ROLE/);
    expect(() => configFromEnvironment({ ...env, WARDEN_SBOM_KEY_ARN: "alias/anything" })).toThrow(/KEY_ARN/);
    expect(() => configFromEnvironment({ ...env, WARDEN_SBOM_BUCKET: "Bad_Bucket" })).toThrow(/BUCKET/);
  });
});

it("settles an earlier report before reserving another export", async () => {
  const t = ports();
  expect(await startExport(CONFIG, { ...t.p, reserve: () => Promise.resolve(null) })).toEqual({
    outcome: "refused",
    error: "ReportUnsettled",
  });
  expect(t.calls).toEqual([]);
});

describe("conditional export reservations", () => {
  const now = new Date("2026-10-22T12:00:00.000Z");
  const lease = 15 * 60_000;
  const unsettled = { outcome: "refused", error: "ReportUnsettled" };
  const started = { outcome: "started", reportId: "report-2", status: "IN_PROGRESS" };

  function setup(initial?: object, modified = now) {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(now);
    vi.stubEnv("AWS_REGION", CONFIG.region);
    vi.stubEnv("WARDEN_SBOM_BUCKET", CONFIG.bucket);
    vi.stubEnv("WARDEN_SBOM_KEY_ARN", CONFIG.kmsKeyArn);
    vi.stubEnv("WARDEN_SBOM_ADMIN_ROLE", "");
    const storage = mockClient(S3Client);
    const inspector = mockClient(Inspector2Client);
    let saved = initial;
    let version = 0;
    storage.on(PutObjectCommand).callsFake(({ Body, IfNoneMatch, IfMatch }) => {
      if (saved === undefined ? IfNoneMatch !== "*" : IfMatch !== String(version))
        throw Object.assign(new Error(), { name: "PreconditionFailed" });
      saved = JSON.parse(Body);
      return { ETag: String(++version) };
    });
    storage.on(GetObjectCommand).callsFake(() => {
      const bytes = Buffer.from(JSON.stringify(saved));
      return {
        Body: { transformToByteArray: async () => bytes },
        ContentLength: bytes.length,
        ETag: String(version),
        LastModified: modified,
      };
    });
    inspector.on(CreateSbomExportCommand).resolves({ reportId: "report-2" });
    inspector.on(GetSbomExportCommand).resolves({ status: "IN_PROGRESS" });
    return { inspector, storage, saved: () => saved };
  }

  afterEach(() => {
    mockClient(S3Client).restore();
    mockClient(Inspector2Client).restore();
    vi.unstubAllEnvs();
    vi.useRealTimers();
  });

  it.each(["AccessDeniedException", "ThrottlingException", "ValidationException", "NoReportId"])(
    "releases the owned reservation on %s and can immediately retry",
    async (error) => {
      const { inspector, storage, saved } = setup();
      const create = inspector.on(CreateSbomExportCommand);
      if (error === "NoReportId") create.resolvesOnce({});
      else create.rejectsOnce(Object.assign(new Error(), { name: error }));
      create.resolves({ reportId: "report-2" });
      expect(await sbom()).toEqual({ outcome: "refused", error });
      expect(saved()).toEqual({ state: "failed", at: now.toISOString() });
      expect(await sbom()).toEqual(started);
      expect(saved()).toEqual({ state: "started", reportId: "report-2" });
      expect(storage.commandCalls(PutObjectCommand).map((c) => c.args[0].input.IfMatch)).toEqual([
        undefined,
        "1",
        undefined,
        "2",
        "3",
      ]);
    },
  );

  it("holds a lost reply for one lease and recovers without deleting the record", async () => {
    const { inspector, saved } = setup();
    inspector
      .on(CreateSbomExportCommand)
      .rejectsOnce(Object.assign(new Error(), { name: "TimeoutError" }))
      .resolves({ reportId: "report-2" });
    expect(await sbom()).toEqual({ outcome: "refused", error: "TimeoutError" });
    expect(saved()).toEqual({ state: "submitting", startedAt: now.toISOString() });
    vi.setSystemTime(now.getTime() + lease - 1);
    expect(await sbom()).toEqual(unsettled);
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(1);
    vi.setSystemTime(now.getTime() + lease + 1);
    expect(await sbom()).toEqual(started);
  });

  it("lets only one contender reclaim an expired reservation", async () => {
    const { inspector } = setup({ state: "submitting", startedAt: new Date(now.getTime() - lease - 1).toISOString() });
    const outcomes = await Promise.all([sbom(), sbom()]);
    expect(outcomes.filter((o) => o.outcome === "started")).toHaveLength(1);
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(1);
  });

  it("dates legacy reservations by the stored object's last modification", async () => {
    setup({ state: "submitting" });
    expect(await sbom()).toEqual(unsettled);
    vi.setSystemTime(now.getTime() + lease + 1);
    expect(await sbom()).toEqual(started);
  });

  it("never expires a known report or releases it on a status read error", async () => {
    const { inspector, saved } = setup();
    inspector
      .on(GetSbomExportCommand)
      .rejectsOnce(new Error())
      .resolvesOnce({ status: "IN_PROGRESS" })
      .resolvesOnce({ status: "SUCCEEDED" })
      .resolves({ status: "IN_PROGRESS" });
    expect(await sbom()).toEqual({ outcome: "refused", error: "Error" });
    expect(saved()).toEqual({ state: "started", reportId: "report-2" });
    vi.setSystemTime(now.getTime() + lease + 1);
    expect(await sbom()).toEqual(unsettled);
    expect(inspector.commandCalls(CreateSbomExportCommand)).toHaveLength(1);
    expect(await sbom()).toEqual(started);
  });
});
