import {
  CreateSbomExportCommand,
  GetSbomExportCommand,
  Inspector2Client,
  type SbomReportFormat,
} from "@aws-sdk/client-inspector2";
import { GetObjectCommand, PutObjectCommand } from "@aws-sdk/client-s3";
import { AssumeRoleCommand, STSClient } from "@aws-sdk/client-sts";

import { s3ClientOf } from "../../aws/s3-client.js";
import { readStoredVersion } from "../../state/stored-version.js";
import {
  readSbomReportState,
  SBOM_REPORT_ID,
  SBOM_REPORT_STATE_KEY,
  type SbomReportResult,
  sbomReportSettled,
} from "./report-state.js";

// The SBOM export function, wardensec-sbom. Optional and off by default: it exists only after a keeper's signed
// install.params change turns SbomExport on.

export const SBOM_KEY_PREFIX = "sbom/raw/";
export const SBOM_FORMAT: SbomReportFormat = "CYCLONEDX_1_4";
const SUBMISSION_LEASE_MS = 15 * 60_000;
const CREATE_REFUSALS = new Set([
  "AccessDeniedException",
  "ResourceNotFoundException",
  "ThrottlingException",
  "ValidationException",
  "ConflictException",
]);

export interface SbomConfig {
  region: string;
  bucket: string;
  kmsKeyArn: string;
  /** The delegated administrator's Wardensec-Sbom-Export role, or "" when the hub administers Inspector. */
  adminRoleArn: string;
}

export interface SbomPorts {
  reserve(): Promise<((result: SbomReportResult) => Promise<void>) | null>;
  create(input: {
    reportFormat: SbomReportFormat;
    s3Destination: { bucketName: string; keyPrefix: string; kmsKeyArn: string; expectedBucketOwner: string };
  }): Promise<{ reportId?: string | undefined }>;
  get(reportId: string): Promise<{ status?: string | undefined; errorCode?: string | undefined }>;
}

export type SbomOutcome =
  | { outcome: "started"; reportId: string; status: string | null }
  | { outcome: "refused"; error: string };

const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const KEY_ARN = /^arn:aws(-[a-z]+)*:kms:[a-z0-9-]+:[0-9]{12}:key\/[0-9a-f-]{36}$/;
const ROLE_ARN = /^(arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/Wardensec-Sbom-Export)?$/;
const ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;

export class SbomConfigError extends Error {
  override readonly name = "SbomConfigError";
}

export function configFromEnvironment(env: Readonly<Record<string, string | undefined>>): SbomConfig {
  const region = env.AWS_REGION ?? "";
  const bucket = env.WARDEN_SBOM_BUCKET ?? "";
  const kmsKeyArn = env.WARDEN_SBOM_KEY_ARN ?? "";
  const adminRoleArn = env.WARDEN_SBOM_ADMIN_ROLE ?? "";
  if (!/^[a-z]{2}(-[a-z]+)+-[0-9]$/.test(region)) throw new SbomConfigError("AWS_REGION is malformed");
  if (!BUCKET.test(bucket)) throw new SbomConfigError("WARDEN_SBOM_BUCKET is malformed");
  if (!KEY_ARN.test(kmsKeyArn)) throw new SbomConfigError("WARDEN_SBOM_KEY_ARN is malformed");
  if (!ROLE_ARN.test(adminRoleArn)) throw new SbomConfigError("WARDEN_SBOM_ADMIN_ROLE is malformed");
  return { region, bucket, kmsKeyArn, adminRoleArn };
}

function refusal(error: unknown): SbomOutcome {
  const name = error instanceof Error ? error.name : undefined;
  return { outcome: "refused", error: typeof name === "string" && ERROR_CODE.test(name) ? name : "Error" };
}

/** One export to the constant destination; a refusal is named by AWS's error code alone. */
export async function startExport(config: SbomConfig, ports: SbomPorts): Promise<SbomOutcome> {
  try {
    const record = await ports.reserve();
    if (record === null) return { outcome: "refused", error: "ReportUnsettled" };
    let r: Awaited<ReturnType<SbomPorts["create"]>>;
    try {
      r = await ports.create({
        reportFormat: SBOM_FORMAT,
        s3Destination: {
          bucketName: config.bucket,
          keyPrefix: SBOM_KEY_PREFIX,
          kmsKeyArn: config.kmsKeyArn,
          expectedBucketOwner: config.kmsKeyArn.split(":")[4] as string,
        },
      });
    } catch (error) {
      // A lost reply may hide an accepted export. Leave that reservation in place until the lease expires.
      if (error instanceof Error && CREATE_REFUSALS.has(error.name))
        await record({ state: "failed", at: new Date().toISOString() });
      throw error;
    }
    if (typeof r.reportId !== "string" || !SBOM_REPORT_ID.test(r.reportId)) {
      await record({ state: "failed", at: new Date().toISOString() });
      return { outcome: "refused", error: "NoReportId" };
    }
    await record({ state: "started", reportId: r.reportId });
    const g = await ports.get(r.reportId);
    return { outcome: "started", reportId: r.reportId, status: g.status ?? null };
  } catch (e) {
    return refusal(e);
  }
}

/** The pinned SDK omits the destination owner during serialization. Add it before length and signing. */
export function createExportCommand(input: Parameters<SbomPorts["create"]>[0]): CreateSbomExportCommand {
  const command = new CreateSbomExportCommand(input);
  command.middlewareStack.add(
    (next) => (args) => {
      const request = args.request as { body: string };
      const body = JSON.parse(request.body);
      body.s3Destination.expectedBucketOwner = input.s3Destination.expectedBucketOwner;
      request.body = JSON.stringify(body);
      return next(args);
    },
    { name: "sbomDestinationOwner", step: "build", priority: "high" },
  );
  return command;
}

// Inspector can age out a previous report. Distinguish confirmed absence (null) from a report whose
// status is unknown (undefined). The status check immediately after creation still requires the report.
function previousReports(inspector: Inspector2Client) {
  return {
    async send(command: GetSbomExportCommand) {
      try {
        const report = await inspector.send(command);
        return { status: report.status ?? undefined };
      } catch (error) {
        if (!(error instanceof Error) || error.name !== "ResourceNotFoundException") throw error;
        return { status: null };
      }
    },
  };
}

async function productionPorts(config: SbomConfig) {
  let credentials: { accessKeyId: string; secretAccessKey: string; sessionToken: string } | undefined;
  if (config.adminRoleArn !== "") {
    const sts = new STSClient({ region: config.region });
    const out = await sts.send(
      new AssumeRoleCommand({ RoleArn: config.adminRoleArn, RoleSessionName: "wardensec-sbom", DurationSeconds: 900 }),
    );
    const c = out.Credentials;
    if (c?.AccessKeyId === undefined || c.SecretAccessKey === undefined || c.SessionToken === undefined)
      throw new SbomConfigError("the administrator's role returned no credentials");
    credentials = { accessKeyId: c.AccessKeyId, secretAccessKey: c.SecretAccessKey, sessionToken: c.SessionToken };
  }
  const inspector = new Inspector2Client({
    region: config.region,
    ...(credentials === undefined ? {} : { credentials }),
  });
  const storage = s3ClientOf({ region: config.region });
  const destination = { Bucket: config.bucket, Key: SBOM_REPORT_STATE_KEY };
  const admin = config.adminRoleArn.split(":")[4];
  const ports: SbomPorts = {
    async reserve() {
      const client = previousReports(inspector);
      const reserve = (etag?: string) =>
        storage.send(
          new PutObjectCommand({
            ...destination,
            ...(etag === undefined ? { IfNoneMatch: "*" } : { IfMatch: etag }),
            Body: JSON.stringify({ state: "submitting", startedAt: new Date().toISOString() }),
          }),
        );
      let pending: Awaited<ReturnType<typeof reserve>>;
      try {
        pending = await reserve();
      } catch (error) {
        if (!(error instanceof Error) || error.name !== "PreconditionFailed") throw error;
        const previous = await readStoredVersion(
          async () => {
            const object = await storage.send(new GetObjectCommand(destination));
            if (!object.Body || !object.ETag || object.ContentLength === undefined || object.ContentLength > 4096)
              throw new Error("SBOM report record is unreadable");
            return { body: object.Body, etag: object.ETag, modified: object.LastModified };
          },
          async ({ body, modified }) => ({ state: readSbomReportState(await body.transformToByteArray()), modified }),
        );
        if (previous.etag === null) return null;
        const { state, modified } = previous.value;
        if (state.state === "submitting") {
          const start = state.startedAt === undefined ? modified?.getTime() : Date.parse(state.startedAt);
          if (start === undefined || !Number.isFinite(start) || Date.now() - start < SUBMISSION_LEASE_MS) return null;
        } else if (state.state === "started") {
          const result = await client.send(new GetSbomExportCommand({ reportId: state.reportId }));
          if (!sbomReportSettled(result.status)) return null;
        }
        pending = await reserve(previous.etag);
      }
      if (!pending.ETag) throw new Error("SBOM report reservation is unreadable");
      return async (result) => {
        await storage.send(
          new PutObjectCommand({
            ...destination,
            ...(admin ? { Metadata: { "sbom-admin": admin } } : {}),
            IfMatch: pending.ETag,
            Body: JSON.stringify(result),
          }),
        );
      };
    },
    create: (input) => inspector.send(createExportCommand(input)),
    get: (reportId) => inspector.send(new GetSbomExportCommand({ reportId })),
  };
  // Only the export function is trusted to read Inspector in the delegated account. Record
  // the terminal answer on the exact version we checked, before removal closes this function.
  const check = async () => {
    if (!admin) throw new SbomConfigError("SBOM export is local");
    const object = await storage.send(new GetObjectCommand(destination));
    if (
      !object.Body ||
      !object.ETag ||
      object.ContentLength === undefined ||
      object.ContentLength > 4096 ||
      object.Metadata?.["sbom-admin"] !== admin
    )
      throw new SbomConfigError("SBOM report record is unreadable");
    const bytes = await object.Body.transformToByteArray();
    const report = readSbomReportState(bytes);
    if (report.state !== "started") throw new SbomConfigError("SBOM report is not ready");
    const { reportId } = report;
    const result = await inspector.send(new GetSbomExportCommand({ reportId }));
    if (result.reportId !== reportId || !result.status) throw new SbomConfigError("SBOM report status is unreadable");
    if (sbomReportSettled(result.status)) {
      await storage.send(
        new PutObjectCommand({
          ...destination,
          IfMatch: object.ETag,
          Body: bytes,
          Metadata: { "sbom-admin": admin, "sbom-report": reportId, "sbom-status": result.status },
        }),
      );
    }
    return { outcome: "checked" as const };
  };
  return { ports, check };
}

/** Only a synchronous status check supplies client context. No event or caller field
 * selects a role, report, destination or key. */
export async function sbom(
  _event?: unknown,
  context?: { clientContext?: unknown },
): Promise<SbomOutcome | { outcome: "checked" }> {
  let config: SbomConfig;
  try {
    config = configFromEnvironment(process.env);
  } catch (e) {
    if (e instanceof SbomConfigError) return { outcome: "refused", error: "Configuration" };
    throw e;
  }
  if (context?.clientContext != null) {
    const { check } = await productionPorts(config);
    return check();
  }
  try {
    const { ports } = await productionPorts(config);
    return await startExport(config, ports);
  } catch (error) {
    return refusal(error);
  }
}
