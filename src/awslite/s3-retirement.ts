import { createHash } from "node:crypto";
import { AwsError, errorKind, httpsTransport, safeErrorCode } from "./http.js";
import type { S3ClientOptions } from "./s3.js";
import { req, str, struct } from "./shape.js";
import { hasControlCharacter, sign, uriEncode } from "./sigv4.js";
import { readRestXml, restXmlError } from "./xml.js";

const LOCK = struct({ ObjectLockEnabled: req(str({ pattern: /^Enabled$/ })) });
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

let shared: ReturnType<typeof httpsTransport> | undefined;

/** The S3 calls unique to the retirement function and the claim-aware genesis writer. */
export function retirementS3(o: S3ClientOptions) {
  async function send(
    operation: string,
    bucket: string,
    request: {
      key?: string;
      body?: Uint8Array;
      genesis?: true;
      condition?: { "if-none-match": "*" } | { "if-match": string };
    },
  ) {
    if (!BUCKET.test(bucket)) throw new RangeError("invalid bucket");
    if (
      request.key !== undefined &&
      (request.key.length === 0 || Buffer.byteLength(request.key) > 1024 || hasControlCharacter(request.key))
    )
      throw new RangeError("invalid key");
    const body = request.body;
    const signing = sign(
      {
        method: body === undefined ? "GET" : "PUT",
        host: `${bucket}.s3.${o.region}.${o.dnsSuffix ?? "amazonaws.com"}`,
        path: request.key === undefined ? "/" : `/${uriEncode(request.key, true)}`,
        query: body === undefined ? [["object-lock", ""]] : [],
        headers: {
          ...(o.expectedBucketOwner === undefined ? {} : { "x-amz-expected-bucket-owner": o.expectedBucketOwner }),
          ...(body === undefined
            ? {}
            : {
                "content-type": "application/json",
                "x-amz-checksum-sha256": createHash("sha256").update(body).digest("base64"),
              }),
          ...request.condition,
          ...(request.genesis === true ? { "if-none-match": "*", "x-amz-server-side-encryption": "AES256" } : {}),
        },
        body,
      },
      o.credentials(),
      { region: o.region, service: "s3", at: o.now?.() ?? new Date() },
      { s3: true },
    );
    if (o.transport === undefined) shared ??= httpsTransport();
    const transport = o.transport ?? shared;
    if (transport === undefined) throw new Error("the S3 transport is unavailable");
    const res = await transport({ ...signing, maxResponseBytes: 64 * 1024, deadlineMs: o.deadlineMs ?? 15_000 });
    if (res.status >= 200 && res.status < 300) return { res, error: null };
    const xml = restXmlError(res.body);
    const code = safeErrorCode(xml.code);
    return { res, error: new AwsError("s3", operation, errorKind(res.status, code), res.status, code, xml.requestId) };
  }

  return {
    async objectLockEnabled(bucket: string) {
      const { res, error } = await send("GetBucketObjectLockConfiguration", bucket, {});
      if (error?.status === 404 && error.code === "ObjectLockConfigurationNotFoundError") return false;
      if (error !== null) throw error;
      readRestXml(res.body, "ObjectLockConfiguration", LOCK);
      return true;
    },
    async putUninstallProgress(
      bucket: string,
      key: string,
      body: Uint8Array,
      condition: { IfNoneMatch: "*" } | { IfMatch: string },
    ) {
      const headers =
        "IfNoneMatch" in condition ? { "if-none-match": "*" as const } : { "if-match": condition.IfMatch };
      const { res, error } = await send("PutObject", bucket, { key, body, condition: headers });
      if (error !== null) throw error;
      const version = res.headers["x-amz-version-id"];
      if (typeof version !== "string" || !/^[!-~]{1,1024}$/.test(version) || version === "null")
        throw new Error("the progress put did not return a version");
      return version;
    },
    async putGenesis(bucket: string, key: string, body: Uint8Array): Promise<"written" | "taken"> {
      const { error } = await send("PutObject", bucket, { key, body, genesis: true });
      if (error === null) return "written";
      if (error.status === 412 || (error.status === 409 && error.code === "ConditionalRequestConflict")) return "taken";
      throw error;
    },
  };
}
