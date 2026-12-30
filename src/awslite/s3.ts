import { createHash } from "node:crypto";
import {
  AwsError,
  DEFAULT_DEADLINE_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  errorKind,
  type HttpResponse,
  httpsTransport,
  LIST_PAGE_MAX_RESPONSE_BYTES,
  MAX_DEADLINE_MS,
  MAX_RESPONSE_CEILING,
  parseHttpDate,
  safeErrorCode,
  safeRequestId,
  type Transport,
  TransportError,
} from "./http.js";
import { failure, PageLimitError, regionalEndpoint } from "./protocol.js";
import { readConnectDeadline, sendRead } from "./retry.js";
import { bool as booleanShape, consistentPage, int, opt, req, str, struct } from "./shape.js";
import { type Credentials, hasControlCharacter, sign, uriEncode } from "./sigv4.js";
import { parseXml, readRestXml, restXmlError, type XmlElement, XmlError } from "./xml.js";

// The reader moved to xml.ts; these names stay importable from here.
export { parseXml, XML_LIMITS, type XmlElement, XmlError, type XmlLimits } from "./xml.js";

// The few S3 calls the notary, the Witness and Defend make, and nothing more:

export class S3InputError extends Error {
  override readonly name = "S3InputError";
}

const SERVICE = "s3";
const REGION = /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/;
const DNS_SUFFIX = /^[a-z0-9]+(\.[a-z0-9]+){1,3}$/;
// Lower case, digits and hyphens, no dots (a dotted name breaks the TLS name of a virtual-hosted request), and not
// an IP address.
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const VERSION_ID = /^[\x21-\x7e]{1,1024}$/;
const CONTINUATION = /^[\x21-\x7e]{1,4096}$/;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const MAX_KEY_BYTES = 1024;
const MAX_PUT_BYTES = MAX_RESPONSE_CEILING;
const STORAGE_CLASS = /^[A-Z_]{1,32}$/;
const ETAG = /^"[A-Za-z0-9-]{1,128}"$/;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const SIZE = /^\d{1,16}$/;
const SHA256_B64 = /^[A-Za-z0-9+/]{43}=$/;
const COMPOSITE_SHA256 = /^[A-Za-z0-9+/]{43}=(?:-(?:[1-9]\d{0,3}|10000))?$/;
const LOCK_MODE = /^(COMPLIANCE|GOVERNANCE)$/;
const CONTENT_TYPE = /^[\x20-\x7e]{1,256}$/;
// GetObjectAttributes sends the ETag bare; the listings and headers send it quoted.
const BARE_OR_QUOTED_ETAG = /^("[A-Za-z0-9-]{1,128}"|[A-Za-z0-9-]{1,128})$/;
// What GetObjectAttributes is asked for, in one header, joined as the SDK joins a list header.
const OBJECT_ATTRIBUTES = "ETag, Checksum, ObjectSize, StorageClass";
// versionsOfKey's bounds when the caller gives none: one key's history is short, and a key with more versions than
// this is itself the finding.
const KEY_VERSION_BOUNDS: ListBounds = Object.freeze({ maxPages: 10, maxEntries: 1000 });

const ATTRIBUTES_SHAPE = struct({
  ETag: req(str({ pattern: BARE_OR_QUOTED_ETAG })),
  ObjectSize: req(int()),
  StorageClass: opt(str({ pattern: STORAGE_CLASS })),
  Checksum: opt(
    struct({
      ChecksumSHA256: opt(str({ pattern: SHA256_B64 })),
      ChecksumType: opt(str({ pattern: /^(FULL_OBJECT|COMPOSITE)$/ })),
    }),
  ),
});

// application/octet-stream: the advisory fetch function's verified feed files, opaque bytes it never parses.
export type PutContentType = "application/json" | "application/zip" | "application/octet-stream";
const PUT_CONTENT_TYPES: ReadonlySet<string> = new Set<PutContentType>([
  "application/json",
  "application/zip",
  "application/octet-stream",
]);

export interface S3ClientOptions {
  readonly region: string;
  // Called for every request, so rotated credentials are used at once.
  readonly credentials: () => Credentials;
  readonly transport?: Transport | undefined;
  // The clock that dates each signature. Trusted time comes from the Date headers this client returns, not from here.
  readonly now?: (() => Date) | undefined;
  readonly dnsSuffix?: string | undefined;
  readonly deadlineMs?: number | undefined;
  readonly expectedBucketOwner?: string | undefined;
}

export interface ListVersionsOptions {
  readonly prefix?: string | undefined;
  readonly keyMarker?: string | undefined;
  readonly versionIdMarker?: string | undefined;
  readonly maxKeys?: number | undefined;
}

export interface ObjectVersion {
  readonly kind: "version";
  readonly key: string;
  readonly versionId: string;
  readonly isLatest: boolean;
  readonly lastModified: Date;
  readonly etag: string;
  readonly size: number;
  readonly storageClass: string;
}

export interface DeleteMarker {
  readonly kind: "delete_marker";
  readonly key: string;
  readonly versionId: string;
  readonly isLatest: boolean;
  readonly lastModified: Date;
}

export interface VersionPage {
  // In S3's order: by key, newest version first, delete markers where they fall.
  readonly entries: readonly (ObjectVersion | DeleteMarker)[];
  readonly truncated: boolean;
  readonly nextKeyMarker: string | null;
  readonly nextVersionIdMarker: string | null;
  // The response's Date header, for trusted time.
  readonly date: Date | null;
}

export interface ListObjectsOptions {
  readonly prefix?: string | undefined;
  readonly continuationToken?: string | undefined;
  readonly maxKeys?: number | undefined;
}

export interface ListedObject {
  readonly key: string;
  readonly lastModified: Date;
  readonly etag: string;
  readonly size: number;
  readonly storageClass: string;
}

export interface ObjectPage {
  readonly entries: readonly ListedObject[];
  readonly truncated: boolean;
  readonly nextContinuationToken: string | null;
  readonly date: Date | null;
}

export interface GetObjectOptions {
  readonly versionId?: string | undefined;
  // Default 1 MiB; at most 64 MiB.
  readonly maxBytes?: number | undefined;
}

export interface S3Object {
  readonly body: Buffer;
  readonly versionId: string | null;
  readonly etag: string | null;
  readonly lastModified: Date | null;
  // S3 omits the header for STANDARD; this says STANDARD then.
  readonly storageClass: string;
  readonly contentType: string | null;
  // A full-object checksum verified against the body. Null for a composite checksum or no SHA-256.
  readonly checksumSha256: string | null;
  // Present only to a caller allowed s3:GetObjectRetention.
  readonly objectLockMode: string | null;
  readonly objectLockRetainUntil: Date | null;
  readonly date: Date | null;
}

export interface PutOptions {
  readonly contentType?: PutContentType | undefined;
}

export type PutResult =
  | { readonly ok: true; readonly versionId: string | null; readonly etag: string | null; readonly date: Date | null }
  | { readonly ok: false; readonly reason: "exists" | "conflict"; readonly date: Date | null };

// An If-Match swap: written, or why not. "changed": the key does not hold that ETag.
export type SwapResult =
  | { readonly ok: true; readonly versionId: string | null; readonly etag: string | null; readonly date: Date | null }
  | { readonly ok: false; readonly reason: "changed" | "absent" | "conflict"; readonly date: Date | null };

export interface GetAttributesOptions {
  readonly versionId?: string | undefined;
}

export interface ObjectAttributes {
  // In the quoted form the listings use, whatever form S3 sent it in.
  readonly etag: string;
  readonly objectSize: number;
  // The SHA-256 checksum S3 holds, or null when it holds none.
  readonly checksumSha256: string | null;
  // FULL_OBJECT for a single put; COMPOSITE for a multipart upload, whose checksum is not the body's hash.
  readonly checksumType: string | null;
  readonly storageClass: string;
  readonly versionId: string | null;
  readonly lastModified: Date | null;
  readonly date: Date | null;
}

export interface ListBounds {
  readonly maxPages: number;
  readonly maxEntries: number;
}

export interface S3Client {
  listObjectVersions(bucket: string, opts?: ListVersionsOptions): Promise<VersionPage>;
  // Every page of a version listing. A page that fails, a marker pair seen before, or a listing past either bound is
  // refused whole (PageLimitError for the last two), never returned cut short.
  listAllVersions(
    bucket: string,
    prefix: string | null,
    bounds: ListBounds,
  ): Promise<readonly (ObjectVersion | DeleteMarker)[]>;
  // Every version and delete marker of exactly this key, newest first. Keys that only share its prefix are left out.
  versionsOfKey(bucket: string, key: string, bounds?: ListBounds): Promise<readonly (ObjectVersion | DeleteMarker)[]>;
  listObjects(bucket: string, opts?: ListObjectsOptions): Promise<ObjectPage>;
  getObject(bucket: string, key: string, opts?: GetObjectOptions): Promise<S3Object>;
  getObjectAttributes(bucket: string, key: string, opts?: GetAttributesOptions): Promise<ObjectAttributes>;
  putObjectIfAbsent(bucket: string, key: string, body: Uint8Array, opts?: PutOptions): Promise<PutResult>;
  putObjectIfMatch(bucket: string, key: string, body: Uint8Array, etag: string, opts?: PutOptions): Promise<SwapResult>;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Field readers. Each refuses a shape it does not expect.

function only(el: XmlElement, name: string): XmlElement | undefined {
  const found = el.children.filter((c) => c.name === name);
  if (found.length > 1) throw new XmlError(`${name} appears more than once`);
  const one = found[0];
  if (one !== undefined && one.children.length > 0) throw new XmlError(`${name} is not a leaf`);
  return one;
}

function required(el: XmlElement, name: string): string {
  const one = only(el, name);
  if (one === undefined) throw new XmlError(`${name} is missing`);
  return one.text;
}

function optional(el: XmlElement, name: string): string | null {
  return only(el, name)?.text ?? null;
}

function listFlag(root: XmlElement): boolean {
  if (optional(root, "Marker") !== null || optional(root, "NextToken") !== null)
    throw new XmlError("the listing carries an unexpected continuation");
  return bool(root, "IsTruncated");
}

function bool(el: XmlElement, name: string): boolean {
  const v = required(el, name);
  if (v !== "true" && v !== "false") throw new XmlError(`${name} is not a boolean`);
  return v === "true";
}

function time(v: string, what: string): Date {
  if (!ISO_TIME.test(v)) throw new XmlError(`${what} is not a time`);
  const d = new Date(v);
  if (!Number.isFinite(d.getTime())) throw new XmlError(`${what} is not a time`);
  return d;
}

function size(v: string): number {
  if (!SIZE.test(v) || Number(v) > Number.MAX_SAFE_INTEGER) throw new XmlError("Size is not a byte count");
  return Number(v);
}

function shaped(v: string, re: RegExp, what: string): string {
  if (!re.test(v)) throw new XmlError(`${what} is malformed`);
  return v;
}

// S3's encoding-type=url form: percent-encoding, with "+" for a space.
function decodeKey(v: string): string {
  try {
    return decodeURIComponent(v.replace(/\+/g, " "));
  } catch {
    throw new XmlError("a key does not decode");
  }
}

function rootOf(res: HttpResponse, expected: string, bucket: string): XmlElement {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(res.body);
  } catch {
    throw new XmlError("the body is not UTF-8");
  }
  const root = parseXml(text);
  if (root.name !== expected) throw new XmlError("the root element is not the one asked for");
  if (required(root, "Name") !== bucket) throw new XmlError("the listing names another bucket");
  if (required(root, "EncodingType") !== "url") throw new XmlError("the listing's keys are not URL-encoded");
  return root;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Input checks.

function checkBucket(bucket: string): void {
  if (!BUCKET.test(bucket) || /^\d+(\.\d+){3}$/.test(bucket))
    throw new S3InputError("bucket name is not one we address");
}

// A key for a request line: 1 to 1,024 bytes of UTF-8, no control character, no lone surrogate, no leading "/", no
// empty, "." or ".." segment. S3 allows more; nothing Warden writes needs more, and a key that cannot be sent as-is
// through every intermediary is a stray to its readers anyway.
function checkKey(key: string, allowEmpty = false): void {
  if (key === "" && allowEmpty) return;
  const bytes = Buffer.byteLength(key, "utf8");
  if (bytes < 1 || bytes > MAX_KEY_BYTES) throw new S3InputError("key is empty or over 1,024 bytes");
  if (hasControlCharacter(key) || LONE_SURROGATE.test(key)) throw new S3InputError("key holds a control character");
  const segments = key.split("/");
  for (let n = 0; n < segments.length; n++) {
    const s = segments[n];
    if (s === "." || s === "..") throw new S3InputError("key holds a dot segment");
    // An empty segment is allowed only as the last one (a "folder/" key or prefix).
    if (s === "" && n !== segments.length - 1) throw new S3InputError("key holds an empty segment");
  }
}

function checkMaxKeys(n: number | undefined): number {
  const v = n ?? 1000;
  if (!Number.isInteger(v) || v < 1 || v > 1000) throw new S3InputError("page size must be 1 to 1,000");
  return v;
}

function listQuery(prefix?: string, maxKeys?: number): [string, string][] {
  const query: [string, string][] = [
    ["encoding-type", "url"],
    ["max-keys", String(checkMaxKeys(maxKeys))],
  ];
  if (prefix !== undefined) {
    checkKey(prefix, true);
    query.push(["prefix", prefix]);
  }
  return query;
}

function versionQuery(versionId?: string): [string, string][] {
  if (versionId === undefined) return [];
  if (!VERSION_ID.test(versionId)) throw new S3InputError("version id is malformed");
  return [["versionId", versionId]];
}

// ---------------------------------------------------------------------------------------------------------------
//
// The client.

let sharedTransport: Transport | null = null;
function defaultTransport(): Transport {
  sharedTransport ??= httpsTransport();
  return sharedTransport;
}

export function s3Client(opts: S3ClientOptions): S3Client {
  if (!REGION.test(opts.region)) throw new S3InputError("region is not a region name");
  const dnsSuffix = opts.dnsSuffix ?? "amazonaws.com";
  if (!DNS_SUFFIX.test(dnsSuffix)) throw new S3InputError("DNS suffix is malformed");
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  if (!Number.isInteger(deadlineMs) || deadlineMs < 1 || deadlineMs > MAX_DEADLINE_MS) {
    throw new S3InputError("deadline is out of range");
  }
  const transport = opts.transport ?? defaultTransport();
  const now = opts.now ?? (() => new Date());

  async function exchange(
    bucket: string,
    req: {
      method: "GET" | "PUT";
      key: string | null;
      query?: ReadonlyArray<readonly [string, string]>;
      headers?: Readonly<Record<string, string>>;
      body?: Uint8Array;
      maxResponseBytes: number;
    },
  ): Promise<HttpResponse> {
    const once = async (leftMs: number): Promise<HttpResponse> => {
      const signed = sign(
        {
          method: req.method,
          host: `${bucket}.${SERVICE}.${opts.region}.${dnsSuffix}`,
          path: req.key === null ? "/" : `/${uriEncode(req.key, true)}`,
          query: req.query,
          headers:
            opts.expectedBucketOwner === undefined
              ? req.headers
              : { ...req.headers, "x-amz-expected-bucket-owner": opts.expectedBucketOwner },
          body: req.body,
        },
        opts.credentials(),
        { region: opts.region, service: SERVICE, at: now() },
        { s3: true },
      );
      const res = await transport({
        method: signed.method,
        host: signed.host,
        path: signed.path,
        queryString: signed.queryString,
        headers: signed.headers,
        body: signed.body,
        maxResponseBytes: req.maxResponseBytes,
        deadlineMs: leftMs,
        ...(req.method === "GET" ? { connectDeadlineMs: readConnectDeadline(leftMs) } : {}),
      });
      // A transport that ignored the cap does not get to widen it.
      if (res.body.length > req.maxResponseBytes) {
        throw new TransportError("too_large", `response ran past the cap of ${req.maxResponseBytes} bytes`);
      }
      return res;
    };
    // A GET only reads. A PUT is sent once: its condition is judged by the one answer it gets.
    return req.method === "GET" ? await sendRead(deadlineMs, once, errorCode) : await once(deadlineMs);
  }

  async function send(operation: string, bucket: string, req: Parameters<typeof exchange>[1]): Promise<HttpResponse> {
    const res = await exchange(bucket, req);
    if (res.status < 200 || res.status > 299) throw failure(operation, res);
    return res;
  }

  function listPage(op: string, bucket: string, query: [string, string][]): Promise<HttpResponse> {
    return send(op, bucket, { method: "GET", key: null, query, maxResponseBytes: LIST_PAGE_MAX_RESPONSE_BYTES });
  }

  function errorCode(res: HttpResponse): string | null {
    try {
      const root = parseXml(new TextDecoder("utf-8", { fatal: true }).decode(res.body));
      return root.name === "Error" ? optional(root, "Code") : null;
    } catch {
      return null;
    }
  }

  function failure(operation: string, res: HttpResponse): AwsError {
    let code: string | null = null;
    let requestId: string | null = res.headers["x-amz-request-id"] ?? null;
    try {
      const root = parseXml(new TextDecoder("utf-8", { fatal: true }).decode(res.body));
      if (root.name === "Error") {
        code = optional(root, "Code");
        requestId ??= optional(root, "RequestId");
      }
    } catch {
      // An error body that is not S3's XML still yields a typed error, by status.
    }
    const safe = safeErrorCode(code);
    return new AwsError(SERVICE, operation, errorKind(res.status, safe), res.status, safe, safeRequestId(requestId));
  }

  function malformed(operation: string, res: HttpResponse, code = "MalformedResponse"): AwsError {
    const requestId = safeRequestId(res.headers["x-amz-request-id"]);
    return new AwsError(SERVICE, operation, "malformed", res.status, code, requestId);
  }

  function read<T>(operation: string, res: HttpResponse, fn: () => T): T {
    try {
      return fn();
    } catch (e) {
      if (e instanceof XmlError) throw malformed(operation, res);
      throw e;
    }
  }

  // The one conditional write: the checksum, the content type and the condition, and no other header.
  async function conditionalPut(
    bucket: string,
    key: string,
    body: Uint8Array,
    o: PutOptions,
    condition: { readonly "if-none-match": "*" } | { readonly "if-match": string },
  ): Promise<{ res: HttpResponse; err: AwsError | null }> {
    checkBucket(bucket);
    checkKey(key);
    const contentType = o.contentType ?? "application/json";
    if (!PUT_CONTENT_TYPES.has(contentType)) throw new S3InputError("content type is not one this client writes");
    if (body.length > MAX_PUT_BYTES) throw new S3InputError("body is over 64 MiB");
    const checksum = createHash("sha256").update(body).digest("base64");
    const res = await exchange(bucket, {
      method: "PUT",
      key,
      headers: { "content-type": contentType, ...condition, "x-amz-checksum-sha256": checksum },
      body,
      maxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
    });
    if (res.status < 200 || res.status > 299) return { res, err: failure("PutObject", res) };
    const echoed = res.headers["x-amz-checksum-sha256"];
    if (echoed !== undefined && echoed !== checksum) throw malformed("PutObject", res, "ChecksumMismatch");
    return { res, err: null };
  }

  function written(res: HttpResponse): {
    readonly ok: true;
    readonly versionId: string | null;
    readonly etag: string | null;
    readonly date: Date | null;
  } {
    const versionId = res.headers["x-amz-version-id"] ?? null;
    const etag = res.headers.etag ?? null;
    if ((versionId !== null && !VERSION_ID.test(versionId)) || (etag !== null && !ETAG.test(etag))) {
      throw malformed("PutObject", res);
    }
    return { ok: true, versionId, etag, date: parseHttpDate(res.headers.date) };
  }

  async function listAllVersions(
    bucket: string,
    prefix: string | null,
    bounds: ListBounds,
  ): Promise<(ObjectVersion | DeleteMarker)[]> {
    for (const n of [bounds.maxPages, bounds.maxEntries]) {
      if (!Number.isSafeInteger(n) || n < 1) throw new S3InputError("listing bounds must be whole numbers above 0");
    }
    const out: (ObjectVersion | DeleteMarker)[] = [];
    const seen = new Set<string>();
    let keyMarker: string | undefined;
    let versionIdMarker: string | undefined;
    for (let pages = 0; ; pages++) {
      if (pages >= bounds.maxPages) throw new PageLimitError("too_many_pages");
      const page = await client.listObjectVersions(bucket, {
        prefix: prefix ?? undefined,
        keyMarker,
        versionIdMarker,
      });
      if (out.length + page.entries.length > bounds.maxEntries) throw new PageLimitError("too_many_items");
      out.push(...page.entries);
      if (!page.truncated) return out;
      // listObjectVersions refuses a truncated page without both markers, so both are here.
      const k = page.nextKeyMarker ?? "";
      const v = page.nextVersionIdMarker ?? "";
      const pair = JSON.stringify([k, v]);
      if (seen.has(pair)) throw new PageLimitError("loop");
      seen.add(pair);
      keyMarker = k;
      versionIdMarker = v;
    }
  }

  const client: S3Client = {
    async listObjectVersions(bucket, o = {}) {
      checkBucket(bucket);
      const query = listQuery(o.prefix, o.maxKeys);
      query.push(["versions", ""]);
      if (o.keyMarker !== undefined) {
        // A marker is opaque query data, even when its key cannot be addressed as an object path.
        if (Buffer.byteLength(o.keyMarker) > MAX_KEY_BYTES || LONE_SURROGATE.test(o.keyMarker))
          throw new S3InputError("key marker is malformed");
        query.push(["key-marker", o.keyMarker]);
      }
      if (o.versionIdMarker !== undefined) {
        if (o.versionIdMarker !== "" && !VERSION_ID.test(o.versionIdMarker)) {
          throw new S3InputError("version id marker is malformed");
        }
        query.push(["version-id-marker", o.versionIdMarker]);
      }
      const op = "ListObjectVersions";
      const res = await listPage(op, bucket, query);
      return read(op, res, () => {
        const root = rootOf(res, "ListVersionsResult", bucket);
        const truncated = listFlag(root);
        const nextKey = optional(root, "NextKeyMarker");
        const nextVersion = optional(root, "NextVersionIdMarker");
        if (!consistentPage(truncated, nextKey, nextVersion)) {
          throw new XmlError("a truncated listing without its markers");
        }
        const entries: (ObjectVersion | DeleteMarker)[] = [];
        for (const el of root.children) {
          if (el.name !== "Version" && el.name !== "DeleteMarker") continue;
          const key = decodeKey(required(el, "Key"));
          const versionId = shaped(required(el, "VersionId"), VERSION_ID, "VersionId");
          const isLatest = bool(el, "IsLatest");
          const lastModified = time(required(el, "LastModified"), "LastModified");
          if (el.name === "DeleteMarker") {
            entries.push({ kind: "delete_marker", key, versionId, isLatest, lastModified });
          } else {
            entries.push({
              kind: "version",
              key,
              versionId,
              isLatest,
              lastModified,
              etag: shaped(required(el, "ETag"), ETAG, "ETag"),
              size: size(required(el, "Size")),
              storageClass: shaped(required(el, "StorageClass"), STORAGE_CLASS, "StorageClass"),
            });
          }
        }
        return {
          entries,
          truncated,
          nextKeyMarker: truncated && nextKey !== null ? decodeKey(nextKey) : null,
          nextVersionIdMarker: truncated && nextVersion !== null ? shaped(nextVersion, VERSION_ID, "marker") : null,
          date: parseHttpDate(res.headers.date),
        };
      });
    },

    listAllVersions,

    async versionsOfKey(bucket, key, bounds = KEY_VERSION_BOUNDS) {
      checkKey(key);
      // A prefix listing also names "key.bak" and "key/x"; only the key itself is kept.
      const all = await listAllVersions(bucket, key, bounds);
      return all.filter((e) => e.key === key);
    },

    async listObjects(bucket, o = {}) {
      checkBucket(bucket);
      const query = listQuery(o.prefix, o.maxKeys);
      query.push(["list-type", "2"]);
      if (o.continuationToken !== undefined) {
        if (!CONTINUATION.test(o.continuationToken)) throw new S3InputError("continuation token is malformed");
        query.push(["continuation-token", o.continuationToken]);
      }
      const op = "ListObjectsV2";
      const res = await listPage(op, bucket, query);
      return read(op, res, () => {
        const root = rootOf(res, "ListBucketResult", bucket);
        const truncated = listFlag(root);
        const token = optional(root, "NextContinuationToken");
        if (!consistentPage(truncated, token) || (token !== null && !CONTINUATION.test(token))) {
          throw new XmlError("a truncated listing without its continuation token");
        }
        const entries: ListedObject[] = root.children
          .filter((el) => el.name === "Contents")
          .map((el) => ({
            key: decodeKey(required(el, "Key")),
            lastModified: time(required(el, "LastModified"), "LastModified"),
            etag: shaped(required(el, "ETag"), ETAG, "ETag"),
            size: size(required(el, "Size")),
            storageClass: shaped(required(el, "StorageClass"), STORAGE_CLASS, "StorageClass"),
          }));
        return {
          entries,
          truncated,
          nextContinuationToken: truncated ? token : null,
          date: parseHttpDate(res.headers.date),
        };
      });
    },

    async getObject(bucket, key, o = {}) {
      checkBucket(bucket);
      checkKey(key);
      const maxBytes = o.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
      if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_RESPONSE_CEILING) {
        throw new S3InputError("size cap must be 1 byte to 64 MiB");
      }
      const op = "GetObject";
      const res = await send(op, bucket, {
        method: "GET",
        key,
        query: versionQuery(o.versionId),
        headers: { "x-amz-checksum-mode": "ENABLED" },
        maxResponseBytes: maxBytes,
      });
      const h = res.headers;
      const checksum = h["x-amz-checksum-sha256"] ?? null;
      const type = h["x-amz-checksum-type"];
      if (type !== undefined && type !== "COMPOSITE" && type !== "FULL_OBJECT") throw malformed(op, res);
      // A multipart digest covers the part checksums. Older responses may identify it only by the part count.
      const composite = type === "COMPOSITE" || (type === undefined && checksum?.includes("-"));
      if (checksum !== null) {
        if (!(composite ? COMPOSITE_SHA256 : SHA256_B64).test(checksum)) throw malformed(op, res);
        if (!composite && createHash("sha256").update(res.body).digest("base64") !== checksum) {
          throw malformed(op, res, "ChecksumMismatch");
        }
      }
      const storageClass = h["x-amz-storage-class"] ?? "STANDARD";
      const lockMode = h["x-amz-object-lock-mode"] ?? null;
      const retainUntil = h["x-amz-object-lock-retain-until-date"] ?? null;
      const etag = h.etag ?? null;
      const versionId = h["x-amz-version-id"] ?? null;
      const contentType = h["content-type"] ?? null;
      if (
        !STORAGE_CLASS.test(storageClass) ||
        (lockMode !== null && !LOCK_MODE.test(lockMode)) ||
        (retainUntil !== null && !ISO_TIME.test(retainUntil)) ||
        (etag !== null && !ETAG.test(etag)) ||
        (versionId !== null && !VERSION_ID.test(versionId)) ||
        (contentType !== null && !CONTENT_TYPE.test(contentType))
      ) {
        throw malformed(op, res);
      }
      const lastModifiedHeader = h["last-modified"];
      const lastModified = parseHttpDate(lastModifiedHeader);
      if (lastModifiedHeader !== undefined && lastModified === null) throw malformed(op, res);
      return {
        body: res.body,
        versionId,
        etag,
        lastModified,
        storageClass,
        contentType,
        checksumSha256: composite ? null : checksum,
        objectLockMode: lockMode,
        objectLockRetainUntil: retainUntil === null ? null : new Date(retainUntil),
        date: parseHttpDate(h.date),
      };
    },

    async getObjectAttributes(bucket, key, o = {}) {
      checkBucket(bucket);
      checkKey(key);
      const query = versionQuery(o.versionId);
      query.push(["attributes", ""]);
      const op = "GetObjectAttributes";
      const res = await send(op, bucket, {
        method: "GET",
        key,
        query,
        headers: { "x-amz-object-attributes": OBJECT_ATTRIBUTES },
        maxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
      });
      const h = res.headers;
      const versionId = h["x-amz-version-id"] ?? null;
      const lastModifiedHeader = h["last-modified"];
      const lastModified = parseHttpDate(lastModifiedHeader);
      if (
        (versionId !== null && !VERSION_ID.test(versionId)) ||
        (lastModifiedHeader !== undefined && lastModified === null) ||
        // A delete marker is never an object's attributes.
        h["x-amz-delete-marker"] === "true"
      ) {
        throw malformed(op, res);
      }
      const v = read(op, res, () => readRestXml(res.body, "GetObjectAttributesResponse", ATTRIBUTES_SHAPE));
      if (v.ObjectSize < 0) throw malformed(op, res);
      return {
        etag: v.ETag.startsWith('"') ? v.ETag : `"${v.ETag}"`,
        objectSize: v.ObjectSize,
        checksumSha256: v.Checksum?.ChecksumSHA256 ?? null,
        checksumType: v.Checksum?.ChecksumType ?? null,
        // S3 leaves the class out for STANDARD, as it does on GetObject.
        storageClass: v.StorageClass ?? "STANDARD",
        versionId,
        lastModified,
        date: parseHttpDate(h.date),
      };
    },

    async putObjectIfAbsent(bucket, key, body, o = {}) {
      const { res, err } = await conditionalPut(bucket, key, body, o, { "if-none-match": "*" });
      if (err === null) return written(res);
      // 412: the key already holds a version. 409 ConditionalRequestConflict: another conditional write to the same key
      // won the race.
      if (err.status === 412) return { ok: false, reason: "exists", date: parseHttpDate(res.headers.date) };
      if (err.status === 409 && err.code === "ConditionalRequestConflict") {
        return { ok: false, reason: "conflict", date: parseHttpDate(res.headers.date) };
      }
      throw err;
    },

    async putObjectIfMatch(bucket, key, body, etag, o = {}) {
      if (typeof etag !== "string" || !ETAG.test(etag)) throw new S3InputError("ETag is not one S3 gave");
      const { res, err } = await conditionalPut(bucket, key, body, o, { "if-match": etag });
      if (err === null) return written(res);
      const date = parseHttpDate(res.headers.date);
      // 412: the key holds another object now. 404 NoSuchKey: it holds none.
      if (err.status === 412) return { ok: false, reason: "changed", date };
      if (err.status === 404 && err.code === "NoSuchKey") return { ok: false, reason: "absent", date };
      if (err.status === 409 && err.code === "ConditionalRequestConflict")
        return { ok: false, reason: "conflict", date };
      throw err;
    },
  };
  return client;
}

/** Bucket settings use owner-bound, region-specific requests, including path addressing for dotted names. */
export function publicBlockClient(opts: Omit<S3ClientOptions, "expectedBucketOwner">, bucket: string, owner: string) {
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket) || bucket.includes("..") || !/^\d{12}$/.test(owner))
    throw new RangeError("invalid bucket or owner");
  const transport = opts.transport ?? httpsTransport();
  const fields = {
    BlockPublicAcls: req(booleanShape()),
    IgnorePublicAcls: req(booleanShape()),
    BlockPublicPolicy: req(booleanShape()),
    RestrictPublicBuckets: req(booleanShape()),
  };
  type PublicBlock = Record<keyof typeof fields, boolean>;
  const shape = struct(fields);
  function send(region: string, method: "GET" | "PUT" | "DELETE", config?: PublicBlock) {
    const xml = config
      ? '<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
        (Object.keys(fields) as (keyof PublicBlock)[])
          .map((key) => {
            if (typeof config[key] !== "boolean") throw new RangeError("invalid public access setting");
            return `<${key}>${config[key]}</${key}>`;
          })
          .join("") +
        "</PublicAccessBlockConfiguration>"
      : "";
    const body = Buffer.from(xml);
    const headers = {
      "x-amz-expected-bucket-owner": owner,
      ...(xml
        ? { "content-md5": createHash("md5").update(body).digest("base64"), "content-type": "application/xml" }
        : {}),
    };
    const endpoint = regionalEndpoint(SERVICE, region, { dnsSuffix: opts.dnsSuffix });
    const signed = sign(
      { method, host: endpoint.host, path: `/${bucket}`, query: [["publicAccessBlock", ""]], body, headers },
      opts.credentials(),
      { region, service: SERVICE, at: opts.now?.() ?? new Date() },
      { s3: true },
    );
    return transport({
      method,
      host: signed.host,
      path: signed.path,
      queryString: signed.queryString,
      body: signed.body,
      headers: signed.headers,
      maxResponseBytes: 16384,
      deadlineMs: opts.deadlineMs ?? DEFAULT_DEADLINE_MS,
    });
  }
  return {
    async getBlock() {
      let region = opts.region;
      let res = await send(region, "GET");
      const hint = res.headers["x-amz-bucket-region"];
      if ((res.status === 301 || res.status === 400) && hint && hint !== region) {
        // Only re-sign a read against a constructed regional S3 endpoint. Never follow Location.
        region = hint;
        res = await send(region, "GET");
      }
      if (res.status === 200) return { region, block: readRestXml(res.body, "PublicAccessBlockConfiguration", shape) };
      const e = restXmlError(res.body);
      if (res.status === 404 && e.code === "NoSuchPublicAccessBlockConfiguration") return { region, block: null };
      throw failure(SERVICE, "GetPublicAccessBlock", res, e.code, e.requestId);
    },
    async setBlock(region: string, block: PublicBlock | null) {
      const res = block ? await send(region, "PUT", block) : await send(region, "DELETE");
      if (res.status !== 200 && res.status !== 204) {
        const e = restXmlError(res.body);
        throw failure(SERVICE, block ? "PutPublicAccessBlock" : "DeletePublicAccessBlock", res, e.code, e.requestId);
      }
    },
  };
}
