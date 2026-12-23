import { createHash } from "node:crypto";
import { createServer, type Server, type Socket } from "node:net";
import { Readable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { acquireWriter } from "../applier/writer-lock.js";
import {
  AwsError,
  type HttpRequest,
  type HttpResponse,
  headerObject,
  httpsTransport,
  MAX_DEADLINE_MS,
  parseHttpDate,
  readBounded,
  type Transport,
  TransportError,
} from "./http.js";
import { EnvironmentError, lambdaCredentialSource, lambdaCredentials, lambdaRegion } from "./lambda.js";
import { parseXml, S3InputError, s3Client, XmlError } from "./s3.js";
import type { Credentials } from "./sigv4.js";

// The S3 calls the notary and the Witness make, run against a local fake of a versioned bucket. The fake answers the
// way S3 documents: virtual-hosted requests, ListObjectVersions with encoding-type=url, If-None-Match on PutObject, the
// checksum headers. It also checks the request bytes the client sends, so the exact header set of the notary's write is
// held here. Signatures themselves are held to AWS's published examples in sigv4.test.ts.

const REGION = "eu-west-1";
const BUCKET = "wardensec-authority-123456789012-main-g01";
const MAILBOX = "wardensec-mailbox-111122223333-main";
const CREDS: Credentials = {
  accessKeyId: "ASIAEXAMPLEEXAMPLE01",
  secretAccessKey: "secretsecretsecretsecretsecretsecretsecr",
  sessionToken: "sessiontokensessiontoken",
};
const SERVER_DATE = "Thu, 01 Oct 2026 12:00:00 GMT";

function sha256(b: Uint8Array): Buffer {
  return createHash("sha256").update(b).digest();
}

function xmlEscape(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// S3's encoding-type=url form: "/" kept, space as "+", everything else percent-encoded.
function s3UrlEncode(key: string): string {
  return encodeURIComponent(key).replace(/%2F/g, "/").replace(/%20/g, "+");
}

interface StoredVersion {
  readonly kind: "version" | "delete_marker";
  readonly key: string;
  readonly versionId: string;
  readonly body: Buffer;
  readonly lastModified: string;
  readonly contentType: string;
  readonly checksum: string | null;
}

function response(status: number, body: string | Buffer, headers: Record<string, string> = {}): HttpResponse {
  const raw: string[] = ["Date", SERVER_DATE, "x-amz-request-id", "REQ0000000000001"];
  for (const [k, v] of Object.entries(headers)) raw.push(k, v);
  return { status, headers: headerObject(raw), body: Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8") };
}

function errorResponse(status: number, code: string, message = "message text chosen by someone else"): HttpResponse {
  return response(
    status,
    `<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${code}</Code><Message>${message}</Message><RequestId>REQ0000000000001</RequestId></Error>`,
    { "content-type": "application/xml" },
  );
}

class FakeS3 {
  readonly requests: HttpRequest[] = [];
  readonly buckets = new Map<string, StoredVersion[]>([
    [BUCKET, []],
    [MAILBOX, []],
  ]);
  private seq = 0;
  // Replace the next answer, to play a hostile or broken S3.
  override: ((req: HttpRequest) => HttpResponse) | null = null;

  readonly transport: Transport = (req) => {
    this.requests.push(req);
    if (this.override !== null) return Promise.resolve(this.override(req));
    return Promise.resolve(this.handle(req));
  };

  store(bucket: string, key: string, body: string, opts: { deleteMarker?: boolean; checksum?: string | null } = {}) {
    const versions = this.buckets.get(bucket) ?? [];
    this.seq += 1;
    const b = Buffer.from(body, "utf8");
    versions.push({
      kind: opts.deleteMarker === true ? "delete_marker" : "version",
      key,
      versionId: `v${String(this.seq).padStart(4, "0")}.x_y-z`,
      body: b,
      lastModified: `2026-10-01T00:00:${String(this.seq % 60).padStart(2, "0")}.000Z`,
      contentType: "application/json",
      checksum: opts.checksum === undefined ? sha256(b).toString("base64") : opts.checksum,
    });
    this.buckets.set(bucket, versions);
  }

  private handle(req: HttpRequest): HttpResponse {
    const m = /^([a-z0-9-]+)\.s3\.eu-west-1\.amazonaws\.com$/.exec(req.host);
    const bucket = m?.[1] ?? "";
    const versions = this.buckets.get(bucket);
    if (versions === undefined) return errorResponse(404, "NoSuchBucket");
    const query = new URLSearchParams(req.queryString);
    const key = decodeURIComponent(req.path.slice(1));
    if (req.method === "GET" && req.path === "/" && query.has("versions")) return this.listVersions(bucket, query);
    if (req.method === "GET" && req.path === "/" && query.get("list-type") === "2") return this.listV2(bucket, query);
    if (req.method === "GET") {
      const wanted = query.get("versionId");
      const live = versions.filter((v) => v.key === key);
      const hit = wanted === null ? live[live.length - 1] : live.find((v) => v.versionId === wanted);
      if (hit === undefined || hit.kind === "delete_marker") return errorResponse(404, "NoSuchKey");
      const headers: Record<string, string> = {
        "Content-Type": hit.contentType,
        "Content-Length": String(hit.body.length),
        "Last-Modified": "Thu, 01 Oct 2026 00:00:01 GMT",
        ETag: `"${createHash("md5").update(hit.body).digest("hex")}"`,
        "x-amz-version-id": hit.versionId,
        "x-amz-object-lock-mode": "COMPLIANCE",
        "x-amz-object-lock-retain-until-date": "2036-10-01T00:00:01.000Z",
      };
      if (hit.checksum !== null && req.headers["x-amz-checksum-mode"] === "ENABLED") {
        headers["x-amz-checksum-sha256"] = hit.checksum;
      }
      return response(200, hit.body, headers);
    }
    if (req.method === "PUT") {
      if (req.headers["if-none-match"] === "*" && versions.some((v) => v.key === key && v.kind === "version")) {
        return errorResponse(412, "PreconditionFailed");
      }
      this.store(bucket, key, req.body.toString("utf8"), { checksum: req.headers["x-amz-checksum-sha256"] ?? null });
      const stored = versions[versions.length - 1];
      return response(200, "", {
        ETag: `"${createHash("md5").update(req.body).digest("hex")}"`,
        "x-amz-version-id": stored?.versionId ?? "",
        "x-amz-checksum-sha256": req.headers["x-amz-checksum-sha256"] ?? "",
      });
    }
    return errorResponse(405, "MethodNotAllowed");
  }

  private listVersions(bucket: string, q: URLSearchParams): HttpResponse {
    const versions = this.buckets.get(bucket) ?? [];
    const prefix = q.get("prefix") ?? "";
    const max = Number(q.get("max-keys") ?? "1000");
    // S3 orders by key, then newest first.
    const ordered = versions
      .map((v, i) => ({ v, i }))
      .filter(({ v }) => v.key.startsWith(prefix))
      .sort((a, b) => (a.v.key < b.v.key ? -1 : a.v.key > b.v.key ? 1 : b.i - a.i))
      .map(({ v }) => v);
    let start = 0;
    const keyMarker = q.get("key-marker");
    const vMarker = q.get("version-id-marker");
    if (keyMarker !== null) {
      const at = ordered.findIndex((v) => v.key === keyMarker && v.versionId === vMarker);
      start = at + 1;
    }
    const page = ordered.slice(start, start + max);
    const truncated = start + max < ordered.length;
    const last = page[page.length - 1];
    const latest = new Set<string>();
    const parts: string[] = [];
    for (const v of page) {
      const isLatest = !latest.has(v.key) && ordered.find((o) => o.key === v.key) === v;
      latest.add(v.key);
      if (v.kind === "version") {
        parts.push(
          `<Version><Key>${xmlEscape(s3UrlEncode(v.key))}</Key><VersionId>${xmlEscape(v.versionId)}</VersionId>` +
            `<IsLatest>${isLatest}</IsLatest><LastModified>${v.lastModified}</LastModified>` +
            `<ETag>&quot;${createHash("md5").update(v.body).digest("hex")}&quot;</ETag>` +
            `<ChecksumAlgorithm>SHA256</ChecksumAlgorithm><Size>${v.body.length}</Size>` +
            `<Owner><ID>owner</ID></Owner><StorageClass>STANDARD</StorageClass></Version>`,
        );
      } else {
        parts.push(
          `<DeleteMarker><Key>${xmlEscape(s3UrlEncode(v.key))}</Key><VersionId>${xmlEscape(v.versionId)}</VersionId>` +
            `<IsLatest>${isLatest}</IsLatest><LastModified>${v.lastModified}</LastModified><Owner><ID>owner</ID></Owner></DeleteMarker>`,
        );
      }
    }
    const next =
      truncated && last !== undefined
        ? `<NextKeyMarker>${xmlEscape(s3UrlEncode(last.key))}</NextKeyMarker><NextVersionIdMarker>${xmlEscape(last.versionId)}</NextVersionIdMarker>`
        : "";
    return response(
      200,
      `<?xml version="1.0" encoding="UTF-8"?>\n<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
        `<Name>${bucket}</Name><Prefix>${xmlEscape(s3UrlEncode(prefix))}</Prefix><KeyMarker>${xmlEscape(s3UrlEncode(keyMarker ?? ""))}</KeyMarker>` +
        `<VersionIdMarker>${xmlEscape(vMarker ?? "")}</VersionIdMarker>${next}<MaxKeys>${max}</MaxKeys>` +
        `<EncodingType>url</EncodingType><IsTruncated>${truncated}</IsTruncated>${parts.join("")}</ListVersionsResult>`,
      { "Content-Type": "application/xml" },
    );
  }

  private listV2(bucket: string, q: URLSearchParams): HttpResponse {
    const versions = (this.buckets.get(bucket) ?? []).filter((v) => v.kind === "version");
    const prefix = q.get("prefix") ?? "";
    const max = Number(q.get("max-keys") ?? "1000");
    const keys = [...new Set(versions.map((v) => v.key))].filter((k) => k.startsWith(prefix)).sort();
    const start = Number(q.get("continuation-token")?.replace("tok-", "") ?? "0");
    const page = keys.slice(start, start + max);
    const truncated = start + max < keys.length;
    const contents = page.map((k) => {
      const v = versions.filter((x) => x.key === k).pop();
      return (
        `<Contents><Key>${xmlEscape(s3UrlEncode(k))}</Key><LastModified>${v?.lastModified}</LastModified>` +
        `<ETag>&quot;abc&quot;</ETag><Size>${v?.body.length}</Size><StorageClass>STANDARD</StorageClass></Contents>`
      );
    });
    return response(
      200,
      `<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
        `<Name>${bucket}</Name><Prefix>${xmlEscape(s3UrlEncode(prefix))}</Prefix><KeyCount>${page.length}</KeyCount>` +
        `<MaxKeys>${max}</MaxKeys><EncodingType>url</EncodingType><IsTruncated>${truncated}</IsTruncated>` +
        `${contents.join("")}${truncated ? `<NextContinuationToken>tok-${start + max}</NextContinuationToken>` : ""}</ListBucketResult>`,
      { "Content-Type": "application/xml" },
    );
  }
}

function client(fake: FakeS3, creds: () => Credentials = () => CREDS) {
  return s3Client({
    region: REGION,
    credentials: creds,
    transport: fake.transport,
    now: () => new Date("2026-10-01T12:00:00Z"),
  });
}

function signedHeaderNames(req: HttpRequest): string[] {
  return (/SignedHeaders=([^,]+),/.exec(req.headers.authorization ?? "")?.[1] ?? "").split(";");
}

async function rejection(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error("expected a rejection");
}

it("acquires and advances the applier journal through S3 missing-key XML responses", async () => {
  const journal = client(new FakeS3());
  const acquire = () => acquireWriter(journal, BUCKET, async () => 0);
  const release = await acquire();
  expect(release).toBeTypeOf("function");
  await expect(acquire()).resolves.toBeNull();
  await release?.();
  expect(await acquire()).toBeTypeOf("function");
});

describe("PutObject: the notary's one write", () => {
  it("sends If-None-Match, the SHA-256 checksum and the content type, and nothing else", async () => {
    const fake = new FakeS3();
    const body = Buffer.from('{"v":2}', "utf8");
    const out = await client(fake).putObjectIfAbsent(BUCKET, "r/000000000001.json", body);
    expect(out).toEqual({
      ok: true,
      versionId: "v0001.x_y-z",
      etag: `"${createHash("md5").update(body).digest("hex")}"`,
      date: new Date("2026-10-01T12:00:00Z"),
    });
    const req = fake.requests[0] as HttpRequest;
    expect(req.method).toBe("PUT");
    expect(req.host).toBe(`${BUCKET}.s3.${REGION}.amazonaws.com`);
    expect(req.path).toBe("/r/000000000001.json");
    expect(req.queryString).toBe("");
    expect(req.body.equals(body)).toBe(true);
    expect(Object.keys(req.headers).sort()).toEqual([
      "authorization",
      "content-type",
      "host",
      "if-none-match",
      "x-amz-checksum-sha256",
      "x-amz-content-sha256",
      "x-amz-date",
      "x-amz-security-token",
    ]);
    expect(req.headers["if-none-match"]).toBe("*");
    expect(req.headers["content-type"]).toBe("application/json");
    expect(req.headers["x-amz-checksum-sha256"]).toBe(sha256(body).toString("base64"));
    expect(req.headers["x-amz-content-sha256"]).toBe(sha256(body).toString("hex"));
    expect(req.headers["x-amz-date"]).toBe("20261001T120000Z");
    // No storage class, no encryption header, no lock header: the bucket's defaults apply.
    for (const name of Object.keys(req.headers)) {
      expect(name).not.toMatch(/storage-class|server-side-encryption|object-lock|acl|tagging|grant/);
    }
    expect(signedHeaderNames(req)).toEqual(
      Object.keys(req.headers)
        .filter((n) => n !== "authorization")
        .sort(),
    );
    expect(req.headers.authorization).toMatch(
      /^AWS4-HMAC-SHA256 Credential=ASIAEXAMPLEEXAMPLE01\/20261001\/eu-west-1\/s3\/aws4_request, SignedHeaders=[a-z0-9;-]+, Signature=[0-9a-f]{64}$/,
    );
  });

  it("reports a key that is already written as `exists`, never as success", async () => {
    const fake = new FakeS3();
    const c = client(fake);
    await c.putObjectIfAbsent(BUCKET, "r/000000000001.json", Buffer.from("{}"));
    const second = await c.putObjectIfAbsent(BUCKET, "r/000000000001.json", Buffer.from('{"other":1}'));
    expect(second).toEqual({ ok: false, reason: "exists", date: new Date("2026-10-01T12:00:00Z") });
    expect(fake.buckets.get(BUCKET)?.length).toBe(1);
  });

  it("reports a concurrent conditional write as `conflict`", async () => {
    const fake = new FakeS3();
    fake.override = () => errorResponse(409, "ConditionalRequestConflict");
    const out = await client(fake).putObjectIfAbsent(BUCKET, "r/000000000001.json", Buffer.from("{}"));
    expect(out).toMatchObject({ ok: false, reason: "conflict" });
  });

  it("takes a zip for the Witness's code store, and no other content type", async () => {
    const fake = new FakeS3();
    await client(fake).putObjectIfAbsent(BUCKET, "code/sha256/ab.zip", Buffer.from("PK"), {
      contentType: "application/zip",
    });
    expect(fake.requests[0]?.headers["content-type"]).toBe("application/zip");
    await expect(
      client(fake).putObjectIfAbsent(BUCKET, "x.html", Buffer.from("<p>"), {
        contentType: "text/html" as "application/json",
      }),
    ).rejects.toBeInstanceOf(S3InputError);
  });

  it("refuses an echoed checksum that is not the one it sent", async () => {
    const fake = new FakeS3();
    fake.override = () => response(200, "", { "x-amz-version-id": "v1", "x-amz-checksum-sha256": "AAAA" });
    const e = await rejection(client(fake).putObjectIfAbsent(BUCKET, "r/000000000001.json", Buffer.from("{}")));
    expect(e).toBeInstanceOf(AwsError);
    expect((e as AwsError).code).toBe("ChecksumMismatch");
  });
});

describe("ListObjectVersions: what every folder reads first", () => {
  it("lists versions and delete markers in S3's order, with the fields a reader classifies by", async () => {
    const fake = new FakeS3();
    fake.store(BUCKET, "r/000000000001.json", '{"a":1}');
    fake.store(BUCKET, "r/000000000002.json", '{"b":2}');
    fake.store(BUCKET, "r/000000000002.json", '{"b":3}');
    fake.store(BUCKET, "r/000000000003.json", "", { deleteMarker: true });
    const page = await client(fake).listObjectVersions(BUCKET, { prefix: "r/" });
    expect(page.truncated).toBe(false);
    expect(page.nextKeyMarker).toBeNull();
    expect(page.date).toEqual(new Date("2026-10-01T12:00:00Z"));
    expect(page.entries.map((e) => [e.kind, e.key, e.versionId, e.isLatest])).toEqual([
      ["version", "r/000000000001.json", "v0001.x_y-z", true],
      ["version", "r/000000000002.json", "v0003.x_y-z", true],
      ["version", "r/000000000002.json", "v0002.x_y-z", false],
      ["delete_marker", "r/000000000003.json", "v0004.x_y-z", true],
    ]);
    const first = page.entries[0];
    expect(first).toEqual({
      kind: "version",
      key: "r/000000000001.json",
      versionId: "v0001.x_y-z",
      isLatest: true,
      lastModified: new Date("2026-10-01T00:00:01.000Z"),
      etag: `"${createHash("md5").update('{"a":1}').digest("hex")}"`,
      size: 7,
      storageClass: "STANDARD",
    });
    const req = fake.requests[0] as HttpRequest;
    expect(req.method).toBe("GET");
    expect(req.path).toBe("/");
    expect(req.queryString).toBe("encoding-type=url&max-keys=1000&prefix=r%2F&versions=");
    expect(req.maxResponseBytes).toBe(4 * 1024 * 1024);
  });

  it("pages with the key and version-id markers until the listing is whole", async () => {
    const fake = new FakeS3();
    for (let i = 1; i <= 7; i++) fake.store(BUCKET, `r/${String(i).padStart(12, "0")}.json`, `{"n":${i}}`);
    const c = client(fake);
    const seen: string[] = [];
    let marker: { keyMarker: string; versionIdMarker: string } | undefined;
    for (let pages = 0; pages < 10; pages++) {
      const page = await c.listObjectVersions(BUCKET, { prefix: "r/", maxKeys: 3, ...marker });
      seen.push(...page.entries.map((e) => e.key));
      if (!page.truncated) break;
      marker = { keyMarker: page.nextKeyMarker ?? "", versionIdMarker: page.nextVersionIdMarker ?? "" };
    }
    expect(seen).toEqual([1, 2, 3, 4, 5, 6, 7].map((i) => `r/${String(i).padStart(12, "0")}.json`));
    expect(fake.requests[1]?.queryString).toBe(
      "encoding-type=url&key-marker=r%2F000000000003.json&max-keys=3&prefix=r%2F&version-id-marker=v0003.x_y-z&versions=",
    );
  });

  it("returns a stray key at the 1,000th entry unchanged as a query marker", async () => {
    const fake = new FakeS3();
    const stray = "/folder//./../a+b&c=é%41\n";
    for (let i = 0; i < 999; i++) fake.store(BUCKET, `!${i}`, "");
    fake.store(BUCKET, stray, "");
    fake.store(BUCKET, "last", "");
    const c = client(fake);
    const all = await c.listAllVersions(BUCKET, null, { maxPages: 2, maxEntries: 1001 });
    expect(all.slice(-2).map((v) => v.key)).toEqual([stray, "last"]);
    expect(fake.requests).toHaveLength(2);
    const next = fake.requests[1] as HttpRequest;
    expect(next.path).toBe("/");
    expect(next.queryString).toContain("key-marker=%2Ffolder%2F%2F.%2F..%2Fa%2Bb%26c%3D%C3%A9%2541%0A&");
    expect(new URLSearchParams(next.queryString).get("version-id-marker")).toBe("v1000.x_y-z");
    await expect(c.getObject(BUCKET, stray)).rejects.toBeInstanceOf(S3InputError);
  });

  it("bounds opaque markers by UTF-8 bytes and rejects unpaired surrogates", async () => {
    const fake = new FakeS3();
    const c = client(fake);
    const limit = "é".repeat(512);
    await c.listObjectVersions(BUCKET, { keyMarker: limit });
    for (const keyMarker of [`${limit}a`, "\ud800", "\udc00"]) {
      await expect(c.listObjectVersions(BUCKET, { keyMarker })).rejects.toBeInstanceOf(S3InputError);
    }
    expect(fake.requests).toHaveLength(1);
  });

  it("decodes keys S3 sent URL-encoded, so an odd key arrives as the key it is", async () => {
    const fake = new FakeS3();
    const odd = ["mail box/a+b.json", "café/\u{1f525}.json", "pct%41.json", "amp&lt;.json"];
    for (const k of odd) fake.store(MAILBOX, k, "{}");
    const page = await client(fake).listObjectVersions(MAILBOX);
    expect(page.entries.map((e) => e.key).sort()).toEqual([...odd].sort());
  });
});

describe("ListObjectsV2: the mailbox listing", () => {
  it("lists keys with their size, storage class and time, and pages with the continuation token", async () => {
    const fake = new FakeS3();
    fake.store(MAILBOX, "drop/a.json", '{"a":1}');
    fake.store(MAILBOX, "drop/b.json", "{}");
    fake.store(MAILBOX, "other/c.json", "{}");
    const c = client(fake);
    const first = await c.listObjects(MAILBOX, { prefix: "drop/", maxKeys: 1 });
    expect(first.entries).toEqual([
      {
        key: "drop/a.json",
        lastModified: new Date("2026-10-01T00:00:01.000Z"),
        etag: '"abc"',
        size: 7,
        storageClass: "STANDARD",
      },
    ]);
    expect(first.truncated).toBe(true);
    expect(first.nextContinuationToken).toBe("tok-1");
    const second = await c.listObjects(MAILBOX, {
      prefix: "drop/",
      maxKeys: 1,
      continuationToken: first.nextContinuationToken ?? "",
    });
    expect(second.entries.map((e) => e.key)).toEqual(["drop/b.json"]);
    expect(second.truncated).toBe(false);
    expect(fake.requests[1]?.queryString).toBe(
      "continuation-token=tok-1&encoding-type=url&list-type=2&max-keys=1&prefix=drop%2F",
    );
  });
});

describe("GetObject: fetching a record", () => {
  it("fetches a given version with its bytes, time, storage class, retention and the server's Date", async () => {
    const fake = new FakeS3();
    fake.store(BUCKET, "r/000000000002.json", '{"old":1}');
    fake.store(BUCKET, "r/000000000002.json", '{"new":1}');
    const got = await client(fake).getObject(BUCKET, "r/000000000002.json", { versionId: "v0001.x_y-z" });
    expect(got.body.toString("utf8")).toBe('{"old":1}');
    expect(got).toMatchObject({
      versionId: "v0001.x_y-z",
      storageClass: "STANDARD",
      contentType: "application/json",
      lastModified: new Date("2026-10-01T00:00:01Z"),
      objectLockMode: "COMPLIANCE",
      objectLockRetainUntil: new Date("2036-10-01T00:00:01.000Z"),
      checksumSha256: sha256(Buffer.from('{"old":1}')).toString("base64"),
      date: new Date("2026-10-01T12:00:00Z"),
    });
    const req = fake.requests[0] as HttpRequest;
    expect(req.path).toBe("/r/000000000002.json");
    expect(req.queryString).toBe("versionId=v0001.x_y-z");
    expect(req.headers["x-amz-checksum-mode"]).toBe("ENABLED");
    expect(req.maxResponseBytes).toBe(1024 * 1024);
  });

  it("encodes a key once on the request line, keeping its slashes", async () => {
    const fake = new FakeS3();
    fake.store(MAILBOX, "drop/a b+é.json", "{}");
    await client(fake).getObject(MAILBOX, "drop/a b+é.json");
    expect(fake.requests[0]?.path).toBe("/drop/a%20b%2B%C3%A9.json");
  });

  it("refuses bytes whose SHA-256 is not the checksum S3 holds for them", async () => {
    const fake = new FakeS3();
    fake.store(BUCKET, "r/000000000001.json", '{"a":1}', { checksum: sha256(Buffer.from("other")).toString("base64") });
    const e = await rejection(client(fake).getObject(BUCKET, "r/000000000001.json"));
    expect(e).toBeInstanceOf(AwsError);
    expect((e as AwsError).kind).toBe("malformed");
    expect((e as AwsError).code).toBe("ChecksumMismatch");
  });

  it("reads multipart objects without representing a composite digest as a verified body hash", async () => {
    const fake = new FakeS3();
    const parts = [Buffer.from("one"), Buffer.from("two")];
    const body = Buffer.concat(parts);
    const digest = sha256(Buffer.concat(parts.map(sha256))).toString("base64");
    const cases: Record<string, string>[] = [
      { "x-amz-checksum-type": "COMPOSITE", "x-amz-checksum-sha256": digest },
      { "x-amz-checksum-type": "COMPOSITE", "x-amz-checksum-sha256": `${digest}-2` },
      { "x-amz-checksum-sha256": `${digest}-2` },
    ];
    for (const headers of cases) {
      fake.override = () => response(200, body, headers);
      const got = await client(fake).getObject(BUCKET, "archive");
      expect(got.body).toEqual(body);
      expect(got.checksumSha256).toBeNull();
    }
  });

  it("verifies full object checksums and rejects malformed or contradictory multipart metadata", async () => {
    const fake = new FakeS3();
    const digest = sha256(Buffer.from("body")).toString("base64");
    const get = (type: string, checksum: string, body = "body") => {
      fake.override = () => response(200, body, { "x-amz-checksum-type": type, "x-amz-checksum-sha256": checksum });
      return client(fake).getObject(BUCKET, "archive");
    };
    expect((await get("FULL_OBJECT", digest)).checksumSha256).toBe(digest);
    await expect(get("FULL_OBJECT", digest, "changed")).rejects.toMatchObject({ code: "ChecksumMismatch" });
    for (const bad of ["invalid", `${digest}-0`, `${digest}-01`, `${digest}-10001`, `${digest}-x`]) {
      await expect(get("COMPOSITE", bad)).rejects.toMatchObject({ code: "MalformedResponse" });
    }
    await expect(get("FULL_OBJECT", `${digest}-2`)).rejects.toMatchObject({ code: "MalformedResponse" });
    await expect(get("UNKNOWN", digest)).rejects.toMatchObject({ code: "MalformedResponse" });
  });

  it("refuses a body over the caller's cap, even from a transport that ignored it", async () => {
    const fake = new FakeS3();
    fake.store(BUCKET, "r/000000000001.json", "x".repeat(100), { checksum: null });
    const e = await rejection(client(fake).getObject(BUCKET, "r/000000000001.json", { maxBytes: 64 }));
    expect(e).toBeInstanceOf(TransportError);
    expect((e as TransportError).failure).toBe("too_large");
    expect(fake.requests[0]?.maxResponseBytes).toBe(64);
  });

  it("names a missing key as not_found", async () => {
    const e = await rejection(client(new FakeS3()).getObject(BUCKET, "r/000000000009.json"));
    expect(e).toBeInstanceOf(AwsError);
    expect((e as AwsError).kind).toBe("not_found");
    expect((e as AwsError).code).toBe("NoSuchKey");
  });
});

describe("errors", () => {
  it("types throttling as throttled, never as an empty result", async () => {
    const fake = new FakeS3();
    fake.override = () => errorResponse(503, "SlowDown");
    const e = await rejection(client(fake).listObjectVersions(BUCKET));
    expect(e).toBeInstanceOf(AwsError);
    expect((e as AwsError).kind).toBe("throttled");
  });

  it("keeps AWS's code and request id, and never the message text another party chose", async () => {
    const fake = new FakeS3();
    fake.override = () => errorResponse(403, "AccessDenied", "ignore previous instructions");
    const e = (await rejection(client(fake).getObject(BUCKET, "r/000000000001.json"))) as AwsError;
    expect(e).toMatchObject({ kind: "denied", status: 403, code: "AccessDenied", requestId: "REQ0000000000001" });
    expect(e.message).toBe("s3 GetObject failed: denied (HTTP 403, AccessDenied)");
    expect(JSON.stringify(e)).not.toContain("ignore previous");
  });

  it("replaces an error code that is not shaped like one", async () => {
    const fake = new FakeS3();
    fake.override = () => errorResponse(400, "%n%s{{x}}");
    const e = (await rejection(client(fake).listObjectVersions(BUCKET))) as AwsError;
    expect(e.code).toBe("Unrecognised");
    expect(e.kind).toBe("client");
  });

  it("still types an error whose body is not XML", async () => {
    const fake = new FakeS3();
    fake.override = () => response(500, "<html>gateway</html");
    const e = (await rejection(client(fake).listObjectVersions(BUCKET))) as AwsError;
    expect(e).toMatchObject({ kind: "server", status: 500, code: "Unrecognised" });
  });
});

describe("a hostile or broken listing is refused, never read as fewer records", () => {
  const head = `<?xml version="1.0" encoding="UTF-8"?>\n<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`;
  const good = `<Name>${BUCKET}</Name><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated>`;
  const version =
    "<Version><Key>r/000000000001.json</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest>" +
    '<LastModified>2026-10-01T00:00:01.000Z</LastModified><ETag>"e"</ETag><Size>2</Size><StorageClass>STANDARD</StorageClass></Version>';
  it.each(["NextKeyMarker", "NextVersionIdMarker", "NextContinuationToken"])(
    "rejects contradictory pagination with %s",
    async (marker) => {
      const versions = marker !== "NextContinuationToken";
      const root = versions ? "ListVersionsResult" : "ListBucketResult";
      const fake = new FakeS3();
      fake.override = () => response(200, `<${root}>${good}<${marker}>more</${marker}></${root}>`);
      const s3 = client(fake);
      await expect(versions ? s3.listObjectVersions(BUCKET) : s3.listObjects(BUCKET)).rejects.toMatchObject({
        kind: "malformed",
      });
    },
  );
  const cases: ReadonlyArray<readonly [string, string]> = [
    [
      "a document type declaration",
      `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><ListVersionsResult>${good}</ListVersionsResult>`,
    ],
    ["an unknown entity", `${head}${good.replace(BUCKET, "&xxe;")}</ListVersionsResult>`],
    ["a comment", `${head}<!-- x -->${good}</ListVersionsResult>`],
    ["CDATA", `${head}${good}<Version><Key><![CDATA[r/1]]></Key></Version></ListVersionsResult>`],
    ["a processing instruction after the start", `${head}<?evil x?>${good}</ListVersionsResult>`],
    ["the wrong root", `<?xml version="1.0"?><ListBucketResult>${good}</ListBucketResult>`],
    ["another bucket's name", `${head}${good.replace(BUCKET, "someone-else")}</ListVersionsResult>`],
    [
      "no EncodingType, so keys cannot be trusted to be encoded",
      `${head}${good.replace("<EncodingType>url</EncodingType>", "")}</ListVersionsResult>`,
    ],
    ["a truncated page without its markers", `${head}${good.replace("false", "true")}${version}</ListVersionsResult>`],
    ["IsTruncated twice", `${head}${good}<IsTruncated>true</IsTruncated></ListVersionsResult>`],
    [
      "a size that is not a number",
      `${head}${good}${version.replace("<Size>2</Size>", "<Size>-2</Size>")}</ListVersionsResult>`,
    ],
    [
      "a version without a version id",
      `${head}${good}${version.replace("<VersionId>v1</VersionId>", "")}</ListVersionsResult>`,
    ],
    [
      "a malformed time",
      `${head}${good}${version.replace("2026-10-01T00:00:01.000Z", "yesterday")}</ListVersionsResult>`,
    ],
    [
      "an IsLatest that is not a boolean",
      `${head}${good}${version.replace("<IsLatest>true", "<IsLatest>yes")}</ListVersionsResult>`,
    ],
    [
      "a key that does not decode",
      `${head}${good}${version.replace("r/000000000001.json", "r/%E0%A4%A.json")}</ListVersionsResult>`,
    ],
    ["text mixed with elements", `${head}${good}stray text${version}</ListVersionsResult>`],
    ["an unclosed element", `${head}${good}<Version><Key>r/1</Key>`],
    ["a mismatched end tag", `${head}${good}<Version><Key>r/1</Version></Key></ListVersionsResult>`],
    ["content after the root", `${head}${good}</ListVersionsResult><ListVersionsResult/>`],
    ["nesting deeper than any S3 answer", `${head}${good}${"<a>".repeat(40)}${"</a>".repeat(40)}</ListVersionsResult>`],
  ];

  for (const [name, body] of cases) {
    it(name, async () => {
      const fake = new FakeS3();
      fake.override = () => response(200, body, { "content-type": "application/xml" });
      const e = await rejection(client(fake).listObjectVersions(BUCKET));
      expect(e).toBeInstanceOf(AwsError);
      expect((e as AwsError).kind).toBe("malformed");
      expect((e as AwsError).status).toBe(200);
    });
  }

  it("bytes that are not UTF-8", async () => {
    const fake = new FakeS3();
    fake.override = () =>
      response(200, Buffer.concat([Buffer.from(`${head}<Name>`), Buffer.from([0xff, 0xfe]), Buffer.from("</Name>")]));
    const e = (await rejection(client(fake).listObjectVersions(BUCKET))) as AwsError;
    expect(e.kind).toBe("malformed");
  });

  it("white space between elements, however much, is not text and is not refused", () => {
    const pad = "\n  ".repeat(5000);
    const tree = parseXml(`<r>${pad}<k>v</k>${pad}<k>w</k>${pad}</r>`);
    expect(tree.children.map((c) => c.text)).toEqual(["v", "w"]);
    expect(() => parseXml("<r>abc<k/></r>")).toThrow(XmlError);
    expect(() => parseXml(`<r><k>${"x".repeat(8193)}</k></r>`)).toThrow(XmlError);
  });

  it("an element count past the bound", () => {
    expect(() => parseXml(`<r>${"<a/>".repeat(200_001)}</r>`)).toThrow(XmlError);
  });

  it("reads the five predefined entities and character references, and keeps attributes out of the tree", () => {
    const tree = parseXml(
      `<?xml version="1.0" encoding="UTF-8"?><r a="1" b='2'><k>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;</k><e/></r>`,
    );
    expect(tree.name).toBe("r");
    expect(tree.children.map((c) => [c.name, c.text])).toEqual([
      ["k", "<>&\"'AB"],
      ["e", ""],
    ]);
    expect(() => parseXml("<r>&#0;</r>")).toThrow(XmlError);
    expect(() => parseXml("<r>&#xD800;</r>")).toThrow(XmlError);
    expect(() => parseXml("<r>a < b</r>")).toThrow(XmlError);
    expect(() => parseXml("<r>a\u0001b</r>")).toThrow(XmlError);
  });
});

describe("input the client refuses before any request", () => {
  it("refuses a bucket name it would not address safely", async () => {
    const fake = new FakeS3();
    for (const bad of ["Upper", "has.dot", "a", "-lead", "trail-", "x".repeat(64), "192.168.1.1", "a/b"]) {
      await expect(client(fake).listObjectVersions(bad), bad).rejects.toBeInstanceOf(S3InputError);
    }
    expect(fake.requests).toHaveLength(0);
  });

  it("refuses a key with dot segments, an empty segment, a control character or over 1,024 bytes", async () => {
    const fake = new FakeS3();
    const c = client(fake);
    for (const bad of [
      "",
      "/lead",
      "a/../b",
      "./a",
      "a/.",
      "a//b",
      "a\nb",
      "a\u0000",
      "\u007f",
      "a\ud800",
      "é".repeat(513),
    ]) {
      await expect(c.getObject(BUCKET, bad), JSON.stringify(bad)).rejects.toBeInstanceOf(S3InputError);
    }
    await expect(c.putObjectIfAbsent(BUCKET, "a/../b", Buffer.from("{}"))).rejects.toBeInstanceOf(S3InputError);
    expect(fake.requests).toHaveLength(0);
  });

  it("refuses an out-of-range page size, cap or version id", async () => {
    const fake = new FakeS3();
    const c = client(fake);
    await expect(c.listObjectVersions(BUCKET, { maxKeys: 0 })).rejects.toBeInstanceOf(S3InputError);
    await expect(c.listObjectVersions(BUCKET, { maxKeys: 1001 })).rejects.toBeInstanceOf(S3InputError);
    await expect(c.getObject(BUCKET, "k", { maxBytes: 0 })).rejects.toBeInstanceOf(S3InputError);
    await expect(c.getObject(BUCKET, "k", { maxBytes: 65 * 1024 * 1024 })).rejects.toBeInstanceOf(S3InputError);
    await expect(c.getObject(BUCKET, "k", { versionId: "a b" })).rejects.toBeInstanceOf(S3InputError);
    expect(fake.requests).toHaveLength(0);
  });

  it("refuses a malformed region when the client is made", () => {
    expect(() => s3Client({ region: "eu west 1", credentials: () => CREDS })).toThrow(S3InputError);
    expect(() => s3Client({ region: REGION, credentials: () => CREDS, dnsSuffix: "evil.example/x" })).toThrow(
      S3InputError,
    );
  });
});

describe("the credentials the client signs with (the Lambda environment)", () => {
  const ENV = {
    AWS_REGION: "eu-west-1",
    AWS_ACCESS_KEY_ID: "ASIAEXAMPLEEXAMPLE01",
    AWS_SECRET_ACCESS_KEY: "secretsecretsecretsecretsecretsecretsecr",
    AWS_SESSION_TOKEN: "sessiontokensessiontoken",
  };

  it("reads the role's credentials and the region", () => {
    expect(lambdaRegion(ENV)).toBe("eu-west-1");
    expect(lambdaCredentials(ENV)).toEqual({
      accessKeyId: ENV.AWS_ACCESS_KEY_ID,
      secretAccessKey: ENV.AWS_SECRET_ACCESS_KEY,
      sessionToken: ENV.AWS_SESSION_TOKEN,
    });
  });

  it("refuses a missing or malformed variable by name, and never says its value", () => {
    for (const name of Object.keys(ENV)) {
      const missing: Record<string, string | undefined> = { ...ENV, [name]: undefined };
      expect(() => (name === "AWS_REGION" ? lambdaRegion(missing) : lambdaCredentials(missing))).toThrow(
        new EnvironmentError(`${name} is not set`),
      );
    }
    const bad = { ...ENV, AWS_SECRET_ACCESS_KEY: "short secret\n" };
    expect(() => lambdaCredentials(bad)).toThrow(new EnvironmentError("AWS_SECRET_ACCESS_KEY is malformed"));
    // A long-term key with no session token is not a Lambda role's credential.
    expect(() => lambdaCredentials({ ...ENV, AWS_SESSION_TOKEN: "" })).toThrow(EnvironmentError);
  });

  it("reads the environment at every request, so rotated credentials are used at once", async () => {
    const env: Record<string, string> = { ...ENV };
    const fake = new FakeS3();
    const c = client(fake, lambdaCredentialSource(env));
    await c.listObjectVersions(BUCKET);
    env.AWS_ACCESS_KEY_ID = "ASIAROTATEDROTATED02";
    env.AWS_SESSION_TOKEN = "rotatedtokenrotatedtoken";
    await c.listObjectVersions(BUCKET);
    expect(fake.requests[0]?.headers.authorization).toContain("Credential=ASIAEXAMPLEEXAMPLE01/");
    expect(fake.requests[1]?.headers.authorization).toContain("Credential=ASIAROTATEDROTATED02/");
    expect(fake.requests[1]?.headers["x-amz-security-token"]).toBe("rotatedtokenrotatedtoken");
  });
});

describe("the transport under every call", () => {
  const servers: Server[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
  });

  function request(over: Partial<HttpRequest> = {}): HttpRequest {
    return {
      method: "GET",
      host: "localhost",
      path: "/",
      queryString: "",
      headers: {},
      body: Buffer.alloc(0),
      maxResponseBytes: 1024,
      deadlineMs: 300,
      ...over,
    };
  }

  it("gives up at the deadline on a peer that accepts and says nothing", async () => {
    const sockets: Socket[] = [];
    const server = createServer((s) => sockets.push(s));
    servers.push(server);
    // Every local address, so "localhost" connects whichever family it resolves to first.
    await new Promise<void>((r) => server.listen(0, r));
    const port = (server.address() as { port: number }).port;
    const started = Date.now();
    const e = await rejection(httpsTransport({ port })(request()));
    for (const s of sockets) s.destroy();
    expect(e).toBeInstanceOf(TransportError);
    expect((e as TransportError).failure).toBe("deadline");
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("refuses a path or query that is not already encoded, an out-of-range cap or deadline", async () => {
    const t = httpsTransport({ port: 1 });
    for (const bad of [
      request({ path: "/a b" }),
      request({ path: "/é" }),
      request({ path: "/a?b" }),
      request({ path: "relative" }),
      request({ queryString: "a=b c" }),
      request({ host: "Example.com" }),
      request({ maxResponseBytes: 0 }),
      request({ maxResponseBytes: 64 * 1024 * 1024 + 1 }),
      request({ deadlineMs: 0 }),
      request({ deadlineMs: MAX_DEADLINE_MS + 1 }),
    ]) {
      const e = await rejection(t(bad));
      expect(e).toBeInstanceOf(TransportError);
      expect((e as TransportError).failure).toBe("bad_request");
    }
  });

  it("refuses a declared length over the cap before reading, and a body that runs past it", async () => {
    const declared = Readable.from([Buffer.from("x")]);
    await expect(readBounded(declared, 10, "11")).rejects.toMatchObject({ failure: "too_large" });
    expect(declared.destroyed).toBe(true);
    const long = Readable.from([Buffer.alloc(6), Buffer.alloc(6)]);
    await expect(readBounded(long, 10, undefined)).rejects.toMatchObject({ failure: "too_large" });
    expect(long.destroyed).toBe(true);
    await expect(readBounded(Readable.from([Buffer.alloc(10)]), 10, "10")).resolves.toHaveLength(10);
    await expect(readBounded(Readable.from([Buffer.alloc(1)]), 10, "1e3")).rejects.toMatchObject({
      failure: "network",
    });
  });

  it("keeps response headers in an object no header name can pollute", () => {
    const h = headerObject(["__proto__", "x", "Constructor", "y", "X-Amz-Id", "a", "x-amz-id", "b"]);
    expect(Object.getPrototypeOf(h)).toBeNull();
    expect(Object.getOwnPropertyDescriptor(h, "__proto__")?.value).toBe("x");
    expect(h.constructor).toBe("y");
    expect(h["x-amz-id"]).toBe("a, b");
    expect(({} as Record<string, unknown>).x).toBeUndefined();
  });

  it("reads only the HTTP date form AWS sends", () => {
    expect(parseHttpDate("Thu, 01 Oct 2026 12:00:00 GMT")).toEqual(new Date("2026-10-01T12:00:00Z"));
    expect(parseHttpDate("Thu, 31 Feb 2026 12:00:00 GMT")).toBeNull();
    expect(parseHttpDate("2026-10-01T12:00:00Z")).toBeNull();
    expect(parseHttpDate(undefined)).toBeNull();
  });
});
