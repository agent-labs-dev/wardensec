import { createHash } from "node:crypto";
import { type HttpRequest, type HttpResponse, headerObject, type Transport } from "../../awslite/http.js";
import { REQUEST_ID, SERVER_DATE } from "./awslite-fake.js";

// Test-only: a local fake of one versioned S3 bucket, answering the way S3 documents. Virtual-hosted requests;
// ListObjectVersions with encoding-type=url, prefix and markers; GetObjectAttributes; PutObject with If-None-Match or
// If-Match, and the SHA-256 checksum header. A test can add versions and delete markers directly, to play a bucket
// someone has tampered with.

export interface Stored {
  readonly kind: "version" | "delete_marker";
  readonly key: string;
  readonly versionId: string;
  readonly body: Buffer;
  readonly checksum: string | null;
  readonly lastModified: string;
}

function xmlEscape(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function s3UrlEncode(key: string): string {
  return encodeURIComponent(key).replace(/%2F/g, "/").replace(/%20/g, "+");
}

export function etagOf(body: Buffer): string {
  return `"${createHash("md5").update(body).digest("hex")}"`;
}

export function s3Answer(status: number, body: string | Buffer, headers: Record<string, string> = {}): HttpResponse {
  const raw: string[] = ["Date", SERVER_DATE, "x-amz-request-id", "REQ0000000000001", "x-amz-id-2", REQUEST_ID];
  for (const [k, v] of Object.entries(headers)) raw.push(k, v);
  return { status, headers: headerObject(raw), body: Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8") };
}

export function s3Error(status: number, code: string): HttpResponse {
  return s3Answer(
    status,
    `<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${code}</Code><Message>chosen by someone else</Message><RequestId>REQ0000000000001</RequestId></Error>`,
    { "Content-Type": "application/xml" },
  );
}

export class Bucket {
  readonly requests: HttpRequest[] = [];
  readonly objects: Stored[] = [];
  private seq = 0;
  // Replaces the answer to a request when it returns one.
  override: ((req: HttpRequest) => HttpResponse | null) | null = null;
  // The time S3 stamps a new version with, epoch milliseconds. Unset, versions are stamped one second apart.
  clock: (() => number) | null = null;

  constructor(
    readonly name: string,
    readonly region = "eu-west-1",
  ) {}

  readonly transport: Transport = (req) => {
    this.requests.push(req);
    const o = this.override?.(req) ?? null;
    return Promise.resolve(o ?? this.handle(req));
  };

  put(key: string, body: string | Buffer, opts: { checksum?: string | null; deleteMarker?: boolean } = {}): Stored {
    this.seq += 1;
    const b = Buffer.isBuffer(body) ? Buffer.from(body) : Buffer.from(body, "utf8");
    const s: Stored = {
      kind: opts.deleteMarker === true ? "delete_marker" : "version",
      key,
      versionId: `v${String(this.seq).padStart(4, "0")}.x_y-z`,
      body: b,
      checksum: opts.checksum === undefined ? createHash("sha256").update(b).digest("base64") : opts.checksum,
      lastModified:
        this.clock === null
          ? `2026-10-01T00:00:${String(this.seq % 60).padStart(2, "0")}.000Z`
          : new Date(this.clock()).toISOString(),
    };
    this.objects.push(s);
    return s;
  }

  latest(key: string): Stored | undefined {
    return this.objects.filter((o) => o.key === key).pop();
  }

  private handle(req: HttpRequest): HttpResponse {
    if (req.host !== `${this.name}.s3.${this.region}.amazonaws.com`) return s3Error(404, "NoSuchBucket");
    const q = new URLSearchParams(req.queryString);
    const key = decodeURIComponent(req.path.slice(1));
    if (req.method === "GET" && req.path === "/" && q.has("versions")) return this.listVersions(q);
    if (req.method === "GET" && req.path === "/" && q.get("list-type") === "2") return this.listObjects(q);
    if (req.method === "GET" && q.has("attributes")) return this.attributes(key, q, req);
    if (req.method === "GET" && req.path !== "/") return this.getObject(key, q);
    if (req.method === "PUT") return this.conditionalPut(key, req);
    return s3Error(405, "MethodNotAllowed");
  }

  private attributes(key: string, q: URLSearchParams, req: HttpRequest): HttpResponse {
    const wanted = q.get("versionId");
    const hit = wanted === null ? this.latest(key) : this.objects.find((o) => o.key === key && o.versionId === wanted);
    if (hit === undefined) return s3Error(404, "NoSuchKey");
    if (hit.kind === "delete_marker") {
      return wanted === null
        ? { ...s3Error(404, "NoSuchKey"), headers: headerObject(["x-amz-delete-marker", "true", "Date", SERVER_DATE]) }
        : s3Error(405, "MethodNotAllowed");
    }
    const asked = (req.headers["x-amz-object-attributes"] ?? "").split(/,\s*/);
    const parts: string[] = [];
    if (asked.includes("ETag")) parts.push(`<ETag>${etagOf(hit.body).slice(1, -1)}</ETag>`);
    if (asked.includes("Checksum") && hit.checksum !== null) {
      parts.push(
        `<Checksum><ChecksumSHA256>${hit.checksum}</ChecksumSHA256><ChecksumType>FULL_OBJECT</ChecksumType></Checksum>`,
      );
    }
    if (asked.includes("StorageClass")) parts.push("<StorageClass>STANDARD</StorageClass>");
    if (asked.includes("ObjectSize")) parts.push(`<ObjectSize>${hit.body.length}</ObjectSize>`);
    return s3Answer(
      200,
      `<?xml version="1.0" encoding="UTF-8"?>\n<GetObjectAttributesResponse xmlns="http://s3.amazonaws.com/doc/2006-03-01/">${parts.join("")}</GetObjectAttributesResponse>`,
      {
        "Content-Type": "application/xml",
        "Last-Modified": "Thu, 01 Oct 2026 00:00:01 GMT",
        "x-amz-version-id": hit.versionId,
      },
    );
  }

  private getObject(key: string, q: URLSearchParams): HttpResponse {
    const wanted = q.get("versionId");
    const hit = wanted === null ? this.latest(key) : this.objects.find((o) => o.key === key && o.versionId === wanted);
    if (hit === undefined || hit.kind === "delete_marker") return s3Error(404, "NoSuchKey");
    return s3Answer(200, hit.body, {
      "Content-Type": "application/json",
      ETag: etagOf(hit.body),
      "Last-Modified": new Date(hit.lastModified).toUTCString(),
      "x-amz-version-id": hit.versionId,
      ...(hit.checksum === null ? {} : { "x-amz-checksum-sha256": hit.checksum }),
    });
  }

  private listObjects(q: URLSearchParams): HttpResponse {
    const prefix = q.get("prefix") ?? "";
    const live = new Map<string, Stored>();
    for (const o of this.objects) if (o.key.startsWith(prefix)) live.set(o.key, o);
    const parts = [...live.values()]
      .filter((o) => o.kind === "version")
      .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
      .map(
        (o) =>
          `<Contents><Key>${xmlEscape(s3UrlEncode(o.key))}</Key><LastModified>${o.lastModified}</LastModified><ETag>${xmlEscape(etagOf(o.body))}</ETag><Size>${o.body.length}</Size><StorageClass>STANDARD</StorageClass></Contents>`,
      );
    return s3Answer(
      200,
      `<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${this.name}</Name>` +
        `<Prefix>${xmlEscape(s3UrlEncode(prefix))}</Prefix><KeyCount>${parts.length}</KeyCount><MaxKeys>1000</MaxKeys><EncodingType>url</EncodingType>` +
        `<IsTruncated>false</IsTruncated>${parts.join("")}</ListBucketResult>`,
      { "Content-Type": "application/xml" },
    );
  }

  private conditionalPut(key: string, req: HttpRequest): HttpResponse {
    const live = this.latest(key);
    const current = live?.kind === "version" ? live : undefined;
    const ifNone = req.headers["if-none-match"];
    const ifMatch = req.headers["if-match"];
    if (ifNone === "*" && current !== undefined) return s3Error(412, "PreconditionFailed");
    if (ifMatch !== undefined) {
      if (current === undefined) return s3Error(404, "NoSuchKey");
      if (etagOf(current.body) !== ifMatch) return s3Error(412, "PreconditionFailed");
    }
    const checksum = req.headers["x-amz-checksum-sha256"] ?? null;
    if (checksum !== null && createHash("sha256").update(req.body).digest("base64") !== checksum) {
      return s3Error(400, "BadDigest");
    }
    const stored = this.put(key, req.body, { checksum });
    return s3Answer(200, "", {
      ETag: etagOf(stored.body),
      "x-amz-version-id": stored.versionId,
      ...(checksum === null ? {} : { "x-amz-checksum-sha256": checksum }),
    });
  }

  private listVersions(q: URLSearchParams): HttpResponse {
    const prefix = q.get("prefix") ?? "";
    const max = Number(q.get("max-keys") ?? "1000");
    const ordered = this.objects
      .map((v, i) => ({ v, i }))
      .filter(({ v }) => v.key.startsWith(prefix))
      .sort((a, b) => (a.v.key < b.v.key ? -1 : a.v.key > b.v.key ? 1 : b.i - a.i))
      .map(({ v }) => v);
    let start = 0;
    const keyMarker = q.get("key-marker");
    const vMarker = q.get("version-id-marker");
    if (keyMarker !== null && keyMarker !== "") {
      start = ordered.findIndex((v) => v.key === keyMarker && v.versionId === vMarker) + 1;
    }
    const page = ordered.slice(start, start + max);
    const truncated = start + max < ordered.length;
    const last = page[page.length - 1];
    const parts = page.map((v) => {
      const isLatest = ordered.find((o) => o.key === v.key) === v;
      const head = `<Key>${xmlEscape(s3UrlEncode(v.key))}</Key><VersionId>${xmlEscape(v.versionId)}</VersionId><IsLatest>${isLatest}</IsLatest><LastModified>${v.lastModified}</LastModified>`;
      return v.kind === "version"
        ? `<Version>${head}<ETag>${xmlEscape(etagOf(v.body))}</ETag><Size>${v.body.length}</Size><StorageClass>STANDARD</StorageClass></Version>`
        : `<DeleteMarker>${head}</DeleteMarker>`;
    });
    const next =
      truncated && last !== undefined
        ? `<NextKeyMarker>${xmlEscape(s3UrlEncode(last.key))}</NextKeyMarker><NextVersionIdMarker>${xmlEscape(last.versionId)}</NextVersionIdMarker>`
        : "";
    return s3Answer(
      200,
      `<?xml version="1.0" encoding="UTF-8"?>\n<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${this.name}</Name>` +
        `<Prefix>${xmlEscape(s3UrlEncode(prefix))}</Prefix>${next}<MaxKeys>${max}</MaxKeys><EncodingType>url</EncodingType>` +
        `<IsTruncated>${truncated}</IsTruncated>${parts.join("")}</ListVersionsResult>`,
      { "Content-Type": "application/xml" },
    );
  }
}
