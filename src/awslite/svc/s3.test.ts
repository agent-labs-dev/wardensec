import { createHash } from "node:crypto";
import {
  GetObjectAttributesCommand,
  ListObjectVersionsCommand,
  PutObjectCommand,
  S3Client as SdkS3Client,
} from "@aws-sdk/client-s3";
import { describe, expect, it, vi } from "vitest";
import { Bucket, etagOf, s3Answer, s3Error } from "../../testing/__fixtures__/awslite-bucket.js";
import {
  awsliteRequest,
  CREDS,
  holdRequests,
  REGION,
  rejection,
  SERVER_TIME,
  sdkConfig,
  sdkRequest,
  sdkSend,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { PageLimitError } from "../protocol.js";
import { S3InputError, s3Client } from "../s3.js";

// The S3 additions (step 4, 3.4 `Store`): GetObjectAttributes reads an object's stored SHA-256 and size without its
// content; ListObjectVersions is read whole within bounds, or for one key exactly, so a second version or a delete
// marker on a write-once object is seen (M9); and PutObject with If-Match swaps a head or cursor only if it still holds
// what was read. Run against a local fake of a versioned bucket; the request bytes are held to recordings the SDK is
// proved to send.

const NAME = "wardensec-witness-store-111122223333";
const KEY = "ledger/runs/01JA6K1W9S3Q5T7V9X1Z3B5D7F.json";
const BODY = '{"run_id":"01JA6K1W9S3Q5T7V9X1Z3B5D7F"}';

function client(b: Bucket) {
  return s3Client({
    region: REGION,
    credentials: () => CREDS,
    transport: b.transport,
    now: () => new Date("2026-10-05T12:00:00Z"),
  });
}

function sha256(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("base64");
}

describe("S3 request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  const sdk = () => new SdkS3Client({ ...sdkConfig(), forcePathStyle: false });
  const s3 = (t: Transport) =>
    s3Client({ region: REGION, credentials: () => CREDS, transport: t, now: () => new Date("2026-10-05T12:00:00Z") });
  await holdRequests(new URL("./__fixtures__/s3.requests.json", import.meta.url), [
    {
      name: "GetObjectAttributes of one version: ETag, checksum, size and storage class",
      sdk: () =>
        sdkRequest(
          sdk(),
          new GetObjectAttributesCommand({
            Bucket: NAME,
            Key: KEY,
            VersionId: "v0001.x_y-z",
            ObjectAttributes: ["ETag", "Checksum", "ObjectSize", "StorageClass"],
          }),
        ),
      awslite: () => awsliteRequest((t) => s3(t).getObjectAttributes(NAME, KEY, { versionId: "v0001.x_y-z" })),
    },
    {
      name: "GetObjectAttributes of the current version, a key that needs encoding",
      sdk: () =>
        sdkRequest(
          sdk(),
          new GetObjectAttributesCommand({
            Bucket: NAME,
            Key: "code/sha256/a b+c.zip",
            ObjectAttributes: ["ETag", "Checksum", "ObjectSize", "StorageClass"],
          }),
        ),
      awslite: () => awsliteRequest((t) => s3(t).getObjectAttributes(NAME, "code/sha256/a b+c.zip")),
    },
    {
      name: "PutObject with If-Match: a cursor swap",
      sdk: () =>
        sdkRequest(
          sdk(),
          new PutObjectCommand({
            Bucket: NAME,
            Key: "cursor/copy.json",
            Body: Buffer.from(BODY),
            ContentType: "application/json",
            IfMatch: '"0123456789abcdef0123456789abcdef"',
            ChecksumSHA256: sha256(BODY),
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          s3(t).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from(BODY), '"0123456789abcdef0123456789abcdef"'),
        ),
    },
    {
      name: "PutObject with If-None-Match: a write-once key",
      sdk: () =>
        sdkRequest(
          sdk(),
          new PutObjectCommand({
            Bucket: NAME,
            Key: KEY,
            Body: Buffer.from(BODY),
            ContentType: "application/json",
            IfNoneMatch: "*",
            ChecksumSHA256: sha256(BODY),
          }),
        ),
      awslite: () => awsliteRequest((t) => s3(t).putObjectIfAbsent(NAME, KEY, Buffer.from(BODY))),
    },
    {
      name: "ListObjectVersions for one key's prefix",
      sdk: () =>
        sdkRequest(
          sdk(),
          new ListObjectVersionsCommand({ Bucket: NAME, Prefix: KEY, EncodingType: "url", MaxKeys: 1000 }),
        ),
      awslite: () => awsliteRequest((t) => s3(t).versionsOfKey(NAME, KEY)),
    },
  ]);
});

describe("GetObjectAttributes: the stored checksum and size, without the content", () => {
  it("reads the ETag (quoted, as the listings give it), size, SHA-256, storage class and version", async () => {
    const b = new Bucket(NAME);
    const v = b.put(KEY, BODY);
    const a = await client(b).getObjectAttributes(NAME, KEY, { versionId: v.versionId });
    expect(a).toEqual({
      etag: etagOf(Buffer.from(BODY)),
      objectSize: Buffer.byteLength(BODY),
      checksumSha256: sha256(BODY),
      checksumType: "FULL_OBJECT",
      storageClass: "STANDARD",
      versionId: v.versionId,
      lastModified: new Date("2026-10-01T00:00:01Z"),
      date: SERVER_TIME,
    });
    expect(b.requests[0]?.headers["x-amz-object-attributes"]).toBe("ETag, Checksum, ObjectSize, StorageClass");
    // The ETag compares equal to the one ListObjectVersions gives for the same version.
    const [listed] = await client(b).versionsOfKey(NAME, KEY);
    expect(listed?.kind === "version" && listed.etag).toBe(a.etag);
  });

  it("the SDK reads the same attributes from the same answer", async () => {
    const b = new Bucket(NAME);
    b.put(KEY, BODY);
    const ours = await client(b).getObjectAttributes(NAME, KEY);
    const res = await b.transport(b.requests[0] as Parameters<typeof b.transport>[0]);
    const out = (await sdkSend(
      new SdkS3Client(sdkConfig(res)),
      new GetObjectAttributesCommand({ Bucket: NAME, Key: KEY, ObjectAttributes: ["ETag", "Checksum", "ObjectSize"] }),
    )) as { ETag: string; ObjectSize: number; Checksum: { ChecksumSHA256: string }; VersionId: string };
    expect([ours.objectSize, ours.checksumSha256, ours.versionId]).toEqual([
      out.ObjectSize,
      out.Checksum.ChecksumSHA256,
      out.VersionId,
    ]);
    expect(ours.etag).toBe(`"${out.ETag}"`);
  });

  it("an object S3 holds no SHA-256 for has a null checksum, never a guessed one", async () => {
    const b = new Bucket(NAME);
    b.put(KEY, BODY, { checksum: null });
    const a = await client(b).getObjectAttributes(NAME, KEY);
    expect(a.checksumSha256).toBeNull();
  });

  it("a key whose latest version is a delete marker is not found; asking for the marker itself is refused by S3", async () => {
    const b = new Bucket(NAME);
    b.put(KEY, BODY);
    const marker = b.put(KEY, "", { deleteMarker: true });
    await expect(client(b).getObjectAttributes(NAME, KEY)).rejects.toMatchObject({
      kind: "not_found",
      code: "NoSuchKey",
    });
    await expect(client(b).getObjectAttributes(NAME, KEY, { versionId: marker.versionId })).rejects.toMatchObject({
      status: 405,
    });
  });

  it("refuses an answer of another shape: no size, a malformed checksum, another root, a delete marker on 200", async () => {
    const xml = (inner: string, root = "GetObjectAttributesResponse") =>
      `<?xml version="1.0" encoding="UTF-8"?>\n<${root}>${inner}</${root}>`;
    const good = `<ETag>0123456789abcdef0123456789abcdef</ETag><ObjectSize>3</ObjectSize>`;
    for (const res of [
      s3Answer(200, xml("<ETag>0123456789abcdef0123456789abcdef</ETag>")),
      s3Answer(200, xml(`${good}<Checksum><ChecksumSHA256>not base64</ChecksumSHA256></Checksum>`)),
      s3Answer(200, xml(`${good}<Checksum><ChecksumSHA256>${sha256("x")}-2</ChecksumSHA256></Checksum>`)),
      s3Answer(200, xml(`${good}<ObjectSize>4</ObjectSize>`)),
      s3Answer(200, xml("<ETag>x y</ETag><ObjectSize>3</ObjectSize>")),
      s3Answer(200, xml(good, "GetObjectAttributesOutput")),
      s3Answer(200, xml(good), { "x-amz-delete-marker": "true" }),
      s3Answer(200, xml(good), { "x-amz-version-id": "bad version" }),
      s3Answer(200, xml(good), { "Last-Modified": "yesterday" }),
    ]) {
      const b = new Bucket(NAME);
      b.override = () => res;
      await expect(client(b).getObjectAttributes(NAME, KEY)).rejects.toMatchObject({
        kind: "malformed",
        operation: "GetObjectAttributes",
      });
    }
  });

  it("a throttled read is throttled, never an object without a checksum", async () => {
    const b = new Bucket(NAME);
    b.override = () => s3Error(503, "SlowDown");
    await expect(client(b).getObjectAttributes(NAME, KEY)).rejects.toMatchObject({
      kind: "throttled",
      code: "SlowDown",
    });
  });

  it("refuses a key or version id it would not send, before any request", async () => {
    const b = new Bucket(NAME);
    for (const call of [
      () => client(b).getObjectAttributes(NAME, "a/../b"),
      () => client(b).getObjectAttributes(NAME, ""),
      () => client(b).getObjectAttributes(NAME, KEY, { versionId: "bad id" }),
      () => client(b).getObjectAttributes("Bad.Bucket", KEY),
    ]) {
      await expect(call()).rejects.toBeInstanceOf(S3InputError);
    }
    expect(b.requests).toHaveLength(0);
  });
});

describe("ListObjectVersions read whole: a write-once object has one version and no delete marker", () => {
  it("versionsOfKey keeps exactly the key, not keys that only share its prefix, across pages", async () => {
    const b = new Bucket(NAME);
    b.put(KEY, BODY);
    b.put(`${KEY}.bak`, "other");
    b.put(`${KEY}/x`, "other");
    const versions = await client(b).versionsOfKey(NAME, KEY);
    expect(versions.map((v) => [v.kind, v.key])).toEqual([["version", KEY]]);
    expect(new URLSearchParams(b.requests[0]?.queryString).get("prefix")).toBe(KEY);
  });

  it("a rewrite after a delete marker shows as three entries, newest first: what M9 looks like", async () => {
    const b = new Bucket(NAME);
    b.put(KEY, BODY);
    b.put(KEY, "", { deleteMarker: true });
    b.put(KEY, '{"run_id":"forged"}');
    const versions = await client(b).versionsOfKey(NAME, KEY);
    expect(versions.map((v) => [v.kind, v.isLatest])).toEqual([
      ["version", true],
      ["delete_marker", false],
      ["version", false],
    ]);
  });

  it("listAllVersions follows both markers across pages until the listing is whole", async () => {
    const b = new Bucket(NAME);
    for (let n = 0; n < 5; n++) b.put(`runs/${n}.json`, `{"n":${n}}`);
    // The client asks for pages of 1,000; the fake is asked for pages of two, as a bucket with more keys would answer.
    const paged = new Bucket(NAME);
    for (const o of b.objects) paged.objects.push(o);
    const inner = paged.transport;
    const two = (req: Parameters<typeof inner>[0]) => {
      const q = req.queryString.replace(/max-keys=\d+/, "max-keys=2");
      return inner({ ...req, queryString: q });
    };
    const s3 = s3Client({ region: REGION, credentials: () => CREDS, transport: two, now: () => new Date() });
    const all = await s3.listAllVersions(NAME, "runs/", { maxPages: 10, maxEntries: 100 });
    expect(all.map((v) => v.key)).toEqual(["runs/0.json", "runs/1.json", "runs/2.json", "runs/3.json", "runs/4.json"]);
    expect(paged.requests).toHaveLength(3);
    const third = new URLSearchParams(paged.requests[2]?.queryString);
    expect([third.get("key-marker"), third.get("version-id-marker")]).toEqual([
      "runs/3.json",
      paged.objects[3]?.versionId,
    ]);

    const pages = await rejection(s3.listAllVersions(NAME, "runs/", { maxPages: 2, maxEntries: 100 }));
    expect((pages as PageLimitError).reason).toBe("too_many_pages");
    const items = await rejection(s3.listAllVersions(NAME, "runs/", { maxPages: 10, maxEntries: 3 }));
    expect((items as PageLimitError).reason).toBe("too_many_items");
  });

  it("a listing whose markers repeat is refused as a loop, never read as the versions so far", async () => {
    const page = (marker: string) =>
      s3Answer(
        200,
        `<ListVersionsResult><Name>${NAME}</Name><NextKeyMarker>${marker}</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker><EncodingType>url</EncodingType><IsTruncated>true</IsTruncated></ListVersionsResult>`,
      );
    const b = new Bucket(NAME);
    let n = 0;
    b.override = () => page(n++ % 2 === 0 ? "a" : "b");
    const e = await rejection(client(b).listAllVersions(NAME, null, { maxPages: 10, maxEntries: 100 }));
    expect(e).toBeInstanceOf(PageLimitError);
    expect((e as PageLimitError).reason).toBe("loop");
  });

  it("reads a throttled page again, and a throttle that stays fails the whole listing", async () => {
    vi.spyOn(Math, "random").mockReturnValue(0);
    const b = new Bucket(NAME);
    for (let n = 0; n < 3; n++) b.put(`runs/${n}.json`, "x");
    const inner = b.transport;
    const listing = async (throttled: (call: number) => boolean) => {
      let calls = 0;
      const s3 = s3Client({
        region: REGION,
        credentials: () => CREDS,
        transport: (req) => {
          calls += 1;
          if (throttled(calls)) return Promise.resolve(s3Error(503, "SlowDown"));
          return inner({ ...req, queryString: req.queryString.replace(/max-keys=\d+/, "max-keys=1") });
        },
      });
      return await s3.listAllVersions(NAME, "runs/", { maxPages: 10, maxEntries: 100 });
    };
    expect(await listing((call) => call === 2)).toHaveLength(3);
    await expect(listing((call) => call >= 2)).rejects.toMatchObject({ kind: "throttled" });
  });

  it("refuses bounds that are not whole numbers above 0, and a key it would not send", async () => {
    const b = new Bucket(NAME);
    await expect(client(b).listAllVersions(NAME, null, { maxPages: 0, maxEntries: 1 })).rejects.toBeInstanceOf(
      S3InputError,
    );
    await expect(client(b).versionsOfKey(NAME, "")).rejects.toBeInstanceOf(S3InputError);
    expect(b.requests).toHaveLength(0);
  });
});

describe("PutObject with If-Match: a head or cursor swapped only if it still holds what was read", () => {
  it("sends If-Match, the SHA-256 checksum and the content type, and nothing else", async () => {
    const b = new Bucket(NAME);
    const first = await client(b).putObjectIfAbsent(NAME, "cursor/copy.json", Buffer.from("{}"));
    expect(first.ok).toBe(true);
    const etag = first.ok ? (first.etag as string) : "";
    const r = await client(b).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from(BODY), etag);
    expect(r).toMatchObject({ ok: true, etag: etagOf(Buffer.from(BODY)), date: SERVER_TIME });
    const req = b.requests[1];
    expect(req?.headers["if-match"]).toBe(etag);
    expect(req?.headers["if-none-match"]).toBeUndefined();
    expect(req?.headers["x-amz-checksum-sha256"]).toBe(sha256(BODY));
    expect(Object.keys(req?.headers ?? {}).sort()).toEqual([
      "authorization",
      "content-type",
      "host",
      "if-match",
      "x-amz-checksum-sha256",
      "x-amz-content-sha256",
      "x-amz-date",
      "x-amz-security-token",
    ]);
    const signed = /SignedHeaders=([^,]+),/.exec(req?.headers.authorization ?? "")?.[1]?.split(";") ?? [];
    expect(signed).toContain("if-match");
  });

  it("a key that changed since it was read is `changed`; one that holds nothing is `absent`; neither is success", async () => {
    const b = new Bucket(NAME);
    b.put("defend/head.json", '{"seq":1}');
    const stale = etagOf(Buffer.from('{"seq":0}'));
    const changed = await client(b).putObjectIfMatch(NAME, "defend/head.json", Buffer.from('{"seq":2}'), stale);
    expect(changed).toEqual({ ok: false, reason: "changed", date: SERVER_TIME });
    const absent = await client(b).putObjectIfMatch(NAME, "defend/none.json", Buffer.from("{}"), stale);
    expect(absent).toEqual({ ok: false, reason: "absent", date: SERVER_TIME });
    expect(b.latest("defend/head.json")?.body.toString()).toBe('{"seq":1}');
  });

  it("a concurrent conditional write is `conflict`; any other error is thrown, typed", async () => {
    const b = new Bucket(NAME);
    const etag = etagOf(Buffer.from("{}"));
    b.override = () => s3Error(409, "ConditionalRequestConflict");
    expect(await client(b).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from("{}"), etag)).toEqual({
      ok: false,
      reason: "conflict",
      date: SERVER_TIME,
    });
    b.override = () => s3Error(404, "NoSuchBucket");
    await expect(client(b).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from("{}"), etag)).rejects.toMatchObject({
      kind: "not_found",
      code: "NoSuchBucket",
    });
    b.override = () => s3Error(403, "AccessDenied");
    await expect(client(b).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from("{}"), etag)).rejects.toMatchObject({
      kind: "denied",
    });
    b.override = () => s3Error(503, "SlowDown");
    await expect(client(b).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from("{}"), etag)).rejects.toMatchObject({
      kind: "throttled",
    });
  });

  it("refuses an echoed checksum that is not the one it sent", async () => {
    const b = new Bucket(NAME);
    b.override = () => s3Answer(200, "", { ETag: etagOf(Buffer.from("{}")), "x-amz-checksum-sha256": sha256("other") });
    await expect(
      client(b).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from("{}"), etagOf(Buffer.from("{}"))),
    ).rejects.toMatchObject({ kind: "malformed", code: "ChecksumMismatch" });
  });

  it("refuses an ETag S3 never gave, before any request: unquoted, a wildcard, or with a header break", async () => {
    const b = new Bucket(NAME);
    for (const etag of ["0123456789abcdef", "*", '"a"\r\nx-amz-acl: public-read', '""', 'W/"abc"']) {
      await expect(
        client(b).putObjectIfMatch(NAME, "cursor/copy.json", Buffer.from("{}"), etag),
      ).rejects.toBeInstanceOf(S3InputError);
    }
    expect(b.requests).toHaveLength(0);
  });

  it("If-None-Match still guards a write-once key with the same helper", async () => {
    const b = new Bucket(NAME);
    expect((await client(b).putObjectIfAbsent(NAME, KEY, Buffer.from(BODY))).ok).toBe(true);
    expect(await client(b).putObjectIfAbsent(NAME, KEY, Buffer.from(BODY))).toEqual({
      ok: false,
      reason: "exists",
      date: SERVER_TIME,
    });
    expect(b.requests[0]?.headers["if-none-match"]).toBe("*");
    expect(b.requests[0]?.headers["if-match"]).toBeUndefined();
  });
});
