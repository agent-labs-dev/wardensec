// The notary's reads of its two buckets: how many run at once, what they answer, and what stays in memory after.
import { describe, expect, it } from "vitest";
import { MAX_GENESIS_RECORD_BYTES, recordKey } from "../authority/kernel/record.js";
import { AwsError } from "../awslite/http.js";
import type { DeleteMarker, ListedObject, ObjectVersion, S3Client, S3Object } from "../awslite/s3.js";
import { awsStore } from "./store.js";

const HUB = "authority";
const MAILBOX = "mailbox";
const MiB = 1024 * 1024;
const CACHE_BOUND = 64 * MiB;

function version(key: string, over: Partial<ObjectVersion> = {}): ObjectVersion {
  return {
    kind: "version",
    key,
    versionId: `v-${key}`,
    isLatest: true,
    lastModified: new Date(1_000),
    etag: '"e"',
    size: 8,
    storageClass: "STANDARD",
    ...over,
  };
}

function marker(key: string, at: number): DeleteMarker {
  return { kind: "delete_marker", key, versionId: `d-${key}`, isLatest: true, lastModified: new Date(at) };
}

function object(key: string, over: Partial<ListedObject> = {}): ListedObject {
  return { key, lastModified: new Date(1_000), etag: `"e-${key}"`, size: 8, storageClass: "STANDARD", ...over };
}

const records = (n: number) => Array.from({ length: n }, (_, i) => version(recordKey(i)));
const submissions = (n: number) => Array.from({ length: n }, (_, i) => object(`m/${String(i).padStart(4, "0")}`));

interface Estate {
  hub?: readonly (ObjectVersion | DeleteMarker)[];
  mailbox?: readonly ListedObject[];
  /** The body of one object. The default names the key, so a body under the wrong key shows. */
  body?: (key: string) => Buffer;
  /** Settles before the object is answered; a rejection is the read's failure. */
  before?: (key: string) => Promise<unknown>;
}

// S3 as the store calls it. Counts each object read, and the most in flight at one time.
function estate(initial: Estate) {
  let now = initial;
  let flying = 0;
  const seen = { gets: [] as string[], peak: 0 };
  const refuse = () => Promise.reject(new Error("not part of a read"));
  const s3: S3Client = {
    listObjectVersions: refuse,
    versionsOfKey: refuse,
    getObjectAttributes: refuse,
    putObjectIfAbsent: refuse,
    putObjectIfMatch: refuse,
    listAllVersions: () => Promise.resolve(now.hub ?? []),
    listObjects: (_bucket, opts) => {
      const all = now.mailbox ?? [];
      const from = Number(opts?.continuationToken ?? 0);
      const to = from + (opts?.maxKeys ?? 1000);
      const next = to < all.length ? String(to) : null;
      return Promise.resolve({
        entries: all.slice(from, to),
        truncated: next !== null,
        nextContinuationToken: next,
        date: null,
      });
    },
    getObject: async (bucket, key, opts) => {
      seen.gets.push(`${bucket}/${key}@${opts?.versionId ?? "current"}`);
      flying += 1;
      seen.peak = Math.max(seen.peak, flying);
      try {
        await now.before?.(key);
      } finally {
        flying -= 1;
      }
      const body = now.body?.(key) ?? Buffer.from(key);
      return { body, versionId: opts?.versionId ?? `cur-${key}` } as S3Object;
    },
  };
  const iam = { listRoleTags: () => Promise.resolve({ items: [], next: null }) };
  const store = awsStore(s3, iam, { bucket: HUB, mailbox: MAILBOX, hub_role: "hub", checkpoint: null });
  return {
    seen,
    async read(next?: Estate) {
      if (next !== undefined) now = next;
      seen.gets = [];
      seen.peak = 0;
      return await store.read();
    },
  };
}

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const text = (bytes: Uint8Array | null | undefined) =>
  bytes === null || bytes === undefined ? null : Buffer.from(bytes).toString("utf8");

describe("the notary's record reads run side by side", () => {
  it.each([
    ["authority", { hub: records(200) }],
    ["mailbox", { mailbox: submissions(200) }],
  ] as const)("reads 200 %s objects with 8 to 16 in flight", async (_, listed) => {
    const e = estate({ ...listed, before: () => wait(10) });
    const read = await e.read();
    expect(e.seen.gets).toHaveLength(200);
    expect(e.seen.peak).toBeGreaterThanOrEqual(8);
    expect(e.seen.peak).toBeLessThanOrEqual(16);
    expect(read.misses).toBeUndefined();
  });

  it("answers in list order whatever order the objects arrive in, and fetches only what the fold can use", async () => {
    const plain = records(24);
    const [k0, k1, k2, k3, k4] = [30, 31, 32, 33, 34].map(recordKey) as [string, string, string, string, string];
    const hub = [
      ...plain,
      // Newest first, as S3 lists: the oldest version is the record, the others are tampering.
      version(k0, { versionId: "newer", lastModified: new Date(3_000) }),
      marker(k0, 2_000),
      version(k0, { versionId: "oldest" }),
      // One timestamp for both: the lower version id is the oldest.
      version(k1, { versionId: "b" }),
      version(k1, { versionId: "a" }),
      version(k2, { etag: '"e-2"' }),
      version(k3, { storageClass: "GLACIER" }),
      version(k4, { size: MAX_GENESIS_RECORD_BYTES + 1 }),
      version("notes.txt"),
    ];
    const mailbox = [...submissions(20), object("m/multipart", { etag: '"e-2"' }), object("m/last")];
    const slowestFirst = new Map([...hub, ...mailbox].map((o, i, all) => [o.key, all.length - i]));
    const e = estate({ hub, mailbox, before: (key) => wait(slowestFirst.get(key) ?? 0) });

    const read = await e.read();
    expect(read.hub?.map((v) => [v.key, v.version_id, v.delete_marker, text(v.bytes)])).toEqual([
      ...plain.map((v) => [v.key, v.versionId, false, v.key]),
      [k0, "newer", false, null],
      [k0, `d-${k0}`, true, null],
      [k0, "oldest", false, k0],
      [k1, "b", false, null],
      [k1, "a", false, k1],
      [k2, `v-${k2}`, false, null],
      [k3, `v-${k3}`, false, null],
      [k4, `v-${k4}`, false, null],
      ["notes.txt", "v-notes.txt", false, null],
    ]);
    expect(read.mailbox?.map((o) => [o.key, o.version_id, text(o.bytes)])).toEqual(
      mailbox.map((o) => (o.key === "m/multipart" ? [o.key, "null", null] : [o.key, `cur-${o.key}`, o.key])),
    );
    expect([...e.seen.gets].sort()).toEqual(
      [
        ...plain.map((v) => `${HUB}/${v.key}@${v.versionId}`),
        `${HUB}/${k0}@oldest`,
        `${HUB}/${k1}@a`,
        ...mailbox.filter((o) => o.key !== "m/multipart").map((o) => `${MAILBOX}/${o.key}@current`),
      ].sort(),
    );
  });

  it("names failed reads in list order, not in the order they failed, and reads them again next time", async () => {
    const failure = (code: string, status: number) => new AwsError("s3", "GetObject", "denied", status, code, null);
    const fails = new Map([
      [recordKey(1), { after: 40, error: failure("AccessDenied", 403) }],
      [recordKey(9), { after: 0, error: failure("SlowDown", 503) }],
      ["m/0002", { after: 40, error: failure("InternalError", 500) }],
      ["m/0007", { after: 0, error: failure("AccessDenied", 403) }],
    ]);
    const settled: string[] = [];
    const listed = { hub: records(12), mailbox: submissions(12) };
    const e = estate({
      ...listed,
      before: async (key) => {
        const f = fails.get(key);
        if (f === undefined) return;
        await wait(f.after);
        settled.push(key);
        throw f.error;
      },
    });

    const read = await e.read();
    // The later record failed first, so the order below is the list's.
    expect(settled).toEqual([recordKey(9), recordKey(1), "m/0007", "m/0002"]);
    expect(read.misses).toEqual([
      { read: "hub_get", code: "AccessDenied" },
      { read: "hub_get", code: "SlowDown" },
      { read: "mailbox_get", code: "InternalError" },
      { read: "mailbox_get", code: "AccessDenied" },
    ]);
    expect(read.hub?.filter((v) => v.bytes === null).map((v) => v.key)).toEqual([recordKey(1), recordKey(9)]);
    expect(read.mailbox?.filter((o) => o.bytes === null).map((o) => o.key)).toEqual(["m/0002", "m/0007"]);

    const again = await e.read(listed);
    expect(again.misses).toBeUndefined();
    expect(e.seen.gets).toHaveLength(4);
    expect([...(again.hub ?? []), ...(again.mailbox ?? [])].every((o) => text(o.bytes) === o.key)).toBe(true);
  });
});

describe("the notary's record caches are bounded", () => {
  const SIZE = MAX_GENESIS_RECORD_BYTES;
  const COUNT = 300; // 75 MiB, past the bound of each cache.
  const body = (key: string) => Buffer.alloc(SIZE, `${key}|`);

  it.each([
    ["authority", { hub: records(COUNT).map((v) => ({ ...v, size: SIZE })), body }],
    ["mailbox", { mailbox: submissions(COUNT).map((o) => ({ ...o, size: SIZE })), body }],
  ] as const)("keeps at most 64 MiB of %s objects and reads an evicted one again", async (_, listed) => {
    const e = estate(listed);
    await e.read();
    expect(e.seen.gets).toHaveLength(COUNT);
    for (let pass = 0; pass < 3; pass += 1) {
      const read = await e.read();
      // What was not fetched again came from memory.
      const kept = (COUNT - e.seen.gets.length) * SIZE;
      expect(kept).toBeLessThanOrEqual(CACHE_BOUND);
      expect(kept).toBeGreaterThan(CACHE_BOUND / 2);
      const rows = [...(read.hub ?? []), ...(read.mailbox ?? [])];
      expect(rows).toHaveLength(COUNT);
      expect(rows.every((o) => o.bytes !== null && body(o.key).equals(o.bytes))).toBe(true);
      expect(read.misses).toBeUndefined();
    }
  });

  it("evicts the oldest entries first", async () => {
    const hub = records(COUNT).map((v) => ({ ...v, size: SIZE }));
    const e = estate({ hub, body });
    await e.read();
    await e.read();
    const evicted = [...e.seen.gets].sort();
    expect(evicted.length).toBeGreaterThan(0);
    expect(evicted).toEqual(hub.slice(0, evicted.length).map((v) => `${HUB}/${v.key}@${v.versionId}`));
  });

  it("counts an entry's key, so a stream of empty objects is bounded too", async () => {
    const pad = "k".repeat(1_000);
    const wave = (n: number) => ({
      mailbox: Array.from({ length: 2_000 }, (_, i) => object(`m/${n}-${i}-${pad}`, { size: 0 })),
      body: () => Buffer.alloc(0),
    });
    const e = estate(wave(0));
    for (let n = 0; n < 40; n += 1) await e.read(wave(n));
    await e.read(wave(0));
    expect(e.seen.gets).toHaveLength(2_000);
  });

  it("reads nothing again while the records fit, and reads a key whose version changed", async () => {
    const hub = records(50);
    const e = estate({ hub, mailbox: submissions(50) });
    await e.read();
    await e.read();
    expect(e.seen.gets).toEqual([]);
    const changed = hub.map((v, i) => (i === 7 ? { ...v, versionId: "other" } : v));
    await e.read({ hub: changed, mailbox: submissions(50) });
    expect(e.seen.gets).toEqual([`${HUB}/${recordKey(7)}@other`]);
  });
});
