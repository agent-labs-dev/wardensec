import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { FIXTURE_ROOT_1, R1_ROOT } from "../../release/__fixtures__/root-1.js";
import type { FeedTestKey } from "../../release/__fixtures__/roots.js";
import { curator, feedKey, type RootSpec, rootText } from "../../release/__fixtures__/roots.js";
import { signer, type TestSigner } from "../../release/__fixtures__/sshsig/sign.js";
import { canonicalJson, type Json } from "../../release/canon.js";
import { RELEASE_APPLICATION, ROOT_APPLICATION, ROOT_NAMESPACE, verifyRootChain } from "../../release/root.js";
import { type Advisory, curatedMessage, DELEGATION_CTX, HEAD_CTX, type Head, MANIFEST_CTX } from "../format.js";
import { CURATED_NAMESPACE, feedSignedData } from "../verify.js";

// Advisory feed files for the suites: records at their field grammars, heads, manifests and delegations in their
// envelopes, signed by fixture keys. Never a real feed key or a real advisory.

export const sha = (b: string | Uint8Array) => createHash("sha256").update(b).digest("hex");
export const Z64 = "0".repeat(64);

export function advisory(o: Partial<Advisory> = {}): Advisory {
  return {
    id: "CVE-2026-12345",
    aliases: [],
    kind: "vuln",
    published: "2026-10-01T00:00:00Z",
    modified: "2026-10-02T00:00:00Z",
    first_in_feed: "2026-10-01T00:15:00Z",
    title: "Heap overflow in a test library",
    affects: [
      {
        target: { purl: "pkg:npm/left-pad" },
        ranges: [{ introduced: "0", fixed: "1.3.1" }],
        fixed_sources: ["osv"],
      },
    ],
    impact: "partial",
    cwe: [122],
    exploitation: { refs: [] },
    source: "osv",
    licence: "cc-by-4.0",
    ...o,
  };
}

/** A record signed by a curator signer (the curator's `ckid` names it). */
export function curated(a: Advisory, by: { ckid: string; sign(m: Uint8Array, ns: string): string }): Advisory {
  const bare = { ...a };
  delete bare.curated;
  return { ...bare, curated: { kid: by.ckid, sig: by.sign(curatedMessage(bare), CURATED_NAMESPACE) } };
}

export function head(o: Partial<Head> = {}): Head {
  const issued = o.issued ?? "2026-10-22T12:00:00Z";
  const expires = new Date(Date.parse(issued) + 6 * 3600_000).toISOString().replace(".000Z", "Z");
  return {
    v: 1,
    ctx: HEAD_CTX,
    seq: 100,
    prev_sha256: Z64,
    issued,
    expires,
    snapshot: { serial: 3, manifest_sha256: sha("manifest") },
    catchup: { sha256: sha("catchup"), bytes: 1000, through_seq: 99 },
    deltas: [{ seq: 100, sha256: sha("delta 100"), bytes: 200 }],
    epss: { date: "2026-10-22", sha256: sha("epss"), bytes: 300 },
    delegation_serial: 1,
    ...o,
  };
}

export function manifestBody(o: Record<string, Json> = {}): Record<string, Json> {
  return {
    v: 1,
    ctx: MANIFEST_CTX,
    serial: 3,
    issued: "2026-10-20T00:00:00Z",
    anchor_seq: 90,
    anchor_sha256: sha("anchor"),
    shards: [{ name: "osv-npm", sha256: sha("shard"), bytes: 1000, records: 10 }],
    ...o,
  };
}

export function delegationBody(active: string[], o: Record<string, Json> = {}): Record<string, Json> {
  return {
    v: 1,
    ctx: DELEGATION_CTX,
    serial: 1,
    issued: "2026-10-20T00:00:00Z",
    not_after: "2026-11-19T00:00:00Z",
    active,
    ...o,
  };
}

/** A feed-signed envelope: each key signs the canonical body. */
export function feedSigned(body: unknown, keys: readonly FeedTestKey[]): Buffer {
  const canonical = Buffer.from(canonicalJson(body as Json));
  const sigs = keys.map((k) => ({ kid: k.kid, sig: k.sign(feedSignedData(canonical)).toString("base64") }));
  return Buffer.from(JSON.stringify({ body, sigs }));
}

/** A release-signed envelope (the delegation): SSH signers sign the canonical body under `namespace`. */
export function sshSigned(
  body: unknown,
  keys: readonly { sign(m: Uint8Array, ns: string, o?: { counter?: number }): string }[],
  namespace: string,
): Buffer {
  const canonical = Buffer.from(canonicalJson(body as Json));
  return Buffer.from(
    JSON.stringify({ body, sigs: keys.map((k, i) => k.sign(canonical, namespace, { counter: i + 1 })) }),
  );
}

export const ndjson = (lines: unknown[]) => Buffer.from(`${lines.map((l) => JSON.stringify(l)).join("\n")}\n`);

/** A verified root chain for the suites: the fixture root 1, then a test root 2 carrying three feed keys (a and c share
 * a custody), a fourth unlisted one, a curator and three release keys at threshold 2. */
export function feedTrust(extra: Partial<RootSpec> = {}) {
  const r1 = R1_ROOT;
  const root = [0, 1, 2].map((i) => signer(`feed root ${i}`, undefined, ROOT_APPLICATION));
  const release = [0, 1, 2].map((i) => signer(`feed rel ${i}`, undefined, RELEASE_APPLICATION));
  const feed = { a: feedKey("ta"), b: feedKey("tb", "p256"), c: feedKey("tc"), stranger: feedKey("tx") };
  const cur = curator("t");
  const text = rootText({
    serial: 2,
    root,
    release,
    feed: [feed.a, feed.b, feed.c],
    curators: [cur],
    custody: { [feed.a.kid]: "builder", [feed.b.kid]: "checker", [feed.c.kid]: "builder" },
    ...extra,
  });
  const sigs = [r1[0], r1[1], root[0], root[1]].map((k, i) =>
    (k as TestSigner).sign(text, ROOT_NAMESPACE, { counter: i + 1 }),
  );
  const chain = verifyRootChain(FIXTURE_ROOT_1, [{ bytes: text, sigs }], { allowTestRoots: true });
  if (!chain.ok) throw new Error(chain.code);
  // The root file and its signatures too, so a test can stock them the way A03 does.
  return { state: chain.state, release, feed, curator: cur, rootFile: { serial: 2, bytes: text, sigs } };
}

/** An in-memory bucket (or release file set) holding exact bytes, streamed in small chunks like an S3 body. */
export function memoryObjects(files: Map<string, Buffer>, chunk = 64 * 1024) {
  const reads: string[] = [];
  return {
    reads,
    bytes(name: string, maxBytes: number): Promise<Uint8Array | null> {
      reads.push(name);
      const b = files.get(name);
      return Promise.resolve(b === undefined ? null : b.length > maxBytes ? Buffer.alloc(maxBytes + 1) : b);
    },
    stream(name: string): Promise<AsyncIterable<Uint8Array> | null> {
      reads.push(name);
      const b = files.get(name);
      if (b === undefined) return Promise.resolve(null);
      return Promise.resolve(Readable.from(chunked(b, chunk)));
    },
  };
}

/** The NDJSON lines of a shard, sorted as the builder sorts them. */
export function sortLines<T extends { identity: string; advisory: { id: string } }>(lines: T[]): T[] {
  const key = (l: T) => Buffer.from(`${l.identity}\n${l.advisory.id}`);
  return [...lines].sort((a, b) => Buffer.compare(key(a), key(b)));
}

function* chunked(b: Buffer, size: number): Generator<Buffer> {
  for (let i = 0; i < b.length; i += size) yield b.subarray(i, i + size);
}
