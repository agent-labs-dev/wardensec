import { gzipSync } from "node:zlib";
import { canonicalJson, type Json } from "../../release/canon.js";
import { DELEGATION_NAMESPACE } from "../delegation.js";
import { CATCHUP_CTX, DELTA_CTX, identityOf, type RecordLine, SHARD_CTX } from "../format.js";
import { OBJECTS } from "../store.js";
import {
  advisory,
  delegationBody,
  feedSigned,
  feedTrust,
  head,
  manifestBody,
  ndjson,
  sha,
  sortLines,
  sshSigned,
} from "./feed.js";

// A bucket as the fetch function would have written it (layout, store.ts OBJECTS), for the store suites.

const t = feedTrust();
const keys = [t.feed.a, t.feed.b];

export const rec = (pkg: string, id: string, o: Record<string, unknown> = {}): RecordLine => {
  const a = advisory({
    id,
    affects: [
      { target: { purl: `pkg:npm/${pkg}` }, ranges: [{ introduced: "0", fixed: "2.0.0" }], fixed_sources: ["osv"] },
    ],
    ...o,
  });
  return { identity: identityOf({ purl: `pkg:npm/${pkg}` }), advisory: a };
};

/** A bucket the fetch function would have written: a delegation, a snapshot, a head, deltas and a catch-up. */
export function bucket(o: {
  shards: Record<string, RecordLine[]>;
  anchor?: number;
  seq?: number;
  deltas?: Record<number, RecordLine[]>;
  catchup?: { through: number; lines: RecordLine[] };
  serial?: number;
  files?: Map<string, Buffer>;
  // When the head is issued (default 2026-10-22T12:00:00Z); the delegation and the manifest are dated before it.
  issued?: string;
  // The delegation's serial (default 1): a feed read weeks later has signed a newer one.
  delegation?: number;
}) {
  const files = o.files ?? new Map<string, Buffer>();
  const serial = o.serial ?? 3;
  const anchor = o.anchor ?? 90;
  const seq = o.seq ?? anchor;
  const iso = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");
  const at = o.issued === undefined ? null : Date.parse(o.issued);
  const dated = (days: number): Record<string, Json> => (at === null ? {} : { issued: iso(at - days * 86_400_000) });
  files.set(
    OBJECTS.delegation,
    sshSigned(
      delegationBody([t.feed.a.kid, t.feed.b.kid], {
        ...(at === null ? {} : { ...dated(2), not_after: iso(at + 28 * 86_400_000) }),
        serial: o.delegation ?? 1,
      }),
      t.release.slice(0, 2),
      DELEGATION_NAMESPACE,
    ),
  );
  const shards: Json[] = [];
  for (const name of Object.keys(o.shards).sort()) {
    const body = ndjson([{ v: 1, ctx: SHARD_CTX, name, serial }, ...sortLines(o.shards[name] ?? [])]);
    const gz = gzipSync(body);
    files.set(OBJECTS.shard(serial, name), gz);
    shards.push({ name, sha256: sha(gz), bytes: gz.length, records: (o.shards[name] ?? []).length });
  }
  const manifest = feedSigned(
    manifestBody({ serial, anchor_seq: anchor, anchor_sha256: sha(`anchor ${anchor}`), shards, ...dated(1) }),
    keys,
  );
  files.set(OBJECTS.manifest(serial), manifest);
  const parsed = JSON.parse(manifest.toString()) as { body: Json };
  const manifestSha = sha(canonical(parsed.body));
  const deltaLines: Json[] = [];
  for (const [s, lines] of Object.entries(o.deltas ?? {})) {
    const b = ndjson([{ v: 1, ctx: DELTA_CTX, seq: Number(s) }, ...sortLines(lines)]);
    files.set(OBJECTS.delta(Number(s)), b);
    deltaLines.push({ seq: Number(s), sha256: sha(b), bytes: b.length });
  }
  const c = o.catchup ?? { through: anchor, lines: [] };
  const cb = ndjson([
    { v: 1, ctx: CATCHUP_CTX, snapshot_serial: serial, through_seq: c.through },
    ...sortLines(c.lines),
  ]);
  files.set(OBJECTS.catchup, cb);
  const h = head({
    ...(o.issued === undefined ? {} : { issued: o.issued }),
    seq,
    snapshot: { serial, manifest_sha256: manifestSha },
    catchup: { sha256: sha(cb), bytes: cb.length, through_seq: c.through },
    deltas: deltaLines as never,
  });
  files.set(OBJECTS.head, feedSigned(h, keys));
  return files;
}

const canonical = (b: Json) => canonicalJson(b);

/** A bucket holding one osv-npm shard anchored (and headed) at `anchor`. */
export const bucketFor = (lines: RecordLine[], anchor: number) => bucket({ shards: { "osv-npm": lines }, anchor });
