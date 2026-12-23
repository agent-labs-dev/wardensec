import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { FileLine } from "../release/files.js";
import { bucketFor } from "./__fixtures__/bucket.js";
import {
  advisory,
  delegationBody,
  feedTrust,
  manifestBody,
  memoryObjects,
  ndjson,
  sha,
  sshSigned,
} from "./__fixtures__/feed.js";
import { BASELINE_DELEGATION, BASELINE_MANIFEST, baselineShardName, loadBaseline } from "./baseline.js";
import { DELEGATION_NAMESPACE } from "./delegation.js";
import { identityOf, SHARD_CTX } from "./format.js";
import { emptyGuard } from "./guard.js";
import { loadKnowledge } from "./store.js";

const t = feedTrust();
const NOW = new Date("2026-10-22T12:00:00Z");
const line = (pkg: string, id: string) => {
  const a = advisory({
    id,
    affects: [
      { target: { purl: `pkg:npm/${pkg}` }, ranges: [{ introduced: "0", fixed: "2.0.0" }], fixed_sources: ["osv"] },
    ],
  });
  return { identity: identityOf({ purl: `pkg:npm/${pkg}` }), advisory: a };
};

/** The baseline files a release carries, and the release.txt lines that name them. */
function release(o: { delegation?: boolean; issued?: string } = {}) {
  const files = new Map<string, Buffer>();
  const gz = gzipSync(ndjson([{ v: 1, ctx: SHARD_CTX, name: "osv-npm", serial: 2 }, line("a", "CVE-2026-0001")]));
  files.set(baselineShardName("osv-npm"), gz);
  const manifest = Buffer.from(
    JSON.stringify(
      manifestBody({
        serial: 2,
        anchor_seq: 80,
        anchor_sha256: sha("anchor 80"),
        issued: o.issued ?? "2026-10-20T00:00:00Z",
        shards: [{ name: "osv-npm", sha256: sha(gz), bytes: gz.length, records: 1 }],
      }),
    ),
  );
  files.set(BASELINE_MANIFEST, manifest);
  if (o.delegation !== false) {
    files.set(
      BASELINE_DELEGATION,
      sshSigned(delegationBody([t.feed.a.kid, t.feed.b.kid]), t.release.slice(0, 2), DELEGATION_NAMESPACE),
    );
  }
  const lines: FileLine[] = [...files].map(([name, b]) => ({ name, sha256: sha(b), bytes: b.length }));
  return { files, lines };
}

describe("the release baseline", () => {
  it("loads the manifest and delegation the release lists", async () => {
    const r = release();
    const b = await loadBaseline({ release: "v1.0.0", files: r.lines, read: memoryObjects(r.files), root: t.state });
    expect(b.ok).toBe(true);
    if (!b.ok) return;
    expect(b.baseline.manifest.anchor_seq).toBe(80);
    expect(b.baseline.delegation?.serial).toBe(1);
    expect([...b.baseline.shards.keys()]).toEqual(["osv-npm"]);
  });

  it("is absent from a release whose lines name none", async () => {
    const r = release();
    const b = await loadBaseline({ release: "v1.0.0", files: [], read: memoryObjects(r.files), root: t.state });
    expect(b).toEqual({ ok: false, absent: true });
  });

  it("refuses bytes that differ from their release line, or a manifest whose shards the release does not list", async () => {
    const r = release();
    const swapped = new Map(r.files);
    swapped.set(BASELINE_MANIFEST, Buffer.from(`${(r.files.get(BASELINE_MANIFEST) as Buffer).toString()} `));
    const a = await loadBaseline({ release: "v1", files: r.lines, read: memoryObjects(swapped), root: t.state });
    expect(a.ok ? "ok" : "check" in a ? a.check : "absent").toBe("size");
    const noShard = r.lines.filter((l) => !l.name.startsWith("advisories-baseline-"));
    const b = await loadBaseline({ release: "v1", files: noShard, read: memoryObjects(r.files), root: t.state });
    expect(b.ok ? "ok" : "check" in b ? b.check : "absent").toBe("manifest_mismatch");
    const unsigned = new Map(r.files);
    const d = sshSigned(delegationBody([t.feed.a.kid, t.feed.b.kid]), t.release.slice(0, 1), DELEGATION_NAMESPACE);
    unsigned.set(BASELINE_DELEGATION, d);
    const lines = r.lines.map((l) => (l.name === BASELINE_DELEGATION ? { ...l, sha256: sha(d), bytes: d.length } : l));
    const c = await loadBaseline({ release: "v1", files: lines, read: memoryObjects(unsigned), root: t.state });
    expect(c.ok ? "ok" : "check" in c ? c.check : "absent").toBe("delegation_signatures");
  });

  it("serves a baseline-only view and reports its age when the bucket is empty", async () => {
    const r = release();
    const b = await loadBaseline({ release: "v1.0.0", files: r.lines, read: memoryObjects(r.files), root: t.state });
    if (!b.ok) throw new Error("baseline");
    const k = await loadKnowledge({
      objects: memoryObjects(new Map()),
      baseline: b.baseline,
      baselineFiles: memoryObjects(r.files),
      root: t.state,
      inventory: ["purl:pkg:npm/a"],
      now: NOW,
      guard: emptyGuard(),
      chain: null,
      held: null,
    });
    expect(k.fallback).toEqual({ kind: "delegation", check: "empty" });
    expect(k.view.size).toBe(1);
    expect(k.watermark).toEqual({
      feed_seq: 80,
      head_sha256: sha("anchor 80"),
      delegation_serial: 1,
      issued: "2026-10-20T00:00:00Z",
      baseline_release: "v1.0.0",
      source: "baseline",
      age_ms: 60 * 3600_000,
    });
  });
});

describe("baseline or bucket: whichever is newer and verifies", () => {
  it("takes the bucket when it is newer, and the baseline when the bucket is not newer or does not verify", async () => {
    const r = release();
    const b = await loadBaseline({ release: "v1.0.0", files: r.lines, read: memoryObjects(r.files), root: t.state });
    if (!b.ok) throw new Error("baseline");
    const run = (files: Map<string, Buffer>) =>
      loadKnowledge({
        objects: memoryObjects(files),
        baseline: b.baseline,
        baselineFiles: memoryObjects(r.files),
        root: t.state,
        inventory: ["purl:pkg:npm/a"],
        now: NOW,
        guard: emptyGuard(),
        chain: null,
        held: null,
      });
    const newer = await run(bucketFor([line("a", "CVE-2026-0009")], 90));
    expect(newer.watermark?.source).toBe("feed");
    expect([...newer.view.values()].map((x) => x.advisory.id)).toEqual(["CVE-2026-0009"]);
    const older = await run(bucketFor([line("a", "CVE-2026-0009")], 70));
    expect(older.watermark?.source).toBe("baseline");
    expect(older.fallback).toEqual({ kind: "head", check: "seq_not_increasing" });
  });
});
