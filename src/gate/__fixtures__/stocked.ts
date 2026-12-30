import { createHash } from "node:crypto";
import { ROOT2_RELEASE, ROOT2_ROOT, sampleManifest } from "../../release/__fixtures__/release.js";
import { R1_ROOT as FIXTURE_R1_ROOT, FIXTURE_ROOT_1 } from "../../release/__fixtures__/root-1.js";
import { rootText } from "../../release/__fixtures__/roots.js";
import type { TestSigner } from "../../release/__fixtures__/sshsig/sign.js";
import { RULEPACK_FILE } from "../../release/files.js";
import { INDEX_NAMESPACE } from "../../release/index.js";
import { CATALOGUE_FIELDS, manifestText } from "../../release/manifest.js";
import { ROOT_NAMESPACE } from "../../release/root.js";
import { releaseText } from "../../release/text.js";
import { RELEASE_NAMESPACE } from "../../release/verify.js";
import { type ReleaseStore, stockKey } from "../release-load.js";

// A stocked release bucket for the gate's suites: releases signed by the test root-2 release keys, index files, and the
// stock manifest setup writes, every object by content address.

export const hex = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
export const enc = (s: string) => new TextEncoder().encode(s);
/** Root 1 the suites stock and verify under: the fixture test root, never the root this build ships. */
export const BUILT_IN = FIXTURE_ROOT_1;
export const R1_ROOT = FIXTURE_R1_ROOT;
export const ROOT2 = rootText({ serial: 2, root: ROOT2_ROOT, release: ROOT2_RELEASE });
export const [A, B] = ROOT2_RELEASE;
export const T0 = Date.parse("2027-04-04T00:00:00Z");
export const DAY = 86_400_000;
export const iso = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");

/** An in-memory release bucket with write-once puts. */
export class Bucket implements ReleaseStore {
  readonly objects = new Map<string, Uint8Array>();
  readonly puts: string[] = [];
  /** Keys whose next put throws once, as S3 can. */
  readonly failOnce = new Set<string>();
  get(key: string) {
    return Promise.resolve(this.objects.get(key) ?? null);
  }
  putIfAbsent(key: string, bytes: Uint8Array) {
    if (this.failOnce.delete(key)) return Promise.reject(new Error("InternalError"));
    if (this.objects.has(key)) return Promise.resolve("exists" as const);
    this.objects.set(key, bytes);
    this.puts.push(key);
    return Promise.resolve("put" as const);
  }
  list(prefix: string) {
    return Promise.resolve([...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort());
  }
  content(data: Uint8Array | string): string {
    const bytes = new Uint8Array(Buffer.from(data));
    const h = hex(bytes);
    this.objects.set(`sha256/${h}`, bytes);
    return h;
  }
}

export function release(
  o: {
    seq?: number;
    minLauncher?: number;
    channel?: "stable" | "candidate";
    name?: string;
    pack?: Uint8Array;
    edit?: (files: ReturnType<typeof sampleManifest>["files"]) => void;
    earlierFiles?: NonNullable<Parameters<typeof sampleManifest>[0]>["earlierFiles"];
    foldRules?: string[];
  } = {},
) {
  const m = sampleManifest({
    seq: o.seq ?? 15,
    ...(o.minLauncher === undefined ? {} : { minLauncher: o.minLauncher }),
    ...(o.earlierFiles === undefined ? {} : { earlierFiles: o.earlierFiles }),
    ...(o.foldRules === undefined ? {} : { foldRules: o.foldRules }),
  });
  o.edit?.(m.files);
  // a catalogue file edited is still the one release.json names.
  for (const [field, file] of Object.entries(CATALOGUE_FIELDS)) {
    const f = m.files[file];
    if (f !== undefined) m[field as keyof typeof CATALOGUE_FIELDS] = f.sha256;
  }
  if (o.channel !== undefined) m.channel = o.channel;
  if (o.name !== undefined) m.release = o.name;
  // a release that carries a vendor rule pack lists `rulepack.json` with the pack's real hash and size.
  if (o.pack !== undefined)
    m.files[RULEPACK_FILE] = { sha256: hex(o.pack), bytes: o.pack.length, delivery: ["bucket"] };
  const json = Buffer.from(JSON.stringify(m));
  const text = Buffer.from(releaseText(manifestText(m)), "latin1");
  return { m, json, text, sha: hex(text), ...(o.pack === undefined ? {} : { pack: o.pack }) };
}

export type Rel = ReturnType<typeof release>;

export function indexText(o: {
  serial: number;
  prev?: string;
  issued?: number;
  releases: Rel[];
  revokes?: string[];
  withdraws?: number[];
  minimum?: number;
  /** `rulepack <serial> <sha256> <issued>` lines, and the serials taken back while pending. */
  rulepacks?: string[];
  packWithdraws?: number[];
}): Buffer {
  const issued = o.issued ?? T0 + (o.serial - 1) * DAY;
  return Buffer.from(
    [
      "wardensec-index 1",
      `serial ${o.serial}`,
      `prev ${o.prev ?? "genesis"}`,
      "root 2",
      `issued ${iso(issued)}`,
      `expires ${iso(issued + 30 * DAY)}`,
      ...o.releases.map((r) => `release ${r.m.release} ${r.m.seq} ${r.sha} ${r.m.created} ${r.m.channel}`),
      ...(o.revokes ?? []).map((n) => `revoke ${n} cve`),
      ...(o.withdraws ?? []).map((seq) => `withdraw ${seq}`),
      ...(o.rulepacks ?? []),
      ...(o.packWithdraws ?? []).map((n) => `rulepack-withdraw ${n}`),
      `minimum ${o.minimum ?? 1}`,
      `installer ${"e".repeat(64)}`,
      "end",
      "",
    ].join("\n"),
  );
}

/** Stocks one release as setup does: every object by content address, and the stock manifest. */
export function stock(
  bucket: Bucket,
  r: Rel,
  indexes: Buffer[],
  o: { releaseSigners?: TestSigner[]; counter?: number; omit?: "json" } = {},
): string[] {
  const lines: string[] = [];
  bucket.content(r.text);
  if (r.pack !== undefined) bucket.content(r.pack);
  if (o.omit !== "json") lines.push(`json sha256:${bucket.content(r.json)}`);
  for (const k of o.releaseSigners ?? [A, B]) {
    lines.push(`sig release.txt ${k.kid} sha256:${bucket.content(k.sign(r.text, RELEASE_NAMESPACE, { counter: 7 }))}`);
  }
  lines.push(`root 2 sha256:${bucket.content(ROOT2)}`);
  for (const k of [R1_ROOT[0], R1_ROOT[1], ROOT2_ROOT[0], ROOT2_ROOT[1]] as TestSigner[]) {
    lines.push(`sig root ${k.kid} sha256:${bucket.content(k.sign(ROOT2, ROOT_NAMESPACE))}`);
  }
  const chain: string[] = [];
  for (const [n, bytes] of indexes.entries()) {
    const h = bucket.content(bytes);
    chain.push(h);
    lines.push(`index ${/^serial (\d+)$/m.exec(Buffer.from(bytes).toString("latin1"))?.[1]} sha256:${h}`);
    for (const k of [A, B] as TestSigner[]) {
      const counter = (o.counter ?? 1) + n;
      lines.push(`sig index.txt ${k.kid} sha256:${bucket.content(k.sign(bytes, INDEX_NAMESPACE, { counter }))}`);
    }
  }
  bucket.objects.set(stockKey(r.sha), enc(`${[...lines].sort().join("\n")}\n`));
  return chain;
}
