import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { BUILDKIT_IMAGE, EMULATOR_IMAGE } from "./images.js";
import { BASE_IMAGE_ARGS, baseImages, TOOLCHAIN_PACKAGES, toolchainPackages } from "./provenance.js";

// The dependency delta. The previous lockfiles are bound to the previous release by its provenance: each one's SHA-256
// must equal the hash that provenance states, so a lockfile read from the wrong commit is refused rather than diffed.

export const RELEASE_AGE_FLOOR_DAYS = 7;
export const REGISTRY = "https://registry.npmjs.org/";
export const LOCKFILES = ["package-lock.json", "setup/package-lock.json"] as const;

export class DepDeltaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DepDeltaError";
  }
}

export type Problem = "young" | "no-time" | "no-integrity" | "not-registry";
export type PackageChange = {
  kind: "added" | "removed";
  lockfile: string;
  name: string;
  version: string;
  integrity: string | null;
  /** ISO publication time, for added packages whose time the registry states. */
  published: string | null;
  problem?: Problem;
};
export type ToolChange = { item: string; from: string | null; to: string | null };

type Lockfile = { path: string; bytes: Buffer };

export interface DepDeltaInput {
  /** The previous release's provenance and its lockfiles; null for the first release. */
  prev: { provenance: Buffer; lockfiles: Lockfile[] } | null;
  next: { lockfiles: Lockfile[]; dockerfile: string };
  /** The tag's time, Unix seconds. */
  tagTime: number;
  /** The registry's publication time of `name@version` (ISO), or null when it states none. */
  published: (name: string, version: string) => string | null;
}

export interface DepDelta {
  ok: boolean;
  packages: PackageChange[];
  toolchain: ToolChange[];
  failed: PackageChange[];
  text: string;
}

// npm names (scoped or not) and versions as printed: nothing that could break a line or a field.
const NAME = /^(@[a-z0-9][a-z0-9._~-]{0,213}\/)?[A-Za-z0-9][A-Za-z0-9._~-]{0,213}$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/;
const INTEGRITY = /^sha512-[A-Za-z0-9+/]{86}==$/;
const PRINTABLE = /^[!-~]{1,512}$/;
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

type Entry = { name: string; version: string; integrity: string | null; resolved: string | null };

/** Every installed package of a v3 lockfile, `name@version` once each, with its integrity and source. */
function lockfilePackages(l: Lockfile): { name: string; version: string; integrity?: string; resolved?: string }[] {
  let doc: { lockfileVersion?: unknown; packages?: Record<string, Record<string, unknown>> };
  try {
    doc = JSON.parse(l.bytes.toString("utf8"));
  } catch {
    throw new DepDeltaError(`${l.path}: not JSON`);
  }
  if (doc.lockfileVersion !== 3 || doc.packages === undefined) throw new DepDeltaError(`${l.path}: not a v3 lockfile`);
  const out = new Map<string, { name: string; version: string; integrity?: string; resolved?: string }>();
  for (const [key, p] of Object.entries(doc.packages)) {
    if (key === "" || p.link === true) continue;
    const at = key.lastIndexOf("node_modules/");
    if (at === -1) throw new DepDeltaError(`${l.path}: ${key}: not under node_modules`);
    const name = typeof p.name === "string" ? p.name : key.slice(at + "node_modules/".length);
    if (typeof p.version !== "string") throw new DepDeltaError(`${l.path}: ${key}: no version`);
    const entry: { name: string; version: string; integrity?: string; resolved?: string } = {
      name,
      version: p.version,
    };
    if (typeof p.integrity === "string") entry.integrity = p.integrity;
    if (typeof p.resolved === "string") entry.resolved = p.resolved;
    out.set(`${name}@${p.version}`, entry);
  }
  return [...out.values()];
}

function entries(l: Lockfile): Map<string, Entry> {
  const out = new Map<string, Entry>();
  for (const p of lockfilePackages(l)) {
    if (!NAME.test(p.name) || !VERSION.test(p.version)) {
      throw new DepDeltaError(`${l.path}: a package name or version is not printable on one line`);
    }
    const integrity = p.integrity === undefined || p.integrity === "" ? null : p.integrity;
    if (integrity !== null && !PRINTABLE.test(integrity)) throw new DepDeltaError(`${l.path}: integrity`);
    out.set(`${p.name}@${p.version}`, {
      name: p.name,
      version: p.version,
      integrity,
      resolved: p.resolved ?? null,
    });
  }
  return out;
}

function byPath(lockfiles: Lockfile[], who: string): Map<string, Lockfile> {
  const m = new Map(lockfiles.map((l) => [l.path, l]));
  for (const path of LOCKFILES) if (!m.has(path)) throw new DepDeltaError(`${who}: ${path} is required`);
  if (m.size !== LOCKFILES.length) throw new DepDeltaError(`${who}: only ${LOCKFILES.join(" and ")}`);
  return m;
}

type Toolchain = Record<string, string>;

/** The toolchain a build pins, flattened to one printable string per item, in a fixed order. */
function toolchainOf(dockerfile: string, rootLock: Buffer): Toolchain {
  const images = baseImages(dockerfile);
  const pkgs = toolchainPackages(rootLock);
  const out: Toolchain = {};
  for (const a of BASE_IMAGE_ARGS) out[a] = images[a];
  out.buildkit = BUILDKIT_IMAGE;
  out.emulator = EMULATOR_IMAGE;
  out.frontend = "built-in";
  for (const n of TOOLCHAIN_PACKAGES) out[n] = `${pkgs[n]?.version} ${pkgs[n]?.integrity}`;
  return out;
}

/** The previous release's toolchain as its provenance states it, and the lockfile hashes it names. */
function fromProvenance(bytes: Buffer): { toolchain: Toolchain; lockfiles: Record<string, string> } {
  let doc: { predicate?: Record<string, unknown> };
  try {
    doc = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new DepDeltaError("previous provenance: not JSON");
  }
  const p = doc.predicate ?? {};
  const base = (p.base_images ?? {}) as Record<string, unknown>;
  const tool = (p.toolchain ?? {}) as Record<string, unknown>;
  const locks = (p.lockfiles ?? {}) as Record<string, unknown>;
  const str = (v: unknown, what: string): string => {
    if (typeof v !== "string" || !PRINTABLE.test(v)) throw new DepDeltaError(`previous provenance: ${what}`);
    return v;
  };
  const out: Toolchain = {};
  for (const a of BASE_IMAGE_ARGS) out[a] = str(base[a], a);
  for (const k of ["buildkit", "emulator", "frontend"]) out[k] = str(tool[k], k);
  for (const n of TOOLCHAIN_PACKAGES) {
    const t = (tool[n] ?? {}) as Record<string, unknown>;
    out[n] = `${str(t.version, `${n} version`)} ${str(t.integrity, `${n} integrity`)}`;
  }
  const lockfiles: Record<string, string> = {};
  for (const path of LOCKFILES) {
    const h = str(locks[path], `lockfile ${path}`);
    if (!/^[0-9a-f]{64}$/.test(h)) throw new DepDeltaError(`previous provenance: lockfile ${path}`);
    lockfiles[path] = h;
  }
  return { toolchain: out, lockfiles };
}

const iso = (unix: number) => new Date(unix * 1000).toISOString().replace(".000Z", "Z");

export function depDelta(i: DepDeltaInput): DepDelta {
  if (!Number.isSafeInteger(i.tagTime) || i.tagTime < 1) throw new DepDeltaError("tag time");
  const next = byPath(i.next.lockfiles, "this release");
  const nextTools = toolchainOf(i.next.dockerfile, (next.get("package-lock.json") as Lockfile).bytes);

  let prevTools: Toolchain = {};
  let prev = new Map<string, Lockfile>();
  if (i.prev !== null) {
    const stated = fromProvenance(i.prev.provenance);
    prev = byPath(i.prev.lockfiles, "previous release");
    for (const path of LOCKFILES) {
      if (sha256((prev.get(path) as Lockfile).bytes) !== stated.lockfiles[path]) {
        throw new DepDeltaError(`${path}: not the lockfile the previous provenance names`);
      }
    }
    prevTools = stated.toolchain;
  }

  const toolchain: ToolChange[] = [];
  for (const item of Object.keys(nextTools)) {
    const from = prevTools[item] ?? null;
    const to = nextTools[item] ?? null;
    if (from !== to) toolchain.push({ item, from, to });
  }

  const floor = i.tagTime - RELEASE_AGE_FLOOR_DAYS * 86_400;
  const packages: PackageChange[] = [];
  for (const path of LOCKFILES) {
    const before = prev.has(path) ? entries(prev.get(path) as Lockfile) : new Map<string, Entry>();
    const after = entries(next.get(path) as Lockfile);
    for (const [key, e] of after) {
      const old = before.get(key);
      if (old !== undefined) {
        if (old.integrity !== e.integrity) throw new DepDeltaError(`${path}: ${key}: integrity changed`);
        continue;
      }
      const c: PackageChange = {
        kind: "added",
        lockfile: path,
        name: e.name,
        version: e.version,
        integrity: e.integrity,
        published: null,
      };
      const at = i.published(e.name, e.version);
      if (at !== null && ISO_MS.test(at)) c.published = at;
      if (e.integrity === null || !INTEGRITY.test(e.integrity)) c.problem = "no-integrity";
      else if (e.resolved === null || !e.resolved.startsWith(REGISTRY)) c.problem = "not-registry";
      else if (c.published === null) c.problem = "no-time";
      else if (Date.parse(c.published) / 1000 > floor) c.problem = "young";
      packages.push(c);
    }
    for (const [key, e] of before) {
      if (after.has(key)) continue;
      packages.push({
        kind: "removed",
        lockfile: path,
        name: e.name,
        version: e.version,
        integrity: e.integrity,
        published: null,
      });
    }
  }
  const order = (p: PackageChange) => [LOCKFILES.indexOf(p.lockfile as (typeof LOCKFILES)[number]), p.name, p.kind];
  packages.sort((a, b) => {
    const [x, y] = [order(a), order(b)];
    for (let k = 0; k < x.length; k++) {
      if (x[k] !== y[k]) return (x[k] as number | string) < (y[k] as number | string) ? -1 : 1;
    }
    return a.version < b.version ? -1 : a.version > b.version ? 1 : 0;
  });
  const failed = packages.filter((p) => p.problem !== undefined);

  const MARK: Record<Problem, string> = {
    young: "YOUNG",
    "no-time": "NO-PUBLICATION-TIME",
    "no-integrity": "NO-INTEGRITY",
    "not-registry": "NOT-FROM-REGISTRY",
  };
  const lines = [`dependency-delta packages ${packages.length} toolchain ${toolchain.length}`];
  for (const t of toolchain) lines.push(`toolchain ${t.item} ${t.from ?? "-"} -> ${t.to ?? "-"}`);
  for (const p of packages) {
    const head = `${p.kind} ${p.lockfile} ${p.name}@${p.version} ${p.integrity ?? "-"}`;
    if (p.kind === "removed") lines.push(head);
    else lines.push(`${head} published ${p.published ?? "unknown"}${p.problem ? ` ${MARK[p.problem]}` : ""}`);
  }
  lines.push(
    `floor ${RELEASE_AGE_FLOOR_DAYS} days before ${iso(i.tagTime)} ${failed.length === 0 ? "ok" : `FAILED ${failed.length}`}`,
  );
  lines.push("end");
  return { ok: failed.length === 0, packages, toolchain, failed, text: `${lines.join("\n")}\n` };
}

// ---- registry times (recorded in tests; fetched from the pinned registry on the ceremony machine) ----------------

/** A version's publication time from a registry packument, or null; never `created` or `modified`. */
export function packumentTime(doc: unknown, version: string): string | null {
  if (version === "created" || version === "modified" || !VERSION.test(version)) return null;
  if (typeof doc !== "object" || doc === null) return null;
  const time = (doc as { time?: unknown }).time;
  if (typeof time !== "object" || time === null) return null;
  const t = (time as Record<string, unknown>)[version];
  return typeof t === "string" && ISO_MS.test(t) && !Number.isNaN(Date.parse(t)) ? t : null;
}

export function registryUrl(name: string): string {
  if (!NAME.test(name)) throw new DepDeltaError("package name");
  return `${REGISTRY}${name.replace("/", "%2f")}`;
}

/** The publication times of `pkgs`, one registry document per package name, as `{ "name@version": iso }`. */
export async function registryTimes(
  pkgs: readonly { name: string; version: string }[],
  get: (url: string) => Promise<unknown>,
): Promise<Record<string, string>> {
  const docs = new Map<string, unknown>();
  const out: Record<string, string> = {};
  for (const p of pkgs) {
    if (!docs.has(p.name)) docs.set(p.name, await get(registryUrl(p.name)));
    const t = packumentTime(docs.get(p.name), p.version);
    if (t !== null) out[`${p.name}@${p.version}`] = t;
  }
  return out;
}

// ---- command line ------------------------------------------------------------------------------------------------
//
// dep-delta.ts --tag-time <unix> --prev-provenance <file>|none [--prev-lockfiles <dir>] [--times <json>] [--write-times
// <json>] [--repo <dir>] Without --times, the times of the added packages are read from the pinned registry (the
// ceremony's online step); --write-times records them so the offline step can print the same delta.

function opt(argv: string[], name: string): string | undefined {
  const k = argv.indexOf(name);
  return k === -1 ? undefined : argv[k + 1];
}

export async function main(argv: string[], write: (s: string) => void): Promise<number> {
  try {
    const repo = resolve(opt(argv, "--repo") ?? fileURLToPath(new URL("../..", import.meta.url)));
    const tag = opt(argv, "--tag-time") ?? "";
    if (!/^[0-9]{1,12}$/.test(tag)) throw new DepDeltaError("--tag-time <unix seconds> is required");
    const prevProv = opt(argv, "--prev-provenance");
    if (prevProv === undefined) throw new DepDeltaError("--prev-provenance <file>|none is required");
    const read = (dir: string) => LOCKFILES.map((path) => ({ path, bytes: readFileSync(join(dir, path)) }));
    let prev: DepDeltaInput["prev"] = null;
    if (prevProv !== "none") {
      const dir = opt(argv, "--prev-lockfiles");
      if (dir === undefined) throw new DepDeltaError("--prev-lockfiles <dir> is required with a previous release");
      prev = { provenance: readFileSync(prevProv), lockfiles: read(dir) };
    }
    const next = { lockfiles: read(repo), dockerfile: readFileSync(join(repo, "Dockerfile"), "utf8") };
    const timesFile = opt(argv, "--times");
    let times: Record<string, string>;
    if (timesFile !== undefined) {
      times = JSON.parse(readFileSync(timesFile, "utf8")) as Record<string, string>;
    } else {
      // A dry pass lists what was added; only those packages' times are asked for.
      const added = depDelta({ prev, next, tagTime: Number(tag), published: () => null }).packages.filter(
        (p) => p.kind === "added",
      );
      times = await registryTimes(added, async (url) => {
        const r = await fetch(url, { headers: { accept: "application/json" }, redirect: "error" });
        return r.ok ? r.json() : null;
      });
    }
    const out = opt(argv, "--write-times");
    if (out !== undefined) writeFileSync(out, `${JSON.stringify(times, Object.keys(times).sort(), 1)}\n`);
    const d = depDelta({
      prev,
      next,
      tagTime: Number(tag),
      published: (name, version) => {
        const t = times[`${name}@${version}`];
        return typeof t === "string" ? t : null;
      },
    });
    write(d.text);
    return d.ok ? 0 : 1;
  } catch (e) {
    write(`dep-delta: ${e instanceof Error ? e.message : "failed"}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main(process.argv.slice(2), (s) => process.stdout.write(s)).then((code) => {
    process.exitCode = code;
  });
}
