import { ENTRYPOINTS, isTemplate, releaseFileNamesFor } from "./files.js";
import { RELEASE_NAME } from "./index.js";
import { EMPTY_SHA256, GUARD_FILES } from "./manifest-text.js";
import { isIso } from "./root.js";
import { SEMVER, STORES } from "./text.js";

// `release.json` (`ReleaseManifestV2`): the machine form for TypeScript.

export const INLINE_TEMPLATE_MAX = 51_200;
/** TemplateURL's 1 MB, as the decimal megabyte. */
export const TEMPLATE_URL_MAX = 1_000_000;

const PosInt = (v: unknown): v is number =>
  typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= Number.MAX_SAFE_INTEGER;
const re =
  (r: RegExp) =>
  (v: unknown): v is string =>
    typeof v === "string" && r.test(v);
const Hex40 = re(/^[0-9a-f]{40}$/);
const Hex64 = re(/^[0-9a-f]{64}$/);
const Sha256Ref = re(/^sha256:[0-9a-f]{64}$/);
const ReleaseFileName = /^[a-z0-9][a-z0-9.-]{0,63}$/;
const CHANNELS = ["stable", "candidate"] as const;
const DELIVERIES = ["inline", "bucket", "registry", "local"] as const;
const REGIONS = ["home", "global", "management", "witness"] as const;
const PLATFORMS = ["linux/amd64", "linux/arm64"] as const;
const BUILDER_IDS = ["ci", "ceremony-a"] as const;

/** Each catalogue hash field and the release file it must equal. */
export const CATALOGUE_FIELDS = {
  capabilities_sha256: "capabilities.json",
  capabilities_defend_sha256: "capabilities-defend.json",
  detection_sha256: "detection.json",
  params_sha256: "params.json",
  acts_sha256: "acts.json",
  license_keys_sha256: "license-keys.json",
} as const;

// EMPTY_SHA256 and GUARD_FILES live in manifest-text.ts, which imports no package, so the package-free zips that read
// release.json's guards (src/authority/trust-facts.ts) bind them the same way this schema does.
export { EMPTY_SHA256, GUARD_FILES };

type SchemaPair = {
  writes: number;
  reads_min: number;
};
type PlatformRef = {
  manifest: string;
  config: string;
};
export type ReleaseFile = {
  sha256: string;
  bytes: number;
  canon_sha256?: string | undefined;
  delivery: (typeof DELIVERIES)[number][];
  region?: (typeof REGIONS)[number] | undefined;
};

/** `release.json`, parsed: every field required unless marked, and no other field at any level. */
export interface ReleaseManifestV2 {
  v: 2;
  product: "wardensec";
  release: string;
  seq: number;
  channel: (typeof CHANNELS)[number];
  commit: string;
  created: string;
  source_date_epoch: number;
  root: number;
  from: number;
  rollback_floor: number;
  schema: Record<(typeof STORES)[number], SchemaPair>;
  min_launcher: number;
  image: {
    index: string;
    platforms: Record<(typeof PLATFORMS)[number], PlatformRef>;
    entrypoints: (typeof ENTRYPOINTS)[number][];
  };
  chart: { name: "wardensec"; version: string; oci_manifest: string; tgz_sha256: string };
  files: Record<string, ReleaseFile>;
  capabilities_sha256: string;
  capabilities_defend_sha256: string;
  detection_sha256: string;
  params_sha256: string;
  acts_sha256: string;
  license_keys_sha256: string;
  guards: { verifier: string; fence_writer: string; enclave: string };
  /** The fold rules this release declares (kernel trust.ts). Absent in releases before the field: declares none. */
  fold_rules?: string[];
  builders: [{ id: "ci"; digest_set_sha256: string }, { id: "ceremony-a"; digest_set_sha256: string }];
}

/** One reason the manifest is refused: the path of the field, and what is wrong with it. */
export interface ManifestIssue {
  readonly path: string;
  readonly message: string;
}

// The parser imports no package: the gate's zip reads release.json through release-load.ts and the hands, and a
// trust-path zip may hold nothing but relative modules and node: builtins.
class Reader {
  readonly issues: ManifestIssue[] = [];
  bad(path: string, message: string): undefined {
    this.issues.push({ path, message: `${path === "" ? "release.json" : path}: ${message}` });
    return undefined;
  }
  /** An object with exactly these keys (`?` marks an optional one); null when it is not. */
  object(v: unknown, path: string, keys: readonly string[]): Record<string, unknown> | null {
    if (typeof v !== "object" || v === null || Array.isArray(v)) return this.bad(path, "expected an object") ?? null;
    const allowed = new Set(keys.map((k) => k.replace(/\?$/, "")));
    const o = v as Record<string, unknown>;
    let ok = true;
    for (const k of Object.keys(o)) {
      if (!allowed.has(k)) {
        this.bad(path, `unrecognized key ${JSON.stringify(k)}`);
        ok = false;
      }
    }
    for (const k of keys) {
      if (k.endsWith("?")) continue;
      if (o[k] === undefined) {
        this.bad(path === "" ? k : `${path}.${k}`, "required");
        ok = false;
      }
    }
    return ok ? o : null;
  }
  take<T>(v: unknown, path: string, test: (v: unknown) => v is T, what: string): T | undefined {
    return test(v) ? v : this.bad(path, `expected ${what}`);
  }
  oneOf<T extends string>(v: unknown, path: string, of: readonly T[]): T | undefined {
    return typeof v === "string" && (of as readonly string[]).includes(v) ? (v as T) : this.bad(path, "not allowed");
  }
}

function read(raw: unknown, r: Reader): ReleaseManifestV2 | undefined {
  const top = r.object(raw, "", [
    "v",
    "product",
    "release",
    "seq",
    "channel",
    "commit",
    "created",
    "source_date_epoch",
    "root",
    "from",
    "rollback_floor",
    "schema",
    "min_launcher",
    "image",
    "chart",
    "files",
    "capabilities_sha256",
    "capabilities_defend_sha256",
    "detection_sha256",
    "params_sha256",
    "acts_sha256",
    "license_keys_sha256",
    "guards",
    "fold_rules?",
    "builders",
  ]);
  if (top === null) return undefined;
  const int = (k: string, v: unknown, path = k) => r.take(v, path, PosInt, "a positive integer");
  const hex64 = (v: unknown, path: string) => r.take(v, path, Hex64, "64 hex");
  const ref = (v: unknown, path: string) => r.take(v, path, Sha256Ref, "sha256:<64 hex>");

  const v = top.v === 2 ? (2 as const) : r.bad("v", "expected 2");
  const product = top.product === "wardensec" ? ("wardensec" as const) : r.bad("product", "expected wardensec");
  const release = r.take(top.release, "release", re(RELEASE_NAME), "a release name");
  const seq = int("seq", top.seq);
  const channel = r.oneOf(top.channel, "channel", CHANNELS);
  const commit = r.take(top.commit, "commit", Hex40, "40 hex");
  const created = r.take(top.created, "created", (x): x is string => typeof x === "string" && isIso(x), "a time");
  const source_date_epoch = int("source_date_epoch", top.source_date_epoch);
  const root = int("root", top.root);
  const from = int("from", top.from);
  const rollback_floor = int("rollback_floor", top.rollback_floor);

  const schemaObj = r.object(top.schema, "schema", STORES);
  const schema: Partial<Record<(typeof STORES)[number], SchemaPair>> = {};
  if (schemaObj !== null) {
    for (const s of STORES) {
      const pair = r.object(schemaObj[s], `schema.${s}`, ["writes", "reads_min"]);
      if (pair === null) continue;
      const writes = int("writes", pair.writes, `schema.${s}.writes`);
      const reads_min = int("reads_min", pair.reads_min, `schema.${s}.reads_min`);
      if (writes !== undefined && reads_min !== undefined) schema[s] = { writes, reads_min };
    }
  }
  const min_launcher = int("min_launcher", top.min_launcher);

  const imageObj = r.object(top.image, "image", ["index", "platforms", "entrypoints"]);
  let image: ReleaseManifestV2["image"] | undefined;
  if (imageObj !== null) {
    const index = ref(imageObj.index, "image.index");
    const pl = r.object(imageObj.platforms, "image.platforms", PLATFORMS);
    const platforms: Partial<Record<(typeof PLATFORMS)[number], PlatformRef>> = {};
    if (pl !== null) {
      for (const p of PLATFORMS) {
        const o = r.object(pl[p], `image.platforms.${p}`, ["manifest", "config"]);
        if (o === null) continue;
        const manifest = ref(o.manifest, `image.platforms.${p}.manifest`);
        const config = ref(o.config, `image.platforms.${p}.config`);
        if (manifest !== undefined && config !== undefined) platforms[p] = { manifest, config };
      }
    }
    const eps = imageObj.entrypoints;
    const entrypoints: (typeof ENTRYPOINTS)[number][] = [];
    if (!Array.isArray(eps)) r.bad("image.entrypoints", "expected an array");
    else
      for (const [i, e] of eps.entries()) {
        const one = r.oneOf(e, `image.entrypoints.${i}`, ENTRYPOINTS);
        if (one !== undefined) entrypoints.push(one);
      }
    if (index !== undefined && PLATFORMS.every((p) => platforms[p] !== undefined)) {
      image = { index, platforms: platforms as Record<(typeof PLATFORMS)[number], PlatformRef>, entrypoints };
    }
  }

  const chartObj = r.object(top.chart, "chart", ["name", "version", "oci_manifest", "tgz_sha256"]);
  let chart: ReleaseManifestV2["chart"] | undefined;
  if (chartObj !== null) {
    const name = chartObj.name === "wardensec" ? ("wardensec" as const) : r.bad("chart.name", "expected wardensec");
    const version = r.take(chartObj.version, "chart.version", re(SEMVER), "a version");
    const oci_manifest = ref(chartObj.oci_manifest, "chart.oci_manifest");
    const tgz_sha256 = hex64(chartObj.tgz_sha256, "chart.tgz_sha256");
    if (name !== undefined && version !== undefined && oci_manifest !== undefined && tgz_sha256 !== undefined) {
      chart = { name, version, oci_manifest, tgz_sha256 };
    }
  }

  let files: Record<string, ReleaseFile> | undefined;
  const f = top.files;
  if (typeof f !== "object" || f === null || Array.isArray(f)) r.bad("files", "expected an object");
  else {
    files = {};
    for (const [name, entry] of Object.entries(f as Record<string, unknown>)) {
      const at = `files.${name}`;
      if (!ReleaseFileName.test(name)) {
        r.bad(at, "not a release file name");
        continue;
      }
      const o = r.object(entry, at, ["sha256", "bytes", "canon_sha256?", "delivery", "region?"]);
      if (o === null) continue;
      const sha256 = hex64(o.sha256, `${at}.sha256`);
      const bytes = int("bytes", o.bytes, `${at}.bytes`);
      const canon = o.canon_sha256 === undefined ? undefined : hex64(o.canon_sha256, `${at}.canon_sha256`);
      const region = o.region === undefined ? undefined : r.oneOf(o.region, `${at}.region`, REGIONS);
      const delivery: (typeof DELIVERIES)[number][] = [];
      if (!Array.isArray(o.delivery) || o.delivery.length < 1) r.bad(`${at}.delivery`, "expected one or more");
      else
        for (const [i, d] of o.delivery.entries()) {
          const one = r.oneOf(d, `${at}.delivery.${i}`, DELIVERIES);
          if (one !== undefined) delivery.push(one);
        }
      if (sha256 === undefined || bytes === undefined) continue;
      if (o.canon_sha256 !== undefined && canon === undefined) continue;
      if (o.region !== undefined && region === undefined) continue;
      files[name] = {
        sha256,
        bytes,
        ...(canon === undefined ? {} : { canon_sha256: canon }),
        delivery,
        ...(region === undefined ? {} : { region }),
      };
    }
  }

  const hashes = Object.fromEntries(Object.keys(CATALOGUE_FIELDS).map((k) => [k, hex64(top[k], k)] as const)) as Record<
    keyof typeof CATALOGUE_FIELDS,
    string | undefined
  >;

  const g = r.object(top.guards, "guards", ["verifier", "fence_writer", "enclave"]);
  let guards: ReleaseManifestV2["guards"] | undefined;
  if (g !== null) {
    const verifier = hex64(g.verifier, "guards.verifier");
    const fence_writer = hex64(g.fence_writer, "guards.fence_writer");
    const enclave = hex64(g.enclave, "guards.enclave");
    if (verifier !== undefined && fence_writer !== undefined && enclave !== undefined) {
      guards = { verifier, fence_writer, enclave };
    }
  }

  // Declared fold rules: sorted, unique, well-formed names. Which names a kernel knows is the kernel's to refuse.
  let fold_rules: string[] | undefined;
  if (top.fold_rules !== undefined) {
    const names = top.fold_rules;
    const NAME = /^[a-z][a-z0-9_]{0,63}$/;
    if (
      !Array.isArray(names) ||
      names.length > 32 ||
      !names.every((n, i) => typeof n === "string" && NAME.test(n) && (i === 0 || (names[i - 1] as string) < n))
    ) {
      r.bad("fold_rules", "expected sorted rule names");
    } else fold_rules = [...names] as string[];
  }

  let builders: ReleaseManifestV2["builders"] | undefined;
  const b = top.builders;
  if (!Array.isArray(b) || b.length !== BUILDER_IDS.length) r.bad("builders", "expected the two builders");
  else {
    const read = BUILDER_IDS.map((id, i) => {
      const o = r.object(b[i], `builders.${i}`, ["id", "digest_set_sha256"]);
      if (o === null) return undefined;
      if (o.id !== id) return r.bad(`builders.${i}.id`, `expected ${id}`);
      const digest = hex64(o.digest_set_sha256, `builders.${i}.digest_set_sha256`);
      return digest === undefined ? undefined : { id, digest_set_sha256: digest };
    });
    if (read.every((x) => x !== undefined)) builders = read as ReleaseManifestV2["builders"];
  }

  if (r.issues.length > 0) return undefined;
  return {
    v: v as 2,
    product: product as "wardensec",
    release: release as string,
    seq: seq as number,
    channel: channel as ReleaseManifestV2["channel"],
    commit: commit as string,
    created: created as string,
    source_date_epoch: source_date_epoch as number,
    root: root as number,
    from: from as number,
    rollback_floor: rollback_floor as number,
    schema: schema as ReleaseManifestV2["schema"],
    min_launcher: min_launcher as number,
    image: image as ReleaseManifestV2["image"],
    chart: chart as ReleaseManifestV2["chart"],
    files: files as ReleaseManifestV2["files"],
    capabilities_sha256: hashes.capabilities_sha256 as string,
    capabilities_defend_sha256: hashes.capabilities_defend_sha256 as string,
    detection_sha256: hashes.detection_sha256 as string,
    params_sha256: hashes.params_sha256 as string,
    acts_sha256: hashes.acts_sha256 as string,
    license_keys_sha256: hashes.license_keys_sha256 as string,
    guards: guards as ReleaseManifestV2["guards"],
    ...(fold_rules === undefined ? {} : { fold_rules }),
    builders: builders as ReleaseManifestV2["builders"],
  };
}

/** The cross-field rules, over a manifest whose every field has its shape. */
function crossIssues(m: ReleaseManifestV2): string[] {
  const out: string[] = [];
  const issue = (message: string) => out.push(message);
  if (m.rollback_floor > m.seq) issue("rollback_floor > seq");
  if (m.from >= m.seq) issue("from >= seq");
  for (const s of STORES) if (m.schema[s].reads_min > m.schema[s].writes) issue(`schema.${s}: reads_min > writes`);
  const names = Object.keys(m.files).sort();
  const want = releaseFileNamesFor(m.chart.version, names);
  if (names.length !== want.length || names.some((n, i) => n !== want[i])) issue("files != RELEASE_FILES_V2");
  for (const [name, f] of Object.entries(m.files)) {
    if ((f.canon_sha256 !== undefined) !== isTemplate(name)) issue(`files.${name}: canon_sha256 on templates only`);
    if (new Set(f.delivery).size !== f.delivery.length) issue(`files.${name}: repeated delivery`);
    if (f.delivery.includes("inline") && f.bytes > INLINE_TEMPLATE_MAX) issue(`files.${name}: too large for inline`);
    if (isTemplate(name) && f.bytes > TEMPLATE_URL_MAX) issue(`files.${name}: too large for a TemplateURL`);
  }
  for (const [field, file] of Object.entries(CATALOGUE_FIELDS)) {
    if (m.files[file] !== undefined && m.files[file].sha256 !== m[field as keyof typeof CATALOGUE_FIELDS]) {
      issue(`${field} != files.${file}.sha256`);
    }
  }
  for (const [guard, file] of Object.entries(GUARD_FILES)) {
    const want = file === null ? EMPTY_SHA256 : m.files[file]?.sha256;
    if (m.guards[guard as keyof typeof GUARD_FILES] !== want) issue(`guards.${guard} != its file`);
  }
  const eps = m.image.entrypoints;
  if (eps.length !== ENTRYPOINTS.length || ENTRYPOINTS.some((e, i) => eps[i] !== e)) issue("entrypoints");
  const digests = new Set(m.builders.map((b) => b.digest_set_sha256));
  if (digests.size !== 1) issue("builders disagree");
  return out;
}

export type ManifestParse =
  | { readonly success: true; readonly data: ReleaseManifestV2 }
  | { readonly success: false; readonly error: { readonly issues: readonly ManifestIssue[] } };

/** `release.json`'s one parser: the shape, then the cross-field rules. */
export const ReleaseManifestV2 = Object.freeze({
  safeParse(raw: unknown): ManifestParse {
    const r = new Reader();
    const m = read(raw, r);
    if (m === undefined) return { success: false, error: { issues: r.issues } };
    const cross = crossIssues(m).map((message) => ({ path: "", message }));
    return cross.length > 0 ? { success: false, error: { issues: cross } } : { success: true, data: m };
  },
});

export function parseManifest(bytes: Uint8Array): { ok: true; manifest: ReleaseManifestV2 } | { ok: false } {
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return { ok: false };
  }
  const r = ReleaseManifestV2.safeParse(raw);
  return r.success ? { ok: true, manifest: r.data } : { ok: false };
}

// The release.txt facts of a manifest and the forms-agree check live in manifest-text.ts, which imports no package, so
// a bundle that may carry only relative modules (the notary) can bind a release.json to its release.txt.
export { formsAgree, manifestText } from "./manifest-text.js";
