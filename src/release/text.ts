import { byteOrder, type CanonLine, type FileLine, isTemplate, releaseFileNamesFor } from "./files.js";
import { RELEASE_NAME } from "./index.js";
import { type Fail, isIso, posInt, recordLines, sha256Hex } from "./root.js";

// `release.txt`, the one signed object per release.

export type ReleaseTextCode =
  | "RECORD_FORMAT"
  | "RELEASE_TEXT_GRAMMAR"
  | "RELEASE_TEXT_RULE"
  | "RELEASE_FILES_MISMATCH"
  | "RELEASE_CANON_MISMATCH";

export const STORES = ["authority", "config", "ledger", "state"] as const;
export const PLATFORMS = ["linux/amd64", "linux/arm64"] as const;
export const MAX_FILE_BYTES = 1024 * 1024 * 1024;

export type SchemaPair = { writes: number; reads_min: number };
export type PlatformRef = { manifest: string; config: string };

export type ReleaseText = {
  release: string;
  seq: number;
  channel: "stable" | "candidate";
  commit: string;
  created: string;
  source_date_epoch: number;
  root: number;
  from: number;
  rollback_floor: number;
  schema: Record<(typeof STORES)[number], SchemaPair>;
  min_launcher: number;
  /** The fold rules this release declares, sorted (kernel trust.ts). Absent in releases before the line: none. */
  fold_rules?: string[];
  /** Digests carry their `sha256:` prefix, as OCI writes them. */
  image: { index: string; platforms: Record<(typeof PLATFORMS)[number], PlatformRef> };
  chart: { name: "wardensec"; version: string; oci_manifest: string; tgz_sha256: string };
  /** Sorted by name; `sha256` is bare hex. */
  files: FileLine[];
  /** Sorted by name; one per template file. */
  canon: CanonLine[];
};

const LINE = /^[a-z][a-z0-9./-]{0,39}( [!-~]{1,512})+$/;
const HEX40 = /^[0-9a-f]{40}$/;
const REF = /^sha256:[0-9a-f]{64}$/;
export const SEMVER =
  /^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/;

export function releaseText(t: ReleaseText): string {
  const lines = [
    "wardensec-release 2",
    `release ${t.release}`,
    `seq ${t.seq}`,
    `channel ${t.channel}`,
    `commit ${t.commit}`,
    `created ${t.created}`,
    `source-date-epoch ${t.source_date_epoch}`,
    `root ${t.root}`,
    `from ${t.from}`,
    `rollback-floor ${t.rollback_floor}`,
    ...STORES.map((s) => `schema ${s} ${t.schema[s].writes} ${t.schema[s].reads_min}`),
    `min-launcher ${t.min_launcher}`,
    ...(t.fold_rules !== undefined && t.fold_rules.length > 0 ? [`fold-rules ${t.fold_rules.join(" ")}`] : []),
    `image index ${t.image.index}`,
    ...PLATFORMS.map((p) => `image ${p} ${t.image.platforms[p].manifest} ${t.image.platforms[p].config}`),
    `chart ${t.chart.name} ${t.chart.version} ${t.chart.oci_manifest} sha256:${t.chart.tgz_sha256}`,
    ...t.files.map((f) => `file ${f.name} sha256:${f.sha256} ${f.bytes}`),
    ...t.canon.map((c) => `canon ${c.name} sha256:${c.sha256}`),
    "end",
  ];
  return `${lines.join("\n")}\n`;
}

export function parseReleaseText(bytes: Uint8Array): { ok: true; text: ReleaseText } | Fail<ReleaseTextCode> {
  const lines = recordLines(bytes);
  if (lines === null) return { ok: false, code: "RECORD_FORMAT" };
  const grammar = { ok: false, code: "RELEASE_TEXT_GRAMMAR" } as const;
  const rule = { ok: false, code: "RELEASE_TEXT_RULE" } as const;
  if (lines[0] !== "wardensec-release 2") return grammar;
  if (lines.slice(1, -1).some((line) => !LINE.test(line)) || lines[lines.length - 1] !== "end") return grammar;
  let i = 1;
  // The next line's fields after its key words, or null when the line is not that key.
  const take = (...key: string[]): string[] | null => {
    const f = (lines[i] ?? "").split(" ");
    if (key.some((k, n) => f[n] !== k)) return null;
    i++;
    return f.slice(key.length);
  };
  const one = (key: string): string | null => {
    const f = take(key);
    return f !== null && f.length === 1 ? (f[0] as string) : null;
  };
  const num = (key: string): number | null => posInt(one(key) ?? undefined);

  const release = one("release");
  const seq = num("seq");
  const channel = one("channel");
  const commit = one("commit");
  const created = one("created");
  const sde = num("source-date-epoch");
  const root = num("root");
  const from = num("from");
  const floor = num("rollback-floor");
  if (release === null || !RELEASE_NAME.test(release) || seq === null) return grammar;
  if ((channel !== "stable" && channel !== "candidate") || commit === null || !HEX40.test(commit)) return grammar;
  if (created === null || !isIso(created) || sde === null || root === null || from === null || floor === null) {
    return grammar;
  }
  const schema = {} as ReleaseText["schema"];
  for (const store of STORES) {
    const f = take("schema", store);
    const writes = posInt(f?.[0]);
    const readsMin = posInt(f?.[1]);
    if (f === null || f.length !== 2 || writes === null || readsMin === null) return grammar;
    if (readsMin > writes) return rule;
    schema[store] = { writes, reads_min: readsMin };
  }
  const minLauncher = num("min-launcher");
  // The declared fold rules, when the release states them: sorted, unique, well-formed names. Which names a kernel
  // knows is the kernel's to refuse, as in release.json's reader.
  const declaredRules = take("fold-rules");
  const FOLD_RULE_NAME = /^[a-z][a-z0-9_]{0,63}$/;
  if (
    declaredRules !== null &&
    (declaredRules.length < 1 ||
      declaredRules.length > 32 ||
      !declaredRules.every((n, at) => FOLD_RULE_NAME.test(n) && (at === 0 || (declaredRules[at - 1] as string) < n)))
  ) {
    return grammar;
  }
  const index = take("image", "index");
  if (minLauncher === null || index === null || index.length !== 1 || !REF.test(index[0] as string)) return grammar;
  const platforms = {} as ReleaseText["image"]["platforms"];
  for (const p of PLATFORMS) {
    const f = take("image", p);
    if (f === null || f.length !== 2 || !f.every((d) => REF.test(d))) return grammar;
    platforms[p] = { manifest: f[0] as string, config: f[1] as string };
  }
  const chart = take("chart", "wardensec");
  if (chart === null || chart.length !== 3 || !SEMVER.test(chart[0] as string)) return grammar;
  if (!REF.test(chart[1] as string) || !REF.test(chart[2] as string)) return grammar;

  const files: FileLine[] = [];
  for (let f = take("file"); f !== null; f = take("file")) {
    const bytesN = posInt(f[2]);
    if (f.length !== 3 || !REF.test(f[1] as string) || bytesN === null) return grammar;
    if (bytesN >= MAX_FILE_BYTES) return rule;
    const last = files[files.length - 1];
    if (last !== undefined && byteOrder(last.name, f[0] as string) >= 0) return grammar;
    files.push({ name: f[0] as string, sha256: (f[1] as string).slice(7), bytes: bytesN });
  }
  const canon: CanonLine[] = [];
  for (let f = take("canon"); f !== null; f = take("canon")) {
    if (f.length !== 2 || !REF.test(f[1] as string)) return grammar;
    const last = canon[canon.length - 1];
    if (last !== undefined && byteOrder(last.name, f[0] as string) >= 0) return grammar;
    canon.push({ name: f[0] as string, sha256: (f[1] as string).slice(7) });
  }
  if (lines[i++] !== "end" || i !== lines.length) return grammar;

  if (floor > seq || from >= seq) return rule;
  const chartVersion = chart[0] as string;
  // The launch set (no Witness files) or the whole set; a set with some witness files and not all is refused.
  const want = releaseFileNamesFor(
    chartVersion,
    files.map((f) => f.name),
  );
  if (files.length !== want.length || files.some((f, n) => f.name !== want[n])) {
    return { ok: false, code: "RELEASE_FILES_MISMATCH" };
  }
  const templates = files.filter((f) => isTemplate(f.name)).map((f) => f.name);
  if (canon.length !== templates.length || canon.some((c, n) => c.name !== templates[n])) {
    return { ok: false, code: "RELEASE_CANON_MISMATCH" };
  }
  const tgzSha = (chart[2] as string).slice(7);
  // The chart line and the archive's file line name one archive; the index line and image-index.json one index.
  if (files.find((f) => f.name === `warden-${chartVersion}.tgz`)?.sha256 !== tgzSha) return rule;
  if (`sha256:${files.find((f) => f.name === "image-index.json")?.sha256}` !== index[0]) return rule;

  return {
    ok: true,
    text: {
      release,
      seq,
      channel,
      commit,
      created,
      source_date_epoch: sde,
      root,
      from,
      rollback_floor: floor,
      schema,
      min_launcher: minLauncher,
      ...(declaredRules === null ? {} : { fold_rules: declaredRules }),
      image: { index: index[0] as string, platforms },
      chart: { name: "wardensec", version: chartVersion, oci_manifest: chart[1] as string, tgz_sha256: tgzSha },
      files,
      canon,
    },
  };
}

export type StockedFacts = { release: string; seq: number; files: ReadonlyMap<string, string> };

/** A stocked release.txt's name, seq and file hashes, whatever its file set, from bytes that hash to `sha256`. */
export function readStockedFacts(
  bytes: Uint8Array,
  sha256: string,
): { ok: true; facts: StockedFacts } | { ok: false; why: string } {
  if (sha256Hex(bytes) !== sha256) return { ok: false, why: "does not hash to its name" };
  const lines = recordLines(bytes);
  if (
    lines?.[0] !== "wardensec-release 2" ||
    lines.at(-1) !== "end" ||
    !lines.slice(1, -1).every((l) => LINE.test(l))
  ) {
    return { ok: false, why: "is not a wardensec-release 2 text" };
  }
  const release = /^release (\S+)$/.exec(lines[1] ?? "")?.[1];
  const seq = posInt(/^seq (\S+)$/.exec(lines[2] ?? "")?.[1]);
  if (release === undefined || !RELEASE_NAME.test(release) || seq === null) {
    return { ok: false, why: "names no release and seq" };
  }
  const files = new Map<string, string>();
  for (const f of lines.map((l) => l.split(" ")).filter((f) => f[0] === "file")) {
    const [, name = "", ref = "", size] = f;
    if (f.length !== 4 || !REF.test(ref) || posInt(size) === null || files.has(name)) {
      return { ok: false, why: "has a file line outside its grammar" };
    }
    files.set(name, ref.slice(7));
  }
  return { ok: true, facts: { release, seq, files } };
}
