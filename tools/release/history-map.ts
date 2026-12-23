// build --spec entries.json [--out HISTORY-MAP.txt] [--pre-flip] [--previous FILE]
// verify --current current.json [--map HISTORY-MAP.txt] [--previous FILE]
//        [--sig FILE --root FILE] [--repo-dir DIR]
// The spec is an array of entries. Supply the current release facts, trusted root
// and any previously verified map independently of the file being checked.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { z } from "zod";
import { RELEASE_NAME } from "../../src/release/index.js";
import { countSignatures, parseRoot, posInt, pqSigner, recordLines, thresholdMet } from "../../src/release/root.js";
import { spawnExec } from "./build.js";

const HEADER = "wardensec-history-map 1";
export const HISTORY_MAP_NAMESPACE = "wardensec-history-map-v1";
const objectId = z.string().regex(/^(?!0{40}$)[0-9a-f]{40}$/);
const releaseFacts = z.strictObject({
  release: z.string().regex(RELEASE_NAME),
  sequence: z.number().int().positive(),
  chain: z.enum(["classical", "hybrid"]),
  private_commit: objectId,
  status: z.enum(["active", "withdrawn"]),
});
const entry = releaseFacts.extend({ export_tree: objectId, public_commit: objectId });
const draft = entry.extend({ public_commit: z.union([objectId, z.literal("pending")]) });
const expected = releaseFacts.extend({ export_tree: objectId.optional(), public_commit: objectId.optional() });
export type HistoryMapEntry = z.infer<typeof entry>;
export type RequiredRelease = z.infer<typeof expected>;

export const HISTORICAL_RELEASES = [
  {
    release: "v0.1.0-alpha.1",
    sequence: 2,
    chain: "classical",
    private_commit: "104bfc80569ebb8ecb4fc2592e2a7d59af98c371",
    status: "active",
  },
  {
    release: "v0.1.0-alpha.2",
    sequence: 3,
    chain: "classical",
    private_commit: "23c87ab05ee39f8f99dcde214aefe38fe1a54a18",
    status: "active",
  },
  {
    release: "v0.1.0-alpha.3",
    sequence: 4,
    chain: "classical",
    private_commit: "16c857ba11bc98ff82d83be207931ceb18f4da6b",
    status: "withdrawn",
  },
  {
    release: "v0.1.0-alpha.4",
    sequence: 5,
    chain: "classical",
    private_commit: "a06adb2c98147f19e78152514497e26c19270a26",
    status: "active",
  },
] as const satisfies readonly RequiredRelease[];

function checked(entries: HistoryMapEntry[]): HistoryMapEntry[] {
  if (!entries.length) throw new Error("Empty history map");
  const releases = new Set<string>();
  const commits = new Set<string>();
  const twins = new Set<string>();
  let last = 0;
  for (const row of entries) {
    if (row.sequence <= last) throw new Error("History sequences must increase");
    if (releases.has(row.release)) throw new Error("Duplicate release");
    if (commits.has(row.private_commit)) throw new Error("Duplicate private commit");
    if (row.public_commit !== "pending" && twins.has(row.public_commit)) throw new Error("Duplicate public commit");
    last = row.sequence;
    releases.add(row.release);
    commits.add(row.private_commit);
    twins.add(row.public_commit);
  }
  return entries;
}

export function parseHistoryMap(text: string): HistoryMapEntry[] {
  const lines = recordLines(Buffer.from(text));
  if (!lines || lines.shift() !== HEADER || lines.pop() !== "end") throw new Error("Invalid history map framing");
  return checked(
    lines.map((line) => {
      const fields = line.split(" ");
      const [kind, release, seq, chain, private_commit, export_tree, public_commit, status] = fields;
      const sequence = posInt(seq);
      if (fields.length !== 8 || kind !== "release" || sequence === null) throw new Error("Invalid history row");
      return entry.parse({ release, sequence, chain, private_commit, export_tree, public_commit, status });
    }),
  );
}

export function renderHistoryMap(entries: readonly HistoryMapEntry[], preFlip = false): string {
  const rows = checked(
    z
      .array(preFlip ? draft : entry)
      .parse(entries)
      .sort((a, b) => a.sequence - b.sequence),
  );
  const lines = rows.map((r) =>
    ["release", r.release, r.sequence, r.chain, r.private_commit, r.export_tree, r.public_commit, r.status].join(" "),
  );
  const text = [HEADER, ...lines, "end", ""].join("\n");
  if (!recordLines(Buffer.from(text))) throw new Error("History map exceeds the release record limit");
  return text;
}

function requireMatch(actual: HistoryMapEntry | undefined, required: RequiredRelease) {
  const want = expected.parse(required);
  for (const key of Object.keys(want) as (keyof RequiredRelease)[]) {
    if (want[key] !== undefined && actual?.[key] !== want[key])
      throw new Error(`History mismatch for ${want.release} (${key})`);
  }
}

function requireHistory(rows: readonly HistoryMapEntry[], prior: readonly RequiredRelease[]) {
  if (prior.length < HISTORICAL_RELEASES.length || rows.length !== prior.length + 1)
    throw new Error("Expected the entire release history and one current release");
  for (const [i, pin] of HISTORICAL_RELEASES.entries()) requireMatch(rows[i], pin);
  for (const [i, pin] of prior.entries()) requireMatch(rows[i], pin);
}

export function verifyHistoryMapCoverage(
  map: readonly HistoryMapEntry[],
  requiredHistorical: readonly RequiredRelease[],
  currentRelease: RequiredRelease,
): void {
  const rows = checked(z.array(entry).parse(map));
  requireHistory(rows, requiredHistorical);
  requireMatch(rows.at(-1), currentRelease);
}

// Concatenate detached SSHSIG armours and ML-DSA lines unchanged. Never pool
// roles or count a valid quorum alongside a malformed or unrelated signature.
export function verifyHistoryMapSignature(mapBytes: Uint8Array, sigText: string, rootText: string) {
  const rows = parseHistoryMap(Buffer.from(mapBytes).toString("utf8"));
  const parsed = parseRoot(Buffer.from(rootText));
  if (!parsed.ok || parsed.root.test) throw new Error("Invalid history trust root");
  const record = parsed.root;
  if (!record.pqSigning && rows.some((row) => row.chain === "hybrid"))
    throw new Error("Hybrid history requires a hybrid root");
  const namespace = HISTORY_MAP_NAMESPACE;
  const sigs = sigText.split(/(?<=\n)(?=-----BEGIN SSH SIGNATURE-----|wardensec-ml-dsa-87 )/);
  if (sigs.length > record.keys.length + (record.pqSigning?.length ?? 0))
    throw new Error("Too many history signatures");
  const distrusted = new Set(record.distrust.keys());
  for (const role of ["root", "release"] as const) {
    const counted = countSignatures({
      message: mapBytes,
      sigs,
      namespace,
      record,
      role,
      distrusted,
      retired: record.retire,
      retiredSoftware: record.retireSoftware,
    });
    if (thresholdMet(counted, record, role) !== "met") continue;
    const keys = record.pqSigning?.filter((key) => key.role === role && !distrusted.has(key.kid)) ?? [];
    const pq = new Set(sigs.map((sig) => pqSigner(keys, namespace, mapBytes, sig)).filter((kid) => kid !== null));
    if (counted.length + pq.size === sigs.length) return role;
  }
  throw new Error("History signatures do not meet the trusted root or release policy");
}

function verifyRepository(dir: string, rows: readonly HistoryMapEntry[]) {
  if (!dir) throw new Error("Supply a Git repository directory");
  const dot = join(dir, ".git");
  const gitDir = resolve(existsSync(dot) ? dot : dir);
  const git = (...args: string[]) =>
    spawnExec(
      "git",
      [`--git-dir=${gitDir}`, "--no-replace-objects", ...args],
      { PATH: process.env.PATH, GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" },
      { cwd: dir, capture: true },
    );
  for (const row of rows) {
    const commit = row.public_commit;
    let tree: string;
    try {
      git("cat-file", "-e", `${commit}^{commit}`);
      if (git("cat-file", "-t", commit) !== "commit\n") throw new Error("Not a commit");
      tree = git("rev-parse", "--verify", `${commit}^{tree}`);
    } catch (cause) {
      throw new Error(`Cannot verify public commit and tree for ${row.release}`, { cause });
    }
    if (tree !== `${row.export_tree}\n`) throw new Error(`Export tree mismatch for ${row.release}`);
  }
}

function previous(file?: string) {
  return file === undefined ? HISTORICAL_RELEASES : parseHistoryMap(readFileSync(file, "utf8"));
}

export function historyMapCli([mode, ...args]: string[]): string {
  const file = { type: "string" } as const;
  if (mode === "build") {
    const { values } = parseArgs({
      args,
      options: { spec: file, out: file, previous: file, "pre-flip": { type: "boolean" } },
    });
    if (!values.spec) throw new Error("Supply --spec entries.json");
    const preFlip = values["pre-flip"];
    const spec = z.array(draft).parse(JSON.parse(readFileSync(values.spec, "utf8")));
    const rows = spec.sort((a, b) => a.sequence - b.sequence);
    requireHistory(rows, previous(values.previous));
    const out = values.out ?? "HISTORY-MAP.txt";
    writeFileSync(out, renderHistoryMap(rows, preFlip), { flag: "wx" });
    return preFlip ? "Wrote unsigned pre-flip history" : "Wrote unsigned history";
  }
  if (mode !== "verify") throw new Error("Expected build or verify");
  const { values } = parseArgs({
    args,
    options: { map: file, current: file, previous: file, sig: file, root: file, "repo-dir": file },
  });
  if (!values.current) throw new Error("Supply --current current.json");
  if ((values.sig === undefined) !== (values.root === undefined)) throw new Error("Supply --sig and --root together");
  const bytes = readFileSync(values.map ?? "HISTORY-MAP.txt");
  const rows = parseHistoryMap(bytes.toString("utf8"));
  const current: RequiredRelease = JSON.parse(readFileSync(values.current, "utf8"));
  verifyHistoryMapCoverage(rows, previous(values.previous), current);
  const role =
    values.sig !== undefined && values.root !== undefined
      ? verifyHistoryMapSignature(bytes, readFileSync(values.sig, "utf8"), readFileSync(values.root, "utf8"))
      : undefined;
  if (values["repo-dir"] !== undefined) verifyRepository(values["repo-dir"], rows);
  return `Checked ${rows.length} releases, ${role ? `${role} signatures verified` : "signatures unchecked"}, ${values["repo-dir"] !== undefined ? "Git trees verified" : "Git trees unchecked"}`;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.stdout.write(`${historyMapCli(process.argv.slice(2))}\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : "History map failed"}\n`);
    process.exitCode = 1;
  }
}
