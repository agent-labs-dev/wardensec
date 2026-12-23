import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  type Channel,
  type IndexRecord,
  ISSUED_SKEW_MS,
  MAX_EXPIRY_DAYS,
  parseIndex,
  RELEASE_NAME,
  REVOKE_REASONS,
} from "../../src/release/index.js";
import { isIso, sha256Hex } from "../../src/release/root.js";
import { parseReleaseText } from "../../src/release/text.js";
import { rulePackEntry } from "./rulepack.js";

// The next release index.

export const DEFAULT_EXPIRY_DAYS = MAX_EXPIRY_DAYS;

export class IndexAppendError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IndexAppendError";
  }
}

export type ReleaseEntry = { name: string; seq: number; sha256: string; created: string; channel: Channel };
export type IndexChange =
  | { op: "append"; release: ReleaseEntry }
  | { op: "resign" }
  | { op: "revoke"; name: string; reason: (typeof REVOKE_REASONS)[number] }
  | { op: "withdraw"; seq: number }
  // a signed rule pack's line, and the two lines that take one back.
  | { op: "rulepack"; pack: { serial: number; sha256: string; issued: string } }
  | { op: "rulepack-withdraw"; serial: number }
  | { op: "rulepack-revoke"; serial: number; reason: (typeof REVOKE_REASONS)[number] };

export interface NextIndexInput {
  /** The exact bytes of the newest published index, or null for serial 1. */
  prev: Uint8Array | null;
  change: IndexChange;
  /** The root whose release keys will sign this index. */
  root: number;
  /** The issue time, `YYYY-MM-DDTHH:MM:SSZ`; a release this index adds is dated at it. */
  issued: string;
  /** The building machine's clock in milliseconds: `issued` may not run ahead of it by more than the verifiers allow. */
  now: number;
  expiresDays?: number;
  /** Raise `minimum` to this release seq. */
  minimum?: number;
  /** SHA-256 of `install.sh`; required for serial 1, carried forward otherwise unless given. */
  installer?: string;
}

const SECONDS_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const isoSeconds = (ms: number) => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(".000Z", "Z");

/** The index line facts of a release, read from its `release.txt`. */
export function releaseEntry(releaseTxt: Uint8Array): ReleaseEntry {
  const p = parseReleaseText(releaseTxt);
  if (!p.ok) throw new IndexAppendError(`release.txt: ${p.code}`);
  const t = p.text;
  return { name: t.release, seq: t.seq, sha256: sha256Hex(releaseTxt), created: t.created, channel: t.channel };
}

export function nextIndex(i: NextIndexInput): Buffer {
  let prev: IndexRecord | null = null;
  if (i.prev !== null) {
    const p = parseIndex(i.prev);
    if (!p.ok) throw new IndexAppendError(`previous index: ${p.code}`);
    prev = p.index;
  }
  if (!SECONDS_ISO.test(i.issued) || !isIso(i.issued)) throw new IndexAppendError("issued: YYYY-MM-DDTHH:MM:SSZ");
  if (Date.parse(i.issued) > i.now + ISSUED_SKEW_MS) {
    throw new IndexAppendError(
      `issued ${i.issued} is more than ${ISSUED_SKEW_MS / 60_000} minutes after this machine's clock, ${isoSeconds(i.now)}; correct the clock or give --issued at or before it`,
    );
  }
  if (prev !== null && Date.parse(i.issued) <= Date.parse(prev.issued)) {
    throw new IndexAppendError("issued: not after the previous index");
  }
  if (!Number.isSafeInteger(i.root) || i.root < 1 || (prev !== null && i.root < prev.root)) {
    throw new IndexAppendError("root: below the previous index's root");
  }
  const days = i.expiresDays ?? DEFAULT_EXPIRY_DAYS;
  if (!Number.isSafeInteger(days) || days < 1 || days > MAX_EXPIRY_DAYS) {
    throw new IndexAppendError(`expires: 1 to ${MAX_EXPIRY_DAYS} days after issue`);
  }
  const expires = isoSeconds(Date.parse(i.issued) + days * 86_400_000);
  const installer = i.installer ?? prev?.installer;
  if (installer === undefined || !/^[0-9a-f]{64}$/.test(installer)) throw new IndexAppendError("installer: sha256");

  const releases = (prev?.releases ?? []).map((r) => r.line);
  const revokes = (prev?.revokes ?? []).map((r) => r.line);
  const withdrawn = (prev?.withdraws ?? []).map((w) => w.seq);
  const packs = (prev?.rulepacks ?? []).map((p) => p.line);
  const packRevokes = (prev?.packRevokes ?? []).map((r) => r.line);
  const packWithdrawn = (prev?.packWithdraws ?? []).map((w) => w.serial);
  const lastPack = prev?.rulepacks[prev.rulepacks.length - 1]?.serial ?? 0;
  const names = new Set((prev?.releases ?? []).map((r) => r.name));
  const lastSeq = prev?.releases[prev.releases.length - 1]?.seq ?? 0;
  let newest = lastSeq;
  const c = i.change;
  if (c.op === "append") {
    const r = c.release;
    if (!RELEASE_NAME.test(r.name)) throw new IndexAppendError("release name");
    if (names.has(r.name)) throw new IndexAppendError(`${r.name} is already listed`);
    if (!Number.isSafeInteger(r.seq) || r.seq <= lastSeq)
      throw new IndexAppendError(`seq ${r.seq} is not above ${lastSeq}`);
    if (!/^[0-9a-f]{64}$/.test(r.sha256) || !isIso(r.created)) throw new IndexAppendError("release hash or created");
    if (r.channel !== "stable" && r.channel !== "candidate") throw new IndexAppendError("channel");
    // The install wait counts from a line's date, so a release is dated when the index that adds it is issued, never
    // before its own commit.
    if (Date.parse(r.created) > Date.parse(i.issued)) {
      throw new IndexAppendError(
        `${r.name}: its commit time ${r.created} is after this index's issued time ${i.issued} (this machine's clock unless --issued was given); correct the clock and run the same command again`,
      );
    }
    releases.push(`release ${r.name} ${r.seq} ${r.sha256} ${i.issued} ${r.channel}`);
    newest = r.seq;
  } else if (c.op === "revoke") {
    if (!(REVOKE_REASONS as readonly string[]).includes(c.reason)) {
      throw new IndexAppendError(`reason: one of ${REVOKE_REASONS.join(", ")}`);
    }
    if (!names.has(c.name)) throw new IndexAppendError(`${c.name} is not in the index`);
    if ((prev?.revokes ?? []).some((r) => r.name === c.name))
      throw new IndexAppendError(`${c.name} is already revoked`);
    revokes.push(`revoke ${c.name} ${c.reason}`);
  } else if (c.op === "withdraw") {
    if (!(prev?.releases ?? []).some((r) => r.seq === c.seq))
      throw new IndexAppendError(`seq ${c.seq} is not in the index`);
    if (withdrawn.includes(c.seq)) throw new IndexAppendError(`seq ${c.seq} is already withdrawn`);
    withdrawn.push(c.seq);
  } else if (c.op === "rulepack") {
    const p = c.pack;
    if (!Number.isSafeInteger(p.serial) || p.serial <= lastPack) {
      throw new IndexAppendError(`rule pack serial ${p.serial} is not above ${lastPack}`);
    }
    if (!/^[0-9a-f]{64}$/.test(p.sha256) || !isIso(p.issued)) throw new IndexAppendError("rule pack hash or issued");
    packs.push(`rulepack ${p.serial} ${p.sha256} ${p.issued}`);
  } else if (c.op === "rulepack-withdraw") {
    if (!(prev?.rulepacks ?? []).some((p) => p.serial === c.serial)) {
      throw new IndexAppendError(`rule pack ${c.serial} is not in the index`);
    }
    if (packWithdrawn.includes(c.serial)) throw new IndexAppendError(`rule pack ${c.serial} is already withdrawn`);
    packWithdrawn.push(c.serial);
  } else if (c.op === "rulepack-revoke") {
    if (!(REVOKE_REASONS as readonly string[]).includes(c.reason)) {
      throw new IndexAppendError(`reason: one of ${REVOKE_REASONS.join(", ")}`);
    }
    if (!(prev?.rulepacks ?? []).some((p) => p.serial === c.serial)) {
      throw new IndexAppendError(`rule pack ${c.serial} is not in the index`);
    }
    if ((prev?.packRevokes ?? []).some((r) => r.serial === c.serial)) {
      throw new IndexAppendError(`rule pack ${c.serial} is already revoked`);
    }
    packRevokes.push(`rulepack-revoke ${c.serial} ${c.reason}`);
    packRevokes.sort((a, b) => Number(a.split(" ")[1]) - Number(b.split(" ")[1]));
  } else if (c.op === "resign") {
    if (prev === null) throw new IndexAppendError("a re-sign needs a previous index");
  } else {
    throw new IndexAppendError("unknown change");
  }

  const minimum = i.minimum ?? prev?.minimum ?? 0;
  if (!Number.isSafeInteger(minimum) || minimum < (prev?.minimum ?? 0)) {
    throw new IndexAppendError("minimum: never decreases");
  }
  if (minimum > newest) throw new IndexAppendError(`minimum: above the newest release seq ${newest}`);

  const serial = (prev?.serial ?? 0) + 1;
  const text = [
    "wardensec-index 1",
    `serial ${serial}`,
    `prev ${prev === null ? "genesis" : prev.sha256}`,
    `root ${i.root}`,
    `issued ${i.issued}`,
    `expires ${expires}`,
    ...releases,
    ...revokes,
    ...withdrawn.sort((x, y) => x - y).map((seq) => `withdraw ${seq}`),
    ...packs,
    ...packRevokes,
    ...packWithdrawn.sort((x, y) => x - y).map((serial) => `rulepack-withdraw ${serial}`),
    `minimum ${minimum}`,
    `installer ${installer}`,
    "end",
    "",
  ].join("\n");
  const out = Buffer.from(text, "latin1");
  const check = parseIndex(out);
  if (!check.ok) throw new IndexAppendError(`next index: ${check.code}`);
  return out;
}

/**
 * The lines removed (`- `) and added (`+ `), what the signer is shown: a longest-common-subsequence diff, each run of
 * removals printed before the additions that replace it.
 */
export function indexDiff(prev: Uint8Array | null, next: Uint8Array): string {
  const split = (b: Uint8Array) =>
    Buffer.from(b)
      .toString("latin1")
      .split("\n")
      .filter((l) => l !== "");
  const a = prev === null ? [] : split(prev);
  const b = split(next);
  const w = b.length + 1;
  const t = new Uint32Array((a.length + 1) * w);
  for (let x = a.length - 1; x >= 0; x--) {
    for (let y = b.length - 1; y >= 0; y--) {
      t[x * w + y] =
        a[x] === b[y]
          ? (t[(x + 1) * w + y + 1] as number) + 1
          : Math.max(t[(x + 1) * w + y] as number, t[x * w + y + 1] as number);
    }
  }
  const out: string[] = [];
  let [x, y] = [0, 0];
  let minus: string[] = [];
  let plus: string[] = [];
  const flush = () => {
    out.push(...minus.map((l) => `- ${l}`), ...plus.map((l) => `+ ${l}`));
    [minus, plus] = [[], []];
  };
  while (x < a.length || y < b.length) {
    if (x < a.length && y < b.length && a[x] === b[y]) {
      flush();
      x++;
      y++;
    } else if (y < b.length && (x === a.length || (t[x * w + y + 1] as number) >= (t[(x + 1) * w + y] as number))) {
      plus.push(b[y++] as string);
    } else {
      minus.push(a[x++] as string);
    }
  }
  flush();
  return out.length === 0 ? "" : `${out.join("\n")}\n`;
}

// ---- command line ------------------------------------------------------------------------------------------------
//
// index-append.ts append <release.txt> | resign | revoke <vX.Y.Z> <reason> --prev <index.txt>|genesis --root <n> --out
// <file> [--issued <iso>] [--minimum <seq>] [--installer <sha256>] Writes the next index to --out and prints the diff
// the signer is shown.

function opt(argv: string[], name: string): string | undefined {
  const k = argv.indexOf(name);
  return k === -1 ? undefined : argv[k + 1];
}

export function main(argv: string[], write: (s: string) => void, now = () => Date.now()): number {
  try {
    const [op, a1, a2] = argv;
    const prevArg = opt(argv, "--prev");
    const out = opt(argv, "--out");
    const root = opt(argv, "--root") ?? "";
    if (prevArg === undefined || out === undefined || !/^[1-9][0-9]{0,5}$/.test(root)) {
      throw new IndexAppendError("--prev <index.txt>|genesis, --root <n> and --out <file> are required");
    }
    let change: IndexChange;
    if (op === "append" && a1 !== undefined) change = { op, release: releaseEntry(readFileSync(a1)) };
    else if (op === "resign") change = { op };
    else if (op === "revoke" && a1 !== undefined && a2 !== undefined) {
      change = { op, name: a1, reason: a2 as (typeof REVOKE_REASONS)[number] };
    } else if (op === "withdraw" && a1 !== undefined && /^[1-9][0-9]{0,15}$/.test(a1)) {
      change = { op, seq: Number(a1) };
    } else if (op === "rulepack" && a1 !== undefined) {
      change = { op, pack: rulePackEntry(readFileSync(a1)) };
    } else if (op === "rulepack-withdraw" && a1 !== undefined && /^[1-9][0-9]{0,15}$/.test(a1)) {
      change = { op, serial: Number(a1) };
    } else if (op === "rulepack-revoke" && a1 !== undefined && a2 !== undefined && /^[1-9][0-9]{0,15}$/.test(a1)) {
      change = { op, serial: Number(a1), reason: a2 as (typeof REVOKE_REASONS)[number] };
    } else {
      throw new IndexAppendError(
        "usage: index-append.ts append <release.txt> | resign | revoke <name> <reason> | withdraw <seq> | rulepack <rulepack.json> | rulepack-withdraw <serial> | rulepack-revoke <serial> <reason>",
      );
    }
    const prev = prevArg === "genesis" ? null : readFileSync(prevArg);
    const min = opt(argv, "--minimum");
    if (min !== undefined && !/^(0|[1-9][0-9]{0,8})$/.test(min)) throw new IndexAppendError("--minimum <seq>");
    const installer = opt(argv, "--installer");
    const clock = now();
    const next = nextIndex({
      prev,
      change,
      root: Number(root),
      issued: opt(argv, "--issued") ?? isoSeconds(clock),
      now: clock,
      ...(min === undefined ? {} : { minimum: Number(min) }),
      ...(installer === undefined ? {} : { installer }),
    });
    writeFileSync(out, next, { flag: "wx" });
    write(indexDiff(prev, next));
    return 0;
  } catch (e) {
    write(`index-append: ${e instanceof Error ? e.message : "failed"}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
