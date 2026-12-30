import {
  adoptable,
  extendStoredRun,
  parseIndex,
  publicationAge,
  releaseInIndex,
  resetOf,
  verifyIndexChain,
} from "../release/index.js";
import { manifestOfText } from "../release/manifest-of.js";
import { type RootFile, type RootState, verifyRootChain } from "../release/root.js";
import { verifyRelease } from "../release/verify.js";
import { verifyReleaseWitness, type WitnessPin, witnessAnchor } from "../release/witness.js";
import type { LocalRelease } from "./gate-client.js";
import { readWitnessProof, witnessPlacementRefusal, witnessSetupRefusal } from "./release-witness.js";

// The release directory the launcher mounts read-only (tools/setup-cmd.ts RELEASE_MOUNT), as setup's acts read it:
// `release.txt` and `index.txt` (the index it was picked from), each with its `.wdr-<16 hex>.sig` signatures, every
// file the release lists, and the root chain after root 1 as `root/<n>.txt` with `root/<n>.txt.wdr-<16 hex>.sig` (the
// layout the website serves under releases/root/). The built-in root 1 is the only root the image holds: roots 2 and up
// are verified from it, one by one, before any key they add is used for the release or the index. The launcher stores no release.json: release.txt does not name its hash, so setup derives its exact bytes from
// the signed release.txt (manifest-of.ts) and refuses a release.json on disk that is not those bytes. Older indexes
// come as `index/<serial>.txt` and their signatures. index.txt is held to its full quorum under the newest root; an older
// index is held by the hash the next one names, as the gate holds it, so a key distrusted since breaks no history.

export interface DirIo {
  /** The file's bytes, or null when it is absent or unreadable. */
  read(path: string): Uint8Array | null;
  /** The names in the directory, or [] when it cannot be listed. */
  list(dir: string): readonly string[];
}

const SIG = /^release\.txt\.(wd[rp]-[0-9a-f]{16})\.sig$/;
const INDEX_SIG = /^index\.txt\.(wd[rp]-[0-9a-f]{16})\.sig$/;
const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_SIGS = 16;
const ROOT_FILE = /^([1-9][0-9]{0,2})\.txt$/;
const ROOT_SIG = /^([1-9][0-9]{0,2})\.txt\.(wd[rp]-[0-9a-f]{16})\.sig$/;
/** The launcher walks no root past 999 (launcher/warden wd_x_root); neither does a directory. */
const MAX_ROOT = 999;
const LOG_FILE = /^([1-9][0-9]{0,7})\.txt$/;
const LOG_SIG = /^([1-9][0-9]{0,7})\.txt\.(wd[rp]-[0-9a-f]{16})\.sig$/;
const MAX_CARRIED = 4096;

/** What A03 stocks besides the files: the exact bytes the release was verified from, and the index if one came. */
export interface ReleaseDirBytes {
  readonly text: Uint8Array;
  readonly json: Uint8Array;
  readonly sigs: readonly { file: "release.txt" | "index.txt" | "root"; kid: string; bytes: Uint8Array }[];
  /** Roots 2 and up, in serial order, exactly the bytes the chain was verified from; root 1 is never among them. */
  readonly roots: readonly { serial: number; bytes: Uint8Array }[];
  readonly indexes: readonly { serial: number; bytes: Uint8Array; sigs?: readonly Uint8Array[] }[];
  /** The index each verified root's `reset` line names: what an index under that `root`, and no other, may extend. */
  readonly resets?: readonly { root: number; serial: number; sha256: string }[];
  /** The signed index lists the release above its minimum and without a revocation or withdrawal. */
  readonly bootstrapEligible?: boolean;
  readonly publishedAt?: string;
}

export function loadReleaseDir(
  io: DirIo,
  dir: string,
  trust: {
    builtInRoot: Uint8Array;
    allowTestRoots?: boolean;
    /** The installer supplies the independent pin and any explicit approval for the selected release. */
    witness?: { pin: WitnessPin; now?: number; earlyRelease?: string | undefined };
  },
): { ok: true; release: LocalRelease; bytes: ReleaseDirBytes } | { ok: false; why: string } {
  const at = (name: string) => `${dir.replace(/\/+$/, "")}/${name}`;
  const text = io.read(at("release.txt"));
  if (text === null) return { ok: false, why: "the release directory holds no release.txt" };
  const derived = manifestOfText(text);
  if (!derived.ok) return { ok: false, why: `the release does not verify (${derived.code})` };
  const json = derived.json;
  const stored = io.read(at("release.json"));
  if (stored !== null && !Buffer.from(stored).equals(json))
    return { ok: false, why: "the release directory's release.json is not the one its signed release.txt states" };
  const names = io.list(dir);
  const sigsOf = (re: RegExp, file: "release.txt" | "index.txt") =>
    names
      .filter((n) => re.test(n))
      .sort()
      .slice(0, MAX_SIGS)
      .flatMap((name) => {
        const bytes = io.read(at(name));
        return bytes === null ? [] : [{ name, file, kid: re.exec(name)?.[1] ?? "", bytes }];
      });
  const sigs = sigsOf(SIG, "release.txt");
  const carried = readRootChain(io, at, trust.builtInRoot);
  if (!carried.ok) return carried;
  const roots = verifyRootChain(trust.builtInRoot, carried.files, { allowTestRoots: trust.allowTestRoots === true });
  if (!roots.ok) {
    return {
      ok: false,
      why:
        carried.files.length === 0
          ? `the root built into this image does not load (${roots.code})`
          : `the root chain in the release directory does not verify from the root built into this image (${roots.code})`,
    };
  }
  const verified = verifyRelease(text, sigs, roots.state, json);
  if (!verified.ok) return { ok: false, why: `the release does not verify (${verified.code})` };
  const listed = new Set(verified.release.text.files.map((f) => f.name));
  // Only a verified index naming this release; A03 refuses a dir without one.
  const now = trust.witness?.now ?? Date.now();
  const witnessed = roots.state.current.thresholds.witness > 0 || trust.witness !== undefined;
  const index = io.read(at("index.txt"));
  const indexSigs = index === null ? [] : sigsOf(INDEX_SIG, "index.txt");
  const idx =
    index === null
      ? null
      : verifyIndexChain(
          null,
          [{ bytes: index, sigs: indexSigs.map((s) => s.bytes) }],
          roots.state,
          witnessed ? now : null,
        );
  const placement = idx?.ok === true ? releaseInIndex(idx.index, verified.release) : null;
  if (roots.state.current.pqSigning && (idx?.ok !== true || placement?.ok !== true))
    return { ok: false, why: "the hybrid release needs its signed index (INDEX_UNSIGNED)" };
  const kept =
    index !== null && idx?.ok === true && placement?.ok === true
      ? { serial: idx.index.serial, bytes: index, sigs: indexSigs.map((s) => s.bytes) }
      : null;
  const receipt = io.read(at("publication.txt"));
  const publishedAt =
    receipt === null || receipt.length !== 21 || receipt[20] !== 10
      ? null
      : Buffer.from(receipt).toString("utf8").slice(0, -1);
  const age = placement?.ok === true ? publicationAge(placement.entry, { bytes: text, publishedAt }, now) : null;
  if (witnessed) {
    if (
      idx?.ok !== true ||
      placement?.ok !== true ||
      placement.revoked !== null ||
      placement.entry.seq < idx.index.minimum ||
      verified.release.root_serial !== roots.state.current.serial ||
      idx.index.root !== roots.state.current.serial ||
      !adoptable(idx.index, placement.entry, roots.state, now).ok
    )
      return {
        ok: false,
        why: witnessPlacementRefusal("eligible index placement missing"),
      };
    const publicationTime =
      age?.ok === true || age?.code === "RELEASE_TOO_YOUNG" ? Date.parse(publishedAt ?? "") : undefined;
    const witness = verifyReleaseWitness(
      roots.state.current,
      placement.entry,
      idx.index,
      readWitnessProof((name) => io.read(at(name)), roots.state.current),
      trust.witness?.pin ?? witnessAnchor(roots.state.current),
      {
        now,
        ...(publicationTime === undefined ? {} : { publishedAt: publicationTime }),
        ...(trust.witness?.earlyRelease === undefined ? {} : { earlyRelease: trust.witness.earlyRelease }),
      },
    );
    if (!witness.ok) return { ok: false, why: witnessSetupRefusal(witness) };
  }
  const history = kept === null ? [] : readIndexRun(io, at, kept, roots.state);
  return {
    ok: true,
    bytes: {
      text,
      json,
      sigs: [...sigs, ...(kept === null ? [] : indexSigs), ...history.flatMap((h) => h.named), ...carried.sigs].map(
        ({ file, kid, bytes }) => ({ file, kid, bytes }),
      ),
      roots: carried.files.map((f) => ({ serial: f.serial, bytes: f.bytes })),
      resets: [...roots.state.roots.values()].flatMap((r) =>
        r.reset === null ? [] : [{ root: r.serial, ...r.reset }],
      ),
      indexes: kept === null ? [] : [...history.map(({ serial, bytes, sigs }) => ({ serial, bytes, sigs })), kept],
      ...(publishedAt !== null && (age?.ok === true || age?.code === "RELEASE_TOO_YOUNG") ? { publishedAt } : {}),
      ...(idx?.ok === true && placement?.ok === true
        ? { bootstrapEligible: placement.revoked === null && placement.entry.seq >= idx.index.minimum }
        : {}),
    },
    release: {
      verified: verified.release,
      read: (name) => (listed.has(name) && FILE_NAME.test(name) ? io.read(at(name)) : null),
    },
  };
}

type Run = {
  serial: number;
  bytes: Uint8Array;
  sigs: Uint8Array[];
  named: { file: "index.txt"; kid: string; bytes: Uint8Array }[];
};

/**
 * The unbroken run below index.txt, each index the one the next names by hash: the serial before it, or a reset's
 * target. Kept only when it and index.txt verify as one chain.
 */
function readIndexRun(
  io: DirIo,
  at: (name: string) => string,
  top: { serial: number; bytes: Uint8Array; sigs: readonly Uint8Array[] },
  roots: RootState,
): Run[] {
  const names = io.list(at("index"));
  const have = new Set(names.flatMap((n) => LOG_FILE.exec(n)?.[1] ?? []).map(Number));
  const run: Run[] = [];
  let next = parseIndex(top.bytes);
  while (next.ok && run.length < MAX_CARRIED) {
    const { prev } = next.index;
    const serial = resetOf(next.index, roots)?.serial ?? next.index.serial - 1;
    const bytes = have.has(serial) ? io.read(at(`index/${serial}.txt`)) : null;
    if (bytes === null) break;
    next = parseIndex(bytes);
    if (!next.ok || next.index.sha256 !== prev || next.index.serial !== serial) break;
    const named = names
      .flatMap((n) => {
        const m = LOG_SIG.exec(n);
        return m !== null && Number(m[1]) === serial ? [{ name: n, kid: m[2] as string }] : [];
      })
      .sort((a, b) => (a.name < b.name ? -1 : 1))
      .slice(0, MAX_SIGS)
      .flatMap((s) => {
        const sig = io.read(at(`index/${s.name}`));
        return sig === null ? [] : [{ file: "index.txt" as const, kid: s.kid, bytes: sig }];
      });
    run.unshift({ serial, bytes, sigs: named.map((n) => n.bytes), named });
  }
  if (run.length === 0) return [];
  const chain = extendStoredRun(null, [...run, { bytes: top.bytes, sigs: top.sigs }], roots, null);
  return chain.ok && chain.index.serial === top.serial ? run : [];
}

type Carried = {
  ok: true;
  /** Roots 2 and up in ascending serial order, each with the signatures offered for it. */
  files: (RootFile & { serial: number; bytes: Uint8Array; sigs: Uint8Array[] })[];
  sigs: { file: "root"; kid: string; bytes: Uint8Array }[];
};

/**
 * The roots after root 1 that the directory carries, in serial order with the signature files named for each. Which
 * roots there are is the directory's word and counts for nothing until verifyRootChain has checked every one from the
 * built-in root: a gap is its ROOT_SERIAL_SKIPPED, a missing or short signature set its ROOT_UNSIGNED_BY_PREVIOUS. The
 * only `root/1.txt` that may be present is the built-in root itself; a different one is refused, never used.
 */
function readRootChain(
  io: DirIo,
  dir: (name: string) => string,
  builtIn: Uint8Array,
): Carried | { ok: false; why: string } {
  const names = io.list(dir("root"));
  const first = io.read(dir("root/1.txt"));
  if (first !== null && !Buffer.from(first).equals(Buffer.from(builtIn))) {
    return {
      ok: false,
      why: "the release directory's root 1 is not the root built into this image, and nothing replaces that one",
    };
  }
  const serials = names
    .flatMap((n) => {
      const m = ROOT_FILE.exec(n);
      return m === null ? [] : [Number(m[1])];
    })
    .filter((n) => n >= 2 && n <= MAX_ROOT)
    .sort((a, b) => a - b);
  const files: Carried["files"] = [];
  const sigs: Carried["sigs"] = [];
  for (const serial of serials) {
    const bytes = io.read(dir(`root/${serial}.txt`));
    if (bytes === null) continue;
    const mine = names
      .flatMap((n) => {
        const m = ROOT_SIG.exec(n);
        return m !== null && Number(m[1]) === serial ? [{ name: n, kid: m[2] as string }] : [];
      })
      .sort((a, b) => (a.name < b.name ? -1 : 1))
      .slice(0, MAX_SIGS)
      .flatMap((s) => {
        const sig = io.read(dir(`root/${s.name}`));
        return sig === null ? [] : [{ kid: s.kid, bytes: sig }];
      });
    files.push({ serial, bytes, sigs: mine.map((s) => s.bytes) });
    for (const s of mine) sigs.push({ file: "root", ...s });
  }
  return { ok: true, files, sigs };
}
