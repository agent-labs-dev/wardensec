import type { FoldState } from "../authority/kernel/fold.js";
import type { ReleaseObjects } from "../authority/trust-facts.js";
import { packStanding } from "../release/index.js";
import { readRulePack } from "../release/rulepack.js";
import { packUpdatesOf, readStockedPacks, type StockedPacks, vendorPackOf } from "../run/vendor-pack.js";
import type { PackView } from "./pages/rules.js";
import type { PackUpdatesRead } from "./pages/rules-updates.js";

// the console's three pack readers.

export interface VendorPackSource {
  /** The release bucket's read half, or null when the chart named no release bucket. */
  readonly objects: (() => Pick<ReleaseObjects, "get">) | null;
  /** root-1.txt as built into this image, or null when it is not there: then nothing is read. */
  readonly builtInRoot: Uint8Array | null;
  /** Only the suites and the pre-ceremony build accept a test root. */
  readonly allowTestRoots?: boolean;
}

/** Each stocked release's packs, verified once and kept (stocked objects never change); a failed read is not kept. */
export function vendorPacksReader(src: VendorPackSource): (release_sha256: string) => Promise<StockedPacks | null> {
  const kept = new Map<string, Promise<StockedPacks | null>>();
  return (sha) => {
    const objects = src.objects;
    const root = src.builtInRoot;
    if (objects === null || root === null) return Promise.resolve(null);
    const had = kept.get(sha);
    if (had !== undefined) return had;
    const o = objects();
    const read = readStockedPacks({
      release_sha256: sha,
      builtInRoot: root,
      get: (key) => o.get(key),
      allowTestRoots: src.allowTestRoots === true,
    });
    kept.set(sha, read);
    read.catch(() => {
      if (kept.get(sha) === read) kept.delete(sha);
    });
    return read;
  };
}

export interface PackReaders {
  readonly rulePacks: () => Promise<readonly PackView[]>;
  readonly rulePackUpdates: () => Promise<PackUpdatesRead | null>;
}

/** The Rules page's and Rules › Updates' readers over the fold and the adopted release's packs. */
export function packReaders(i: {
  readonly fold: () => Promise<FoldState>;
  readonly packs: (release_sha256: string) => Promise<StockedPacks | null>;
  readonly bodies: (sha256: string) => Uint8Array | null;
  readonly nowMs: () => number;
}): PackReaders {
  const read = async (): Promise<{ state: FoldState; stocked: StockedPacks } | null> => {
    const state = await i.fold();
    const release = state.trust.adopted?.release_sha256;
    if (release === undefined) return null;
    const stocked = await i.packs(release);
    if (stocked === null) throw new Error("the adopted release's packs do not verify");
    return { state, stocked };
  };
  return {
    rulePackUpdates: async () => {
      const r = await read();
      if (r === null) return null;
      const adopted = vendorPackOf(r.state);
      const u = packUpdatesOf(r.stocked, adopted, i.nowMs());
      // The running pack may have come with an earlier release: its body is then the trust facts'.
      return u.adopted_bytes !== null || adopted === null ? u : { ...u, adopted_bytes: i.bodies(adopted.sha256) };
    },
    rulePacks: async () => {
      const r = await read();
      if (r === null || r.stocked.index === null) return [];
      const index = r.stocked.index;
      const adopted = vendorPackOf(r.state);
      const out: PackView[] = [];
      for (const entry of index.rulepacks) {
        const bytes =
          r.stocked.body !== null && r.stocked.body.sha256 === entry.sha256
            ? r.stocked.body.bytes
            : i.bodies(entry.sha256);
        if (bytes === null) continue;
        const pack = readRulePack(bytes, entry, r.stocked.release);
        if (!pack.ok) continue;
        out.push({
          serial: entry.serial,
          adopted: adopted !== null && adopted.serial === entry.serial && adopted.sha256 === entry.sha256,
          withdrawn: packStanding(index, entry) !== "listed",
          rules: pack.pack.rules,
          changelog: pack.pack.changes.map((c) => c.words),
        });
      }
      return out;
    },
  };
}
