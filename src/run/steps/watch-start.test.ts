import { describe, expect, it } from "vitest";
import { recordKey } from "../../authority/kernel/record.js";
import { bootstrapBaseline, NOT_YET_WATCHING } from "../../state/manifest.js";
import type { AuthorityRun } from "../authority.js";
import type { Composition } from "../composition.js";
import { genesisReadOf, recordedWatchOf, watchingOf } from "./common.js";

// What the run's authority fold says of the install's first genesis, and the watch start the run takes from it.

const T = (min: number) => new Date(Date.parse("2026-11-12T00:00:00Z") + min * 60_000).toISOString();
const END = T(60);

const version = (key: string, at: string, delete_marker = false) => ({
  key,
  version_id: `v-${at}`,
  lm: Date.parse(at),
  delete_marker,
  size: 1,
  etag: "e",
  storage_class: "STANDARD",
  bytes: null,
});

interface Fold {
  readonly status?: "awaiting_genesis" | "folded";
  readonly degraded?: string | null;
  readonly install?: boolean;
  readonly held?: boolean;
  readonly generation?: number;
  readonly hub?: ReturnType<typeof version>[] | null;
  readonly input?: boolean;
}

// A fold as the run holds it: only what the watch start reads.
function fold(o: Fold = {}): AuthorityRun {
  const generation = o.generation ?? 1;
  const install = (o.install ?? true) ? { generation } : null;
  const state = { status: o.status ?? "folded", degraded: o.degraded ?? null, install };
  return {
    state,
    held: { ...state, install: (o.held ?? o.install ?? true) ? { generation } : null },
    ...(o.input === false
      ? {}
      : {
          input: {
            hub: o.hub === undefined ? [version(recordKey(0), T(30)), version(recordKey(1), T(40))] : o.hub,
            bucket: { name: "wardensec-authority", generation },
          },
        }),
  } as unknown as AuthorityRun;
}

const AWAITING = { status: "awaiting_genesis" as const, install: false, hub: [] };

describe("genesisReadOf: the install's first genesis as the run's fold read it", () => {
  it("is position 0's first write when the first generation's fold verified genesis", () => {
    expect(genesisReadOf(fold())).toEqual({ at: T(30) });
    // A later version of position 0 or a delete marker never moves it.
    const hub = [version(recordKey(0), T(45)), version(recordKey(0), T(30)), version(recordKey(0), T(20), true)];
    expect(genesisReadOf(fold({ hub }))).toEqual({ at: T(30) });
  });

  it("is none when the first generation's ledger was read and holds no genesis", () => {
    expect(genesisReadOf(fold(AWAITING))).toBe("none");
  });

  it("is unread when there is no fold, or it read nothing", () => {
    expect(genesisReadOf(null)).toBe("unread");
    expect(genesisReadOf(fold({ input: false }))).toBe("unread");
  });

  it("is unread when the fold is degraded, awaiting or folded", () => {
    expect(genesisReadOf(fold({ degraded: "unread" }))).toBe("unread");
    expect(genesisReadOf(fold({ ...AWAITING, degraded: "unread" }))).toBe("unread");
    expect(genesisReadOf(fold({ degraded: "genesis_mismatch", held: true }))).toBe("unread");
  });

  it("is unread when an empty ledger follows a genesis the run once verified", () => {
    expect(genesisReadOf(fold({ ...AWAITING, held: true }))).toBe("unread");
  });

  it("is unread when the folded state holds no verified genesis or position 0 was not listed", () => {
    expect(genesisReadOf(fold({ install: false, held: false }))).toBe("unread");
    expect(genesisReadOf(fold({ hub: [version(recordKey(1), T(40))] }))).toBe("unread");
    expect(genesisReadOf(fold({ hub: null }))).toBe("unread");
  });

  it("never reads a later generation's genesis: a recovery does not move the watch start", () => {
    expect(genesisReadOf(fold({ generation: 2 }))).toBe("unread");
    expect(genesisReadOf(fold({ ...AWAITING, generation: 2 }))).toBe("unread");
  });
});

describe("watchingOf and recordedWatchOf: one watch start per run", () => {
  const comp = (authority: AuthorityRun | null, watching?: string, siblingWatching?: string | null): Composition =>
    ({
      heads: { status: watching === undefined ? "BOOTSTRAP" : "OK" },
      fullHead: siblingWatching === undefined ? null : { run_id: "r" },
      siblingWatching: siblingWatching ?? null,
      authority,
      baseline:
        watching === undefined
          ? bootstrapBaseline()
          : { ...bootstrapBaseline(), mode: "BASELINE", manifest: { watching_since: watching } },
    }) as unknown as Composition;

  it("a full run before genesis judges nothing it read and records nothing", () => {
    const c = comp(fold(AWAITING));
    expect(watchingOf(c, "full", END)).toBe(NOT_YET_WATCHING);
    expect(recordedWatchOf(c, "full", END)).toBeNull();
  });

  it("a tick and an hourly read genesis and record it; the full run carries it after", () => {
    const tick = comp(fold(), undefined, null);
    expect(watchingOf(tick, "log", END)).toBe(T(30));
    expect(recordedWatchOf(tick, "log", END)).toBe(T(30));
    const hourly = comp(fold(), T(30), null);
    expect(recordedWatchOf(hourly, "log", END)).toBe(T(30));
    const full = comp(fold({ generation: 2 }), T(30));
    expect(watchingOf(full, "full", END)).toBe(T(30));
    expect(recordedWatchOf(full, "full", END)).toBe(T(30));
  });

  it("generation 2 keeps generation 1's recorded start", () => {
    const c = comp(fold({ generation: 2, hub: [version(recordKey(0), T(55))] }), T(30));
    expect(recordedWatchOf(c, "full", END)).toBe(T(30));
    expect(watchingOf(c, "full", END)).toBe(T(30));
  });

  it("a full run carries the start the change checks recorded when its own fold cannot read the ledger", () => {
    const full = comp(fold({ degraded: "unreadable" }), undefined, T(30));
    expect(watchingOf(full, "full", END)).toBe(T(30));
    expect(recordedWatchOf(full, "full", END)).toBe(T(30));
  });

  it("an unread ledger on the install's first run judges from its read end and records nothing", () => {
    const c = comp(null);
    expect(watchingOf(c, "full", END)).toBe(END);
    expect(recordedWatchOf(c, "full", END)).toBeNull();
  });
});
