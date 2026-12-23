import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import type { StateStore } from "../state/s3.js";
import { gateFold } from "./gate-fold.js";
import type { GateContext } from "./lifecycle.js";
import type { StageDeps } from "./steps/common.js";

const held = vi.hoisted(() => ({ fold: null as unknown, lkg: null as unknown }));

vi.mock("./authority.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./authority.js")>()),
  readAndFold: () => Promise.resolve({ state: held.fold }),
  heldLkg: () => Promise.resolve(held.lkg),
}));
vi.mock("./schedule.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./schedule.js")>();
  return { ...real, scheduleOf: () => real.defaultSchedule("unread", "full") };
});
vi.mock("../authority/project.js", () => ({ policyView: () => ({}) }));
vi.mock("../config/ledger-policy.js", () => ({ ledgerPolicy: () => ({ policy: null }) }));

function state(id: string, degraded: string | null): FoldState {
  const credential = { credential_id: id, state: "live", alg: -7, spki: "AAAA", label: null, key_class: "synced" };
  return {
    status: "folded",
    degraded,
    freezes: [],
    roster: { keepers: [{ keeper_id: "k1", state: "confirmed", credentials: [{ ...credential, enrolled_seq: 0 }] }] },
  } as unknown as FoldState;
}

const ctx = {
  run: {
    config: { config: { instance_id: "i", authority: { generation: 1 }, scan: { profile: "full" } } },
    clock: { now: () => 0 },
    home_region: "us-east-1",
  },
  log: silentLog,
  broker: { hub: () => Promise.resolve({ account: "111111111111" }) },
} as unknown as GateContext;

async function keysOf(fold: FoldState, lkg: FoldState | null): Promise<string[]> {
  held.fold = fold;
  held.lkg = lkg;
  const sources = () => ({}) as never;
  const f = await gateFold(ctx, {} as StageDeps, {} as StateStore, sources);
  return f.keeperKeys.map((k) => k.id);
}

describe("gateFold hands the gate the roster's signing keys", () => {
  it("takes a clean fold's keys", async () => {
    expect(await keysOf(state("now", null), null)).toEqual(["now"]);
  });

  it("takes the last known good's keys when the fold is degraded", async () => {
    expect(await keysOf(state("now", "gap"), state("lkg", null))).toEqual(["lkg"]);
  });

  it("takes none from a degraded fold with no last known good", async () => {
    expect(await keysOf(state("now", "gap"), null)).toEqual([]);
  });
});
