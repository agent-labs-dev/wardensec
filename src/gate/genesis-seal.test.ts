import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { sealSnapshot } from "../console/authority/genesis.js";
import { roleFor } from "../console/roles.js";
import type { ConsoleGenesis } from "../console/types.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { SETUP_CODE } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { CONTEXT, ENV, HeadWorld, POOL, startingValues } from "./__fixtures__/head-world.js";
import type { GateResponse } from "./api.js";
import { invokeGate } from "./handler.js";

// A11 rendered the console's snapshot while the hub held commitment X; A06b drew new words and moved the
// hub's parameter and tag to Y; genesis was signed with Y's words. The console now stamps the sealed GenesisCommitment
// from the commitment it checks against the tag, the kernel refuses a seal that is not genesis's own, and the bell never
// plans a seal back. Proven over the gate's real handler on the head world.

// The world's genesis carries a licence signed with the test key.
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const MIN = 60_000;
const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
const X = "934a72e7".padEnd(64, "0");
const Y = setupCommitment(SETUP_CODE) as string;
const FOUNDER_HMAC = "a".repeat(64);
type Param = { stack: string; name: string; value_sha256: string; shown: string };

let lines: string[] = [];
beforeEach(() => {
  lines = [];
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
    lines.push(String(chunk));
    return true;
  });
});
afterEach(() => vi.restoreAllMocks());
const logged = (msg: string) => lines.map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => l.msg === msg);

/** The console's env as A11 rendered it, before A06b: the hub's GenesisCommitment is X. */
const staleRender = (params: Json[]): Param[] =>
  (params as Param[]).map((p) =>
    p.stack === "hub" && p.name === "GenesisCommitment" ? { ...p, value_sha256: sha(X), shown: X } : p,
  );

/** What the console's draft signs from that env: the seal stamped from the commitment the tag holds. */
const drafted = (params: Json[]): Json[] => {
  const stale = staleRender(params);
  const first = stale.find((p) => p.stack === "edge" && p.name === "FirstOperatorEmail")?.shown ?? "";
  const install = { founderEmail: first.toLowerCase(), generation: 1, params: stale } as unknown as ConsoleGenesis;
  const out = sealSnapshot(install, Y);
  if (out === null) throw new Error("the draft refused the render");
  return out as unknown as Json[];
};

function world(snapshot: ((params: Json[]) => Json[]) | null, GateBootstrap = "no") {
  const w = new HeadWorld();
  // A06b has run: the hub's parameter and the role's tag are Y.
  w.stack("hub", startingValues("hub", { ProxiedRegions: "eu-west-1", GenesisCommitment: Y }));
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL });
  w.stack("gate", startingValues("gate", { GateBootstrap, AuthorityBucket: ENV.AUTHORITY_BUCKET }));
  w.genesis(snapshot === null ? {} : { snapshot });
  let seed = 0;
  const call = (event: unknown, at = w.L.t + MIN) =>
    invokeGate(event, CONTEXT, ENV, {
      transport: w.transport,
      allowTestRoots: true,
      builtInRoot: FIXTURE_ROOT_1,
      now: () => at,
      random: (n) => {
        seed += 1;
        return new Uint8Array(n).fill(seed % 251);
      },
      sleep: () => Promise.resolve(),
    }) as Promise<GateResponse>;
  return { w, call };
}

describe("a genesis signed after A06b moved the commitment", () => {
  it("seals Y, and the reconcile leaves the tag and the hub at Y; the fold is whole and the founder is keeper", async () => {
    const { w, call } = world(drafted);
    await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: w.indexChain,
      stack: "wardensec-hub",
      keeper_params: {},
    });
    const r = await call({ op: "reconcile" });
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(JSON.stringify(r.notices)).not.toContain("GenesisCommitment");
    expect(w.live("hub").GenesisCommitment).toBe(Y);
    expect(w.executed.filter((c) => c.params.GenesisCommitment === X)).toEqual([]);
    const state = fold(w.L.input(), w.L.now());
    expect(state.degraded).toBeNull();
    expect(state.status).toBe("folded");
    expect(roleFor(state, FOUNDER_HMAC, "founder@example.com", w.L.t)).toBe("keeper");
    // The next reconcile reads the tag the hub's change sets left: still Y, so the gate's own fold stays whole.
    const again = await call({ op: "reconcile" }, w.L.t + 20 * MIN);
    expect(again).toMatchObject({ ok: true, op: "reconcile" });
    expect(w.commitmentTag).toBe(Y);
    expect(logged("install_gate.fold_degraded")).toEqual([]);
  });

  it("recognizes the founding keeper while the live bootstrap marker is still yes", async () => {
    const { w, call } = world(drafted, "yes");
    expect(await call({ op: "status" })).toMatchObject({ ok: true, mode: "post_genesis" });
    expect(w.live("gate").GateBootstrap).toBe("yes");
    const state = fold(w.L.input(), w.L.now());
    expect(state.degraded).toBeNull();
    expect(roleFor(state, FOUNDER_HMAC, "founder@example.com", w.L.t)).toBe("keeper");
  });

  it("never lands the stale seal: the gate refuses and names why", async () => {
    const { w, call } = world(staleRender);
    const r = await call({ op: "reconcile" });
    expect(r).toMatchObject({ ok: false, op: "reconcile", refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    expect(r.ok ? "" : r.refusals[0]?.detail).toContain("seal_commitment_mismatch");
    // Nothing was planned: the hub keeps Y.
    expect(w.live("hub").GenesisCommitment).toBe(Y);
    expect(fold(w.L.input(), w.L.now()).degraded_cause).toBe("seal_commitment_mismatch");
  });

  it("logs a degraded fold's cause and the three commitment prints, hashed, never a commitment", async () => {
    // The tag is not this genesis's: the fold degrades past the mode check, so the reconcile folds and says why.
    const { w, call } = world(drafted);
    await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: w.indexChain,
      stack: "wardensec-hub",
      keeper_params: {},
    });
    w.commitmentTag = X;
    const r = await call({ op: "reconcile" });
    const detail = r.ok ? "" : (r.refusals[0]?.detail ?? "");
    const y = sha(Y).slice(0, 12);
    expect(detail).toContain("commitment_mismatch");
    expect(detail).toContain(`live ${sha(X).slice(0, 12)}, genesis ${y}, snapshot ${y}`);
    expect(detail).not.toContain(Y);
    expect(logged("install_gate.fold_degraded")).toContainEqual(
      expect.objectContaining({
        degraded_cause: "commitment_mismatch",
        live_sha256: sha(X).slice(0, 12),
        genesis_sha256: y,
        snapshot_sha256: y,
      }),
    );
  });

  it("reports a seal moved after genesis as GATE_SEAL_DRIFT under its own label, and never plans it back", async () => {
    const { w, call } = world(drafted);
    await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: w.indexChain,
      stack: "wardensec-hub",
      keeper_params: {},
    });
    await call({ op: "reconcile" });
    w.live("hub").GenesisCommitment = X;
    const before = w.executed.length;
    const r = await call({ op: "reconcile" }, w.L.t + 20 * MIN);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(r.notices).toContainEqual({
      code: "GATE_SEAL_DRIFT",
      detail: expect.stringContaining("hub.GenesisCommitment"),
    });
    expect(r.notices.filter((n) => n.code === "GATE_DRIFT" && n.detail.includes("GenesisCommitment"))).toEqual([]);
    expect(w.live("hub").GenesisCommitment).toBe(X);
    expect(w.executed.slice(before).filter((c) => c.params.GenesisCommitment === Y)).toEqual([]);
    expect(logged("install_gate.drift")).toContainEqual(
      expect.objectContaining({ code: "GATE_SEAL_DRIFT", param: "hub.GenesisCommitment" }),
    );
  });
});
