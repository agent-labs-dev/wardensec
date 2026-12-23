import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { CONTEXT, ENV, HeadWorld, startingValues } from "./__fixtures__/head-world.js";
import type { GateResponse } from "./api.js";
import { type AuthorityListing, gateMode, modeRules } from "./genesis.js";
import { invokeGate } from "./handler.js";

// (wiring audit 2, B2): an empty AUTHORITY_BUCKET is not proof that no genesis exists. Until A06c sets it, the gate
// lists its install's first-generation authority bucket by name; a genesis there makes it degraded, never pre-genesis,
// so it never takes a keeper value on the installer's authority once a genesis exists.

const G = "9".repeat(64);
const BUCKET = "wardensec-authority-111122223333-abcd2345-g01";
const none: AuthorityListing = { read: true, genesis: null };
const founded: AuthorityListing = { read: true, genesis: { hash: G, authority_bucket: BUCKET } };

beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

describe("a gate whose stack has not learnt the hub", () => {
  it("is pre-genesis only while its first authority bucket holds no genesis", () => {
    const vars = { genesisHash: "", authorityBucket: "" };
    expect(gateMode(vars, null, null)).toEqual({ mode: "pre_genesis" });
    expect(gateMode(vars, null, none)).toEqual({ mode: "pre_genesis" });
    expect(gateMode(vars, null, founded)).toMatchObject({ mode: "degraded", code: "GATE_FOLD_DEGRADED" });
    expect(gateMode(vars, null, { read: false })).toMatchObject({ mode: "degraded" });
  });

  it("never takes keeper values on the installer's authority once any listing shows a genesis", () => {
    expect(modeRules({ mode: "pre_genesis" })).toEqual({ keeperParams: "pre_genesis", adoption: false });
    expect(modeRules({ mode: "pre_genesis" }, [none, null])).toEqual({ keeperParams: "pre_genesis", adoption: false });
    expect(modeRules({ mode: "pre_genesis" }, [founded])).toEqual({ keeperParams: "signed", adoption: true });
  });

  it("refuses installer-authority parameters when the ledger holds a genesis and the stack says pre-genesis", async () => {
    const w = new HeadWorld();
    w.stack("hub", startingValues("hub"));
    w.genesis();
    const env = { ...ENV, AUTHORITY_BUCKET: "" };
    const call = (event: unknown) =>
      invokeGate(event, CONTEXT, env, {
        transport: w.transport,
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
      }) as Promise<GateResponse>;
    expect(await call({ op: "status" })).toMatchObject({ ok: true, mode: "degraded", genesis_hash: null });
    const plan = { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-hub", keeper_params: {} };
    expect(await call(plan)).toMatchObject({ ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    expect(w.operations().filter((o) => o === "CreateChangeSet")).toEqual([]);
  });

  it("is pre-genesis while the install's authority bucket does not exist yet", async () => {
    const w = new HeadWorld();
    const env = { ...ENV, AUTHORITY_BUCKET: "", INSTALL_ID: "zzzz2345" };
    const r = await invokeGate({ op: "status" }, CONTEXT, env, {
      transport: w.transport,
      allowTestRoots: true,
      builtInRoot: FIXTURE_ROOT_1,
    });
    expect(r).toMatchObject({ ok: true, op: "status", mode: "pre_genesis", genesis_hash: null, adopted: null });
  });
});
