import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Transport } from "../awslite/http.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { BootstrapEstate } from "../testing/__fixtures__/fake-estate.js";
import { CONTEXT, ENV, HeadWorld, POOL, startingValues } from "./__fixtures__/head-world.js";
import { FACT_PARAMETERS } from "./api.js";
import { invokeGate } from "./handler.js";
import { BOOTSTRAP_WINDOW_MS } from "./mode.js";

const HOUR = 3_600_000;
const CREATED = new Date("2026-10-05T10:00:00Z").getTime();
const LAPSED = CREATED + BOOTSTRAP_WINDOW_MS + HOUR;
type Reply = Record<string, unknown>;

beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

function invoke(w: HeadWorld, payload: Reply, at: number, transport: Transport = w.transport, ecs = false) {
  return invokeGate(
    payload,
    CONTEXT,
    {
      ...ENV,
      ...(ecs ? { HOSTING: "ecs", CLUSTER_ARN: "" } : {}),
      AUTHORITY_BUCKET: w.live("gate").AuthorityBucket ?? "",
    },
    { transport, allowTestRoots: true, builtInRoot: FIXTURE_ROOT_1, now: () => at, sleep: () => Promise.resolve() },
  ) as Promise<Reply>;
}

function estate() {
  const e = new BootstrapEstate(CREATED);
  const carried = (over: Record<string, string> = {}) =>
    Object.fromEntries(
      Object.entries({ ...e.world.live("gate"), GateBootstrap: "no", ...over }).filter(
        ([key]) => !FACT_PARAMETERS.includes(key),
      ),
    );
  const plan = (stack: string, keeper_params: Record<string, string>, at = LAPSED) =>
    invoke(e.world, { op: "plan", release_sha256: e.releaseSha256, index_chain: [], stack, keeper_params }, at);
  return { e, carried, plan };
}

const codes = (value: Reply) =>
  (value.ok === true
    ? ((value.plan as { refusals: { code: string }[] }).refusals ?? [])
    : ((value.refusals as { code: string }[]) ?? [])
  ).map(({ code }) => code);

describe("before founding", () => {
  it("refuses every other pre-genesis plan once 72 hours have passed", async () => {
    const { e, plan, carried } = estate();
    expect(codes(await plan("wardensec-hub", {}))).toEqual(["GATE_BOOTSTRAP_CLOSED"]);
    expect(codes(await plan("wardensec-cluster", {}))).toEqual(["GATE_BOOTSTRAP_CLOSED"]);
    // The gate stack, but holding the window open.
    expect(codes(await plan("wardensec-gate", carried({ GateBootstrap: "yes" })))).toContain("GATE_REQUEST_INVALID");
    // The narrowing with one more change: what A06c would set, and an owner address.
    expect(codes(await plan("wardensec-gate", carried({ NodeRoleArn: "arn:aws:iam::111122223333:role/x" })))).toContain(
      "GATE_REQUEST_INVALID",
    );
    expect(codes(await plan("wardensec-gate", carried({ OwnerEmail: "other@example.com" })))).toContain(
      "GATE_REQUEST_INVALID",
    );
    // A live parameter not carried.
    const short = carried();
    delete short.ClusterName;
    expect(codes(await plan("wardensec-gate", short))).toContain("GATE_REQUEST_INVALID");
    expect(e.world.live("gate").GateBootstrap).toBe("yes");
    expect(e.world.changeSets.size).toBe(0);
  });

  it("answers without a refusal on expected expiry and leaves the stack to the approved setup session", async () => {
    const { e } = estate();
    const out = await invoke(e.world, { op: "sweep" }, LAPSED);
    expect(out).toEqual({ ok: true, op: "sweep", reverts: [], issues: [] });
    expect(e.world.live("gate").GateBootstrap).toBe("yes");
    expect(e.world.executed).toEqual([]);
    expect(e.world.changeSets.size).toBe(0);
  });

  it("does nothing before the bootstrap window expires", async () => {
    const { e } = estate();
    expect(await invoke(e.world, { op: "sweep" }, CREATED + HOUR)).toEqual({
      ok: true,
      op: "sweep",
      reverts: [],
      issues: [],
    });
    expect(e.world.changeSets.size).toBe(0);
  });

  it("refuses a direct apply even when the request names the original Gate stack plan", async () => {
    const { e } = estate();
    const out = await invoke(e.world, { op: "apply", plan_sha256: "a".repeat(64) }, LAPSED);
    expect(out.ok).toBe(false);
    expect(e.world.executed).toEqual([]);
    expect(e.world.deletedStacks).toEqual([]);
  });
});

describe("after founding", () => {
  it.each([false, true])(
    "asks the applier for bootstrap closure without sending a stack mutation (ECS %s)",
    async (ecs) => {
      const world = new HeadWorld();
      const live = { ...(ecs ? { Hosting: "ecs", ClusterName: "", ClusterArn: "" } : {}) };
      world.stack("hub", startingValues("hub", live));
      world.stack("edge", startingValues("edge"), { UserPoolId: POOL });
      world.stack(
        "gate",
        startingValues("gate", { ...live, GateBootstrap: "yes", AuthorityBucket: ENV.AUTHORITY_BUCKET }),
      );
      world.genesis({ license: false });
      world.storedIndex();
      const submitted: unknown[] = [];
      const gate = world.stacks.get("wardensec-gate");
      if (!gate) throw new Error("missing gate fixture");
      const transport: Transport = (request) => {
        if (request.path.endsWith("/wardensec-applier/invocations")) {
          submitted.push(JSON.parse(request.body.toString()));
          world.live("gate").GateBootstrap = "no";
          gate.status = "UPDATE_IN_PROGRESS";
          return Promise.resolve({ status: 200, headers: {}, body: Buffer.from('{"ok":true}') });
        }
        return world.transport(request);
      };
      const result = await invoke(world, { op: "sweep" }, world.L.t + HOUR, transport, ecs);
      expect(result).toMatchObject({
        ok: true,
        reverts: [{ params: ["GateBootstrap"], applied: false }],
        issues: expect.arrayContaining([expect.objectContaining({ code: "GATE_EXECUTE_PENDING" })]),
      });
      expect(submitted).toEqual([{ op: "close-bootstrap" }]);
      expect(world.live("gate").GateBootstrap).toBe("no");
      expect(world.changeSets.size).toBe(0);
      expect(world.executed).toEqual([]);
      expect(world.deletedStacks).toEqual([]);
      gate.status = "UPDATE_COMPLETE";
      await invoke(world, { op: "sweep" }, world.L.t + 2 * HOUR, transport, ecs);
      expect(submitted).toHaveLength(1);
    },
  );
});
