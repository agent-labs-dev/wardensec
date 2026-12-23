import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { ProofOrderView } from "../../authority/kernel/kinds/proof.js";
import { measured, request, signedOrder } from "../__fixtures__/run-request.js";
import { HUB, INSIDE, RUN } from "../__fixtures__/scope.js";
import { FIXTURE_AT_MS, fixtureEnvelope, fixtureStatement } from "../__fixtures__/vectors.js";
import { attestorKeys } from "../attestor-fn.js";
import { ATTESTOR_FUNCTION, RUNNER_FUNCTION, STOP_FUNCTION } from "../module/names.js";
import { buildPlan, type Launch, launchFor, launchText, preflight } from "../run-plan.js";
import { memoryStore, type Observed, RunState, runTick } from "../runner/tick.js";
import { canonicalJson, publicView, statementSha256 } from "../statement.js";
import { recordStop } from "../stop-fn.js";
import { verifyWdproof } from "../verify.js";
import {
  type ClientPorts,
  headlineLines,
  type LaunchItem,
  launch,
  launchState,
  MODULE_FUNCTIONS,
  type ModuleFunction,
  ProofClientError,
  ProofLogRefusal,
  personStop,
  publish,
  type RunTable,
  score,
  sealedKey,
  span,
  status,
  statusOf,
  stop,
  teardown,
  wdproofKey,
  withdraw,
} from "./runner-client.js";

// The runner client over fake ports: an in-memory run-state table, module functions the test plays (the runner as a
// real tick over that table), an in-memory records bucket, a Proof log that records what it is sent, and local files
// in a map. Nothing here talks to AWS or the network.

const plan = buildPlan(request(), preflight(request(), measured()));
const BODY = "b".repeat(64);
const LAUNCH: Launch = launchFor(signedOrder(plan), BODY, plan);
const BUCKET = `wardensec-proof-${HUB}-us-east-1`;

type Handler = (payload: Readonly<Record<string, unknown>>) => Promise<unknown>;

interface Harness {
  p: ClientPorts;
  table: RunTable;
  launches: Map<string, LaunchItem>;
  invoked: { fn: ModuleFunction; payload: Readonly<Record<string, unknown>> }[];
  posted: { path: string; body: string }[];
  records: Map<string, Uint8Array>;
  files: Map<string, Uint8Array>;
  touched: Set<string>;
  clock: { now: number };
}

function harness(
  fns: Partial<Record<ModuleFunction, Handler>> = {},
  o: { log?: (path: string, body: string) => { status: number; body: string }; strict?: boolean } = {},
): Harness {
  const store = memoryStore();
  const launches = new Map<string, LaunchItem>();
  const touched = new Set<string>();
  const table: RunTable = {
    get: (r) => {
      touched.add("table");
      return store.get(r);
    },
    put: (s, e) => {
      touched.add("table");
      return store.put(s, e);
    },
    getLaunch: (r) => {
      touched.add("table");
      return Promise.resolve(launches.get(r) ?? null);
    },
    putLaunch: (r, l) => {
      touched.add("table");
      if (launches.has(r)) return Promise.resolve(false);
      launches.set(r, { ...l, handed_at: null });
      return Promise.resolve(true);
    },
    markHanded: (r, sha, at) => {
      const h = launches.get(r);
      if (h === undefined || h.sha256 !== sha || h.handed_at !== null) return Promise.resolve(false);
      launches.set(r, { ...h, handed_at: at });
      return Promise.resolve(true);
    },
  };
  const clock = { now: Date.parse(INSIDE) };
  const invoked: Harness["invoked"] = [];
  const posted: Harness["posted"] = [];
  const records = new Map<string, Uint8Array>();
  const files = new Map<string, Uint8Array>();
  // The runner by default: one real tick over the table that sees nothing and does nothing.
  const runner: Handler = async (payload) =>
    await runTick({
      store: table,
      run: String(payload.run),
      now: () => new Date(clock.now),
      observe: () => Promise.resolve({}),
      act: () => Promise.resolve(),
    });
  const handlers: Record<ModuleFunction, Handler> = {
    [RUNNER_FUNCTION]: runner,
    [STOP_FUNCTION]: (payload) =>
      Promise.resolve({ run: payload.run, outcome: "stopped", changed: {}, incomplete: [] }),
    [ATTESTOR_FUNCTION]: () => Promise.reject(new Error("the attestor was not expected")),
    ...fns,
  };
  const p: ClientPorts = {
    table,
    invoke: {
      invoke: async (fn, payload) => {
        touched.add(`invoke ${fn}`);
        invoked.push({ fn, payload });
        return await handlers[fn](payload);
      },
    },
    records: {
      bucket: BUCKET,
      get: (key) => {
        touched.add("records");
        return Promise.resolve(records.get(key) ?? null);
      },
    },
    log: {
      post: (path, body) => {
        touched.add("log");
        posted.push({ path, body });
        return Promise.resolve(
          o.log?.(path, body) ?? { status: 201, body: JSON.stringify({ slug: "abc", log_index: 3 }) },
        );
      },
    },
    local: {
      read: (path) => {
        touched.add("local");
        return files.get(path) ?? null;
      },
      writeNew: (path, bytes) => {
        touched.add("local");
        if (files.has(path)) throw new Error(`${path} exists`);
        files.set(path, Uint8Array.from(bytes));
      },
    },
    now: () => clock.now,
    sleep: () => Promise.resolve(),
  };
  return { p, table, launches, invoked, posted, records, files, touched, clock };
}

// ---------------------------------------------------------------------------------------------------------------

describe("launch: the checked Launch and a new run state, written once, then the runner", () => {
  it("writes the launch and the run's first state, invokes the runner with the run alone, and marks it taken", async () => {
    const h = harness();
    const out = await launch(h.p, LAUNCH);
    expect(out).toEqual({ run: RUN, stacks: LAUNCH.stacks.length, resumed: false });
    const item = h.launches.get(RUN);
    expect(item?.text).toBe(launchText(LAUNCH));
    expect(item?.handed_at).toBe(INSIDE.replace("Z", ".000Z"));
    expect(h.invoked).toEqual([{ fn: RUNNER_FUNCTION, payload: { run: RUN } }]);
    const st = await h.table.get(RUN);
    // The runner's tick moved it on from the state the client wrote (version 0).
    expect(st?.version).toBe(1);
    expect(st?.state.scope).toEqual({
      accounts: [...LAUNCH.order.scope.accounts],
      planted: [...LAUNCH.planted],
      clusters: [{ account: HUB, region: "us-east-1", name: "payments" }],
    });
    // Proof-Stop fences the accounts the arena plants in: its footholds', flags' and clusters', all in scope.
    expect(LAUNCH.planted.length).toBeGreaterThan(0);
    expect(LAUNCH.planted.every((a) => LAUNCH.order.scope.accounts.includes(a))).toBe(true);
    await expect(launch(h.p, { ...LAUNCH, planted: ["999999999999"] })).rejects.toThrow(/outside the order's scope/);
    expect(st?.state.ceiling_usd).toBe(LAUNCH.order.ceiling_usd_cents / 100);
    expect(st?.state.window).toEqual({ start: LAUNCH.order.not_before, end: LAUNCH.order.expires });
    expect(launchState(LAUNCH).phase).toBe("ordered");
    expect(launchState(LAUNCH).lake_line_cents).toBe(LAUNCH.order.lake_line_cents);
  });

  it("refuses a second launch of the same run and leaves the run as the runner left it", async () => {
    const h = harness();
    await launch(h.p, LAUNCH);
    const before = await h.table.get(RUN);
    await expect(launch(h.p, LAUNCH)).rejects.toThrow(/already launched/);
    expect(await h.table.get(RUN)).toEqual(before);
    expect(h.invoked.filter((i) => i.fn === RUNNER_FUNCTION)).toHaveLength(1);
  });

  it("refuses a launch of the run from another order", async () => {
    const h = harness();
    await launch(h.p, LAUNCH);
    await expect(launch(h.p, { ...LAUNCH, order_body_sha256: "c".repeat(64) })).rejects.toThrow(/another order/);
  });

  it("resumes a launch the runner never took: same launch, state kept, the runner invoked again", async () => {
    let fail = true;
    const h = harness({
      [RUNNER_FUNCTION]: () => (fail ? Promise.reject(new Error("throttled")) : Promise.resolve({ wrote: true })),
    });
    await expect(launch(h.p, LAUNCH)).rejects.toThrow(/did not take it \(throttled\); run the same launch again/);
    expect(h.launches.get(RUN)?.handed_at).toBeNull();
    const written = await h.table.get(RUN);
    fail = false;
    expect(await launch(h.p, LAUNCH)).toMatchObject({ resumed: true });
    expect(await h.table.get(RUN)).toEqual(written);
    expect(h.launches.get(RUN)?.handed_at).not.toBeNull();
    await expect(launch(h.p, LAUNCH)).rejects.toThrow(/already launched/);
  });

  it("does not resume over a state another launch wrote", async () => {
    const h = harness({ [RUNNER_FUNCTION]: () => Promise.reject(new Error("throttled")) });
    await expect(launch(h.p, LAUNCH)).rejects.toThrow(/did not take it/);
    const cur = await h.table.get(RUN);
    await h.table.put({ ...(cur?.state as RunState), ceiling_usd: 9999 }, cur?.version ?? null);
    await expect(launch(h.p, LAUNCH)).rejects.toThrow(/state is not this launch's/);
    expect(h.invoked).toHaveLength(1);
  });

  it("never resets a run state it did not write", async () => {
    const h = harness();
    await h.table.put(launchState(LAUNCH), null);
    await expect(launch(h.p, LAUNCH)).rejects.toThrow(/already has a run state/);
    expect(h.invoked).toEqual([]);
  });

  it("refuses a launch outside its window or its scope before writing anything", async () => {
    const late = harness();
    late.clock.now = Date.parse(LAUNCH.order.expires);
    await expect(launch(late.p, LAUNCH)).rejects.toThrow(/window has closed/);
    const wide = harness();
    const stacks = [{ ...LAUNCH.stacks[0], account: "999999999999" }] as Launch["stacks"];
    await expect(launch(wide.p, { ...LAUNCH, stacks })).rejects.toThrow(/outside the order's scope/);
    expect([...late.touched, ...wide.touched]).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe("stop: recorded and sent to Proof-Stop, with no ledger read and no signature", () => {
  it("records the person's stop and invokes Proof-Stop directly, touching nothing else", async () => {
    const h = harness();
    await h.table.put(launchState(LAUNCH), null);
    const out = await stop(h.p, RUN, "keeper-1");
    expect(out).toEqual({ run: RUN, recorded: true, outcome: "stopped", incomplete: [] });
    expect(h.invoked).toEqual([
      { fn: STOP_FUNCTION, payload: { run: RUN, by: "person", reason: "stopped by keeper-1" } },
    ]);
    const st = (await h.table.get(RUN))?.state;
    expect(st?.phase).toBe("stopping");
    expect(st?.stop).toEqual({ by: "person", reason: "stopped by keeper-1", at: new Date(h.clock.now).toISOString() });
    // The ports a stop reaches: the run-state table and Proof-Stop. No ledger, records, log or file.
    expect([...h.touched].sort()).toEqual([`invoke ${STOP_FUNCTION}`, "table"]);
  });

  it("writes the same record Proof-Stop writes", () => {
    const s = launchState(LAUNCH);
    const at = new Date(Date.parse(INSIDE));
    expect(personStop(s, "stopped by keeper-1", at.toISOString())).toEqual(
      recordStop(s, { run: RUN, by: "person", reason: "stopped by keeper-1" }, at),
    );
    expect(personStop({ ...s, phase: "teardown" }, "x", at.toISOString())).toBeNull();
  });

  it("still invokes Proof-Stop when the table cannot be written, and when the run has no state", async () => {
    const h = harness();
    h.p = {
      ...h.p,
      table: { ...h.table, get: () => Promise.reject(new Error("AccessDenied")) },
    };
    expect(await stop(h.p, RUN, "keeper-1")).toMatchObject({ recorded: false, outcome: "stopped" });
    const none = harness({
      [STOP_FUNCTION]: async () => ({ run: RUN, outcome: "no-such-run", changed: {}, incomplete: [] }),
    });
    expect(await stop(none.p, RUN, "keeper-1")).toEqual({
      run: RUN,
      recorded: false,
      outcome: "no-such-run",
      incomplete: [],
    });
    expect(none.invoked.map((i) => i.fn)).toEqual([STOP_FUNCTION]);
  });

  it("carries what Proof-Stop could not session cutoff, and refuses an answer that leaves it out", async () => {
    const left = ["account 210987654321: AccessDenied"];
    const h = harness({
      [STOP_FUNCTION]: async () => ({ run: RUN, outcome: "stopped", changed: {}, incomplete: left }),
    });
    expect(await stop(h.p, RUN, "keeper-1")).toMatchObject({ outcome: "stopped", incomplete: left });
    const silent = harness({ [STOP_FUNCTION]: async () => ({ run: RUN, outcome: "stopped", changed: {} }) });
    await expect(stop(silent.p, RUN, "keeper-1")).rejects.toThrow("Proof-Stop's answer is not one it gives");
  });

  it("says the stop is recorded when Proof-Stop does not answer", async () => {
    const h = harness({
      [STOP_FUNCTION]: () => Promise.reject(new Error("timeout")),
    });
    await h.table.put(launchState(LAUNCH), null);
    await expect(stop(h.p, RUN, "keeper-1")).rejects.toThrow(
      /Proof-Stop did not answer for run r7k2m9q4 \(timeout\); the stop is recorded/,
    );
    expect((await h.table.get(RUN))?.state.phase).toBe("stopping");
  });

  it("refuses a run id or a name it cannot print", async () => {
    const h = harness();
    await expect(stop(h.p, "R7", "keeper-1")).rejects.toThrow(ProofClientError);
    await expect(stop(h.p, RUN, "approver\n\u001b[2J")).rejects.toThrow(/printable/);
    expect(h.invoked).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe("status: the run state as lines", () => {
  const fx = JSON.parse(readFileSync(new URL("./__fixtures__/status.json", import.meta.url), "utf8")) as {
    cases: { name: string; now: string; state: unknown; lines: string[] }[];
  };

  for (const c of fx.cases)
    it(`prints the fixture's lines: ${c.name}`, () => {
      const s = RunState.parse(c.state);
      const out = statusOf(s, Date.parse(c.now));
      expect(out.run).toBe(s.run);
      expect(out.state).toBe(s.phase);
      expect(out.lines).toEqual(c.lines);
    });

  it("names a stop whose session cutoff did not finish, and what failed", () => {
    const s = RunState.parse({
      ...launchState(LAUNCH),
      phase: "teardown",
      stop: { by: "person", reason: "stopped by keeper-1", at: "2026-11-02T10:00:00Z" },
      stopped_at: "2026-11-02T10:00:05Z",
      stop_incomplete: ["account 222222222222: AccessDenied"],
      safety_breach: true,
    });
    expect(statusOf(s, Date.parse("2026-11-02T10:01:00Z")).lines).toContain(
      "kill switch: the session cutoff did not finish (account 222222222222: AccessDenied); teardown removes what it can " +
        "reach and the lister names what is left",
    );
  });

  it("reads the table, and says so when the run was never launched", async () => {
    const h = harness();
    await expect(status(h.p, RUN)).rejects.toThrow(/never launched/);
    await h.table.put(launchState(LAUNCH), null);
    expect((await status(h.p, RUN)).state).toBe("ordered");
    expect([...h.touched]).toEqual(["table"]);
  });

  it("spans time in hours, minutes and seconds", () => {
    expect(span(3_725_000)).toBe("1h 02m");
    expect(span(125_000)).toBe("2m 05s");
    expect(span(9_400)).toBe("9s");
    expect(span(-5)).toBe("0s");
  });
});

// ---------------------------------------------------------------------------------------------------------------

/** The runner as tick.ts runs it, over what each phase sees next: stopped, torn down, then the listers given. */
function tearingRunner(h: () => Harness, listers: Observed["lister"][]): Handler {
  return async (payload) =>
    await runTick({
      store: h().table,
      run: String(payload.run),
      now: () => new Date(h().clock.now),
      observe: (s) => {
        h().clock.now += 60_000;
        if (s.phase === "stopping") return Promise.resolve({ stopped: true });
        if (s.phase === "teardown") return Promise.resolve({ torn_down: true });
        if (s.phase === "listing") return Promise.resolve({ lister: listers.shift() ?? null });
        return Promise.resolve({});
      },
      act: () => Promise.resolve(),
    });
}

describe("teardown: stop if live, then poll until a lister finds nothing left", () => {
  const STORE = "arn:aws:cloudtrail:us-east-1:111122223333:eventdatastore/abc";

  it("stops a live run, then returns held-only when the lister finds only stores in AWS's 7-day hold", async () => {
    let h: Harness;
    h = harness({ [RUNNER_FUNCTION]: tearingRunner(() => h, [{ clean: true, left: [], held: [STORE] }]) });
    await h.table.put({ ...launchState(LAUNCH), phase: "running" }, null);
    const out = await teardown(h.p, RUN, { by: "keeper-1", intervalMs: 0 });
    expect(out.outcome).toBe("held-only");
    expect(out.lister.held).toEqual([STORE]);
    expect(h.invoked.filter((i) => i.fn === STOP_FUNCTION)).toEqual([
      { fn: STOP_FUNCTION, payload: { run: RUN, by: "person", reason: "stopped by keeper-1" } },
    ]);
    expect((await h.table.get(RUN))?.state.phase).toBe("ended");
  });

  it("goes round again when a lister finds something, and returns clean on the clean one", async () => {
    let h: Harness;
    h = harness({
      [RUNNER_FUNCTION]: tearingRunner(
        () => h,
        [
          { clean: false, left: ["arn:aws:iam::444455556666:role/wardensec-proof/x"], held: [] },
          { clean: true, left: [], held: [] },
        ],
      ),
    });
    await h.table.put({ ...launchState(LAUNCH), phase: "stopping", stopped_at: INSIDE }, null);
    const out = await teardown(h.p, RUN, { by: "keeper-1", intervalMs: 0 });
    expect(out.outcome).toBe("clean");
    // Not live: no second stop.
    expect(h.invoked.some((i) => i.fn === STOP_FUNCTION)).toBe(false);
  });

  it("says where it got to when the lister never comes back clean", async () => {
    let h: Harness;
    const left = { clean: false, left: ["x"], held: [] };
    h = harness({
      [RUNNER_FUNCTION]: tearingRunner(
        () => h,
        Array.from({ length: 20 }, () => left),
      ),
    });
    await h.table.put({ ...launchState(LAUNCH), phase: "teardown" }, null);
    await expect(teardown(h.p, RUN, { by: "keeper-1", polls: 4, intervalMs: 0 })).rejects.toThrow(
      /teardown has not finished: phase .*, the last lister found 1 left behind/,
    );
  });

  it("refuses a run that was never launched", async () => {
    const h = harness();
    await expect(teardown(h.p, RUN, { by: "keeper-1" })).rejects.toThrow(/nothing to tear down/);
    expect(h.invoked).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------

const STATEMENT = fixtureStatement();
const FILE = Buffer.from(JSON.stringify(publicView(fixtureEnvelope())), "utf8");
const SHA = statementSha256(STATEMENT);

function orderView(over: Partial<ProofOrderView> = {}): ProofOrderView {
  return {
    seq: 41,
    body_sha256: STATEMENT.order.seal_of,
    author: "keeper-1",
    effective_at: FIXTURE_AT_MS,
    order: { ...signedOrder(plan), run_id: RUN },
    ended_at: null,
    sealed: null,
    ...over,
  };
}

/** The attestor's seal as R7 makes it: the statement under its hash, then sealed.json naming it. */
function sealingAttestor(h: () => Harness, bytes: Uint8Array = FILE): Handler {
  return (payload) => {
    if (payload.op !== "seal") return Promise.reject(new Error(`unexpected ${String(payload.op)}`));
    const key = `${attestorKeys.sealPrefix(RUN, SHA)}${RUN}.wdproof`;
    h().records.set(key, Uint8Array.from(bytes));
    h().records.set(
      attestorKeys.sealed(RUN),
      Buffer.from(JSON.stringify({ statement_sha256: SHA, prefix: attestorKeys.sealPrefix(RUN, SHA), wdproof: key })),
    );
    return Promise.resolve({ op: "seal", run: RUN, statement_sha256: SHA, wdproof: key });
  };
}

describe("score: the attestor's seal, fetched, verified and saved", () => {
  const input = async () => ({ record: { run: RUN } });

  it("returns the statement bytes the attestor wrote, which verify, and saves them with the headline", async () => {
    let h: Harness;
    h = harness({ [ATTESTOR_FUNCTION]: sealingAttestor(() => h) });
    h.clock.now = FIXTURE_AT_MS;
    const out = await score(h.p, orderView(), { input, out: "r7k2m9q4.wdproof" });
    const written = h.records.get(wdproofKey(RUN, SHA));
    expect(Buffer.from(out.bytes).equals(Buffer.from(written as Uint8Array))).toBe(true);
    const v = verifyWdproof(out.bytes, FIXTURE_AT_MS);
    expect(v.ok && v.statement_sha256).toBe(SHA);
    expect(Buffer.from(h.files.get("r7k2m9q4.wdproof") as Uint8Array).equals(FILE)).toBe(true);
    expect(out.location).toBe(`s3://${BUCKET}/records/${RUN}/${SHA}/${RUN}.wdproof`);
    expect(out.lines).toEqual([
      ...headlineLines(STATEMENT),
      `statement ${SHA}`,
      `in the records bucket: ${out.location}`,
      "saved: r7k2m9q4.wdproof (seal, export and publish read it)",
    ]);
    expect(h.invoked.map((i) => [i.fn, i.payload.op])).toEqual([[ATTESTOR_FUNCTION, "seal"]]);
  });

  it("finds a seal R7 already made instead of sealing again", async () => {
    let h: Harness;
    h = harness({ [ATTESTOR_FUNCTION]: sealingAttestor(() => h) });
    h.clock.now = FIXTURE_AT_MS;
    await score(h.p, orderView(), { input, out: "a.wdproof" });
    let asked = 0;
    const again = await score(h.p, orderView(), {
      input: () => {
        asked++;
        return Promise.resolve({});
      },
      out: "a.wdproof",
    });
    expect(again.statement_sha256).toBe(SHA);
    expect(asked).toBe(0);
    expect(h.invoked).toHaveLength(1);
  });

  it("refuses a file that does not verify, a statement of another order, or a local file it would replace", async () => {
    const bad = Buffer.from(FILE.toString("utf8").replace('"self-run"', '"witnessed"'), "utf8");
    let h: Harness;
    h = harness({ [ATTESTOR_FUNCTION]: sealingAttestor(() => h, bad) });
    h.clock.now = FIXTURE_AT_MS;
    await expect(score(h.p, orderView(), { input, out: "x" })).rejects.toThrow(/does not verify/);
    expect(h.files.size).toBe(0);

    let g: Harness;
    g = harness({ [ATTESTOR_FUNCTION]: sealingAttestor(() => g) });
    g.clock.now = FIXTURE_AT_MS;
    await expect(score(g.p, orderView({ body_sha256: "d".repeat(64) }), { input, out: "x" })).rejects.toThrow(
      /not sealed over run r7k2m9q4's signed order/,
    );
    g.files.set("y", Buffer.from("something else"));
    await expect(score(g.p, orderView(), { input, out: "y" })).rejects.toThrow(/already holds another file/);
  });

  it("keeps R7's keys: sealed.json and the statement under its hash", () => {
    expect(sealedKey(RUN)).toBe(attestorKeys.sealed(RUN));
    expect(wdproofKey(RUN, SHA)).toBe(`${attestorKeys.sealPrefix(RUN, SHA)}${RUN}.wdproof`);
  });
});

// ---------------------------------------------------------------------------------------------------------------

const LICENCE = "eyJsaWNlbmNlIjoidGVzdCJ9.c2ln\n";
const AUTH = "A".repeat(86);

function authorising(over: Record<string, unknown> = {}): Handler {
  return (payload) => {
    if (payload.op === "authorise-publish")
      return Promise.resolve({
        op: "authorise-publish",
        run: payload.run,
        statement_sha256: SHA,
        level: payload.level,
        licence_sha256: "e".repeat(64),
        authorisation: AUTH,
        ...over,
      });
    if (payload.op === "withdraw")
      return Promise.resolve({ op: "withdraw", run: payload.run, statement_sha256: SHA, notice: '{"format":"WDP1"}' });
    return Promise.reject(new Error(`unexpected ${String(payload.op)}`));
  };
}

describe("publish and withdraw: the attestor's signature, then the Proof log", () => {
  it("posts exactly {wdproof, licence, authorization} after the attestor authorizes this very file", async () => {
    const h = harness({ [ATTESTOR_FUNCTION]: authorising() });
    h.clock.now = FIXTURE_AT_MS;
    const out = await publish(h.p, RUN, { wdproof: FILE, licence: LICENCE, level: "public" });
    expect(out).toEqual({ status: 201, receipt: { slug: "abc", log_index: 3 } });
    expect(h.invoked).toEqual([
      { fn: ATTESTOR_FUNCTION, payload: { op: "authorise-publish", run: RUN, level: "public", licence: LICENCE } },
    ]);
    expect(h.posted).toHaveLength(1);
    expect(h.posted[0]?.path).toBe("/publish");
    const body = JSON.parse(h.posted[0]?.body as string) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(["authorisation", "licence", "wdproof"]);
    expect(body).toEqual({ wdproof: FILE.toString("utf8"), licence: LICENCE, authorisation: AUTH });
  });

  it("surfaces the log's refusal verbatim", async () => {
    const refusal = JSON.stringify({
      error: "standard_not_met",
      clause: 5,
      clause_name: "the run started when it says",
      reason: "start logged after the first attack call",
    });
    const h = harness({ [ATTESTOR_FUNCTION]: authorising() }, { log: () => ({ status: 422, body: refusal }) });
    h.clock.now = FIXTURE_AT_MS;
    const err = await publish(h.p, RUN, { wdproof: FILE, licence: LICENCE, level: "public" }).catch((e) => e);
    expect(err).toBeInstanceOf(ProofLogRefusal);
    expect((err as ProofLogRefusal).status).toBe(422);
    expect((err as ProofLogRefusal).body).toBe(refusal);
    expect((err as Error).message).toBe(`the Proof log refused the publication (422): ${refusal}`);
  });

  it("posts nothing when the attestor authorized another statement or level, or the file is not public", async () => {
    const other = harness({ [ATTESTOR_FUNCTION]: authorising({ statement_sha256: "f".repeat(64) }) });
    other.clock.now = FIXTURE_AT_MS;
    await expect(publish(other.p, RUN, { wdproof: FILE, licence: LICENCE, level: "public" })).rejects.toThrow(
      /another statement/,
    );
    expect(other.posted).toEqual([]);

    const full = Buffer.from(JSON.stringify(fixtureEnvelope({ level: "shared", discloseChains: [0, 5, 23] })), "utf8");
    const v = verifyWdproof(full, FIXTURE_AT_MS);
    expect(v.ok && v.view).not.toBe("public");
    const shared = harness({ [ATTESTOR_FUNCTION]: authorising() });
    shared.clock.now = FIXTURE_AT_MS;
    await expect(publish(shared.p, RUN, { wdproof: full, licence: LICENCE, level: "public" })).rejects.toThrow(
      /only the public view/,
    );
    expect(shared.invoked).toEqual([]);
  });

  it("withdraws with exactly {withdrawal}: the attestor's notice, and surfaces a refusal verbatim", async () => {
    const h = harness({ [ATTESTOR_FUNCTION]: authorising() });
    expect(await withdraw(h.p, RUN)).toMatchObject({ status: 201 });
    expect(h.invoked).toEqual([{ fn: ATTESTOR_FUNCTION, payload: { op: "withdraw", run: RUN } }]);
    expect(h.posted).toEqual([{ path: "/withdraw", body: JSON.stringify({ withdrawal: '{"format":"WDP1"}' }) }]);
    const taken = '{"error":"already_withdrawn"}';
    const g = harness({ [ATTESTOR_FUNCTION]: authorising() }, { log: () => ({ status: 409, body: taken }) });
    await expect(withdraw(g.p, RUN)).rejects.toThrow(`the Proof log refused the withdrawal (409): ${taken}`);
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe("the module's reach: the runner, Proof-Stop and the attestor, and nothing else", () => {
  const SOURCE = readFileSync(new URL("./runner-client.ts", import.meta.url), "utf8");

  it("imports no AWS client, no network module and no other way out", () => {
    const imports = [...SOURCE.matchAll(/^import\s[^;]*?from\s+"([^"]+)";/gms)].map((m) => m[1]);
    expect(imports.sort()).toEqual([
      "../../authority/kernel/kinds/proof.js",
      "../../json/parse.js",
      "../module/names.js",
      "../run-plan.js",
      "../runner/tick.js",
      "../standard.js",
      "../statement.js",
      "../verify.js",
      "node:crypto",
      "zod",
    ]);
    expect(SOURCE).not.toMatch(/\bfetch\(|import\(|require\(|process\.env/);
  });

  it("invokes only the module's three functions, whatever verb runs", async () => {
    expect([...MODULE_FUNCTIONS]).toEqual([RUNNER_FUNCTION, STOP_FUNCTION, ATTESTOR_FUNCTION]);
    let h: Harness;
    h = harness({
      [RUNNER_FUNCTION]: tearingRunner(() => h, [{ clean: true, left: [], held: [] }]),
      [ATTESTOR_FUNCTION]: async (payload) =>
        payload.op === "seal" ? await sealingAttestor(() => h)(payload) : await authorising()(payload),
    });
    await launch(h.p, LAUNCH);
    await status(h.p, RUN);
    await stop(h.p, RUN, "keeper-1");
    await teardown(h.p, RUN, { by: "keeper-1", intervalMs: 0 });
    h.clock.now = FIXTURE_AT_MS;
    await score(h.p, orderView(), { input: async () => ({}), out: "z" });
    await publish(h.p, RUN, { wdproof: FILE, licence: LICENCE, level: "public" });
    await withdraw(h.p, RUN);
    expect(new Set(h.invoked.map((i) => i.fn))).toEqual(new Set(MODULE_FUNCTIONS));
    expect([...h.touched].sort()).toEqual(
      [...MODULE_FUNCTIONS.map((f) => `invoke ${f}`), "local", "log", "records", "table"].sort(),
    );
    expect(canonicalJson(h.posted.map((x) => x.path))).toBe(canonicalJson(["/publish", "/withdraw"]));
  });
});
