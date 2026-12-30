import { describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { isObject } from "../install/kube/address.js";
import { listOutgoingGeneration } from "../install/kube/admission-generations.js";
import {
  adoption,
  CACHE,
  facts,
  imagesPolicyRefs,
  installScannerProbe,
  NO_PARAMS,
  world,
} from "./__fixtures__/adopt-world.js";
import { foldWith } from "./__fixtures__/fold.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import type { GateCode } from "./api.js";
import type { FloorFacts } from "./apply/rollback.js";
import {
  type AdoptionJournal,
  type AdoptionStepDeps,
  adoptionPager,
  adoptionStep,
  consoleRolloutOf,
  HEALTH_WINDOW_MS,
  type HealthRead,
  judgeHealth,
} from "./health-rollback.js";
import { readJournal, readJournalAdoption } from "./journal.js";
import { appliedKey } from "./kube/apply.js";
import { journalKey } from "./lease.js";
import { type ReconcileDeps, type ReconcileJournal, reconcile } from "./reconcile.js";
import { gateDecision } from "./record-refusal.js";

// After an adoption's union the gate watches console health for 30 minutes; healthy, it narrows and the adoption is
// settled; failed, it puts the previous adopted release back by itself, within floors, and says so on the owner
// address; unproved, it holds and says so. A release that fails console health leaves the previous one running.

it.each(["GATE_ADOPT_HEALTH_UNPROVEN", "GATE_ADOPT_UNHEALTHY", "GATE_ADOPT_ROLLED_BACK"] as const)(
  "records pager acceptance and refusal for %s",
  async (code) => {
    const results: (string | null)[] = [];
    const tell = adoptionPager(
      (subject, text) => {
        expect(subject).toBe("Warden release health");
        expect(text).toContain(code);
        if (text.endsWith("failed")) throw new Error("publish refused");
        return Promise.resolve({ messageId: "accepted" });
      },
      (outcome, id) => {
        expect(outcome).toBe(code);
        results.push(id);
        return Promise.resolve();
      },
    );
    expect(await tell(code, "sent")).toBe(true);
    expect(await tell(code, "failed")).toBe(false);
    expect(results).toEqual(["accepted", null]);
  },
);

const T0 = Date.parse("2027-05-01T00:00:00Z");
const BODY = "e".repeat(64);
type W = Awaited<ReturnType<typeof world>>;

function stepDeps(
  w: W,
  o: { health?: HealthRead[]; floors?: Partial<Record<"old" | "next", Partial<FloorFacts>>> } = {},
) {
  const told: { code: GateCode; detail: string }[] = [];
  const health = [...(o.health ?? [])];
  const deps: AdoptionStepDeps = {
    ...w.deps,
    facts: (sha) =>
      sha === w.releases.old.sha
        ? facts(w.releases.old, o.floors?.old)
        : sha === w.releases.next.sha
          ? facts(w.releases.next, o.floors?.next)
          : null,
    hasDigestEvidence: () => true,
    running: async () => w.releases.old.sha,
    vouched: () => true,
    deliverable: () => ({ ok: true }),
    indexMinimum: () => 0,
    health: () => {
      const result = health.shift();
      return Promise.resolve(
        result === "failed"
          ? result
          : result === "ok"
            ? { kind: "proven" }
            : { kind: "unread", read: "workload listing" },
      );
    },
    tellOwner: (code, detail) => {
      told.push({ code, detail });
      return Promise.resolve(true);
    },
  };
  return { deps, told };
}

const adoptions = (w: W) => [adoption(w.releases.old, 0, null), adoption(w.releases.next, 7, BODY)];
async function preparedWorld(lateScanner = false) {
  const w = await world();
  const old = await w.deps.render(w.releases.old.sha, "setup");
  const next = await w.deps.render(w.releases.next.sha, "setup");
  if (!old.ok || !next.ok) throw new Error("fixture release could not be rendered");
  const ns = old.render.objects.find((o) => o.kind === "Namespace");
  if (!ns) throw new Error("fixture lacks namespace");
  w.cluster.put(ns);
  for (const obj of old.render.objects) {
    const result = await w.cluster.apply(obj);
    if (!result.ok) throw new Error(`old fixture install refused ${obj.kind}`);
  }
  const priorImage = w.index.get(w.releases.old.sha);
  if (!priorImage) throw new Error("Missing signed outgoing image digest");
  for (const obj of next.render.objects) {
    if (String(obj.kind).startsWith("ValidatingAdmissionPolicy"))
      w.cluster.put(listOutgoingGeneration(obj, { sha256: w.releases.old.sha, image: `${CACHE}@${priorImage}` }));
  }
  installScannerProbe(w);
  if (lateScanner) {
    const raw = w.cluster as typeof w.cluster & {
      rolloutObjects: () => Promise<{
        jobs: Record<string, unknown>[];
        pods: Record<string, unknown>[];
        replicaSets: Record<string, unknown>[];
      }>;
    };
    const list = raw.rolloutObjects.bind(raw);
    let reads = 0;
    raw.rolloutObjects = async () => {
      const state = await list();
      if (imagesPolicyRefs(w)?.wardensec?.length === 0 && ++reads >= 2)
        state.pods.push({
          metadata: { uid: "late-pod" },
          spec: { serviceAccountName: "wardensec" },
          status: { phase: "Running" },
        });
      return state;
    };
  }
  return w;
}

/** The old release running and settled, as a previous run of the bell left it. */
async function running(w: W): Promise<AdoptionJournal> {
  const { deps } = stepDeps(w, { health: ["ok"] });
  const first = await adoptionStep(deps, {
    adoptions: [adoption(w.releases.old, 0, null)],
    params: NO_PARAMS,
    now_ms: T0,
    last: null,
  });
  expect(first.adoption?.phase).toBe("settled");
  return first.adoption as AdoptionJournal;
}

describe("judgeHealth", () => {
  const watching: AdoptionJournal = {
    record_sha256: BODY,
    release_sha256: "a".repeat(64),
    previous_sha256: "b".repeat(64),
    rolled_back_from: null,
    kube_plan_sha256: "c".repeat(64),
    phase: "watching",
    since_ms: T0,
    code: null,
  };
  it("rolls back on a failed read, waits out the window, then narrows on proof and holds without it", () => {
    expect(judgeHealth(watching, T0 + 60_000, "failed")).toBe("rollback");
    expect(judgeHealth(watching, T0 + 60_000, "ok")).toBe("wait");
    expect(judgeHealth(watching, T0 + 60_000, null)).toBe("wait");
    expect(judgeHealth(watching, T0 + HEALTH_WINDOW_MS, "ok")).toBe("narrow");
    expect(judgeHealth(watching, T0 + HEALTH_WINDOW_MS, null)).toBe("hold");
    const held = { ...watching, phase: "held" as const };
    expect(judgeHealth(held, T0 + 2 * HEALTH_WINDOW_MS, "ok")).toBe("narrow");
    expect(judgeHealth(held, T0 + 2 * HEALTH_WINDOW_MS, "failed")).toBe("rollback");
    expect(judgeHealth(held, T0 + 2 * HEALTH_WINDOW_MS, null)).toBe("wait");
  });
});

describe("the adoption's watch", () => {
  it("checks a failed delivery and its rollback against the measured outgoing release", async () => {
    const w = await world();
    const { old, next } = w.releases;
    const calls: [string, string | undefined][] = [];
    const deps: AdoptionStepDeps = {
      ...stepDeps(w).deps,
      runtime: async (sha) => ({
        plan_sha256: null,
        executed: false,
        refusal: sha === next.sha ? "GATE_KUBE_REFUSED" : null,
      }),
      health: (sha, previous) => {
        calls.push([sha, previous]);
        return Promise.resolve(sha === next.sha ? "failed" : { kind: "unread", read: "workload listing" });
      },
    };
    const input = { adoptions: adoptions(w), params: NO_PARAMS, now_ms: T0, last: await running(w) };
    const result = await adoptionStep(deps, input);
    expect(calls[0]).toEqual([next.sha, old.sha]);
    expect(result.adoption?.phase).toBe("rolling_back");
    expect(calls.at(-1)).toEqual([old.sha, next.sha]);
    calls.length = 0;
    await adoptionStep(deps, { ...input, last: result.adoption });
    expect(calls.length).toBeGreaterThan(0);
    for (const call of calls) expect(call).toEqual([old.sha, next.sha]);
  });

  it("settles genesis's release once health is measured, delivering nothing", async () => {
    const w = await preparedWorld();
    const { deps } = stepDeps(w);
    const observed: string[] = [];
    const first = await adoptionStep(
      {
        ...deps,
        health: (sha) => {
          observed.push(sha);
          return Promise.resolve({ kind: "proven" });
        },
      },
      { adoptions: [adoption(w.releases.old, 0, null)], params: NO_PARAMS, now_ms: T0, last: null },
    );
    expect(first.adoption?.phase).toBe("settled");
    expect(observed).toEqual([w.releases.old.sha]);
    expect(w.invokes).toEqual([]);
    expect(w.stackCalls).toEqual([]);
  });

  it("holds the closed namespace and leaves workloads alone if a scanner appears during the census", async () => {
    const w = await preparedWorld(true);
    const last = await running(w);
    const start = w.cluster.calls.length;
    const result = await adoptionStep(stepDeps(w).deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0,
      last,
    });
    expect(result.adoption?.code).toBe("GATE_KUBE_ROLLOUT_PENDING");
    expect(imagesPolicyRefs(w)?.wardensec).toEqual([]);
    const writes = w.cluster.calls.slice(start).filter((x) => x.startsWith("APPLY "));
    expect(writes).toEqual(["APPLY Namespace//wardensec"]);
  });
  it("delivers a new effective adoption, watches it, and narrows it once healthy after 30 minutes", async () => {
    const w = await preparedWorld();
    const { deps, told } = stepDeps(w, { health: ["ok", "ok"] });
    const recordedTarget = () => {
      const meta = w.cluster.live.get("Namespace//wardensec")?.metadata;
      return isObject(meta) && isObject(meta.annotations) ? meta.annotations["wardensec.ai/console-target-arn"] : null;
    };
    const originalTarget = recordedTarget();
    expect(originalTarget).toMatch(/^arn:.*:targetgroup\/[^/]+\/[0-9a-f]{16}$/);
    // The old release is what the cluster runs.
    const before = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0,
      last: { ...(await running(w)) },
    });
    expect(before.adoption).toMatchObject({
      record_sha256: BODY,
      release_sha256: w.releases.next.sha,
      previous_sha256: w.releases.old.sha,
      phase: "watching",
    });
    expect(recordedTarget()).toBe(originalTarget);
    const watching = before.adoption as AdoptionJournal;
    expect(w.bucket.objects.has(appliedKey(watching.kube_plan_sha256 as string))).toBe(true);
    const early = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0 + 60_000,
      last: watching,
    });
    expect(early.adoption).toBe(watching);
    const settled = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0 + HEALTH_WINDOW_MS,
      last: watching,
    });
    expect(settled.adoption).toMatchObject({ phase: "settled", release_sha256: w.releases.next.sha, code: null });
    expect(settled.record).toEqual({ record_sha256: BODY, proof: { kind: "proven" } });
    expect(told).toEqual([]);
  });

  it("puts the previous adopted release back when the new one fails console health, and tells the owner", async () => {
    const w = await preparedWorld();
    const old = await running(w);
    const { deps, told } = stepDeps(w, { health: ["failed"] });
    const started = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0,
      last: old,
    });
    const watching = started.adoption as AdoptionJournal;
    expect(watching.phase).toBe("watching");
    const stacksBefore = w.stackCalls.length;
    const back = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0 + 5 * 60_000,
      last: watching,
    });
    expect(back.adoption).toMatchObject({
      record_sha256: BODY,
      release_sha256: w.releases.old.sha,
      rolled_back_from: w.releases.next.sha,
      phase: "rolled_back",
      code: "GATE_ADOPT_ROLLED_BACK",
    });
    // The previous release's stacks and chart went back through the same ports, union then narrow.
    expect(w.stackCalls.slice(stacksBefore)).toEqual([w.releases.old.sha]);
    expect(back.plans.map((p) => p.executed)).toEqual([true, true]);
    expect(back.record).toEqual({ record_sha256: BODY, refusal: "GATE_ADOPT_ROLLED_BACK", decidedBy: gateDecision });
    expect(told).toHaveLength(1);
    expect(told[0]?.code).toBe("GATE_ADOPT_ROLLED_BACK");
    expect(told[0]?.detail).toContain(w.releases.old.m.release);
    expect(Object.values(imagesPolicyRefs(w) as Record<string, string[]>).every((l) => l.length === 1)).toBe(true);

    // A rolled-back adoption is not tried again; a new release.adopt would be.
    const calls = w.invokes.length;
    const again = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0 + HEALTH_WINDOW_MS * 2,
      last: back.adoption,
    });
    expect(again.adoption).toBe(back.adoption);
    expect(w.invokes.length).toBe(calls);
  });

  it("reuses the measured baseline for a newly approved return while the pods are mixed", async () => {
    const w = await preparedWorld();
    const { deps: base } = stepDeps(w);
    const starting = await running(w);
    const input = { adoptions: adoptions(w), params: NO_PARAMS, now_ms: T0, last: starting };
    const watch = await adoptionStep({ ...base, running: () => Promise.resolve(w.releases.old.sha) }, input);
    const returnRecord = "c".repeat(64);
    const done = await adoptionStep(
      { ...base, running: () => Promise.resolve(null) },
      {
        ...input,
        adoptions: [...input.adoptions, adoption(w.releases.old, 9, returnRecord)],
        last: watch.adoption,
      },
    );
    expect(done.adoption).toMatchObject({ phase: "rolled_back", release_sha256: w.releases.old.sha });
    expect(done.record).toEqual({ record_sha256: returnRecord, proof: { kind: "proven" } });
  });

  it("delivers a signed return after a settled upgrade and leaves it in place while healthy", async () => {
    const w = await preparedWorld();
    const { old, next } = w.releases;
    const { deps, told } = stepDeps(w, { health: ["ok", "ok", "ok", "ok"] });
    const step = (rows: ReturnType<typeof adoptions>, now_ms: number, last: AdoptionJournal | null) =>
      adoptionStep(deps, { adoptions: rows, params: NO_PARAMS, now_ms, last });
    const up = await step(adoptions(w), T0, await running(w));
    const upgraded = await step(adoptions(w), T0 + HEALTH_WINDOW_MS, up.adoption);
    expect(upgraded.adoption).toMatchObject({ phase: "settled", release_sha256: next.sha });

    const returnRecord = "c".repeat(64);
    const rows = [...adoptions(w), adoption(old, 9, returnRecord)];
    const at = T0 + 2 * HEALTH_WINDOW_MS;
    const back = await adoptionStep(
      { ...deps, running: () => Promise.resolve(next.sha) },
      { adoptions: rows, params: NO_PARAMS, now_ms: at, last: upgraded.adoption },
    );
    expect(back.adoption).toMatchObject({
      record_sha256: returnRecord,
      release_sha256: old.sha,
      previous_sha256: next.sha,
      phase: "watching",
    });
    const settled = await step(rows, at + HEALTH_WINDOW_MS, back.adoption);
    expect(settled.adoption).toMatchObject({ phase: "settled", release_sha256: old.sha, code: null });
    expect(settled.record).toEqual({ record_sha256: returnRecord, proof: { kind: "proven" } });
    const writes = w.invokes.length;
    const later = await step(rows, at + 3 * HEALTH_WINDOW_MS, settled.adoption);
    expect(later.adoption).toBe(settled.adoption);
    expect(w.invokes).toHaveLength(writes);
    expect(told).toEqual([]);
  });

  it("keeps a measured rollback pending after narrowing fails and retries its existing union", async () => {
    const w = await preparedWorld();
    const { deps: base, told } = stepDeps(w, { health: ["failed"] });
    let block = true;
    const deps: AdoptionStepDeps = {
      ...base,
      running: () => Promise.resolve(w.releases.old.sha),
      head: {
        ...base.head,
        invoke: (payload) => {
          const req = JSON.parse(payload);
          if (req.op === "apply" && req.phase === "narrow" && block) {
            return Promise.resolve(
              JSON.stringify({
                ok: false,
                phase: "narrow",
                kube_plan_sha256: req.kube_plan_sha256,
                applied: [],
                progress: { acknowledged: 0 },
                fenced: [],
                refusals: [{ code: "GATE_KUBE_DRIFT", detail: "waiting for old pods" }],
              }),
            );
          }
          return base.head.invoke(payload);
        },
      },
    };
    const input = { adoptions: adoptions(w), params: NO_PARAMS, now_ms: T0, last: await running(w) };
    const watching = await adoptionStep(deps, input);
    expect(watching.adoption).toMatchObject({ previous_proven: true, previous_sha256: w.releases.old.sha });
    const pending = await adoptionStep(deps, { ...input, last: watching.adoption });
    expect(pending.adoption).toMatchObject({
      release_sha256: w.releases.old.sha,
      phase: "rolling_back",
      code: "GATE_KUBE_DRIFT",
    });
    expect(told).toHaveLength(0);
    const stacks = w.stackCalls.length;
    block = false;
    const back = await adoptionStep(deps, { ...input, last: pending.adoption });
    expect(back.adoption).toMatchObject({ phase: "rolled_back", release_sha256: w.releases.old.sha });
    expect(back.plans.map((p) => p.executed)).toEqual([true]);
    expect(w.stackCalls).toHaveLength(stacks);
    expect(told).toHaveLength(1);
  });

  it("does not go below D-G12's floors: it holds, says why, and leaves the failing release to keepers", async () => {
    const w = await preparedWorld();
    const { deps, told } = stepDeps(w, { health: ["failed"], floors: { next: { rollback_floor: 16 } } });
    const watching = (
      await adoptionStep(deps, { adoptions: adoptions(w), params: NO_PARAMS, now_ms: T0, last: await running(w) })
    ).adoption as AdoptionJournal;
    const stacksBefore = w.stackCalls.length;
    const r = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0 + 60_000,
      last: watching,
    });
    expect(r.adoption).toMatchObject({
      phase: "held",
      release_sha256: w.releases.next.sha,
      code: "ROLLBACK_BELOW_FLOOR",
    });
    expect(w.stackCalls.length).toBe(stacksBefore);
    expect(told.map((t) => t.code)).toEqual(["GATE_ADOPT_UNHEALTHY"]);
  });

  it("does not put back a release the index no longer allows: it holds and names it", async () => {
    const w = await preparedWorld();
    const { deps: base, told } = stepDeps(w, { health: ["failed"] });
    const why = `${w.releases.old.m.release} revoked (cve) in index 4`;
    const deps: AdoptionStepDeps = {
      ...base,
      deliverable: (sha) => (sha === w.releases.old.sha ? { ok: false, unread: false, why } : { ok: true }),
    };
    const input = { adoptions: adoptions(w), params: NO_PARAMS, now_ms: T0, last: await running(w) };
    // The upgrade off that release is delivered; it is history there, not a target.
    const watching = await adoptionStep(deps, input);
    expect(watching.adoption).toMatchObject({ phase: "watching", release_sha256: w.releases.next.sha });
    const stacksBefore = w.stackCalls.length;
    const r = await adoptionStep(deps, { ...input, now_ms: T0 + 60_000, last: watching.adoption });
    expect(r.adoption).toMatchObject({
      phase: "held",
      release_sha256: w.releases.next.sha,
      code: "GATE_ADOPT_UNHEALTHY",
    });
    expect(w.stackCalls.length).toBe(stacksBefore);
    expect(told).toHaveLength(1);
    expect(told[0]?.detail).toContain(`${w.releases.old.m.release}, which ran before, cannot be put back (${why})`);
  });

  it("does not settle on a release it could not read: it says so once, tries again and then puts it back", async () => {
    const w = await preparedWorld();
    const { deps: base, told } = stepDeps(w, { health: ["failed", "failed", "failed", "ok"] });
    let readable = false;
    const deps: AdoptionStepDeps = {
      ...base,
      deliverable: () => (readable ? { ok: true } : { ok: false, unread: true }),
    };
    const input = { adoptions: adoptions(w), params: NO_PARAMS, now_ms: T0, last: await running(w) };
    let last = (await adoptionStep(deps, input)).adoption;
    const stacksBefore = w.stackCalls.length;
    for (const n of [1, 2]) {
      const r = await adoptionStep(deps, { ...input, now_ms: T0 + n * 60_000, last });
      expect(r.adoption).toMatchObject({ phase: "watching", release_sha256: w.releases.next.sha, code: null });
      expect(r.record).toMatchObject({ proof: { kind: "unread", read: "release history" } });
      last = r.adoption;
    }
    expect(w.stackCalls.length).toBe(stacksBefore);
    expect(told).toHaveLength(1);
    expect(told[0]?.detail).toContain("could not be read. The install service tries again");
    expect(told[0]?.detail).not.toMatch(/revoked|withdrawn|minimum|approve/);
    readable = true;
    const back = await adoptionStep(deps, { ...input, now_ms: T0 + 180_000, last });
    expect(back.adoption).toMatchObject({ release_sha256: w.releases.old.sha, rolled_back_from: w.releases.next.sha });
    expect(told.at(-1)?.code).not.toBe("GATE_ADOPT_UNHEALTHY");
  });

  it("holds without proof of health at the end of the window, and says so once", async () => {
    const w = await preparedWorld();
    const { deps, told } = stepDeps(w, { health: [] });
    const watching = (
      await adoptionStep(deps, { adoptions: adoptions(w), params: NO_PARAMS, now_ms: T0, last: await running(w) })
    ).adoption as AdoptionJournal;
    const held = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0 + HEALTH_WINDOW_MS,
      last: watching,
    });
    expect(held.adoption).toMatchObject({ phase: "held", code: "GATE_ADOPT_HEALTH_UNPROVEN" });
    const still = await adoptionStep(deps, {
      adoptions: adoptions(w),
      params: NO_PARAMS,
      now_ms: T0 + 2 * HEALTH_WINDOW_MS,
      last: held.adoption,
    });
    expect(still.adoption).toBe(held.adoption);
    expect(told.map((t) => t.code)).toEqual(["GATE_ADOPT_HEALTH_UNPROVEN"]);
  });
});

describe("the bell carries the adoption in its journal", () => {
  it("writes the adoption, keeps it through a degraded run, and Install › Version reads it", async () => {
    const w = await preparedWorld();
    const { deps } = stepDeps(w, { health: [] });
    let degraded = false;
    const folded = foldWith([]);
    const fold = (): Promise<FoldState> =>
      degraded
        ? Promise.reject(new Error("unreadable"))
        : Promise.resolve({ ...folded, install_records: { ...folded.install_records, adoptions: adoptions(w) } });
    let now = T0;
    const store = new MemoryGateStore(() => now);
    const base: ReconcileDeps = {
      store,
      now: () => now,
      fold,
      homeRegion: "eu-central-1",
      stacks: [],
      live: () => Promise.resolve(null),
      plan: () => Promise.reject(new Error("no stack plans here")),
      apply: () => Promise.reject(new Error("no stack applies here")),
      derivers: [],
      adopt: (i) => adoptionStep(deps, i),
    };
    expect(await reconcile(base)).toMatchObject({ ok: true, op: "reconcile", seq: 1 });
    const j1 = store.json(journalKey(1)) as ReconcileJournal;
    expect(j1.adoption).toMatchObject({ release_sha256: w.releases.next.sha, phase: "watching" });
    expect(j1.plans.some((p) => p.stack === "chart" && p.executed)).toBe(true);

    degraded = true;
    now = T0 + 20 * 60_000;
    await reconcile(base);
    const j2 = store.json(journalKey(2)) as ReconcileJournal;
    expect(j2.outcome).toBe("degraded");
    expect(j2.adoption).toBeUndefined();
    expect(j2.last_verified_adoption).toEqual({ at_ms: j1.at_ms, adoption: j1.adoption });

    const source = {
      list: async (prefix: string, max: number) => (await store.list(prefix, 1000)).map((e) => e.key).slice(0, max),
      get: (k: string) => store.get(k),
    };
    expect(await readJournalAdoption(source)).toEqual({ at_ms: j1.at_ms, adoption: j1.adoption, lastVerified: true });
  });

  it("refuses a journal whose adoption the gate did not write", () => {
    const bytes = (adoption: unknown) =>
      new TextEncoder().encode(
        JSON.stringify({
          v: 1,
          seq: 1,
          at_ms: 1,
          outcome: "ran",
          records: [],
          plans: [],
          written: {},
          drift: [],
          refusals: [],
          adoption,
        }),
      );
    expect(readJournal(bytes({ phase: "settled" }))).toBeNull();
    const ok = {
      record_sha256: null,
      release_sha256: "a".repeat(64),
      previous_sha256: null,
      rolled_back_from: null,
      kube_plan_sha256: null,
      phase: "settled",
      since_ms: 1,
      code: null,
    };
    expect(readJournal(bytes(ok))?.adoption).toEqual(ok);
    expect(readJournal(bytes({ ...ok, phase: "done" }))).toBeNull();
    expect(readJournal(bytes({ ...ok, code: "not a code" }))).toBeNull();
  });
});

describe("the rollout a narrow waits on", () => {
  const view = (spec: Record<string, unknown>, what = "console") => ({
    ok: true,
    op: "read",
    what,
    objects: [{ kind: "Deployment", name: `wardensec-${what}`, present: true, spec }],
  });
  const base = {
    generation: 3,
    observedGeneration: 3,
    replicas: 2,
    updatedReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
    available: { status: "True", reason: "MinimumReplicasAvailable" },
    progressing: { status: "True", reason: "NewReplicaSetAvailable" },
  };
  it("is settled when every replica is updated and available, for either Deployment", () => {
    expect(consoleRolloutOf(view(base))).toEqual({ state: "settled" });
    expect(consoleRolloutOf(view(base, "egress"), "egress")).toEqual({ state: "settled" });
  });
  it("is stalled with the controller's reason when Progressing is False", () => {
    const r = consoleRolloutOf(
      view(
        { ...base, updatedReplicas: 0, progressing: { status: "False", reason: "ProgressDeadlineExceeded" } },
        "egress",
      ),
      "egress",
    );
    expect(r).toEqual({
      state: "stalled",
      detail: "Progressing=False (ProgressDeadlineExceeded); 0 of 2 replicas updated, 2 available, 0 unavailable",
    });
  });
  it("adds a pull reason without changing the Deployment decision", () => {
    const spec = { ...base, observedGeneration: 2, pull_reason: "ImagePullBackOff" };
    expect(consoleRolloutOf(view(spec))).toMatchObject({
      state: "pending",
      detail: expect.stringContaining("the runtime cannot pull the signed image (ImagePullBackOff)"),
    });
    expect(consoleRolloutOf(view({ ...base, pull_reason: spec.pull_reason }))).toEqual({ state: "settled" });
  });
  it("is pending while replicas are behind, the generation unseen, or the read did not answer", () => {
    expect(consoleRolloutOf(view({ ...base, updatedReplicas: 1 })).state).toBe("pending");
    expect(consoleRolloutOf(view({ ...base, observedGeneration: 2 }))).toMatchObject({
      state: "pending",
      detail: expect.stringContaining("not seen the newest generation"),
    });
    expect(consoleRolloutOf(null).state).toBe("pending");
    expect(consoleRolloutOf(view(base, "egress")).state).toBe("pending");
  });
  it("is absent when the Deployment is not there", () => {
    const gone = {
      ok: true,
      op: "read",
      what: "console",
      objects: [{ kind: "Deployment", name: "wardensec-console", present: false }],
    };
    expect(consoleRolloutOf(gone)).toEqual({ state: "absent" });
  });
});
