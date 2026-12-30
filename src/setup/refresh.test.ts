import { describe, expect, it } from "vitest";
import { RECOVERY_PAGE, SIGN_OFFLINE_COMMAND } from "../cli/words.js";
import type { GateStack } from "../gate/api.js";
import { type HealthRead, type ReconcileAnswer, type RefreshPort, runRefresh } from "./refresh.js";
import type { MoveIo, PlanAnswer, ReleaseRef, StepPlan, UpgradeStatus } from "./upgrade.js";

// `warden refresh` rings the gate's reconcile under the shared lease and, when the adopted release fails console
// health, puts the previous adopted release back within floors.

const sha = (c: string) => c.repeat(64);
const V1: ReleaseRef = { release_sha256: sha("1"), version: "1.0.0", seq: 10, rollback_floor: 0 };
const V2: ReleaseRef = { release_sha256: sha("2"), version: "1.1.0", seq: 11, rollback_floor: 0 };

function status(adopted: ReleaseRef | null, over: Partial<UpgradeStatus> = {}): UpgradeStatus {
  const runs = adopted ?? V1;
  return {
    mode: "post_genesis",
    running: (["scanner", "console", "egress"] as const).map((component) => ({ component, release: runs })),
    adopted,
    adoptions: [
      { release_sha256: V1.release_sha256, lane: "effective", earliest_effective_ms: null },
      { release_sha256: V2.release_sha256, lane: "effective", earliest_effective_ms: null },
    ],
    stacks: ["hub", "edge"],
    rollout: "settled",
    ...over,
  };
}

const plan = (changed: boolean, hash: string): StepPlan => ({
  plan_sha256: sha(hash),
  changed,
  executable: true,
  needs: [],
  blockers: [],
  grants: "none",
  scanner_only: false,
  card: [],
});

interface Script {
  reconcile?: ReconcileAnswer | Error;
  health?: HealthRead[];
  adopted?: ReleaseRef | null;
  previous?: ReleaseRef | null;
  mode?: UpgradeStatus["mode"];
}

function fakePort(s: Script) {
  const calls: string[] = [];
  const health = [...(s.health ?? ["ok"])];
  let current: ReleaseRef | null = s.adopted === undefined ? V2 : s.adopted;
  const port: RefreshPort = {
    reconcile() {
      calls.push("reconcile");
      if (s.reconcile instanceof Error) return Promise.reject(s.reconcile);
      return Promise.resolve(s.reconcile ?? { ok: true, seq: 7, notices: [] });
    },
    consoleHealth() {
      calls.push("health");
      return Promise.resolve(health.length > 1 ? (health.shift() ?? null) : (health[0] ?? null));
    },
    previousAdopted() {
      calls.push("previous");
      return Promise.resolve(s.previous === undefined ? V1 : s.previous);
    },
    status() {
      calls.push("status");
      const st = status(s.adopted === undefined ? V2 : s.adopted, s.mode === undefined ? {} : { mode: s.mode });
      return Promise.resolve({ ...st, running: st.running.map((r) => ({ ...r, release: current ?? V1 })) });
    },
    planStack(stack: GateStack, release: string): Promise<PlanAnswer> {
      calls.push(`plan ${stack} ${release.slice(0, 1)}`);
      return Promise.resolve({ ok: true, plan: plan(stack === "edge", `${stack === "edge" ? "e" : "h"}`) });
    },
    planKube(release: string): Promise<PlanAnswer> {
      calls.push(`plan kube ${release.slice(0, 1)}`);
      return Promise.resolve({ ok: true, plan: plan(true, "k") });
    },
    applyStack(p) {
      calls.push(`apply ${p.slice(0, 1)}`);
      return Promise.resolve({ ok: true });
    },
    applyKube(_plan, phase) {
      calls.push(`apply kube ${phase}`);
      if (phase === "union") current = V1;
      return Promise.resolve({ ok: true });
    },
    readback() {
      return Promise.resolve(true);
    },
  };
  return { port, calls };
}

function fakeIo(typed: (word: string) => boolean = () => true) {
  const out: string[] = [];
  const io: MoveIo = {
    out: (lines) => out.push(...lines),
    approve: (card, word) => {
      out.push(...card);
      return Promise.resolve(typed(word));
    },
    consoleLink: () => "https://console.example.com/install/version",
    now: () => 0,
    sleep: () => Promise.resolve(),
  };
  return { io, out };
}

describe("warden refresh: the install service's reconcile", () => {
  it("keeps a mistaken early sync on hold and names only the release whose admission was verified", async () => {
    const { port, calls } = fakePort({});
    const stages = ["baseline_required", "admission_pending", "ready", "settled"] as const;
    for (const state of stages) {
      const { io, out } = fakeIo();
      const r = await runRefresh(
        { ...port, runtimeStatus: () => Promise.resolve({ gitops: { state, target: "v0.1.0-alpha.3" } }) },
        io,
        {
          planOnly: false,
        },
      );
      expect(r.outcome).toBe(state === "settled" ? "healthy" : state === "ready" ? "gitops_ready" : "unproven");
      const message = out.join("\n");
      expect(message.includes("Apply that workload revision")).toBe(state === "ready");
      if (state === "baseline_required") expect(message).toContain("restore the currently admitted workload revision");
    }
    expect(calls).toEqual(stages.map(() => "reconcile"));
  });

  it("rings reconcile first and, when the console is healthy, plans and applies nothing", async () => {
    const { port, calls } = fakePort({ health: ["ok"] });
    const { io, out } = fakeIo();
    const r = await runRefresh(port, io, { planOnly: false });
    expect(r.outcome).toBe("healthy");
    expect(calls).toEqual(["reconcile", "health"]);
    const text = out.join("\n");
    expect(text).toContain("the console endpoint included");
    expect(text).toContain("everything your approvers signed");
    expect(text).toContain("recorded as run 7 under Install › Version");
  });

  it("says when another reconcile holds the lease, and reports drift in cleaned words", async () => {
    const { port } = fakePort({
      reconcile: {
        ok: true,
        seq: null,
        notices: [
          { code: "GATE_BELL_QUEUED", detail: "held" },
          { code: "GATE_DRIFT", detail: "ConsoleEnabled\u001b[31m was false" },
        ],
      },
    });
    const { io, out } = fakeIo();
    await runRefresh(port, io, { planOnly: false });
    const text = out.join("\n");
    expect(text).toContain("yours runs right after it");
    expect(text).toContain("Changed outside Warden and put back");
    expect(text).not.toContain("\u001b");
  });

  it("stops at the install service's refusal, and at no answer, without reading health or planning", async () => {
    for (const reconcile of [
      { ok: false, refusals: [{ code: "GATE_OP_UNAVAILABLE", detail: "not wired" }] } as ReconcileAnswer,
      new Error("timeout"),
    ]) {
      const { port, calls } = fakePort({ reconcile });
      const { io } = fakeIo();
      const r = await runRefresh(port, io, { planOnly: false });
      expect(r.outcome).toBe("refused");
      expect(calls).toEqual(["reconcile"]);
    }
  });
});

describe("warden refresh: rollback on console health", () => {
  it("rolls back to the previous adopted release through the install service, one typed word per step", async () => {
    const { port, calls } = fakePort({ health: ["failed", "ok"] });
    const words: string[] = [];
    const { io, out } = fakeIo((w) => {
      words.push(w);
      return true;
    });
    const r = await runRefresh(port, io, { planOnly: false });
    expect(r.rollback?.issues, out.join("\n")).toEqual([]);
    expect(r.outcome).toBe("rolled_back");
    expect(r.rollback?.outcome).toBe("done");
    // Planned at the previous adopted release, the edge included; applied only after each typed word.
    expect(calls).toContain("plan edge 1");
    expect(calls).toContain("plan kube 1");
    expect(calls.filter((c) => c.startsWith("apply"))).toEqual(["apply e", "apply kube union", "apply kube narrow"]);
    expect(words).toEqual(["wardensec-edge", "kubernetes"]);
    const text = out.join("\n");
    expect(text).toContain("Console health: failed, on the adopted release 1.1.0");
    expect(text).toContain("Rolling back to the previous adopted release 1.0.0");
    expect(text).toContain("Console health after the rollback: ok.");
  });

  it("applies nothing when the administrator stops at a step summary", async () => {
    const { port, calls } = fakePort({ health: ["failed"] });
    const { io } = fakeIo(() => false);
    const r = await runRefresh(port, io, { planOnly: false });
    expect(r.outcome).toBe("held");
    expect(r.rollback?.outcome).toBe("declined");
    expect(calls.filter((c) => c.startsWith("apply"))).toEqual([]);
  });

  it("rolls back nothing when console health cannot be read (no proof, no step)", async () => {
    const { port, calls } = fakePort({ health: [null] });
    const { io, out } = fakeIo();
    const r = await runRefresh(port, io, { planOnly: false });
    expect(r.outcome).toBe("unproven");
    expect(calls).toEqual(["reconcile", "health"]);
    expect(out.join("\n")).toContain("nothing was rolled back");
  });

  it("holds within D-G12's floor: a previous release below the adopted release's floor is not planned", async () => {
    const adopted = { ...V2, rollback_floor: 11 };
    const { port, calls } = fakePort({ health: ["failed"], adopted });
    const { io, out } = fakeIo();
    const r = await runRefresh(port, io, { planOnly: false });
    expect(r.outcome).toBe("held");
    expect(r.issues.map((i) => i.code)).toEqual(["ROLLBACK_BELOW_FLOOR"]);
    expect(calls.some((c) => c.startsWith("plan") || c.startsWith("apply"))).toBe(false);
    expect(out.join("\n")).toContain("An approver needs to sign the adoption of a working release.");
  });

  it("holds with no previous adopted release, or before the first signature, and names sign-offline", async () => {
    for (const s of [{ previous: null }, { previous: V2 }, { mode: "pre_genesis" as const }] satisfies Script[]) {
      const { port, calls } = fakePort({ health: ["failed"], ...s });
      const { io, out } = fakeIo();
      const r = await runRefresh(port, io, { planOnly: false });
      expect(r.outcome, JSON.stringify(s)).toBe("held");
      expect(calls.some((c) => c.startsWith("apply"))).toBe(false);
      if (s.mode === undefined) expect(out.join("\n")).toContain(SIGN_OFFLINE_COMMAND);
    }
  });

  it("with no terminal prints the rollback's step summaries and applies nothing", async () => {
    const { port, calls } = fakePort({ health: ["failed"] });
    const { io, out } = fakeIo();
    const r = await runRefresh(port, io, { planOnly: true });
    expect(r.outcome).toBe("planned");
    expect(calls.filter((c) => c.startsWith("apply"))).toEqual([]);
    expect(out.join("\n")).toContain("needs a terminal");
  });
});

describe("the website's recovery page", () => {
  it("names authority sign-offline as the way to sign with no console, and both recovery commands", () => {
    const text = RECOVERY_PAGE.flatMap((s) => [s.heading, ...s.lines]).join("\n");
    expect(text).toContain("warden authority sign-offline");
    expect(text).toContain("warden refresh");
    expect(text).toContain("warden door reissue <e-mail>");
    expect(text).toContain("never needed for a setting while the console works");
  });
});

// (wiring audit 2, B3, B6): `warden refresh` over the install gate head's real handler. The bell runs; console
// health is not readable through the head yet (the adoption watch is), so nothing is rolled back; and the estate
// binding the launcher's admin trees read is recorded from the head's own status.
describe("refresh over the install service head", () => {
  it("rings the reconcile trigger, rolls nothing back on unproven health, and records the adopted release", async () => {
    const { foundedWorld, gateHeadAt } = await import("./__fixtures__/gate-head.js");
    const { headUpgradePort } = await import("./gate-client.js");
    const { recordAdoption, ADOPTED_FILE } = await import("./adopted.js");
    const w = foundedWorld();
    const head = gateHeadAt(w);
    const port = headUpgradePort(head.invoke);
    const lines: string[] = [];
    const r = await runRefresh(
      port,
      {
        out: (l) => lines.push(...l),
        approve: async () => false,
        consoleLink: (x) => x.version,
        now: () => 0,
        sleep: () => Promise.resolve(),
      },
      { planOnly: true },
    );
    expect(r.outcome).toBe("unproven");
    expect(head.sent.map((p) => p.op)).toEqual(["reconcile", "runtime"]);
    const written = new Map<string, string>();
    const ok = await recordAdoption(port.status, "/estate", Date.parse("2026-10-23T10:00:00Z"), {
      mkdir: () => undefined,
      write: (f, t) => void written.set(f, t),
      rename: (from, to) => {
        written.set(to, written.get(from) ?? "");
        written.delete(from);
      },
    });
    expect(ok).toBe(true);
    expect(written.get(`/estate/abcd2345/${ADOPTED_FILE}`)).toBe(
      [
        "wardensec-adopted 1",
        "install abcd2345",
        `release ${w.rel.m.release}`,
        `sha256 ${w.rel.sha}`,
        "recorded 2026-10-23T10:00:00Z",
        "end",
        "",
      ].join("\n"),
    );
  });
});
