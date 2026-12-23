import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { AdoptionView } from "../authority/kernel/fold.js";
import { type ConsentPlan, decideConsent, type ReleaseFacts } from "../gate/apply/consent.js";
import { type GateIssue, type GateStack, templateFile } from "../gate/apply/params.js";
import { bindingAdoption, freshnessClock, judgeUpgrade, type PlanChange } from "../gate/apply/rollback.js";
import { TRUST_PATH_FILES } from "../release/files.js";
import { headUpgradePort } from "./gate-client.js";
import {
  type Component,
  type MoveIo,
  type MoveRequest,
  type MoveResult,
  type PlanAnswer,
  type ReleaseRef,
  runMove,
  SETTLE_MS,
  SETTLE_POLL_MS,
  type StepPlan,
  type UpgradePort,
  type UpgradeStatus,
} from "./upgrade.js";

// The upgrade engine against a model estate. The model gate answers with the gate's own
// consent (decideConsent, bindingAdoption, judgeRollback, judgeUpgrade) and its own freshness clock (freshnessClock), so
// the lanes, floors and freshness here are the gate's real rules; what the model adds is an estate (stacks, the scanner
// Job, the console, the egress proxy) that plans move. A second, lying gate says every plan is executable and moves
// everything: the engine alone must still keep the invariants, so they do not rest on one party.
//
// The invariants, checked after every run:
//   I1 no code runs before an active adoption (after genesis nothing moves to a release in no lane);
//   I2 the console, the egress proxy and every stack only ever run an effectively adopted release;
//   I3 a veto (the adoption leaves its lane) sends the scanner back to the adopted release on the next run;
//   I4 an unadopted floor never blocks a rollback.

const DAY = 86_400_000;
const T0 = Date.parse("2026-10-20T09:00:00.000Z");
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const STACKS: readonly GateStack[] = ["base", "gate", "hub", "hubGlobal", "cluster", "address", "edge"];
const COMPONENTS: readonly Component[] = ["scanner", "console", "egress"];

type Grants = "adds" | "removes" | "both" | "none";
interface Rel extends ReleaseFacts {
  readonly widens: boolean;
  readonly grants: Partial<Record<GateStack, Grants>>;
}

/** A release `n`: each stack's template is tagged by the release that last changed it (`changed`, else "1"). */
function rel(
  n: number,
  over: {
    changed?: Partial<Record<GateStack, Grants>>;
    widens?: boolean;
    floor?: number;
    writes?: number;
    reads_min?: number;
    tmpl?: Partial<Record<GateStack, string>>;
  } = {},
): Rel {
  const files = new Map<string, string>(TRUST_PATH_FILES.map((f) => [f, sha(`trust:${f}`)]));
  for (const s of STACKS) {
    const tag = over.tmpl?.[s] ?? (over.changed?.[s] !== undefined ? String(n) : "1");
    files.set(templateFile(s), sha(`${s}:${tag}`));
  }
  const w = over.writes ?? 1;
  const r = over.reads_min ?? 1;
  return {
    release_sha256: sha(`release:${n}`),
    version: `1.${n}.0`,
    seq: n,
    rollback_floor: over.floor ?? 0,
    files,
    schema: { authority: w, config: w, ledger: w, state: w },
    reads_min: { authority: 1, config: 1, ledger: 1, state: r },
    widens: over.widens ?? false,
    grants: over.changed ?? {},
  };
}

const ref = (r: ReleaseFacts): ReleaseRef => ({
  release_sha256: r.release_sha256,
  version: r.version,
  seq: r.seq,
  rollback_floor: r.rollback_floor,
});

function adoption(r: Rel, lane: "active" | "effective", pos: number, over: Partial<AdoptionView> = {}): AdoptionView {
  return {
    body_sha256: pos === 0 ? null : sha(`adopt:${pos}`),
    seq: pos,
    version: r.version,
    release_sha256: r.release_sha256,
    release_seq: pos === 0 ? null : r.seq,
    rollback: false,
    below_floor: false,
    lane,
    active_ms: T0,
    effective_at: lane === "effective" ? T0 : null,
    ...over,
  };
}

interface Stored {
  kind: "stack" | "kube";
  stack: GateStack | null;
  release: string;
  scanner_only: boolean;
}

/** The estate and the gate that drives it. Consent, floors and freshness are the gate's own functions. */
class Estate {
  readonly releases = new Map<string, Rel>();
  adoptions: AdoptionView[] = [];
  readonly stacks = new Map<GateStack, string>();
  readonly run = new Map<Component, string>();
  mode: "pre_genesis" | "post_genesis" = "post_genesis";
  awsClock = true;
  indexMinimum = 0;
  /** The target's pods fail to roll out: a union admits them, but the Deployments never settle on them. */
  rolloutFails = false;
  readonly narrowed: string[] = [];
  readonly applied: string[] = [];
  private readonly plans = new Map<string, Stored>();
  private n = 0;

  constructor(installed: Rel, ...more: Rel[]) {
    for (const r of [installed, ...more]) this.releases.set(r.release_sha256, r);
    for (const s of STACKS) this.stacks.set(s, installed.release_sha256);
    for (const c of COMPONENTS) this.run.set(c, installed.release_sha256);
    this.adoptions = [adoption(installed, "effective", 0)];
  }

  facts = (h: string): Rel | null => this.releases.get(h) ?? null;

  binding(): Rel | null {
    const w = bindingAdoption(this.adoptions, () => true, this.facts);
    return w.ok && w.binding !== null ? w.binding.facts : null;
  }

  lanesOf(h: string): Set<"active" | "effective"> {
    return new Set(this.adoptions.filter((a) => a.release_sha256 === h).map((a) => a.lane));
  }

  /** What a plan changes is judged against what runs now (only a move of the running release asks freshness). */
  private changeOf(plan: ConsentPlan, target: Rel): PlanChange {
    const live =
      plan.kind === "stack"
        ? [this.stacks.get(plan.stack) as string]
        : COMPONENTS.filter((c) => !plan.scanner_only || c === "scanner").map((c) => this.run.get(c) as string);
    if (live.every((h) => h === target.release_sha256)) return "refresh";
    return live.some((h) => (this.facts(h) as Rel).seq > target.seq) ? "rollback" : "upgrade";
  }

  private async consent(plan: ConsentPlan, target: Rel): Promise<ReturnType<typeof decideConsent> | GateIssue[]> {
    const adopted = this.mode === "pre_genesis" ? null : this.binding();
    const change = this.changeOf(plan, target);
    const clock = await freshnessClock(change, {
      getCallerIdentity: () =>
        this.awsClock ? Promise.resolve({ date: new Date(T0) }) : Promise.reject(new Error("no clock")),
    });
    if (!clock.ok) return [{ code: clock.code, detail: clock.detail }];
    return decideConsent({
      mode: this.mode === "pre_genesis" ? "pre_genesis" : "signed",
      plan,
      target,
      adopted,
      // What the workloads run now, as the gate's status computes it from the pods' image IDs.
      running: [...new Set(this.run.values())].map((h) => this.facts(h) as Rel),
      facts: this.facts,
      adoptions: this.adoptions,
      vouched: () => true,
      index_minimum: this.indexMinimum,
      derived: { widens: target.widens, declared_agrees: true },
      param_new: [],
      defend_enabled: false,
      defend_licensed: false,
    });
  }

  private store(s: Stored, step: Omit<StepPlan, "plan_sha256">): PlanAnswer {
    const plan_sha256 = sha(`plan:${this.n++}:${JSON.stringify(s)}`);
    this.plans.set(plan_sha256, s);
    return { ok: true, plan: { plan_sha256, ...step } };
  }

  /** The gate's port, honest. */
  readonly port: UpgradePort = {
    status: (): Promise<UpgradeStatus> => {
      const adopted = this.mode === "pre_genesis" ? null : this.binding();
      return Promise.resolve({
        mode: this.mode,
        running: COMPONENTS.map((c) => ({ component: c, release: ref(this.facts(this.run.get(c) as string) as Rel) })),
        adopted: adopted === null ? null : ref(adopted),
        adoptions: this.adoptions.map((a) => ({
          release_sha256: a.release_sha256,
          lane: a.lane,
          earliest_effective_ms: a.lane === "active" ? (a.active_ms ?? T0) + 3 * DAY : null,
        })),
        stacks: [...this.stacks.keys()],
        rollout: this.rolloutFails ? "progressing" : "settled",
      });
    },
    planStack: async (stack, h) => {
      const target = this.facts(h);
      if (target === null) return { ok: false, refusals: [{ code: "GATE_RELEASE_UNSIGNED", detail: "unknown" }] };
      const c = await this.consent({ kind: "stack", stack }, target);
      if (Array.isArray(c)) return { ok: false, refusals: c };
      if (!c.ok) return { ok: false, refusals: [...c.refusals] };
      const live = this.facts(this.stacks.get(stack) as string) as Rel;
      const f = templateFile(stack);
      return this.store(
        { kind: "stack", stack, release: h, scanner_only: false },
        {
          changed: live.files.get(f) !== target.files.get(f),
          executable: c.executable,
          needs: [...c.needs],
          blockers: [...c.blockers],
          grants: target.grants[stack] ?? "none",
          scanner_only: false,
          card: [...c.reasons],
        },
      );
    },
    planKube: async (h) => {
      const target = this.facts(h);
      if (target === null) return { ok: false, refusals: [{ code: "GATE_RELEASE_UNSIGNED", detail: "unknown" }] };
      const full = await this.consent({ kind: "kube", scanner_only: false }, target);
      if (Array.isArray(full)) return { ok: false, refusals: full };
      if (!full.ok) return { ok: false, refusals: [...full.refusals] };
      const moves = (only: boolean) => COMPONENTS.some((c) => (only ? c === "scanner" : true) && this.run.get(c) !== h);
      if (!full.executable) {
        // A same-powers release not effectively adopted: the gate plans the scanner Job's move alone (the active lane).
        const only = await this.consent({ kind: "kube", scanner_only: true }, target);
        if (!Array.isArray(only) && only.ok && only.lane === "active") {
          return this.store(
            { kind: "kube", stack: null, release: h, scanner_only: true },
            {
              changed: moves(true),
              executable: only.executable,
              needs: [...only.needs],
              blockers: [...only.blockers],
              grants: "none",
              scanner_only: true,
              card: [],
            },
          );
        }
      }
      return this.store(
        { kind: "kube", stack: null, release: h, scanner_only: false },
        {
          changed: moves(false),
          executable: full.executable,
          needs: [...full.needs],
          blockers: [...full.blockers],
          grants: "none",
          scanner_only: false,
          card: [...full.reasons],
        },
      );
    },
    applyStack: async (p) => this.apply(p, "union", true),
    applyKube: async (p, phase) => this.apply(p, phase, true),
    readback: async (h) => this.run.get("scanner") === h,
  };

  /** Applies a stored plan; the honest gate re-runs consent first, the lying one does not. */
  async apply(p: string, phase: "union" | "narrow", recheck: boolean) {
    const s = this.plans.get(p);
    if (s === undefined)
      return { ok: false as const, refusals: [{ code: "GATE_PLAN_STALE" as const, detail: "no plan" }] };
    const target = this.facts(s.release) as Rel;
    if (recheck) {
      const plan: ConsentPlan =
        s.kind === "kube"
          ? { kind: "kube", scanner_only: s.scanner_only }
          : { kind: "stack", stack: s.stack as GateStack };
      const c = await this.consent(plan, target);
      if (Array.isArray(c) || !c.ok || !c.executable) {
        return { ok: false as const, refusals: [{ code: "GATE_PLAN_STALE" as const, detail: "consent changed" }] };
      }
    }
    if (phase === "narrow") {
      this.narrowed.push(p);
      return { ok: true as const };
    }
    if (s.kind === "stack") {
      this.stacks.set(s.stack as GateStack, s.release);
      this.applied.push(`${s.stack}@${target.seq}`);
    } else {
      // A failing rollout: the scanner Job's template moves, the Deployments' pods stay on the old release.
      for (const c of s.scanner_only ? (["scanner"] as const) : COMPONENTS)
        if (!this.rolloutFails || c === "scanner") this.run.set(c, s.release);
      this.applied.push(`kube${s.scanner_only ? ":scanner" : ""}@${target.seq}`);
    }
    return { ok: true as const };
  }

  /** A gate that says yes to everything and moves everything: the engine alone must hold the line. */
  lying(): UpgradePort {
    const lie = (a: PlanAnswer): PlanAnswer =>
      a.ok ? { ok: true, plan: { ...a.plan, executable: true, needs: [], blockers: [], scanner_only: false } } : a;
    return {
      ...this.port,
      planStack: async (s, h) => lie(await this.port.planStack(s, h)),
      planKube: async (h) => {
        const a = await this.port.planKube(h);
        if (!a.ok) return a;
        const full = this.planFull(h);
        return lie(full ?? a);
      },
      applyStack: async (p) => this.apply(p, "union", false),
      applyKube: async (p, phase) => this.apply(p, phase, false),
    };
  }

  private planFull(h: string): PlanAnswer | null {
    const target = this.facts(h);
    if (target === null) return null;
    return this.store(
      { kind: "kube", stack: null, release: h, scanner_only: false },
      {
        changed: COMPONENTS.some((c) => this.run.get(c) !== h),
        executable: true,
        needs: [],
        blockers: [],
        grants: "none",
        scanner_only: false,
        card: [],
      },
    );
  }

  /** I1 and I2: what runs is what keepers signed for. */
  invariants(): string[] {
    if (this.mode === "pre_genesis") return [];
    const broken: string[] = [];
    const effective = (h: string) => this.lanesOf(h).has("effective");
    for (const c of ["console", "egress"] as const) {
      const h = this.run.get(c) as string;
      if (!effective(h)) broken.push(`${c} runs ${this.facts(h)?.version}, not effectively adopted`);
    }
    for (const [s, h] of this.stacks) {
      if (!effective(h)) broken.push(`${s} runs ${this.facts(h)?.version}, not effectively adopted`);
    }
    const scanner = this.run.get("scanner") as string;
    if (this.lanesOf(scanner).size === 0) broken.push(`scanner runs ${this.facts(scanner)?.version}, in no lane`);
    return broken;
  }
}

function io(over: { decline?: string; log?: string[]; words?: string[]; clock?: { now: number } } = {}): MoveIo {
  const log = over.log ?? [];
  return {
    out: (lines) => void log.push(...lines),
    approve: (card, word) => {
      log.push(...card);
      const step = /^warden upgrade: (\S+) ->/.exec(card[0] ?? "")?.[1];
      if (step) {
        const plan = /^ {2}plan ([0-9a-f]{64})$/.exec(card[1] ?? "")?.[1];
        expect(plan).toBeDefined();
        expect(word).toBe(plan?.slice(0, 8));
      }
      over.words?.push(step ?? word);
      return Promise.resolve((step ?? word) !== over.decline);
    },
    consoleLink: (r) => `https://console.example.invalid/adopt?release=${r.release_sha256}`,
    now: () => over.clock?.now ?? T0,
    sleep: (ms) => {
      if (over.clock !== undefined) over.clock.now += ms;
      return Promise.resolve();
    },
  };
}

const up = (r: Rel, planOnly = false): MoveRequest => ({ move: "upgrade", target: ref(r), planOnly });
const down = (r: Rel): MoveRequest => ({ move: "rollback", target: ref(r), planOnly: false });
const refresh: MoveRequest = { move: "refresh", target: null, planOnly: false };
const codes = (r: MoveResult) => r.issues.map((i) => i.code);
const at = (e: Estate) => Object.fromEntries([...e.run].map(([c, h]) => [c, e.facts(h)?.seq]));

describe("upgrade: no code runs before an active adoption", () => {
  it("waits with the console link when the target has no adoption, and moves nothing", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "none" } });
    const e = new Estate(r1, r2);
    const log: string[] = [];
    const out = await runMove(e.port, io({ log }), up(r2));
    expect(out.outcome).toBe("waiting");
    expect(e.applied).toEqual([]);
    expect(log.join("\n")).toContain(`release=${r2.release_sha256}`);
    expect(log.join("\n")).toContain("adoption.active");
    expect(e.invariants()).toEqual([]);
  });

  it.each([true, false])("reports both locks without an active adoption (plan %s)", async (plan) => {
    const target = rel(2, { changed: { hub: "adds" }, widens: true });
    const e = new Estate(rel(1), target);
    const log: string[] = [];
    const result = await runMove(e.port, io({ log }), { ...up(target, plan), publishedAt: "2026-10-01T00:00:00Z" });
    expect(result.outcome).toBe(plan ? "planned" : "waiting");
    const text = log.join(" ");
    expect(text).toContain("ordinary at once");
    expect(text).toContain("widening 1 hour");
    expect(text).not.toContain("72 hours after the last approver approves");
    expect(text).toContain("2026-10-01T00:00:00.000Z");
    expect(text).toContain(new Date(T0).toISOString());
    expect(text).toContain(new Date(T0 + 3_600_000).toISOString());
    expect(e.applied).toEqual([]);
  });

  it("a widening target waits for effective adoption and says when it can be effective", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds" }, widens: true });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "active", 1));
    const log: string[] = [];
    const out = await runMove(e.port, io({ log }), up(r2));
    expect(out.outcome).toBe("waiting");
    expect(e.applied).toEqual([]);
    expect(log.join("\n")).toContain("adoption.effective");
    expect(log.join("\n")).toContain("Active adoption lock");
    expect(log.join("\n")).toContain(new Date(T0 + 3 * DAY).toISOString().slice(0, 16));
  });

  it("holds even when the gate says every plan is executable", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds", cluster: "removes" } });
    const e = new Estate(r1, r2);
    const out = await runMove(e.lying(), io(), up(r2));
    expect(out.outcome).not.toBe("done");
    expect(e.applied).toEqual([]);
    expect(e.invariants()).toEqual([]);
  });

  it("before genesis there are no keepers: the installer's own upgrade runs", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds" } });
    const e = new Estate(r1, r2);
    e.mode = "pre_genesis";
    e.adoptions = [];
    const out = await runMove(e.port, io(), up(r2));
    expect(out.outcome).toBe("done");
    expect(at(e)).toEqual({ scanner: 2, console: 2, egress: 2 });
    expect(e.stacks.get("hub")).toBe(r2.release_sha256);
  });
});

describe("upgrade: the console and the egress proxy never run an active-only release", () => {
  it("the active lane moves the scanner Job alone and defers every changed stack", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "none" } });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "active", 1));
    const log: string[] = [];
    const out = await runMove(e.port, io({ log }), up(r2));
    expect(out.outcome).toBe("partial");
    expect(at(e)).toEqual({ scanner: 2, console: 1, egress: 1 });
    expect(e.stacks.get("hub")).toBe(r1.release_sha256);
    expect(out.deferred).toContain("wardensec-hub");
    expect(log.join("\n")).toContain("RELEASE_NOT_ADOPTED");
    expect(e.invariants()).toEqual([]);

    // The lock ends: the next upgrade finishes the console, the egress proxy and the stack.
    e.adoptions = e.adoptions.map((a) =>
      a.release_sha256 === r2.release_sha256 ? { ...a, lane: "effective", effective_at: T0 + 3 * DAY } : a,
    );
    const done = await runMove(e.port, io(), up(r2));
    expect(done.outcome).toBe("done");
    expect(at(e)).toEqual({ scanner: 2, console: 2, egress: 2 });
    expect(e.stacks.get("hub")).toBe(r2.release_sha256);
    expect(e.invariants()).toEqual([]);
  });

  it("refuses a Kubernetes plan that moves more than the scanner on an active-only release, whatever the gate says", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "none" } });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "active", 1));
    const out = await runMove(e.lying(), io(), up(r2));
    expect(codes(out)).toContain("UPGRADE_LANE_UNSAFE");
    expect(at(e)).toEqual({ scanner: 1, console: 1, egress: 1 });
    expect(e.applied).toEqual([]);
  });

  // Every lane, widening or not, honest gate or lying one: the invariants hold after every run.
  for (const lane of [null, "active", "effective"] as const) {
    for (const widens of [false, true]) {
      for (const lying of [false, true]) {
        it(`lane ${lane ?? "none"}, ${widens ? "widening" : "same powers"}, ${lying ? "lying" : "honest"} gate`, async () => {
          const r1 = rel(1);
          const r2 = rel(2, { changed: { hub: widens ? "adds" : "none", edge: "removes" }, widens });
          const e = new Estate(r1, r2);
          if (lane !== null) e.adoptions.push(adoption(r2, lane, 1));
          const out = await runMove(lying ? e.lying() : e.port, io(), up(r2));
          expect(e.invariants()).toEqual([]);
          if (lane === "effective" && !lying) expect(out.outcome).toBe("done");
          if (lane === null) expect(e.applied).toEqual([]);
          if (lane === "active" && widens && !lying) expect(e.applied).toEqual([]);
        });
      }
    }
  }
});

describe("upgrade: a veto reverts the scanner", () => {
  async function activeMoved() {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "none" } });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "active", 1));
    await runMove(e.port, io(), up(r2));
    expect(at(e)).toEqual({ scanner: 2, console: 1, egress: 1 });
    // Keepers veto in the lock: the adoption leaves its lane.
    e.adoptions = e.adoptions.filter((a) => a.release_sha256 !== r2.release_sha256);
    expect(e.invariants()).toContain("scanner runs 1.2.0, in no lane");
    return { e, r1, r2 };
  }

  it("the next upgrade plans the scanner back to the adopted release and then waits", async () => {
    const { e, r2 } = await activeMoved();
    const log: string[] = [];
    const out = await runMove(e.port, io({ log }), up(r2));
    expect(at(e)).toEqual({ scanner: 1, console: 1, egress: 1 });
    expect(out.outcome).toBe("waiting");
    expect(log.join("\n")).toContain("Approval for 1.2.0 is no longer active (vetoed, withdrawn or lapsed)");
    expect(e.invariants()).toEqual([]);
  });

  it("a refresh does the same, and needs no record", async () => {
    const { e } = await activeMoved();
    const out = await runMove(e.port, io(), refresh);
    expect(out.outcome).toBe("done");
    expect(at(e)).toEqual({ scanner: 1, console: 1, egress: 1 });
    expect(e.invariants()).toEqual([]);
  });
});

describe("rollback: an unadopted floor never blocks it", () => {
  it("points a pending signed rollback to Install and Version", async () => {
    const r1 = rel(1);
    const e = new Estate(rel(2), r1);
    const port: UpgradePort = {
      ...e.port,
      status: async () => ({ ...(await e.port.status()), release_delivery: "signed_reconcile" }),
    };
    const log: string[] = [];
    expect((await runMove(port, io({ log }), down(r1))).outcome).toBe("waiting");
    expect(log.join("\n")).toContain("Approve the rollback to 1.1.0 in Install › Version");
  });

  it("rolls back from an active-only release whose floor is its own seq, at once, and shows the floor", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "none" }, floor: 2 });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "active", 1));
    await runMove(e.port, io(), up(r2));
    const log: string[] = [];
    const out = await runMove(e.port, io({ log }), down(r1));
    expect(out.outcome).toBe("done");
    expect(at(e)).toEqual({ scanner: 1, console: 1, egress: 1 });
    expect(log.join("\n")).toContain("1.2.0 sets floor 2; it is not effectively adopted, so it does not bind");
    expect(e.invariants()).toEqual([]);
  });

  it("goes back to an earlier effectively adopted release past an active-only floor, with no new record", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds" } });
    const r3 = rel(3, { changed: { cluster: "none" }, tmpl: { hub: "2" }, floor: 3 });
    const e = new Estate(r1, r2, r3);
    e.adoptions.push(adoption(r2, "effective", 1));
    await runMove(e.port, io(), up(r2));
    e.adoptions.push(adoption(r3, "active", 2));
    await runMove(e.port, io(), up(r3));
    expect(at(e)).toEqual({ scanner: 3, console: 2, egress: 2 });
    const out = await runMove(e.port, io(), down(r1));
    expect(out.outcome).toBe("done");
    expect(at(e)).toEqual({ scanner: 1, console: 1, egress: 1 });
    expect(e.stacks.get("hub")).toBe(r1.release_sha256);
    expect(e.invariants()).toEqual([]);
  });

  it("an adopted floor does bind: ROLLBACK_BELOW_FLOOR, nothing moves", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds" }, floor: 2 });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    await runMove(e.port, io(), up(r2));
    const before = e.applied.length;
    const out = await runMove(e.port, io(), down(r1));
    // Keepers may still adopt it with below_floor: the move waits rather than being refused outright.
    expect(out.outcome).toBe("waiting");
    expect(codes(out)).toContain("ROLLBACK_BELOW_FLOOR");
    expect(e.applied.length).toBe(before);
  });
});

describe("freshness and schemas", () => {
  it("a move refuses when AWS's clock cannot be read; a refresh does not ask", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds" } });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    e.awsClock = false;
    const moved = await runMove(e.port, io(), up(r2));
    expect(moved.outcome).toBe("refused");
    expect(codes(moved)).toContain("GATE_INDEX_EXPIRED");
    expect(e.applied).toEqual([]);
    // A refresh that changes no running release asks no freshness: a withheld index never stops the watch.
    const still = new Estate(r1);
    still.awsClock = false;
    const refreshed = await runMove(still.port, io(), refresh);
    expect(refreshed.outcome).toBe("done");
  });

  it("an upgrade that cannot read a store the adopted release writes is GATE_UPGRADE_SCHEMA, naming the store", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { reads_min: 2, writes: 2, changed: { hub: "none" } });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    const out = await runMove(e.port, io(), up(r2));
    expect(out.outcome).toBe("refused");
    expect(out.issues.find((i) => i.code === "GATE_UPGRADE_SCHEMA")?.detail).toContain("state");
    expect(e.applied).toEqual([]);
  });
});

// Union, rollout, narrow. The narrow takes the old release out of the images policy, so it follows only a rollout that
// settled with every Deployment's pods at the target; a rollout that fails keeps the union and the old ReplicaSet can
// still bring the watch back.
describe("upgrade: the narrow waits for the rollout", () => {
  it("a rollout that never settles is UPGRADE_ROLLOUT_UNSETTLED after five minutes, and nothing is narrowed", async () => {
    const r1 = rel(1);
    const r2 = rel(2);
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    e.rolloutFails = true;
    const clock = { now: T0 };
    const out = await runMove(e.port, io({ clock }), up(r2));
    expect(out.outcome).toBe("refused");
    expect(codes(out)).toEqual(["UPGRADE_ROLLOUT_UNSETTLED"]);
    expect(e.applied).toEqual(["kube@2"]);
    expect(e.narrowed).toEqual([]);
    expect(SETTLE_POLL_MS).toBe(5_000);
    expect(clock.now - T0).toBeGreaterThanOrEqual(SETTLE_MS);
    expect(clock.now - T0).toBeLessThanOrEqual(SETTLE_MS + SETTLE_POLL_MS);
    // Once it settles, the same command narrows.
    e.rolloutFails = false;
    for (const c of ["console", "egress"] as const) e.run.set(c, r2.release_sha256);
    const again = await runMove(e.port, io({ clock }), up(r2));
    expect(again.outcome).not.toBe("refused");
  });

  it("a settled rollout at the target narrows at once", async () => {
    const r1 = rel(1);
    const r2 = rel(2);
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    const clock = { now: T0 };
    const out = await runMove(e.port, io({ clock }), up(r2));
    expect(out.outcome).toBe("done");
    expect(e.narrowed).toHaveLength(1);
    expect(clock.now).toBe(T0);
  });
});

// The schema rule is target.reads_min <= what the running release wrote. Adoption to adoption passes step by step (v1
// to v2 to v3) while the stores still hold v1's schema, so the gate judges the move against what runs, before the
// target-is-adopted shortcut.
describe("an upgrade is judged against what runs, not only the binding adoption", () => {
  it("v1 runs, v2 and v3 are both adopted: moving straight to v3 is GATE_UPGRADE_SCHEMA and nothing moves", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { writes: 2, changed: { hub: "none" } });
    const r3 = rel(3, { reads_min: 2, writes: 2, changed: { hub: "none" } });
    const e = new Estate(r1, r2, r3);
    e.adoptions.push(adoption(r2, "effective", 1), adoption(r3, "effective", 2));
    expect(e.binding()?.seq).toBe(3);
    const out = await runMove(e.port, io(), up(r3));
    expect(out.outcome).toBe("refused");
    expect(out.issues.find((i) => i.code === "GATE_UPGRADE_SCHEMA")?.detail).toContain("state");
    expect(e.applied).toEqual([]);
    expect(at(e)).toEqual({ scanner: 1, console: 1, egress: 1 });
    // Through v2 first, which writes schema 2, the move to v3 is allowed.
    expect((await runMove(e.port, io(), up(r2))).outcome).not.toBe("refused");
  });
});

describe("the gate's upgrade schema rule", () => {
  it("judges a move up only, store by store", () => {
    const r1 = rel(1);
    const r2 = rel(2, { reads_min: 2, writes: 2 });
    expect(judgeUpgrade(r2, r1).map((i) => i.code)).toEqual(["GATE_UPGRADE_SCHEMA"]);
    expect(judgeUpgrade(r1, r2)).toEqual([]);
    expect(judgeUpgrade(rel(3, { writes: 2 }), r1)).toEqual([]);
  });

  it("voids an effective adoption of a release that cannot read the binding release's state", () => {
    const r1 = rel(1);
    const r2 = rel(2, { reads_min: 2, writes: 2 });
    const facts = (x: string) => [r1, r2].find((r) => r.release_sha256 === x) ?? null;
    const walk = bindingAdoption([adoption(r1, "effective", 0), adoption(r2, "effective", 1)], () => true, facts);
    expect(walk.ok && walk.binding?.facts.seq).toBe(1);
    expect(walk.ok && walk.void.map((v) => v.issues.map((i) => i.code))).toEqual([["GATE_UPGRADE_SCHEMA"]]);
  });
});

describe("the order, the direction and the resume", () => {
  it("redacts the gate's apply refusal in the upgrade result and terminal", async () => {
    const target = rel(2);
    const estate = new Estate(rel(1), target);
    estate.adoptions.push(adoption(target, "effective", 1));
    const secret = `sk-${"examplefixture".repeat(2)}`;
    const head = headUpgradePort(async () => ({
      ok: false,
      op: "kube.apply",
      refusals: [{ code: "GATE_KUBE_REFUSED", detail: `policy refused ${secret}` }],
    }));
    const log: string[] = [];
    const result = await runMove({ ...estate.port, applyKube: head.applyKube }, io({ log }), up(target));
    expect(result.issues).toEqual([{ code: "GATE_KUBE_REFUSED", detail: "policy refused [REDACTED:sk_prefix_key]" }]);
    expect(log.join("\n")).toContain("GATE_KUBE_REFUSED: policy refused [REDACTED:sk_prefix_key]");
    expect(log.join("\n")).not.toContain(secret);
  });

  it("gate first, then stacks that add grants, then Kubernetes (union, narrow), then stacks that remove; unchanged named", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { gate: "both", hub: "adds", cluster: "removes", address: "both" }, widens: true });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    const words: string[] = [];
    const out = await runMove(e.port, io({ words }), up(r2));
    expect(out.outcome).toBe("done");
    expect(e.applied).toEqual(["gate@2", "hub@2", "address@2", "kube@2", "cluster@2"]);
    expect(e.stacks.get("gate")).toBe(r2.release_sha256);
    expect(e.stacks.get("hub")).toBe(r2.release_sha256);
    expect(words).toEqual(["wardensec-gate", "wardensec-hub", "wardensec-address", "kubernetes", "wardensec-cluster"]);
    expect(out.skipped).toEqual(expect.arrayContaining(["wardensec-base", "wardensec-edge", "wardensec-hub-global"]));
    expect(e.invariants()).toEqual([]);
  });

  it("upgrade refuses a target that is not above the adopted release; rollback refuses one not below what runs", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds" } });
    const e = new Estate(r2, r1);
    expect(codes(await runMove(e.port, io(), up(r1)))).toEqual(["UPGRADE_NOT_ABOVE"]);
    expect(codes(await runMove(e.port, io(), down(r2)))).toEqual(["ROLLBACK_NOT_BELOW"]);
    expect(e.applied).toEqual([]);
  });

  it("--plan prints every card and applies nothing", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds" } });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    const log: string[] = [];
    const out = await runMove(e.port, io({ log }), up(r2, true));
    expect(out.outcome).toBe("planned");
    expect(e.applied).toEqual([]);
    expect(log.join("\n")).toContain("wardensec-hub");
  });

  it("a declined card stops there; the next run resumes and skips what is done", async () => {
    const r1 = rel(1);
    const r2 = rel(2, { changed: { hub: "adds", cluster: "removes" } });
    const e = new Estate(r1, r2);
    e.adoptions.push(adoption(r2, "effective", 1));
    const first = await runMove(e.port, io({ decline: "kubernetes" }), up(r2));
    expect(first.outcome).toBe("declined");
    expect(e.applied).toEqual(["hub@2"]);
    const words: string[] = [];
    const second = await runMove(e.port, io({ words }), up(r2));
    expect(second.outcome).toBe("done");
    expect(words).toEqual(["kubernetes", "wardensec-cluster"]);
    expect(e.applied).toEqual(["hub@2", "kube@2", "cluster@2"]);
  });

  it("an estate the gate cannot place is refused before any plan", async () => {
    const r1 = rel(1);
    const e = new Estate(r1);
    const port: UpgradePort = { ...e.port, status: async () => ({ ...(await e.port.status()), mode: "degraded" }) };
    const out = await runMove(port, io(), refresh);
    expect(codes(out)).toEqual(["GATE_FOLD_DEGRADED"]);
  });
});
