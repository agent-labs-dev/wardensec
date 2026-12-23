import { describe, expect, it } from "vitest";
import { ACCOUNT, aggregates, event, RUN_ID } from "../../../model/__fixtures__/samples.js";
import type { EventPrincipal, EventRecord } from "../../../model/event.js";
import { startCpuTimer } from "../../../testing/__fixtures__/cpu-time.js";
import { property, Rand } from "../../../testing/rng.js";
import { type CheckOutcome, checkClaim } from "../../claims.js";
import { buildEvidenceStore, type EvidenceStore } from "../../store.js";
import { LOCKSTEP, lockstepMoments, lockstepPartners } from "./lockstep.js";
import {
  AGENT_PACE,
  agentPaceWindow,
  BROAD_ENUMERATION,
  broadEnumerationWindow,
  MACHINE_PACE,
  machinePaceWindow,
} from "./pace.js";

// Coordination pace shapes and lockstep, including paced enumeration with jittered 2 to
// 20 second gaps is agent_pace; a script is machine_pace; a breadth burst is broad_enumeration; three principals
// calling together are lockstep. None is ever rejected (the run does not hold every read call), and each fast window
// search equals a brute force over every window.

const START = Date.parse("2026-09-08T06:00:00Z");
let n = 0;
const tid = (): `t/${string}` => `t/00000000-0000-4000-8000-${(++n).toString(16).padStart(12, "0")}`;
const hex = (i: number): string => i.toString(16).padStart(32, "0");

const ALICE = { arn_h: hex(1), access_key_h: hex(2), handle: "user-1" };

function call(
  atMs: number,
  name: string,
  service: string,
  p: Partial<EventPrincipal> = ALICE,
  read = true,
): EventRecord {
  const base = event();
  const e = {
    ...base,
    tid: tid(),
    time: new Date(atMs).toISOString(),
    event_source: `${service}.amazonaws.com`,
    event_name: name,
    read_only: read,
    request: {},
    resources: [],
    principal: { ...base.principal, ...p },
  } as EventRecord;
  delete (e as { response_ref?: unknown }).response_ref;
  return e;
}

function storeOf(events: readonly EventRecord[]): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-09T00:00:00Z",
    horizon: "2026-09-09T00:00:00Z",
    evidence: [],
    events,
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
}

const verdict = (o: CheckOutcome): string => (o.reason === undefined ? o.status : `${o.status}:${o.reason}`);
const check = (claim: { t: string } & Record<string, unknown>, store: EvidenceStore, closure: string[]): CheckOutcome =>
  checkClaim(claim, { closure }, store);

const letters = (i: number): string =>
  String.fromCharCode(65 + (i % 26)) + String.fromCharCode(65 + Math.floor(i / 26));

// An LLM-driven enumeration: `count` distinct read names over `services` services, gaps drawn from [lo, hi] seconds.
function enumeration(r: Rand, count: number, services: number, lo: number, hi: number, p = ALICE): EventRecord[] {
  let t = START;
  return Array.from({ length: count }, (_, i) => {
    if (i > 0) t += r.int(lo, hi) * 1000;
    return call(t, `Describe${letters(i)}`, `svc${i % services}`, p);
  });
}

describe("agent_pace", () => {
  const rand = (seed: number): Rand => new Rand(seed);

  it("confirms LLM-paced enumeration with jittered 2 to 20 second gaps across 8 services over 10 minutes", () => {
    const calls = enumeration(rand(7), 60, 8, 2, 20);
    const span = Date.parse(calls[59]?.time ?? "") - START;
    expect(span).toBeGreaterThanOrEqual(AGENT_PACE.span_min_ms);
    const o = check({ t: "agent_pace", actor: calls[0]?.tid }, storeOf(calls), [calls[0]?.tid as string]);
    expect(verdict(o)).toBe("confirmed");
    expect(o.defect).toBe(false);
    expect(verdict(check({ t: "agent_pace", actor: "user-1" }, storeOf(calls), ["user-1"]))).toBe("confirmed");
  });

  it("needs 40 names, 8 services, 10 minutes and most gaps 1 to 30 seconds, and never rejects", () => {
    const cases: [string, EventRecord[]][] = [
      ["7 services", enumeration(rand(1), 60, 7, 12, 20)],
      ["39 names in 30 minutes", enumeration(rand(2), 39, 8, 40, 50)],
      ["a script, every gap under a second", enumeration(rand(3), 600, 8, 0, 0)],
      ["gaps of a minute", enumeration(rand(4), 60, 8, 31, 60)],
    ];
    for (const [why, calls] of cases) {
      const store = storeOf(calls);
      expect(verdict(check({ t: "agent_pace", actor: "user-1" }, store, ["user-1"])), why).toBe(
        "undecidable:NOT_COVERED",
      );
    }
    // Write calls are not reads.
    const writes = enumeration(rand(5), 60, 8, 12, 20).map((e) => ({ ...e, read_only: false }));
    expect(verdict(check({ t: "agent_pace", actor: "user-1" }, storeOf(writes), ["user-1"]))).toBe(
      "undecidable:NOT_COVERED",
    );
  });

  it("finds the window a brute force over every window finds", () => {
    property({ seed: 4004, runs: 120 }, (r) => {
      const calls: EventRecord[] = [];
      let t = START;
      for (let i = r.int(30, 140); i > 0; i--) {
        t += r.int(0, 40) * 1000;
        calls.push(call(t, `List${letters(r.int(0, 70))}`, `svc${r.int(0, 11)}`));
      }
      const brute = (): [number, number] | undefined => {
        const ms = calls.map((e) => Date.parse(e.time));
        for (let i = 0; i < calls.length; i++) {
          for (
            let j = i + 1;
            j < calls.length && (ms[j] as number) - (ms[i] as number) <= AGENT_PACE.span_max_ms;
            j++
          ) {
            const w = calls.slice(i, j + 1);
            let paced = 0;
            for (let k = i + 1; k <= j; k++) {
              const g = (ms[k] as number) - (ms[k - 1] as number);
              if (g >= AGENT_PACE.gap_min_ms && g <= AGENT_PACE.gap_max_ms) paced++;
            }
            if (
              (ms[j] as number) - (ms[i] as number) >= AGENT_PACE.span_min_ms &&
              new Set(w.map((e) => e.event_name)).size >= AGENT_PACE.names_min &&
              new Set(w.map((e) => e.event_source)).size >= AGENT_PACE.services_min &&
              paced * 2 > j - i
            ) {
              return [i, j];
            }
          }
        }
        return undefined;
      };
      expect(agentPaceWindow(calls)).toEqual(brute());
    });
  });
});

describe("machine_pace", () => {
  const script = (count: number, gapsMs: (i: number) => number): EventRecord[] => {
    let t = START;
    return Array.from({ length: count }, (_, i) => {
      if (i > 0) t += gapsMs(i);
      return call(t, "GetObject", "s3", ALICE, true);
    });
  };

  it("confirms 200 calls with a sub-second median gap and near-constant spacing", () => {
    const calls = script(220, (i) => (i % 3 === 0 ? 1000 : 0));
    expect(verdict(check({ t: "machine_pace", actor: "user-1" }, storeOf(calls), ["user-1"]))).toBe("confirmed");
  });

  it("does not confirm 199 calls, a median of a second, or an uneven spacing", () => {
    for (const [why, calls] of [
      ["199 calls", script(MACHINE_PACE.calls_min - 1, () => 0)],
      ["one-second median", script(220, () => 1000)],
      ["uneven", script(220, (i) => (i % 2 === 0 ? 0 : i % 5 === 0 ? 9000 : 0) + (i % 7 === 0 ? 5000 : 0))],
    ] as const) {
      expect(verdict(check({ t: "machine_pace", actor: "user-1" }, storeOf(calls), ["user-1"])), why).toBe(
        "undecidable:NOT_COVERED",
      );
    }
  });

  it("finds the run a brute force finds", () => {
    property({ seed: 4005, runs: 60 }, (r) => {
      let t = START;
      const calls = Array.from({ length: r.int(150, 420) }, (_, i) => {
        if (i > 0) t += r.pick([0, 0, 0, 1000, 1000, 2000, 5000]);
        return call(t, "GetObject", "s3");
      });
      const brute = (): [number, number] | undefined => {
        for (let i = 0; i + MACHINE_PACE.calls_min <= calls.length; i++) {
          const g: number[] = [];
          for (let j = i + 1; j < i + MACHINE_PACE.calls_min; j++) {
            g.push(Date.parse(calls[j]?.time ?? "") - Date.parse(calls[j - 1]?.time ?? ""));
          }
          g.sort((a, b) => a - b);
          const q = (x: number): number => g[Math.floor(x * (g.length - 1))] as number;
          if (q(0.5) < MACHINE_PACE.median_max_ms && q(0.9) - q(0.1) <= MACHINE_PACE.spread_max_ms) {
            return [i, i + MACHINE_PACE.calls_min - 1];
          }
        }
        return undefined;
      };
      expect(machinePaceWindow(calls)).toEqual(brute());
    });
  });
});

describe("broad_enumeration", () => {
  it("confirms 15 services, or 60 List/Describe/Get names, in 10 minutes", () => {
    const services = Array.from({ length: 15 }, (_, i) => call(START + i * 30_000, "ListThings", `svc${i}`));
    expect(verdict(check({ t: "broad_enumeration", actor: "user-1" }, storeOf(services), ["user-1"]))).toBe(
      "confirmed",
    );
    const names = Array.from({ length: 60 }, (_, i) => call(START + i * 9_000, `Get${letters(i)}`, "ec2"));
    expect(verdict(check({ t: "broad_enumeration", actor: "user-1" }, storeOf(names), ["user-1"]))).toBe("confirmed");
  });

  it("does not confirm 14 services, 59 names, a burst over more than 10 minutes, or names of another verb", () => {
    for (const [why, calls] of [
      ["14 services", Array.from({ length: 14 }, (_, i) => call(START + i * 30_000, "ListThings", `svc${i}`))],
      ["59 names", Array.from({ length: 59 }, (_, i) => call(START + i * 9_000, `Describe${letters(i)}`, "ec2"))],
      ["slow", Array.from({ length: 15 }, (_, i) => call(START + i * 50_000, "ListThings", `svc${i}`))],
      ["other verbs", Array.from({ length: 60 }, (_, i) => call(START + i * 9_000, `Put${letters(i)}`, "ec2"))],
    ] as const) {
      expect(verdict(check({ t: "broad_enumeration", actor: "user-1" }, storeOf(calls), ["user-1"])), why).toBe(
        "undecidable:NOT_COVERED",
      );
    }
  });

  it("finds the window a brute force finds", () => {
    property({ seed: 4006, runs: 100 }, (r) => {
      let t = START;
      const calls = Array.from({ length: r.int(10, 200) }, () => {
        t += r.int(0, 30) * 1000;
        return call(t, `${r.pick(["List", "Get", "Put"])}${letters(r.int(0, 80))}`, `svc${r.int(0, 18)}`);
      });
      const brute = (): [number, number] | undefined => {
        for (let i = 0; i < calls.length; i++) {
          for (let j = i; j < calls.length; j++) {
            if (Date.parse(calls[j]?.time ?? "") - Date.parse(calls[i]?.time ?? "") > BROAD_ENUMERATION.window_ms)
              break;
            const w = calls.slice(i, j + 1);
            const names = new Set(w.map((e) => e.event_name).filter((x) => /^(List|Describe|Get)/.test(x)));
            if (new Set(w.map((e) => e.event_source)).size >= 15 || names.size >= 60) return [i, j];
          }
        }
        return undefined;
      };
      expect(broadEnumerationWindow(calls)).toEqual(brute());
    });
  });
});

describe("lockstep", () => {
  const BOB = { arn_h: hex(11), access_key_h: hex(12), handle: "user-2" };
  const CAROL = { arn_h: hex(21), access_key_h: hex(22), handle: "user-3" };
  const together = (times: number, skew = 1000): EventRecord[] =>
    Array.from({ length: times }, (_, i) => {
      const t = START + i * 60_000;
      const name = `List${letters(i)}`;
      return [call(t, name, "iam"), call(t + skew, name, "iam", BOB), call(t - skew, name, "iam", CAROL)];
    }).flat();

  it("confirms 3 principals calling the same names within 2 seconds, 5 times", () => {
    const store = storeOf(together(LOCKSTEP.times_min));
    const set = ["user-1", "user-2", "user-3"];
    const o = check({ t: "lockstep", set }, store, set);
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites).toHaveLength(6);
    // Code finds the partners itself, from the anchor's calls.
    const anchor = [...store.events.values()].find((e) => e.principal.arn_h === ALICE.arn_h)?.tid as string;
    expect(lockstepPartners(anchor, store).map((t) => store.events.get(t)?.principal.handle)).toEqual([
      "user-3",
      "user-2",
    ]);
  });

  it("does not confirm 4 moments, 3 seconds apart, or 2 actors; one identity twice is not two", () => {
    const set = ["user-1", "user-2", "user-3"];
    expect(verdict(check({ t: "lockstep", set }, storeOf(together(4)), set))).toBe("undecidable:NOT_COVERED");
    expect(verdict(check({ t: "lockstep", set }, storeOf(together(5, 3000)), set))).toBe("undecidable:NOT_COVERED");
    expect(verdict(check({ t: "lockstep", set: ["user-1", "user-2"] }, storeOf(together(5)), set))).toBe(
      "rejected:CLAIM_SCHEMA",
    );
    const twice = ["user-1", "user-1", "user-2"];
    expect(verdict(check({ t: "lockstep", set: twice }, storeOf(together(5)), twice))).toBe("rejected:MISMATCH");
  });

  it("uses each member call for one moment only", () => {
    const a = [0, 1, 2, 3, 4].map((i) => call(START + i * 100, "ListUsers", "iam"));
    const b = [call(START, "ListUsers", "iam", BOB)];
    const c = [call(START, "ListUsers", "iam", CAROL)];
    expect(lockstepMoments([a, b, c])).toHaveLength(1);
  });

  // Three keys each making tens of thousands of identical calls must not cost anchor x member work.
  it("matches moments in linear time over a flood of identical calls", () => {
    const N = 40_000;
    const flood = (p: Partial<EventPrincipal>, skew: number) =>
      Array.from({ length: N }, (_, i) => call(START + i * 10 + skew, "ListBuckets", "s3", p));
    const members = [flood(ALICE, 0), flood(BOB, 5), flood(CAROL, -5)];
    const elapsedCpuMs = startCpuTimer();
    const m = lockstepMoments(members);
    expect(elapsedCpuMs()).toBeLessThan(2_000);
    expect(m).toHaveLength(N);
  });

  it("agrees with greedy brute force across small event sequences", () => {
    property({ seed: 4007, runs: 200 }, (r) => {
      const make = (p: Partial<EventPrincipal>) =>
        Array.from({ length: r.int(0, 12) }, () => call(START + r.int(0, 20) * 500, r.pick(["A", "B"]), "iam", p)).sort(
          (x, y) => Date.parse(x.time) - Date.parse(y.time) || (x.tid < y.tid ? -1 : 1),
        );
      const members = [make(ALICE), make(BOB), make(CAROL)];
      const brute = (): string[][] => {
        const used = [new Set<string>(), new Set<string>()];
        const out: string[][] = [];
        for (const a of members[0] ?? []) {
          const picks: EventRecord[] = [];
          for (let k = 1; k < 3; k++) {
            const hit = (members[k] ?? []).find(
              (e) =>
                e.event_name === a.event_name &&
                !used[k - 1]?.has(e.tid) &&
                Math.abs(Date.parse(e.time) - Date.parse(a.time)) <= LOCKSTEP.within_ms,
            );
            if (hit === undefined) break;
            picks.push(hit);
          }
          if (picks.length !== 2) continue;
          for (const [k, e] of picks.entries()) used[k]?.add(e.tid);
          out.push([a.tid, ...picks.map((e) => e.tid)]);
        }
        return out;
      };
      expect(lockstepMoments(members).map((x) => x.map((e) => e.tid))).toEqual(brute());
    });
  });

  it("bounds the partner search over a flood and still finds the partners", () => {
    const N = 3_000;
    const events = Array.from({ length: N }, (_, i) => [
      call(START + i * 10, "ListBuckets", "s3"),
      call(START + i * 10 + 3, "ListBuckets", "s3", BOB),
      call(START + i * 10 - 3, "ListBuckets", "s3", CAROL),
    ]).flat();
    const store = storeOf(events);
    const anchor = events[0]?.tid as string;
    const elapsedCpuMs = startCpuTimer();
    const partners = lockstepPartners(anchor, store).map((t) => store.events.get(t)?.principal.handle);
    expect(elapsedCpuMs()).toBeLessThan(2_000);
    expect(new Set(partners)).toEqual(new Set(["user-2", "user-3"]));
  });
});
