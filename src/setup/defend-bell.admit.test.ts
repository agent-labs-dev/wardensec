import { describe, expect, it } from "vitest";
import { BELL_WAIT_MS, type BellStack, type DefendBellFacts, runDefendBell } from "./defend-bell.js";

const REGION = "eu-west-1";
const FACTS: DefendBellFacts = {
  hub_account: "111122223333",
  home_region: REGION,
  own_cluster_arn: null,
  clusters: [],
};

function world(admitAtRing: number | null) {
  let rung = 0;
  const stacks = new Map<string, BellStack>([["wardensec-defend", { status: "CREATE_COMPLETE", parameters: {} }]]);
  const hub = (): BellStack => ({
    status: "UPDATE_COMPLETE",
    parameters: { DefendEnabled: admitAtRing !== null && rung >= admitAtRing ? "yes" : "no" },
  });
  return {
    rings: () => rung,
    ports: {
      ring: () => {
        rung += 1;
        return Promise.resolve({ ok: true as const, seq: rung, notices: [] });
      },
      stack: (name: string, region: string) => {
        expect(region).toBe(REGION);
        return Promise.resolve(name === "wardensec-hub" ? hub() : (stacks.get(name) ?? null));
      },
    },
  };
}

describe("A17 holds Defend to the hub admitting its verifier", () => {
  it("rings once more when the Defend stack stands and the hub has not admitted the verifier yet", async () => {
    const w = world(2);
    const r = await runDefendBell("A17", FACTS, w.ports);
    expect(w.rings()).toBe(2);
    expect(r.ok).toBe(true);
    expect(r.lines.join("\n")).toContain("wardensec-hub admits the verifier to the state bucket (DefendEnabled yes).");
  });

  it("is not done while the hub still refuses the verifier, and says the alarms page until it does", async () => {
    const w = world(null);
    const r = await runDefendBell("A17", FACTS, w.ports);
    expect(w.rings()).toBe(2);
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain(
      "NOT YET: wardensec-hub does not admit the verifier to the state bucket yet (DefendEnabled no)",
    );
    expect(r.lines.join("\n")).toContain("warden defend on");
  });

  it("rings once when the hub already admits the verifier", async () => {
    const w = world(1);
    expect((await runDefendBell("A17", FACTS, w.ports)).ok).toBe(true);
    expect(w.rings()).toBe(1);
  });
});

it.each(["A17b", "A17c"] as const)("resumes %s through setup when readback is incomplete", async (act) => {
  const { ports } = world(null);
  const facts = { ...FACTS, clusters: [`arn:aws:eks:${REGION}:${FACTS.hub_account}:cluster/example`] };
  const result = await runDefendBell(act, facts, ports);
  expect(result.ok).toBe(false);
  expect(result.lines.join("\n")).toContain("Run `warden setup` again");
});

// the gate's reconcile took 66 s and created wardensec-defend; the walk got no whole answer, said the install
// service refused the ring and read back at once. It now waits, bounded, and says so.
describe("A17 waits for the install service's own deploy", () => {
  function deploying(opts: { late: boolean; settlesAfterMs: number | null; appearsAfterMs?: number }) {
    let t = 0;
    const said: string[] = [];
    const defend = (): BellStack | null => {
      if (opts.appearsAfterMs !== undefined && t < opts.appearsAfterMs) return null;
      const done = opts.settlesAfterMs !== null && t >= opts.settlesAfterMs;
      return { status: done ? "CREATE_COMPLETE" : "CREATE_IN_PROGRESS", parameters: {} };
    };
    return {
      said,
      elapsed: () => t,
      ports: {
        ring: () =>
          Promise.resolve(
            opts.late
              ? {
                  ok: false as const,
                  late: true as const,
                  refusals: [{ code: "GATE_FOLD_DEGRADED" as const, detail: "late" }],
                }
              : { ok: true as const, seq: 1, notices: [] },
          ),
        stack: (name: string) =>
          Promise.resolve(
            name === "wardensec-hub" ? { status: "UPDATE_COMPLETE", parameters: { DefendEnabled: "yes" } } : defend(),
          ),
        clock: {
          now: () => t,
          sleep: (ms: number) => {
            t += ms;
            return Promise.resolve();
          },
        },
        progress: (line: string) => said.push(line),
      },
    };
  }

  it("reads a late ring as still applying, waits through CREATE_IN_PROGRESS, and passes once the stack stands", async () => {
    const w = deploying({ late: true, settlesAfterMs: 7 * 60_000, appearsAfterMs: 40_000 });
    const r = await runDefendBell("A17", FACTS, w.ports);
    expect(r.ok).toBe(true);
    expect(r.lines.join("\n")).not.toContain("refused");
    expect(r.lines.join("\n")).toContain("took longer to answer the ring than the connection held");
    expect(w.said).toHaveLength(1);
    expect(w.said[0]).toContain("still deploying");
    expect(w.elapsed()).toBeGreaterThanOrEqual(7 * 60_000);
  });

  it("stops waiting at its bound and says what it read", async () => {
    const w = deploying({ late: false, settlesAfterMs: null });
    const r = await runDefendBell("A17", FACTS, w.ports);
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain("NOT YET: wardensec-defend is CREATE_IN_PROGRESS.");
    expect(w.elapsed()).toBeLessThanOrEqual(BELL_WAIT_MS);
  });

  it("does not wait when the ring answered and nothing is mid-operation", async () => {
    const w = deploying({ late: false, settlesAfterMs: 0 });
    expect((await runDefendBell("A17", FACTS, w.ports)).ok).toBe(true);
    expect(w.said).toEqual([]);
    expect(w.elapsed()).toBe(0);
  });
});

// ECS: a hub reports the requested parameter before its update has settled.
describe("A17 hub readiness is separate from pager subscription and delivery", () => {
  function updating(status: string, settles: boolean) {
    const w = world(1);
    let elapsed = 0;
    const stack = w.ports.stack;
    return {
      ...w,
      elapsed: () => elapsed,
      ports: {
        ...w.ports,
        stack: async (name: string, region: string) => {
          const s = await stack(name, region);
          return name === "wardensec-hub" && s !== null
            ? { ...s, status: settles && elapsed >= 40_000 ? "UPDATE_COMPLETE" : status }
            : s;
        },
        clock: {
          now: () => elapsed,
          sleep: (ms: number) => {
            elapsed += ms;
            return Promise.resolve();
          },
        },
      },
    };
  }

  it("waits for the hub update even when its requested parameter already says yes", async () => {
    const w = updating("UPDATE_IN_PROGRESS", true);
    const result = await runDefendBell("A17", FACTS, w.ports);
    expect(result.ok).toBe(true);
    expect(w.elapsed()).toBe(40_000);
    expect(w.rings()).toBe(1);
    expect(result.lines.join("\n")).toContain("Pager subscription and mail delivery were not checked by this step");
    expect(result.lines.join("\n")).not.toContain("subscribed the first approver");
  });

  it("does not hand a still-updating hub back to the setup cursor as ready", async () => {
    const w = updating("UPDATE_IN_PROGRESS", false);
    const result = await runDefendBell("A17", FACTS, w.ports);
    expect(result.ok).toBe(false);
    expect(w.elapsed()).toBe(BELL_WAIT_MS);
    expect(w.rings()).toBe(1);
    expect(result.lines.join("\n")).toContain("wardensec-hub is UPDATE_IN_PROGRESS");
    expect(result.lines.join("\n")).not.toContain("subscribed the first approver");
  });

  for (const status of ["UPDATE_ROLLBACK_COMPLETE", "UPDATE_FAILED", "ROLLBACK_COMPLETE"]) {
    it(`refuses hub ${status} even when the parameter says yes`, async () => {
      const w = updating(status, false);
      const result = await runDefendBell("A17", FACTS, w.ports);
      expect(result.ok).toBe(false);
      expect(w.elapsed()).toBe(0);
      const words = result.lines.join("\n");
      expect(words).toContain(status);
      expect(words).not.toContain("Watch keeps running");
      expect(words).not.toContain("warden uninstall");
    });
  }
});
