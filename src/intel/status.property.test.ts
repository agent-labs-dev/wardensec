import { describe, expect, it } from "vitest";
import type { IsoDateTime } from "../model/primitives.js";
import { property, type Rand } from "../testing/rng.js";
import type { ActorId } from "./actor.js";
import {
  ATTACK_SIGNALS,
  type CaseDecisionIn,
  caseStatus,
  QUIET_CLOSE_MS,
  STATUS_FACT_KINDS,
  STATUS_RANK,
  type StatusInput,
} from "./status.js";

// case status is code, and it never falls for want of records. The blinding attack is
// modelled as a history cut at T: every record after T is gone. The status the case had reached at T is a floor for
// every later instant (no ageing out, lost coverage is never quiet, a hold that is not read back is not a hold). And
// adding a statement, a signal or a seed never lowers status (monotone in agent help).

const T0 = Date.parse("2026-10-01T00:00:00.000Z");
const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const TICK = 15 * MIN;
const iso = (ms: number): IsoDateTime => new Date(ms).toISOString() as IsoDateTime;
const A = (n: number): ActorId => `a/x${n}`;

function base(now: number, over: Partial<StatusInput> = {}): StatusInput {
  return {
    now: iso(now),
    tick_ms: TICK,
    seeds: [iso(T0)],
    signals: [],
    facts: [],
    actors: [],
    holds: [],
    workloads: [],
    decisions: [],
    coverage: [],
    ...over,
  };
}

function history(r: Rand): StatusInput {
  const span = r.int(1, 12) * DAY;
  const at = (): IsoDateTime => iso(T0 + r.int(0, span));
  const n = r.int(0, 4);
  const actors = Array.from({ length: n }, (_, i) => ({
    actor_id: A(i),
    kind: r.pick(["principal", "session", "access_key", "workload"] as const),
    entry: r.pick(["lineage", "lineage", "linked"] as const),
    first_seen: at(),
  }));
  const holds = actors.flatMap((a) => {
    if (!r.chance(0.7)) return [];
    const placed = T0 + r.int(0, span);
    const confirmed = placed + r.int(0, 2 * TICK);
    return [
      {
        actor_id: a.actor_id,
        placed_at: iso(placed),
        confirmed_at: iso(confirmed),
        expires_at: iso(confirmed + r.int(1, 48) * HOUR),
      },
    ];
  });
  const decisions: CaseDecisionIn[] = Array.from({ length: r.int(0, 2) }, () => {
    const through = T0 + r.int(0, span);
    return {
      kind: r.pick(["close", "downgrade"] as const),
      through: iso(through),
      effective_at: iso(through + r.int(0, DAY)),
    };
  });
  const coverage = Array.from({ length: r.int(0, 3) }, () => {
    const from = T0 + r.int(-DAY, span);
    return { from: iso(from), to: iso(from + r.int(0, span + 10 * DAY)) };
  });
  return base(T0 + span + r.int(0, 10 * DAY), {
    seeds: Array.from({ length: r.int(1, 3) }, at),
    signals: Array.from({ length: r.int(0, 2) }, () => ({
      at: at(),
      kind: r.pick(ATTACK_SIGNALS),
      iac: r.chance(0.4),
    })),
    facts: Array.from({ length: r.int(0, 6) }, () => ({
      at: at(),
      kind: r.pick(STATUS_FACT_KINDS),
      ...(n > 0 && r.chance(0.5) ? { actor_id: A(r.int(0, n - 1)) } : {}),
    })),
    actors,
    holds,
    workloads: actors
      .filter((a) => a.kind === "workload" && r.chance(0.6))
      .map((a) => ({ actor_id: a.actor_id, at: at(), state: r.pick(["isolated", "listed"] as const) })),
    decisions,
    coverage,
  });
}

/** The history as an attacker who blinded the logs at T leaves it: nothing recorded after T. */
function cutAt(h: StatusInput, T: number): StatusInput {
  const upTo = (s: string): boolean => Date.parse(s) <= T;
  return {
    ...h,
    seeds: h.seeds.filter(upTo),
    signals: h.signals.filter((s) => upTo(s.at)),
    facts: h.facts.filter((f) => upTo(f.at)),
    actors: h.actors.filter((a) => upTo(a.first_seen)),
    holds: h.holds.filter((x) => upTo(x.confirmed_at)),
    workloads: h.workloads.filter((w) => upTo(w.at)),
    decisions: h.decisions.filter((d) => upTo(d.effective_at)),
    coverage: h.coverage.filter((c) => upTo(c.from)).map((c) => ({ from: c.from, to: upTo(c.to) ? c.to : iso(T) })),
  };
}

const rank = (h: StatusInput): number => STATUS_RANK[caseStatus(h).status];

describe("caseStatus: removing every record after T never lowers status", () => {
  it("holds over random case histories and every cut", () => {
    property({ seed: 2002, runs: 600 }, (r) => {
      const h = history(r);
      const now = Date.parse(h.now);
      for (let k = 0; k < 6; k += 1) {
        const T = T0 - DAY + r.int(0, now - T0 + DAY);
        const atT = rank({ ...h, now: iso(T) });
        const cut = cutAt(h, T);
        expect(rank(cut), `cut at ${iso(T)}`).toBeGreaterThanOrEqual(atT);
        // The literal reading: the status of the cut history at any later instant is never below the status at T.
        expect(rank({ ...cut, now: iso(T + r.int(0, 30 * DAY)) })).toBeGreaterThanOrEqual(atT);
      }
    });
  });

  it("a status reached is evaluated only from records up to now", () => {
    property({ seed: 2003, runs: 200 }, (r) => {
      const h = history(r);
      const T = Date.parse(h.seeds[0] as string) + r.int(0, DAY);
      expect(caseStatus({ ...h, now: iso(T) })).toEqual(caseStatus({ ...cutAt(h, T), now: iso(T) }));
    });
  });
});

describe("caseStatus: monotone in agent help", () => {
  it("adding a statement, a signal or a seed never lowers status", () => {
    property({ seed: 2004, runs: 500 }, (r) => {
      const h = history(r);
      const now = Date.parse(h.now);
      const at = iso(T0 + r.int(0, now - T0));
      const added: StatusInput = r.chance(0.5)
        ? { ...h, facts: [...h.facts, { at, kind: r.pick(STATUS_FACT_KINDS) }] }
        : r.chance(0.5)
          ? { ...h, signals: [...h.signals, { at, kind: r.pick(ATTACK_SIGNALS), iac: r.chance(0.3) }] }
          : { ...h, seeds: [...h.seeds, at] };
      expect(rank(added)).toBeGreaterThanOrEqual(rank(h));
    });
  });

  it("is independent of input order", () => {
    property({ seed: 2005, runs: 200 }, (r) => {
      const h = history(r);
      const shuffled: StatusInput = {
        ...h,
        seeds: r.shuffle(h.seeds),
        signals: r.shuffle(h.signals),
        facts: r.shuffle(h.facts),
        actors: r.shuffle(h.actors),
        holds: r.shuffle(h.holds),
        workloads: r.shuffle(h.workloads),
        decisions: r.shuffle(h.decisions),
        coverage: r.shuffle(h.coverage),
      };
      expect(caseStatus(shuffled)).toEqual(caseStatus(h));
    });
  });
});

describe("caseStatus: the rules", () => {
  const now = T0 + 2 * DAY;

  it("a tamper, alert-cut or ember touch by an actor not proven iac is active_attack on its own", () => {
    for (const kind of ATTACK_SIGNALS) {
      expect(caseStatus(base(now, { signals: [{ at: iso(T0), kind, iac: false }] }))).toMatchObject({
        status: "active_attack",
        basis: "signal",
      });
      // Proven iac: not on its own.
      expect(caseStatus(base(now, { signals: [{ at: iso(T0), kind, iac: true }] })).status).toBe("suspected");
    }
  });

  it("the anchor rule: seen_active plus one qualifier; neither alone", () => {
    const seen = { at: iso(T0), kind: "seen_active" as const };
    expect(caseStatus(base(now, { facts: [seen] })).status).toBe("suspected");
    for (const q of [
      "ember_touched",
      "minted",
      "escalates",
      "followed_by_tamper",
      "revoked_then_used",
      "replicates",
      "swarm",
    ] as const) {
      expect(caseStatus(base(now, { facts: [{ at: iso(T0), kind: q }] })).status, q).toBe("suspected");
      expect(caseStatus(base(now, { facts: [seen, { at: iso(T0), kind: q }] })), q).toMatchObject({
        status: "active_attack",
        basis: "anchor",
      });
    }
    // Jewel reach counts only together with from_outside.
    const reach = { at: iso(T0), kind: "reaches_jewel" as const };
    const outside = { at: iso(T0), kind: "from_outside" as const };
    expect(caseStatus(base(now, { facts: [seen, reach] })).status).toBe("suspected");
    expect(caseStatus(base(now, { facts: [seen, outside] })).status).toBe("suspected");
    expect(caseStatus(base(now, { facts: [seen, reach, outside] })).status).toBe("active_attack");
  });

  it("no ageing out: an active case with complete coverage and no activity for 30 days stays active", () => {
    const h = base(T0 + 30 * DAY, {
      signals: [{ at: iso(T0), kind: "tamper", iac: false }],
      coverage: [{ from: iso(T0), to: iso(T0 + 30 * DAY) }],
    });
    expect(caseStatus(h)).toMatchObject({ status: "active_attack", quiet_since: iso(T0) });
  });

  it("a signed case.close ends an active case; a new signal after what the keeper saw reopens it", () => {
    const tamper = { at: iso(T0), kind: "tamper" as const, iac: false };
    const close: CaseDecisionIn = { kind: "close", through: iso(T0 + HOUR), effective_at: iso(T0 + 13 * HOUR) };
    expect(caseStatus(base(now, { signals: [tamper], decisions: [close] }))).toMatchObject({
      status: "closed",
      basis: "signed_close",
      open_status: "active_attack",
    });
    // Before the close takes effect the case is still active.
    expect(caseStatus(base(T0 + 2 * HOUR, { signals: [tamper], decisions: [close] })).status).toBe("active_attack");
    // A record between what the keeper saw and the close taking effect is not covered by the close.
    const later = { ...tamper, at: iso(T0 + 2 * HOUR) };
    expect(caseStatus(base(now, { signals: [tamper, later], decisions: [close] })).status).toBe("active_attack");
    const stmt = { at: iso(T0 + 2 * HOUR), kind: "statement" as const };
    expect(caseStatus(base(now, { signals: [tamper], facts: [stmt], decisions: [close] })).status).toBe("suspected");
  });

  it("a signed case.downgrade makes an active case suspected until a new attack record", () => {
    const tamper = { at: iso(T0), kind: "alert_cut" as const, iac: false };
    const down: CaseDecisionIn = { kind: "downgrade", through: iso(T0 + HOUR), effective_at: iso(T0 + 13 * HOUR) };
    expect(caseStatus(base(now, { signals: [tamper], decisions: [down] }))).toMatchObject({
      status: "suspected",
      basis: "signed_downgrade",
      open_status: "suspected",
    });
    const seen = { at: iso(T0 + 20 * HOUR), kind: "seen_active" as const };
    const minted = { at: iso(T0), kind: "minted" as const };
    expect(caseStatus(base(now, { signals: [tamper], facts: [minted, seen], decisions: [down] })).status).toBe(
      "active_attack",
    );
  });

  describe("contained", () => {
    const actors = [
      { actor_id: A(1), kind: "principal" as const, entry: "lineage" as const, first_seen: iso(T0) },
      { actor_id: A(2), kind: "access_key" as const, entry: "lineage" as const, first_seen: iso(T0) },
      { actor_id: A(3), kind: "workload" as const, entry: "lineage" as const, first_seen: iso(T0) },
      { actor_id: A(4), kind: "principal" as const, entry: "linked" as const, first_seen: iso(T0) },
    ];
    const hold = (id: ActorId, confirmed = now - MIN, expires = now + HOUR) => ({
      actor_id: id,
      placed_at: iso(T0 + HOUR),
      confirmed_at: iso(confirmed),
      expires_at: iso(expires),
    });
    const active = { signals: [{ at: iso(T0), kind: "tamper" as const, iac: false }], actors };
    const listed = [{ actor_id: A(3), at: iso(T0 + HOUR), state: "listed" as const }];

    it("needs a live, confirmed hold on every lineage principal, session and key, and every workload isolated or listed", () => {
      const all = base(now, { ...active, holds: [hold(A(1)), hold(A(2))], workloads: listed });
      expect(caseStatus(all)).toMatchObject({ status: "contained", basis: "contained", open_status: "active_attack" });
      expect(caseStatus({ ...all, holds: [hold(A(1))] }).status).toBe("active_attack");
      expect(caseStatus({ ...all, workloads: [] }).status).toBe("active_attack");
      // A linked actor needs no hold; a hold on it alone is not containment.
      expect(
        caseStatus(base(now, { ...active, actors: [actors[3] as (typeof actors)[number]], holds: [hold(A(4))] }))
          .status,
      ).toBe("active_attack");
    });

    it("a lapsed hold, a stale read-back, a sighting or a new child after the hold returns it to active_attack", () => {
      const all = base(now, { ...active, holds: [hold(A(1)), hold(A(2))], workloads: listed });
      expect(caseStatus({ ...all, holds: [hold(A(1)), hold(A(2), now - MIN, now)] }).status).toBe("active_attack");
      expect(caseStatus({ ...all, holds: [hold(A(1)), hold(A(2), now - 2 * TICK)] }).status).toBe("active_attack");
      const sighting = { at: iso(T0 + 2 * HOUR), kind: "seen_active" as const, actor_id: A(2) };
      expect(caseStatus({ ...all, facts: [sighting] }).status).toBe("active_attack");
      const child = { at: iso(T0 + 2 * HOUR), kind: "minted" as const };
      expect(caseStatus({ ...all, facts: [child] }).status).toBe("active_attack");
      // A sighting before the hold does not undo it.
      expect(caseStatus({ ...all, facts: [{ ...sighting, at: iso(T0 + 30 * MIN) }] }).status).toBe("contained");
    });

    it("a lapsed hold after a signed case.close leaves the case closed", () => {
      const close: CaseDecisionIn = { kind: "close", through: iso(T0 + HOUR), effective_at: iso(T0 + 2 * HOUR) };
      const h = base(now, {
        ...active,
        holds: [hold(A(1), now - MIN, now), hold(A(2))],
        workloads: listed,
        decisions: [close],
      });
      expect(caseStatus(h).status).toBe("closed");
    });
  });

  describe("suspected auto-close", () => {
    const seed = iso(T0);
    const quiet = (over: Partial<StatusInput> = {}, at = T0 + QUIET_CLOSE_MS) =>
      base(at, { seeds: [seed], coverage: [{ from: iso(T0 - HOUR), to: iso(at) }], ...over });

    it("closes a suspected case after 7 days with no new record and complete coverage", () => {
      expect(caseStatus(quiet())).toMatchObject({ status: "closed", basis: "quiet_close", open_status: "suspected" });
      expect(caseStatus(quiet({}, T0 + QUIET_CLOSE_MS - 1000)).status).toBe("suspected");
    });

    it("never with jewel reach, never across a coverage gap, never an active case", () => {
      expect(caseStatus(quiet({ facts: [{ at: seed, kind: "reaches_jewel" }] })).status).toBe("suspected");
      expect(caseStatus(quiet({ coverage: [] })).status).toBe("suspected");
      const at = T0 + QUIET_CLOSE_MS;
      const gap = [
        { from: iso(T0 - HOUR), to: iso(T0 + DAY) },
        { from: iso(T0 + DAY + MIN), to: iso(at) },
      ];
      expect(caseStatus(quiet({ coverage: gap })).status).toBe("suspected");
      expect(caseStatus(quiet({ signals: [{ at: seed, kind: "ember_touched", iac: false }] })).status).toBe(
        "active_attack",
      );
    });
  });
});
