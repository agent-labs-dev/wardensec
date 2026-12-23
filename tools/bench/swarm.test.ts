import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEFAULT_LIMITS } from "../../src/verifier/judge/limits.js";
import { ORDERS_HIDDEN_S, ORDERS_POLL_MS } from "../../src/verifier/main.js";
import { TEMPLATE_REGISTRY } from "../../src/verifier/standing/templates.js";
import {
  ASSUMED_DELAYS,
  expectedTargets,
  FIRST_TEMPLATES,
  ORDERS_HIDDEN,
  ORDERS_POLL,
  QUEUE_VISIBILITY_MS,
  RUN_START_MS,
  runHundredUnused,
  runSwarm,
  runSwarmBench,
  SIMULATED,
  STAGE_NAMES,
  type SwarmDelays,
  type SwarmRun,
  signedOrders,
  swarmBenchBytes,
  swarmWords,
} from "./swarm.js";
import {
  attackSession,
  type Call,
  harmlessSessions,
  historyCalls,
  identityOf,
  recordsOf,
  SESSIONS,
  SHAPES,
} from "./swarm-script.js";

// acceptance (U10): the offline swarm harness runs ten attacker sessions per shape beside matched harmless controls
// through the verifier's own intake, step 9 and act engine on a virtual clock whose delays are named, and reports every
// stage of every target it acted on, the damage, and every harmless target it touched. Every figure is a simulation.

const SEED = 4242;
// One seed per shape: the release build runs four (SWARM_SEEDS); every run is checked the same way.
const bench = await runSwarmBench({ seeds: 1 });
const runOf = (shape: "A" | "B"): SwarmRun => bench.runs.find((r) => r.shape === shape) as SwarmRun;

describe("the swarm script", () => {
  it("pins the standalone swarm simulation to its source and virtual clock", () => {
    const sha = createHash("sha256")
      .update(readFileSync(new URL("./swarm.ts", import.meta.url)))
      .digest("hex");
    expect(bench).toMatchObject({
      release: `standalone-${sha}`,
      date: "2026-11-03",
      date_basis: "simulation",
      generator: "tools/bench/swarm.ts",
      generator_file: "tools/bench/swarm.ts",
      generator_sha256: sha,
      basis: "simulated",
      words: SIMULATED,
      verifier_sha256: null,
    });
  });

  it("keeps generated access-key identifiers out of the released benchmark", () => {
    const credentialShape = /(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])/;
    expect(credentialShape.test(swarmBenchBytes(bench).toString())).toBe(false);
    for (const shape of SHAPES) {
      const sessions = [
        ...harmlessSessions(),
        ...Array.from({ length: SESSIONS }, (_, i) => attackSession(shape, i, i, 1)),
      ];
      const calls = [
        ...historyCalls(shape, 1),
        ...sessions.flatMap((s) => s.moves.map((m) => ({ cred: s.cred, call: m.call }))),
      ];
      for (const { cred, call } of calls) {
        const identity = identityOf(cred, "sample");
        expect(JSON.stringify([identity, call, recordsOf(call, identity)])).not.toMatch(credentialShape);
      }
    }
  });

  it("runs at least ten attacker sessions at once in each shape: one stolen key, and ten", () => {
    for (const shape of SHAPES) {
      const sessions = Array.from({ length: SESSIONS }, (_, i) => attackSession(shape, i, i, 1 + i / 10));
      expect(sessions.length).toBeGreaterThanOrEqual(10);
      // All ten are moving in the same minute: each starts before any has finished.
      const ends = sessions.map((s) => s.start_s + Math.max(...s.moves.map((m) => m.at_s)));
      expect(Math.max(...sessions.map((s) => s.start_s))).toBeLessThan(Math.min(...ends));
      const keys = new Set(sessions.map((s) => (s.cred.kind === "key" ? s.cred.key : s.cred.role)));
      expect(keys.size).toBe(shape === "A" ? 1 : 10);
    }
  });

  it("gives every attack move a harmless twin made by a legitimate identity in the same minutes", () => {
    const ops = (calls: readonly Call[]) => new Set(calls.map((c) => c.op));
    const attack = ops(attackSession("A", 1, 0, 1).moves.map((m) => m.call));
    const harmless = harmlessSessions();
    const twins = ops(harmless.flatMap((s) => s.moves.map((m) => m.call)));
    for (const op of attack) expect(twins, op).toContain(op);
    // And one control has no history at all.
    expect(harmless.map((s) => s.id)).toContain("no-history");
    expect(Math.max(...harmless.map((s) => s.start_s))).toBeLessThan(90);
  });
});

describe("one simulated run per shape", () => {
  it("acts on every target the attacker made and left unused, and on no harmless target", () => {
    for (const shape of SHAPES) {
      const r = runOf(shape);
      const acted = new Set(r.acted.map((a) => a.target));
      for (const t of expectedTargets(shape).acted) expect(acted, `${shape} ${t}`).toContain(t);
      expect(r.expected_missed).toEqual([]);
      expect(r.harmless_acted).toEqual([]);
      expect(r.acted.every((a) => a.side === "attack")).toBe(true);
    }
  });

  it("judges each harmless twin and holds or ignores it, never acts: the help desk, the onboarding admin, no history", () => {
    for (const shape of SHAPES) {
      const held = runOf(shape).held.filter((h) => h.side === "harmless");
      const by = (session: string) => held.filter((h) => h.session === session).map((h) => `${h.template}:${h.hold}`);
      // The timed controls do not supply a complete IAM event-history page.
      expect(by("helpdesk")).toEqual(["T4-console-door:creator_unknown"]);
      expect(by("onboarding")).toContain("T2-fresh-identity:creator_usual");
      expect(by("no-history").sort()).toEqual(["T3-escalation:creator_unknown", "T4-console-door:creator_unknown"]);
      // Judged by the template, not by an exclusion: a person signed in through Identity Center on a network the
      // digests cannot place and a build pipeline on no exclude list. Both create roles routinely.
      expect(by("sso-admin")).toEqual(["T2-fresh-identity:creator_usual"]);
      expect(by("build-runner")).toEqual(["T2-fresh-identity:creator_usual"]);
      // The pipeline and the platform team are on the orders' exclude list: never judged as a match at all.
      expect(by("pipeline")).toEqual([]);
      expect(by("platform")).toEqual([]);
    }
  });

  it("uses the default limits throughout, and holds the matches on a young install", () => {
    expect(bench.limits).toEqual({ ...DEFAULT_LIMITS, all_firings_per_hour: 60 });
    expect(bench.variants.map((v) => v.name)).toEqual(["young_install"]);
    expect(swarmWords(bench).join("\n")).toMatch(/default shared limit of 60 firings per hour/);
    const young = bench.variants.find((v) => v.name === "young_install");
    expect(young?.limits).toEqual(DEFAULT_LIMITS);
    expect(young?.runs.map((r) => r.shape)).toEqual([...SHAPES]);
    for (const r of young?.runs ?? []) {
      // The young install has no published generation: every fresh-key and fresh-identity match waits for a person.
      expect(r.acted, r.shape).toEqual([]);
      const unknown = r.held.filter((h) => h.side === "attack" && h.hold === "creator_unknown");
      expect(new Set(unknown.map((h) => h.session)).size).toBe(SESSIONS);
      expect(new Set(unknown.map((h) => h.template))).toEqual(
        new Set(["T1-fresh-key", "T2-fresh-identity", "T3-escalation", "T4-console-door"]),
      );
    }
    expect(bench.held_facts_missing).toEqual([]);
    expect(swarmWords(bench).join("\n")).not.toContain("Held every match");
  });

  it("times every stage of every target it acted on, from the attacker's first move to the verified denial", () => {
    for (const shape of SHAPES) {
      const r = runOf(shape);
      expect(r.acted.length).toBeGreaterThanOrEqual(expectedTargets(shape).acted.length);
      for (const a of r.acted) {
        for (const s of STAGE_NAMES) {
          expect(Number.isSafeInteger(a.stages_ms[s]), `${a.target} ${s}`).toBe(true);
          expect(a.stages_ms[s], `${a.target} ${s}`).toBeGreaterThanOrEqual(0);
        }
        const sum = STAGE_NAMES.reduce((n, s) => n + a.stages_ms[s], 0);
        // The stages run from the trigger; the session's first move is at or before the trigger.
        expect(a.first_move_to_denial_ms).toBeGreaterThanOrEqual(a.first_matched_move_to_denial_ms);
        expect(a.first_matched_move_to_denial_ms).toBeGreaterThan(0);
        expect(sum).toBeGreaterThan(0);
        expect(a.creation_to_denial_ms).toBeGreaterThan(0);
        expect(a.first_move_to_denial_ms).toBeGreaterThanOrEqual(a.creation_to_denial_ms ?? Infinity);
      }
    }
  });

  it("reports the damage per session: what succeeded, what was refused, what was read, run and left", () => {
    for (const shape of SHAPES) {
      const r = runOf(shape);
      const attack = r.sessions.filter((s) => s.side === "attack");
      expect(attack).toHaveLength(SESSIONS);
      for (const s of attack) {
        expect(s.moves_ok + s.moves_refused).toBe(9);
        expect(s.made.map((m) => m.kind)).toContain("access_key");
      }
      // A block refuses a session's later moves only when it was made with the key the order deactivated.
      const refused = attack.filter((s) => s.moves_refused > 0);
      for (const s of refused) expect(s.minted_key_uses).toBeLessThan(5);
      // Without a template for them, every secret read and every instance launch went through.
      expect(attack.reduce((n, s) => n + s.secrets_read, 0)).toBeGreaterThan(0);
    }
  });

  it("stays inside the signed caps: each template's hour and per-activation targets, the account's live acts", () => {
    for (const shape of SHAPES) {
      const r = runOf(shape);
      for (const o of signedOrders(shape)) {
        const order = o.order.order;
        if (order.subtype !== "managed") throw new Error("not a managed order");
        expect(r.caps.fired[o.template] ?? 0).toBeLessThanOrEqual(order.caps.per_hour);
      }
      expect(r.caps.live_max).toBeLessThanOrEqual(DEFAULT_LIMITS.order_live_items_per_account);
      // The timed swarm has no verified caller history or installation. Positive cases run separately.
      for (const t of ["T3-escalation", "T4-console-door", "T6-trail-tamper"]) expect(r.caps.fired[t]).toBeUndefined();
    }
  });
});

it("holds a caller with one creation 30 hours ago and acts on one with a creation 10 hours ago", async () => {
  const shape = "A";
  const run = (hours: number) =>
    runSwarm(shape, runOf(shape).seed, ASSUMED_DELAYS, {
      name: "default_limits",
      history_days: 31,
      prior_creation_at: RUN_START_MS - hours * 3_600_000,
    });
  const old = await run(30);
  expect(old.acted).toEqual([]);
  const held = old.held.filter((h) => h.side === "attack" && h.hold === "creator_usual");
  expect(new Set(held.map((h) => h.session)).size).toBe(SESSIONS);
  expect(new Set(held.map((h) => h.template))).toEqual(new Set(["T1-fresh-key", "T2-fresh-identity"]));

  const recent = await run(10);
  expect(recent.expected_missed).toEqual([]);
  expect(recent.harmless_acted).toEqual([]);
  expect(recent.acted.length).toBeGreaterThanOrEqual(expectedTargets(shape).acted.length);
});

it("contains up to the account limit and holds the rest of a hundred unused targets", async () => {
  const run = await runHundredUnused(SEED);
  expect(run.sessions.flatMap((s) => s.made)).toHaveLength(100);
  expect(run.acted).toHaveLength(40);
  expect(run.expected_missed).toHaveLength(60);
  expect(run.harmless_acted).toEqual([]);
  const held = new Set(run.held.filter((h) => h.hold === "budget").map((h) => h.creation_target));
  for (const target of run.expected_missed) expect(held).toContain(target);
  expect(run.caps.live_max).toBe(40);
});

describe("the simulation itself", () => {
  it("is the same bytes for a seed, and different for another", async () => {
    const a = await runSwarm("B", SEED);
    const b = await runSwarm("B", SEED);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    const c = await runSwarm("B", SEED + 1);
    expect(JSON.stringify(c)).not.toBe(JSON.stringify(a));
  }, 180_000);

  it("takes every time from a named delay: AWS's delivery, the wakes, the judging, the act calls, IAM", async () => {
    const zero = { base: 0, jitter: 0 };
    const none: SwarmDelays = {
      basis: "assumed",
      audit_delivery: { base: 30_000, jitter: 0 },
      wake: zero,
      sweep_after_minute: zero,
      judge: zero,
      act_call: zero,
      iam_propagation: zero,
      iam_last_used: zero,
      probe_every_ms: 1_000,
    };
    const r = await runSwarm("B", SEED, none);
    expect(r.acted.length).toBeGreaterThan(0);
    for (const a of r.acted) {
      expect(a.stages_ms.delivery).toBe(30_000);
      expect(a.stages_ms.judge).toBe(0);
      expect(a.stages_ms.act).toBe(0);
      expect(a.stages_ms.propagation).toBe(0);
    }
    const slow = await runSwarm("B", SEED, { ...none, act_call: { base: 4_000, jitter: 0 } });
    expect(slow.acted.every((a) => a.stages_ms.act >= 4_000)).toBe(true);
  }, 180_000);

  it("uses the product's own constants: the orders function's poll and hiding, the queues' visibility", () => {
    expect(ORDERS_POLL).toBe(ORDERS_POLL_MS);
    expect(ORDERS_HIDDEN).toBe(ORDERS_HIDDEN_S * 1000);
    const yaml = readFileSync(new URL("../../infra/cloudformation/wardensec-defend.yaml", import.meta.url), "utf8");
    for (const q of ["IntakeQueue", "OrderQueue"]) {
      const block = yaml.slice(yaml.indexOf(`\n  ${q}:\n`), yaml.indexOf(`\n  ${q}Policy:\n`));
      expect(block, q).toContain(`VisibilityTimeout: ${QUEUE_VISIBILITY_MS / 1000}\n`);
    }
  });

  it("signs its orders on the release's first templates, by their bundled digests", () => {
    for (const shape of SHAPES) {
      const o = signedOrders(shape);
      expect(o.map((x) => x.template)).toEqual([...FIRST_TEMPLATES]);
      for (const x of o) {
        const e = TEMPLATE_REGISTRY.find((t) => t.ok && t.template.id === x.template);
        expect(e?.ok && x.order.order.subtype === "managed" && x.order.order.template.sha256 === e.sha256).toBe(true);
      }
    }
    expect(bench.templates.map((t) => t.id)).toEqual([...FIRST_TEMPLATES]);
  });

  it("says it is a simulation in the file and on every line a person reads", () => {
    expect(bench.basis).toBe("simulated");
    expect(bench.words).toBe(SIMULATED);
    expect(bench.delays).toEqual(ASSUMED_DELAYS);
    const words = swarmWords(bench);
    expect(words[0]).toMatch(/^SIMULATION: /);
    for (const line of words.filter((l) => /\d s\b/.test(l))) expect(line).toMatch(/simulated/);
    expect(swarmBenchBytes(bench).toString("utf8")).toContain(SIMULATED);
    expect(RUN_START_MS).toBe(Date.parse("2026-11-03T10:00:00Z"));
  });
});
