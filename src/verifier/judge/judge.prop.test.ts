import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { property, Rand } from "../../testing/rng.js";
import { type ActVector, actVector, contextOf } from "../testing/act-vectors.js";
import { type ActContext, judgeAct } from "./checks.js";

// (defend 6, `judge.prop.test.ts`). Mutate any single byte of a valid stored request, in its body, its plan or a
// signature: the judge refuses it, never passes it and never leaves it waiting. And `drill: true` loosens nothing but
// the solo hold: across generated contexts a drill is judged exactly as the same act without it, except that a held
// solo act passes as a drill; the drill flag is signed, so it cannot be flipped on a stored act.
//
// Seeded (src/testing/rng.ts); the seed and case are printed on failure. 10,000 byte mutations (pure function);
// 500 generated drill scenarios.

const BASES = [
  "control: a valid standard act",
  "control: a critical act with a second keeper's confirmation",
  "control: a terminal plan signed at the terminal and with a passkey",
] as const;

const UTF8 = new TextDecoder("utf-8");

interface Base {
  readonly ctx: ActContext;
  readonly bytes: Buffer;
  readonly regions: {
    readonly body: [number, number];
    readonly plan: [number, number];
    readonly sigs: [number, number];
  };
}

function base(name: string): Base {
  const ctx = contextOf(actVector(name));
  const ok = judgeAct(ctx);
  if (ok.outcome !== "passed") throw new Error(`${name} does not pass unmutated`);
  const bytes = Buffer.from(ctx.stored, "utf8");
  const span = (s: string, from = 0): [number, number] => {
    const at = bytes.indexOf(Buffer.from(s, "utf8"), from);
    if (at < 0) throw new Error("region missing");
    return [at, at + Buffer.byteLength(s, "utf8")];
  };
  const body = span(ok.request.body_c14n);
  const plan = span(`"plan":${canon(ok.request.body.plan as Json)}`, body[0]);
  const sigs = span('"sigs":[', body[1]);
  return { ctx, bytes, regions: { body, plan, sigs: [sigs[0], bytes.length] } };
}

function mutate(b: Base, rand: Rand): { stored: string; at: number } {
  const [lo, hi] = b.regions[rand.pick(["body", "plan", "sigs"] as const)];
  const at = rand.int(lo, hi - 1);
  const copy = Buffer.from(b.bytes);
  const was = copy[at] as number;
  copy[at] = (was + rand.int(1, 255)) % 256;
  return { stored: UTF8.decode(copy), at };
}

describe("single-byte mutation of a valid request", () => {
  const bases = BASES.map(base);

  it("is refused, whichever byte of body, plan or signature changes (10,000 cases)", () => {
    property({ seed: 0x5eed0d07, runs: 10_000 }, (rand) => {
      const b = rand.pick(bases);
      const { stored, at } = mutate(b, rand);
      const got = judgeAct({ ...b.ctx, stored });
      expect(got.outcome, `byte ${at}`).toBe("refused");
    });
  });

  it("refuses every single-byte change of the plan, exhaustively, for the standard act", () => {
    const b = bases[0] as Base;
    const [lo, hi] = b.regions.plan;
    for (let at = lo; at < hi; at += 1) {
      const copy = Buffer.from(b.bytes);
      copy[at] = ((copy[at] as number) ^ 0x01) & 0xff;
      expect(judgeAct({ ...b.ctx, stored: UTF8.decode(copy) }).outcome, `byte ${at}`).toBe("refused");
    }
  });
});

describe("drill", () => {
  const AB = [
    { id: "k_alice", keys: [{ name: "a" }] },
    { id: "k_bob", keys: [{ name: "b" }] },
  ];

  function scenario(rand: Rand, drill: boolean): ActVector {
    const two = rand.chance(0.5);
    const critical = rand.chance(0.7);
    const confirm = rand.pick(["none", "a", "b"] as const);
    const minutes = rand.int(2, 40);
    const now = new Date(Date.UTC(2026, 9, 9, 12, minutes, 0)).toISOString().replace(".000", "");
    const late = new Date(Date.UTC(2026, 9, 9, 12, minutes, 2)).toISOString().replace(".000", "");
    return {
      name: "generated",
      idea: "generated",
      keepers: two ? AB : AB.slice(0, 1),
      body: { ...(critical ? { class: "critical" as const } : {}), set: [[["drill"], drill]] },
      sign: [{ key: "a" }],
      ctx: {
        now: { early: now, late },
        ...(confirm === "none" || (confirm === "b" && !two)
          ? {}
          : { confirmations: [{ key: confirm, at: "2026-10-09T12:03:00Z" }] }),
        ...(rand.chance(0.2)
          ? { enablement: { state: "enabled" as const, classes: ["standard" as const], paused: rand.chance(0.5) } }
          : {}),
      },
      expect: { outcome: "passed" },
    };
  }

  it("is judged as the same act without it, except that a held solo act passes (500 scenarios)", () => {
    property({ seed: 0xd1d1, runs: 500 }, (rand, i) => {
      const fork = rand.int(0, 0x7fffffff);
      const plain = judgeAct(contextOf(scenario(new Rand(fork), false)));
      const drill = judgeAct(contextOf(scenario(new Rand(fork), true)));
      if (plain.outcome === "held") {
        expect(drill.outcome, `case ${i}`).toBe("passed");
        if (drill.outcome === "passed") expect(drill.solo).toBe(true);
      } else {
        expect({ outcome: drill.outcome, why: "why" in drill ? drill.why : null }).toEqual({
          outcome: plain.outcome,
          why: "why" in plain ? plain.why : null,
        });
      }
      if (drill.outcome === "passed") expect(drill.request.body.drill).toBe(true);
    });
  });

  it("cannot be switched off or on in a stored act: the flag is signed", () => {
    const ctx = contextOf(actVector("control: a solo critical drill skips the hold"));
    expect(judgeAct(ctx).outcome).toBe("passed");
    const flipped = ctx.stored.replace('"drill":true', '"drill":false');
    expect(flipped).not.toBe(ctx.stored);
    expect(judgeAct({ ...ctx, stored: flipped })).toMatchObject({ outcome: "refused", check: 7, why: "signature" });
    const plain = contextOf(actVector("control: a valid standard act"));
    const on = plain.stored.replace('"drill":false', '"drill":true');
    expect(judgeAct({ ...plain, stored: on })).toMatchObject({ outcome: "refused", check: 7, why: "signature" });
  });
});
