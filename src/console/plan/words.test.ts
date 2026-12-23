import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  KEEPER_TASK_TEMPLATES,
  PLAN_ACTION_WORDS,
  PLAN_CAVEAT_WORDS,
  PLAN_REFUSAL_WORDS,
  planWords,
} from "../../defend/plan-words.js";
import { ACTION_WORDS, CAVEAT_WORDS, REFUSAL_WORDS } from "../../defend/words.js";
import { fencePolicyArn } from "../../verifier/actions/fence.js";
import { parsePlan, type ResponsePlan } from "../../verifier/plan/records.js";
import {
  actor,
  caseOf,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  userTarget,
} from "../../verifier/testing/case-input.js";
import { build } from "../../verifier/testing/response-plan.js";
import { COINED_WORDS } from "../words/plain.js";
import { accountWords, actorHandle, DISPLAY_SWAPS, displayWords, planBlocks, targetDisplay } from "./words.js";

const USERS = { [String(userTarget("ci").unique_id)]: PLAIN_USER };
const ROLES = { [String(roleTarget("evil").unique_id)]: NO_CONSUMERS };
const KEY = actor(
  "key",
  "access_key",
  { kind: "iam.access_key", target: keyTarget("ci", "k1") },
  { role_in_case: "origin" },
);
const CHILD = actor(
  "child",
  "principal",
  { kind: "iam.role", target: roleTarget("evil") },
  { role_in_case: "child", facts: { created_by: "a/key", created_at: "2026-10-20T10:05:00Z" } },
);

// The reading layer (W29): the step blocks a person reads beside the exact words. It never changes what is
// signed: planWords() still renders every recorded preview line for line, and the blocks name no actor by its id.

const DIR = join(import.meta.dirname, "..", "..", "verifier", "plan", "__vectors__", "plans");
const VALID: ResponsePlan[] = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map(
    (f) => JSON.parse(readFileSync(join(DIR, f), "utf8")) as { record: string; text: string; expect: { ok: boolean } },
  )
  .filter((v) => v.record === "plan" && v.expect.ok)
  .map((v) => {
    const r = parsePlan(v.text);
    if (!r.ok) throw new Error(r.path);
    return r.value;
  });
const swarm = (): ResponsePlan => VALID[0] as ResponsePlan;
const text = (p: ResponsePlan): string => JSON.stringify(planBlocks(p));

describe("planBlocks, the reading layer", () => {
  it("leaves the signed words alone: every recorded preview is still planWords(), line for line", () => {
    expect(VALID.length).toBeGreaterThanOrEqual(2);
    for (const p of VALID) expect(planWords(p)).toEqual(p.preview);
  });

  it("gives one block per step, now before held, with the verb, the target and the time box", () => {
    for (const p of VALID) {
      const b = planBlocks(p);
      expect(b.steps.map((s) => s.n).sort((x, y) => x - y)).toEqual(p.steps.map((s) => s.n).sort((x, y) => x - y));
      const held = b.steps.findIndex((s) => s.held);
      if (held >= 0) expect(b.steps.slice(held).every((s) => s.held)).toBe(true);
      for (const s of b.steps) {
        expect(s.verb.length).toBeGreaterThan(0);
        expect(s.target.length).toBeGreaterThan(0);
        expect(s.box).toMatch(/^[0-9]+ (h|min)( [0-9]+ min)?$/);
      }
    }
  });

  it("never names an actor by its id, and calls the case's first key the leaked key", () => {
    const p = swarm();
    expect(planWords(p).join("\n")).toMatch(/\ba\/origin\b/);
    expect(text(p)).not.toMatch(/\ba\/[A-Za-z0-9_-]+/);
    // The creator here is not a step of this plan: said so, never by id.
    expect(planBlocks(p).steps.flatMap((s) => s.notes)).toContain("Created 3 min ago by an actor outside this plan.");
    // An origin key and what it made: the child reads as made by the leaked key.
    const built = build(caseOf([KEY, CHILD]), { inventory: inventory({ users: USERS, roles: ROLES }) });
    expect(planBlocks(built).steps.flatMap((s) => s.notes)).toContainEqual(
      expect.stringMatching(/^Created (under a minute|[0-9]+ min) ago by the leaked key\.$/),
    );
    expect(text(built)).not.toMatch(/\ba\/[A-Za-z0-9_-]+/);
  });

  it("resolves an actor to the step that contains it: a key by its last four, never an id; an unknown one plainly", () => {
    const p = swarm();
    const key = p.steps.find(({ target: { cloud, type } }) => cloud === "aws" && type === "iam.access_key");
    expect(key).toBeDefined();
    const id = (key?.actor_ids[0] ?? "a/none") as string;
    const h = actorHandle(p.steps, id);
    expect(h === "the leaked key" || /^key ending [A-Z0-9]{4}$/.test(h)).toBe(true);
    expect(actorHandle(p.steps, "a/nobody")).toBe("an actor outside this plan");
  });

  it("uses the plainer words for the signed phrases that read badly, and only in the reading layer", () => {
    for (const [from, to] of DISPLAY_SWAPS) {
      expect(displayWords(`x ${from} y`)).toBe(`x ${to} y`);
      expect(to).not.toBe(from);
    }
    expect(displayWords(ACTION_WORDS["aws.iam.access_key.deactivate"].does)).toContain(
      "hold tag on its user until undo removes it.",
    );
    // A case's timeline says what Defend did with the plan's own verb, through this one table.
    expect(displayWords("held: earlier sessions fenced, every action denied.")).toBe(
      "held: earlier sessions cut off, every action denied.",
    );
  });

  it("counts the steps that run now and those that wait, and says what the follow clause contains", () => {
    const p = swarm();
    const b = planBlocks(p);
    const now = p.steps.filter((s) => s.tranche === "now").length;
    const held = p.steps.length - now;
    expect(b.counts).toBe(
      held === 0
        ? `Signing runs all ${p.steps.length} steps of this plan now, each one undoable.`
        : `Signing runs ${now} of this plan's ${p.steps.length} steps now, each one undoable; ${held} ${held === 1 ? "waits" : "wait"} for a second approver.`,
    );
    // Each case says how many steps signing starts, in plain words, never "none wait".
    const one = { ...p, steps: p.steps.slice(0, 1).map((s) => ({ ...s, tranche: "now" as const })) };
    expect(planBlocks(one).counts).toBe("Signing runs this plan's one step now; it can be undone.");
    const all = { ...p, steps: p.steps.map((s) => ({ ...s, tranche: "now" as const })) };
    expect(planBlocks(all).counts).toBe(
      `Signing runs all ${p.steps.length} steps of this plan now, each one undoable.`,
    );
    for (const c of [b.counts, planBlocks(one).counts, planBlocks(all).counts]) expect(c).not.toContain("none wait");
    if (p.follow !== null) {
      expect(b.follow).toMatch(
        /^After you sign, anything new (the leaked key|the attacker) or what it created makes is contained as it appears \(up to [0-9]+ things?, until [0-9]{2}:[0-9]{2} UTC\)\.$/,
      );
      expect(b.follow_from).toMatch(/^It follows .+\.$/);
    }
    expect(b.tasks).toHaveLength(p.keeper_tasks.length);
  });

  it("names an account as alias (4444…6666) when the install knows its alias, else by its id", () => {
    expect(accountWords("444455556666", "prod")).toBe("prod (4444…6666)");
    expect(accountWords("444455556666")).toBe("444455556666");
    const p = swarm();
    const t = p.steps[0]?.target;
    if (t === undefined) throw new Error("no step");
    const id = t.cloud === "aws" ? String(t.account) : "";
    expect(targetDisplay(t, (a) => (a === id ? "prod" : undefined))).toContain(
      `in prod (${id.slice(0, 4)}…${id.slice(-4)})`,
    );
    expect(JSON.stringify(planBlocks(p, () => "prod"))).not.toContain(` in ${id}`);
  });
});

// The signed words are hashed and never change, so what reads plainly is the display layer. Every signed phrase a plan
// can show (an action's name, what it does and its undo, a caveat, a refusal, a task for the approver) leaves
// displayWords free of the names in COINED_WORDS, and the plan's own words are untouched.
describe("the display layer draws the signed words in plain words", () => {
  const signed = (): string[] => {
    const out: string[] = [];
    const take = (v: unknown): void => {
      if (typeof v === "string") out.push(v);
      else if (typeof v === "function")
        for (const t of [null, "an-identity"]) take((v as (t: string | null) => string)(t));
      else if (v !== null && typeof v === "object") for (const x of Object.values(v)) take(x);
    };
    for (const table of [
      ACTION_WORDS,
      PLAN_ACTION_WORDS,
      CAVEAT_WORDS,
      PLAN_CAVEAT_WORDS,
      REFUSAL_WORDS,
      PLAN_REFUSAL_WORDS,
      KEEPER_TASK_TEMPLATES,
    ])
      take(table);
    return out;
  };
  const OLD_ACT = /\b(?:the|this|an?|another|each|any|live) acts?\b/i;
  const old = (text: string) => [
    ...COINED_WORDS.filter((c) => c.pattern.test(text)).map((c) => c.design),
    ...(OLD_ACT.test(text) ? ["act"] : []),
  ];

  it("leaves none of the old names in anything a plan shows", () => {
    const left = signed()
      .map((s) => ({ s, shown: displayWords(s) }))
      .filter(({ shown }) => old(shown).length > 0)
      .map(({ s, shown }) => `${s} -> ${shown}`);
    expect(left).toEqual([]);
  });

  it("changes a phrase only for a reader: the signed words still name them, and the preview is computed from them", () => {
    expect(displayWords("A keeper canceled the act before it ran.")).toBe(
      "An approver canceled the action before it ran.",
    );
    expect(DISPLAY_SWAPS.every(([from, to]) => from !== to)).toBe(true);
  });

  // What a person reads of a step is stepBlock's output (the plan page, the chat and the signer's port all draw it), so the
  // ban holds for every field of every recorded plan, and the step title itself is the swapped one.
  it("leaves none of the old names in the blocks of any recorded plan, the step titles included", () => {
    expect(VALID.length).toBeGreaterThanOrEqual(2);
    const left: string[] = [];
    for (const p of VALID) {
      const b = planBlocks(p);
      for (const line of [b.counts, b.follow ?? "", b.follow_from ?? "", ...b.tasks])
        if (old(line).length > 0) left.push(line);
      for (const [i, s] of b.steps.entries()) {
        const step = p.steps[i];
        const arn = step?.target.arn;
        const policy =
          step?.act.endsWith(".fence") && typeof arn === "string" ? fencePolicyArn(arn, p.instance_id) : null;
        if (policy) expect(s.notes.some((note) => note.includes(policy))).toBe(true);
        for (const line of [s.verb, s.does, s.undo, s.target, ...s.notes]) {
          const words = policy ? line.replace(policy, "") : line;
          if (old(words).length > 0) left.push(line);
        }
      }
    }
    expect(left).toEqual([]);
  });

  it("titles a fence step with the plain words, while the signed words keep theirs", () => {
    const isFence = (act: string): boolean => /\.fence$/.test(act);
    const fenced = VALID.filter((p) => p.steps.some((s) => isFence(s.act)));
    expect(fenced.length).toBeGreaterThan(0);
    for (const p of fenced) {
      const blocks = planBlocks(p).steps;
      for (const s of p.steps.filter((x) => isFence(x.act))) {
        expect(blocks.find((x) => x.n === s.n)?.verb).toBe(
          s.act === "aws.iam.user.fence" ? "Cut off user sessions" : "Cut off role sessions",
        );
      }
      expect(planWords(p)).toEqual(p.preview);
    }
  });

  it("draws the fixed lines of a plan's preview too", () => {
    expect(displayWords("Drill: nothing will be changed.")).toBe("Test run: nothing will be changed.");
    expect(
      displayWords("Held until a second keeper signs or you confirm by mail; you can cancel them before they run:"),
    ).toBe(
      "Held until a second approver signs or you confirm by email; once they run, each ends by itself at the end of its time box:",
    );
  });
});
