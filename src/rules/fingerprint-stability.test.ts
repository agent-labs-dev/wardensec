import { describe, expect, it } from "vitest";
import type { Finding } from "../model/index.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import { isMetaRule, type Rule } from "./types.js";

// A fingerprint is a board entry's identity: the same condition on the same subject keys the same on every run,
// and only a real change moves it. Over every rule's own fixtures, each of these is a second run over equivalent
// evidence — nothing about any subject changed — so every fingerprint must come back exactly:
//   - the snapshot handed over in another order (an API answering in another order, pages arriving in another order);
//   - another run: run id, collector run ids, page numbers and response digests are per-run bookkeeping;
//   - the whole input a week later: every timestamp moved together, so every derived age is the same;
//   - the rule's own output fed back as the board, the way the next run reads it.
// And one more, for findings that pool peers of one kind under one entry (V-041's per-account aggregates): a peer
// leaving the pool — deleted, quarantined, or merely unread this run — re-keys none of the peers that stay. That
// one is the defect that put V-041 idle-identity rows on the board as NEW again and again.

interface Case {
  rule: Rule;
  path: string;
  input: Input;
}

const CASES: Case[] = RULES.flatMap((rule) =>
  [...rule.fixtures.positive, ...rule.fixtures.negative, ...rule.fixtures.empty].map((path) => ({
    rule,
    path,
    input: loadRuleFixture(path).input,
  })),
);

function run(rule: Rule, input: Input): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const out = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
  return out.findings.filter((f) => f.rule_id === rule.id);
}

const prints = (findings: readonly Finding[]): string[] => findings.map((f) => f.fingerprint).sort();
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

const ISO = /^(\d{4}-\d{2}-\d{2})(T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;
const WEEK_MS = 7 * 24 * 3600 * 1000;
// Every date and timestamp in the input, a week later, in the format it was written in.
function aWeekLater(v: unknown): unknown {
  if (typeof v === "string") {
    const m = ISO.exec(v);
    if (m === null) return v;
    const moved = new Date(Date.parse(m[2] === undefined ? `${v}T00:00:00Z` : v) + WEEK_MS).toISOString();
    if (m[2] === undefined) return moved.slice(0, 10);
    return v.includes(".") ? moved : moved.replace(".000Z", "Z");
  }
  if (Array.isArray(v)) return v.map(aWeekLater);
  if (v !== null && typeof v === "object") {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, aWeekLater(x)]));
  }
  return v;
}

const hex64 = (seed: string): string => Buffer.from(seed.padEnd(32, "#").slice(0, 32)).toString("hex");

// The previous run's output as the next run reads it: every finding standing.
function boardOf(findings: readonly Finding[]): Finding[] {
  return findings.map((f) => ({
    ...f,
    state: f.state === "UNOBSERVED" || f.state === "LEARNING" ? f.state : "PERSISTING",
  }));
}

function withBoard(input: Input, board: readonly Finding[]): Input {
  return { ...input, history: { ...input.history, baseline: [...(input.history?.baseline ?? []), ...board] } };
}

const claimOf = (f: Finding): string => String(f.facts.check ?? f.facts.code ?? "");

describe.each(CASES.map((c) => [`${c.rule.id} ${c.path}`, c] as const))("fingerprints hold: %s", (_name, c) => {
  const first = run(c.rule, clone(c.input));

  it("over the same snapshot in another order", () => {
    const input = clone(c.input);
    const reordered: Input = {
      ...input,
      evidence: [...(input.evidence ?? [])].reverse(),
      receipts: [...(input.receipts ?? [])].reverse(),
      events: [...(input.events ?? [])].reverse(),
      changes: [...(input.changes ?? [])].reverse(),
    };
    expect(prints(run(c.rule, reordered))).toEqual(prints(first));
  });

  it("on another run's bookkeeping", () => {
    const input = clone(c.input);
    const other: Input = {
      ...input,
      run: { ...input.run, run_id: "01JZZZZZZZZZZZZZZZZZZZZZZZ" },
      evidence: (input.evidence ?? []).map((e, i) => ({
        ...e,
        collector_run_id: "01JZZZZZZZZZZZZZZZZZZZZZZZ",
        source: { ...e.source, page: e.source.page + 7, response_sha256: hex64(`other-run-${i}`) },
      })),
    };
    expect(prints(run(c.rule, other))).toEqual(prints(first));
  });

  it("a week later, with every timestamp moved together", () => {
    expect(prints(run(c.rule, aWeekLater(clone(c.input)) as Input))).toEqual(prints(first));
  });

  it("with its own previous output as the board", () => {
    expect(prints(run(c.rule, withBoard(clone(c.input), boardOf(first))))).toEqual(prints(first));
  });

  it("when a pooled peer leaves, for every peer that stays", () => {
    const input = clone(c.input);
    const kindOf = new Map((input.evidence ?? []).map((e) => [e.eid as string, e.kind as string]));
    const board = boardOf(first);
    const known = new Set(first.map((f) => f.fingerprint));
    const anchors = [
      ...new Set(first.map((f) => f.evidence[0]?.ref).filter((r): r is string => r?.startsWith("e/") === true)),
    ];
    const moved: string[] = [];
    for (const gone of anchors) {
      const next = run(
        c.rule,
        withBoard({ ...input, evidence: (input.evidence ?? []).filter((e) => e.eid !== gone) }, board),
      );
      for (const f of next) {
        const stays = f.evidence[0]?.ref;
        if (stays === undefined || stays === gone || f.mode !== "state" || known.has(f.fingerprint)) continue;
        if (kindOf.get(stays) !== kindOf.get(gone)) continue;
        // The peer that stays was reported, for this same claim, by a state finding that pooled it with the one
        // that left: that board entry is still its entry.
        const pooled = first.some(
          (p) =>
            p.mode === "state" &&
            claimOf(p) === claimOf(f) &&
            p.evidence.some((e) => e.ref === stays) &&
            p.evidence.some((e) => e.ref === gone),
        );
        if (pooled) moved.push(`${claimOf(f)}: ${stays} re-keyed when ${gone} left`);
      }
    }
    expect(moved).toEqual([]);
  });
});
