import { describe, expect, it } from "vitest";
import { defendActFacts, defendFoldHook } from "../analytics/defend-acts.js";
import { DefendFacts as DefendFactsSchema } from "../analytics/facts.js";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ANCHOR, defendLedger } from "../cli/__fixtures__/defend-ledger.js";
import { DefendAnchor } from "../model/ledger.js";
import { isSelfCode, selfCodeArea, selfCodeSpec } from "../rules/selfcodes/index.js";
import { actHash } from "../verifier/challenge.js";
import { type DefendEntry, EMPTY_STATE, type EntryDraft, fold, sealEntry } from "../verifier/ledger.js";
import { actBody, HUB, INSTANCE, keeper, passkey, request, roster, signAct } from "../verifier/testing/judge.js";
import { defendIntegrity } from "./integrity.js";
import { MAX_RECOMPUTE_ANCHORS, recomputeVerdicts, verdictSplitReceipt, verdictSplitSignals } from "./recompute.js";

// (item 7, 3.17; 4.1): the scanner recomputes every verdict the verifier wrote, from the request the ledger embeds,
// with the verifier's own checks and the keeper set the authority kernel gave at the entry's anchor. A disagreement is
// DEFEND_VERDICT_SPLIT (critical). A verdict the scanner cannot recompute is counted as unproven, never as agreed.

type Obj = { [k: string]: Json };
const ENV = { instance_id: INSTANCE, hub_account_id: HUB };
const AT = "2026-10-09T12:01:00Z";

function chain(drafts: readonly EntryDraft[], at = AT): DefendEntry[] {
  const out: DefendEntry[] = [];
  for (const d of drafts) {
    const prev = out.at(-1);
    out.push(
      sealEntry(d, prev === undefined ? null : { seq: prev.seq, hash: prev.hash }, {
        verifier_build: "b".repeat(64),
        at,
        authority_anchor: ANCHOR,
      }),
    );
  }
  return out;
}

const alice = passkey("k_alice");
const mallory = passkey("k_mallory");
const KEEPERS = roster([keeper("k_alice", [alice])]);

function signed(body: Obj, key = alice): { act_hash: string; request: Obj } {
  const c14n = canon(body);
  return { act_hash: actHash(c14n), request: JSON.parse(request(body, [signAct(key, c14n)])) as Obj };
}

function accepted(body: Obj, key = alice, extra: Partial<EntryDraft> = {}): EntryDraft {
  return {
    kind: "accepted",
    matches_suggestion: false,
    expires_at: "2026-10-09T13:00:00Z",
    t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    ...signed(body, key),
    ...extra,
  };
}

describe("verdict recompute (DF-S52)", () => {
  it("agrees with a ledger the verifier wrote honestly, asking for the keeper set at the entry's anchor", async () => {
    const w = await defendLedger();
    const asked: unknown[] = [];
    const r = recomputeVerdicts({
      entries: w.entries(),
      env: ENV,
      anchors: (a) => {
        asked.push(a);
        return { kind: "roster", roster: w.roster };
      },
    });
    expect(asked[0]).toMatchObject({ seq: ANCHOR.seq, hash: ANCHOR.hash });
    expect(r).toMatchObject({ accepted: 1, recomputed: 1, unproven: 0, splits: [] });
    expect(verdictSplitSignals(r, HUB)).toEqual([]);
    expect(verdictSplitReceipt(r)).toEqual({ code: "DEFEND_VERDICT_SPLIT", status: "complete", sentence: null });
  });

  it("splits an accepted act whose signature the keeper set at its anchor does not hold", () => {
    const entries = chain([accepted(actBody(), mallory)]);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r.splits).toEqual([{ seq: 0, act12: entries[0]?.act, kind: "accepted", why: "signature", check: 7 }]);
    const [signal, ...rest] = verdictSplitSignals(r, HUB);
    expect(rest).toEqual([]);
    expect(signal).toEqual({
      code: "DEFEND_VERDICT_SPLIT",
      account: HUB,
      subject: `act:${entries[0]?.act}`,
      facts: { seq: 0, check: 7, why: "signature" },
    });
  });

  it("splits an act accepted twice, or accepted after it was refused: check 5 refuses a replay", () => {
    const one = accepted(actBody());
    const twice = chain([one, one]);
    expect(
      recomputeVerdicts({ entries: twice, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) }).splits,
    ).toEqual([{ seq: 1, act12: twice[1]?.act, kind: "accepted", why: "replay", check: 5 }]);
    const afterRefusal = chain([{ kind: "refused", act_hash: one.act_hash, refusal: "signature" }, one]);
    const r = recomputeVerdicts({
      entries: afterRefusal,
      env: ENV,
      anchors: () => ({ kind: "roster", roster: KEEPERS }),
    });
    expect(r.splits.map((s) => [s.seq, s.why])).toEqual([[1, "replay"]]);
    expect(r.refused).toBe(1);
  });

  it("splits an act for another instance or hub: check 3", () => {
    const body = { ...actBody(), hub_account_id: "999999999999" };
    const entries = chain([accepted(body)]);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r.splits.map((s) => [s.why, s.check])).toEqual([["schema", 3]]);
  });

  it("splits a claimed suggestion: v1.0 has no incident source, so no act matches one", () => {
    const entries = chain([accepted(actBody(), alice, { matches_suggestion: true })]);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r.splits.map((s) => s.why)).toEqual(["suggestion"]);
  });

  it("splits an entry whose act hash is not its request's", () => {
    const entries = chain([accepted(actBody())]);
    const forged = { ...entries[0], act_hash: "e".repeat(64), act: "e".repeat(12) } as DefendEntry;
    const r = recomputeVerdicts({ entries: [forged], env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r.splits.map((s) => [s.why, s.check])).toEqual([["binding", null]]);
  });

  it("counts a verdict whose keeper set could not be folded as unproven, never agreed, and the receipt says so", () => {
    const entries = chain([accepted(actBody(), mallory)]);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "unread" }) });
    expect(r).toMatchObject({ accepted: 1, recomputed: 0, unproven: 1, splits: [] });
    expect(verdictSplitReceipt(r).status).toBe("partial");
    // No authority fold at all: every accepted verdict is unproven.
    const none = recomputeVerdicts({ entries, env: ENV, anchors: null });
    expect(none.unproven).toBe(1);
    expect(verdictSplitReceipt(none).sentence).toMatch(/not recomputed/);
  });

  // A distinct act each time (its nonce), each sealed under its own authority anchor; `key` signs the last one.
  function manyAnchors(count: number, lastKey = alice): DefendEntry[] {
    const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const entries: DefendEntry[] = [];
    for (let n = 0; n < count; n++) {
      const body = { ...actBody(), nonce: `AAECAwQFBgcICQoLDA0${B64[n >> 6]}${B64[n & 63]}A` };
      const prev = entries.at(-1);
      entries.push(
        sealEntry(
          accepted(body, n === count - 1 ? lastKey : alice),
          prev === undefined ? null : { seq: prev.seq, hash: prev.hash },
          {
            verifier_build: "b".repeat(64),
            at: AT,
            authority_anchor: { ...ANCHOR, seq: ANCHOR.seq + n },
          },
        ),
      );
    }
    return entries;
  }

  it("folds at most MAX_RECOMPUTE_ANCHORS distinct anchors per run, newest first, and asks once per anchor", () => {
    const entries = manyAnchors(MAX_RECOMPUTE_ANCHORS + 1);
    const asked: number[] = [];
    const r = recomputeVerdicts({
      entries,
      env: ENV,
      anchors: (a) => {
        asked.push(a.seq);
        return { kind: "roster", roster: KEEPERS };
      },
    });
    expect(asked).toHaveLength(MAX_RECOMPUTE_ANCHORS);
    // The oldest anchor is the one left over, never the newest.
    expect(asked).not.toContain(ANCHOR.seq);
    expect(asked[0]).toBe(ANCHOR.seq + MAX_RECOMPUTE_ANCHORS);
    expect(r).toMatchObject({ accepted: MAX_RECOMPUTE_ANCHORS + 1, recomputed: MAX_RECOMPUTE_ANCHORS, unproven: 1 });
    expect(r.splits).toEqual([]);
  });

  it("recomputes the newest verdict of a long-lived install past the budget, and splits it when it is forged", () => {
    const entries = manyAnchors(40, mallory);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r.splits.map((x) => [x.seq, x.why])).toEqual([[(entries.at(-1) as DefendEntry).seq, "signature"]]);
    expect(r.unproven).toBe(40 - MAX_RECOMPUTE_ANCHORS);
  });

  it("splits an accepted verdict whose anchor the authority chain refuses, whatever its signatures", () => {
    const entries = chain([accepted(actBody())]);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "split" }) });
    expect(r).toMatchObject({ accepted: 1, recomputed: 0, unproven: 0 });
    expect(r.splits.map((x) => [x.why, x.check])).toEqual([["anchor", null]]);
    expect(verdictSplitSignals(r, HUB)[0]).toMatchObject({ code: "DEFEND_VERDICT_SPLIT", facts: { why: "anchor" } });
    expect(verdictSplitReceipt(r).status).toBe("complete");
  });

  it("never splits a refusal from the ledger alone: a refused entry embeds no request", () => {
    const entries = chain([{ kind: "refused", act_hash: "a".repeat(64), refusal: "expired" }]);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r).toMatchObject({ accepted: 0, refused: 1, splits: [], unproven: 0 });
  });

  // ((4)): a refusal embeds the request it refused, so the scanner judges it again where the ledger can.
  const refusal = (body: Obj, why: "signature" | "schema" | "expired", key = alice): EntryDraft => ({
    kind: "refused",
    refusal: why,
    ...signed(body, key),
  });

  it("splits a refusal for a signature the keeper set at its anchor holds: the verifier refused a good act", () => {
    const entries = chain([refusal(actBody(), "signature")]);
    const r = recomputeVerdicts({ entries, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r).toMatchObject({ refused: 1, refused_recomputed: 1, refused_unproven: 0 });
    expect(r.splits).toEqual([{ seq: 0, act12: entries[0]?.act, kind: "refused", why: "signature", check: 7 }]);
  });

  it("agrees with a refusal its own check repeats, and with a schema refusal for another hub", () => {
    const bad = chain([refusal(actBody(), "signature", mallory)]);
    const r = recomputeVerdicts({ entries: bad, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r).toMatchObject({ refused_recomputed: 1, splits: [] });
    const other = chain([refusal({ ...actBody(), hub_account_id: "999999999999" }, "schema")]);
    const s = recomputeVerdicts({ entries: other, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(s).toMatchObject({ refused_recomputed: 1, splits: [] });
    // A schema refusal of a request that names this instance and hub is one check 3 would have passed.
    const good = chain([refusal(actBody(), "schema")]);
    const t = recomputeVerdicts({ entries: good, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(t.splits.map((x) => [x.kind, x.why, x.check])).toEqual([["refused", "schema", 3]]);
  });

  it("counts a refusal for a moment's reason and never judges it, and one without a keeper set as unproven", () => {
    const moment = chain([refusal(actBody(), "expired")]);
    const r = recomputeVerdicts({ entries: moment, env: ENV, anchors: () => ({ kind: "roster", roster: KEEPERS }) });
    expect(r).toMatchObject({ refused: 1, refused_recomputed: 0, splits: [] });
    const unread = recomputeVerdicts({ entries: chain([refusal(actBody(), "signature")]), env: ENV, anchors: null });
    expect(unread).toMatchObject({ refused_unproven: 1, splits: [] });
    expect(verdictSplitReceipt(unread)).toMatchObject({ status: "partial" });
    expect(verdictSplitReceipt(unread).sentence).toMatch(/^1 Defend refusal was not recomputed/);
  });

  it("splits a night watch firing's act whose hash is not its body's, or whose body names another hub", () => {
    const body: Obj = { kind: "defend.firing", instance_id: INSTANCE, hub_account_id: HUB, plan: { items: [] } };
    const honest = {
      kind: "standing_fired",
      seq: 0,
      at: AT,
      act: actHash(canon(body)).slice(0, 12),
      act_hash: actHash(canon(body)),
      firing: body,
    } as unknown as Obj;
    const r = recomputeVerdicts({ entries: [honest], env: ENV, anchors: null });
    expect(r).toMatchObject({ fired: 1, splits: [] });
    const forged = { ...honest, act_hash: "e".repeat(64), act: "e".repeat(12) } as Obj;
    const elsewhere = { ...body, hub_account_id: "999999999999" };
    const moved = { ...honest, firing: elsewhere, act_hash: actHash(canon(elsewhere)) } as Obj;
    const s = recomputeVerdicts({ entries: [forged, moved], env: ENV, anchors: null });
    expect(s.splits.map((x) => [x.kind, x.why])).toEqual([
      ["standing_fired", "binding"],
      ["standing_fired", "schema"],
    ]);
  });

  it("registers DEFEND_VERDICT_SPLIT in the defend area, critical, paged", () => {
    expect(isSelfCode("DEFEND_VERDICT_SPLIT")).toBe(true);
    expect(selfCodeArea("DEFEND_VERDICT_SPLIT")).toBe("defend");
    expect(selfCodeSpec("DEFEND_VERDICT_SPLIT")).toMatchObject({ band: ["critical", "critical"], channel: "pager" });
  });
});

describe("the run anchor's defend block (DF-S52; observability 4.1)", () => {
  it("counts refused_24h: distinct real acts refused in the 24 hours up to now; drills and older refusals do not", () => {
    const h = (c: string) => c.repeat(64);
    const entries: DefendEntry[] = [];
    const add = (d: EntryDraft, at: string) => {
      const prev = entries.at(-1);
      entries.push(
        sealEntry(d, prev === undefined ? null : { seq: prev.seq, hash: prev.hash }, {
          verifier_build: "b".repeat(64),
          at,
          authority_anchor: ANCHOR,
        }),
      );
    };
    add({ kind: "refused", act_hash: h("1"), refusal: "expired" }, "2026-10-08T11:00:00Z");
    add({ kind: "refused", act_hash: h("2"), refusal: "signature" }, "2026-10-09T11:00:00Z");
    add({ kind: "refused", act_hash: h("2"), refusal: "replay" }, "2026-10-09T11:01:00Z");
    add({ kind: "refused", act_hash: h("4"), refusal: "expired" }, "2026-10-09T11:02:00Z");
    add({ kind: "refused", act_hash: h("3"), refusal: "signature", drill: true }, "2026-10-09T11:03:00Z");
    let state = EMPTY_STATE;
    for (const e of entries) state = fold(state, e);
    const now = Date.parse("2026-10-09T12:00:00Z");
    expect(defendIntegrity({ state, entries, last_healthy_tick_ms: now, now }).refused_24h).toBe(2);
  });

  it("carries refused_24h in the strict anchor block, and still reads a block written before it existed", () => {
    const block = {
      head_seq: 3,
      head_hash: "a".repeat(64),
      live: 1,
      applied_24h: 1,
      reverted_24h: 0,
      refused_24h: 2,
      revert_overdue: 0,
      paused: false,
      tick_age_s: 30,
    };
    expect(DefendAnchor.parse(block)).toEqual(block);
    const { refused_24h: _r, ...older } = block;
    expect(DefendAnchor.safeParse(older).success).toBe(true);
    expect(DefendAnchor.safeParse({ ...block, refused_24h: -1 }).success).toBe(false);
  });
});

describe("Defend act facts through the facts hook (DF-S52; observability 3.11)", () => {
  it("folds an act from accepted to applied to reverted, timed from the ledger, and a refusal with its code", async () => {
    const w = await defendLedger();
    await w.revert();
    const entries = w.entries();
    let state = EMPTY_STATE;
    for (const e of entries) state = fold(state, e);
    const refusal = chain([{ kind: "refused", act_hash: "f".repeat(64), refusal: "signature" }]);
    const facts = defendActFacts({ entries, state }, 0);
    expect(DefendFactsSchema.safeParse(facts).success).toBe(true);
    expect(facts.since_seq).toBe(0);
    expect(facts.until_seq).toBe(entries.length);
    const act = facts.acts[0];
    expect(act).toMatchObject({
      act12: w.act12,
      action: "aws.iam.role.quarantine",
      class: "standard",
      source: "manual",
    });
    expect(act?.finding_id).toBe("f/3Fq9xYz2Ab");
    expect(act?.t.accepted).toBeDefined();
    expect(act?.t.applied).toBeDefined();
    expect(act?.t.reverted).toBeDefined();
    expect(act?.end).toBe("reverted_early");
    const refusedFacts = defendActFacts({ entries: refusal, state: EMPTY_STATE }, 0);
    expect(refusedFacts.acts).toEqual([
      {
        act12: "f".repeat(12),
        action: "unknown",
        class: "unknown",
        source: "manual",
        t: { renewed: [] },
        end: "refused",
        refusal: "signature",
      },
    ]);
  });

  it("names only acts with an entry at or after since_seq, and an empty window is since == until", async () => {
    const w = await defendLedger();
    const entries = w.entries();
    let state = EMPTY_STATE;
    for (const e of entries) state = fold(state, e);
    const live = defendActFacts({ entries, state }, 0).acts[0];
    expect(live?.end).toBe("live");
    const tip = entries.length;
    expect(defendActFacts({ entries, state }, tip)).toEqual({ since_seq: tip, until_seq: tip, acts: [] });
  });

  it("labels a drill as a drill, never as containment", async () => {
    const w = await defendLedger({ drill: true });
    const entries = w.entries();
    let state = EMPTY_STATE;
    for (const e of entries) state = fold(state, e);
    expect(defendActFacts({ entries, state }, 0).acts.map((a) => a.source)).toEqual(["drill"]);
  });

  it("folds a night watch firing's act from its standing_fired entry: standing, with its order, night and box", () => {
    const body: Obj = {
      kind: "defend.firing",
      class: "standard",
      night: "2026-10-19",
      plan: { items: [{ action: "aws.iam.user.quarantine" }] },
    };
    const e = {
      kind: "standing_fired",
      seq: 0,
      at: "2026-10-20T02:03:00Z",
      act_hash: "c".repeat(64),
      order: "d".repeat(64),
      event: { event_time: "2026-10-20T02:01:00Z" },
      firing: body,
      expires_at: "2026-10-20T09:00:00Z",
    } as unknown as Obj;
    const [act] = defendActFacts({ entries: [e], state: EMPTY_STATE }, 0).acts;
    expect(act).toMatchObject({
      act12: "c".repeat(12),
      action: "aws.iam.user.quarantine",
      class: "standard",
      source: "standing",
      order12: "d".repeat(12),
      night: "2026-10-19",
      t: { event: "2026-10-20T02:01:00Z", accepted: "2026-10-20T02:03:00Z" },
    });
    expect(() => DefendFactsSchema.parse(defendActFacts({ entries: [e], state: EMPTY_STATE }, 0))).not.toThrow();
  });

  it("is the DefendFoldHook buildFacts calls: a bad window gives null facts, never a thrown run", async () => {
    const { buildFacts } = await import("../analytics/facts.js");
    const w = await defendLedger();
    const entries = w.entries();
    let state = EMPTY_STATE;
    for (const e of entries) state = fold(state, e);
    const hook = defendFoldHook({ entries, state });
    const base = {
      run_id: "20261009T120000Z-0001",
      profile: "full" as const,
      finished: "2026-10-09T12:30:00Z",
      board: [],
      prevBoard: null,
      carry: null,
      sources: {} as never,
    };
    const out = buildFacts({ ...base, defend: { hook, since_seq: 0 } });
    expect(out.facts.defend?.acts.map((a) => a.act12)).toEqual([w.act12]);
    // A since beyond the tip is a window the ledger never had.
    expect(buildFacts({ ...base, defend: { hook, since_seq: entries.length + 5 } }).facts.defend).toBeNull();
  });
});
