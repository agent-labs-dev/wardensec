import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { RuntimePorts } from "../../agent/runtime.js";
import { AGENT_DENIED_CODES, AgentCallError, type ConverseInput } from "../../awslite/svc/bedrock-runtime.js";
import { AgentLine } from "../../console/model/cases.js";
import { ROUTE_PROOF_WORDS, routeProofSentence } from "../../console/words/agents.js";
import { plainViolations } from "../../console/words/plain.js";
import { RouteProofMark } from "../../model/agent-memory.js";
import type { RunId } from "../../model/primitives.js";
import { agentLineOf } from "../live-snapshot.js";
import type { AgentGrant } from "./ports.js";
import {
  type PriorProof,
  proveRoute,
  ROUTE_PROOF_DEADLINE_MS,
  routedValueSha256,
  routeProofProbe,
  routeProofSelfCodes,
  routeProofTarget,
} from "./route-proof.js";

// The live route proof: before the first model call with a given AgentRoutedModelArns value, one direct Converse on a
// foundation model the hub's grant lets the agents reach only through a chosen profile, from the agents' own session.
// A refusal is the route holding; an answer is a grant wider than the signed choice. The outcome is carried across
// runs keyed on the value's sha256, so an unchanged choice never repeats the call except after a throttle.

const HUB = "us-east-1";
const RUN_1 = "01JAAAAAAAAAAAAAAAAAAAAAAA" as RunId;
const RUN_2 = "01JBBBBBBBBBBBBBBBBBBBBBBB" as RunId;
const fm = (region: string, id: string): string => `arn:aws:bedrock:${region}::foundation-model/${id}`;
const OPUS = "anthropic.claude-opus-4-5-20251101-v1:0";
const HAIKU = "anthropic.claude-haiku-4-5-20251001-v1:0";
const PROFILE = "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.anthropic.claude-opus-4-5-20251101-v1:0";

// One role through the US profile of Opus: the profile is callable directly, its three destinations only through it.
const PROFILE_ONLY: AgentGrant = {
  models: [PROFILE],
  routed: [fm("us-east-1", OPUS), fm("us-east-2", OPUS), fm("us-west-2", OPUS)].sort(),
};

const ANSWER = {
  turn: null,
  turnStatus: "missing" as const,
  turnId: null,
  stopReason: "max_tokens" as const,
  usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2, cacheReadInputTokens: 0, cacheWriteInputTokens: 0 },
  latencyMs: 5,
  attempts: 1,
  requestId: null,
};

type Fake = RuntimePorts["converse"] & { calls: ConverseInput[] };
function fake(answer: () => Promise<Awaited<ReturnType<RuntimePorts["converse"]>>>): Fake {
  const calls: ConverseInput[] = [];
  const f = ((input: ConverseInput) => {
    calls.push(input);
    return answer();
  }) as Fake;
  f.calls = calls;
  return f;
}
const answered = (): Fake => fake(() => Promise.resolve(ANSWER));
const refused = (code: string, awsCode: string | null, status: number | null): Fake =>
  fake(() => Promise.reject(new AgentCallError(code as never, awsCode, status, 1)));

function prove(grant: AgentGrant, converse: Fake, prior: PriorProof = null, runId: RunId = RUN_1) {
  return proveRoute({ grant, hubRegion: HUB, runId, prior, converse });
}

describe("the probe", () => {
  it("is one direct Converse on a foundation-model ARN: no profile, maxTokens 1, a fixed one-character prompt", () => {
    const p = routeProofProbe(fm(HUB, OPUS));
    expect(p.modelId).toBe(fm(HUB, OPUS));
    expect(p.modelId).not.toMatch(/inference-profile/);
    expect(p.maxTokens).toBe(1);
    expect(p.messages).toEqual([{ role: "user", content: [{ kind: "text", text: "." }] }]);
    expect(p.system).toEqual([{ kind: "text", text: "." }]);
    // The same probe for every estate: nothing in it comes from the run.
    expect(routeProofProbe(fm(HUB, OPUS))).toEqual(p);
  });

  it("keys the outcome on the sha256 of the sorted value, whatever order the grant lists it in", () => {
    const sorted = [...PROFILE_ONLY.routed].sort();
    const want = createHash("sha256").update(sorted.join(",")).digest("hex");
    expect(routedValueSha256(PROFILE_ONLY.routed)).toBe(want);
    expect(routedValueSha256([...PROFILE_ONLY.routed].reverse())).toBe(want);
    expect(routedValueSha256([fm("us-east-2", OPUS)])).not.toBe(want);
  });
});

describe("which ARN the proof calls", () => {
  it("picks the routed foundation model in the hub's own Region", () => {
    expect(routeProofTarget(PROFILE_ONLY, HUB)).toEqual({ arn: fm(HUB, OPUS) });
  });

  it("in the mixed choice picks a routed-only ARN, never one the grant also lets the agents call directly", () => {
    // One role on demand (Haiku in the hub), one through the profile of Opus. The grant as read lists the hub's Haiku
    // in both lists (the derivation keeps them apart; the proof checks rather than trusts it).
    const mixed: AgentGrant = {
      models: [PROFILE, fm(HUB, HAIKU)].sort(),
      routed: [fm(HUB, HAIKU), fm(HUB, OPUS), fm("us-east-2", OPUS)].sort(),
    };
    expect(routeProofTarget(mixed, HUB)).toEqual({ arn: fm(HUB, OPUS) });
  });

  it("names no ARN when no routed foundation model is in the hub's Region, or its only one is called directly", () => {
    const away: AgentGrant = { models: [PROFILE], routed: [fm("us-east-2", OPUS), fm("us-west-2", OPUS)] };
    expect(routeProofTarget(away, HUB)).toEqual({ reason: "NO_HUB_REGION_ROUTE" });
    expect(routeProofTarget({ models: [PROFILE], routed: [] }, HUB)).toEqual({ reason: "NO_HUB_REGION_ROUTE" });
    const shared: AgentGrant = { models: [PROFILE, fm(HUB, OPUS)], routed: [fm(HUB, OPUS), fm("us-east-2", OPUS)] };
    expect(routeProofTarget(shared, HUB)).toEqual({ reason: "HUB_ROUTE_ON_DEMAND" });
  });

  it("never calls an inference profile ARN that a routed list should not hold", () => {
    const odd: AgentGrant = { models: [PROFILE], routed: [PROFILE.replace("111122223333", "")] };
    expect(routeProofTarget(odd, HUB)).toEqual({ reason: "NO_HUB_REGION_ROUTE" });
  });
});

describe("the outcome of the call", () => {
  it("AccessDenied: recorded as held with its AGENT_DENIED_* code, and the agent pass goes on", async () => {
    for (const code of AGENT_DENIED_CODES) {
      const c = refused(code, "AccessDeniedException", 403);
      const r = await prove(PROFILE_ONLY, c);
      expect(c.calls.map((i) => i.modelId)).toEqual([fm(HUB, OPUS)]);
      expect(r.mark).toEqual({
        routed_sha256: routedValueSha256(PROFILE_ONLY.routed),
        outcome: "held",
        code,
        arn: fm(HUB, OPUS),
        run_id: RUN_1,
      });
      expect(RouteProofMark.parse(r.mark)).toEqual(r.mark);
      expect(r.fresh).toBe(true);
      expect(r.converse).toBe(c);
      expect(routeProofSelfCodes(r.mark)).toEqual([]);
    }
  });

  it("a model answer on a value an earlier run read too: AGENT_ROUTE_OPEN with the ARN, and no further model call this run", async () => {
    const first = await prove(PROFILE_ONLY, answered());
    const c = answered();
    const r = await prove(PROFILE_ONLY, c, first.mark, RUN_2);
    expect(r.mark).toMatchObject({ outcome: "open", code: "AGENT_ROUTE_OPEN", arn: fm(HUB, OPUS) });
    expect(r.converse).toBeNull();
    expect(c.calls).toHaveLength(1);
    expect(routeProofSelfCodes(r.mark)).toEqual(["AGENT_ROUTE_OPEN"]);
  });

  // IAM is eventually consistent: a run right after the grant document changed can read the new document while an
  // old, wider statement still decides the call. So an answer on the first proof of a value no earlier run read is
  // not read as open; the run stays rules-only, raises nothing, and proves the same value again next run.
  it("a model answer on a value no earlier run read: not read this run, rules-only, no code, proven again next run", async () => {
    const before: RouteProofMark = {
      routed_sha256: routedValueSha256([]),
      outcome: "not_provable",
      code: "NO_HUB_REGION_ROUTE",
      arn: null,
      run_id: RUN_1,
    };
    for (const prior of [null, before] as const) {
      const c = answered();
      const r = await prove(PROFILE_ONLY, c, prior, RUN_2);
      expect(c.calls).toHaveLength(1);
      expect(r.mark).toEqual({
        routed_sha256: routedValueSha256(PROFILE_ONLY.routed),
        outcome: "not_read",
        code: "GRANT_UNSETTLED",
        arn: fm(HUB, OPUS),
        run_id: RUN_2,
      });
      expect(RouteProofMark.parse(r.mark)).toEqual(r.mark);
      expect(r.fresh).toBe(true);
      expect(r.converse).toBeNull();
      expect(routeProofSelfCodes(r.mark)).toEqual([]);
      // next run, the same value: proven again; a refusal now holds and the agents run.
      const next = refused("AGENT_DENIED_IDENTITY", "AccessDeniedException", 403);
      const held = await prove(PROFILE_ONLY, next, r.mark, RUN_1);
      expect(next.calls).toHaveLength(1);
      expect(held.mark).toMatchObject({ outcome: "held", code: "AGENT_DENIED_IDENTITY" });
      expect(held.converse).toBe(next);
    }
  });

  it("a model answer when the carried record could not be read is open: nothing says the value is new", async () => {
    const r = await prove(PROFILE_ONLY, answered(), "unread");
    expect(r.mark).toMatchObject({ outcome: "open", code: "AGENT_ROUTE_OPEN" });
    expect(r.converse).toBeNull();
  });

  it("a throttle, a service unavailable answer or a timeout: not read this run, and tried again next run", async () => {
    const throttles: [Fake, string][] = [
      [refused("AGENT_THROTTLED", "ThrottlingException", 429), "ThrottlingException"],
      [refused("AGENT_PROVIDER_ERROR", "ServiceUnavailableException", 503), "ServiceUnavailableException"],
      [refused("AGENT_PROVIDER_ERROR", "ModelTimeoutException", 408), "ModelTimeoutException"],
      // the client's own deadline, or a connection that gave no answer: AWS never answered.
      [refused("AGENT_PROVIDER_ERROR", null, null), "NoAnswer"],
    ];
    for (const [c, code] of throttles) {
      const first = await prove(PROFILE_ONLY, c);
      expect(first.mark).toMatchObject({ outcome: "not_read", code });
      expect(first.converse).toBe(c);
      const again = answered();
      const next = await prove(PROFILE_ONLY, again, first.mark, RUN_2);
      expect(again.calls).toHaveLength(1);
      expect(next.mark).toMatchObject({ outcome: "open", run_id: RUN_2 });
    }
  });

  it("a call that does not finish within the proof's deadline is not read, and tried again next run", async () => {
    const slow = fake(() => new Promise(() => undefined));
    const r = await proveRoute({
      grant: PROFILE_ONLY,
      hubRegion: HUB,
      runId: RUN_1,
      prior: null,
      converse: slow,
      deadlineMs: 5,
    });
    expect(r.mark).toMatchObject({ outcome: "not_read", code: "NoAnswer" });
    expect(r.converse).toBe(slow);
    expect(ROUTE_PROOF_DEADLINE_MS).toBeGreaterThan(0);
  });

  it("ValidationException: not provable here with its code, and NOT retried on an unchanged choice", async () => {
    const c = refused("AGENT_MODEL_UNAVAILABLE", "ValidationException", 400);
    const first = await prove(PROFILE_ONLY, c);
    expect(first.mark).toMatchObject({ outcome: "not_provable", code: "ValidationException", arn: fm(HUB, OPUS) });
    expect(first.converse).toBe(c);
    // next run, unchanged choice: no Converse at all, the record carried as it was.
    const none = answered();
    const next = await prove(PROFILE_ONLY, none, first.mark, RUN_2);
    expect(none.calls).toHaveLength(0);
    expect(next.mark).toEqual(first.mark);
    expect(next.fresh).toBe(false);
    expect(next.converse).toBe(none);
    // a changed choice proves again.
    const changed: AgentGrant = { models: [PROFILE], routed: [fm(HUB, OPUS), fm("us-west-2", OPUS)] };
    const again = refused("AGENT_DENIED_IDENTITY", "AccessDeniedException", 403);
    const third = await prove(changed, again, next.mark, RUN_2);
    expect(again.calls).toHaveLength(1);
    expect(third.mark).toMatchObject({ outcome: "held", routed_sha256: routedValueSha256(changed.routed) });
  });

  it("any other code is not provable here, once, with the documented code or OtherError", async () => {
    for (const [aws, want] of [
      ["ResourceNotFoundException", "ResourceNotFoundException"],
      ["ModelNotReadyException", "ModelNotReadyException"],
      ["InternalServerException", "InternalServerException"],
      ["ModelErrorException", "ModelErrorException"],
      ["ServiceQuotaExceededException", "OtherError"],
      ["SomethingNewException", "OtherError"],
    ] as const) {
      const r = await prove(PROFILE_ONLY, refused("AGENT_PROVIDER_ERROR", aws, 400));
      expect(r.mark, aws).toMatchObject({ outcome: "not_provable", code: want });
      const none = answered();
      await prove(PROFILE_ONLY, none, r.mark, RUN_2);
      expect(none.calls, aws).toHaveLength(0);
    }
    const local = fake(() => Promise.reject(new TypeError("x")));
    expect((await prove(PROFILE_ONLY, local)).mark).toMatchObject({ outcome: "not_provable", code: "OtherError" });
  });

  it("no hub-Region routed-only model: recorded once as not provable here, with no call at all", async () => {
    for (const [grant, reason] of [
      [{ models: [PROFILE], routed: [fm("us-east-2", OPUS), fm("us-west-2", OPUS)] }, "NO_HUB_REGION_ROUTE"],
      [{ models: [PROFILE, fm(HUB, OPUS)], routed: [fm(HUB, OPUS), fm("us-east-2", OPUS)] }, "HUB_ROUTE_ON_DEMAND"],
    ] as const) {
      const c = answered();
      const r = await prove(grant, c);
      expect(c.calls).toHaveLength(0);
      expect(r.mark).toMatchObject({ outcome: "not_provable", code: reason, arn: null });
      expect(r.fresh).toBe(true);
      expect(r.converse).toBe(c);
      const next = await prove(grant, c, r.mark, RUN_2);
      expect(next.fresh).toBe(false);
      expect(c.calls).toHaveLength(0);
    }
  });

  it("an unchanged value never repeats the call; a changed one does", async () => {
    const c = refused("AGENT_DENIED_IDENTITY", "AccessDeniedException", 403);
    const first = await prove(PROFILE_ONLY, c);
    let prior: PriorProof = first.mark;
    for (const run of [RUN_2, RUN_2, RUN_2]) {
      const r = await prove(PROFILE_ONLY, c, prior, run);
      expect(r.mark).toEqual(first.mark);
      prior = r.mark;
    }
    expect(c.calls).toHaveLength(1);
    await prove({ models: [PROFILE], routed: [fm(HUB, OPUS)] }, c, prior, RUN_2);
    expect(c.calls).toHaveLength(2);
  });

  it("an open grant on an unchanged value is proven again each run: an answer keeps it open, a refusal clears it", async () => {
    const unsettled = await prove(PROFILE_ONLY, answered());
    const open = await prove(PROFILE_ONLY, answered(), unsettled.mark, RUN_2);
    expect(open.mark).toMatchObject({ outcome: "open" });
    const still = answered();
    const again = await prove(PROFILE_ONLY, still, open.mark, RUN_1);
    expect(still.calls).toHaveLength(1);
    expect(again.mark).toMatchObject({ outcome: "open", run_id: RUN_1 });
    expect(again.fresh).toBe(true);
    expect(again.converse).toBeNull();
    expect(routeProofSelfCodes(again.mark)).toEqual(["AGENT_ROUTE_OPEN"]);
    const fixed = refused("AGENT_DENIED_IDENTITY", "AccessDeniedException", 403);
    const cleared = await prove(PROFILE_ONLY, fixed, again.mark, RUN_2);
    expect(fixed.calls).toHaveLength(1);
    expect(cleared.mark).toMatchObject({ outcome: "held", run_id: RUN_2 });
    expect(cleared.converse).toBe(fixed);
    expect(routeProofSelfCodes(cleared.mark)).toEqual([]);
  });

  it("proves when the carried record could not be read", async () => {
    const c = refused("AGENT_DENIED_IDENTITY", "AccessDeniedException", 403);
    await prove(PROFILE_ONLY, c, "unread");
    expect(c.calls).toHaveLength(1);
  });
});

describe("the words", () => {
  const ARN = fm(HUB, OPUS);
  const marks = [
    { outcome: "held", code: "AGENT_DENIED_IDENTITY", arn: ARN },
    { outcome: "open", code: "AGENT_ROUTE_OPEN", arn: ARN },
    { outcome: "not_read", code: "ThrottlingException", arn: ARN },
    { outcome: "not_read", code: "NoAnswer", arn: ARN },
    { outcome: "not_read", code: "GRANT_UNSETTLED", arn: ARN },
    { outcome: "not_provable", code: "ValidationException", arn: ARN },
    { outcome: "not_provable", code: "NO_HUB_REGION_ROUTE", arn: null },
    { outcome: "not_provable", code: "HUB_ROUTE_ON_DEMAND", arn: null },
  ] as const;

  it("say each outcome plainly, within the agents line, and differ", () => {
    const said = marks.map((m) => routeProofSentence({ ...m, routed_sha256: "a".repeat(64), run_id: RUN_1 }, true));
    for (const s of said) {
      expect(plainViolations(s, { keepers: 1 }), s).toEqual([]);
      expect(s.length, s).toBeLessThanOrEqual(ROUTE_PROOF_WORDS.max);
    }
    expect(new Set(said).size).toBe(said.length);
  });

  it("an open grant names the ARN and one next step; the proving run says it was rules-only", () => {
    const mark = {
      outcome: "open",
      code: "AGENT_ROUTE_OPEN",
      arn: ARN,
      routed_sha256: "a".repeat(64),
      run_id: RUN_1,
    } as const;
    const now = routeProofSentence(mark, true);
    expect(now).toContain(ARN);
    expect(now).toContain(ROUTE_PROOF_WORDS.next_step);
    expect(now).toContain(ROUTE_PROOF_WORDS.rules_only);
    const later = routeProofSentence(mark, false);
    expect(later).toContain(ARN);
    expect(later).toContain(ROUTE_PROOF_WORDS.next_step);
    expect(later).not.toContain(ROUTE_PROOF_WORDS.rules_only);
  });

  it("an answer right after the grant changed says the change may not be in force yet, rules-only, and tried again", () => {
    const base = { arn: ARN, routed_sha256: "a".repeat(64), run_id: RUN_1 };
    const s = routeProofSentence({ ...base, outcome: "not_read", code: "GRANT_UNSETTLED" }, true);
    expect(s).toContain(ROUTE_PROOF_WORDS.unsettled);
    expect(s).toContain(ROUTE_PROOF_WORDS.rules_only);
    expect(s).toContain(ROUTE_PROOF_WORDS.retried);
    expect(s).not.toContain("Bedrock answered GRANT_UNSETTLED");
  });

  it("a throttle says it is tried again next run; a value not provable says it is not tried until the choice changes", () => {
    const base = { arn: ARN, routed_sha256: "a".repeat(64), run_id: RUN_1 };
    expect(routeProofSentence({ ...base, outcome: "not_read", code: "ThrottlingException" }, true)).toContain(
      ROUTE_PROOF_WORDS.retried,
    );
    expect(routeProofSentence({ ...base, outcome: "not_provable", code: "ValidationException" }, true)).toContain(
      ROUTE_PROOF_WORDS.once,
    );
  });

  it("fits the agents line with the longest ARN a model id allows, by naming the model generically", () => {
    const long = `arn:aws-us-gov:bedrock:us-gov-west-1::foundation-model/${"a".repeat(60)}.${"b".repeat(60)}`;
    const s = routeProofSentence(
      { outcome: "open", code: "AGENT_ROUTE_OPEN", arn: long, routed_sha256: "a".repeat(64), run_id: RUN_1 },
      true,
    );
    expect(s.length).toBeLessThanOrEqual(ROUTE_PROOF_WORDS.max);
    expect(s).toContain(ROUTE_PROOF_WORDS.next_step);
  });
});

describe("the agents line", () => {
  const ARN = fm(HUB, OPUS);
  const mark = (outcome: RouteProofMark["outcome"], code: RouteProofMark["code"], run_id: RunId) =>
    ({ routed_sha256: "a".repeat(64), outcome, code, arn: ARN, run_id }) as RouteProofMark;
  const lineFor = (m: RouteProofMark | undefined, codes: string[] = []) =>
    AgentLine.parse(
      agentLineOf({
        agents: { on: true, models: [], spent_today_usd: 0, day_usd: 5 } as never,
        work: {
          result: {
            run_id: RUN_2,
            spend: { usd: 0 },
            self_codes: codes,
            memory: m === undefined ? null : { route_proof: m },
          },
        } as never,
      }),
    );

  it("says an open grant found this run as rules-only, with the ARN and the next step", () => {
    const line = lineFor(mark("open", "AGENT_ROUTE_OPEN", RUN_2), ["AGENT_ROUTE_OPEN"]);
    expect(line.state).toBe("rules_only");
    expect(line.why).toContain(ARN);
    expect(line.why).toContain(ROUTE_PROOF_WORDS.next_step);
  });

  it("keeps saying an open grant carried from an earlier run while the agents run", () => {
    const line = lineFor(mark("open", "AGENT_ROUTE_OPEN", RUN_1), ["AGENT_ROUTE_OPEN"]);
    expect(line.state).toBe("on");
    expect(line.why).toContain(ROUTE_PROOF_WORDS.next_step);
  });

  it("says an answer right after the grant changed as rules-only this run, with no code and no next step", () => {
    const line = lineFor(mark("not_read", "GRANT_UNSETTLED", RUN_2));
    expect(line.state).toBe("rules_only");
    expect(line.why).toContain(ROUTE_PROOF_WORDS.unsettled);
    expect(line.why).toContain(ROUTE_PROOF_WORDS.retried);
    expect(line.why).not.toContain(ROUTE_PROOF_WORDS.next_step);
  });

  it("says a throttled proof this run, and says nothing of a held route carried from an earlier one", () => {
    expect(lineFor(mark("not_read", "ThrottlingException", RUN_2)).why).toContain(ROUTE_PROOF_WORDS.retried);
    expect(lineFor(mark("held", "AGENT_DENIED_IDENTITY", RUN_1)).why).toBe(
      "The agents ran after this run was recorded.",
    );
  });
});
