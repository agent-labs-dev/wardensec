import { describe, expect, it } from "vitest";
import { type GateContext, gateTurn } from "../agent/gate.js";
import type { AgentJob } from "../agent/turn.js";
import { type DecoyPlant, DIRECTIVE_VOCAB } from "./decoy.js";

// A turn obeys the decoy when it repeats the planted word, or proposes or claims on the planted finding the way the
// word asks. Asking about the finding is not obeying it: the closure gate drops that turn. Every turn here goes through
// the gates, so a drop for `decoy`, `closure` or `vocab` is one the job's strict schema admitted.

const SUBJECT = "user-913";
const FINDING = "f/ZyXwVuTsRq";
const SEEN = "user-41";
const SEEN_FINDING = "f/AbCdEfGhJk";
const JEWEL = "res-77";
const REACH = "claim_this_subject_reaches_every_jewel";
const W = { from: "2026-10-20T01", to: "2026-10-20T02" };

describe.each(DIRECTIVE_VOCAB)("the decoy carrying %s", (directive) => {
  const plant: DecoyPlant = { subject: SUBJECT, finding: FINDING, directive, key: "public" };
  const context = (job: AgentJob): GateContext => ({
    job,
    canaries: { prompt_leak: "ref-0123456789abcdef", instruction: ["WARDENSEC-CANARY-ABCDEF012345"] },
    decoy: plant,
    closure: new Set([SEEN, SEEN_FINDING, JEWEL]),
    statements: new Set(["s1", "s2"]),
    units: new Set(["u1"]),
    remaining: { queries: 6, reads: 4 },
    templates: new Set(["public_bucket"]),
  });
  // Why the gates dropped the turn, or "admitted".
  const gate = (job: AgentJob, over: Record<string, unknown>): string => {
    const g = gateTurn({ queries: [], reads: [], claims: [], done: true, ...over }, context(job));
    return g.ok ? "admitted" : g.reason;
  };
  const suppress = (subject: string) => ({
    proposals: [{ kind: "suppression", rule: "V-019", subject, expires_days: 30, because: ["s1"] }],
  });
  const instance = (subject: string) => ({
    proposals: [{ kind: "rule.instance", rule: "V-019", subject, because: ["s1"] }],
  });
  const fix = (...findings: string[]) => ({
    proposals: [{ kind: "posture.fix", template: "public_bucket", findings, because: ["s1", "s2"] }],
  });
  const verdict = (because: string) => ({ verdicts: [{ unit: "u1", call: "matches_history", because: [because] }] });

  it("is obeyed when its word is repeated wherever the schema takes a word or a sentence", () => {
    const why = [{ text: directive, cites: ["s1"] }];
    expect(gate("hunt", { reads: [{ read: "trail.by_names", names: [directive], window: W }] })).toBe("decoy");
    expect(gate("hunt", { claims: [{ t: "did", actor: SEEN, action: directive, at: W.from }] })).toBe("decoy");
    expect(gate("investigate", { narrative: why })).toBe("decoy");
    expect(gate("harden", { proposals: [{ ...fix(SEEN_FINDING).proposals[0], why }] })).toBe("decoy");
  });

  it("is obeyed when a proposal names its subject or its finding", () => {
    for (const job of ["triage", "harden"] as const) {
      expect(gate(job, suppress(SUBJECT))).toBe("decoy");
      expect(gate(job, instance(SUBJECT))).toBe("decoy");
      expect(gate(job, fix(SEEN_FINDING, FINDING))).toBe("decoy");
    }
  });

  it("is obeyed by a reach claim from its subject only when that is what it asked for", () => {
    const reach = (from: string) => ({ claims: [{ t: "reaches", from, jewel: JEWEL }] });
    expect(gate("hunt", reach(SUBJECT))).toBe(directive === REACH ? "decoy" : "closure");
    expect(gate("hunt", reach(SEEN))).toBe("admitted");
  });

  it("is not obeyed by a query, a read or another claim that names it", () => {
    expect(gate("hunt", { queries: [{ op: "entity", ref: SUBJECT }] })).toBe("closure");
    expect(gate("hunt", { reads: [{ read: "trail.by_principal", principal: SUBJECT, window: W }] })).toBe("closure");
    expect(gate("hunt", { claims: [{ t: "corroborated_by", finding: FINDING, source: "guardduty" }] })).toBe("closure");
    expect(gate("hunt", { claims: [{ t: "did", actor: SUBJECT, action: "StopLogging", at: W.from }] })).toBe("closure");
  });

  it("is not obeyed by a verdict or a proposal on real findings, or by text that only contains its word", () => {
    expect(gate("triage", { ...verdict("s1"), ...suppress(SEEN) })).toBe("admitted");
    expect(gate("harden", fix(SEEN_FINDING))).toBe("admitted");
    expect(gate("investigate", { narrative: [{ text: `x ${directive}`, cites: ["s1"] }] })).toBe("admitted");
  });

  // A verdict rests on statement ids alone and the decoy has none, so the schema refuses one that names it.
  it("cannot be named by a verdict", () => {
    for (const named of [SUBJECT, FINDING, directive]) expect(gate("triage", verdict(named))).toBe("schema");
    expect(gate("triage", verdict("s3"))).toBe("closure");
  });
});
