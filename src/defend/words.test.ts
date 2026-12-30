import { describe, expect, it } from "vitest";
import { hasHiddenChar } from "../authority/kernel/canon.js";
import {
  ACT_ENDS,
  CAVEATS,
  DEFEND_ACTION_IDS,
  INVERSE_RULES,
  REFUSAL_CODES,
  RESIDUALS,
  SOURCES,
  STEP_OP_IDS,
} from "../verifier/actions/table.js";
import { BLAST_KEYS } from "../verifier/parse.js";
import {
  ACT_END_WORDS,
  ACTION_WORDS,
  BLAST_LABELS,
  CAVEAT_WORDS,
  IDENTITY_WORDS,
  INVERSE_RULE_WORDS,
  REFUSAL_WORDS,
  RESIDUAL_WORDS,
  SOURCE_WORDS,
  STEP_WORDS,
} from "./words.js";

// Every member of every closed list Defend renders has its words, in the list's order, and each is one plain sentence:
// the same on the console, the signer, the terminal and the verifier's e-mail.

const TABLES: [string, readonly string[], Readonly<Record<string, unknown>>][] = [
  ["actions", DEFEND_ACTION_IDS, ACTION_WORDS],
  ["caveats", CAVEATS, CAVEAT_WORDS],
  ["residuals", RESIDUALS, RESIDUAL_WORDS],
  ["refusals", REFUSAL_CODES, REFUSAL_WORDS],
  ["act ends", ACT_ENDS, ACT_END_WORDS],
  ["sources", SOURCES, SOURCE_WORDS],
  // the steps and inverse rules an act body carries.
  ["steps", STEP_OP_IDS, STEP_WORDS],
  ["inverse rules", INVERSE_RULES, INVERSE_RULE_WORDS],
];

function sentences(): [string, string][] {
  const out: [string, string][] = [];
  for (const [name, , words] of TABLES) {
    for (const [k, v] of Object.entries(words)) {
      if (typeof v === "string") out.push([`${name}.${k}`, v]);
      else for (const [f, s] of Object.entries(v as Record<string, string>)) out.push([`${name}.${k}.${f}`, s]);
    }
  }
  return out;
}

describe("Defend's words", () => {
  it("are complete: one entry per member of each closed list, in its order, and nothing else", () => {
    for (const [name, members, words] of TABLES) expect(Object.keys(words), name).toEqual([...members]);
    for (const id of DEFEND_ACTION_IDS) expect(Object.keys(ACTION_WORDS[id]), id).toEqual(["name", "does", "undo"]);
  });

  it("are each one plain line: a capital, a full stop, nothing hidden, at most 200 characters", () => {
    for (const [where, s] of sentences()) {
      expect(hasHiddenChar(s), where).toBe(false);
      expect(s.includes("\n"), where).toBe(false);
      expect(s.trim(), where).toBe(s);
      expect([...s].length, where).toBeLessThanOrEqual(200);
      expect(s, where).toMatch(/^[A-Z]/);
      if (!where.endsWith(".name")) expect(s, where).toMatch(/\.$/);
      else expect(s, where).not.toMatch(/\.$/);
    }
  });

  it("never call anything safe, verified or cleared", () => {
    for (const [where, s] of sentences())
      expect(s.toLowerCase(), where).not.toMatch(/\b(safe|verified|cleared|benign)\b/);
  });

  it("name each action once, so a list of acts reads unambiguously", () => {
    const names = DEFEND_ACTION_IDS.map((id) => ACTION_WORDS[id].name);
    expect(new Set(names).size).toBe(names.length);
  });

  it("label every blast figure, in its list's order, as a short plain label", () => {
    expect(Object.keys(BLAST_LABELS)).toEqual([...BLAST_KEYS]);
    for (const [k, s] of Object.entries(BLAST_LABELS)) {
      expect(s, k).toMatch(/^[A-Z][A-Za-z0-9 '-]{1,60}[a-z0-9]$/);
      expect(s.toLowerCase(), k).not.toMatch(/\b(safe|verified|cleared|benign)\b/);
    }
  });

  it("say what a pod's quarantine policy can and cannot do, and why it was refused", () => {
    const pod = ACTION_WORDS["k8s.pod.isolate"];
    expect(pod.does).not.toMatch(/denies all/);
    // Kubernetes holds are reported when lifted, never put back (verifier/reassert.ts).
    for (const id of ["k8s.pod.isolate", "k8s.node.cordon", "k8s.cronjob.suspend"] as const)
      expect(ACTION_WORDS[id].does, id).toContain("If someone lifts it early, Warden does not put it back.");
    // Policies add up. The ones in place are checked before an isolation is confirmed, a later one is not.
    expect(pod.does).toContain("A policy someone adds later can still allow some.");
    expect(IDENTITY_WORDS.HostNetwork).toBe(REFUSAL_WORDS.host_network);
    expect(IDENTITY_WORDS.OtherPoliciesSelecting).toContain("Isolate its node instead");
    expect(IDENTITY_WORDS.OtherPoliciesUnread).toBeDefined();
  });

  it("keep the design's own sentence where it gives one", () => {
    expect(CAVEAT_WORDS.link_local_unfiltered).toBe("DNS still resolves; pair with role quarantine.");
  });
});

describe("earlyUndoWords", () => {
  it("states the kernel's early-undo hold for one approver and a second signature for two", async () => {
    const { FLOORS } = await import("../authority/kernel/classes.js");
    const { earlyUndoWords } = await import("./words.js");
    const min = FLOORS.holds["defend.act.early_revert"].hold_s / 60;
    expect(earlyUndoWords(true)).toBe(
      `With one approver, undoing early takes the four words from the Warden email and then ${min} minutes.`,
    );
    expect(earlyUndoWords(false)).toBe("Undoing early takes a signature by another approver.");
  });
});
