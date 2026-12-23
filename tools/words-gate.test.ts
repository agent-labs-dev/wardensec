import { describe, expect, it } from "vitest";
import {
  attackViolations,
  claimViolations,
  plainViolations,
  remnantViolations,
  witnessViolations,
} from "../src/console/words/plain.js";
import { LANE_RULE_IDS, LANE_RULE_WHAT } from "../src/lane/rules/index.js";
import { catalogClaimFields, loadCatalog, sentenceProblems } from "../src/rules/catalog.js";
import { RULES } from "../src/rules/index.js";

// the words gate over what a rule checks. Every sentence the Rules page shows for a vendor rule, one of its checks or a
// lane rule is one plain sentence a person reads on a screen: the screen words of src/console/words/plain.ts (no design
// word, no remnant, no claim this release cannot prove, no unlicensed attack word, no Witness), and no identifier or
// code. The customer's own sentence goes through the same gate.

// What a sentence is never made of, beyond the screen words: identifiers, code, the design's own names for things.
const NOT_WORDS: readonly { readonly word: string; readonly pattern: RegExp }[] = [
  { word: "a rule id", pattern: /\b(?:V|LR|C)-\d/ },
  { word: "a check id", pattern: /\b[A-Za-z]+_[A-Za-z_]+\b/ },
  { word: "an ARN", pattern: /\barn:/i },
  { word: "an account number", pattern: /\b\d{12}\b/ },
  { word: "ember", pattern: /\bembers?\b/i },
  { word: "a design reference", pattern: /§|\bIN-\d|\bOB-\d|\bDR-\d/ },
  { word: "markup", pattern: /[<>`*|]/ },
];

function gate(text: string): string[] {
  return [
    ...sentenceProblems(text),
    ...plainViolations(text, { keepers: 1 }).map((v) => `${v.kind}: ${v.word}`),
    ...remnantViolations(text).map((v) => `remnant: ${v.word}`),
    ...claimViolations(text).map((v) => `claim: ${v.word}`),
    ...witnessViolations(text).map((v) => `witness: ${v.word}`),
    ...attackViolations(text).map((v) => `attack word: ${v.word}`),
    ...NOT_WORDS.filter((n) => n.pattern.test(text)).map((n) => `not a word: ${n.word}`),
  ];
}

const catalog = loadCatalog();

describe("the words gate over what each rule checks", () => {
  it("passes every published vendor rule sentence", () => {
    const failures = catalog.rules.flatMap((rule) =>
      Object.entries(catalogClaimFields(rule)).flatMap(([field, text]) =>
        gate(text).map((problem) => `${field}: ${problem}`),
      ),
    );
    expect(failures).toEqual([]);
  });

  it("passes every lane rule's sentence, one per lane rule", () => {
    expect(Object.keys(LANE_RULE_WHAT)).toEqual([...LANE_RULE_IDS]);
    const failures = LANE_RULE_IDS.flatMap((id) => gate(LANE_RULE_WHAT[id]).map((p) => `${id}: ${p}`));
    expect(failures).toEqual([]);
  });

  it("covers every rule and check the registry runs", () => {
    const missing: string[] = [];
    for (const rule of RULES) {
      const entry = catalog.rules.find((r) => r.id === rule.id);
      if (entry === undefined) missing.push(rule.id);
      for (const c of rule.checks ?? []) if (entry?.checks[c.id] === undefined) missing.push(`${rule.id} ${c.id}`);
    }
    expect(missing).toEqual([]);
  });

  it("refuses what it is meant to refuse", () => {
    for (const bad of [
      "Checks the estate for a thing.",
      "Checks the posture of a thing.",
      "Finds a thing in the ConfigMap.",
      "Catches an attack on a thing.",
      "Finds USER_CHAIN in a thing.",
      "Finds V-003 in a thing.",
      "Raises an alarm when an ember is used.",
      "Finds a thing in account 123456789012.",
      "Says when the Witness mails you.",
    ]) {
      expect(gate(bad), bad).not.toEqual([]);
    }
    expect(gate("Finds a principal using a client it has not used before.")).toEqual([]);
  });
});
