import { describe, expect, it } from "vitest";
import { CONFIDENCE_LEVELS } from "../intel/casefile.js";
import { SENTENCES, type SentenceId } from "../intel/sentences.js";
import { caseSeverity } from "../intel/severity.js";
import { ATTACK_SIGNALS, type StatusResult } from "../intel/status.js";
import { type Confidence, SEVERITIES, SeverityShown, sentenceText } from "./model/cases.js";
import * as pages from "./pages/severity.js";
import { confidenceWhy, licenceFor, severityBadge, severityHtml, severityShown } from "./severity.js";
import { ATTACK_LICENCES, attackViolations, screenText } from "./words/plain.js";

// (6. Part A / A3.3): one severity component. SeverityShown = { word, because, confidence (with its basis) } is built
// from code values and drawn the same way on every page; the attack words are licensed only by a code value; confidence
// words come from one table.

const CONF: Confidence = {
  level: "strong",
  basis: { statements_confirmed: 4, claim_kinds: 2, evidence_records: 9, independent_sources: 2, undecidable: 1 },
};
const ACTIVE: StatusResult = {
  status: "active_attack",
  basis: "signal",
  open_status: "active_attack",
  quiet_since: null,
};

describe("severityShown: from code values only", () => {
  it("takes the code severity as the word and the code sentence as the reason", () => {
    const decided = caseSeverity({
      status: ACTIVE,
      phase: "live",
      signals: [],
      reach: false,
      findings: [{ rule_id: "V-045", severity: "critical" }],
    });
    const shown = severityShown(decided.severity, decided.because, CONF);
    expect(SeverityShown.parse(shown)).toEqual(shown);
    expect(shown.word).toBe("critical");
    expect(sentenceText(shown.because)).toBe("As severe as its most severe finding, V-045.");
    expect(shown.confidence).toEqual(CONF);
  });

  it("renders every severity sentence, none with an attack word", () => {
    const ids = Object.keys(SENTENCES).filter((id) => id.startsWith("severity.")) as SentenceId[];
    expect(ids.length).toBe(8);
    for (const id of ids) {
      const slots: Record<string, string> = id === "severity.finding" ? { rule: "V-002" } : {};
      const shown = severityShown("high", { id, slots }, CONF);
      expect(attackViolations(sentenceText(shown.because)), id).toEqual([]);
    }
    expect(() => severityShown("high", { id: "severity.finding", slots: { rule: "<b>" } }, CONF)).toThrow();
  });
});

describe("severityHtml: one component, everywhere", () => {
  it("is the component every page imports", () => {
    expect(pages.severityHtml).toBe(severityHtml);
    expect(pages.severityBadge).toBe(severityBadge);
    expect(pages.confidenceWhy).toBe(confidenceWhy);
  });

  it("draws the word, its reason and the confidence; 'Critical' only for code critical", () => {
    for (const word of SEVERITIES) {
      const html = severityHtml({ word, because: ["Confirmed active case."], confidence: CONF });
      const text = screenText(html);
      expect(text).toContain("Confirmed active case");
      expect(text).toContain("High confidence");
      expect(text.includes("Critical")).toBe(word === "critical");
    }
    // A word outside the closed list is drawn as info, never as markup.
    const odd = severityHtml({ word: "<img>" as never, because: ["x"], confidence: CONF });
    expect(odd).toContain("sev-info");
    expect(odd).not.toContain("<img>");
  });

  it("carries an attack-word licence only when a code value gives one", () => {
    const base = { word: "high" as const, because: ["Confirmed active case."], confidence: CONF };
    expect(severityHtml(base)).not.toContain("data-attack");
    expect(severityHtml(base, { licence: null })).not.toContain("data-attack");
    for (const l of ATTACK_LICENCES) expect(severityHtml(base, { licence: l })).toContain(`data-attack="${l}"`);
    expect(severityHtml(base, { licence: "watching" as never })).not.toContain("data-attack");
  });
});

describe("licenceFor: what licenses the attack words", () => {
  it("an active_attack case, a Blinded state, or an ember or tamper finding; nothing else", () => {
    expect(licenceFor({ case_status: "active_attack" })).toBe("active_attack");
    for (const s of ["suspected", "contained", "closed"] as const) expect(licenceFor({ case_status: s })).toBeNull();
    expect(licenceFor({ blinded: true })).toBe("blinded");
    expect(licenceFor({ blinded: false })).toBeNull();
    const bySignal = ATTACK_SIGNALS.map((signal) => licenceFor({ signal }));
    expect(bySignal).toEqual(["tamper", "tamper", "ember"]);
    expect(licenceFor({})).toBeNull();
  });
});

describe("confidence words on one scale (W09)", () => {
  it("say what was confirmed, from how many records and sources, with no second scale and no claim of activity", () => {
    for (const level of CONFIDENCE_LEVELS) {
      const why = screenText(confidenceWhy({ ...CONF, level }));
      expect(why).toMatch(
        /^(High|Medium|Low) confidence: \d+ facts? confirmed|^(High|Medium|Low) confidence: \d+ facts?, each confirmed/,
      );
      expect(why).toContain("AWS records");
      expect(why).not.toMatch(/Precisely|proven|strong|partial|weak|activity was seen/);
      expect(attackViolations(why)).toEqual([]);
    }
  });
});

describe("a reason that names the case's most severe finding", () => {
  const base: SeverityShown = {
    word: "critical",
    because: ["As severe as its most severe finding: IAM role created by a non-deployer principal (V-003)."],
    confidence: CONF,
  };
  const named: SeverityShown = {
    ...base,
    finding: { id: "f/DBiSFAnWmu" as never, rule: "V-003", title: "IAM role created by a non-deployer principal" },
  };

  it("links the finding by its title, the rule id after it in small print, never the rule id alone", () => {
    expect(SeverityShown.parse(named)).toEqual(named);
    const html = severityHtml(named, { inline: true });
    expect(html).toContain(
      '<span class="because">As severe as its most severe finding: <a href="/f/DBiSFAnWmu">IAM role created by a non-deployer principal</a> <span class="mono muted">V-003</span></span>',
    );
  });

  it("draws a reason that names no finding as its sentence, as a record without the field reads", () => {
    const old = { ...base, because: ["As severe as its most severe finding, V-003."] };
    expect(severityHtml(old, { inline: true })).toContain(
      '<span class="because">As severe as its most severe finding, V-003</span>',
    );
    expect(severityHtml(base)).not.toContain("<a ");
  });
});
