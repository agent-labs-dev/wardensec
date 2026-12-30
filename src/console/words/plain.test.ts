import { describe, expect, it } from "vitest";
import {
  APPROVER_GLOSSARY_TEXT,
  GLOSSARY,
  PLAIN,
  PLAIN_WORDS,
  plainViolations,
  screenText,
  WITNESS_DEFINITION,
} from "./plain.js";

// (14): one table of screen words, and the check the gate runs over every page a solo founder sees. A design word on a
// screen is a violation, except "Witness", which needs its one-line definition where it is first used. "Approver" is
// defined by the glossary at the foot of every page and needs none of its own. Identifiers in mono spans (record kinds, hashes) are not words.

describe("the plain words table", () => {
  it("has a screen word for every internal term in the plain-words table", () => {
    const design = PLAIN_WORDS.map((w) => w.design);
    for (const d of [
      "genesis",
      "regenesis",
      "generation",
      "quorum",
      "solo lock",
      "hold",
      "withdraw",
      "veto",
      "countermand",
      "restraint",
      "floor",
      "key class",
      "stand-down",
      "estate",
      "seal",
      "confirmation words",
      "posture",
      "re-assertion",
    ]) {
      expect(design).toContain(d);
    }
    expect(PLAIN.genesis).toBe("set up who approves");
    expect(PLAIN.first_signature).toBe("your first signature");
    expect(PLAIN.quorum).toBe("approvals needed");
    expect(PLAIN.solo_lock).toBe("waiting period");
    expect(PLAIN.hold).toBe("countdown");
    expect(PLAIN.cancel).toBe("Cancel");
    expect(PLAIN.seal).toBe("check words");
    expect(PLAIN.estate).toBe("your accounts and clusters");
    expect(PLAIN.setup_words).toBe("setup words (shown once at install)");
    expect(WITNESS_DEFINITION).toBe("a small separate checker that mails you if Warden is stopped or changed");
  });

  it("no screen word is itself a design word", () => {
    for (const w of PLAIN_WORDS) {
      const found = plainViolations(w.screen, { keepers: 1 }).filter((v) => v.kind === "design_word");
      expect(found, w.screen).toEqual([]);
    }
  });
});

describe("the plain words check", () => {
  it("finds a design word, whatever its case, as a whole word only", () => {
    expect(plainViolations("Approvals: the quorum is 2.", { keepers: 1 }).map((v) => v.word)).toEqual(["quorum"]);
    expect(plainViolations("The Install Seal is shown.", { keepers: 1 }).map((v) => v.word)).toEqual(["seal"]);
    expect(plainViolations("A sealed box; a household; withdrawn.", { keepers: 1 })).toEqual([]);
    // Defend's countdown is never "a hold". A finding someone set aside is on hold.
    expect(plainViolations("You can cancel the hold.", { keepers: 1 }).map((v) => v.word)).toEqual(["hold"]);
    expect(plainViolations("On hold until 30 December", { keepers: 1 })).toEqual([]);
  });

  it("defines the approver in the glossary, and says nothing of the old name", () => {
    expect(APPROVER_GLOSSARY_TEXT).toBe(`Approver: ${GLOSSARY[0].means}`);
    expect(GLOSSARY[0].id).toBe("approver");
    expect(GLOSSARY[0].means).toBe("the person whose passkey approves every change Warden makes.");
    // The glossary names the other mark a reader meets on every page.
    expect(GLOSSARY.map((g) => g.term)).toEqual(["Approver", "Names set like ‹this›"]);
  });

  it("asks the Watchdog for its definition on first use, and approver for none", () => {
    expect(plainViolations("Add an approver. Then another approver.", { keepers: 1 })).toEqual([]);
    expect(plainViolations("Your Watchdog mails you.", { keepers: 1 }).map((v) => v.word)).toEqual(["Watchdog"]);
    expect(plainViolations(`The Watchdog, ${WITNESS_DEFINITION}, mails you.`, { keepers: 1 })).toEqual([]);
  });

  it("allows the setup words only with the words that say what they are", () => {
    expect(plainViolations("Type your setup words.", { keepers: 1 }).map((v) => v.word)).toEqual(["setup words"]);
    expect(plainViolations(`Type your ${PLAIN.setup_words}.`, { keepers: 1 })).toEqual([]);
  });

  it("hides stand-down words while there is one approver, and allows them with more", () => {
    expect(plainViolations("You can countermand it.", { keepers: 1 }).map((v) => v.word)).toEqual(["countermand"]);
    expect(plainViolations("You can countermand it.", { keepers: 2 })).toEqual([]);
  });

  it("reads the screen, not the markup: no tags, scripts, styles or mono identifiers", () => {
    const html = `<style>.seal{}</style><script>var quorum=1</script><p title="genesis">A <span class="mono">quorum.set</span> record &amp; <b>check words</b></p>`;
    expect(screenText(html)).toBe("A record & check words");
    expect(plainViolations(screenText(html), { keepers: 1 })).toEqual([]);
  });
});
