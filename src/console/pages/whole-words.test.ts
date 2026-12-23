import { describe, expect, it } from "vitest";
import { CONSOLE_CSS } from "../css.js";
import { CASE_DECIDE_WORDS } from "../words/case-decide.js";
import { stepNotesHtml } from "./plan.js";

// What the console draws whole: a closed select cannot wrap its text, a quoted name must not break at its hyphen, a rule
// id is one word, and a findings row is one line however long its resource's name.

describe("on a phone", () => {
  it("each case decision reason reads whole in a closed select", () => {
    // About 32 characters fit the select at 390 wide in the console's face.
    for (const [reason, words] of Object.entries(CASE_DECIDE_WORDS.reasons)) {
      expect(words.length, reason).toBeLessThanOrEqual(32);
    }
  });

  it("a plan step's note draws a quoted name as the name chip, which does not break inside the name", () => {
    const html = stepNotesHtml([
      "Its name looks like ‹ci-deploy-bot› in prod-acct: compare the full name before you sign.",
    ]);
    expect(html).toContain(
      '<span class="nm"><span class="nm-q">‹</span>ci-deploy-bot<span class="nm-q">›</span></span>',
    );
    expect(stepNotesHtml([])).toBe("");
  });

  it("a rule id in the rules table never breaks at its hyphen", () => {
    expect(CONSOLE_CSS).toContain("table.rules td>code{white-space:nowrap}");
  });
});

describe("a findings row", () => {
  it("holds a long resource name to one line with an ellipsis, so the row never grows into its neighbours", () => {
    expect(CONSOLE_CSS).toContain(".row>*{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}");
    // The quoted-name chip inside the cell does not wrap on its own either.
    expect(CONSOLE_CSS).toContain(".row bdi.untrusted code.estate-name{white-space:nowrap}");
  });
});
