import { describe, expect, it } from "vitest";
import { FORM_WORDS } from "./settings.js";

describe("FORM_WORDS.add_to", () => {
  it("lowers a word's first letter and keeps an initialism whole", () => {
    expect(FORM_WORDS.add_to("Outbound ranges")).toBe("Add to outbound ranges");
    expect(FORM_WORDS.add_to("DNS providers")).toBe("Add to DNS providers");
  });
});

// A sentence that sends a reader somewhere names the place as the page labels it: Install's section is "Sign-in".
describe("the people words", () => {
  it("point at Install › Sign-in by the section's own name", async () => {
    const { PEOPLE_WORDS } = await import("./settings.js");
    const all = JSON.stringify(PEOPLE_WORDS);
    expect(all).not.toContain("Door");
    expect(PEOPLE_WORDS.viewer_not_in_yet).toContain("Install › Sign-in shows where it stands");
  });
});

describe("the spare passkey check", () => {
  it("says what to do and why in plain words", async () => {
    const { SPARE_CHECK } = await import("../../authority/words/keyclass.js");
    expect(SPARE_CHECK).not.toMatch(/lying|swapped/);
    expect(SPARE_CHECK).toMatch(/once a quarter/);
  });
});

// The Bedrock check is a button on this page; the agents' own calls are counted on the Agents page. Before anyone
// presses it, the cell says which check has not run and where the calls already made are shown.
describe("the Bedrock check before it runs", () => {
  it("says the check from this page has not run, and points at the agents' calls", async () => {
    const { AGENTS_WORDS } = await import("./settings.js");
    expect(AGENTS_WORDS.not_checked).not.toBe("Not checked yet.");
    expect(AGENTS_WORDS.not_checked).toMatch(/from this page/);
    expect(AGENTS_WORDS.not_checked).toMatch(/Agents page/);
  });
});
