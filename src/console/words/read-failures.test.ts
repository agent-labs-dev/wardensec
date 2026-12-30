import { describe, expect, it } from "vitest";
import { terminalCommand } from "../terminal-command.js";
import { COVERAGE_FACT_WORDS, readParts } from "./read-failures.js";

describe("what a scan read", () => {
  it("says a whole scan in two words, and a short one by its missing parts, cause and next step", () => {
    expect(readParts("184", "184")).toBe("Read completely");
    expect(readParts("414", "415")).toBe("1 part could not be read (read failed). Check the run");
    expect(readParts("1,000", "2,200")).toBe("1,200 parts could not be read (read failed). Check the run");
  });

  it("never calls a scan with a gap read completely, even when it made every planned read", () => {
    const whole = COVERAGE_FACT_WORDS.reads("400", "400");
    expect(COVERAGE_FACT_WORDS.chipWithGaps(whole, 2, "The list of accounts")).toBe(
      "Coverage is incomplete. First gap: The list of accounts, and 1 more.",
    );
    expect(COVERAGE_FACT_WORDS.chipPartly(whole)).toBe("Coverage is incomplete.");
    expect(COVERAGE_FACT_WORDS.chipWithGaps(COVERAGE_FACT_WORDS.reads("414", "415"), 1, "Buckets")).toBe(
      "Coverage is incomplete. 1 part could not be read (read failed). Check the run. First gap: Buckets.",
    );
  });
});

describe("the inputs a command asks for", () => {
  it("says where each comes from, in words that never spell a second command, and keeps the guard", () => {
    const html = terminalCommand(["--root-sha256=<root-sha256>", "org", "--to", "<release>"]);
    expect(html).toContain("First set WARDEN_ROOT_SHA256 (");
    expect(html).toContain("WARDEN_RELEASE (");
    expect(html).toContain(`\${WARDEN_ROOT_SHA256:?Set WARDEN_ROOT_SHA256}`);
    const caption = /<span class="muted">([\s\S]*?)<\/span>/.exec(html)?.[1] ?? "";
    expect(caption).not.toMatch(/warden version|<code/);
  });
});
