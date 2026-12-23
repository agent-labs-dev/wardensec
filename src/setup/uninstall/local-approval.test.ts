import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { stackEvidence } from "../../install/removal-evidence.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { journalFailure, stoppedApproval } from "./local-approval.js";
import { nodeNamesIo } from "./names.js";

describe("stoppedApproval", () => {
  it("saves into an estate directory that has no folder for the install yet", async () => {
    const dir = makeTempDir("stopped-approval-");
    const scope = { install: "abcd1234", account: "111111111111", region: "us-east-1", partition: "aws" };
    const stack =
      "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-base/00000000-0000-0000-0000-000000000000";
    const targets = { "wardensec-base": stack };
    expect(existsSync(join(dir, scope.install))).toBe(false);
    const approval = stoppedApproval(nodeNamesIo(), dir, scope, targets);
    approval.save(new Map(), [], [], [], {
      "wardensec-base": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
    });
    expect(approval.read()?.stacks).toHaveProperty("wardensec-base");
  });
});

describe("journalFailure", () => {
  it("never repeats a journal file's contents", () => {
    let parsed: unknown;
    try {
      JSON.parse('{"stacks": MARKER-FROM-FILE');
    } catch (error) {
      parsed = error;
    }
    expect(journalFailure(parsed)).toBe("a journal file could not be read or written");
    expect(journalFailure(new Error("MARKER-FROM-FILE"))).not.toContain("MARKER");
  });

  it("names Warden's own reasons and filesystem codes", () => {
    expect(journalFailure(new Error("the approved stack changed"))).toBe("the approved stack changed");
    expect(journalFailure(Object.assign(new Error("open /x/y"), { code: "ENOENT" }))).toBe("filesystem error ENOENT");
  });
});
