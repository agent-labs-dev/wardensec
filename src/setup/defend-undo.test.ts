import { describe, expect, it } from "vitest";
import { ExitCode } from "../model/exit.js";
import { setupDefendUndo } from "./defend.js";
import { DEFEND_UNDO_UNREAD } from "./reader.js";

// `warden defend undo --print` through the launcher reads the Defend ledger through the install service, in a
// Wardensec-Installer session taken from the caller's: an unread ledger names that role, not the analyst's.
describe("setup's defend undo --print with an unread ledger", () => {
  const run = async (records: Parameters<typeof setupDefendUndo>[0]["records"]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await setupDefendUndo({
      records,
      act12: "abc123abc123",
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
    });
    return { code, text: out.join("") + err.join("") };
  };

  it("says so when the install's records cannot be opened", async () => {
    const res = await run(() => Promise.reject(new Error("sts:AssumeRole refused")));
    expect(res.code).toBe(ExitCode.FAILED);
    expect(res.text).toBe(`${DEFEND_UNDO_UNREAD}\n`);
  });

  it("says so when the ledger itself cannot be read", async () => {
    const ledger = { readHead: () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" })) };
    const res = await run(() => Promise.resolve({ ledger, snapshot: () => Promise.reject(new Error("no")) } as never));
    expect(res.code).toBe(ExitCode.FAILED);
    expect(res.text).toBe(`${DEFEND_UNDO_UNREAD}\n`);
    expect(res.text).not.toContain("analyst");
  });
});
