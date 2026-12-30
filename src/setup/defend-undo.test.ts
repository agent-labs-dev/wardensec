import { describe, expect, it } from "vitest";
import { defendLedger } from "../cli/__fixtures__/defend-ledger.js";
import { ExitCode } from "../model/exit.js";
import type { Roster } from "../verifier/judge/quorum.js";
import { setupDefendUndo } from "./defend.js";
import { DEFEND_UNDO_UNREAD } from "./reader.js";

// `warden defend undo --print` through the launcher reads the Defend ledger through the install service, in a
// Wardensec-Installer session taken from the caller's: an unread ledger names that role, not the analyst's.
describe("setup's defend undo --print with an unread ledger", () => {
  const run = async (
    records: Parameters<typeof setupDefendUndo>[0]["records"],
    act12 = "abc123abc123",
    roster?: Roster,
  ) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await setupDefendUndo({
      records,
      act12,
      ...(roster === undefined ? {} : { anchors: () => Promise.resolve(() => ({ kind: "roster" as const, roster })) }),
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
    });
    return { code, out: out.join(""), err: err.join("") };
  };

  it("says so when the install's records cannot be opened", async () => {
    const res = await run(() => Promise.reject(new Error("sts:AssumeRole refused")));
    expect([res.code, res.out]).toEqual([ExitCode.FAILED, ""]);
    expect(res.err).toBe(`${DEFEND_UNDO_UNREAD}\n`);
  });

  it("says so when the ledger itself cannot be read", async () => {
    const ledger = { readHead: () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" })) };
    const res = await run(() => Promise.resolve({ ledger, snapshot: () => Promise.reject(new Error("no")) } as never));
    expect([res.code, res.out]).toEqual([ExitCode.FAILED, ""]);
    expect(res.err).toBe(`${DEFEND_UNDO_UNREAD}\n`);
    expect(res.err).not.toContain("analyst");
  });

  it("prints an undo on stdout alone, and an unknown act on stderr alone", async () => {
    const w = await defendLedger();
    const records = () => Promise.resolve({ ledger: w.store } as never);
    const undo = await run(records, w.act12, w.roster as Roster);
    expect([undo.code, undo.err]).toEqual([ExitCode.OK, ""]);
    expect(undo.out).toContain("aws iam");
    const unknown = await run(records, "0123456789ab", w.roster as Roster);
    expect([unknown.code, unknown.out]).toEqual([ExitCode.FAILED, ""]);
    expect(unknown.err).toContain("No act 0123456789ab");
  });
});
