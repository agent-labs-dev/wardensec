import { describe, expect, it } from "vitest";
import { FOLD_ALARMS, type FoldAlarmCode, type FoldState } from "../../authority/kernel/fold.js";
import { K1, Ledger, newKey, run } from "../pages/__fixtures__/authority.js";
import { APPROVER_ALARM_ROWS } from "../pages/needs.js";
import type { InstallWindowStatus } from "./install-window.js";
import { APPROVER_ALARMS, needsNow } from "./problems.js";
import { RECORD_FAULTS } from "./verdict-read.js";

// Alarms that neither ask for a person under Needs you nor turn the state red by themselves, each with its reason.
const SAID_ELSEWHERE: Partial<Record<FoldAlarmCode, string>> = {
  AUTHORITY_UNREAD: "the state is unknown while the signed record cannot be read",
  AUTHORITY_UNFETCHABLE: "the state is unknown while the signed record cannot be read",
  RELEASE_NOT_ADOPTED: "the state says so, once an approved upgrade is not waiting out its lock",
  WITNESS_SILENT: "the state says that the Watchdog is silent",
};

const codes = Object.keys(FOLD_ALARMS) as FoldAlarmCode[];
const loud = codes.filter((code) => FOLD_ALARMS[code] === "critical" || FOLD_ALARMS[code] === "high");

function signed(alarms: readonly FoldAlarmCode[] = []): { state: FoldState; nowMs: number } {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const state = { ...run(L), alarms: alarms.map((code) => ({ code, severity: FOLD_ALARMS[code] })) };
  return { state: { ...state, license: { state: "valid" } }, nowMs: L.t };
}

const tasksOf = (input: { state: FoldState | null; nowMs: number }, installWindow: InstallWindowStatus | null = null) =>
  needsNow({ ...input, board: null, approver: null, installWindow });

describe("a critical or high alarm of the signed record", () => {
  it.each(loud)("%s reaches a person in exactly one place", (code) => {
    const places = [
      (APPROVER_ALARMS as readonly string[]).includes(code),
      RECORD_FAULTS.has(code),
      SAID_ELSEWHERE[code] !== undefined,
    ];
    expect(places.filter(Boolean)).toHaveLength(1);
  });

  it.each([
    "AUTHORITY_RECOVERY_REFUSED",
    "AUTHORITY_RECOVERY_VETOED",
    "AUTHORITY_RECOVERED",
    "AUTHORITY_NEW_GENERATION",
    "CLOCK_SKEW_DECISIVE",
  ] as const)("%s waits for a person", (code) => {
    const { tasks, count } = tasksOf(signed([code]));
    expect(tasks).toEqual([{ kind: "approvers", code, times: 1 }]);
    expect(count).toBe(1);
    expect(APPROVER_ALARM_ROWS[code].words).toMatch(/^[A-Z].*\.$/);
  });
});

describe("the access that setup used", () => {
  const read = (liveValue: string) => ({ kind: "closed", liveValue }) as unknown as InstallWindowStatus;

  it("is a task while its switch is on after the first signature", () => {
    expect(tasksOf(signed(), read("yes"))).toMatchObject({ tasks: [{ kind: "setup_access" }], count: 1 });
    expect(tasksOf(signed(), read("no")).tasks).toEqual([]);
    expect(tasksOf(signed()).tasks).toEqual([]);
  });

  it("is a part of setup before the first signature", () => {
    const L = new Ledger();
    expect(tasksOf({ state: run(L), nowMs: L.t }, read("yes")).tasks.map((t) => t.kind)).toEqual(["first_signature"]);
  });
});
