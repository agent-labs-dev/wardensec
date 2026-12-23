import { describe, expect, it } from "vitest";
import { pinned } from "../../tools/pinned.js";
import { ExitCode } from "../model/exit.js";
import { hubAct } from "./__fixtures__/acts.js";
import { approvalPrompt, checkApprovalFlags, ONE_KEYSTROKE, readApproval } from "./approve.js";

const act = hubAct();
const PLAN = "3f2a".padEnd(64, "b");

describe("the approval is the typed step id", () => {
  it("accepts the id, in either case, with the whitespace of someone hitting a key twice", () => {
    expect(readApproval("A11", act)).toEqual({ approved: true, how: "typed", planSha256: null });
    expect(readApproval("a11", act)).toEqual({ approved: true, how: "typed", planSha256: null });
    expect(readApproval("  A11  ", act)).toEqual({ approved: true, how: "typed", planSha256: null });
    // The approval carries the hash the CARD printed, not one recomputed later: executeAct compares the two and
    // refuses a plan that moved between the card and the call.
    expect(readApproval("A11", act, PLAN)).toEqual({ approved: true, how: "typed", planSha256: PLAN });
  });

  // The whole reason the prompt is not y/N: an approval that is one keystroke is one you can give by accident, and
  // this one spends the operator's own admin session on a change to their estate.
  it("refuses Enter, y and yes, and says why", () => {
    for (const typed of ["", "\n", "y", "Y", "yes", "YES", "ok", "sure"]) {
      const answer = readApproval(typed.trim(), act);
      expect(answer.approved).toBe(false);
      expect(answer.approved === false && answer.lines[0]).toBe(ONE_KEYSTROKE);
      expect(ONE_KEYSTROKE).toBe("Type the step id: one keystroke is too easy to give by accident.");
      expect(answer.approved === false && answer.exitCode).toBeNull();
    }
  });

  it("refuses another step's id by name, so a scrolled-back screen cannot approve this one", () => {
    const answer = readApproval("A07", act);
    expect(answer.approved).toBe(false);
    expect(answer.approved === false && answer.lines.join(" ")).toContain(
      "That is A07. The step on this screen is A11",
    );
    expect(answer.approved === false && answer.lines.join(" ")).toContain("Nothing has been done.");
  });

  it("refuses anything else and asks again", () => {
    const answer = readApproval("delete everything", act);
    expect(answer.approved).toBe(false);
    expect(answer.approved === false && answer.lines).toContain(approvalPrompt(act));
  });

  it("does not invite a step id on a step that submits nothing", () => {
    // A local act has no call behind it, so a typed id would bind to nothing and readLocalChoice refuses one. The
    // card must not print the instruction anyway — and on A01, the first act a first install meets, that would be the first
    // thing the operator is told to do.
    const local = { ...act, id: "A01", kind: "local" as const, stack: undefined, verifiedBy: "R0" as const };
    expect(approvalPrompt(local)).not.toContain("type the step id");
    expect(approvalPrompt(local)).toContain("R0 reads whether it is done");
    expect(approvalPrompt(act)).toContain(`type the step id:  ${act.id}`);
  });

  it("invites the step id, and the command that does it by hash, on each step setup performs itself", () => {
    for (const id of ["A02", "A03", "A06c", "A11", "A17b", "A17c"]) {
      const performed = { ...act, id, kind: "local" as const, stack: undefined, verifiedBy: "R0b" as const };
      expect(approvalPrompt(performed), id).toContain(`type the step id:  ${id}`);
      expect(approvalPrompt(performed, PLAN), id).toMatch(pinned("setup do", ` --step ${id} --plan-sha ${PLAN} --yes`));
      // A card that printed no hash names the command that prints one, never a placeholder for it.
      expect(approvalPrompt(performed), id).toMatch(pinned("setup show", ` --step ${id}  prints the plan`));
      expect(approvalPrompt(performed), id).not.toContain("<the hash");
      expect(approvalPrompt(performed), id).not.toContain("there is no step id to type");
    }
    // A hand-off with the same id is somebody else's act, and still invites nothing.
    const handoff = { ...act, id: "A02", kind: "handoff" as const, stack: undefined, verifiedBy: "R3" as const };
    expect(approvalPrompt(handoff)).toContain("there is no step id to type");
  });

  it("asks again with the line that approves the plan the step summary printed", () => {
    const performed = { ...act, id: "A02", kind: "local" as const, stack: undefined, verifiedBy: "R0b" as const };
    for (const typed of ["", "y", "A07", "delete everything"]) {
      const answer = readApproval(typed, performed, PLAN);
      expect(answer.approved, typed).toBe(false);
      const lines = (answer.approved === false ? answer.lines : []).join(" ");
      expect(lines, typed).toMatch(pinned("setup do", ` --step A02 --plan-sha ${PLAN} --yes`));
      expect(lines, typed).not.toContain("<the hash");
    }
  });

  // Signatures in Warden mean one thing: a WebAuthn assertion over a decision body, verified by the scanner. Nothing
  // about an AWS action is ever presented as gated by one, so the word must not appear anywhere on this path.
  it("never calls itself signing", () => {
    const refused = readApproval("y", act);
    const words = [ONE_KEYSTROKE, approvalPrompt(act), ...(refused.approved === false ? refused.lines : [])];
    expect(words.join(" ").toLowerCase()).not.toMatch(/sign/);
  });
});

describe("the non-interactive door", () => {
  it("approves one step bound to one plan hash", () => {
    expect(checkApprovalFlags(act, PLAN, { act: "A11", planSha: PLAN, yes: true })).toEqual({
      approved: true,
      how: "flags",
      planSha256: PLAN,
    });
  });

  it("refuses without --yes and prints the one command that would work", () => {
    const answer = checkApprovalFlags(act, PLAN, { act: "A11", planSha: PLAN });
    expect(answer.approved).toBe(false);
    expect(answer.approved === false && answer.exitCode).toBe(ExitCode.USAGE);
    expect(answer.approved === false && answer.lines.join(" ")).toMatch(
      pinned("setup do", ` --step A11 --plan-sha ${PLAN} --yes`),
    );
  });

  // A stale hash means the parameter map moved between the human reading it and the script running it.
  it("exits 65 on a stale plan hash and prints both", () => {
    const stale = "0".repeat(64);
    const answer = checkApprovalFlags(act, PLAN, { act: "A11", planSha: stale, yes: true });
    expect(answer.approved).toBe(false);
    expect(answer.approved === false && answer.exitCode).toBe(ExitCode.CONFIG_INVALID);
    const said = answer.approved === false ? answer.lines.join("\n") : "";
    expect(said).toContain(stale);
    expect(said).toContain(PLAN);
    expect(said).toContain("Nothing has been done.");
  });

  it("exits 65 when --step names a step this run is not about to do", () => {
    const answer = checkApprovalFlags(act, PLAN, { act: "A07", planSha: PLAN, yes: true });
    expect(answer.approved === false && answer.exitCode).toBe(ExitCode.CONFIG_INVALID);
    expect(answer.approved === false && answer.lines.join(" ")).toContain("A07 approves a step this run is not");
  });

  it("exits 65 on a plan hash that is not a hash at all", () => {
    for (const given of ["", "yes", "3f2a".padEnd(63, "b"), `${"3f2a".padEnd(64, "b")}0`, "z".repeat(64)]) {
      const answer = checkApprovalFlags(act, PLAN, { act: "A11", planSha: given, yes: true });
      expect(answer.approved === false && answer.exitCode).toBe(ExitCode.CONFIG_INVALID);
    }
  });
});
