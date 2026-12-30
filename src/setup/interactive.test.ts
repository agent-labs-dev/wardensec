import { describe, expect, it } from "vitest";
import { PINNED, pinned } from "../../tools/pinned.js";
import { hubAct } from "./__fixtures__/acts.js";
import type { Act } from "./act.js";
import { readApproval } from "./approve.js";
import {
  actPromptLines,
  actPromptQuestion,
  confirmFirstPasskey,
  handoffLines,
  handoffReason,
  interruptLines,
  localActNote,
  newProgress,
  noTerminalLines,
  notExecutedLines,
  readChangeSetConfirmation,
  readLocalChoice,
  readWalkChoice,
  trackStackOperation,
} from "./interactive.js";

// The walk's vocabulary, on its own. The loop that uses it is driven end to end in walk.interactive.test.ts; this
// file holds the sentences and the meanings, including the two that must not drift: the act id is the only approval,
// and Ctrl-C says something different before a change set is executed and after it.

const act = hubAct();
const localAct: Act = { ...act, id: "A05", title: "What Warden may do", kind: "local", optional: false };
delete (localAct as { stack?: unknown }).stack;

describe("what an answer at the step prompt means", () => {
  it("takes the step id, in any case, and binds it to the hash the step summary printed", () => {
    const sha = "b".repeat(64);
    expect(readWalkChoice("A11", act, sha)).toEqual({ kind: "approve", planSha256: sha });
    expect(readWalkChoice(" a11 ", act, sha)).toEqual({ kind: "approve", planSha256: sha });
  });

  it("refuses every one-keystroke yes, here and in approve.ts, which is where the rule lives", () => {
    for (const typed of ["y", "yes", "Y", "ok", "go", "sure", "", "   "]) {
      const choice = readWalkChoice(typed, act, "b".repeat(64));
      expect(choice.kind, typed).toBe("again");
      // The walk did not re-implement the rule: the same call the non-interactive door makes refuses it too.
      expect(readApproval(typed, act).approved, typed).toBe(false);
    }
  });

  it("names the step on screen when a different step id is typed", () => {
    const choice = readWalkChoice("A12", act);
    expect(choice.kind).toBe("again");
    if (choice.kind !== "again") throw new Error("unreachable");
    expect(choice.lines.join(" ")).toContain("That is A12. The step on this screen is A11");
    expect(choice.lines.join(" ")).toContain("Nothing has been done.");
  });

  it("understands skip, show and every way of saying stop", () => {
    expect(readWalkChoice("skip", act).kind).toBe("skip");
    expect(readWalkChoice("show", act).kind).toBe("show");
    for (const word of ["q", "quit", "stop", "exit", "Q"]) expect(readWalkChoice(word, act).kind, word).toBe("quit");
  });
});

describe("a local step has nothing to approve", () => {
  it("takes `done` and then re-reads the environment rather than the answer", () => {
    expect(readLocalChoice("done", localAct).kind).toBe("done");
    expect(localActNote(localAct).join(" ")).toContain("never takes your word for it");
  });

  it("says why typing the step id approves nothing", () => {
    const choice = readLocalChoice("A05", localAct);
    expect(choice.kind).toBe("again");
    if (choice.kind !== "again") throw new Error("unreachable");
    expect(choice.lines.join(" ")).toContain("there is no call behind it");
  });

  it("says of a step setup performs that Warden does it, and how to do it without a terminal", () => {
    const performed: Act = { ...localAct, id: "A03", title: "Load" };
    const note = localActNote(performed).join(" ");
    expect(note).not.toContain("submits nothing");
    expect(note).toMatch(pinned("setup show", " --step A03  prints the plan and the line that approves it"));
    expect(note).not.toContain("<the hash");
    const hash = "a".repeat(64);
    expect(localActNote(performed, undefined, { planSha256: hash }).join(" ")).toMatch(
      new RegExp(`With no terminal:  ${PINNED("setup do")} --step A03 --plan-sha ${hash} --yes\\.`),
    );
    const cannot = localActNote(performed, undefined, { cannotRun: true }).join(" ");
    expect(cannot).not.toContain("setup do");
    expect(cannot).not.toContain("no terminal");
    const typed = readLocalChoice("A03", performed);
    expect(typed.kind).toBe("again");
    if (typed.kind !== "again") throw new Error("unreachable");
    expect(typed.lines.join(" ")).not.toContain("there is no call behind it");
    expect(typed.lines.join(" ")).toContain("done");
  });

  it("still understands skip, show and stop", () => {
    expect(readLocalChoice("skip", localAct).kind).toBe("skip");
    expect(readLocalChoice("show", localAct).kind).toBe("show");
    expect(readLocalChoice("q", localAct).kind).toBe("quit");
    expect(readLocalChoice("A05 please", localAct).kind).toBe("again");
  });
});

describe("the prompt", () => {
  it("offers skip only where skipping is a decision the release admits", () => {
    expect(actPromptLines(act, { optional: true, local: false }).join("\n")).toContain("skip to leave this step out");
    expect(actPromptLines(act, { optional: false, local: false }).join("\n")).not.toContain(
      "skip to leave this step out",
    );
  });

  it("says what Ctrl-C means at the moment it is safe", () => {
    expect(actPromptLines(act, { optional: false, local: false }).join("\n")).toContain(
      "Ctrl-C here stops before the step is executed",
    );
    expect(actPromptQuestion(act, { local: false })).toContain("approve");
    expect(actPromptQuestion(localAct, { local: true })).toContain("done");
  });
});

describe("the change set is AWS's answer, and it is a second thing to read", () => {
  it("takes a plain confirmation, and `no` stops", () => {
    for (const typed of ["", "y", "yes", "run", "go", "ok", "execute", "  "]) {
      expect(readChangeSetConfirmation(typed), typed).toBe("run");
    }
    for (const typed of ["n", "no", "q", "quit", "stop", "cancel"]) {
      expect(readChangeSetConfirmation(typed), typed).toBe("stop");
    }
    expect(readChangeSetConfirmation("maybe")).toBe("again");
  });

  it("says nothing was executed, and that the change set was deleted rather than left for the operator", () => {
    const lines = notExecutedLines(act, "arn:aws:cloudformation:eu-central-1:1:changeSet/x/1").join(" ");
    expect(lines).toContain("was not executed");
    expect(lines).toContain("executed nothing and was deleted");
    expect(lines).not.toMatch(/Delete it|delete the change set|Warden will\s+not/i);
  });
});

describe("Ctrl-C", () => {
  it("says when this run had not asked CloudFormation to execute", async () => {
    expect((await interruptLines(newProgress())).join(" ")).toContain("had not asked CloudFormation to execute");
  });

  it("says a request in flight is unknown, whatever an earlier step's stack reads", async () => {
    const readOperation = () => Promise.resolve("UPDATE_COMPLETE");
    const walk = { act: "A11" as const, stackId: "earlier", readOperation };
    const stops = [
      () => false,
      () => {
        throw new Error("the journal could not be written");
      },
    ];
    for (const stop of stops) {
      const said = (await interruptLines({ ...walk, request: { stop } })).join(" ");
      expect(said).toContain("does not know yet whether AWS started it");
      expect(said).not.toMatch(/had not asked|idle/);
    }
    expect((await interruptLines({ ...walk, stackId: null, request: { stop: () => true } })).join(" ")).toContain(
      "had not asked CloudFormation to execute",
    );
  });

  it("stops a request prepared after Ctrl-C, and forgets one AWS accepted", async () => {
    const progress = newProgress();
    const hooks = trackStackOperation(progress, () => Promise.resolve("UPDATE_IN_PROGRESS"));
    if (!hooks.onPrepared || !hooks.onExecuted) throw new Error("nothing is tracked");
    let stopped = 0;
    const request = { stop: () => ++stopped > 0 };
    hooks.onPrepared(request);
    expect(stopped).toBe(0);
    hooks.onExecuted("stack");
    expect((await interruptLines(progress)).join(" ")).toContain("still in progress");
    expect(stopped).toBe(0);
    hooks.onPrepared(request);
    expect(stopped).toBe(1);
  });

  it.each([
    ["UPDATE_COMPLETE", "stack is idle"],
    ["UPDATE_IN_PROGRESS", "still in progress"],
    [undefined, "could not read"],
    ["unread", "could not read"],
  ])("reports the live status %s and resumes the exact plan", async (status, words) => {
    const stackId = "arn:aws:cloudformation:eu-central-1:1:stack/wardensec-hub/1";
    const resume = `warden setup go --plan-sha ${"a".repeat(64)}`;
    const lines = await interruptLines({
      act: "A11",
      stackId,
      readOperation: (id) => {
        expect(id).toBe(stackId);
        return Promise.resolve(status);
      },
      resume,
    });
    expect(lines.join(" ")).toContain(words);
    expect(lines.slice(-2)).toEqual(["Next:", `  ${resume}`]);
  });
});

describe("a hand-off, and no terminal", () => {
  it("prints what to ask for, who must do it, and that setup moves on", () => {
    const lines = handoffLines(
      act,
      { purpose: "four NS records at your registrar", who: "whoever administers DNS", because: [] },
      "R1 has not answered.",
    ).join("\n");
    expect(lines).toContain("what to ask for   four NS records at your registrar");
    expect(lines).toContain("who must do it    whoever administers DNS");
    expect(lines).toContain("Setup moves on.");
    expect(lines).toMatch(pinned("setup show", " --step A11"));
  });

  it("keeps a command under its sentence, at the sentence's margin, and journals the sentence alone", () => {
    const why = "A11 is NOT done — R11: the controller is missing.\n    helm upgrade --install controller";
    const lines = handoffLines(act, undefined, why);
    const at = lines.findIndex((l) => l.includes("the controller is missing."));
    expect(lines[at]).toBe(`${" ".repeat(20)}A11 is NOT done — R11: the controller is missing.`);
    expect(lines[at + 1]).toBe(`${" ".repeat(20)}    helm upgrade --install controller`);
    expect(handoffReason(why)).toBe("A11 is NOT done — R11: the controller is missing.");
    expect(handoffReason("R1 has not answered.")).toBe("R1 has not answered.");
  });

  it("names the exact non-interactive commands when there is no terminal, and refuses to invent a hash", () => {
    const lines = noTerminalLines("A11", null).join("\n");
    expect(lines).toMatch(pinned("setup show", " --step A11"));
    expect(lines).toMatch(pinned("setup do", " --step A11 --plan-sha <hash> --yes"));
    const bound = noTerminalLines("A11", "c".repeat(64)).join("\n");
    expect(bound).toContain(`--plan-sha ${"c".repeat(64)} --yes`);
    expect(noTerminalLines(null, null).join("\n")).toContain("There is no next setup step to run here.");
  });
});

it.each([
  ["y", true],
  ["Y", true],
  ["yes", true],
  [" YES ", true],
  ["yeS", true],
  ["n", false],
  ["No", false],
  ["", false],
  ["maybe", false],
] as const)("reads the first passkey answer %j within the original deadline", async (answer, expected) => {
  const signal = new AbortController().signal;
  let asked = 0;
  const prompt = {
    ask(_question: string, _hide?: boolean, deadline?: AbortSignal) {
      expect(deadline).toBe(signal);
      asked++;
      return Promise.resolve(answer);
    },
  };
  expect(await confirmFirstPasskey(prompt, "terms", signal)).toBe(expected);
  expect(asked).toBe(answer === "maybe" ? 2 : 1);
});
