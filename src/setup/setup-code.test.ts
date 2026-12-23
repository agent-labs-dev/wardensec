import { describe, expect, it } from "vitest";
import type { AwsCaller } from "../install/aws-call.js";
import { SILENCE_COUNTS_FROM } from "../install/contract.js";
import type { Act } from "./act.js";
import { ACT } from "./act-record.js";
import { Answers } from "./answers.js";
import { a09Commitment, drawSetupCode, GENESIS_PARAMETER, setupCodeLines, setupWordsLines } from "./genesis.js";
import { JOURNAL_NDJSON, openJournal } from "./journal.js";
import {
  drawnCommitment,
  drawSetupWords,
  heldToHub,
  hubClosingFacts,
  hubCommitment,
  journalLandedCode,
  SETUP_CODE_STATUS,
} from "./setup-code.js";
import { type Survey, type VerifyVerdict, verifySentence } from "./verify.js";

const counting = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 255);
const ANSWERS = Answers.parse({
  v: 2,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
});

function harness() {
  const files = new Map<string, string>();
  const io = {
    exists: (f: string) => files.has(f),
    mkdir: () => undefined,
    read: (f: string) => files.get(f) ?? "",
    append: (f: string, t: string) => void files.set(f, (files.get(f) ?? "") + t),
    write: (f: string, t: string) => void files.set(f, t),
  };
  const opened = openJournal(
    "/j",
    {
      install_id: "01JA0B00TSTRAPWA1K00000000",
      actor: "arn:aws:sts::123456789012:assumed-role/Admin/you",
      account: "123456789012",
      sessionExpires: null,
      release: "v0.0.0-test",
      capabilitiesSha256: null,
      actsSha256: null,
    },
    io,
  );
  if (!opened.ok) throw new Error(opened.reason);
  const said: string[] = [];
  return {
    files,
    journal: opened.journal,
    said,
    run: () =>
      drawSetupWords({
        journal: opened.journal,
        answers: ANSWERS,
        drawBytes: counting,
        say: (lines) => void said.push(...lines),
        now: () => new Date("2026-11-01T12:00:00Z"),
      }),
  };
}

describe("the setup words, drawn inside the walk", () => {
  const drawn = drawSetupCode(counting, ANSWERS.firstOperatorEmail);

  it("shows the words once, in the words `warden setup code` shows, and journals the commitment alone", () => {
    const h = harness();
    h.run();
    expect(h.said.filter((line) => line === drawn.words.join(" "))).toHaveLength(1);
    expect(h.said).toContain(
      `Paste the line above at https://console.${ANSWERS.zone} when the console asks for your setup words, to make your first signature. Keep this file private until then.`,
    );
    expect(h.said).toContain("These are your 27 setup words. Warden keeps them only in this file.");
    expect(h.said).toContain(
      "If this file is lost or shared before the first signature, run `warden uninstall`, then start setup again.",
    );
    expect(h.said).toContain(
      `They are bound to ${ANSWERS.firstOperatorEmail}, the address the first approver confirms with.`,
    );
    expect(setupCodeLines(drawn).slice(0, setupWordsLines(drawn).length)).toEqual(setupWordsLines(drawn));
    expect(drawnCommitment(h.journal)).toBe(drawn.commitment);
    const journal = h.files.get(`/j/${JOURNAL_NDJSON}`) ?? "";
    for (const word of drawn.words) expect(journal.includes(`"${word}"`) || journal.includes(` ${word} `)).toBe(false);
    expect(journal).not.toContain(drawn.code);
    expect(journal).toContain(SETUP_CODE_STATUS);
  });

  it("is carried to A06 as the commitment when the hub holds none, and never over one it holds", () => {
    expect(a09Commitment({ carried: null, typed: undefined, drawn: drawn.commitment })).toMatchObject({
      kind: "keep",
      value: drawn.commitment,
    });
    const live = "c".repeat(64);
    expect(a09Commitment({ carried: live, typed: undefined, drawn: drawn.commitment })).toMatchObject({
      kind: "keep",
      value: live,
    });
    expect(a09Commitment({ carried: null, typed: "d".repeat(64), drawn: drawn.commitment })).toMatchObject({
      kind: "typed",
    });
    expect(GENESIS_PARAMETER).toBe("GenesisCommitment");
  });
});

describe("the commitment the hub holds now", () => {
  const COMMITMENT = "9f".repeat(32);
  const aws = (answer: () => unknown): AwsCaller => ({
    call: async (_s, _a, _i, output) => output.parse(answer()),
  });
  const stack = (parameters: { ParameterKey: string; ParameterValue: string }[]) => ({
    Stacks: [{ StackStatus: "UPDATE_COMPLETE", Parameters: parameters }],
  });

  it("is the hub stack's GenesisCommitment, whatever the journal drew first", async () => {
    const out = await hubCommitment(
      aws(() => stack([{ ParameterKey: GENESIS_PARAMETER, ParameterValue: COMMITMENT }])),
    );
    expect(out).toBe(COMMITMENT);
  });

  it("reads the recorded hub start and computes the first full scan deadline", async () => {
    const started = Date.parse("2026-11-19T12:49:00Z");
    const held = [{ ParameterKey: SILENCE_COUNTS_FROM, ParameterValue: String(started / 1000) }];
    expect(await hubClosingFacts(aws(() => stack(held)))).toEqual({
      firstFullScanDue: Date.parse("2026-11-19T14:30:00Z"),
    });
  });

  it("is undefined when the hub holds none, is absent, or could not be read", async () => {
    expect(await hubCommitment(aws(() => stack([])))).toBeUndefined();
    expect(
      await hubCommitment(aws(() => stack([{ ParameterKey: GENESIS_PARAMETER, ParameterValue: "nope" }]))),
    ).toBeUndefined();
    expect(await hubCommitment(aws(() => ({ Stacks: [] })))).toBeUndefined();
    expect(
      await hubCommitment(
        aws(() => {
          throw new Error("denied");
        }),
      ),
    ).toBeUndefined();
  });
});

describe("the A06b row held to the hub's commitment", () => {
  const HUB = "9f".repeat(32);
  const DRAWN = "3b".repeat(32);
  const result = {
    id: "R5" as const,
    status: "done" as const,
    summary: "17 endpoints carry the scanner's AWS calls",
    evidence: [],
    observedAt: "2026-11-07T03:59:30Z",
  };
  const survey = (): Survey => ({
    states: new Map([[ACT.newCode, "verified"]]),
    verdicts: new Map([[ACT.newCode, { verdict: "verified", result }]]),
    cursor: { next: null, done: [], blocked: [] },
  });

  it("is not done when the words drawn on this machine are not the hub's", () => {
    const held = heldToHub(survey(), DRAWN, HUB);
    expect(held.states.get(ACT.newCode)).toBe("pending");
    const verdict = held.verdicts.get(ACT.newCode);
    expect(verdict?.verdict).toBe("failed");
    const said = verifySentence({ id: ACT.newCode, verifiedBy: "R5" } as Act, verdict as VerifyVerdict);
    expect(said).toContain("A06b is NOT done");
    expect(said).toContain(`${GENESIS_PARAMETER} 9f9f9f9f...`);
    expect(said).toContain("the setup words on this machine are not the hub's");
    expect(said).not.toContain("17 endpoints");
  });

  it("verifies the code independently of the hub’s endpoints", () => {
    const matched = heldToHub(survey(), HUB, HUB);
    const act = { id: ACT.newCode, verifiedBy: "R5" } as Act;
    const display = (s: Survey) => verifySentence(act, s.verdicts.get(ACT.newCode) as VerifyVerdict);
    expect(matched.states.get(ACT.newCode)).toBe("verified");
    expect(display(matched)).toContain("holds the replacement setup code’s commitment");
    expect(display(matched)).not.toContain("endpoints");
    expect(display(heldToHub(survey(), undefined, HUB))).toContain("is not needed here");
    expect(display(heldToHub(survey(), DRAWN, undefined))).toContain("could not be read");
  });
});

describe("the words on this machine after A06b carried redrawn ones to the hub", () => {
  const at = new Date("2026-11-07T04:00:00Z");
  const REDRAWN = "3b".repeat(32);

  it("reads the newest of the walk's draw and the A06b that landed", () => {
    const h = harness();
    h.run();
    const walked = drawnCommitment(h.journal);
    journalLandedCode(h.journal, "A06b", { [GENESIS_PARAMETER]: REDRAWN, InstallId: "abcdefgh" }, at);
    expect(drawnCommitment(h.journal)).toBe(REDRAWN);
    expect(h.files.get(`/j/${JOURNAL_NDJSON}`)).toContain(REDRAWN);
    // A later walk draw is newer again.
    h.run();
    expect(drawnCommitment(h.journal)).toBe(walked);
  });

  it("journals nothing for another act or a value that is not a commitment", () => {
    const h = harness();
    journalLandedCode(h.journal, "A06", { [GENESIS_PARAMETER]: REDRAWN }, at);
    journalLandedCode(h.journal, "A06b", { [GENESIS_PARAMETER]: "" }, at);
    journalLandedCode(h.journal, "A06b", {}, at);
    expect(h.journal.lines()).toHaveLength(0);
    expect(drawnCommitment(h.journal)).toBeUndefined();
  });
});
