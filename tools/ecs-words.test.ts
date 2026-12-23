import { describe, expect, it } from "vitest";
import { EKS_ONLY_SENTENCES } from "../src/console/__fixtures__/eks-only-sentences.js";
import {
  ECS_ADMISSION_LINE,
  ECS_AUDIT_LINE,
  ECS_DECOY_LINE,
  ECS_KUBERNETES_LINE,
  ECS_NETWORK_LINE,
  ECS_NOT_THERE_LINES,
  ECS_PREVIEW_LINE,
  ECS_SCAN_LINE,
  ECS_ZONE_LINE,
} from "../src/model/hosting-words.js";
import { ECS_STEP_WARNING, ecsAnswersFirst, ecsNotOfferedLine, ecsPlanLines } from "../src/setup/hosting.js";
import { A05e } from "./acts/a05e.js";
import { A11e } from "./acts/a11e.js";

// The setup words of an ECS install: the step that starts Warden says, on its card, what the ECS runtime does not have,
// and no sentence of the ECS steps claims what only an EKS install gives.

const wordsOf = (act: typeof A11e): string =>
  [act.title, act.purpose, ...(act.cardNotes ?? []), ...act.because].join("\n");

describe("the A11e card on an ECS install", () => {
  const notes = A11e.cardNotes ?? [];
  const joined = notes.join("\n");

  it("says every line the console and the board say, and no note is longer than a card allows", () => {
    for (const line of ECS_NOT_THERE_LINES) expect(joined, line).toContain(line);
    expect(notes.length).toBeLessThanOrEqual(4);
    for (const n of notes) expect(n.length, n).toBeLessThanOrEqual(400);
  });

  it("says that nothing refuses a changed task, that the page comes after it, and what stands in for the cluster's audit", () => {
    expect(joined).toContain(ECS_ADMISSION_LINE);
    expect(joined).toContain("An account administrator can still start a changed task before that page.");
    expect(joined).toContain(ECS_NETWORK_LINE);
    expect(joined).toContain(ECS_AUDIT_LINE);
    expect(joined).toContain(ECS_KUBERNETES_LINE);
    expect(joined).toContain(ECS_DECOY_LINE);
    expect(joined).toContain(ECS_ZONE_LINE);
    expect(joined).toContain(ECS_PREVIEW_LINE);
    expect(joined).toContain(ECS_SCAN_LINE);
  });
});

describe("no ECS setup sentence claims what only EKS gives", () => {
  const ecsWords = [
    wordsOf(A05e),
    wordsOf(A11e),
    ...ecsAnswersFirst(),
    ...ecsPlanLines({
      region: "us-east-1",
      zone: "warden.example.com",
      stateRetentionDays: "365",
      watchScope: "this-account",
    }),
    ECS_STEP_WARNING,
    ecsNotOfferedLine("A05"),
    ecsNotOfferedLine("A11"),
    ...ECS_NOT_THERE_LINES,
  ].join("\n");

  it("holds across the two ECS steps, the hosting words and the shared lines", () => {
    expect(ecsWords).toContain("Watch scope: Only this account.");
    for (const s of EKS_ONLY_SENTENCES) expect(ecsWords, s).not.toContain(s);
  });
});
