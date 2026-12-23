import { expect, it } from "vitest";
import type { HistoryLine } from "../../model/creator-history.js";
import { screenText } from "../../words/plain.js";
import { renderCreatorHistory } from "./creator-history.js";

const readyThrough = Date.parse("2026-11-19T11:00:00Z");
const missing = Date.parse("2026-11-18T00:00:00Z");
const base = { account: "000000000000", source: "AWS event history" } as const;

it.each([
  ["ready", readyThrough, [], "Ready through 19 Nov 2026, 11:00 UTC."],
  ["loading", null, [], "Still loading."],
  ["gap", readyThrough, [missing], "Coverage has gaps. Missing dates (UTC): 2026-11-18."],
  ["unavailable", null, [], "History is unavailable."],
] as const)("shows %s creator history", (state, time, missingDays, words) => {
  const line: HistoryLine = { ...base, state, readyThrough: time, missingDays };
  const text = screenText(renderCreatorHistory([line]));
  expect(text).toContain("Account 000000000000 · AWS event history.");
  expect(text).toContain(words);
  expect(text.includes("holds for a person")).toBe(state !== "ready");
  expect(text.includes("minutes for a quiet account and longer for a busy one")).toBe(state === "loading");
});

it("labels night watch history as live intake", () => {
  const text = screenText(
    renderCreatorHistory([{ ...base, source: "live intake", state: "ready", readyThrough, missingDays: [] }]),
  );
  expect(text).toContain("Live intake coverage. Ready through 19 Nov 2026, 11:00 UTC.");
});

it("shows disputed generations and repeated failed builds", () => {
  const text = screenText(
    renderCreatorHistory([
      { ...base, state: "gap", readyThrough, missingDays: [missing], reason: "disagrees" },
      { ...base, state: "gap", readyThrough: null, missingDays: [], reason: "failed" },
    ]),
  );
  expect(text).toContain("Successive reads disagree. Disputed dates (UTC): 2026-11-18.");
  expect(text).toContain("Three successive builds failed.");
});
