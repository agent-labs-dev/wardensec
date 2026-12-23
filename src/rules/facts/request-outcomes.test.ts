import { expect, it } from "vitest";
import {
  apiOutcomeShapes,
  observeOutcome,
  outcomeExamples,
  requestOutcomes,
  signInShapes,
} from "../__fixtures__/request-outcomes.js";
import { CODES as cognitoChecks } from "../cognito/V-020a.js";
import { CHECKS as tamperChecks } from "../core/V-002.js";
import { CODES as reconChecks } from "../core/V-018.js";
import { CODES as computeChecks } from "../core/V-026.js";
import { CHECKS as decoyChecks } from "../core/V-045.js";
import { RULES } from "../index.js";
import { requestTitles, SIGN_IN_OUTCOME_UNKNOWN } from "../shared/request-titles.js";

it("exercises the log checks declared by the outcome-sensitive rule families", () => {
  for (const [rule, checks] of [
    ["V-002", Object.keys(tamperChecks).filter((check) => check.startsWith("ev_"))],
    ["V-018", reconChecks],
    ["V-020a", cognitoChecks],
    ["V-026", computeChecks],
    ["V-045", decoyChecks.filter((check) => check.mode === "log").map((check) => check.id)],
  ] as const) {
    const observed = outcomeExamples.filter(([id]) => id === rule).map(([, check]) => check);
    expect([...new Set(observed)].sort(), rule).toEqual([...checks].sort());
  }
});

it.each(outcomeExamples.map((example) => ({ example, id: example[0], code: example[1] })))(
  "$id $code reports the exact outcome",
  ({ id, example }) => {
    const rule = RULES.find((r) => r.id === id);
    if (!rule) throw Error(id);
    const outcomes = Object.fromEntries(
      requestOutcomes.map((outcome) => [outcome, observeOutcome(rule, example, outcome)]),
    );
    expect(Object.values(outcomes).flat().length).toBeGreaterThan(0);
    expect(outcomes).toMatchSnapshot();
  },
);

it.each(
  outcomeExamples.filter(([id]) => id !== "V-022").map((example) => ({ id: example[0], code: example[1], example })),
)("$id $code reads the optional raw API error code", ({ id, example }) => {
  const rule = RULES.find((r) => r.id === id);
  if (!rule) throw Error(id);
  for (const outcome of requestOutcomes) {
    const [present, absent, explicitNull] = apiOutcomeShapes.map((shape) =>
      observeOutcome(rule, example, outcome, shape),
    );
    expect(present).toEqual(observeOutcome(rule, example, outcome));
    expect(explicitNull).toEqual(absent);
    expect(explicitNull?.every((row) => !row.cited.startsWith("refused"))).toBe(true);
  }
});
it.each(outcomeExamples.filter(([id]) => id === "V-022").map((example) => ({ code: example[1], example })))(
  "$code classifies the raw sign-in outcome with each optional field present, absent or null",
  ({ example }) => {
    const rule = RULES.find((r) => r.id === example[0]);
    if (!rule) throw Error(example[0]);
    for (const shape of signInShapes) {
      const message = JSON.stringify(shape);
      const response = shape.responseElements === "present" && shape.ConsoleLogin === "present";
      const refusal = response || shape.errorCode === "present" || shape.errorMessage === "present";
      for (const outcome of requestOutcomes) {
        const observed = observeOutcome(rule, example, outcome, shape);
        const titles = [...new Set(observed.map(({ title }) => title))];
        const expected =
          outcome === "refused" && refusal ? requestTitles["V-022"] : !response ? SIGN_IN_OUTCOME_UNKNOWN : undefined;
        if (expected) expect(titles, message).toEqual([expected]);
        else {
          expect(titles, message).toHaveLength(1);
          expect(titles, message).not.toContain(requestTitles["V-022"]);
          expect(titles, message).not.toContain(SIGN_IN_OUTCOME_UNKNOWN);
        }
        expect(
          observed.every((row) => Boolean(row.summary)),
          message,
        ).toBe(true);
      }
    }
  },
);
