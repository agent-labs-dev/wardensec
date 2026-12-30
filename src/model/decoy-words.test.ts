import { expect, it } from "vitest";
import { EMBER_TITLES } from "../rules/clauses/V-045.js";
import { requestTitles } from "../rules/shared/request-titles.js";
import { DECOY_TITLES } from "./decoy-words.js";

it("knows a finding about a decoy by every title that the rule writes", () => {
  expect([...DECOY_TITLES].sort()).toEqual([...Object.values(EMBER_TITLES), requestTitles["V-045"]].sort());
});
