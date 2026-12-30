import { expect, it } from "vitest";
import { whereItLives } from "./where.js";

it("explains both ways a person can authorize Defend and the limit on automatic action", () => {
  const defend = whereItLives().answer.find((row) => row.title === "To defend (optional)");
  expect(defend?.text).toContain("only after a person signs that action or a standing order with a passkey");
  expect(defend?.text).toContain("automatically only within the limits of that order");
});
