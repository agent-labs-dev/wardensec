import { expect, it } from "vitest";
import { whereHtml } from "../console/pages/install.js";
import { ACTION_WORDS } from "../defend/words.js";
import { escHtml } from "../render/escape.js";
import { whereItLives, whereItLivesLines } from "./where.js";

const TITLE = "To defend (optional)";
const ENDS =
  "Most actions undo themselves when their time ends unless a person renews them; removed snapshot or image sharing stays off.";

it("says which Defend actions end by themselves the same way on the page and in plain text", () => {
  const answer = whereItLives().answer.find((a) => a.title === TITLE);
  expect(answer?.text.endsWith(ENDS)).toBe(true);
  const page = whereHtml(null, true, new Set(["hub"]), "us-east-1");
  expect(page).toContain(escHtml(ENDS));
  const plain = whereItLivesLines(whereItLives(), 100).join(" ").replace(/\s+/g, " ");
  expect(plain).toContain(ENDS);
  for (const said of [page, plain]) expect(said).not.toMatch(/each action undoes itself|tries to undo the action/i);
});

it("names the actions whose own words say that nothing brings them back", () => {
  const stays = Object.entries(ACTION_WORDS)
    .filter(([, w]) => w.undo.includes("does not come back by itself"))
    .map(([act]) => act);
  expect(stays.sort()).toEqual(["aws.ec2.image.unshare", "aws.ec2.snapshot.unshare"]);
});
