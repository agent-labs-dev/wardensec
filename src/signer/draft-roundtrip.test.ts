import { expect, it } from "vitest";
import { fillDraftForm } from "./__fixtures__/draft-roundtrip.js";

const form = (controls: string) => `<form method="post" action="/authority/defend.enable/draft">${controls}</form>`;

it("refuses a draft form with no intent", () => {
  expect(() => fillDraftForm(form('<input name="note">'), "defend.enable", { note: "Enable." })).toThrow(/intent/);
});

it("refuses selecting an option the form never offered", () => {
  expect(() =>
    fillDraftForm(
      form(
        '<input type="hidden" name="intent" value="issued"><select name="tier"><option value="one">One</option></select>',
      ),
      "defend.enable",
      { tier: "two" },
    ),
  ).toThrow(/tier/);
});

it("posts successful controls using the rendered defaults", () => {
  const markup = form(
    [
      '<input type="hidden" name="intent" value="issued&amp;bound">',
      '<input type="checkbox" name="flag" value="checked" checked>',
      '<input type="checkbox" name="flag" value="excluded">',
      '<input type="checkbox" name="ignored" checked disabled>',
      '<select name="tier"><option value="one">One</option><option value="two" selected>Two</option></select>',
      '<textarea name="note">First line\nSecond line</textarea>',
      '<button type="submit" name="submit" value="review">Review</button>',
      '<button type="submit" name="submit" value="different">Different</button>',
    ].join(""),
  );
  expect(fillDraftForm(markup, "defend.enable", {})).toEqual({
    intent: "issued&bound",
    flag: "checked",
    tier: "two",
    note: "First line\r\nSecond line",
    submit: "review",
  });
});
