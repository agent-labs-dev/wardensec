import { expect, it } from "vitest";
import { sendToSection } from "./section-script.js";

const DATA = JSON.stringify({
  pages: { people: "/settings/people", rules: "/settings/rules" },
  rows: { "set-budget": "rules" },
  starts: [["k_", "people"]],
});

function sent(hash: string): string | null {
  let to: string | null = null;
  const replace = (href: string) => {
    to = href;
  };
  new Function("location", sendToSection(DATA))({ hash, replace });
  return to;
}

it("sends an old link to the section that holds its place now", () => {
  expect(sent("#people")).toBe("/settings/people#people");
  expect(sent("#set-budget-change")).toBe("/settings/rules#set-budget-change");
  expect(sent("#k_01")).toBe("/settings/people#k_01");
});

it("stays on the page for a place it does not know, whatever the link says", () => {
  for (const hash of ["", "#", "#nowhere", "#constructor", "#__proto__", "#toString-change", "#%", "#%E0%A4%A"])
    expect(sent(hash), hash).toBeNull();
});
