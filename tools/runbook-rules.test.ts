import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { loadTemplates } from "../src/rules/templates.js";

// A finding links to the runbook its remediation template names. A reader who lands on a page that never mentions the
// rule has no first step, so every rule a template serves must be named on that template's page.
const RUNBOOKS = fileURLToPath(new URL("../runbooks/", import.meta.url));

it("names every rule on the runbook its findings link to", () => {
  const missing: string[] = [];
  let checked = 0;
  for (const [id, template] of Object.entries(loadTemplates().templates)) {
    const page = readFileSync(join(RUNBOOKS, `${id}.md`), "utf8");
    for (const rule of template.for) {
      if (!rule.startsWith("V-")) continue;
      checked++;
      // V-014 is not named by V-014a: the id ends where the letters and digits do.
      if (!new RegExp(`${rule}(?![0-9a-z])`).test(page)) missing.push(`${id}: ${rule}`);
    }
  }
  expect(missing).toEqual([]);
  expect(checked).toBeGreaterThan(40);
});
