import { describe, expect, it } from "vitest";
import { PLAN_NAMES, planName, planNameHtml } from "./plans.js";

// The console's fixed plan display table (section 10). The plan id is free text inside a signed licence: it is shown,
// never read for a decision, and an id the table does not know is shown escaped.

describe("the plan display table", () => {
  it("names the four plan ids the website issues or has issued", () => {
    expect(planNameHtml("watch")).toBe("Watch");
    expect(planNameHtml("community")).toBe("Watch");
    expect(planNameHtml("defend-early")).toBe("Defend");
    expect(planNameHtml("defend")).toBe("Defend");
  });

  it("is exactly those four rows, frozen", () => {
    expect(Object.keys(PLAN_NAMES).sort()).toEqual(["community", "defend", "defend-early", "watch"]);
    expect(Object.isFrozen(PLAN_NAMES)).toBe(true);
  });

  it("shows any other id escaped, never as markup", () => {
    expect(planNameHtml("pro")).toBe("pro");
    expect(planNameHtml(`<img src=x onerror="a">`)).toBe("&lt;img src=x onerror=&quot;a&quot;&gt;");
    expect(planNameHtml("a‮b&c")).toBe("ab&amp;c");
    // Plain text for a line that is escaped where it is drawn.
    expect([planName("defend-early"), planName("R&D")]).toEqual(["Defend", "R&D"]);
  });

  it("does not match an id by prefix, case or inherited name", () => {
    for (const id of ["WATCH", "watch ", "Defend-early", "defend-early2", "toString", "__proto__", "constructor"]) {
      expect(planNameHtml(id), id).toBe(id);
    }
  });
});
