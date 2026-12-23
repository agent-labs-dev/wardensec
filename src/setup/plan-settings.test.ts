import { describe, expect, it } from "vitest";
import type { PlanAct } from "./go.js";
import { planSettingChanges, planSettings, templateNoEcho } from "./plan-settings.js";

const act = (committed: Record<string, string>): PlanAct =>
  ({ id: "A11e", committed, derived: [] }) as unknown as PlanAct;
const template = (body: string) => new TextEncoder().encode(`AWSTemplateFormatVersion: '2010-09-09'\n${body}`);

describe("the settings a plan-changed refusal names", () => {
  it("names a changed parameter with both values, and a secret one by name only", () => {
    const hidden = new Set(["FounderEmail"]);
    const approved = planSettings([act({ FootprintSize: "standard", FounderEmail: "a@example.com" })], () => hidden);
    const now = planSettings([act({ FootprintSize: "large", FounderEmail: "b@example.com" })], () => hidden);
    expect(JSON.stringify(approved)).not.toContain("a@example.com");
    expect(planSettingChanges(JSON.stringify(approved), now)).toEqual([
      "  A11e FootprintSize: approved standard, this plan large",
      "  A11e FounderEmail changed (its value is not shown)",
    ]);
    expect(planSettingChanges(JSON.stringify(approved), approved)).toEqual([]);
  });

  it("keeps only registry parameters, hides every value of an unread template, and reads nothing it cannot parse", () => {
    const all = planSettings([act({ FootprintSize: "standard", NotRegistered: "x" })], () => "all");
    expect(Object.keys(all.A11e ?? {})).toEqual(["FootprintSize"]);
    expect(all.A11e?.FootprintSize?.value).toBeUndefined();
    expect(planSettingChanges(null, all)).toEqual([]);
    expect(planSettingChanges("{not json", all)).toEqual([]);
    expect(templateNoEcho(undefined)).toBe("all");
    expect(
      templateNoEcho(
        template("Parameters:\n  Secret:\n    Type: String\n    NoEcho: true\n  Plain:\n    Type: String\n"),
      ),
    ).toEqual(new Set(["Secret"]));
  });
});
