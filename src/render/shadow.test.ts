import { describe, expect, it } from "vitest";
import { dashboardInput, dashFid } from "./__fixtures__/dashboard.js";
import { dailyInput } from "./__fixtures__/digest.js";
import { renderDashboard } from "./dashboard.js";
import { DashboardInput } from "./dashboard-types.js";
import { renderDigest } from "./index.js";
import { shadowLine } from "./layouts.js";
import { neverPost } from "./neverPost.js";
import { DigestInput } from "./types.js";

const NOW = "2026-09-24T06:00:00.000Z";

function withRows(rows: NonNullable<DigestInput["rule_status"]>): DigestInput {
  return DigestInput.parse({ ...(dailyInput() as object), now: NOW, rule_status: rows });
}

describe("the digest's shadow line", () => {
  it("is absent when every rule posts and nothing changed", () => {
    expect(shadowLine(DigestInput.parse(dailyInput()))).toBeUndefined();
    expect(
      shadowLine(
        withRows([
          {
            rule_id: "V-041",
            status: "live",
            since: NOW,
            because: "seen",
            shadow_days: 7,
            fired: 3,
            reviewed: 0,
            marked_false: 0,
            precision: null,
          },
        ]),
      ),
    ).toBeUndefined();
  });

  it("says what a shadow rule would have fired, on which day of its window, and what changed today", () => {
    const line = shadowLine(
      withRows([
        {
          rule_id: "V-017a",
          status: "shadow",
          since: "2026-09-22T06:00:00.000Z",
          because: "introduced",
          shadow_days: 7,
          fired: 26,
          reviewed: 2,
          marked_false: 1,
          precision: 0.5,
        },
        {
          rule_id: "V-022",
          status: "live",
          since: NOW,
          because: "promoted",
          shadow_days: 7,
          fired: 4,
          reviewed: 0,
          marked_false: 0,
          precision: null,
          changed: "promoted",
        },
        {
          rule_id: "V-041",
          status: "shadow",
          since: NOW,
          because: "demoted",
          shadow_days: 7,
          fired: 9,
          reviewed: 4,
          marked_false: 3,
          precision: 0.25,
          changed: "demoted",
        },
      ]),
    );
    expect(line).toBe(
      "shadow: V-017a would have fired 26 rows (day 3 of 7, 2 reviewed, 1 marked false) · V-022 now posts (7 days in shadow, 4 rows standing, nothing reviewed) · V-041 back in shadow (3 of 4 reviewed rows were marked false)",
    );
  });

  it("renders through the never-post gate", () => {
    const input = withRows([
      {
        rule_id: "V-017a",
        status: "shadow",
        since: NOW,
        because: "policy",
        shadow_days: 7,
        fired: 1,
        reviewed: 0,
        marked_false: 0,
        precision: null,
      },
    ]);
    const r = renderDigest(input);
    if (!r.ok) throw new Error(JSON.stringify(r.violations));
    expect(neverPost(input, { doc: r.doc, messages: r.messages })).toEqual([]);
    expect(r.messages.map((m) => JSON.stringify(m)).join("\n")).toContain("held by policy");
  });
});

describe("the never-post gate on shadow rows", () => {
  it("SHADOW_ITEM: a shadow row can never be an item", () => {
    const input = DigestInput.parse(dailyInput());
    const r = renderDigest(input);
    if (!r.ok) throw new Error(JSON.stringify(r.violations));
    const item = input.items.find((i) => i.finding.state === "NEW");
    if (item === undefined) throw new Error("fixture");
    item.finding.state = "SHADOW";
    expect(neverPost(input, { doc: r.doc, messages: r.messages }).map((v) => v.code)).toContain("SHADOW_ITEM");
  });
});

describe("the board's shadow section", () => {
  it("lists the rules in shadow with their standing and every SHADOW row, on the index and the run page", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.state === "NEW");
    if (seed === undefined) throw new Error("fixture has a NEW row");
    input.findings.push({ ...seed, fid: dashFid(91), state: "SHADOW", rule_id: "V-017a" });
    input.rules = [
      {
        rule_id: "V-017a",
        status: "shadow",
        since: input.generated_at,
        because: "introduced",
        shadow_days: 7,
        fired: 1,
        reviewed: 0,
        marked_false: 0,
        precision: null,
      },
      {
        rule_id: "V-041",
        status: "live",
        since: input.generated_at,
        because: "seen",
        shadow_days: 7,
        fired: 5,
        reviewed: 0,
        marked_false: 0,
        precision: null,
      },
    ];
    const { index, run } = renderDashboard(DashboardInput.parse(input));
    for (const page of [index, run]) {
      expect(page).toContain("<h2>Would have fired (shadow)</h2>");
      expect(page).toContain("V-017a: would have fired 1 row (day 1 of 7, nothing reviewed yet)");
      expect(page).not.toContain("V-041: would have fired");
      expect(page).toContain(dashFid(91));
    }
  });

  it("says nothing when every rule posts", () => {
    const { index } = renderDashboard(DashboardInput.parse(dashboardInput()));
    expect(index).not.toContain("Would have fired");
  });
});
