import { expect, it } from "vitest";
import { RunId } from "../../model/primitives.js";
import type { QuickLook } from "../../model/quick-look.js";
import type { RuleSummaryRule } from "../../model/rule-summary.js";
import { manifestFor } from "../../state/__fixtures__/fakes.js";
import { saveQuickLook } from "../../state/quick-looks.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";

const scansAt = new Date("2026-09-12T10:00:00Z");
const evaluated: RuleSummaryRule = {
  rule: "V-003",
  source: "warden",
  version: null,
  ms: null,
  checks: [{ id: "V-003", outcome: "ran", unobserved_scopes: 0, findings_new: 2, findings_open: null }],
};

async function consoleWithLooks() {
  const h = await consoleHarness([], { empty: true });
  h.clock.now = scansAt;
  for (let i = 0; i < 6; i++) {
    const minute = 25 + 5 * i;
    const receipt: QuickLook = {
      schema_version: 1,
      mark: `2026-09-12T09:${minute}:00.000Z`,
      started: i === 0 ? "2026-09-12T09:30:24.000Z" : `2026-09-12T09:${minute}:01.000Z`,
      ended: i === 0 ? "2026-09-12T09:30:25.000Z" : `2026-09-12T09:${minute}:02.000Z`,
      late_seconds: i === 0 ? 324 : 1,
      outcome: i === 0 ? "partial" : "ok",
      reasons: i === 0 ? ["lane_incomplete"] : [],
      rules: i === 2 ? [] : [evaluated],
    };
    await saveQuickLook(h.state, receipt);
  }
  return h;
}

it("shows the change check result on both Rules views", async () => {
  const h = await consoleHarness([], { empty: true });
  h.clock.now = scansAt;
  const log = h.state.withProfile("log");
  const runId = RunId.parse("01M2AEN8G00000000000000000");
  await log.putManifest(
    manifestFor(runId, {
      instance_id: log.instance_id,
      profile: "log",
      started: "2026-09-12T09:20:00.000Z",
      finished: "2026-09-12T09:23:00.000Z",
    }),
  );
  await log.putRuleSummary(runId, { schema_version: 1, run_id: runId, rules: [evaluated] });
  const list = (await h.get(VIEWER, "/rules")).body;
  const rule = (await h.get(VIEWER, "/rules/V-003")).body;
  expect(list.match(/<tr><th scope="row"><code>V-003<\/code><\/th>.*?<\/tr>/s)?.[0]).toContain(
    "Change check · 12 Sep 2026, 09:20 UTC",
  );
  expect(rule.slice(rule.indexOf("<h2>Run history</h2>"))).toContain("Change check · 12 Sep 2026, 09:20 UTC");
});

it("shows only quick looks that evaluated the rule, newest first", async () => {
  const h = await consoleWithLooks();
  const rule = (await h.get(VIEWER, "/rules/V-003")).body;
  const history = rule.slice(
    rule.indexOf("<h2>Run history</h2>"),
    rule.indexOf("</section>", rule.indexOf("<h2>Run history</h2>")),
  );
  const times = [...history.matchAll(/Quick look · 12 Sep 2026, (\d\d:\d\d(?::\d\d)?) UTC/g)].map((m) => m[1]);
  expect(times).toEqual(["09:50", "09:45", "09:40", "09:30:25", "09:30:02"]);
});

it("lists six quick looks with recorded outcomes, rules checked, and what is recorded", async () => {
  const h = await consoleWithLooks();
  const page = (await h.get(VIEWER, "/runs")).body.split('id="quick-looks"')[1] ?? "";
  expect(page.match(/class="state st-COMPLETE"/g)).toHaveLength(3);
  expect(page).toContain('data-collapsed-count="3"');
  expect(page).toContain("(× 3)");
  expect(page.match(/class="state st-PARTIAL"/g)).toHaveLength(1);
  expect(page).toContain("<th>Rules checked</th>");
  expect(page).toContain("per-look input counts are not recorded");
  expect(page).toContain("<td>1 rule</td>");
  expect(page).toContain("<td>None recorded</td>");
});

it("names a partial quick look's reason and actual start delay", async () => {
  const h = await consoleWithLooks();
  const page = (await h.get(VIEWER, "/runs")).body;
  const row = page.match(/<tr><td>12 Sep 2026, 09:30:24 UTC.*?<\/tr>/s)?.[0];
  expect(row).toContain("not all read");
  expect(row).toContain("The live-event read did not complete. Started 324 s late.");
});

it("ERR-X21: opens the stopped-run remedy even when the scan never wrote a start marker", async () => {
  const h = await consoleHarness([], { empty: true });
  h.clock.now = scansAt;
  const runId = RunId.parse("01M2AEN8G00000000000000000");
  const observed = RunId.parse("01M2AEN8G00000000000000001");
  await h.state.putDied(
    {
      v: 1,
      run_id: runId,
      profile: "full",
      started: "2026-09-12T09:20:00.000Z",
      found_by: observed,
      cause: "evicted",
      job_found: true,
    },
    observed,
  );
  const page = await h.get(VIEWER, `/runs/${runId}`);
  expect(page.status).toBe(200);
  expect(page.body).toContain("The scanner was evicted.");
  expect(page.body).toContain("09:20 UTC");
  expect(page.body).not.toContain("<h2>What it found</h2>");
});
