import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { model } from "../__fixtures__/vulns.js";
import type { AdvisoryStatus, VulnReadState } from "../model/vulns.js";
import { NOW_FEED_WORDS } from "../words/now-scan.js";

// Vulnerabilities and Now, through the console's own routes, tell what the advisory fetch did: the status is attached
// to the scan's state on the way to each page.

const text = (html: string) =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");

describe("the advisory fetch on Vulnerabilities and Now", () => {
  it("carries the refusal in place of 'no advisory list downloaded yet'", async () => {
    const h = await consoleHarness();
    const now = h.clock.now.getTime();
    const refused: AdvisoryStatus = {
      last_fetch_ms: null,
      source: null,
      delegation_until_ms: null,
      failing_since_ms: now - 90 * 60_000,
      last_error: "rejected",
      last_attempt_ms: now - 5 * 60_000,
      mode: "live",
      rejected: { kind: "head", check: "delegation_span", since_ms: now - 90 * 60_000 },
    };
    const state: VulnReadState = {
      kind: "unmatched",
      reason: "feed_not_fetched",
      scan_ms: now - 60 * 60_000,
      next_scan_ms: null,
    };
    h.deps.vulnsState = () => Promise.resolve(state);
    h.deps.advisoryStatus = () => Promise.resolve(refused);
    h.deps.live = new DemoScenario("quiet", { wall: () => now });
    const vulns = text((await h.get(ALICE, "/vulnerabilities")).body);
    expect(vulns).toContain("Warden has tried to fetch the advisory list every 15 minutes since");
    expect(vulns).not.toContain("no advisory list downloaded yet");
    // Home says it in one line under Needs you, never in a fold, and counts it among what needs the person.
    const home = (await h.get(ALICE, "/")).body;
    const needs = home.slice(home.indexOf('data-sect="needs"'));
    expect(text(needs.slice(0, needs.indexOf("</section>")))).toContain(NOW_FEED_WORDS.failing);
    expect(needs.slice(0, needs.indexOf(NOW_FEED_WORDS.failing.slice(0, 30)))).not.toContain("<details");
    expect(text(home)).not.toContain("no advisory list downloaded yet");
    // A scan that matched against a list: the refusal and the list it held, on both pages.
    const matched: VulnReadState = {
      kind: "model",
      model: model({ knowledge: { as_of_ms: now - 7 * 86_400_000, stale: false } }),
    };
    h.deps.vulnsState = () => Promise.resolve(matched);
    const page = text((await h.get(ALICE, "/vulnerabilities")).body);
    expect(page).toContain("Warden has tried to fetch the advisory list every 15 minutes since");
    expect(page).toContain("Meanwhile Warden matches your software against the list it holds, as of");
    h.deps.vulnsState = () => Promise.resolve(state);
    // Inverted: with no status read, the scan's own sentence stands.
    h.deps.advisoryStatus = () => Promise.resolve(null);
    expect(text((await h.get(ALICE, "/vulnerabilities")).body)).toContain("no advisory list downloaded yet");
  });
});
