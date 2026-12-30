import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { model } from "../__fixtures__/vulns.js";
import type { AdvisoryStatus, VulnReadState } from "../model/vulns.js";

// Vulnerabilities, through the console's own route, tells what the advisory fetch did: the status is attached to the
// scan's state on the way to the page. Home asks nothing of a person about it.

const text = (html: string) =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");

describe("the advisory fetch on Vulnerabilities", () => {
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
    // Nobody can finish anything about a refused list on Home, so it is no task there.
    expect(text((await h.get(ALICE, "/")).body)).not.toMatch(/advisory list/);
    // A scan that matched against a list: the refusal and the list it held.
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
