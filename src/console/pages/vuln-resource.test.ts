import { describe, expect, it } from "vitest";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { resourceModel } from "../__fixtures__/vuln-detail.js";
import { HOSTILE } from "../__fixtures__/vulns.js";
import type { VulnDetailReader } from "../model/vuln-detail.js";
import { claimViolations, plainViolations, remnantViolations, screenText } from "../words/plain.js";
import { isHandle } from "./vuln-links.js";
import { resourceBody } from "./vuln-resource.js";

// the resource page. Knowledge state with its source and time and what that source can answer for, exposure and power
// with a way to the graph, units and matches, end of support and pending updates, history with the evidence that closed
// each match, and exceptions.

const NOW = Date.parse("2026-10-23T11:00:00Z");
const body = (m = resourceModel()) => resourceBody({ kind: "model", model: m }, m.handle, NOW);

describe("the resource page", () => {
  it("sends an unread exception list to Settings for verification", () => {
    const html = body({ ...resourceModel(), exceptions: [], exceptions_unread: true });
    expect(html).not.toContain("No exception is in force");
    expect(html).toContain("Exception coverage is unconfirmed");
    expect(html).toContain("/settings?tab=waits#exceptions");
  });
  it("says what it is and where, how its software is known and what that source can answer for", () => {
    const text = screenText(body());
    expect(text).toContain("instance in acct-A, eu-west-1");
    expect(text).toContain("Its operating system packages were listed by the instance.");
    expect(text).toContain("These were reported by the instance itself.");
    expect(text).toContain("Read by SSM inventory at 23 Oct 2026, 08:00 UTC, 3 hours ago.");
    expect(text).toContain("Debian and Ubuntu packages: can say a flaw does not apply");
    expect(text).toContain("Java libraries: can only say it reports none");
  });

  it("says exposure and power, and the records they stand on in plain words", () => {
    const html = body();
    expect(screenText(html)).toContain("It can be reached from the internet.");
    expect(screenText(html)).toContain("Its role can become an administrator, or reach something critical.");
    // A record is named as a record, its id whole in the title; no link to a page that does not show it.
    expect(html).toContain('<span class="mono" title="e/AAAAAAAAAAAA">record AAAAAAAAAAAA</span>');
    expect(html).not.toContain('<a href="/posture">');
  });

  it("says a function is reachable, and that the packages of the version its API runs were not confirmed", () => {
    const text = screenText(body(resourceModel({ exposure: { kind: "internet", reason: "targets_unread" } })));
    expect(text).toContain(
      "It can be reached from the internet. Its API may run a published version of the function, directly or through an alias. Warden did not confirm which packages that version holds, so the function counts as reachable.",
    );
    expect(text).not.toContain("What the load balancers point at");
  });

  it("lists the units it is in and its matches, linked to the advisory page", () => {
    const html = body();
    expect(html).toContain('href="/vulnerabilities?unit=0123abcd#u-0123abcd"');
    expect(html).toContain('href="/vulnerabilities/a/CVE-2026-12345"');
    // The console's one severity badge, then the band.
    expect(html).toContain('<span class="sev sev-critical">Critical</span> <a href="/vulnerabilities?unit=0123abcd');
  });

  it("lists end of support and pending AWS updates", () => {
    const text = screenText(body());
    expect(text).toContain(
      "Operating system end of life: standard support ends 1 Dec 2026; these dates are from the advisory feed.",
    );
    expect(text).toContain("Security patches are missing (4 patches).");
  });

  it("keeps the history: first seen, last seen affected, and the evidence that closed each match", () => {
    const text = screenText(body());
    expect(text).toContain("First seen 21 Oct 2026, 10:52 UTC. Still reported by the scanner.");
    expect(text).toContain(
      "Last seen affected 10 Sep 2026, 10:00 UTC. Fixed 11 Sep 2026, 10:00 UTC: it now runs a new version. It ran ‹3.0.1›; it now runs ‹3.0.5›.",
    );
    expect(text).toContain("Last seen affected 20 Aug 2026, 10:00 UTC. Can no longer see it (coverage lapsed).");
  });

  it("lists exceptions with the reason, signer and time left", () => {
    expect(screenText(body())).toContain("compensating control");
    expect(screenText(body(resourceModel({ exceptions: [] })))).toContain("No exception is in force for it.");
  });

  it("a resource that could not be read says why, never a clean result", () => {
    const m = resourceModel({
      knowledge: { state: "none", source: null, as_of_ms: null, reason: "inspector_off", reported_by: null },
      can_answer: [],
      exposure: null,
      power: null,
      matches: [],
    });
    const text = screenText(body(m));
    expect(text).toContain("Its software could not be read.");
    expect(text).toContain("Why not: inspector off.");
    expect(text).toContain("No source has read a list of its software.");
    expect(text).toContain("No exposure fact was kept for it.");
  });

  it("a hostile name stays fenced", () => {
    const html = body(resourceModel({ name: HOSTILE }));
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });

  it("speaks plain words", () => {
    const text = screenText(body());
    for (const g of [plainViolations(text, { keepers: 1 }), remnantViolations(text), claimViolations(text)])
      expect(g).toEqual([]);
  });
});

describe("the route", () => {
  const reader = (over: Partial<VulnDetailReader> = {}): VulnDetailReader => ({
    advisory: () => Promise.resolve(null),
    resource: (h) => Promise.resolve(h === "res-1" ? resourceModel() : null),
    products: () => Promise.resolve(null),
    where: () => Promise.resolve(null),
    ...over,
  });

  it("accepts a Warden handle and nothing else", () => {
    expect(isHandle("res-1")).toBe(true);
    expect(isHandle("e/AAAAAAAAAAAA")).toBe(true);
    expect(isHandle("i-0abc123")).toBe(false);
    expect(isHandle("../etc")).toBe(false);
    expect(isHandle("res-1<script>")).toBe(false);
  });

  it("serves the page, a 404 for a string that is no handle, and does not ask the reader for it", async () => {
    let asked = 0;
    const h = await consoleHarness();
    h.deps.vulnDetail = reader({
      resource: (handle) => {
        asked += 1;
        return Promise.resolve(handle === "res-1" ? resourceModel() : null);
      },
    });
    for (const who of [ALICE, VIEWER]) {
      const ok = await h.get(who, "/vulnerabilities/r/res-1");
      expect(ok.status, who).toBe(200);
      expect(ok.body).toMatch(/<main[^>]*>[\s\S]*<h1[ >]/);
    }
    const before = asked;
    expect((await h.get(ALICE, "/vulnerabilities/r/i-0abc123")).status).toBe(404);
    expect(asked).toBe(before);
    expect(screenText((await h.get(ALICE, "/vulnerabilities/r/res-9")).body)).toContain(
      "No running image, function or machine with that handle is known.",
    );
  });

  it("first run with no reader, could not be read when the reader throws", async () => {
    const h = await consoleHarness();
    expect(screenText((await h.get(ALICE, "/vulnerabilities/r/res-1")).body)).toContain(
      "No run has read your software yet",
    );
    h.deps.vulnDetail = reader({ resource: () => Promise.reject(new Error("down")) });
    expect(screenText((await h.get(ALICE, "/vulnerabilities/r/res-1")).body)).toContain("could not be read just now");
  });
});
