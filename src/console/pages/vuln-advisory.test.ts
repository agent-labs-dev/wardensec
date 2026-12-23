import { describe, expect, it } from "vitest";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { advisoryModel, fourAnswers } from "../__fixtures__/vuln-detail.js";
import { HOSTILE } from "../__fixtures__/vulns.js";
import type { VulnDetailReader } from "../model/vuln-detail.js";
import { claimViolations, plainViolations, remnantViolations, screenText } from "../words/plain.js";
import { advisoryBody, advisoryIdOf, advisoryQuestionId, canonicalLink } from "./vuln-advisory.js";

// the advisory page and "are we affected?". The four answers on fixtures, the fat-jar host among them; a hostile title
// stays fenced; the id is read by the grammar; the canonical link is computed from the id alone.

const reader = (over: Partial<VulnDetailReader> = {}): VulnDetailReader => ({
  advisory: (id) => Promise.resolve(id === "CVE-2026-12345" ? advisoryModel() : null),
  resource: () => Promise.resolve(null),
  products: () => Promise.resolve(null),
  where: () => Promise.resolve(null),
  ...over,
});

async function harness(r: VulnDetailReader | undefined) {
  const h = await consoleHarness();
  if (r !== undefined) h.deps.vulnDetail = r;
  return h;
}

const model = () => ({ kind: "model" as const, model: advisoryModel() });

describe("the four answers on fixtures", () => {
  const lists = (() => {
    const a = fourAnswers();
    if (a.state !== "computed") throw new Error("computed");
    return a.lists;
  })();

  it("puts each host in exactly one list, with the reason the answer rests on", () => {
    const names = (k: keyof typeof lists) => lists[k].map((l) => l.name);
    expect(names("affected")).toEqual(["i-vuln"]);
    expect(names("scanner_reports_none")).toEqual(["i-scanned"]);
    expect(names("could_not_tell").sort()).toEqual(["i-dark", "i-fatjar"]);
    expect(names("not_affected")).toEqual([]);
  });

  it("a fat jar on an SSM host is could not tell, never not affected, and the page says SSM lists operating system packages only", () => {
    const fat = lists.could_not_tell.find((l) => l.name === "i-fatjar");
    expect(fat?.why).toEqual({
      kind: "could_not_tell",
      reason: "ecosystem_not_listed",
      ecosystem: "maven",
      via: "ssm",
    });
    const text = screenText(advisoryBody(model(), "CVE-2026-12345"));
    expect(text).toContain("SSM lists operating system packages only; it does not list Java libraries.");
    expect(text).toContain("Could not tell: nothing could be read on it.");
    expect(text).toContain("Scanner reports none: Inspector scanned it after this advisory appeared");
  });

  it("an advisory with a matches-only answer lists what is affected and says it has not worked out the rest", () => {
    const m = advisoryModel({
      answers: { state: "matches_only", affected: lists.affected },
    });
    const html = advisoryBody({ kind: "model", model: m }, m.id);
    const text = screenText(html);
    expect(text).toContain("it has not worked out the other three answers");
    expect(text).toContain("Not affected: not worked out here");
    // Never an empty list in place of a list that was not computed.
    expect(html).not.toContain("Nothing.");
  });
});

describe("the page", () => {
  it("shows the id, trusted aliases, the dates, how likely and how used, the fixed versions with sources, and when it was learned", () => {
    const html = advisoryBody(model(), "CVE-2026-12345");
    const text = screenText(html);
    expect(text).toContain("CVE-2026-12345");
    expect(html).toContain('href="/vulnerabilities/a/GHSA-jfh8-c2jp-5v3q"');
    expect(text).toContain("Published 20 Oct 2026.");
    expect(text).toContain("First in the feed 21 Oct 2026.");
    expect(text).toContain("In CISA's known-exploited list since 21 Oct 2026.");
    expect(text).toContain("EPSS: 64 percent likely");
    expect(text).toContain("Exploit code listed by metasploit on 22 Oct 2026.");
    expect(text).toContain("Fixed in 2.15.0; named by OSV and GitHub.");
    expect(text).toContain("Warden learned of it at 21 Oct 2026, 09:30 UTC.");
    expect(text).toContain("It first matched something you run at 21 Oct 2026, 10:52 UTC.");
    for (const g of [plainViolations(text, { keepers: 1 }), remnantViolations(text), claimViolations(text)])
      expect(g).toEqual([]);
  });

  it("a hostile title stays fenced and inert", () => {
    const html = advisoryBody({ kind: "model", model: advisoryModel({ title: HOSTILE }) }, "CVE-2026-12345");
    expect(html).not.toContain("<img");
    expect(html).toContain("‹");
    expect(html).toContain("&lt;img");
  });

  it("a hostile resource name stays fenced in the answer lists", () => {
    const a = fourAnswers();
    if (a.state !== "computed") throw new Error("computed");
    const first = a.lists.affected[0];
    if (first === undefined) throw new Error("a line");
    const m = advisoryModel({
      answers: { state: "computed", lists: { ...a.lists, affected: [{ ...first, name: HOSTILE }] } },
    });
    const html = advisoryBody({ kind: "model", model: m }, m.id);
    expect(html).not.toContain("<img");
  });

  it("draws the demo label beside a fictional advisory", () => {
    const html = advisoryBody({ kind: "model", model: advisoryModel({ demo: true }) }, "CVE-2026-12345");
    expect(screenText(html)).toContain("CVE-2026-12345 fictional");
  });

  it("computes the canonical link from the id alone", () => {
    expect(canonicalLink("CVE-2026-12345")).toBe("https://nvd.nist.gov/vuln/detail/CVE-2026-12345");
    expect(canonicalLink("GHSA-jfh8-c2jp-5v3q")).toBe("https://github.com/advisories/GHSA-jfh8-c2jp-5v3q");
    expect(canonicalLink("RHSA-2026:1234")).toBe("https://access.redhat.com/errata/RHSA-2026:1234");
    expect(canonicalLink("WD-2026-0001")).toBeNull();
    const html = advisoryBody(model(), "CVE-2026-12345");
    expect(html).toContain('href="https://nvd.nist.gov/vuln/detail/CVE-2026-12345" rel="noopener noreferrer"');
  });

  it("says plainly where there is nothing to show: first run, not kept, unread", () => {
    expect(screenText(advisoryBody({ kind: "first_run" }, "CVE-2026-1"))).toContain(
      "No run has read your software yet",
    );
    expect(screenText(advisoryBody({ kind: "not_found" }, "CVE-2026-12345"))).toContain("this is not a clean result");
    expect(screenText(advisoryBody({ kind: "unread" }, "CVE-2026-12345"))).toContain("could not be read just now");
  });
});

describe("the id", () => {
  it("is read by the grammar: ids pass, free text does not", () => {
    expect(advisoryIdOf(" CVE-2026-12345 ")).toBe("CVE-2026-12345");
    expect(advisoryIdOf("cve-2026-12345")).toBe("CVE-2026-12345");
    expect(advisoryIdOf("GHSA-JFH8-C2JP-5V3Q")).toBe("GHSA-jfh8-c2jp-5v3q");
    expect(advisoryIdOf("php")).toBeNull();
    expect(advisoryIdOf("CVE-2026-12345 OR 1=1")).toBeNull();
    expect(advisoryIdOf("<script>")).toBeNull();
    expect(advisoryIdOf("x".repeat(100))).toBeNull();
  });

  it("reads a question's id only when it asks about the id", () => {
    expect(advisoryQuestionId("Are we affected by CVE-2026-12345?")).toBe("CVE-2026-12345");
    expect(advisoryQuestionId("CVE-2026-12345")).toBe("CVE-2026-12345");
    expect(advisoryQuestionId("Do we run anything hit by cve-2026-12345, please")).toBe("CVE-2026-12345");
    expect(advisoryQuestionId("What is happening?")).toBeNull();
    expect(advisoryQuestionId("Block them, see CVE-2026-12345 notes")).toBeNull();
  });
});

describe("the route", () => {
  it("serves the page for an approver and a viewer", async () => {
    const h = await harness(reader());
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/vulnerabilities/a/CVE-2026-12345");
      expect(res.status, who).toBe(200);
      expect(res.body).toContain("<title>Advisory CVE-2026-12345 · Warden AI</title>");
      expect(res.body).toMatch(/<main[^>]*>[\s\S]*<h1[ >]/);
      expect(res.body).toContain("Are we affected?");
    }
  });

  it("withholds advisory results when the scan state read fails", async () => {
    const h = await harness(reader());
    h.deps.vulnsState = () => Promise.reject(new Error("unread"));
    const page = await h.get(ALICE, "/vulnerabilities/a/CVE-2026-12345");
    expect(screenText(page.body)).toContain("could not be read just now");
    expect(page.body).not.toContain("i-vuln");
  });

  it("never asks the reader about a string the grammar refuses", async () => {
    let asked = 0;
    const h = await harness(
      reader({
        advisory: () => {
          asked += 1;
          return Promise.resolve(null);
        },
      }),
    );
    expect((await h.get(ALICE, "/vulnerabilities/a/php")).status).toBe(404);
    expect((await h.get(ALICE, "/vulnerabilities/a/CVE-26")).status).toBe(404);
    expect(asked).toBe(0);
  });

  it("draws first run with no reader, not kept for an unknown id, and could not be read when the reader throws", async () => {
    expect(
      screenText((await (await harness(undefined)).get(ALICE, "/vulnerabilities/a/CVE-2026-12345")).body),
    ).toContain("No run has read your software yet");
    const kept = await harness(reader());
    expect(screenText((await kept.get(ALICE, "/vulnerabilities/a/CVE-2026-99999")).body)).toContain(
      "this is not a clean result",
    );
    const down = await harness(reader({ advisory: () => Promise.reject(new Error("down")) }));
    expect(screenText((await down.get(ALICE, "/vulnerabilities/a/CVE-2026-12345")).body)).toContain(
      "could not be read just now",
    );
  });
});
