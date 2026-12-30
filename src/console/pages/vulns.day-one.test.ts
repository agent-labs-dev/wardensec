import { describe, expect, it } from "vitest";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { model } from "../__fixtures__/vulns.js";
import type { VulnReadState, VulnUnmatchedReason } from "../model/vulns.js";
import { screenText } from "../words/plain.js";
import { VULN_PAGE_WORDS } from "../words/vulns.js";

// A day-one install: its first full scan ran before the owner's first signature, so the newest full scan matched no
// software. Every Vulnerabilities page says that state in the one sentence Now and Health print, with why and when the
// next full scan starts, and never "could not be read". A failed read says what and since when; a matched scan on an
// out-of-date advisory list says how old the list is.

const SCAN = Date.parse("2026-11-12T15:50:00.000Z");
const NOW = Date.parse("2026-11-12T16:10:00.000Z");
const NEXT = Date.parse("2026-11-13T06:00:00.000Z");

const unmatched = (reason: VulnUnmatchedReason, next: number | null = NEXT): VulnReadState => ({
  kind: "unmatched",
  reason,
  scan_ms: SCAN,
  next_scan_ms: next,
});

// The detail reader a matched scan answers through: on these states the pages must never reach it.
const throwingDetail = {
  advisory: () => Promise.reject(new Error("unmatched: before_first_signature")),
  resource: () => Promise.reject(new Error("unmatched: before_first_signature")),
  products: () => Promise.reject(new Error("unmatched: before_first_signature")),
  where: () => Promise.reject(new Error("unmatched: before_first_signature")),
};

async function dayOne(state: VulnReadState) {
  const h = await consoleHarness();
  h.clock.now = new Date(NOW);
  h.deps.vulnsState = () => Promise.resolve(state);
  // The page reader over the same state, as `warden console` wires it: a throw for every state but a model.
  h.deps.vulns = () =>
    state.kind === "model"
      ? Promise.resolve(state.model)
      : state.kind === "first_run"
        ? Promise.resolve(null)
        : Promise.reject(new Error(state.kind));
  h.deps.vulnDetail = throwingDetail;
  return h;
}

const PAGES = [
  "/vulnerabilities",
  "/vulnerabilities/a/CVE-2026-0001",
  "/vulnerabilities/r/res-1",
  "/vulnerabilities/where",
];

async function texts(state: VulnReadState): Promise<string[]> {
  const h = await dayOne(state);
  const out: string[] = [];
  for (const path of PAGES) {
    const res = await h.get(VIEWER, path);
    expect(res.status, path).toBe(200);
    out.push(screenText(res.body));
  }
  return out;
}

describe("a day-one install's Vulnerabilities pages say the scan's state", () => {
  it("show source answers while matching is unavailable", async () => {
    const base = {
      scope: { account: "123456789012", region: "eu-west-1" },
      read_complete: true,
      resources_seen: 0,
      resources_with_list: {},
      gaps: [],
    };
    const h = await dayOne({
      kind: "unmatched",
      reason: "feed_not_fetched",
      scan_ms: SCAN,
      next_scan_ms: NEXT,
      source_reads: {
        at: new Date(SCAN).toISOString(),
        receipts: [
          { ...base, source: "inspector", state: "not_enabled" },
          { ...base, source: "ssm", state: "read", resources_seen: 3 },
          ...["us-east-1", "us-west-1", "eu-west-1"].map((region) => ({
            ...base,
            source: "ecr" as const,
            scope: { ...base.scope, region },
            state: "not_enabled" as const,
          })),
        ],
      },
    });
    const page = await h.get(VIEWER, "/vulnerabilities");
    expect(page.status).toBe(200);
    const sourceSection = page.body.split('id="source-reads"')[1]?.split("</section>")[0] ?? "";
    expect(sourceSection.match(/<th scope="row">/g)).toHaveLength(5);
    expect(screenText(sourceSection)).toContain("Amazon Inspector Disabled in eu-west-1");
    expect(screenText(sourceSection)).toContain("Systems Manager Read 3 resources in eu-west-1");
    expect(sourceSection).toContain("Disabled in 3 regions");
    expect(sourceSection).not.toContain("scan receipt");
    expect(screenText(page.body)).toContain("not a clean result");
    expect(screenText(page.body)).not.toContain("did not finish");
  });
  it("offers pending searches without a retry or a second explanation while the feed loads", async () => {
    const h = await dayOne(unmatched("feed_not_fetched"));
    h.deps.advisoryStatus = async () => null;
    for (const path of ["/vulnerabilities/where", "/vulnerabilities/search"]) {
      const response = await h.get(VIEWER, path);
      expect(response.status).toBe(200);
      expect(response.body).toContain('disabled aria-describedby="search-ready"');
      expect(response.body).not.toContain("Retry inventory");
    }
    const page = await h.get(VIEWER, "/vulnerabilities");
    expect(page.body).not.toContain("Advisory list has not been loaded yet.");
    expect(page.body).toContain("found no advisory list downloaded yet");
  });

  it("before the first signature: not matched yet, why, and when the next full scan starts, on every page", async () => {
    for (const text of await texts(unmatched("before_first_signature"))) {
      expect(text).toContain(
        "Your software has not been matched against known flaws yet, so this is not a clean result.",
      );
      expect(text).toContain("The newest full scan, of 12 Nov 2026, 15:50 UTC, ran before your first signature");
      expect(text).toContain("the next one starts at 06:00 UTC tomorrow");
      expect(text).not.toContain("could not be read");
    }
  });

  it("each recorded reason is said in its own words, never as a failed read", async () => {
    const reasons: VulnUnmatchedReason[] = [
      "matching_now",
      "release_unverified",
      "feed_not_fetched",
      "feed_rejected",
      "feed_unread",
      "not_matched",
    ];
    for (const reason of reasons) {
      const [page] = await texts(unmatched(reason, null));
      expect(page, reason).toContain("not a clean result");
      expect(page, reason).not.toContain("could not be read");
      expect(page, reason).not.toContain(VULN_PAGE_WORDS.unread);
    }
  });

  it("a read that failed names what and since when, once on the page", async () => {
    const state: VulnReadState = { kind: "unread", part: "results", since_ms: NOW - 5 * 60_000 };
    for (const text of await texts(state)) {
      expect(text).toContain(
        "Warden could not read the vulnerability results of the newest full scan since 16:05 UTC today, so this is not a clean result.",
      );
      expect(text).not.toContain("just now");
    }
  });

  it("no full scan yet is the first-run line, not a sentence about a scan", async () => {
    const [page] = await texts({ kind: "first_run" });
    expect(page).toContain(VULN_PAGE_WORDS.first_run);
    expect(page).not.toContain("not a clean result");
  });

  it("a matched scan on an out-of-date list says since when the list is out of date", async () => {
    const m = model({ knowledge: { as_of_ms: Date.parse("2026-11-06T18:00:00.000Z"), stale: true } });
    const h = await dayOne({ kind: "model", model: m });
    const text = screenText((await h.get(ALICE, "/vulnerabilities")).body);
    expect(text).toContain(
      "The advisory list Warden matched against is out of date since 6 Nov 2026, 18:00 UTC: no newer signed list has reached this install.",
    );
    expect(text).not.toContain(VULN_PAGE_WORDS.knowledge_stale);
  });

  it("a matched scan on a current list draws the page and no state sentence", async () => {
    const h = await dayOne({ kind: "model", model: model({ knowledge: { as_of_ms: NOW - 60_000, stale: false } }) });
    const text = screenText((await h.get(ALICE, "/vulnerabilities")).body);
    expect(text).not.toContain("not a clean result");
    expect(text).not.toContain("out of date");
  });
});
