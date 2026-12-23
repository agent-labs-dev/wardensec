import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import { DELTA_CHANGES } from "../../authority/kernel/trust.js";
import type { ReleaseTrust } from "../../release/posture.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { K1, Ledger, newKey } from "./__fixtures__/authority.js";
import { affectedRulesHtml, DELTA_WORDS, releaseBody } from "./release.js";

// the Release page shows the delta the kernel computed, in words, how long adoption waits, and drafts `release.adopt`
// naming exactly the release this console runs and its own trust hashes.

// The harness genesis names release "a"*64 with kernel "b"*64.
const GENESIS_RELEASE = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
const NEWER = { version: "1.0.1", release_sha256: "d".repeat(64), kernel_sha256: "c".repeat(64) };

function folded(release: { release_sha256: string; kernel_sha256: string }) {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const at = (): FoldState => fold(L.input({ trust: { models: [], release } }), L.now());
  return { L, at };
}

describe("the Release page", () => {
  it("has words for every change the kernel can name", () => {
    for (const c of DELTA_CHANGES) expect(DELTA_WORDS[c]).toBeTruthy();
  });

  it("names the launcher evidence when this console runs the adopted release", () => {
    const { at } = folded(GENESIS_RELEASE);
    const body = releaseBody({ state: at(), running: { version: "1.0.0", ...GENESIS_RELEASE }, signing: null });
    expect(body).toContain("The release verified by this console’s launcher matches the ledger’s adopted release.");
    expect(body).not.toContain("<form");
  });

  it("sets the running, the adopted and the latest signed release in one table, fingerprints shortened", () => {
    const { at } = folded(GENESIS_RELEASE);
    const stockedRelease = (seq: number, channel: "stable" | "candidate", sha: string, version: string) =>
      ({
        version,
        release_sha256: sha,
        kernel_sha256: "b".repeat(64),
        seq,
        channel,
        files: new Map(),
        schema: {},
      }) as never;
    const running = { version: "1.0.0", ...GENESIS_RELEASE };
    const same = releaseBody({
      state: at(),
      running,
      signing: null,
      stocked: {
        read_at_ms: Date.UTC(2026, 10, 19, 13, 41),
        running,
        refused: [],
        releases: [stockedRelease(5, "stable", "a".repeat(64), "1.0.0")],
      },
    });
    expect(same).toContain("Latest signed release on offer");
    expect(same).toContain("1.0.0 (sequence 5): the release verified by this console’s launcher.");
    expect(same).toContain("Release bucket read 19 Nov 2026, 13:41 UTC.");
    // The fingerprint is short on the page and whole behind its Copy button, never printed twice in running prose.
    expect(same).toContain(
      '<span class="mono" title="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">aaaaaaaaaaaa</span>',
    );
    expect(same).not.toContain("Roll back");
    // A newer candidate is named, never offered.
    const newer = releaseBody({
      state: at(),
      running,
      signing: null,
      stocked: {
        running,
        refused: [],
        releases: [
          stockedRelease(7, "candidate", "e".repeat(64), "1.0.2-rc.1"),
          stockedRelease(5, "stable", "a".repeat(64), "1.0.0"),
        ],
      },
    });
    expect(newer).toContain("1.0.2-rc.1 (sequence 7): a candidate release: it is named, never offered here.");
    // With no reader, or a failed one, the row says it was not read: never that nothing is newer.
    expect(releaseBody({ state: at(), running, signing: null })).toContain(
      "Not read: this console cannot list the release bucket",
    );
    expect(releaseBody({ state: at(), running, signing: null, stocked: null })).toContain(
      "Not read: the releases loaded",
    );
  });

  it("shows a widening delta in words, the 24-hour wait, and no form without an approver", () => {
    const { at } = folded({ release_sha256: NEWER.release_sha256, kernel_sha256: NEWER.kernel_sha256 });
    const s = at();
    expect(s.trust.current).toBe(false);
    const body = releaseBody({ state: s, running: NEWER, signing: null });
    expect(body).toContain("24 hours after approval");
    expect(body).not.toContain("<form");
  });

  it("drafts release.adopt for an approver, naming this release and its trust", async () => {
    const t = folded({ release_sha256: NEWER.release_sha256, kernel_sha256: NEWER.kernel_sha256 });
    const h = await consoleHarness();
    h.clock.now = new Date(t.L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(t.at()),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      release: NEWER,
    };
    // the Release page is Install › Version now (/release redirects there).
    expect((await h.get(ALICE, "/release")).headers.location).toBe("/install#version");
    const page = await h.get(ALICE, "/install/reference/version");
    const m = /<form method="post" action="\/authority\/release\.adopt\/draft">([\s\S]*?)<\/form>/.exec(page.body);
    expect(m).not.toBeNull();
    const fields: Record<string, string> = { note: "Upgrade reviewed." };
    for (const i of (m?.[1] ?? "").matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
      fields[i[1] ?? ""] = (i[2] ?? "").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
    }
    const parsed = JSON.parse(fields.fields ?? "{}");
    expect(parsed).toMatchObject(NEWER);
    expect(parsed.trust).toEqual(t.at().trust.own);
    const review = await h.post(ALICE, "/authority/release.adopt/draft", fields);
    expect(review.status).toBe(200);
    // A viewer sees the delta and no form.
    expect((await h.get(VIEWER, "/install")).body).not.toContain("release.adopt/draft");
  });
});

// the Release page shows the class and custody of every key behind the running release, the require line, and each
// pending release with the time from which it may be adopted. Posture, not a finding.
const TRUST: ReleaseTrust = {
  rootSerial: 2,
  thresholds: { root: 2, release: 2 },
  require: null,
  distinctCustody: true,
  delayHours: 24,
  keys: [
    { kid: "wdr-00000000000000a1", role: "root", class: "software", custody: "vault-a" },
    { kid: "wdr-00000000000000a2", role: "root", class: "software", custody: "kms-1" },
    { kid: "wdr-00000000000000b1", role: "release", class: "software", custody: "vault-a" },
    { kid: "wdr-00000000000000b2", role: "release", class: "security_key", custody: "kms-1" },
  ],
  signers: [
    { kid: "wdr-00000000000000b1", class: "software", custody: "vault-a" },
    { kid: "wdr-00000000000000b2", class: "security_key", custody: "kms-1" },
  ],
  pending: [{ name: "v1.1.0", seq: 2, adoptableFrom: "2027-03-02T00:00:00Z" }],
};

describe("the Release page's release trust (B4.2)", () => {
  it("lists each key once with class, custody and signing status", () => {
    const { at } = folded(GENESIS_RELEASE);
    const body = releaseBody({
      state: at(),
      running: { version: "1.0.0", ...GENESIS_RELEASE },
      signing: null,
      trust: TRUST,
    });
    const table = body.match(/<table class="release-keys">[\s\S]*?<\/table>/)?.[0] ?? "";
    expect(table.match(/<th scope="row">/g)).toHaveLength(4);
    expect(table).toContain(
      "wdr-00000000000000b1</code></th><td>release</td><td>software key</td><td>vault-a</td><td>Signed",
    );
    expect(table).toContain(
      "wdr-00000000000000b2</code></th><td>release</td><td>security key</td><td>kms-1</td><td>Signed",
    );
    expect(body).toContain("this root does not require security keys");
    expect(body).toContain("2 release signatures counted · 2 required");
    expect(body.match(/no proof of where it lives/g)).toHaveLength(1);
    expect(body).toContain("release v1.1.0 seq 2 pending: adoptable from 2027-03-02T00:00:00Z");
    // Posture, never a finding: no adopt form appears because of it.
    expect(body).not.toContain("<form");
  });

  it("says when it cannot show the keys behind the running release", () => {
    const { at } = folded(GENESIS_RELEASE);
    const body = releaseBody({ state: at(), running: null, signing: null, trust: null });
    expect(body).toContain("The keys behind the running release were not given to this console");
  });

  it("reaches the page through the console's authority deps", async () => {
    const t = folded(GENESIS_RELEASE);
    const h = await consoleHarness();
    h.clock.now = new Date(t.L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(t.at()),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
      release: { version: "1.0.0", ...GENESIS_RELEASE },
      releaseTrust: () => Promise.resolve(TRUST),
    };
    const page = await h.get(VIEWER, "/install/reference/version");
    expect(page.body).toContain("release v1.1.0 seq 2 pending: adoptable from 2027-03-02T00:00:00Z");
  });
});

// the Adopt card names the written rules a release's field changes reach.
describe("release page: written rules a release affects", () => {
  it("names each customer and pack rule, says nothing when unknown, and says none when none", () => {
    expect(affectedRulesHtml(undefined)).toBe("");
    expect(affectedRulesHtml(null)).toBe("");
    expect(affectedRulesHtml({ customer: [], pack: [] })).toContain("No written rule reads a field");
    const html = affectedRulesHtml({ customer: ["CR-001", "CR-004"], pack: ["P-007"] });
    expect(html).toContain("your rules CR-001, CR-004; pack rules P-007");
    const { at } = folded({ release_sha256: NEWER.release_sha256, kernel_sha256: NEWER.kernel_sha256 });
    const body = releaseBody({
      state: at(),
      running: NEWER,
      signing: null,
      affected_rules: { customer: ["CR-001"], pack: [] },
    });
    expect(body).toContain("your rules CR-001");
  });
});
