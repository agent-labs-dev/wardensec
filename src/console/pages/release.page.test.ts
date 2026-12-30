import { describe, expect, it } from "vitest";
import { type DecisionView, type FoldState, fold } from "../../authority/kernel/fold.js";
import { DELTA_CHANGES } from "../../authority/kernel/trust.js";
import type { GateCode } from "../../gate/codes.js";
import type { AdoptionJournalView } from "../../gate/journal.js";
import { sha256Hex } from "../../model/primitives.js";
import type { ReleaseTrust } from "../../release/posture.js";
import { BUILT_IN_ROOT_SHA256 } from "../../release/root-pin.js";
import { escHtml } from "../../render/escape.js";
import { HOUR, type Placed, secondApprover } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import type { ConsoleStack, StockedRead, StockedRelease } from "../stocked-releases.js";
import { ADOPTION_WORDS, adoptionWords } from "../words/install.js";
import { plainViolations } from "../words/plain.js";
import { VERSION_WORDS } from "../words/version.js";
import { DAY, K1, Ledger, MIN, newKey } from "./__fixtures__/authority.js";
import { adoptionHtml } from "./install.js";
import { affectedRulesHtml, DELTA_WORDS, releaseBody } from "./release.js";

// the Release page shows the delta the kernel computed, in words, how long adoption waits, and drafts `release.adopt`
// naming exactly the release this console runs and its own trust hashes.

// The harness genesis names release "a"*64 with kernel "b"*64.
const GENESIS_RELEASE = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
const NOW = Date.UTC(2026, 10, 19, 13, 45);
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
    const body = releaseBody({
      state: at(),
      now_ms: NOW,
      running: { version: "1.0.0", ...GENESIS_RELEASE },
      signing: null,
    });
    expect(body).toContain(
      "The release verified by this console’s launcher matches the signed record’s adopted release.",
    );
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
      now_ms: NOW,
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
      now_ms: NOW,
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
    expect(releaseBody({ state: at(), now_ms: NOW, running, signing: null })).toContain(
      "Not read: this console cannot list the release bucket",
    );
    expect(releaseBody({ state: at(), now_ms: NOW, running, signing: null, stocked: null })).toContain(
      "Not read: the releases loaded",
    );
  });

  it("shows a widening delta in words, the 24-hour wait, and no form without an approver", () => {
    const { at } = folded({ release_sha256: NEWER.release_sha256, kernel_sha256: NEWER.kernel_sha256 });
    const s = at();
    expect(s.trust.current).toBe(false);
    const body = releaseBody({ state: s, now_ms: NOW, running: NEWER, signing: null });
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
      stocked: () =>
        Promise.resolve({
          running: NEWER,
          refused: [],
          index_expires: new Date(t.L.t + 86_400_000).toISOString(),
          releases: [
            {
              ...NEWER,
              seq: 2,
              channel: "stable" as const,
              files: new Map<string, string>(),
              schema: { authority: 1, config: 1, ledger: 1, state: 1 },
            },
          ],
        }),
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
      now_ms: NOW,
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
    const body = releaseBody({ state: at(), now_ms: NOW, running: null, signing: null, trust: null });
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
      now_ms: NOW,
      running: NEWER,
      signing: null,
      affected_rules: { customer: ["CR-001"], pack: [] },
    });
    expect(body).toContain("your rules CR-001");
  });
});

describe("release page: the return to the release adopted before", () => {
  const stores = (n: number) => ({ authority: n, config: n, ledger: n, state: n });
  const loaded = (version: string, seq: number, ref: typeof GENESIS_RELEASE): StockedRelease => ({
    version,
    ...ref,
    seq,
    channel: "stable",
    files: new Map(),
    schema: stores(4),
    reads_min: stores(3),
    rollback_floor: 1,
  });
  const OLD = loaded("1.0.0", 5, GENESIS_RELEASE);
  const NEW = loaded("1.0.1", 6, NEWER);
  const READ: StockedRead = {
    running: NEWER,
    releases: [NEW, OLD],
    refused: [],
    index_minimum: 1,
    index_expires: "2100-01-01T00:00:00Z",
  };
  const world = () => {
    const L = new Ledger();
    const key = newKey(K1);
    L.genesis([key]);
    const at = (): FoldState => fold(L.input({ trust: { models: [], release: NEWER } }), L.now());
    const trust = at().trust.own;
    if (trust === null) throw new Error("no own trust");
    L.put("release.adopt", K1, { ...NEWER, trust: { ...trust } }, { key });
    L.wait(4 * DAY);
    return at();
  };
  const page = (
    state: FoldState,
    over: Partial<StockedRead> = {},
    signing: unknown = { intent: "i" },
    consoleStack: ConsoleStack | undefined = "usable",
  ) =>
    releaseBody({
      state,
      now_ms: NOW,
      running: NEWER,
      signing: signing as never,
      stocked: { ...READ, ...over },
      consoleStack,
    });
  const back = (html: string) =>
    html.slice(html.indexOf('<h3 id="return">'), html.indexOf("</section>", html.indexOf('<h3 id="return">')));

  it("shows one judged return with its plan command, its wait and its form", () => {
    const html = page(world());
    const shown = back(html);
    expect(shown).toContain("Return to v1.0.0</h3>");
    expect(shown).toContain(`warden --root-sha256=${BUILT_IN_ROOT_SHA256} upgrade --to v1.0.0`);
    expect(shown).toContain("Adoption waits 24 hours after approval.");
    expect(shown).toContain(VERSION_WORDS.return_settings);
    expect(shown.match(/<form /g)).toHaveLength(1);
    expect(shown).toContain('<button type="submit" class="primary">Return to v1.0.0</button>');
    expect(html).not.toContain("so not offered");
    // A reader who cannot sign sees the return and no form.
    expect(back(page(world(), {}, null))).not.toContain("<form");
  });

  it("gives one reason and no form when a return is refused", () => {
    const state = world();
    const settings = [{ named: NEW.release_sha256, in_force: NEW.release_sha256 }];
    const cases: Record<keyof typeof VERSION_WORDS.return_blocked, string> = {
      console_rolled_back: page(state, {}, undefined, "rolled_back"),
      console_failed: page(state, {}, undefined, "failed"),
      console_updating: page(state, {}, undefined, "updating"),
      console_unread: page(state, {}, undefined, "unread"),
      floor: page(state, { index_minimum: 6 }),
      schema: page(state, { releases: [{ ...NEW, schema: stores(5) }, OLD] }),
      rules: page({
        ...state,
        trust: { ...state.trust, adopted: { ...state.trust.adopted, fold_rules: ["last_credential"] } as never },
      }),
      settings: page({ ...state, install_records: { ...state.install_records, settings } }),
      unread: page(state, { releases: [NEW, { ...OLD, reads_min: undefined } as never] }),
    };
    for (const [why, html] of Object.entries(cases)) {
      const shown = back(html);
      expect(shown, why).toContain(escHtml(VERSION_WORDS.return_blocked[why as keyof typeof cases]));
      expect(shown.match(/class="warn"/g), why).toHaveLength(1);
      expect(shown, why).not.toMatch(/<form|upgrade --to/);
      expect(html, why).not.toContain("so not offered");
    }
  });

  it("says that a rolled back console stack leaves only the way forward, and still offers it", () => {
    const FORWARD = loaded("1.0.2", 7, { release_sha256: "9".repeat(64), kernel_sha256: "8".repeat(64) });
    const html = page(world(), { releases: [FORWARD, NEW, OLD] }, undefined, "rolled_back");
    const shown = back(html);
    expect(shown).toContain("No return to v1.0.0</h3>");
    expect(shown).toContain("The last update of the console stack, wardensec-ecs, rolled back.");
    expect(shown).toContain("This install can only move forward, to a newer release.");
    expect(shown).not.toMatch(/<form|<button|upgrade --to/);
    expect(html).toContain('id="adopt-stocked-note"');
  });

  it("reads the console stack through the console's own deps", async () => {
    const state = world();
    const h = await consoleHarness();
    h.clock.now = new Date(Math.max(...state.decisions.map((d) => d.lm)) + 4 * DAY);
    h.deps.config = { ...h.deps.config, hosting: "ecs" };
    h.deps.authority = {
      fold: () => Promise.resolve(state),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
      stocked: () => Promise.resolve(READ),
    };
    const shownFor = async (runtime: string | null, age_ms = 0) => {
      h.deps.installStackObservation = async () =>
        runtime === null ? null : { at_ms: h.clock.now.getTime() - age_ms, states: { runtime } };
      return back((await h.get(VIEWER, "/install/reference/version")).body);
    };
    expect(await shownFor("UPDATE_COMPLETE")).toContain("upgrade --to v1.0.0");
    for (const [status, why] of [
      ["UPDATE_ROLLBACK_COMPLETE", "console_rolled_back"],
      ["UPDATE_ROLLBACK_IN_PROGRESS", "console_rolled_back"],
      ["UPDATE_ROLLBACK_FAILED", "console_failed"],
      ["UPDATE_IN_PROGRESS", "console_updating"],
      ["UPDATE_COMPLETE_CLEANUP_IN_PROGRESS", "console_updating"],
    ] as const) {
      const shown = await shownFor(status);
      expect(shown, status).toContain(escHtml(VERSION_WORDS.return_blocked[why]));
      expect(shown, status).not.toContain("upgrade --to");
    }
    expect(await shownFor(null)).toContain(escHtml(VERSION_WORDS.return_blocked.console_unread));
    // The report a stopped install service left behind says nothing about the stack now.
    expect(await shownFor("UPDATE_COMPLETE", 21 * MIN)).toContain(escHtml(VERSION_WORDS.return_blocked.console_unread));
  });

  it("names why the install service holds a return whose wait is over, and only then", () => {
    const state = world();
    // The return is in force, and the install service carries out this approval of it.
    const { adopted } = state.trust;
    if (adopted === null) throw new Error("no release in force");
    const returned = { ...state, trust: { ...state.trust, adopted: { ...adopted, ...GENESIS_RELEASE } } };
    const adoption = { record_sha256: "1".repeat(64), ...GENESIS_RELEASE, phase: "applying", since_ms: 0 };
    const view = (code: GateCode | null) =>
      ({ at_ms: 0, adoption: { ...adoption, code } }) as unknown as AdoptionJournalView;
    const at = (code: GateCode | null, s: FoldState | null = returned, now_ms = 0) =>
      adoptionWords(view(code), s, now_ms, "ecs");
    const version = "1.0.0";
    const held = ADOPTION_WORDS.return_held;
    expect(at("GATE_STACK_IN_PROGRESS")).toBe(held(version, "updating"));
    expect(at("GATE_STACK_STUCK")).toBe(held(version, "stuck"));
    expect(at("ROLLBACK_SCHEMA")).toBe(held(version, "settings"));
    expect(at("ROLLBACK_BELOW_FLOOR")).toBe(held(version, "floor"));
    expect(at(null)).toBe(ADOPTION_WORDS.applying(version));
    const [first] = state.decisions;
    if (first === undefined) throw new Error("no decision");
    const other = (over: Partial<DecisionView>): FoldState => ({
      ...returned,
      decisions: [
        { ...first, kind: "release.adopt", body_sha256: adoption.record_sha256, status: "applied" },
        { ...first, kind: "release.adopt", ...over },
      ],
    });
    const ends = 60 * MIN + 30_000;
    const locked = other({ status: "locked", effective_at: ends });
    const needs = "GATE_NEEDS_ADOPTION";
    // Nothing waits. The adoption signed last names the held release under another approval, or names another one.
    const [genesis] = state.install_records.adoptions;
    if (genesis === undefined) throw new Error("no adoption");
    const ending = (release_sha256: string, over: object = {}): FoldState => ({
      ...returned,
      install_records: {
        ...state.install_records,
        adoptions: [
          genesis,
          { ...genesis, body_sha256: first.body_sha256, release_sha256, effective_at: -DAY, ...over },
        ],
      },
    });
    expect(at(needs, ending(GENESIS_RELEASE.release_sha256))).toBe(held(version, "plan"));
    expect(at(needs, ending("9".repeat(64)))).toBe(held(version, "order"));
    // The approval the install service carries out is the one signed last, or a later one took effect after its run.
    const { record_sha256 } = adoption;
    expect(at(needs, ending(GENESIS_RELEASE.release_sha256, { body_sha256: record_sha256 }))).toBe(
      held(version, "recheck"),
    );
    expect(at(needs, ending(GENESIS_RELEASE.release_sha256, { effective_at: MIN }))).toBe(held(version, "recheck"));
    expect(at(needs, null)).toContain(held("", "recheck").split("sent. ")[1]);
    expect(at(needs, state)).toBe(held(version, "superseded"));
    expect(at(needs, other({ status: "pending" }))).toBe(held(version, "pending"));
    expect(at(needs, locked, 60 * MIN - 1)).toBe(held(version, "locked"));
    expect(at(needs, locked, 60 * MIN)).toBe(held(version, "settling"));
    expect(at(needs, locked, ends + MIN)).toBe(held(version, "settling"));
    expect(at(needs, other({ status: "vetoed", restorable_until_ms: ends }))).toBe(held(version, "vetoed"));
    expect(at(needs, other({ status: "vetoed" }))).toBe(at(needs));
    // Cancelling is offered only while Pending takes one, and what holds a settled adoption goes away by itself.
    for (const why of ["pending", "locked"] as const) expect(held(version, why)).toContain("can cancel it");
    expect(held(version, "settling")).toContain("can no longer be cancelled");
    expect(held(version, "settling")).toContain("judges the return again on its own");
    for (const why of [
      "updating",
      "stuck",
      "settings",
      "floor",
      "order",
      "plan",
      "superseded",
      "recheck",
      "pending",
      "locked",
      "settling",
      "vetoed",
    ] as const)
      expect(plainViolations(held(version, why), { keepers: 1 }), why).toEqual([]);
    const shown = (code: GateCode | null) => adoptionHtml(view(code), state, 0, "ecs");
    expect(shown("GATE_STACK_STUCK")).toContain('class="adoption warn"');
    expect(shown(null)).toContain('class="adoption"');
  });

  describe("a held return, between two runs of the install service", () => {
    /** The newer release was in force, and a repair of it was signed before the return that is now held. */
    function heldReturn() {
      const L = new Ledger();
      const a = newKey(K1);
      L.genesis([a]);
      const b = secondApprover(L, a);
      const at = (): FoldState => fold(L.input({ trust: { models: [], release: NEWER } }), L.now());
      const trust = { ...at().trust.own } as Record<string, never>;
      const older = { ...GENESIS_RELEASE, version: "1.0.0" };
      const adopt = (r: typeof NEWER) => L.put("release.adopt", K1, { ...r, trust }, { key: a });
      const approve = (target: Placed) => {
        L.put("approve", b.keeper, Ledger.ref(target), { key: b });
        L.wait(2 * HOUR);
      };
      approve(adopt(NEWER));
      const repair = adopt(NEWER);
      const back = adopt(older);
      approve(back);
      expect(at().trust.adopted?.release_sha256).toBe(older.release_sha256);
      /** The page as an approver reads it, with what the install service recorded in its last run. */
      const page = async (ran_ms: number) => {
        const h = await consoleHarness();
        h.clock.now = new Date(L.t);
        h.deps.config = { ...h.deps.config, hosting: "ecs" };
        h.deps.authority = {
          fold: () => Promise.resolve(at()),
          invoke: () => Promise.reject(new Error("unused")),
          keeperOf: () => K1,
          outcomes: new SignOutcomes(),
        };
        h.deps.gateAdoption = async () => ({
          at_ms: ran_ms,
          adoption: {
            record_sha256: back.body_sha256,
            release_sha256: older.release_sha256,
            previous_sha256: null,
            rolled_back_from: null,
            kube_plan_sha256: null,
            phase: "applying",
            since_ms: ran_ms,
            code: "GATE_NEEDS_ADOPTION",
          },
        });
        const { body } = await h.get(ALICE, "/install/reference/version");
        return /<div class="adoption[^"]*" data-adoption="applying">[\s\S]*?<\/div>/.exec(body)?.[0] ?? "";
      };
      return { L, a, b, repair, back, older, at, adopt, approve, page };
    }
    const said = (why: Parameters<typeof ADOPTION_WORDS.return_held>[1]) =>
      escHtml(ADOPTION_WORDS.return_held("1.0.0", why));
    const asksAgain = /Adopt the newer release again|approve the return again/;

    it("waits for the next check once the repair that held it is withdrawn", async () => {
      const w = heldReturn();
      const ran = w.L.t;
      expect(await w.page(ran)).toContain(said("pending"));
      w.L.put("withdraw", K1, Ledger.ref(w.repair), { key: w.a, link: "anchor" });
      w.L.wait(MIN);
      const shown = await w.page(ran);
      expect(shown).toContain(said("recheck"));
      expect(shown).not.toMatch(asksAgain);
    });

    it("waits for the next check once the veto of the repair can no longer be reversed", async () => {
      const w = heldReturn();
      const fields = { ...Ledger.ref(w.repair), reason: "Not now." };
      const veto = w.L.put("veto", w.b.keeper, fields, { key: w.b, link: "anchor" });
      w.L.wait(DAY - 10 * MIN);
      const ran = w.L.t;
      expect(await w.page(ran)).toContain(said("vetoed"));
      w.L.wait(veto.lm + DAY - w.L.t);
      const shown = await w.page(ran);
      expect(shown).toContain(said("recheck"));
      expect(shown).not.toMatch(asksAgain);
    });

    it("still asks for a new approval when the older release would take another plan or another release", async () => {
      const w = heldReturn();
      w.L.put("withdraw", K1, Ledger.ref(w.repair), { key: w.a, link: "anchor" });
      const ran = w.L.t;
      w.approve(w.adopt(w.older));
      // Until the install service has read that second approval, it may be the one whose plan it carries out.
      expect(await w.page(ran)).toContain(said("recheck"));
      const planned = await w.page(w.L.t);
      expect(planned).toContain(said("plan"));
      expect(planned).toMatch(asksAgain);

      const o = heldReturn();
      const later = o.adopt(NEWER);
      const again = o.adopt(o.older);
      o.approve(later);
      o.approve(o.repair);
      expect(o.at().trust.adopted?.release_sha256).toBe(NEWER.release_sha256);
      expect(await o.page(o.L.t)).toContain(said("superseded"));
      o.L.put("withdraw", K1, Ledger.ref(again), { key: o.a, link: "anchor" });
      const first = o.adopt(o.older);
      const last = o.adopt(NEWER);
      o.approve(last);
      o.approve(first);
      expect(o.at().trust.adopted?.release_sha256).toBe(o.older.release_sha256);
      const ordered = await o.page(o.L.t);
      expect(ordered).toContain(said("order"));
      expect(ordered).toMatch(asksAgain);
    });
  });

  it("shows a signed return in its wait, and how to stop it, once the console stack is not settled", async () => {
    const L = new Ledger();
    const key = newKey(K1);
    L.genesis([key]);
    const at = (): FoldState => fold(L.input({ trust: { models: [], release: NEWER } }), L.now());
    const trust = { ...at().trust.own } as Record<string, never>;
    L.put("release.adopt", K1, { ...NEWER, trust }, { key });
    L.wait(4 * DAY);
    const back1 = L.put("release.adopt", K1, { ...GENESIS_RELEASE, version: "1.0.0", trust }, { key });
    L.wait(MIN);
    let state = at();
    expect(state.decisions.at(-1)?.status).toBe("locked");
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.config = { ...h.deps.config, hosting: "ecs" };
    let keeper: string | null = K1;
    h.deps.authority = {
      fold: () => Promise.resolve(state),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => keeper,
      outcomes: new SignOutcomes(),
      stocked: () => Promise.resolve(READ),
      body: async (sha: string) =>
        L.hub
          .map((o) => JSON.parse(Buffer.from(o.bytes as Uint8Array).toString("utf8")).body_c14n as string)
          .find((text) => sha256Hex(text) === sha) ?? null,
    };
    const shownFor = async (runtime: string) => {
      h.deps.installStackObservation = async () => ({ at_ms: h.clock.now.getTime(), states: { runtime } });
      return back((await h.get(ALICE, "/install/reference/version")).body);
    };
    for (const [status, why] of [
      ["UPDATE_ROLLBACK_COMPLETE", "rolled_back"],
      ["UPDATE_ROLLBACK_FAILED", "failed"],
      ["UPDATE_IN_PROGRESS", "updating"],
      ["unread", "unread"],
    ] as const) {
      const shown = await shownFor(status);
      expect(shown, status).toContain("The return to v1.0.0 is waiting</h3>");
      expect(shown, status).toContain(escHtml(VERSION_WORDS.return_waits[why]));
      expect(shown, status).toContain(back1.body_sha256);
      expect(shown.match(/<form /g), status).toHaveLength(1);
      expect(shown, status).not.toContain("upgrade --to");
    }
    expect(await shownFor("UPDATE_COMPLETE")).not.toContain("is waiting</h3>");
    // Someone who cannot sign is sent to the list of waiting decisions.
    keeper = null;
    const reader = await shownFor("UPDATE_ROLLBACK_COMPLETE");
    expect(reader).toContain(VERSION_WORDS.return_waits_cancel);
    expect(reader).toContain('<a href="/pending">');
    expect(reader).not.toContain("<form");

    // When it is too late to cancel it here, nobody is told that they can.
    const effective = state.decisions.at(-1)?.effective_at ?? 0;
    const closed = async () => {
      for (const who of [K1, null])
        for (const [status, why] of [
          ["UPDATE_ROLLBACK_COMPLETE", "rolled_back"],
          ["UPDATE_ROLLBACK_FAILED", "failed"],
          ["UPDATE_IN_PROGRESS", "updating"],
          ["unread", "unread"],
        ] as const) {
          keeper = who;
          const shown = await shownFor(status);
          expect(shown, status).toContain("The return to v1.0.0 is waiting</h3>");
          expect(shown, status).toContain(escHtml(VERSION_WORDS.return_closing[why]));
          expect(shown, status).not.toContain(VERSION_WORDS.return_waits_cancel);
          expect(shown, status).not.toMatch(/<form|\/pending|Cancel it|cancel the return/);
        }
    };
    h.clock.now = new Date(effective + MIN);
    await closed();
    h.clock.now = new Date(L.t);
    const last = state.decisions.at(-1);
    if (last === undefined) throw new Error("no decision");
    state = {
      ...state,
      decisions: [...state.decisions.slice(0, -1), { ...last, status: "applied", notice_held: true }],
    };
    await closed();
    for (const words of Object.values(VERSION_WORDS.return_closing))
      expect(plainViolations(words, { keepers: 1 })).toEqual([]);
  });
});
