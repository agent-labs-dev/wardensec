import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import type { PairingInstall } from "../../authority/genesis-pairing.js";
import { verifyKeeperEnrolment } from "../../authority/kernel/attest.js";
import { canon } from "../../authority/kernel/canon.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import { fold } from "../../authority/kernel/fold.js";
import { ownerCommitment, ownerFingerprint, setupCommitment } from "../../authority/kernel/genesis.js";
import { deploymentSha256, readGenesisDeployment } from "../../authority/kernel/genesis-deployment.js";
import { seal } from "../../authority/kernel/seal.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { emailHmac } from "../../authority/people-hmac.js";
import { codeWords, drawSetupV2 } from "../../authority/setup-words.js";
import { MemoryGateStore } from "../../gate/__fixtures__/gate-store.js";
import { OWNER_DOOR, reconcileDoors } from "../../gate/door.js";
import { channelOpeningReader } from "../../gate/openings.js";
import { sealSetupLicense } from "../../license/setup-carry.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { doorKey } from "../../notary/door-address.js";
import { createNotary } from "../../notary/handler.js";
import { genesisOpening } from "../../notary/opening.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { PAIRING_FALLBACK } from "../../setup/card.js";
import { pairFirstSignature } from "../../setup/first-signature.js";
import { issueFoundingDraft } from "../../setup/founding-draft.js";
import { showFoundingReceipt } from "../../setup/genesis.js";
import { draftedAt, fakeRegistrar, openPage } from "../../signer/__fixtures__/browser.js";
import {
  checkFoundingDraft,
  checkWarrant,
  fillDraftForm,
  registerConsoleFoundingWalk,
  registerDraftWalk,
  registerPairedFoundingWalk,
} from "../../signer/__fixtures__/draft-roundtrip.js";
import { signerPage } from "../../signer/page.js";
import hybrid from "../../testing/__fixtures__/hybrid-licence.json" with { type: "json" };
import {
  ACCOUNT,
  BUCKET,
  ceremonyFor,
  claimOf,
  homeRegionParam,
  INSTANCE,
  type Key,
  MIN,
  SETUP_CODE,
} from "../../testing/authority-ledger.js";
import { defendTestLicense, testLicense } from "../../testing/license-keys.js";
import { ALICE, consoleHarness, HOST, SIGN_HOST } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { draftGenesis, GENESIS_DRAFT_FORM, type GenesisDraftInput, STALE_SNAPSHOT } from "../authority/genesis.js";
import { consolePairing } from "../authority/pairing.js";
import { doorSealer } from "../door-seal.js";
import type { AuthorityConsoleDeps, ConsoleGenesis } from "../types.js";
import { BENCH_LINE, REFUSAL_WORDS, ONBOARDING_WORDS as W } from "../words/onboarding.js";
import { claimViolations, plainViolations, screenText } from "../words/plain.js";
import { bodiesOf, Ledger, newKey } from "./__fixtures__/authority.js";
import {
  carryOf,
  DEFAULT_CHOICES,
  firstSignatureForm,
  ONBOARDING_REVIEW_FORM,
  type OnboardingFacts,
  readChoices,
  reviewBody,
  reviewGroups,
  reviewLinesOfBody,
  viewOfCarry,
} from "./onboarding.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () => {
  const { default: fixture } = await import("../../testing/__fixtures__/hybrid-licence.json", {
    with: { type: "json" },
  });
  return (await import("../../testing/license-keys.js")).testLicenseKeyModule([fixture.key]);
});

// Onboarding is the genesis page rebuilt. Five screens with their defaults chosen, Review with one line per choice
// grouped by screen, and one signature that carries exactly what Review said.

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/'/g, "&#39;").replace(/"/g, "&quot;");
const people = new Uint8Array(32).fill(7);
const sealer = doorSealer(people);
const hmac = (email: string) => emailHmac(people, email);
const OTHER = "444455556666";
let n = 0;
const FACTS: OnboardingFacts = {
  hubAccountId: ACCOUNT,
  generation: 1,
  emailHmac: hmac,
  newKeeperId: () => `k_01J${String(++n).padStart(23, "0")}`,
  nowMs: Date.UTC(2026, 9, 5, 12),
};
// Defend, now or later, is carried only with a Defend licence for this hub account.
const DEFEND_LIC = defendTestLicense(ACCOUNT, Date.UTC(2026, 9, 1));
const INSTALL: ConsoleGenesis = {
  founderEmail: ALICE,
  hubAccountId: ACCOUNT,
  authorityBucket: BUCKET,
  generation: 1,
  release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1, fold_rules: [] },
  params: [],
  acceptedGaps: [],
};

const BASE_CHOICES = {
  display: "AB",
  options: "1",
  invite_name: "CD",
  invite_email: "cd@example.com",
  accounts_mode: "only",
  accounts: `${ACCOUNT}\n${OTHER}`,
  anchor_utc: "07:30",
  agents: "rules_only",
  day_usd: "20",
  timezone: "Europe/Paris",
  weekday: "fri",
  defend: "watch",
};
const CHOSEN = { ...BASE_CHOICES, defend: "later", license: DEFEND_LIC };

// words/plain.ts wants "(shown once at install)" behind every "setup words". Setup never shows them: it saves them in a
// file, and the form names that file. So these pages keep every other rule and leave this one out.
const offPlain = (html: string) =>
  plainViolations(screenText(html), { keepers: 1 }).filter((v) => v.word !== "setup words");

function form(fields: Record<string, string | readonly string[]>): URLSearchParams {
  const f = new URLSearchParams();
  for (const [k, v] of Object.entries(fields)) for (const x of typeof v === "string" ? [v] : v) f.append(k, x);
  return f;
}

function choose(fields: Record<string, string | readonly string[]>) {
  const read = readChoices(form(fields));
  if (!read.ok) throw new Error(`refused on ${read.screen}`);
  const carried = carryOf(read.choices, FACTS);
  if (!carried.ok) throw new Error(`not carried: ${carried.screen}`);
  return { choices: read.choices, carry: carried.carry };
}

describe("the setup screen", () => {
  it("requires the signed home region for a restricted first watch, including older snapshots", () => {
    const choices = { ...DEFAULT_CHOICES, display: "AB", regions: { mode: "only" as const, items: ["eu-west-1"] } };
    const snapshot = (region: string) => ({ ...FACTS, install: { params: [homeRegionParam(region)] } });
    expect(carryOf(choices, FACTS)).toMatchObject({ ok: false, screen: "watch", field: "ob-regions" });
    expect(carryOf(choices, snapshot("us-east-1"))).toMatchObject({ ok: false, screen: "watch" });
    expect(carryOf(choices, snapshot("eu-west-1")).ok).toBe(true);
    expect(carryOf({ ...DEFAULT_CHOICES, display: "AB" }, FACTS).ok).toBe(true);
  });

  it("asks for a name, Defend and the setup words without a second licence input", () => {
    const html = firstSignatureForm("tok", DEFAULT_CHOICES, undefined, undefined, false, "", true);
    expect(html).toContain('action="/genesis/draft"');
    expect(html.match(/class="primary"/g)).toHaveLength(1);
    expect(html).toContain('name="display"');
    expect(html).toContain('name="words"');
    expect(html).not.toContain('name="license"');
    expect(html).toContain('name="defend" value="now"');
    // Defend stays off by default; under it, the three kinds of action with identity ticked, in one closed fold.
    expect(html.match(/ checked/g)).toHaveLength(1);
    const kinds = html.slice(html.indexOf('<details class="fold ob-kinds">'), html.indexOf("</details>"));
    expect(kinds.match(/name="defend_class"/g)).toHaveLength(3);
    expect(kinds).toContain('value="identity" checked');
    // The other closed fold is help. Nothing else is asked: a second approver and what to watch are on their own page.
    expect(html.match(/<details/g)).toHaveLength(2);
    expect(html).not.toMatch(/<details[^>]* open/);
    expect(html).not.toContain("12 hours");
    expect(html).not.toMatch(/name="(?:options|invite_|accounts|regions|clusters?)/);
    expect(html).not.toMatch(/name="(?:owner|weekday|agents|anchor_utc|timezone)"/);
  });

  it("asks for a second approver and what to watch only on the page that says so", () => {
    const optional = firstSignatureForm("tok", { ...DEFAULT_CHOICES, options: true });
    for (const name of ["options", "invite_name", "invite_email", "accounts_mode", "regions_mode"]) {
      expect(optional).toContain(`name="${name}"`);
    }
    expect(optional).not.toContain('name="clusters_mode"');
    expect(optional).toContain(esc(W.invite_line));
    expect(optional).toContain("After you sign, this person can become an approver.");
    expect(W.removal_change).toContain(
      "If a second approver signs too, there is no wait. An invitation alone does not count.",
    );
    expect(optional).toContain(esc(W.scope_line));
    expect(offPlain(optional)).toEqual([]);
    expect(claimViolations(screenText(optional))).toEqual([]);
  });

  it("Review says, before the signature, that Warden judges from it on and shows what came before as history", () => {
    const html = reviewBody([], DEFAULT_CHOICES, "tok", "");
    const said = (W as Readonly<Record<string, unknown>>).judged_from;
    expect(said).toBe(
      "Warden judges what happens in your accounts from this signature on: activity it reads from before then is shown as history and opens no case, while its checks of how things are set up now still raise what they find.",
    );
    expect(html).toContain(esc(String(said)));
    expect(html.indexOf(esc(String(said)))).toBeGreaterThan(html.indexOf(esc(W.review_lede)));
    expect(plainViolations(screenText(html), { keepers: 1 })).toEqual([]);
    expect(claimViolations(screenText(html))).toEqual([]);
  });

  it("says what it asks in plain words", () => {
    const html = firstSignatureForm("tok", DEFAULT_CHOICES, undefined, undefined, false, "", true);
    expect(offPlain(html)).toEqual([]);
    expect(claimViolations(screenText(html))).toEqual([]);
  });
});

describe("what the signature carries", () => {
  it("skipped screens keep the defaults, and a default is never carried", () => {
    const { carry } = choose({ display: "AB" });
    expect(carry).toEqual({ license: null });
    const view = viewOfCarry("AB", carry);
    expect(view).not.toBeNull();
    const groups = reviewGroups(view as never, { later: false, owner: ALICE });
    expect(groups.find((g) => g.screen === "you")?.lines).toEqual([W.line_name("AB"), W.line_no_invite]);
    expect(groups.find((g) => g.screen === "watch")?.lines).toHaveLength(5);
    expect(groups.find((g) => g.screen === "defend")?.lines).toEqual([W.line_watch_only, W.line_free]);
  });

  it("carries each chosen screen as the kernel's fields", () => {
    const { carry } = choose(CHOSEN);
    const keys = (carry.policy ?? []).map((c) => (c as { key: string }).key);
    expect(keys).toEqual([
      "scope.accounts",
      "scan.anchor_utc",
      "llm.enabled",
      "agents.budget.day_usd",
      "digest.timezone",
      "digest.board_weekday",
    ]);
    expect(carry.policy?.[0]).toEqual({
      key: "scope.accounts",
      op: "set",
      value: { mode: "only", accounts: [ACCOUNT, OTHER] },
    });
    expect(carry.policy?.[3]).toMatchObject({ value: 2000 });
    expect(carry.invite).toMatchObject({ display: "CD", email_hmac: hmac("cd@example.com") });
    // The waiting Defend choice is the next touch, not carried; the licence is.
    expect(carry.defend).toBeUndefined();
    expect(carry.license).toBe(DEFEND_LIC);
  });

  it("carries Defend only with the terminal check: the hub account, held by re-assertion", () => {
    const { carry } = choose({
      display: "AB",
      defend: "now",
      defend_class: ["identity", "exposure"],
      license: DEFEND_LIC,
    });
    expect(carry.defend).toMatchObject({
      classes: ["identity", "exposure"],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
    });
  });

  it("refuses Defend, now or within its wait, without a Defend licence for this install, in its own words", () => {
    const watchOnly = testLicense({ hub: ACCOUNT, issued: Date.UTC(2026, 9, 1), expires: Date.UTC(2027, 9, 1) });
    const elsewhere = defendTestLicense(OTHER, Date.UTC(2026, 9, 1));
    const expired = defendTestLicense(ACCOUNT, Date.UTC(2025, 9, 1));
    for (const defend of ["later", "now"]) {
      for (const license of [undefined, "abcdefghijklmnop.qrstuvwx", watchOnly, elsewhere, expired]) {
        const r = readChoices(
          form({ display: "AB", defend, defend_class: "identity", ...(license ? { license } : {}) }),
        );
        if (!r.ok) throw new Error(r.screen);
        // The reason says what is wrong with the license: none or watch-only does not include Defend; another account's
        // is for somewhere else; a refused one (garbage, expired) is refused outright.
        const reason =
          license === undefined || license === watchOnly
            ? "defend_licence"
            : license === elsewhere
              ? "licence_account"
              : "licence_invalid";
        expect(carryOf(r.choices, FACTS)).toMatchObject({ ok: false, screen: "defend", reason });
      }
    }
    // Watch only needs no Defend licence, with or without a licence pasted.
    expect(choose({ display: "AB", license: watchOnly }).carry).toEqual({ license: watchOnly });
    expect(W.refused_defend_licence).toContain("Defend license");
    expect(firstSignatureForm("i", DEFAULT_CHOICES, undefined, undefined, false, "", true)).toContain(
      esc(W.setup_defend_help),
    );
  });

  it("refuses a choice the kernel would refuse, naming its screen", () => {
    const refused = (fields: Record<string, string | readonly string[]>) => {
      const r = readChoices(form(fields));
      if (!r.ok) return r.screen;
      const c = carryOf(r.choices, FACTS);
      return c.ok ? null : c.screen;
    };
    // The hub account is always watched: Only these without it is refused, as the scope row refuses it.
    expect(refused({ display: "AB", options: "1", accounts_mode: "only", accounts: OTHER })).toBe("watch");
    expect(refused({ display: "AB", anchor_utc: "25:00" })).toBe("watch");
    expect(refused({ display: "AB", options: "1", invite_name: "CD" })).toBe("you");
    expect(refused({ display: "AB", options: "1", invite_name: "CD", invite_email: "not an address" })).toBe("you");
    expect(refused({ display: "AB", defend: "now", defend_class: [] })).toBe("defend");
    expect(refused({ display: "AB", defend: "soon" })).toBe("defend");
    expect(refused({ display: ["AB", "CD"] })).toBe("you");
    expect(refused({ display: "AB", day_usd: "-1" })).toBe("agents");
  });

  it("the drafted body carries exactly the lines Review showed", () => {
    for (const fields of <Record<string, string>[]>[
      { display: "AB" },
      { ...CHOSEN },
      { display: "AB", defend: "now", defend_class: "contain", weekday: "sun", flowlogs: "on", license: DEFEND_LIC },
    ]) {
      const { choices, carry } = choose(fields);
      const extra = { later: choices.defend === "later", owner: ALICE };
      const shown = reviewGroups(viewOfCarry(choices.display, carry) as never, extra);
      const d = draftGenesis(
        {
          words: codeWords(SETUP_CODE).join(" "),
          display: choices.display,
          emailHmac: hmac(ALICE),
          instanceId: "wd-test",
          signingHostname: SIGN_HOST,
          consoleOrigin: "https://console.example.com",
          install: INSTALL,
          carry,
        },
        new Date(Date.UTC(2026, 9, 22)),
      );
      expect(d.ok).toBe(true);
      if (!d.ok) continue;
      expect(reviewLinesOfBody(d.draft.text, extra)).toEqual(shown);
      // Every carried policy change is one line on Review; nothing carried is left unshown.
      const carriedCount = (carry.policy?.length ?? 0) + (carry.invite === undefined ? 0 : 1);
      const lines = shown.flatMap((g) => g.lines);
      expect(lines.filter((l) => l !== W.line_defaults).length).toBeGreaterThanOrEqual(carriedCount);
    }
  });

  it("stamps the sealed GenesisCommitment from its own commitment and refuses a stale render", () => {
    const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
    const stale = "934a72e7".padEnd(64, "0");
    const draft = (params: ConsoleGenesis["params"]) =>
      draftGenesis(
        {
          words: codeWords(SETUP_CODE).join(" "),
          display: "AB",
          emailHmac: hmac(ALICE),
          instanceId: "wd-test",
          signingHostname: SIGN_HOST,
          consoleOrigin: "https://console.example.com",
          install: { ...INSTALL, params },
        },
        new Date(Date.UTC(2026, 9, 22)),
      );
    const d = draft([{ stack: "hub", name: "GenesisCommitment", value_sha256: sha(stale), shown: stale }]);
    expect(d.ok).toBe(true);
    if (!d.ok) return;
    const body = JSON.parse(d.draft.text) as { install: { params: { value_sha256: string; shown: string }[] } };
    expect(body.install.params[0]).toMatchObject({ value_sha256: sha(d.draft.commitment), shown: d.draft.commitment });
    const generation = draft([{ stack: "hub", name: "AuthorityGeneration", value_sha256: sha("02"), shown: "02" }]);
    expect(generation).toMatchObject({ ok: false, refusal: "bad_body", why: STALE_SNAPSHOT });
    expect(STALE_SNAPSHOT).toContain("re-run setup A11");
    const first = draft([{ stack: "edge", name: "FirstOperatorEmail", value_sha256: sha("x@y.zz"), shown: "x@y.zz" }]);
    expect(first).toMatchObject({ ok: false, refusal: "bad_body" });
    expect(draft([{ stack: "hub", name: "AuthorityGeneration", value_sha256: sha("01"), shown: "01" }]).ok).toBe(true);
  });
});

describe("onboarding over HTTP, to position 0", () => {
  // `tag`: the hub role's genesis commitment; by default the fixture's words-only one.
  async function setup(
    tag?: string | null,
    license?: string,
    hub?: ConsoleGenesis["hub"],
    pairing?: ConsoleGenesis["pairing"],
    params?: ConsoleGenesis["params"],
    release = INSTALL.release,
  ) {
    const L = new Ledger();
    if (tag !== undefined) L.genesisCommitment = tag;
    const clock = new Clock(L.t);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    const doors = new MemoryGateStore(clock.now);
    const nd = notaryDeps(L, clock, { instance_id: h.deps.config.config.instance_id });
    const store = Object.assign(nd.store, {
      putDoor: async (key: string, bytes: Uint8Array) =>
        (await doors.putIfAbsent(key, bytes)) === "put" ? ("written" as const) : ("taken" as const),
    });
    const notary = vi.fn(createNotary({ ...nd.deps, store }));
    const authority: AuthorityConsoleDeps = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      genesisCommitment: () => Promise.resolve(L.genesisCommitment),
      ...(tag && license ? { genesisLicense: () => Promise.resolve(sealSetupLicense(license, SETUP_CODE, tag)) } : {}),
      invoke: (p) => notary(p),
      keeperOf: (identity, state) =>
        params ? (state.roster.keepers.find((k) => k.email_hmac === hmac(identity.email))?.keeper_id ?? null) : null,
      body: bodiesOf(L),
      outcomes: new SignOutcomes(),
      emailHmac: hmac,
      sealDoor: sealer.seal,
      openDoor: sealer.open,
      genesis: {
        ...INSTALL,
        release,
        ...(params ? { params } : {}),
        ...(pairing === undefined ? {} : { pairing }),
        ...(hub === undefined ? {} : { hub, authorityBucket: `wardensec-authority-${ACCOUNT}-${hub.install_id}-g01` }),
      },
    };
    h.deps.authority = authority;
    return { L, h, clock, doors, notary, nd };
  }

  // The launcher's commitment for these words bound to `owner` (setup/genesis.ts drawSetupCode).
  const launcherTag = (owner: string) => ownerCommitment(SETUP_CODE, ownerFingerprint(SETUP_CODE, owner)) as string;
  // The file setup saved those words in (setup/genesis.ts).
  const wordsFile = (tag: string) => `setup-words-${tag.slice(0, 16)}.txt`;

  // Review, then the draft with the setup words: the response and the enrolment link it hands the signer, if any.
  async function drafted(t: Awaited<ReturnType<typeof setup>>) {
    const review = await t.h.post(ALICE, "/genesis/review", { display: "AB" }, ONBOARDING_REVIEW_FORM);
    const words = codeWords(SETUP_CODE).join(" ");
    const res = await t.h.post(ALICE, "/genesis/draft", { ...hidden(review.body), words }, GENESIS_DRAFT_FORM);
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/enrol#([A-Za-z0-9_-]+)"/.exec(res.body);
    const link = m === null ? null : JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
    return { res, link };
  }

  // What a browser posts from the form as drawn: hidden fields, text values, ticked boxes, selected options, textareas.
  function asBrowserPosts(html: string): Record<string, string | string[]> {
    const form = html.slice(html.indexOf('<form method="post" action="/genesis/draft"'));
    const out: Record<string, string[]> = {};
    const add = (name: string, value: string) => {
      if (name === "intent") return;
      const v = value
        .replace(/&#39;/g, "'")
        .replace(/&quot;/g, '"')
        .replace(/&amp;/g, "&");
      out[name] = [...(out[name] ?? []), v];
    };
    for (const m of form.slice(0, form.indexOf("</form>")).matchAll(/<input ([^>]*)>/g)) {
      const at = m[1] ?? "";
      const name = /name="([^"]+)"/.exec(at)?.[1];
      const type = /type="([^"]+)"/.exec(at)?.[1] ?? "text";
      if (name === undefined) continue;
      if (type === "checkbox" && !/ checked/.test(at)) continue;
      add(name, /value="([^"]*)"/.exec(at)?.[1] ?? "");
    }
    for (const m of form.matchAll(/<select name="([^"]+)"[^>]*>(.*?)<\/select>/g)) {
      add(m[1] ?? "", /<option value="([^"]*)" selected>/.exec(m[2] ?? "")?.[1] ?? "");
    }
    for (const m of form.matchAll(/<textarea [^>]*name="([^"]+)"[^>]*>([^<]*)<\/textarea>/g))
      add(m[1] ?? "", m[2] ?? "");
    return out;
  }

  it("goes from setup defaults to a paired signer and allows Defend to be deselected", () => pairedWalk(false));

  it("keeps the second approver's address sealed through terminal pairing until the gate opens it", () =>
    pairedWalk(true));

  it("accepts and records a terminal-paired first signature for the release named v0.1.0", () =>
    pairedWalk(false, "v0.1.0"));

  it("links to the setup words while the pairing offer lasts, and asks for them directly once it expires", async () => {
    const offer = JSON.stringify({ expires_at: new Ledger().t + 10 * MIN, license: null, deployment: null });
    const s3 = {
      send: async () => ({ ContentLength: offer.length, Body: { transformToString: async () => offer } }),
    } as unknown as Parameters<typeof consolePairing>[0];
    const t = await setup(
      launcherTag(ALICE),
      undefined,
      undefined,
      consolePairing(s3, "state", "authority", ACCOUNT, INSTANCE),
    );
    const link = '<a href="/genesis?words=1">Use setup words</a>';
    const paired = await t.h.get(ALICE, "/genesis");
    expect(paired.body).toContain(link);
    expect(paired.body).not.toContain('name="words"');
    t.h.clock.now = new Date(t.L.t + 10 * MIN);
    const expired = await t.h.get(ALICE, "/genesis");
    expect(expired.body).not.toContain(link);
    expect(expired.body).toContain('name="words"');
    // What the terminal says then holds on both pages.
    expect(PAIRING_FALLBACK).toBe("Choose Use setup words if shown, then paste your saved setup words.");
  });

  it("offers Watch without a Defend license and keeps invalid edits in the paired form", async () => {
    const prepare = vi.fn(async () => null);
    const t = await setup(launcherTag(ALICE), undefined, undefined, {
      prepare,
      offer: async () => ({ license: null, deployment: null }),
      stage: async () => true,
    });
    for (const path of ["/genesis?words=1", "/genesis?change=1", "/genesis?options=1"]) {
      const page = await t.h.get(ALICE, path);
      expect(page.status, path).toBe(200);
      expect(page.body).toContain('action="/genesis/draft"');
      expect(page.body).not.toMatch(/name="defend(_class)?"/);
    }
    for (const invalid of ["invite", "region", "defend"]) {
      const page = await t.h.get(ALICE, "/genesis?options=1");
      const fields = fillDraftForm(
        page.body,
        "genesis",
        {
          display: "AB",
          invite_name: "CD",
          invite_email: invalid === "invite" ? "bad" : "cd@example.com",
          ...(invalid === "region" ? { regions_mode: "only", regions: "wrong" } : {}),
        },
        "/genesis/draft",
      );
      const response = await t.h.post(
        ALICE,
        "/genesis/draft",
        invalid === "defend" ? { ...fields, defend: "now" } : fields,
      );
      expect(response.status, invalid).toBe(422);
      expect(response.body).toContain('id="ob-error"');
      expect(response.body).toContain('name="pair_edit"');
      expect(response.body).toContain('value="CD"');
      expect(response.body).not.toContain('name="words"');
    }
    expect(prepare).not.toHaveBeenCalled();
  });

  // A setup terminal that waits until `until` and then is gone, as the stored offer answers for it.
  const waitingUntil = (until: () => number, license: string | null = null) => ({
    prepare: vi.fn(async () => null),
    offer: async (_tag: string, now: number) => (now >= until() ? null : { license, deployment: null }),
    stage: async () => true,
  });
  const EDITS = {
    display: "Jane",
    invite_name: "CD",
    invite_email: "cd@example.com",
    regions_mode: "only",
    regions: "eu-west-1",
  };

  it("reviews a paired first signature in four rows, with what it changes about removal beside the button", async () => {
    const t = await setup(
      launcherTag(ALICE),
      undefined,
      undefined,
      waitingUntil(() => Number.POSITIVE_INFINITY),
    );
    const main = mainOf((await t.h.get(ALICE, "/genesis")).body);
    for (const words of [W.step_one, ALICE, W.second_none, "This account, all Regions", W.paired_wait])
      expect(main).toContain(esc(words));
    expect(main.match(/class="primary"/g)).toHaveLength(1);
    const button = main.indexOf(esc(W.passkey_open));
    expect(main.indexOf(esc(W.removal_line))).toBeGreaterThan(-1);
    expect(main.indexOf(esc(W.removal_line))).toBeLessThan(button);
    // The whole text stays one fold away, the invitation's limit included.
    expect(main).toContain(esc(W.removal_change));
    expect(offPlain(main)).toEqual([]);
    const change = mainOf((await t.h.get(ALICE, "/genesis?change=1")).body);
    expect(change).toContain(esc(W.removal_line));
    expect(change).toContain(esc(W.setup_continue));
    // A refused close opens the detail by itself.
    t.h.deps.bootstrapCloseRefusal = () => Promise.reject(new Error("AccessDenied"));
    expect(mainOf((await t.h.get(ALICE, "/genesis")).body)).toMatch(
      /first-signature-removal"><p>[^<]+<\/p><details class="fold" open>/,
    );
  });

  it("takes the first signature by words, choices kept, once the setup terminal has stopped waiting", async () => {
    let until = Number.POSITIVE_INFINITY;
    const pairing = waitingUntil(() => until);
    const t = await setup(launcherTag(ALICE), undefined, undefined, pairing);
    const opened = t.h.clock.now.getTime();
    until = opened + 15 * MIN;
    const page = await t.h.get(ALICE, "/genesis?options=1");
    const fields = fillDraftForm(page.body, "genesis", EDITS, "/genesis/draft");
    // The page was opened first thing and pressed after the terminal gave up: its own form token still holds.
    t.h.clock.now = new Date(opened + 16 * MIN);
    const late = await t.h.post(ALICE, "/genesis/draft", fields);
    expect(late.status, late.body).toBe(200);
    const main = mainOf(late.body);
    expect(main).toContain(W.offer_stopped);
    expect(main).toContain(W.choices_kept);
    expect(main).toContain(W.words_next(27));
    expect(main).not.toContain(esc(BENCH_LINE));
    expect(main).toContain('name="words"');
    // The next form reads the invitation and the limit only while its optional part is open.
    expect(main).toContain('<input type="hidden" name="options" value="1">');
    for (const kept of ['value="Jane"', 'value="CD"', 'value="cd@example.com"', ">eu-west-1</textarea>"])
      expect(main).toContain(kept);
    expect(offPlain(main)).toEqual([]);
    expect(pairing.prepare).not.toHaveBeenCalled();
    // Followed exactly, the next step works.
    const words = codeWords(SETUP_CODE).join(" ");
    const next = await t.h.post(
      ALICE,
      "/genesis/draft",
      fillDraftForm(late.body, "genesis", { words, regions_mode: "all", regions: "" }, "/genesis/draft"),
    );
    expect(next.status, next.body).toBe(200);
    expect(next.body).toContain("/enrol#");
    // A reload says the same, and promises nothing about choices it never received.
    const reload = mainOf((await t.h.get(ALICE, "/genesis")).body);
    expect(reload).toContain(W.offer_stopped);
    expect(reload).not.toContain(W.choices_kept);
    expect(reload).toContain(`value="${ALICE}"`);
  });

  it("names no expiry it cannot know, and says when Defend was not kept", async () => {
    let read: () => Promise<{ license: string; deployment: null } | null> = async () => ({
      license: DEFEND_LIC,
      deployment: null,
    });
    const prepare = vi.fn(async () => null);
    const t = await setup(launcherTag(ALICE), undefined, undefined, {
      prepare,
      offer: () => read(),
      stage: async () => true,
    });
    const post = (over: Record<string, string> = {}) =>
      t.h.post(ALICE, "/genesis/draft", { pair: "1", ...over }, "paired-first-signature");
    // The terminal's offer still stands and it does not answer.
    const silent = mainOf((await post()).body);
    expect(prepare).toHaveBeenCalledOnce();
    expect(silent).toContain(esc(W.offer_unread));
    expect(silent).not.toContain(W.offer_stopped);
    expect(silent).toContain(`value="${ALICE}"`);
    for (const gone of [() => Promise.resolve(null), () => Promise.reject(new Error("AccessDenied"))]) {
      read = gone;
      const res = await post({ defend: "now" });
      expect(res.status).toBe(200);
      const main = mainOf(res.body);
      expect(main).toContain(esc(W.offer_unread));
      expect(main).not.toContain(W.offer_stopped);
      expect(main).toContain(W.choices_kept_not_defend);
      expect(main).not.toContain('name="defend"');
      // An install that never had an offer gets the plain words form, with no notice.
      expect(mainOf((await t.h.get(ALICE, "/genesis")).body)).not.toContain('data-notice="warn"');
    }
    expect(mainOf((await t.h.get(ALICE, "/genesis?change=1")).body)).toContain(esc(W.offer_unread));
  });

  it("keeps the Defend choice when setup sealed a license under the words", async () => {
    const pairing = waitingUntil(() => 1, DEFEND_LIC);
    const t = await setup(launcherTag(ALICE), DEFEND_LIC, undefined, pairing);
    const res = await t.h.post(ALICE, "/genesis/draft", { pair: "1", defend: "now" }, "paired-first-signature");
    const main = mainOf(res.body);
    expect(main).toContain(W.offer_stopped);
    expect(main).toContain(W.choices_kept);
    expect(main).toMatch(/id="ob-defend"[^>]* checked/);
    expect(main).toMatch(/id="ob-class-identity"[^>]* checked/);
  });

  it("refuses an invitation it cannot protect on the form, before the terminal is asked", async () => {
    const pairing = waitingUntil(() => Number.POSITIVE_INFINITY);
    const t = await setup(launcherTag(ALICE), undefined, undefined, pairing);
    delete (t.h.deps.authority as { sealDoor?: unknown }).sealDoor;
    const invite = { invite_name: EDITS.invite_name, invite_email: EDITS.invite_email };
    const page = await t.h.get(ALICE, "/genesis?options=1");
    const res = await t.h.post(ALICE, "/genesis/draft", fillDraftForm(page.body, "genesis", invite, "/genesis/draft"));
    expect(res.status).toBe(422);
    expect(res.body).toContain(esc(REFUSAL_WORDS.invite_unsealed));
    expect(pairing.prepare).not.toHaveBeenCalled();
  });

  // `releaseName` is the name in the signed release.txt, which setup reads and hands to the draft as it stands.
  async function pairedWalk(invited: boolean, releaseName = "v1.0.0") {
    const version = releaseName.slice(1);
    const facts = {
      deploy_assumers: [],
      path_access: [],
      path_targets: ["arn:aws:lambda:eu-west-1:111122223333:function:wardensec-defend"],
      alarm_targets: [ALICE],
      concurrency: "shared",
      network: ["VpcId: vpc-123456789"],
    } as const;
    const sha256 = deploymentSha256(facts);
    if (sha256 === null) throw new Error("No digest for fixture");
    const stage = vi.fn((_commitment: string, _record: string) => Promise.resolve(true));
    const issued: Array<{ at: PairingInstall; challenge: string }> = [];
    const madeAt = new Ledger().t;
    const pairing = {
      prepare: async (commitment: string, input: GenesisDraftInput) => {
        const install = input.install;
        const at = {
          commitment,
          generation: install.generation,
          owner: install.founderEmail,
          account: install.hubAccountId,
          bucket: install.authorityBucket,
          instanceId: input.instanceId,
          consoleOrigin: input.consoleOrigin,
          signingOrigin: `https://${input.signingHostname}`,
          deadline: madeAt + MIN,
          releaseSha256: install.release.release_sha256,
          kernelSha256: install.release.kernel_sha256,
        };
        const draft = await issueFoundingDraft(
          at,
          { release: releaseName, seq: install.release.seq },
          createHash("sha256").update(JSON.stringify(install.params)).digest("hex"),
          input.carry?.license ?? null,
          readGenesisDeployment(input.carry?.defendDeployment),
          {
            publishDraft: () => Promise.resolve(),
            candidate: () => Promise.resolve(Buffer.from(JSON.stringify(input))),
          },
          () => madeAt,
        );
        if (draft) issued.push({ at, challenge: draft.challenge });
        return draft;
      },
      offer: () => Promise.resolve({ license: DEFEND_LIC, deployment: { facts, sha256 } }),
      stage,
    };
    const t = await setup(launcherTag(ALICE), undefined, undefined, pairing, undefined, {
      ...INSTALL.release,
      version,
    });
    const first = await t.h.get(ALICE, "/genesis");
    // The refusal in the terminal names this link.
    expect(first.body).toContain('<a href="/genesis?words=1">Use setup words</a>');
    expect(first.body).toContain('name="defend" value="now" checked');
    expect(first.body).toContain("/genesis?change=1");
    expect(first.body).not.toContain('name="words"');
    expect(first.body).not.toContain('name="license"');
    for (const defend of [false, true]) {
      const form =
        invited && defend
          ? fillDraftForm(
              (await t.h.get(ALICE, "/genesis?options=1")).body,
              "genesis",
              {
                display: "AB",
                invite_name: "CD",
                invite_email: BASE_CHOICES.invite_email,
                defend: "now",
              },
              "/genesis/draft",
            )
          : fillDraftForm(first.body, "genesis", defend ? {} : { defend: [] }, "/genesis/draft");
      const response = await t.h.post(ALICE, "/genesis/draft", form);
      const fragment = /href="https:[^"]+\/enrol#([A-Za-z0-9_-]+)"/.exec(response.body)?.[1];
      if (fragment === undefined) throw new Error("No paired signer link");
      const link = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8"));
      const body = JSON.parse(link.body);
      const tab = openPage(
        signerPage({
          page: "enrol",
          nonce: "bm9uY2U=",
          consoleOrigin: body.install.console_origin,
          instanceId: body.instance_id,
          signingHostname: SIGN_HOST,
        }),
        { hash: fragment, hostname: SIGN_HOST, now: madeAt },
      );
      await tab.until(
        "paired genesis review or refusal",
        () => tab.sections().length > 0 || tab.lede.className.includes("error"),
      );
      expect(tab.lede.className, tab.lede.textContent).not.toContain("error");
      expect(body.setup).toEqual({ commitment: launcherTag(ALICE) });
      expect(body.license).toBe(DEFEND_LIC);
      expect(body.defend_deployment?.sha256 ?? null).toBe(defend ? sha256 : null);
      if (defend) {
        const founded = await checkFoundingDraft(response, madeAt, "wardensec.example.com");
        if (!founded.submission) throw new Error("missing paired submission");
        const outcome = await t.h.post(ALICE, link.return, founded.submission.fields);
        expect(outcome.status).toBe(204);
        expect(outcome.body).toBe("");
        expect(stage).toHaveBeenCalledOnce();
        expect(t.L.hub).toHaveLength(0);
        const terms = issued.at(-1);
        const candidate = stage.mock.calls[0]?.[1];
        if (!terms || !candidate) throw new Error("missing the terminal pairing seams");
        expect(candidate).not.toContain(BASE_CHOICES.invite_email);
        const notary = createNotary(t.nd.deps, true);
        const readback = () => {
          const bytes = t.L.hub[0]?.bytes;
          return Promise.resolve(bytes ? createHash("sha256").update(bytes).digest("hex") : null);
        };
        t.clock.t = madeAt + 2;
        const result = await pairFirstSignature(terms.at, SETUP_CODE, {
          challenge: terms.challenge,
          candidate: async () => Buffer.from(candidate),
          confirm: async () => true,
          submit: async (record, body, confirmed, token) => {
            expect(Boolean(token)).toBe(invited);
            const door = genesisOpening(body, terms.at.owner, token ? { sealed_address: token } : undefined);
            if (door === null) throw new Error("missing the terminal opening");
            expect(await notary({ op: "submit", record, door, confirmed })).toMatchObject({
              outcome: "landed",
              seq: 0,
            });
            return "landed";
          },
          recordedHash: readback,
          sleep: async () => undefined,
          now: () => madeAt + 1,
        });
        expect(result).toBe("landed");
        const landed = t.L.hub[0];
        if (!landed?.bytes) throw new Error("missing the stored paired record");
        const state = fold(t.L.input(), t.L.now(2 * MIN));
        expect(state.status).toBe("folded");
        const { release_sha256, kernel_sha256, seq } = INSTALL.release;
        expect(state.genesis?.release).toMatchObject({ version, release_sha256, kernel_sha256, seq });
        expect(state.genesis?.defend_deployment?.sha256).toBe(sha256);
        registerPairedFoundingWalk(founded, { key: landed.key, bytes: landed.bytes }, state, form);
        if (invited) await checkInvite(t, state);
      }
    }
  }

  it("returns a 2,048-target genesis through the decide route and folds it", async () => {
    const facts = {
      deploy_assumers: [],
      path_access: [],
      path_targets: Array.from(
        { length: 2048 },
        (_, i) => `arn:aws:lambda:eu-west-1:111122223333:function:wardensec-target-${String(i).padStart(4, "0")}`,
      ),
      alarm_targets: [ALICE],
      concurrency: "shared",
      network: ["VpcId: vpc-123456789"],
    } as const;
    const sha256 = deploymentSha256(facts);
    if (sha256 === null) throw new Error("No digest for fixture");
    const stage = vi.fn((_commitment: string, _record: string) => Promise.resolve(true));
    const issued: Array<{ at: PairingInstall; challenge: string }> = [];
    const madeAt = new Ledger().t;
    const pairing = {
      prepare: async (commitment: string, input: GenesisDraftInput) => {
        const install = input.install;
        const at = {
          commitment,
          generation: install.generation,
          owner: install.founderEmail,
          account: install.hubAccountId,
          bucket: install.authorityBucket,
          instanceId: input.instanceId,
          consoleOrigin: input.consoleOrigin,
          signingOrigin: `https://${input.signingHostname}`,
          deadline: madeAt + MIN,
          releaseSha256: install.release.release_sha256,
          kernelSha256: install.release.kernel_sha256,
        };
        const { founderEmail, hubAccountId, hub, authorityBucket, generation, release, params, acceptedGaps } = install;
        const { policy, invite, defend } = input.carry ?? {};
        // What the real console pairing writes: the deployment itself stays with setup.
        const candidate = Buffer.from(
          JSON.stringify({
            pairedCommitment: commitment,
            display: input.display,
            emailHmac: input.emailHmac,
            install: { founderEmail, hubAccountId, hub, authorityBucket, generation, release, params, acceptedGaps },
            carry: { policy, invite, defend },
          }),
          "utf8",
        );
        const draft = await issueFoundingDraft(
          at,
          { release: `v${install.release.version}`, seq: install.release.seq },
          createHash("sha256").update(JSON.stringify(install.params)).digest("hex"),
          input.carry?.license ?? null,
          readGenesisDeployment(input.carry?.defendDeployment),
          { publishDraft: () => Promise.resolve(), candidate: () => Promise.resolve(candidate) },
          () => madeAt,
        );
        if (draft) issued.push({ at, challenge: draft.challenge });
        return draft;
      },
      offer: () => Promise.resolve({ license: DEFEND_LIC, deployment: { facts, sha256 } }),
      stage,
    };
    const t = await setup(launcherTag(ALICE), undefined, undefined, pairing);
    const first = await t.h.get(ALICE, "/genesis");
    const form = fillDraftForm(first.body, "genesis", {}, "/genesis/draft");
    const response = await t.h.post(ALICE, "/genesis/draft", form);
    expect(response.status, response.body).toBe(200);
    const fragment = /href="https:[^"]+\/enrol#([A-Za-z0-9_-]+)"/.exec(response.body)?.[1];
    if (fragment === undefined) throw new Error("No paired signer link");
    const link = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8")) as {
      v?: unknown;
      return: string;
      intent: string;
    };
    expect(link.v, "the 2,048-target link travels compressed").toBe(3);
    const founded = await checkFoundingDraft(response, madeAt, "wardensec.example.com");
    const returnForm = new URLSearchParams({ intent: link.intent, record: founded.record }).toString();
    expect(Buffer.byteLength(founded.record, "utf8")).toBeGreaterThan(64 * 1024);
    expect(Buffer.byteLength(returnForm, "utf8")).toBeGreaterThan(64 * 1024);
    const outcome = await t.h.post(ALICE, link.return, { intent: link.intent, record: founded.record });
    expect(outcome.status).toBe(204);
    expect(outcome.body).toBe("");
    expect(stage).toHaveBeenCalledOnce();
    expect(t.L.hub).toHaveLength(0);
    const terms = issued.at(-1);
    const candidate = stage.mock.calls[0]?.[1];
    if (!terms || !candidate) throw new Error("missing the terminal pairing seams");
    expect(candidate).toBe(founded.record);
    const notary = createNotary(notaryDeps(t.L, t.clock, { instance_id: terms.at.instanceId }).deps, true);
    const readback = () => {
      const bytes = t.L.hub[0]?.bytes;
      return Promise.resolve(bytes ? createHash("sha256").update(bytes).digest("hex") : null);
    };
    t.clock.t = madeAt + 2;
    const result = await pairFirstSignature(terms.at, SETUP_CODE, {
      challenge: terms.challenge,
      candidate: async () => Buffer.from(candidate),
      confirm: async () => true,
      submit: async (record, body, confirmed) => {
        const door = genesisOpening(body, terms.at.owner);
        if (door === null) throw new Error("missing the terminal opening");
        expect(await notary({ op: "submit", record, door, confirmed })).toMatchObject({ outcome: "landed", seq: 0 });
        return "landed";
      },
      recordedHash: readback,
      sleep: async () => undefined,
      now: () => madeAt + 1,
    });
    expect(result).toBe("landed");
    const landed = t.L.hub[0];
    if (!landed?.bytes) throw new Error("missing the stored paired record");
    const state = fold(t.L.input(), t.L.now(2 * MIN));
    expect(state.status).toBe("folded");
    expect(state.degraded).toBeNull();
    expect(state.genesis?.defend_deployment?.sha256).toBe(sha256);
    registerPairedFoundingWalk(founded, { key: landed.key, bytes: landed.bytes }, state, form);
  });

  it("keeps the decide return bound per kind, one byte over included", async () => {
    const t = await setup(launcherTag(ALICE));
    const postTotal = (path: string, total: number) => {
      const fixed = "intent=x&record=".length;
      return t.h.post(ALICE, path, { intent: "x", record: "x".repeat(total - fixed) });
    };
    // Three form bytes at most for each genesis record byte (262,144), plus intent (66), the field names and a
    // door token (800): 786,432 + 887.
    const genesisBound = 787_319;
    const genesisOver = await postTotal("/authority/genesis/decide", genesisBound + 1);
    expect(genesisOver.status).toBe(413);
    expect(genesisOver.body).toContain("larger than the console accepts");
    expect((await postTotal("/authority/genesis/decide", genesisBound)).status).not.toBe(413);
    expect((await postTotal("/authority/regenesis/decide", 65_537)).status).not.toBe(413);
    for (const path of ["keeper.accept/decide", "keeper.confirm/decide", "keeper.confirm/draft"]) {
      expect((await postTotal(`/authority/${path}`, genesisBound + 1)).status).toBe(413);
      expect((await postTotal(`/authority/${path}`, genesisBound)).status).not.toBe(413);
    }
    expect((await postTotal("/authority/keeper.accept/draft", 65_537)).status).toBe(413);
    const otherOver = await postTotal("/authority/keeper.invite/decide", 65_537);
    expect(otherOver.status).toBe(413);
    expect(otherOver.body).toContain("larger than the console accepts");
    expect((await postTotal("/authority/keeper.invite/decide", 65_536)).status).not.toBe(413);
  });

  it("folds the first signature after revising the draft from the retry form", async () => {
    const t = await setup();
    const screen = await t.h.get(ALICE, "/genesis");
    const words = codeWords(SETUP_CODE).join(" ");
    const original = fillDraftForm(screen.body, "genesis", { display: "AB", words }, "/genesis/draft");
    const first = await t.h.post(ALICE, "/genesis/draft", original);
    expect(first.status).toBe(200);
    const change = fillDraftForm(first.body, "genesis", { change: "1" }, "/genesis/draft");
    const revised = await t.h.post(ALICE, "/genesis/draft", change);
    expect(revised.status).toBe(200);
    const controls = fillDraftForm(revised.body, "genesis", { display: "Revised founder", words }, "/genesis/draft");
    const retry = await t.h.post(ALICE, "/genesis/draft", controls);
    const completed = await checkFoundingDraft(retry, t.L.t, "wardensec.example.com");
    t.clock.t = t.L.t + MIN;
    const accepted = await t.h.post(ALICE, "/authority/genesis/decide", {
      intent: completed.submission?.fields.intent ?? "",
      record: completed.record,
    });
    expect(accepted.status).toBe(200);
    const state = fold(t.L.input(), t.L.now(2 * MIN));
    expect(state.roster.keepers[0]?.display).toBe("Revised founder");
    const landed = t.L.hub[0];
    if (!landed?.bytes) throw new Error("missing the stored position-zero record");
    registerConsoleFoundingWalk(completed, controls, { key: landed.key, bytes: landed.bytes }, state);
  });

  it("folds the Defend opt-in offered after a Watch-only first signature", async () => {
    const t = await setup(launcherTag(ALICE), DEFEND_LIC);
    const first = await drafted(t);
    expect(first.res.status).toBe(200);
    if (!first.link) throw new Error("missing first signature");
    const draft = JSON.parse(first.link.body);
    const a = newKey(draft.actor);
    t.clock.t = t.L.t + MIN;
    const accepted = await t.h.post(ALICE, first.link.return, {
      intent: first.link.intent,
      record: finished(first.link.body, [a]),
    });
    expect(accepted.status).toBe(200);
    t.L.wait(2 * MIN);
    t.h.clock.now = new Date(t.L.t);
    const authority = t.h.deps.authority;
    if (!authority) throw new Error("missing authority fixture");
    authority.keeperOf = () => a.keeper;
    const page = await t.h.get(ALICE, "/genesis");
    const values = fillDraftForm(page.body, "defend.enable", { defend_class: "identity" });
    const response = await t.h.post(ALICE, "/authority/defend.enable/draft", values);
    const signed = await checkWarrant("defend.enable", response, t.L.t, a, "wardensec.example.com");
    expect(signed.body.classes).toEqual(["identity"]);
    t.clock.t = t.L.t + MIN;
    const persisted = await t.h.post(ALICE, new URL(signed.submission.action).pathname, signed.submission.fields);
    expect(persisted.status).toBe(200);
    const state = fold(t.L.input(), t.L.now(2 * MIN));
    expect(state.decisions.some(({ kind }) => kind === "defend.enable")).toBe(true);
    registerDraftWalk(signed, values, state);
  });

  const KINDS = ["identity", "contain", "exposure"] as const;
  it.each([
    ["the default path", { license: undefined }, null],
    ["Defend on, identity", { defend: "now", defend_class: ["identity"], license: DEFEND_LIC }, ["identity"]],
    ["Defend on, WDL2", { defend: "now", defend_class: ["identity"], license: hybrid.initial }, ["identity"]],
    ["Defend on, containment", { defend: "now", defend_class: ["contain"], license: DEFEND_LIC }, ["contain"]],
    [
      "Defend on, identity and containment",
      { defend: "now", defend_class: ["identity", "contain"], license: DEFEND_LIC },
      ["identity", "contain"],
    ],
    [
      "Defend on, identity and exposure",
      { defend: "now", defend_class: ["identity", "exposure"], license: DEFEND_LIC },
      ["identity", "exposure"],
    ],
    [
      "Defend on, containment and exposure",
      { defend: "now", defend_class: ["contain", "exposure"], license: DEFEND_LIC },
      ["contain", "exposure"],
    ],
    ["Defend on, all three kinds", { defend: "now", defend_class: [...KINDS], license: DEFEND_LIC }, [...KINDS]],
    ["Defend on, exposure alone", { defend: "now", defend_class: ["exposure"], license: DEFEND_LIC }, ["exposure"]],
    [
      "a second approver and a Region boundary",
      {
        invite_name: "CD",
        invite_email: "cd@example.com",
        regions_mode: "only",
        regions: "us-east-1",
        license: undefined,
      },
      null,
    ],
    ["an account boundary", { accounts_mode: "only", accounts: ACCOUNT, license: undefined }, null],
  ] as const)(
    "the setup form records each supported Defend choice (%s)",
    async (_, { license, ...picked }, classes) => {
      const hub =
        "regions" in picked
          ? { account_id: ACCOUNT, home_region: "us-east-1", cluster_arn: null, install_id: INSTANCE }
          : undefined;
      const t = await setup(launcherTag(ALICE), license, hub);
      const optional = "invite_name" in picked || "accounts_mode" in picked;
      const screen = await t.h.get(ALICE, optional ? "/genesis?options=1" : "/genesis");
      const words = codeWords(SETUP_CODE).join(" ");
      // The form as a browser posts it: its defaults (identity ticked, the install's scope), then what was picked.
      const edits: Record<string, string | string[]> = { display: "AB", words };
      for (const [name, value] of Object.entries(picked)) {
        if (typeof value === "string") edits[name] = value;
        else if (Array.isArray(value)) edits[name] = [...value];
      }
      const values = fillDraftForm(screen.body, "genesis", edits, "/genesis/draft");
      const next = await t.h.post(ALICE, "/genesis/draft", values);
      const linkOf = (body: string) => {
        const fragment = /href="https:[^"]+\/enrol#([A-Za-z0-9_-]+)"/.exec(body)?.[1];
        if (fragment === undefined) throw new Error("No signer link");
        return JSON.parse(Buffer.from(fragment, "base64url").toString("utf8"));
      };
      expect(next.status, next.body.slice(0, 200)).toBe(200);
      const current = linkOf(next.body);
      const actual = JSON.parse(current.body);
      expect(actual.keeper.keeper_id).toBe(actual.actor);
      expect(actual.license).toBe(license ?? null);
      expect(next.body).not.toContain('name="license"');
      t.clock.t = t.L.t + MIN;
      const completed = await checkFoundingDraft(next, t.L.t, "wardensec.example.com");
      if (!completed.submission) throw new Error("missing signer form");
      const result = await t.h.post(ALICE, current.return, completed.submission.fields);
      expect(result.status).toBe(200);
      const state = fold(t.L.input({ trust: { models: [], release: INSTALL.release } }), t.L.now(2 * MIN));
      expect(state.degraded).toBeNull();
      expect(state.head?.seq).toBe(0);
      expect(state.genesis?.defend?.classes ?? []).toEqual(classes ?? []);
      if (hub) expect(state.policy["scope.regions"]).toEqual({ mode: "only", regions: [hub.home_region] });
      expect(state.license.state).toBe(license ? "valid" : "unlicensed");
      const landed = t.L.hub[0];
      if (!landed?.bytes) throw new Error("missing the stored position-zero record");
      registerConsoleFoundingWalk(completed, values, { key: landed.key, bytes: landed.bytes }, state);
    },
  );

  it("carry the setup licence through a cluster choice and retry", async () => {
    const cluster = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/one`;
    const t = await setup(launcherTag(ALICE), DEFEND_LIC, {
      account_id: ACCOUNT,
      home_region: "us-east-1",
      cluster_arn: cluster,
      install_id: "abcd2345",
    });
    const board = dashboardInput();
    const dashboard = vi.fn(async () => ({
      ...board,
      coverage: {
        ...board.coverage,
        cluster_rows: ["one", "two"].map((name) => ({
          name,
          account: ACCOUNT,
          region: "us-east-1",
          observation: "unread" as const,
          observed_from_aws: true as const,
        })),
      },
    }));
    t.h.deps.store.dashboard = dashboard as unknown as typeof t.h.deps.store.dashboard;
    const screen = await t.h.get(ALICE, "/genesis?options=1");
    // Nobody has proved to be the owner yet: the field shows the shape of a cluster name, and none of the account's.
    expect(screen.body).toContain(esc(W.cluster_example));
    expect(screen.body).not.toContain(cluster);
    expect(screen.body).not.toContain("cluster_pick");
    const fields = {
      first_signature: "1",
      display: "AB",
      words: codeWords(SETUP_CODE).join(" "),
      defend: "now",
      defend_class: "identity",
      options: "1",
      clusters_mode: "only",
      clusters: cluster,
      regions_mode: "only",
      regions: "bad region",
    };
    const error = await t.h.post(ALICE, "/genesis/draft", fields, "first-signature");
    expect(error.status).toBe(422);
    expect(error.body).toContain(`>${cluster}</textarea>`);
    expect(error.body).not.toContain('name="license"');
    expect(error.body).not.toContain(DEFEND_LIC);
    const next = await t.h.post(ALICE, "/genesis/draft", { ...fields, regions: "us-east-1" }, "first-signature");
    expect(next.status, /id="ob-error"[^>]*>([^<]+)/.exec(next.body)?.[1]).toBe(200);
    expect(next.body).toContain(cluster);
    expect(next.body).toContain(esc(W.line_license));
    expect(next.body).not.toContain(DEFEND_LIC);
  });

  it("keeps the one-screen draft to its displayed choices and the Review intent to its own flow", async () => {
    const t = await setup();
    const screen = await t.h.get(ALICE, "/genesis");
    const drawn = asBrowserPosts(screen.body);
    const screenMain = screen.body.slice(screen.body.indexOf("<main"), screen.body.indexOf("</main>"));
    const fields: Record<string, string | readonly string[]> = {
      ...drawn,
      intent: /name="intent" value="([^"]+)"/.exec(screenMain)?.[1] ?? "",
      display: "AB",
      words: codeWords(SETUP_CODE).join(" "),
    };
    const unseen: Record<string, string>[] = [
      { anchor_utc: "07:30" },
      { defend: "later", license: DEFEND_LIC },
      { options: "1", cluster_pick: "a".repeat(257), clusters_mode: "only" },
    ];
    for (const extra of unseen) {
      const result = await t.h.post(ALICE, "/genesis/draft", { ...fields, ...extra });
      expect(result.status).toBe(422);
      expect(result.body).not.toContain("/enrol#");
    }
    const { first_signature: _oneScreen, ...withoutMarker } = fields;
    const changed = await t.h.post(ALICE, "/genesis/draft", withoutMarker);
    expect(changed.status).toBe(400);
    expect(changed.body).not.toContain("/enrol#");
  });

  const WORDS = codeWords(SETUP_CODE).join(" ");
  const mainOf = (html: string) => /<main[\s\S]*<\/main>/.exec(html)?.[0] ?? "";
  /** What stands on the page without opening a fold. */
  const inTheOpen = (html: string) => screenText(mainOf(html).replace(/<details\b[\s\S]*?<\/details>/g, ""));
  const draftOf = (html: string) => {
    const fragment = /href="https:[^"]+\/enrol#([A-Za-z0-9_-]+)"/.exec(html)?.[1];
    if (fragment === undefined) throw new Error("No signer link");
    return JSON.parse(JSON.parse(Buffer.from(fragment, "base64url").toString("utf8")).body);
  };
  /** The two forms of step 1: the one with the setup words, and the one setup's terminal waits for. */
  const twoForms = async () => {
    const pairing = (open: boolean) => ({
      offer: async () => (open ? { license: null, deployment: null } : null),
      prepare: (_commitment: string, input: GenesisDraftInput) => {
        const { display, emailHmac, instanceId, signingHostname, consoleOrigin, install, carry } = input;
        const rest = {
          display,
          emailHmac,
          instanceId,
          signingHostname,
          consoleOrigin,
          install,
          ...(carry ? { carry } : {}),
        };
        const made = draftGenesis({ ...rest, words: WORDS, owner: ALICE }, new Date(Date.UTC(2026, 9, 22)));
        return Promise.resolve(made.ok ? made.draft : null);
      },
      stage: async () => true,
    });
    const make = (open: boolean) => setup(launcherTag(ALICE), undefined, undefined, pairing(open));
    return [
      { form: "first-signature", fields: { first_signature: "1", words: WORDS }, t: await make(false) },
      { form: "paired-first-signature", fields: { pair: "1", pair_edit: "1" }, t: await make(true) },
    ] as const;
  };

  it("invites nobody when a browser fills in fields that were never shown", async () => {
    // What a browser sent on the day this was found: a saved name, a saved address, and nobody saw either.
    const saved = { invite_name: "Alex Kim", invite_email: "alex@example.com" };
    for (const { t, form, fields } of await twoForms()) {
      const plain = await t.h.post(ALICE, "/genesis/draft", { ...fields, display: "AB" }, form);
      for (const filled of [
        saved,
        { invite_name: "", invite_email: saved.invite_email },
        { ...saved, invite_email: "" },
      ]) {
        const unseen = { ...filled, accounts_mode: "only", accounts: OTHER, regions_mode: "only", regions: "wrong" };
        const res = await t.h.post(ALICE, "/genesis/draft", { ...fields, display: "AB", ...unseen }, form);
        expect(res.status, `${form} ${/id="ob-error"[^>]*>([^<]+)/.exec(res.body)?.[1]}`).toBe(200);
        const body = draftOf(res.body);
        expect(body.invite ?? null, form).toBeNull();
        // What is watched stays what setup said, too.
        expect(body.policy, form).toEqual(draftOf(plain.body).policy);
        expect(res.body, form).not.toContain("You also invite");
        expect(res.body, form).not.toContain(saved.invite_email);
      }
    }
  });

  it("names the empty field of an invitation, and keeps the filled one in the open", async () => {
    for (const { t, form, fields } of await twoForms()) {
      const send = (invite: Record<string, string>) =>
        t.h.post(ALICE, "/genesis/draft", { ...fields, display: "AB", options: "1", ...invite }, form);
      const cases = [
        [
          { invite_name: "", invite_email: "sam@example.com" },
          "The second approver has an e-mail address but no name. Add the name, or empty the field.",
          "ob-invite_name",
          'name="invite_email" maxlength="254" autocomplete="off" value="sam@example.com"',
        ],
        [
          { invite_name: "Sam Lee", invite_email: "" },
          "The second approver has a name but no e-mail address. Add the address, or empty the field.",
          "ob-invite_email",
          'name="invite_name" maxlength="64" autocomplete="off" value="Sam Lee"',
        ],
      ] as const;
      for (const [invite, says, field, kept] of cases) {
        const res = await send(invite);
        expect(res.status, form).toBe(422);
        const main = mainOf(res.body);
        expect(inTheOpen(res.body), form).toContain(says);
        expect(main, form).toContain(kept);
        expect(main, form).toContain('name="options" value="1"');
        expectBelow(main, field, says);
        expect(main, form).not.toContain("/enrol#");
      }
    }
  });

  it("says whom you invite, with the full address, before the passkey, and Back keeps it", async () => {
    const invite = { options: "1", invite_name: "Sam Lee", invite_email: "sam@example.com" };
    for (const { t, form, fields } of await twoForms()) {
      const res = await t.h.post(ALICE, "/genesis/draft", { ...fields, display: "AB", ...invite }, form);
      expect(res.status, form).toBe(200);
      expect(mainOf(res.body), form).toContain("<h1>Create your passkey</h1>");
      const open = inTheOpen(res.body);
      expect(open, form).toContain(
        "You also invite Sam Lee, sam@example.com. After you sign, this person can become an approver.",
      );
      expect(open, form).toContain(`Step 2 of 2. The next page opens at ${SIGN_HOST}.`);
      expect(open.toLowerCase(), form).not.toContain("founder");
      expect(draftOf(res.body).invite?.display, form).toBe("Sam Lee");
      const back = await t.h.post(
        ALICE,
        "/genesis/draft",
        fillDraftForm(res.body, "genesis", { change: "1" }, "/genesis/draft"),
      );
      expect(back.status, form).toBe(200);
      expect(mainOf(back.body), form).toContain('value="Sam Lee"');
      expect(mainOf(back.body), form).toContain('value="sam@example.com"');
      expect(mainOf(back.body).includes('name="pair_edit"'), form).toBe(form !== "first-signature");
      expect(mainOf(back.body).includes('name="words"'), form).toBe(form === "first-signature");
    }
  });

  /** The error stands under its own field: after its input, before the next label. The field points at it. */
  function expectBelow(main: string, field: string, says: string) {
    const input = main.indexOf(` id="${field}"`);
    const error = main.indexOf(`id="ob-error" role="alert">${esc(says)}</p>`);
    expect(input, says).toBeGreaterThan(-1);
    expect(error, says).toBeGreaterThan(input);
    expect(main.slice(input, error), says).not.toContain("<label");
    const tag = main.slice(main.lastIndexOf("<", input), main.indexOf(">", input));
    expect(tag, says).toContain('aria-invalid="true"');
    expect(tag, says).toMatch(/aria-describedby="[^"]*ob-error"/);
  }

  it("each refusal stands under its field, keeps the name and never returns a setup word", async () => {
    const code = drawSetupV2((n) => new Uint8Array(n).fill(9)).code;
    const words = codeWords(code);
    const tag = ownerCommitment(code, ownerFingerprint(code, ALICE)) as string;
    const elsewhere = codeWords(drawSetupV2((n) => new Uint8Array(n).fill(3)).code);
    const last = words.at(-1) ?? "";
    const swapped = [...words.slice(0, -2), last, words.at(-2) ?? ""];
    const t = await setup(tag, undefined, undefined, {
      offer: async () => null,
      prepare: async () => null,
      stage: async () => true,
    });
    const ended = t.h.deps.hubParameterStack;
    const window = (value: "yes" | "no") =>
      Promise.resolve({
        retryAt: 0,
        checks: { gate: { verified: true, params: { GateBootstrap: value }, createdMs: t.L.t - MIN } },
      } as never);
    const cases: [string, string, readonly string[], string, boolean?][] = [
      ["Type your name.", "ob-display", words, "  "],
      ["Paste the setup words.", "genesis-words", [], "Alex Kim"],
      [
        "You pasted 26 words. The file has 27. Copy the whole of line 2.",
        "genesis-words",
        words.slice(0, 26),
        "Alex Kim",
      ],
      ["You pasted 1 word. The file has 27. Copy the whole of line 2.", "genesis-words", words.slice(0, 1), "Alex Kim"],
      [
        "Word 14 is not one of the setup words. Check its spelling.",
        "genesis-words",
        words.map((w, i) => (i === 13 ? "tabel" : w)),
        "Alex Kim",
      ],
      [
        "One of the words is wrong or out of order. Copy the whole of line 2 again.",
        "genesis-words",
        swapped,
        "Alex Kim",
      ],
      [
        `These words belong to another install. Use the file ${wordsFile(tag)}. Nothing was signed.`,
        "genesis-words",
        elsewhere,
        "Alex Kim",
      ],
      [
        "Setup is still running. Come back when it says that it is finished. Nothing was signed.",
        "genesis-words",
        words,
        "Alex Kim",
        true,
      ],
    ];
    for (const [says, field, posted, display, running] of cases) {
      t.h.deps.hubParameterStack = running === true ? () => window("yes") : ended;
      const fields = { first_signature: "1", display, words: posted.join(" ") };
      const res = await t.h.post(ALICE, "/genesis/draft", fields, "first-signature");
      expect(res.status, says).toBe(422);
      const main = mainOf(res.body);
      expect(main.match(/role="alert"/g), says).toHaveLength(1);
      expectBelow(main, field, says);
      expect(main, says).toContain(`required value="${display.trim()}"`);
      expect(main, says).toMatch(/<textarea id="genesis-words"[^>]*><\/textarea>/);
      for (let i = 1; i < posted.length; i++) {
        expect(res.body, says).not.toContain(`${posted[i - 1]} ${posted[i]}`);
      }
      expect(res.body, says).not.toContain("tabel");
      expect(res.body, says).not.toContain("/enrol#");
    }
    // The same form, with the words of this install, goes on.
    t.h.deps.hubParameterStack = ended;
    const fields = { first_signature: "1", display: "Alex Kim", words: words.join(" ") };
    expect((await t.h.post(ALICE, "/genesis/draft", fields, "first-signature")).status).toBe(200);
  });

  it("refuses Defend with nothing it may do, and opens the fold that asks", async () => {
    const t = await setup(launcherTag(ALICE), DEFEND_LIC);
    const words = codeWords(SETUP_CODE).join(" ");
    const res = await t.h.post(
      ALICE,
      "/genesis/draft",
      { first_signature: "1", display: "AB", defend: "now", words },
      "first-signature",
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain(esc(REFUSAL_WORDS.defend_classes));
    expect(res.body).toContain('<details class="fold ob-kinds" open>');
    expect(res.body).not.toContain('name="invite_name"');
    expect(t.L.hub).toEqual([]);
  });

  it("names wrong setup words, not a missing licence, when Defend cannot open the setup licence", async () => {
    const t = await setup(launcherTag(ALICE), DEFEND_LIC);
    const other = codeWords("ZYXWVUTSRQPONMLKJIHGFEDC").join(" ");
    const res = await t.h.post(
      ALICE,
      "/genesis/draft",
      { first_signature: "1", display: "AB", defend: "now", defend_class: "identity", words: other },
      "first-signature",
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain(
      `These words belong to another install. Use the file ${wordsFile(launcherTag(ALICE))}. Nothing was signed.`,
    );
    expect(res.body).not.toContain(esc(W.refused_defend_licence));
    expect(res.body).not.toContain(other);
    expect(t.L.hub).toEqual([]);
  });

  it("keeps the name and returns to Watch after refusing Defend without a license", async () => {
    const t = await setup();
    const words = codeWords(SETUP_CODE).join(" ");
    const res = await t.h.post(
      ALICE,
      "/genesis/draft",
      { first_signature: "1", display: "AB", defend: "now", defend_class: "identity", words },
      "first-signature",
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain(esc(W.refused_defend_licence));
    expect(res.body).toContain('required value="AB"');
    expect(res.body).not.toContain('name="defend"');
    expect(res.body).not.toContain(words);
    expect(res.body).not.toContain("/enrol#");
    expect(t.L.hub).toEqual([]);
  });

  it("one primary action records the first signature before offering a spare", async () => {
    const t = await setup(launcherTag(ALICE));
    const { res, link } = await drafted(t);
    expect(res.status, res.body).toBe(200);
    expect(JSON.parse(link.body).setup).toEqual({ code: SETUP_CODE, owner_fp: ownerFingerprint(SETUP_CODE, ALICE) });

    const consoleOrigin = JSON.parse(link.body).install.console_origin as string;
    const registrar = fakeRegistrar(-7, SIGN_HOST);
    type CreatedPasskey = {
      rawId: ArrayBuffer;
      response: {
        getPublicKey(): ArrayBuffer;
        getAuthenticatorData(): ArrayBuffer;
        getPublicKeyAlgorithm(): number;
      };
    };
    const capture: { credential?: CreatedPasskey } = {};
    const tab = openPage(
      signerPage({
        page: "enrol",
        nonce: "bm9uY2U=",
        consoleOrigin,
        instanceId: t.h.deps.config.config.instance_id,
        signingHostname: SIGN_HOST,
      }),
      {
        hash: Buffer.from(JSON.stringify(link)).toString("base64url"),
        hostname: SIGN_HOST,
        now: draftedAt(link.body),
        create: async (options) => {
          capture.credential = (await registrar.create(options)) as CreatedPasskey;
          return capture.credential;
        },
      },
    );
    const action = "Make a passkey and sign";
    await tab.until("the signing action", () => tab.button(action) !== undefined);
    expect(tab.root.all("button").map((b) => [b.textContent, b.className])).toEqual([[action, "primary"]]);
    const draft = seal(createHash("sha256").update(link.body).digest("hex"));
    const chips = tab.root.all("ol").find((list) => list.className === "seal-chips");
    expect(chips?.children.map((word) => word.textContent)).toEqual(draft?.words);
    expect(tab.root.all("p").find((p) => p.className === "seal-label")?.textContent).toBe(
      "Check words for this record (draft)",
    );
    expect(tab.root.textContent.match(/Add a spare passkey on a separate device/g)).toHaveLength(1);
    expect(tab.root.textContent).toContain("ask the account administrator to remove Warden and reinstall it");
    expect(tab.root.textContent).not.toContain("warden recover --new-generation");
    expect(tab.document.submissions).toHaveLength(0);

    tab.button(action)?.click();
    await tab.until("the console submission", () => tab.document.submissions.length > 0);
    expect(tab.document.submissions).toHaveLength(1);
    expect(tab.creates).toHaveLength(1);
    expect(tab.gets).toHaveLength(0);
    expect(tab.button("Finish")).toBeUndefined();
    const submission = tab.document.submissions[0];
    if (submission === undefined) throw new Error("missing console submission");
    expect(submission.action).toBe(`${consoleOrigin}/authority/genesis/decide`);
    const created = capture.credential;
    if (!created) throw new Error("missing authenticator response");
    const id = Buffer.from(created.rawId).toString("base64url");
    const attestation = created.response;
    const spki = Buffer.from(attestation.getPublicKey()).toString("base64url");
    const model = Buffer.from(attestation.getAuthenticatorData()).subarray(37, 53).toString("hex");
    const aaguid = [
      model.slice(0, 8),
      model.slice(8, 12),
      model.slice(12, 16),
      model.slice(16, 20),
      model.slice(20),
    ].join("-");
    const claim = { credential_id: id, alg: attestation.getPublicKeyAlgorithm(), spki, aaguid };
    const pre = JSON.parse(link.body);
    const submitted = JSON.parse(submission.fields.record ?? "");
    expect(submitted.body_c14n).toBe(canon({ ...pre, keeper: { ...pre.keeper, credentials: [claim] } }));
    for (const modified of [
      { ...claim, spki: fakeRegistrar(-7, SIGN_HOST).spki.toString("base64url") },
      { ...claim, credential_id: Buffer.from("other-passkey").toString("base64url") },
    ]) {
      expect(
        verifyKeeperEnrolment({
          ceremony: submitted.ceremonies[0],
          challenge: enrolChallenge(pre) ?? "",
          claim: modified,
          last_modified_ms: t.L.t + MIN,
          party: { rp_id: SIGN_HOST, origin: `https://${SIGN_HOST}` },
          models: [],
          restricted_aaguids: [],
          known_credential_ids: new Set(),
          tombstoned_credential_ids: new Set(),
        }),
      ).toEqual({ ok: false, reason: "claim_mismatch" });
      const record = canon({
        ...submitted,
        body_c14n: canon({ ...pre, keeper: { ...pre.keeper, credentials: [modified] } }),
      });
      t.clock.t = t.L.t + MIN;
      expect((await t.h.post(ALICE, link.return, { ...submission.fields, record })).status).not.toBe(200);
      expect(t.L.hub).toHaveLength(0);
    }
    t.clock.t = t.L.t + MIN;
    const out = await t.h.post(ALICE, link.return, submission.fields);
    expect(out.status, out.body).toBe(200);
    expect(out.body).toContain("Recorded at position 0.");
    expect(out.body).toContain('<a class="button primary" href="/">See what Warden found</a>');
    expect(out.body).toContain('<a href="/settings#your-passkeys">Add a second passkey</a>');
    expect(out.body).not.toContain("warden recover --new-generation");
    const state = fold(t.L.input(), t.L.now(2 * MIN));
    expect(state.degraded).toBeNull();
    expect(state.head?.seq).toBe(0);
    const credentials = state.roster.keepers[0]?.credentials;
    expect(credentials).toHaveLength(1);
    const fingerprint = createHash("sha256").update(Buffer.from(spki, "base64url")).digest("hex");
    expect(credentials?.[0]?.spki_sha256).toBe(fingerprint);
    expect(out.body).toContain(
      `This passkey now belongs to the first approver. Fingerprint <span class="mono" title="${fingerprint}">${fingerprint.slice(0, 16)}…</span>`,
    );
    expect(t.L.hub).toHaveLength(1);
    const bytes = t.L.hub[0]?.bytes;
    if (!bytes || !state.genesis) throw new Error("missing landed first record");
    const output = vi.fn();
    expect(showFoundingReceipt(state, launcherTag(ALICE), bytes, output, () => true)).toBe(true);
    expect(output.mock.calls[0]?.[0]).toContain("ask the account administrator to remove Warden and reinstall it");
  });

  it("the draft and installed seal are labelled and agree across their readbacks", async () => {
    const t = await setup();
    const { res, link } = await drafted(t);
    const draftLabel = "Check words for this record (draft)";
    const installLabel = "Install check words";
    const draftWords = seal(createHash("sha256").update(link.body).digest("hex"))?.words;
    expect(res.body).toContain(`<p class="seal-label">${draftLabel}</p>`);
    for (const word of draftWords ?? []) expect(res.body).toContain(`>${word}</li>`);
    t.clock.t = t.L.t + MIN;
    const out = await t.h.post(ALICE, link.return, {
      intent: link.intent,
      record: finished(link.body, [newKey(JSON.parse(link.body).actor)]),
    });
    expect(out.status, out.body).toBe(200);
    const state = fold(t.L.input(), t.L.now(2 * MIN));
    const installWords = seal(state.install?.genesis_hash ?? "")?.words;
    expect(draftWords).toHaveLength(6);
    expect(installWords).toHaveLength(6);
    expect(installWords).not.toEqual(draftWords);
    const labelled = `${installLabel} <span class="mono">${installWords?.join(" ")}</span>`;
    expect(out.body).toContain(labelled);
    const ledger = await t.h.get(ALICE, "/ledger");
    expect(ledger.status).toBe(200);
    expect(ledger.body).toMatch(
      /<tr><td data-label="Entry"><a href="\/ledger\/0">0<\/a><\/td><td data-label="What">Your first signature<\/td>/,
    );
    expect(ledger.body).toContain(labelled);
    const readback = await t.h.get(ALICE, "/genesis");
    expect(readback.status).toBe(200);
    expect(readback.body).toContain(labelled);
  });

  it("drafts the words alone for an older install whose tag binds no address, and lands at head 0", async () => {
    const t = await setup(setupCommitment(SETUP_CODE));
    const page = await t.h.get(ALICE, "/genesis");
    const words = codeWords(SETUP_CODE).join(" ");
    const controls = fillDraftForm(page.body, "genesis", { display: "AB", words }, "/genesis/draft");
    const draft = await t.h.post(ALICE, "/genesis/draft", controls);
    expect(draft.status, draft.body).toBe(200);
    const completed = await checkFoundingDraft(draft, t.L.t, "wardensec.example.com");
    expect(completed.full.setup).toEqual({ code: SETUP_CODE });
    const submission = completed.submission;
    if (submission === undefined) throw new Error("missing the founding browser submission");
    t.clock.t = t.L.t + MIN;
    const out = await t.h.post(ALICE, new URL(submission.action).pathname, submission.fields);
    expect(out.status, out.body).toBe(200);
    const state = fold(t.L.input(), t.L.now(2 * MIN));
    expect(state.head?.seq).toBe(0);
    const landed = t.L.hub[0];
    if (!landed?.bytes) throw new Error("missing the stored position-zero record");
    registerConsoleFoundingWalk(completed, controls, { key: landed.key, bytes: landed.bytes }, state);
  });

  it("refuses before any passkey when the words and owner do not make the install's commitment", async () => {
    const t = await setup(launcherTag("someone@example.com"));
    const { res, link } = await drafted(t);
    expect(res.status).toBe(422);
    expect(link).toBeNull();
    expect(res.body).toContain(esc(REFUSAL_WORDS.words_install(wordsFile(launcherTag("someone@example.com")))));
    expect(offPlain(res.body)).toEqual([]);
    expect(t.L.hub).toEqual([]);
  });

  it("refuses before any passkey when the install holds no commitment", async () => {
    const t = await setup(null);
    const { res, link } = await drafted(t);
    expect(res.status).toBe(422);
    expect(link).toBeNull();
    expect(res.body).toContain(esc(REFUSAL_WORDS.setup_running));
  });

  // A name drawn more than once (the ticked Defend kinds) is carried as all its values.
  function hidden(html: string): Record<string, string | string[]> {
    const out: Record<string, string | string[]> = {};
    for (const m of html.matchAll(/<input type="hidden" name="([a-z_]+)" value="([^"]*)">/g)) {
      const name = m[1] ?? "";
      if (name === "intent") continue;
      const v = (m[2] ?? "")
        .replace(/&#39;/g, "'")
        .replace(/&quot;/g, '"')
        .replace(/&amp;/g, "&");
      const had = out[name];
      out[name] = had === undefined ? v : [...(typeof had === "string" ? [had] : had), v];
    }
    return out;
  }

  function finished(pre: string, keys: readonly Key[]): string {
    const body = JSON.parse(pre) as Record<string, Json> & { keeper: Record<string, Json> };
    const challenge = enrolChallenge(body) ?? "";
    const full = canon({ ...body, keeper: { ...body.keeper, credentials: keys.map(claimOf) } });
    return canon({ v: 2, body_c14n: full, ceremonies: keys.map((k) => ceremonyFor(k, challenge, SIGN_HOST)) });
  }

  it("an installed scanner's founder gets the one setup form with its choices, and no separate Agents step", async () => {
    const t = await setup();
    t.h.deps.config.installedScanner = true;
    const screens = await t.h.get(ALICE, "/genesis");
    expect(screens.status).toBe(200);
    const screensMain = screens.body.slice(screens.body.indexOf("<main"), screens.body.indexOf("</main>"));
    expect(screensMain.match(/<form[^>]*>/g)).toHaveLength(1);
    expect(screens.body.match(/<form[^>]+class="[^"]*onboarding/g)).toHaveLength(1);
    for (const name of ["display", "words"]) expect(screens.body).toContain(`name="${name}"`);
    expect(screens.body).not.toMatch(/href="\/(?:agents|genesis\/agents)"/);
    expect(screens.body).not.toContain('name="agents"');
    const review = await t.h.post(ALICE, "/genesis/review", { display: "AB" }, ONBOARDING_REVIEW_FORM);
    expect(review.status, review.body).toBe(200);
    const reviewMain = review.body.slice(review.body.indexOf("<main"), review.body.indexOf("</main>"));
    expect(reviewMain.match(/<form[^>]*>/g)).toHaveLength(1);
    expect(review.body).not.toMatch(/href="\/(?:agents|genesis\/agents)"/);
  });

  async function checkInvite(t: Awaited<ReturnType<typeof setup>>, state: ReturnType<typeof fold>) {
    const invite = state.roster.invites[0];
    const owner = state.genesis?.owner_channel;
    if (!invite || !owner) throw new Error("missing founding invite or owner channel");
    expect(invite).toMatchObject({
      seq: 0,
      body_sha256: state.install?.genesis_body_sha256,
      email_hmac: hmac(BASE_CHOICES.invite_email),
    });
    const key = doorKey(invite.body_sha256);
    expect(t.doors.keys("door/")).toEqual([key]);
    const opening = await channelOpeningReader((k) => t.doors.get(k), state)(owner.channel_id);
    expect(opening?.address).toBe(ALICE);
    const now = () => t.clock.t + MIN;
    const user = { status: "CONFIRMED", enabled: true, created: new Date(now()), modified: new Date(now()) };
    const users = new Map([[OWNER_DOOR, { ...user, username: OWNER_DOOR }]]);
    const create = vi.fn((_pool: string, name: string) => {
      const username = name.toLowerCase();
      const invited = { ...user, username, status: "FORCE_CHANGE_PASSWORD" };
      users.set(username, invited);
      return Promise.resolve(invited);
    });
    const remove = vi.fn(async (_pool: string, name: string) => users.delete(name.toLowerCase()));
    const reconcile = (store: MemoryGateStore, current = state) =>
      reconcileDoors(current, {
        store,
        now,
        peopleKey: async () => people,
        poolId: "eu-west-1_AbCdEf123",
        cognito: {
          adminCreateUser: create,
          adminGetUser: async (_, name) => users.get(name.toLowerCase()) ?? null,
          adminDeleteUser: remove,
          listDoorUsers: async () => ({ items: [...users.values()], next: null }),
        },
      });
    const saved = t.doors.json(key) as { openings: object[] };
    for (const changed of [
      { v: 1, openings: saved.openings },
      { v: 1, openings: saved.openings, address: "other@example.com" },
      { ...saved, openings: [{ ...saved.openings[0], nonce: "0".repeat(32) }] },
      { v: 1, address: BASE_CHOICES.invite_email },
    ]) {
      const damaged = new MemoryGateStore(now);
      await damaged.putIfAbsent(key, Buffer.from(JSON.stringify(changed)));
      expect((await reconcile(damaged)).refusals).toContainEqual(
        expect.objectContaining({ code: "GATE_DOOR_ADDRESS_MISMATCH" }),
      );
    }
    expect(create).not.toHaveBeenCalled();
    const username = `wd-${invite.keeper_id.toLowerCase()}`;
    const kept = async (current: ReturnType<typeof fold>) => {
      const result = await reconcile(t.doors, current);
      expect(result.refusals).toEqual([]);
      expect(result.rows).toContainEqual({ username, state: "invited", record_sha256: invite.body_sha256 });
      expect(result.rows.some((r) => r.state === "removed")).toBe(false);
      expect(create).toHaveBeenCalledTimes(1);
      expect(remove).not.toHaveBeenCalled();
      expect(JSON.stringify([result, t.nd.lines])).not.toContain(BASE_CHOICES.invite_email);
    };
    for (let i = 0; i < 4; i++) await kept(state);
    expect(create).toHaveBeenCalledExactlyOnceWith(
      "eu-west-1_AbCdEf123",
      username,
      expect.objectContaining({ address: BASE_CHOICES.invite_email }),
    );
    return kept;
  }

  it.each([
    ["eks", 186],
    ["ecs", 168],
  ] as const)(
    "enrols and confirms a founding invite with the full %s parameter snapshot (%i entries)",
    async (hosting, count) => {
      const params = Array.from({ length: count }, (_, i) => {
        const id = i.toString(16).padStart(17, "0");
        const cluster = `wardensec-${hosting}-abcdefgh-${i}`;
        const examples = [
          ["EncryptionKeyArn", `arn:aws:kms:us-east-1:${ACCOUNT}:key/00000000-0000-4000-8000-${id.slice(-12)}`],
          ["IdentityIssuer", `https://oidc.eks.us-east-1.amazonaws.com/id/${id.padStart(32, "0")}`],
          ["SecurityGroup", `sg-${id}`],
          ["AllowedNetwork", `10.0.${i}.0/24`],
          [
            "DeploymentRoles",
            Array.from({ length: 9 }, (_, n) => `arn:aws:iam::${ACCOUNT}:role/${cluster}-member-${n}`).join(","),
          ],
          ["ClusterArn", `arn:aws:${hosting}:us-east-1:${ACCOUNT}:cluster/${cluster}`],
          [
            "FunctionTargets",
            Array.from(
              { length: 11 },
              (_, n) => `arn:aws:lambda:us-east-1:${ACCOUNT}:function:${cluster}-target-${n}`,
            ).join(","),
          ],
        ] as const;
        const [name, shown] = examples[i % examples.length] ?? examples[0];
        return {
          stack: ["hub", "hubGlobal", "edge", "gate", "address", hosting][i % 6] ?? "hub",
          name: name + i,
          shown,
          value_sha256: createHash("sha256").update(shown).digest("hex"),
        };
      });
      const t = await setup(launcherTag(ALICE), undefined, undefined, undefined, params);
      const { h, L, clock } = t;
      const invitee = BASE_CHOICES.invite_email;
      const founder = fakeRegistrar(-7, SIGN_HOST);
      const second = fakeRegistrar(-7, SIGN_HOST);
      const screen = await h.get(ALICE, "/genesis?options=1");
      const draft = fillDraftForm(
        screen.body,
        "genesis",
        {
          display: "AB",
          invite_name: "CD",
          invite_email: invitee,
          words: codeWords(SETUP_CODE).join(" "),
        },
        "/genesis/draft",
      );
      const decide = async (who: string, kind: string, response: { status: number; body: string }) => {
        expect(response.status, kind).toBe(200);
        const page = kind === "keeper.confirm" ? "warrant" : "enrol";
        const fragment = /href="https:[^"]+\/(?:enrol|warrant)#([A-Za-z0-9_-]+)"/.exec(response.body)?.[1];
        if (!fragment) throw new Error(`no signer link for ${kind}`);
        const device = who === ALICE ? founder : second;
        const tab = openPage(
          signerPage({
            page,
            nonce: "bm9uY2U=",
            consoleOrigin: `https://${HOST}`,
            instanceId: h.deps.config.config.instance_id,
            signingHostname: SIGN_HOST,
          }),
          { hash: fragment, hostname: SIGN_HOST, now: L.t, create: (o) => device.create(o), get: (o) => device.get(o) },
        );
        const action =
          kind === "genesis"
            ? "Make a passkey and sign"
            : page === "enrol"
              ? "Make a passkey"
              : "Sign with your passkey";
        await tab.until(
          "signer review",
          () => tab.button(action) !== undefined || tab.lede.className.includes("error"),
        );
        expect(tab.lede.className, tab.lede.textContent).not.toContain("error");
        tab.button(action)?.click();
        if (kind === "keeper.accept") {
          await tab.until("co-founder credential", () => tab.button("Finish") !== undefined);
          tab.button("Finish")?.click();
        }
        await tab.until("record", () => tab.document.submissions.length === 1);
        const fields = tab.document.submissions[0]?.fields;
        if (!fields?.record) throw new Error("no signed record");
        if (kind !== "genesis") {
          expect(new URLSearchParams(fields).toString().length).toBeGreaterThan(65536);
          expect(Buffer.byteLength(fields.record)).toBeGreaterThan(65536);
        }
        clock.t = L.t + MIN;
        const result = await h.post(who, `/authority/${kind}/decide`, fields);
        expect(result.status, kind).toBe(200);
        L.wait(2 * MIN);
        h.clock.now = new Date(L.t);
        return JSON.parse(fields.record).body_c14n as string;
      };
      const genesis = await decide(ALICE, "genesis", await h.post(ALICE, "/genesis/draft", draft));
      const state = fold(L.input(), L.now());
      expect(state.genesis?.params).toHaveLength(count);
      const kept = await checkInvite(t, state);
      h.deps.people = { fold: () => Promise.resolve(fold(L.input(), L.now())), emailHmac: hmac };
      const panel = await h.get(invitee, "/settings?tab=people");
      const acceptForm = fillDraftForm(panel.body, "keeper.accept", { note: "I join as the second approver." });
      const acceptance = await decide(
        invitee,
        "keeper.accept",
        await h.post(invitee, "/authority/keeper.accept/draft", acceptForm),
      );
      expect(JSON.parse(acceptance).ref_body_c14n === genesis).toBe(true);
      const accepted = fold(L.input(), L.now());
      expect(accepted.roster.keepers.some((k) => k.state === "pending_confirm")).toBe(true);
      await kept(accepted);
      const settings = await h.get(ALICE, "/settings?tab=people");
      const confirmForm = fillDraftForm(settings.body, "keeper.confirm", { note: "We compared the fingerprints." });
      expect(String(confirmForm.fields).length).toBeGreaterThan(16 * 1024);
      const confirmation = await decide(
        ALICE,
        "keeper.confirm",
        await h.post(ALICE, "/authority/keeper.confirm/draft", confirmForm),
      );
      expect(JSON.parse(confirmation).ref_body_c14n === acceptance).toBe(true);
      L.wait(10 * MIN);
      const confirmed = fold(L.input(), L.now());
      expect(confirmed.degraded).toBeNull();
      expect(confirmed.roster.keepers.filter((k) => k.state === "confirmed")).toHaveLength(2);
      await kept(confirmed);
    },
  );

  it("requires the exact enrolment seal and the signed invite address before calling the notary", async () => {
    const t = await setup(launcherTag(ALICE));
    const draft = async () => {
      const screen = await t.h.get(ALICE, "/genesis?options=1");
      const values = fillDraftForm(
        screen.body,
        "genesis",
        {
          display: "AB",
          words: codeWords(SETUP_CODE).join(" "),
          invite_name: "CD",
          invite_email: "CD@example.com",
        },
        "/genesis/draft",
      );
      const res = await t.h.post(ALICE, "/genesis/draft", values);
      const signed = await checkFoundingDraft(res, t.L.t, "wardensec.example.com");
      if (!signed.submission?.fields.door) throw new Error("missing signed door");
      return signed.submission.fields;
    };
    const fields = await draft();
    const { door, ...rest } = fields;
    const challenge = enrolChallenge(JSON.parse(JSON.parse(fields.record ?? "").body_c14n));
    if (!challenge || !door) throw new Error("missing challenge");
    const wrong = sealer.seal("other@example.com", Buffer.from(challenge, "base64url").toString("hex"));
    for (const attempt of [
      rest,
      { ...rest, door: "x" },
      { ...rest, door: (await draft()).door ?? "" },
      { ...rest, door: wrong },
      { ...rest, door: [door, door] },
      { ...rest, door: (door[0] === "a" ? "b" : "a") + door.slice(1) },
    ]) {
      expect((await t.h.post(ALICE, "/authority/genesis/decide", attempt)).status).toBe(400);
    }
    expect(t.notary).not.toHaveBeenCalled();
    expect(t.L.hub).toHaveLength(0);
  });

  it("the first sign-in lands on onboarding; Review, one signature, and the choices are in effect", async () => {
    const t = await setup(launcherTag(ALICE));
    const landing = await t.h.get(ALICE, "/");
    expect(landing.status).toBe(200);
    expect(landing.body).toContain("<h1>One step is left: make yourself the approver</h1>");
    expect(landing.body).toContain('<a class="button primary" href="/genesis">Start (about 2 minutes)</a>');
    const screens = await t.h.get(ALICE, "/genesis");
    expect(screens.body).toContain(esc(W.title));
    expect(screens.body.match(/<form[^>]+class="[^"]*onboarding/g)).toHaveLength(1);
    expect(screens.body).toContain('action="/genesis/draft"');
    expect(screens.body).not.toContain('name="accounts_mode"');
    expect(screens.body).not.toContain('name="defend"');
    expect(screens.body).not.toContain('href="/agents"');
    // Two folds: where the words are, and what changes after the signature. No Defend action fold.
    expect(screens.body).not.toContain(BENCH_LINE);
    expect(screens.body).not.toContain("setup genesis");
    expect(screens.body.match(/<details class="fold/g)).toHaveLength(2);
    expect(screens.body).toContain(esc(W.removal_line));

    const review = await t.h.post(ALICE, "/genesis/review", BASE_CHOICES, ONBOARDING_REVIEW_FORM);
    expect(review.status, review.body).toBe(200);
    expect(review.body).toContain(esc(W.review_lede));
    expect(review.body).toContain('name="words"');
    expect(review.body).toContain('action="/genesis/draft"');
    expect(review.body).not.toContain("setup genesis");
    expect(review.body.match(/class="primary"/g)).toHaveLength(1);
    // Each screen's Change button comes before Sign in the form, so a single-line field here would send Enter to a Change:
    // the only visible field is the words box, a textarea, which Enter does not submit.
    const form = review.body.slice(
      review.body.indexOf('<form method="post" action="/genesis/draft" class="review-form">'),
    );
    const visibleInputs = [...form.matchAll(/<input\b[^>]*>/g)]
      .map((m) => m[0])
      .filter((t) => !/type="hidden"/.test(t));
    expect(visibleInputs).toEqual([]);
    expect(review.body).toContain(esc(W.line_watch_only));
    expect(review.body).toContain(esc(W.line_invite("CD")));
    expect(review.body).toContain(esc(W.line_owner(ALICE)));
    expect(plainViolations(screenText(review.body), { keepers: 1 })).toEqual([]);
    // Review carries the choices, never the words.
    const fields = hidden(review.body);
    expect(fields).toMatchObject({ accounts_mode: "only", weekday: "fri", defend: "watch" });

    const words = codeWords(SETUP_CODE).join(" ");
    const controls = fillDraftForm(review.body, "genesis", { words }, "/genesis/draft", esc(W.sign));
    const res = await t.h.post(ALICE, "/genesis/draft", controls);
    expect(res.status, res.body).toBe(200);
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/enrol#([A-Za-z0-9_-]+)"/.exec(res.body);
    const link = JSON.parse(Buffer.from(m?.[1] ?? "", "base64url").toString("utf8"));
    const pre = JSON.parse(link.body);
    expect(pre.policy.map((c: { key: string }) => c.key)).toContain("digest.board_weekday");
    expect(pre.invite.display).toBe("CD");
    expect(JSON.stringify(link)).not.toContain(BASE_CHOICES.invite_email);
    expect(pre.defend).toBeUndefined();

    const completed = await checkFoundingDraft(res, t.L.t, "wardensec.example.com");
    t.clock.t = t.L.t + MIN;
    if (!completed.submission) throw new Error("missing signer form");
    const out = await t.h.post(ALICE, link.return, completed.submission.fields);
    expect(out.status, out.body).toBe(200);
    const s = fold(t.L.input(), t.L.now(2 * MIN));
    const landed = t.L.hub[0];
    if (!landed?.bytes) throw new Error("missing the stored position-zero record");
    registerConsoleFoundingWalk(completed, controls, { key: landed.key, bytes: landed.bytes }, s);
    expect(s.degraded).toBeNull();
    expect(s.policy["digest.board_weekday"]).toBe("fri");
    expect(s.policy["scope.accounts"]).toEqual({ mode: "only", accounts: [ACCOUNT, OTHER] });
    expect(s.policy["llm.enabled"]).toBe(false);
    expect(s.genesis?.invite?.display).toBe("CD");
    expect(completed.submission.fields.door).toBe(link.door);
    expect(completed.record).not.toContain(BASE_CHOICES.invite_email);
    expect(completed.record).not.toContain(link.door);
    await checkInvite(t, s);

    const after = await t.h.get(ALICE, "/genesis");
    expect(after.body).not.toContain('action="/authority/defend.enable/draft"');
    expect(after.body).toContain("Read back from the first signature");
    expect(after.body).toContain("<h1>Warden is set up.</h1>");
    // Now does not send the founder to onboarding.
    expect((await t.h.get(ALICE, "/")).status).toBe(200);
  });

  it("refuses a review from anyone but the founder, and after the first signature", async () => {
    const t = await setup();
    const other = await t.h.post("bob@example.com", "/genesis/review", CHOSEN, ONBOARDING_REVIEW_FORM);
    expect([403, 401]).toContain(other.status);
    t.L.genesis([newKey("k_01J00000000000000000000001")]);
    const late = await t.h.post(ALICE, "/genesis/review", CHOSEN, ONBOARDING_REVIEW_FORM);
    expect(late.status).toBe(409);
  });

  it("names the screen of a refused choice and drafts nothing", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/genesis/review",
      { display: "AB", options: "1", accounts_mode: "only", accounts: OTHER },
      ONBOARDING_REVIEW_FORM,
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain('id="ob-error"');
    expect(res.body).toContain("AWS accounts Warden watches: Warden could not use one of the lines.");
    expect(res.body).toContain('name="display" maxlength="64" autocomplete="name" required value="AB"');
  });
});

describe("refusals lead on, keep what was typed, and never echo the words or a license", () => {
  async function setup() {
    const L = new Ledger();
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
      emailHmac: hmac,
      sealDoor: sealer.seal,
      openDoor: sealer.open,
      genesis: INSTALL,
    };
    return { L, h };
  }
  const review = (t: Awaited<ReturnType<typeof setup>>, fields: Record<string, string>) =>
    t.h.post(ALICE, "/genesis/review", fields, ONBOARDING_REVIEW_FORM);
  const SAYS: [string, Record<string, string>, string][] = [
    ["a blank name", { display: "   " }, REFUSAL_WORDS.display_empty],
    ["a name over 64 characters", { display: "A".repeat(65) }, REFUSAL_WORDS.display_long(64)],
    [
      "a second approver's name without an address",
      { display: "AB", options: "1", invite_name: "CD" },
      "The second approver has a name but no e-mail address. Add the address, or empty the field.",
    ],
    [
      "a second approver's address without a name",
      { display: "AB", options: "1", invite_email: "cd@example.com" },
      "The second approver has an e-mail address but no name. Add the name, or empty the field.",
    ],
    [
      "a second approver's address that is not one",
      { display: "AB", options: "1", invite_name: "CD", invite_email: "nope" },
      REFUSAL_WORDS.invite_email,
    ],
    [
      "Only these with nothing listed",
      { display: "AB", options: "1", regions_mode: "only" },
      REFUSAL_WORDS.scope_empty("Regions"),
    ],
    ["a time zone that does not exist", { display: "AB", timezone: "Mars/Olympus" }, REFUSAL_WORDS.timezone_bad],
    ["an unexpected browser licence", { display: "AB", license: "abc" }, REFUSAL_WORDS.body_bad],
  ];
  for (const [what, fields, says] of SAYS) {
    it(`${what}: says what to do and drafts nothing`, async () => {
      const t = await setup();
      const res = await review(t, fields);
      expect(res.status).toBe(422);
      expect(res.body).toContain(esc(says));
      expect(res.body).toContain('id="ob-error"');
      expect(res.body).not.toContain("/enrol#");
      expect(offPlain(res.body)).toEqual([]);
    });
  }

  it("ERR-X17: an obsolete cluster list is refused and the current Watching choices submit", async () => {
    const t = await setup();
    const rejected = await review(t, {
      display: "AB",
      options: "1",
      clusters_mode: "only",
      clusters: "example-cluster",
    });
    expect(rejected.status).toBe(422);
    expect(rejected.body).toContain(esc(REFUSAL_WORDS.cluster_scope_at_setup));
    const marked = await review(t, {
      display: "AB",
      first_signature: "1",
      options: "1",
      clusters_mode: "only",
      clusters: "example-cluster",
    });
    expect(marked.status).toBe(422);
    expect(marked.body).toContain(esc(REFUSAL_WORDS.cluster_scope_at_setup));
    const corrected = await review(t, { display: "AB" });
    expect(corrected.status).toBe(200);
  });

  it("wrong setup words go back to Review: the choices are kept, the words box is empty and focused, the words are not echoed", async () => {
    const t = await setup();
    const ok = await review(t, { ...BASE_CHOICES });
    expect(ok.status, ok.body).toBe(200);
    const fields: Record<string, string> = {};
    for (const m of ok.body.matchAll(/<input type="hidden" name="([a-z_]+)" value="([^"]*)">/g)) {
      if (m[1] !== "intent") fields[m[1] ?? ""] = (m[2] ?? "").replace(/&amp;/g, "&");
    }
    const wrong = codeWords(SETUP_CODE).slice(0, 12).join(" ");
    const res = await t.h.post(ALICE, "/genesis/draft", { ...fields, words: wrong }, GENESIS_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain(esc(W.review_title));
    expect(res.body).toContain('id="words-error"');
    expect(res.body).toContain("You pasted 12 words. The file has 13. Copy the whole of line 2.");
    expect(res.body).toContain('name="words"');
    expect(res.body).toMatch(/<textarea id="genesis-words"[^>]* autofocus[^>]*><\/textarea>/);
    expect(res.body).not.toContain(wrong);
    expect(res.body).toContain(esc(W.line_invite("CD")));
    expect(res.body).toContain('name="accounts_mode" value="only"');
    expect(offPlain(res.body)).toEqual([]);
  });

  it("Change a choice returns to setup without the license or setup words", async () => {
    const t = await setup();
    const ok = await review(t, { ...BASE_CHOICES });
    expect(ok.body).toContain('name="change" value="1"');
    const res = await t.h.post(
      ALICE,
      "/genesis/draft",
      { ...BASE_CHOICES, words: "secret words here", change: "1" },
      GENESIS_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    expect(res.body).not.toContain('id="ob-defend"');
    expect(res.body).toContain('name="display" maxlength="64" autocomplete="name" required value="AB"');
    expect(res.body).not.toContain(DEFEND_LIC);
    expect(res.body).not.toContain("secret words here");
    expect(res.body).not.toContain('name="license"');
  });

  it("the page before the passkeys leads back to the form, with the choices and no license", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/genesis/draft",
      { ...BASE_CHOICES, words: codeWords(SETUP_CODE).join(" ") },
      GENESIS_DRAFT_FORM,
    );
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain('name="change" value="1"');
    expect(res.body).not.toContain(DEFEND_LIC);
  });

  it("the page before the passkeys says how to tell an older passkey page, without a browser licence field", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/genesis/draft",
      { ...BASE_CHOICES, words: codeWords(SETUP_CODE).join(" ") },
      GENESIS_DRAFT_FORM,
    );
    expect(res.status, res.body).toBe(200);
    // A passkey page opened before a change still signs the old choices, and shows other words.
    expect(res.body).toContain("It must show these six words. If it shows others, close it.");
    // a flag, never the license
    expect(res.body).not.toContain('name="had_license"');
    expect(res.body).not.toContain(DEFEND_LIC);
    const fields: Record<string, string> = {};
    for (const m of res.body.matchAll(/<input type="hidden" name="([a-z_]+)" value="([^"]*)">/g)) {
      if (m[1] !== "intent") fields[m[1] ?? ""] = (m[2] ?? "").replace(/&amp;/g, "&");
    }
    const again = await t.h.post(ALICE, "/genesis/draft", { ...fields, change: "1" }, GENESIS_DRAFT_FORM);
    expect(again.status).toBe(200);
    expect(again.body).not.toContain('id="ob-defend"');
    expect(again.body).not.toContain('name="license"');
    // no license pasted, none dropped: no note
    const none = await t.h.post(ALICE, "/genesis/draft", { ...BASE_CHOICES, change: "1" }, GENESIS_DRAFT_FORM);
    expect(none.body).not.toContain('name="license"');
  });

  it("a form with no name field at all is refused like a blank one, on both routes", async () => {
    const t = await setup();
    const res = await review(t, { accounts_mode: "all" });
    expect(res.status).toBe(422);
    expect(res.body).toContain(esc(REFUSAL_WORDS.display_empty));
    expect(res.body).not.toContain("First approver: ");
    const draft = await t.h.post(
      ALICE,
      "/genesis/draft",
      { words: codeWords(SETUP_CODE).join(" ") },
      GENESIS_DRAFT_FORM,
    );
    expect(draft.status).toBe(422);
    expect(draft.body).toContain(esc(REFUSAL_WORDS.display_empty));
  });

  it("the words never say 'free Watch license': leaving the box empty starts without a license", () => {
    const all = JSON.stringify([W, REFUSAL_WORDS]);
    expect(all).not.toContain("free Watch");
    expect(REFUSAL_WORDS.licence_format).toContain("start without a license");
    expect(W.line_free).toContain("none yet");
  });

  it("a blank name is refused on Review, not three screens later", async () => {
    const t = await setup();
    const res = await review(t, { display: " \t " });
    expect(res.status).toBe(422);
    expect(res.body).not.toContain("First approver: ");
  });

  it("opening Review or the draft by address says so and sends back to the first signature, not 'your sign-in ended'", async () => {
    const t = await setup();
    for (const path of ["/genesis/review", "/genesis/draft"]) {
      const res = await t.h.get(ALICE, path);
      expect(res.status).toBe(405);
      expect(res.headers.allow).toBe("POST");
      expect(res.body).toContain("Nothing was sent or signed: this address accepts form submissions only.");
      expect(res.body).toContain('href="/genesis">Back to your first signature');
      expect(res.body).not.toContain("sign-in may have ended");
      expect(res.body).not.toContain("answers a form, not a visit");
    }
  });

  it("the refusal pages for a person who cannot, or an install that cannot, say what to do next", async () => {
    const t = await setup();
    const bob = await t.h.post("bob@example.com", "/genesis/review", CHOSEN, ONBOARDING_REVIEW_FORM);
    expect(bob.status).toBe(403);
    expect(bob.body).toContain("Only the person");
    t.L.genesis([newKey("k_01J00000000000000000000001")]);
    const late = await review(t, CHOSEN);
    expect(late.status).toBe(409);
    expect(late.body).toContain("<h1>This step is already done.</h1>");
    expect(late.body).toContain('<a class="button primary" href="/">See what Warden found</a>');
    expect(late.body).not.toContain("Position 0");
  });
});
