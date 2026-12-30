import { createHash } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { ADD_SPARE_PASSKEY, ALL_KEEPER_KEYS_LOST } from "../../authority/genesis-words.js";
import { canon } from "../../authority/kernel/canon.js";
import { describeWarrant, type WarrantFacts } from "../../authority/kernel/describe.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import { fold } from "../../authority/kernel/fold.js";
import { ownerChannel, ownerCommitment, ownerFingerprint } from "../../authority/kernel/genesis.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { codeWords } from "../../authority/setup-words.js";
import { createObsLogger } from "../../log.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { doorKey } from "../../notary/door-address.js";
import { createNotary } from "../../notary/handler.js";
import { readOpeningFile } from "../../notary/opening.js";
import { ACCOUNT, BUCKET, ceremonyFor, claimOf, type Key, MIN, SETUP_CODE } from "../../testing/authority-ledger.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, BOB, consoleHarness, type HarnessOptions, SIGN_HOST, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { GENESIS_DRAFT_FORM } from "../authority/genesis.js";
import { returnFormBytesForKind, returnRecordCharsForKind } from "../authority/limits.js";
import { ROUTES } from "../routes/index.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { claimViolations } from "../words/plain.js";
import { K1, Ledger, newKey, restraint, run, twoKeepers } from "./__fixtures__/authority.js";
import { afterGenesisBody, BENCH_LINE, differsFromDefaults } from "./genesis.js";
import { ONBOARDING_REVIEW_FORM } from "./onboarding.js";
import { doorFacts, recoverBody } from "./recover.js";

// (3.11; 2.2, 4.6, 5): the genesis page says what genesis asks before it exists and reads position 0 back after; the
// recover page shows the doors open now, in the kernel's order, and never the regenesis door the launch release does not have.

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/'/g, "&#39;").replace(/"/g, "&quot;");
/** The title of every address before the first signature. */
const FIRST_PAGE = "One step is left: make yourself the approver";
const mainOf = (html: string): string => /<main[\s\S]*<\/main>/.exec(html)?.[0] ?? "";

describe("the genesis page", () => {
  it("says plainly where a fresh install is, and keeps the license banner for after the first signature", async () => {
    const h = await consoleHarness();
    const L = new Ledger();
    const at = h.clock.now.getTime();
    h.deps.license = () => Promise.resolve({ status: { state: "unlicensed" }, now: { early: at, late: at } });
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    for (const path of ["/needs", "/settings", "/ledger", "/coverage", "/pending", "/assurance", "/cases/parts"]) {
      const before = (await h.get(VIEWER, path)).body;
      // The one step, inside the console's frame: the rail, the attack strip's slot and sign-out stay.
      expect(before, path).toContain(
        `<main id="main" tabindex="-1" class="body"><header class="page-head"><h1>${FIRST_PAGE}</h1></header><p>`,
      );
      expect(before, path).toContain('id="main-nav"');
      expect(before, path).toContain('<form class="signout" method="post" action="/signout">');
      expect(before, path).not.toContain("No license is installed");
    }
    // Install stays itself before the first signature: a strip above it names the step, and is not the page.
    const install = (await h.get(VIEWER, "/install")).body;
    expect(install).not.toContain(`<h1>${FIRST_PAGE}</h1>`);
    expect(install).toContain("<h1>Install</h1>");
    const chat = await h.post(ALICE, "/api/chat", { q: "What can you see?" }, "chat");
    expect(chat.status).toBe(409);
    expect(chat.body).toContain(FIRST_PAGE);
    L.genesis([newKey(K1)]);
    const after = (await h.get(VIEWER, "/needs")).body;
    expect(after).not.toContain("health-setup");
    expect(after).toContain("Unlicensed: watching only");
    expect(after).toContain("No license is installed");
    expect((await h.get(VIEWER, "/genesis")).body).toContain('class="banner warn"');
  });

  it("before the first signature every page names the next step and carries a button to it", async () => {
    const h = await consoleHarness();
    const L = new Ledger();
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    const main = mainOf((await h.get(ALICE, "/")).body);
    expect(main).toMatch(/<a class="button primary" href="\/genesis">/);
    // A link inside a title is drawn without colour or underline (css.ts), so it cannot be the only way on.
    expect(main).not.toMatch(/<h1><a /);
  });

  it("before the first signature, under attack: the strip shows a count, and no address names the case", async () => {
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const c = (await sc.snapshot()).cases[0];
    if (c === undefined) throw new Error("no case");
    const h = await consoleHarness();
    const L = new Ledger();
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    h.deps.live = sc;
    for (const path of ["/", "/settings", "/genesis", "/cases", `/c/${c.case_id}`, "/install"]) {
      const body = (await h.get(ALICE, path)).body;
      expect(body, path).toMatch(
        /<p class="attack-strip"[^>]* role="alert"><b>Active attack[^<]*<\/b><a href="\/genesis">/,
      );
      // The live script would fill the strip with the case's headline, or hide it.
      expect(body.slice(0, body.indexOf("<script nonce")), path).not.toMatch(/data-attack-(?:strip|text|link)/);
      expect(body.replace(/<script[\s\S]*?<\/script>/g, ""), path).not.toContain(c.case_id);
    }
    for (const path of ["/cases", `/c/${c.case_id}`]) {
      const main = mainOf((await h.get(ALICE, path)).body);
      expect(main, path).toContain(FIRST_PAGE);
      expect(main, path).toContain("Warden holds 1 open case. You see it after this step.");
      expect(main, path).not.toMatch(/href="\/c(?:ases)?[/"]/);
    }
  });

  it("after genesis: the install seal, each passkey and every carried choice", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const s = run(L);
    const body = afterGenesisBody(s);
    // the install seal is "check words" on a screen.
    expect(body).toContain("Install check words");
    expect(body).toContain("First approver: AB");
    // Fix v1-15th: the launch release has no Witness, so the readback claims no mail.
    expect(body).toContain("What your first signature holds, line for line:");
    expect(claimViolations(body)).toEqual([]);
    expect(body).not.toContain("Witness mails");
    expect(body).not.toContain("mailed you");
    expect(body).toContain(s.roster.keepers[0]?.credentials[0]?.spki_sha256);
    expect(body).toContain("Nowhere: every policy value is its default.");
  });

  it("opens with what worked and the way on, and keeps every line one fold below", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const s = run(L);
    const none = { defendOff: false, bootstrapOpen: false, regionsMissing: null };
    const body = afterGenesisBody(s, none, { scanRunning: true });
    const at = (words: string) => {
      const i = body.indexOf(words);
      expect(i, words).toBeGreaterThan(-1);
      return i;
    };
    expect(at("<h1>Warden is set up.</h1>")).toBeLessThan(at("Signed by AB. The first scan is running."));
    expect(at("The first scan is running.")).toBeLessThan(at('<a class="button primary" href="/">Go to Home</a>'));
    expect(at("Go to Home")).toBeLessThan(at("Install check words"));
    expect(at("Compare them with the words your terminal printed.")).toBeLessThan(at('<details class="fold">'));
    expect(at('<details class="fold">')).toBeLessThan(at("Read back from the first signature"));
    // Nothing left to do is not a section, and a scan the run list does not show is not claimed.
    expect(body).not.toContain("Still to do");
    expect(afterGenesisBody(s, none)).not.toContain("scan is running");
    const left = afterGenesisBody(s, { ...none, bootstrapOpen: true, defendUnread: true });
    expect(left.indexOf("Still to do")).toBeLessThan(left.indexOf("Install check words"));
    expect(left).toContain("Check whether Defend is active before relying on it.");
    // Defend nobody asked for is an offer beside the list, never on it.
    const offer = afterGenesisBody(s, { ...none, defendOffer: true });
    expect(offer).not.toContain("Still to do");
    expect(offer).toContain("Defend is off. Warden alerts but cannot act.");
  });

  it("names every policy value that differs from the default, with why", () => {
    const t = twoKeepers();
    restraint(t.L, t.a, "assurance.critical_hold", 900, 1200);
    const s = run(t.L);
    expect(differsFromDefaults(s)).toEqual(["assurance.critical_hold"]);
    expect(afterGenesisBody(s)).toContain('href="/ledger/value/assurance.critical_hold"');
  });

  it("says a degraded ledger cannot be read back", () => {
    const t = twoKeepers();
    const body = afterGenesisBody({ ...run(t.L), degraded: "unread" as never });
    expect(body).toContain("did not verify");
    expect(body).not.toContain("Install check words");
  });

  it("is served at /genesis, before and after", async () => {
    const h = await consoleHarness();
    const L = new Ledger();
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    expect((await h.get(VIEWER, "/genesis")).body).toContain("Finish setup");
    L.genesis([newKey(K1)]);
    const after = await h.get(VIEWER, "/genesis");
    expect(after.status).toBe(200);
    expect(after.body).toContain("Read back from the first signature");
  });
});

describe("the recover page", () => {
  it("shows removal and reinstall when every approver passkey is lost", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const state = run(L);
    expect(doorFacts(state)).toMatchObject({ max_live_keys: 1, recovery_committed: false });
    const body = recoverBody(state);
    expect(body).toContain(esc(ALL_KEEPER_KEYS_LOST));
    expect(body).toContain(esc(ADD_SPARE_PASSKEY));
    expect(body).toContain('href="/settings#your-passkeys"');
    expect(body).toContain('href="/runbooks/R-new-generation"');
    expect(body).not.toContain("recover --new-generation");
    expect(body).not.toContain("Revoke the lost passkey with the spare");
  });

  it("keeps a surviving spare's revocation instructions", () => {
    const L = new Ledger();
    L.genesis([newKey(K1), newKey(K1)]);
    const body = recoverBody(run(L));
    const spare = body.indexOf("Revoke the lost passkey with the spare");
    expect(spare).toBeGreaterThan(-1);
    expect(body.indexOf(esc(ALL_KEEPER_KEYS_LOST))).toBeGreaterThan(spare);
    expect(body).not.toContain("recover --new-generation");
  });
});

// (v1 note): the browser genesis write path. The founder alone sees the words field, the keeper form and one Ember
// button; the draft hands the signer's enrolment page a link bound to enrolChallenge(pre-body); the signer's finished
// record comes back to /authority/genesis/decide under that token, and the real notary admits position 0.
describe("the browser genesis write path", () => {
  async function setup(
    founder = ALICE,
    params: readonly { stack: string; name: string; value_sha256: string; shown: string }[] = [],
    over: HarnessOptions = {},
  ) {
    const L = new Ledger();
    // The hub tag as the launcher writes it: the setup code bound to the install's first operator.
    L.genesisCommitment = ownerCommitment(SETUP_CODE, ownerFingerprint(SETUP_CODE, founder));
    const clock = new Clock(L.t);
    const h = await consoleHarness(undefined, over);
    h.clock.now = new Date(L.t);
    const nd = notaryDeps(L, clock, { instance_id: h.deps.config.config.instance_id }).deps;
    // The release bucket's door/ prefix, which only the notary writes.
    const doors = new Map<string, string>();
    const putDoor = (key: string, bytes: Uint8Array) => {
      if (doors.has(key)) return Promise.resolve("taken" as const);
      doors.set(key, Buffer.from(bytes).toString("utf8"));
      return Promise.resolve("written" as const);
    };
    const notary = createNotary({ ...nd, store: Object.assign(Object.create(nd.store), { putDoor }) });
    const authority: AuthorityConsoleDeps = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      genesisCommitment: () => Promise.resolve(L.genesisCommitment),
      invoke: (p) => notary(p),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
      emailHmac: (email) => createHash("sha256").update(`people:${email}`).digest("hex"),
      genesis: {
        founderEmail: founder,
        hubAccountId: ACCOUNT,
        authorityBucket: BUCKET,
        generation: 1,
        release: {
          version: "1.0.0",
          release_sha256: "a".repeat(64),
          kernel_sha256: "b".repeat(64),
          seq: 1,
          fold_rules: [],
        },
        params: [...params],
        acceptedGaps: [],
      },
    };
    h.deps.authority = authority;
    return { L, h, clock, authority, doors };
  }
  const WORDS = codeWords(SETUP_CODE).join(" ");

  it.each([
    ["", "only"],
    ["o-abcdefghij", "all"],
  ])("uses the installed hub's Watch scope on the initial screen and review (%s)", async (orgId, mode) => {
    const params = [
      { stack: "hub", name: "OrgId", value_sha256: createHash("sha256").update(orgId).digest("hex"), shown: orgId },
    ];
    const t = await setup(ALICE, params);
    // The optional part starts at the install's own scope. The default form leaves the part out and signs the same.
    const initial = await t.h.get(ALICE, "/genesis?options=1");
    expect(initial.body).toContain(`<option value="${mode}" selected>`);
    const draft = await t.h.post(ALICE, "/genesis/draft", { display: "AB", words: WORDS }, GENESIS_DRAFT_FORM);
    const body = JSON.parse(enrolLinkOf(draft.body).body);
    expect(body.policy?.find((change: { key: string }) => change.key === "scope.accounts")?.value).toEqual(
      mode === "only" ? { mode, accounts: [ACCOUNT] } : undefined,
    );
    const review = await t.h.post(ALICE, "/genesis/review", { display: "AB", options: "1" }, ONBOARDING_REVIEW_FORM);
    expect(review.status).toBe(200);
    expect(review.body).toContain(`name="accounts_mode" value="${mode}"`);
  });

  function enrolLinkOf(html: string): {
    body: string;
    facts: unknown;
    exclude: unknown;
    intent: string;
    return: string;
  } {
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/enrol#([A-Za-z0-9_-]+)"/.exec(html);
    if (m === null) throw new Error("no enrol link");
    const link = JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as {
      body?: string;
      bodyz?: string;
      facts: unknown;
      exclude: unknown;
      intent: string;
      return: string;
    };
    return {
      ...link,
      body:
        typeof link.body === "string"
          ? link.body
          : inflateRawSync(Buffer.from(link.bodyz ?? "", "base64url")).toString("utf8"),
    };
  }

  // What the signer's enrolment page does: make the keys over the pre-body's challenge and put their claims in keeper.
  function finished(pre: string, keys: readonly Key[]): string {
    const body = JSON.parse(pre) as Record<string, Json> & { keeper: Record<string, Json> };
    const challenge = enrolChallenge(body) ?? "";
    const full = canon({ ...body, keeper: { ...body.keeper, credentials: keys.map(claimOf) } });
    return canon({ v: 2, body_c14n: full, ceremonies: keys.map((k) => ceremonyFor(k, challenge, SIGN_HOST)) });
  }

  it("shows the founder one form with the setup words, and offers no terminal form the launcher lacks", async () => {
    const t = await setup();
    const res = await t.h.get(ALICE, "/genesis");
    expect(res.body).toContain('action="/genesis/draft"');
    expect(res.body).toContain('name="display"');
    expect(res.body).toContain('name="words"');
    expect(res.body.match(/class="primary"/g)).toHaveLength(1);
    expect(res.body).not.toContain(esc(BENCH_LINE));
    expect(res.body).not.toContain("setup genesis");
  });

  const namesOf = (html: string) => [...html.matchAll(/ name="([^"]+)"/g)].map((m) => m[1]);
  /** What a person reads without opening a fold. */
  const wordsShown = (html: string): number =>
    html
      .replace(/<script[\s\S]*?<\/script>/g, " ")
      .replace(/<details class="[^"]*"><summary>([\s\S]*?)<\/summary>[\s\S]*?<\/details>/g, " $1 ")
      .replace(/<[^>]+>/g, " ")
      .trim()
      .split(/\s+/).length;

  it("asks for a name and the setup words, and nothing optional is on the page", async () => {
    const t = await setup();
    const main = mainOf((await t.h.get(ALICE, "/genesis")).body);
    expect(main).toContain("<h1>Make yourself the approver</h1>");
    const form = /<form[\s\S]*?<\/form>/.exec(main)?.[0] ?? "";
    // A browser fills in a field that nobody sees, so the optional fields are not even hidden here.
    expect(namesOf(main)).toEqual(["intent", "first_signature", "display", "words"]);
    expect(form.match(/<button\b[^>]*>[^<]*<\/button>/g)).toEqual([
      '<button type="submit" class="primary">Next: create your passkey</button>',
    ]);
    expect(wordsShown(main)).toBeLessThan(150);
    // It says which file holds the words, and which line of it.
    expect(form).toContain(`<code class="mono">setup-words-${t.L.genesisCommitment?.slice(0, 16)}.txt</code>`);
    expect(form).toContain("Copy line 2 and paste it here.");
    expect([...main.matchAll(/<details class="[^"]*"( open)?><summary>([^<]*)/g)].map((m) => [m[1], m[2]])).toEqual([
      [undefined, "What changes after I sign?"],
      [undefined, "I cannot find the setup words"],
    ]);
    expect(main).toContain('<a href="/genesis?options=1">Invite a second approver or limit what Warden watches</a>');
  });

  it("draws the optional part in the open when it was asked for", async () => {
    const t = await setup();
    const main = mainOf((await t.h.get(ALICE, "/genesis?options=1")).body);
    expect(namesOf(main)).toEqual([
      "intent",
      "first_signature",
      "display",
      "words",
      "options",
      "invite_name",
      "invite_email",
      "accounts_mode",
      "accounts",
      "regions_mode",
      "regions",
    ]);
    const form = /<form[\s\S]*?<\/form>/.exec(main)?.[0] ?? "";
    expect(form).not.toContain("ob-optional");
    expect(form).toContain("<h3>Invite a second approver</h3>");
    expect(form.match(/<button\b/g)).toHaveLength(1);
    expect(main).toContain('<a href="/genesis">Leave this part out</a>');
  });

  it("counts to 27 words where setup can pair, and to 13 on an older install", async () => {
    const t = await setup();
    expect(mainOf((await t.h.get(ALICE, "/genesis")).body)).toContain(">0 of 13 words</p>");
    const install = t.authority.genesis;
    if (install === undefined) throw new Error("no install facts");
    const pairing = {
      offer: () => Promise.resolve(null),
      prepare: () => Promise.resolve(null),
      stage: () => Promise.resolve(false),
    };
    t.h.deps.authority = { ...t.authority, genesis: { ...install, pairing } };
    expect(mainOf((await t.h.get(ALICE, "/genesis")).body)).toContain(">0 of 27 words</p>");
    // Without scripts nothing counts: the line stays hidden and the form still posts.
    expect(mainOf((await t.h.get(ALICE, "/genesis")).body)).toContain('id="words-count" role="status" hidden>');
  });

  it("shows anyone else no form, and refuses their draft", async () => {
    const t = await setup(BOB);
    const res = await t.h.get(ALICE, "/genesis");
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).not.toContain("<form");
    expect(main).toContain(`<h1>Waiting for ${BOB}</h1>`);
    expect(main).toContain(`<p>Only ${BOB} can do the last step of the setup. Ask them to sign in.</p>`);
    const out = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(out.status).toBe(403);
  });

  it("offers no form without the install facts", async () => {
    const t = await setup();
    delete (t.authority as { genesis?: unknown }).genesis;
    const res = await t.h.get(ALICE, "/genesis");
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).not.toContain("<form");
    const out = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(out.status).toBe(503);
    // Both name the one setup form the launcher takes bare, never a verb it refuses.
    for (const body of [res.body, out.body]) {
      expect(body).toContain(esc(BENCH_LINE));
      expect(body).toContain('<code class="mono">warden setup</code> <button type="button" data-copy>Copy</button>');
      expect(body).not.toContain("setup genesis");
    }
  });

  it("refuses words that do not check, and a name out of shape, drafting nothing", async () => {
    const t = await setup();
    const wrong = codeWords(SETUP_CODE).slice(0, 12).join(" ");
    const a = await t.h.post(ALICE, "/genesis/draft", { words: wrong, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(a.status).toBe(422);
    expect(a.body).not.toContain("/enrol#");
    const b = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "A​B" }, GENESIS_DRAFT_FORM);
    expect(b.status).toBe(422);
  });

  it("drafts a pre-body bound by its challenge, and the notary admits the founder's genesis at position 0", async () => {
    const t = await setup();
    const res = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(res.status).toBe(200);
    const link = enrolLinkOf(res.body);
    expect(link.return).toBe("/authority/genesis/decide");
    expect(link.exclude).toEqual([]);
    const facts = link.facts as WarrantFacts;
    expect(describeWarrant(link.body, facts, { enrolling: true }).ok).toBe(true);
    const pre = JSON.parse(link.body);
    expect(pre.setup.code).toBe(SETUP_CODE);
    expect(pre.keeper).toEqual({ keeper_id: pre.actor, email_hmac: t.authority.emailHmac?.(ALICE), display: "AB" });
    expect(pre.install.signing_origin).toBe(`https://${SIGN_HOST}`);
    // The words travel only inside the fragment, never in a path or a query the console would log.
    expect(res.body).not.toContain(WORDS);

    const a = newKey(pre.actor);
    const spare = newKey(pre.actor, true);
    const record = finished(link.body, [a, spare]);
    // Another person, or another body, does not carry this token.
    expect((await t.h.post(BOB, link.return, { intent: link.intent, record })).status).toBe(400);
    const other = JSON.parse(link.body);
    other.keeper.display = "XY";
    const forged = finished(canon(other), [a]);
    expect((await t.h.post(ALICE, link.return, { intent: link.intent, record: forged })).status).toBe(400);
    expect(t.L.hub).toHaveLength(0);

    t.clock.t = t.L.t + MIN;
    const out = await t.h.post(ALICE, link.return, { intent: link.intent, record });
    expect(out.status, out.body).toBe(200);
    expect(out.body).toContain("position 0");
    const s = fold(t.L.input(), t.L.now(2 * MIN));
    expect(s.status).toBe("folded");
    expect(s.degraded).toBeNull();
    expect(s.roster.keepers[0]?.display).toBe("AB");
    expect(s.roster.keepers[0]?.credentials.map((c) => c.key_class)).toEqual(["device_bound", "synced"]);
    // the decide route handed the notary the owner channel's opening, and it stored it beside position 0 at
    // door/<genesis body sha256>.json: the setup code's channel id and nonce with the address the launcher bound.
    const body = JSON.parse(record).body_c14n as string;
    const own = ownerChannel(SETUP_CODE);
    expect([...t.doors.keys()]).toEqual([doorKey(createHash("sha256").update(body).digest("hex"))]);
    const seal = readOpeningFile(Buffer.from([...t.doors.values()][0] ?? ""));
    expect(seal !== null && "openings" in seal ? seal.openings : null).toEqual([
      { channel_id: own?.channel_id, nonce: own?.nonce, address: ALICE },
    ]);

    // After genesis the form is gone. The form in a second tab signs nothing twice and leads on.
    expect((await t.h.get(ALICE, "/genesis")).body).toContain("Read back from the first signature");
    const second = { first_signature: "1", words: WORDS, display: "AB" };
    const again = await t.h.post(ALICE, "/genesis/draft", second, "first-signature");
    expect(again.status).toBe(409);
    expect(mainOf(again.body)).toContain("<h1>This step is already done.</h1>");
    expect(mainOf(again.body)).toContain('<a class="button primary" href="/">See what Warden found</a>');
    expect(mainOf(again.body)).not.toContain("/enrol#");
    expect(t.L.hub).toHaveLength(1);
  });

  // An install shaped like the live one (six stacks, 138 settings, 23 of them left empty) posts the review and
  // the draft forms and reaches step 2, "Create your passkey".
  function liveParams(): { stack: string; name: string; value_sha256: string; shown: string }[] {
    const stacks = ["address", "cluster", "edge", "gate", "hub", "hubGlobal"];
    const sha = (t: string): string => createHash("sha256").update(t).digest("hex");
    return Array.from({ length: 138 }, (_, i) => {
      const empty = i % 6 === 5 && i < 138 - 3;
      const shown = empty ? "" : i % 11 === 0 ? `https://example.test/${"p".repeat(260)}` : `value-${i}`;
      // Every eighth empty one is a value the snapshot does not show: its hash is not the hash of nothing.
      const hash = empty && i % 4 === 1 ? sha(`not shown ${i}`) : sha(shown);
      return {
        stack: stacks[i % 6] as string,
        name: `Setting${String(i).padStart(3, "0")}`,
        value_sha256: hash,
        shown,
      };
    });
  }

  it("drafts the first signature for an install whose settings include empty values", async () => {
    const params = liveParams();
    expect(params.filter((p) => p.shown === "").length).toBeGreaterThan(15);
    const lines: string[] = [];
    const log = createObsLogger({ level: "info", destination: { write: (m: string) => void lines.push(m) } });
    const t = await setup(ALICE, params, { log });
    const review = await t.h.post(ALICE, "/genesis/review", { display: "AB" }, ONBOARDING_REVIEW_FORM);
    expect(review.status).toBe(200);
    expect(review.body).toContain('action="/genesis/draft"');
    const res = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("<h1>Create your passkey</h1>");
    expect(res.body).not.toContain('role="alert"');
    const link = enrolLinkOf(res.body);
    const w = describeWarrant(link.body, link.facts as WarrantFacts, { enrolling: true });
    if (!w.ok) throw new Error(`${w.reason} ${w.path}`);
    const values = w.warrant.rows.filter((r) => /^Setting \d+: value$/.test(r.label)).map((r) => r.value);
    expect(values).toHaveLength(138);
    expect(values).toContain("Empty");
    expect(values).toContain("Not shown");
    expect(lines.join("")).not.toContain("genesis.draft.refused");
  });

  it("logs that the commitment pre-check was skipped when the hub tag cannot be read, and drafts on", async () => {
    const lines: string[] = [];
    const log = createObsLogger({ level: "info", destination: { write: (m: string) => void lines.push(m) } });
    const t = await setup(ALICE, [], { log });
    t.authority.genesisCommitment = () => Promise.reject(new Error("denied"));
    const res = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("/enrol#");
    const mine = lines.filter((l) => l.includes("genesis.draft.unchecked"));
    expect(mine).toHaveLength(1);
    expect(JSON.parse(mine[0] ?? "{}")).toMatchObject({
      msg: "genesis.draft.unchecked",
      level: "warn",
      reason: "commitment_unread",
    });
    expect(mine[0]).not.toContain(SETUP_CODE);
    expect(lines.join("")).not.toContain("genesis.draft.refused");
  });

  it("logs one line, with the kernel's word and the field's path and nothing else, when a draft is refused", async () => {
    const lines: string[] = [];
    const log = createObsLogger({ level: "info", destination: { write: (m: string) => void lines.push(m) } });
    // A value longer than a snapshot may carry: the pre-body is well formed, and the warrant refuses it.
    const bad = [{ stack: "hub", name: "Setting", value_sha256: "a".repeat(64), shown: "secret".repeat(683) }];
    const t = await setup(ALICE, bad, { log });
    const res = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain("Not signed yet");
    const mine = lines.filter((l) => l.includes("genesis.draft.refused"));
    expect(mine).toHaveLength(1);
    const line = JSON.parse(mine[0] ?? "{}");
    expect(line).toMatchObject({
      msg: "genesis.draft.refused",
      level: "warn",
      refusal: "bad_body",
      reason: "bad_field",
      path: "install.params.shown",
    });
    expect(mine[0]).not.toContain("secret");
    expect(mine[0]).not.toContain(SETUP_CODE);
    expect(mine[0]).not.toContain(WORDS);
  });

  // The warrant accepts a setting of up to 4,096 characters, but the signer opens a link of at most MAX_LINK, and the
  // console takes back a genesis record up to its per-kind record and form bounds. A draft that would
  // fail either after step 2 is refused before it, with the log line.
  const sha = (t: string): string => createHash("sha256").update(t).digest("hex");
  const filler = (n: number, ch: string): { stack: string; name: string; value_sha256: string; shown: string }[] =>
    Array.from({ length: n }, (_, i) => {
      const shown = `${i}`.padEnd(4096, ch);
      return { stack: "hub", name: `Setting${String(i).padStart(3, "0")}`, value_sha256: sha(shown), shown };
    });

  it("refuses a draft past the genesis bound before signing, and logs it", async () => {
    const lines: string[] = [];
    const log = createObsLogger({ level: "info", destination: { write: (m: string) => void lines.push(m) } });
    // 60 values of 4,096 characters carry the pre-body past the genesis envelope, even compressed.
    const t = await setup(ALICE, filler(60, "x"), { log });
    const res = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain("Not signed yet");
    expect(res.body).toContain("install parameters");
    expect(res.body).not.toContain("/enrol#");
    const mine = lines.filter((l) => l.includes("genesis.draft.refused"));
    expect(mine).toHaveLength(1);
    expect(JSON.parse(mine[0] ?? "{}")).toMatchObject({
      level: "warn",
      refusal: "too_large",
      reason: null,
      path: null,
    });
  });

  it.each([
    ["plain text", "x"],
    // Every quote is escaped in the body, again in the record, and then percent-encoded in the form.
    ["quotes", '"'],
  ])("admits only a draft whose finished record comes back whole: %s", async (_name, ch) => {
    const drafted = async (n: number) => {
      const t = await setup(ALICE, filler(n, ch));
      const res = await t.h.post(ALICE, "/genesis/draft", { words: WORDS, display: "AB" }, GENESIS_DRAFT_FORM);
      return { res, t };
    };
    // The most values that still draft.
    let lo = 1;
    let hi = 80;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if ((await drafted(mid)).res.status === 200) lo = mid;
      else hi = mid - 1;
    }
    expect(lo).toBeGreaterThanOrEqual(1);
    const { res } = await drafted(lo);
    expect(res.status, res.body).toBe(200);
    const link = enrolLinkOf(res.body);
    // With every passkey a first signature may carry (three), the signer's reply fits what the console reads.
    const keys = [newKey(K1), newKey(K1), newKey(K1)];
    const record = finished(link.body, keys);
    const form = new URLSearchParams({ intent: link.intent, record }).toString();
    expect(record.length).toBeLessThanOrEqual(returnRecordCharsForKind("genesis"));
    expect(Buffer.byteLength(form, "utf8")).toBeLessThanOrEqual(returnFormBytesForKind("genesis"));
    expect((await drafted(lo + 1)).res.status).toBe(422);
  });

  // the founder is let in as a keeper before genesis (roles.ts), and the route checks it is the founder.
  it("is a POST for approvers, and a GET to it answers Not recorded", () => {
    const r = ROUTES.find((x) => x.method === "POST" && x.pattern.test("/genesis/draft"));
    expect(r?.role).toBe("keeper");
    expect(typeof r?.form).toBe("function");
    if (typeof r?.form !== "function") throw new Error("no draft intent selector");
    expect(r.form({}, new URLSearchParams())).toBe(GENESIS_DRAFT_FORM);
    expect(r.form({}, new URLSearchParams({ first_signature: "1" }))).toBe("first-signature");
    expect(ROUTES.some((x) => x.method === "GET" && x.pattern.test("/genesis/draft"))).toBe(true);
  });
});
