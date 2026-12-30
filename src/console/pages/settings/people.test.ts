import { createHash } from "node:crypto";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildRunbooks, ROOT } from "../../../../tools/build-runbooks.js";
import { emailHmac } from "../../../authority/people-hmac.js";
import { viewersWaiting } from "../../../authority/viewers-waiting.js";
import { SPARE_BUTTON } from "../../../authority/words/keyclass.js";
import { viewerReadsFrom } from "../../../authority/words/viewer-notice.js";
import { Clock, notaryDeps } from "../../../notary/__fixtures__/notary.js";
import { createNotary } from "../../../notary/handler.js";
import { escHtml } from "../../../render/escape.js";
import { checkWarrant, fillDraftForm, registerDraftWalk } from "../../../signer/__fixtures__/draft-roundtrip.js";
import { iso, RP_ID } from "../../../testing/authority-ledger.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, BOB, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import type { AuthorityConsoleDeps } from "../../types.js";
import { dumpViolations } from "../../words/plain.js";
import { PEOPLE_WORDS } from "../../words/settings.js";
import { dateTimeWords } from "../../words/when.js";
import { bodiesOf, DAY, K1, K2, K3, Ledger, MIN, newKey, run, twoKeepers } from "../__fixtures__/authority.js";
import { doorNames } from "../install.js";
import { ONLY_KEEPER, peopleSection } from "./people.js";

// (item 4, 4.1): Settings › People. Keepers with Invite, Confirm and Remove; Viewers with Invite and Remove; your
// passkeys (the Passkeys page folded in); Approvals needed (quorum.set); Security behind one Details (trust.restrict); the one-keeper sentence; /keepers and /passkeys answer with a redirect here. Every button is a draft
// form for /authority/<kind>/draft: the kernel decides.

const KEY = new Uint8Array(32).fill(9);
const hmacOf = (email: string) => (email === ALICE ? "a".repeat(64) : emailHmac(KEY, email));
const CAM = "cam@example.com";

function oneKeeper() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  return { L, a };
}

async function harness(t: { L: Ledger }, deps: Partial<AuthorityConsoleDeps> = {}, bindPasskey = false) {
  const h = await consoleHarness(
    undefined,
    bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
  );
  h.clock.now = new Date(t.L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(t.L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB ? K2 : null),
    outcomes: new SignOutcomes(),
    body: bodiesOf(t.L),
    emailHmac: hmacOf,
    ...deps,
  };
  return h;
}

const peopleOf = (html: string): string => {
  const at = html.indexOf('id="people"');
  return html.slice(at, html.indexOf("</section>", at));
};

it("explains both invitation waits and the confirmation for a single approver", async () => {
  const h = await harness(oneKeeper());
  const people = peopleOf((await everySection(h, ALICE)).body);
  const approver = people.split('action="/authority/keeper.invite/draft"')[1]?.split("</form>")[0] ?? "";
  expect(approver).toContain("collect 1 passkey signature");
  expect(approver).toMatch(/Allow 1 hour for an approver to stop an unexpected invitation/);
  expect(approver).toContain("The invitee opens the email and sets up a signing passkey.");
  expect(approver).toMatch(/confirmation waits 1 hour/);
  const viewer = people
    .split('action="/authority/people.set/draft"')
    .find((form) => form.includes('id="viewer-email"'));
  expect(viewer?.split("</form>")[0]).toContain("Without confirmed notice, sign-in waits at least 1 hour");
  expect(viewer?.split("</form>")[0]).toContain("After the wait, the viewer opens the email and sets up sign-in.");
  // Each form lays the steps out in the order they happen: signatures, the wait, the invitee, then the confirmation.
  const steps = (form: string) => [...form.matchAll(/<li>([^<]*)<\/li>/g)].map((m) => m[1] ?? "");
  expect(steps(approver).map((l) => l.split(" ")[0])).toEqual(["Review", "Allow", "The", "An"]);
  expect(steps(viewer?.split("</form>")[0] ?? "").map((l) => l.split(" ")[0])).toEqual(["Review", "Allow", "After"]);
});

function unesc(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

/** The first form posting to `action`, as a browser submits it: hidden fields, first options, and `typed`. */
function formOf(html: string, action: string, typed: Record<string, string>): Record<string, string> | null {
  for (const m of html.matchAll(/<form method="post" action="([^"]+)">([\s\S]*?)<\/form>/g)) {
    if (m[1] !== action) continue;
    const fields: Record<string, string> = {};
    for (const i of (m[2] ?? "").matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
      fields[i[1] ?? ""] = unesc(i[2] ?? "");
    }
    for (const i of (m[2] ?? "").matchAll(/<input type="number"[^>]* name="([^"]+)" value="([^"]*)"/g)) {
      fields[i[1] ?? ""] = i[2] ?? "";
    }
    for (const s of (m[2] ?? "").matchAll(/<select name="([^"]+)"[^>]*><option value="([^"]+)"/g)) {
      fields[s[1] ?? ""] = s[2] ?? "";
    }
    return { ...fields, ...typed };
  }
  return null;
}

describe("Settings › People", () => {
  it("says what an approver is once, and with one approver that dangerous changes wait until a second", async () => {
    const h = await harness(oneKeeper());
    const page = (await everySection(h, ALICE)).body;
    const people = peopleOf(page);
    // The page's Help defines the approver once; the section repeats no definition of its own.
    expect(people).not.toContain("a person whose passkey approves changes");
    expect(page).toContain('<details class="glossary"><summary>Help</summary>');
    expect(people).toContain(ONLY_KEEPER);
    expect(ONLY_KEEPER).toBe(
      "With one approver, some changes wait before taking effect. Quieting Warden, widening access, and changing approvers wait.",
    );
    const two = await harness(twoKeepers());
    const team = peopleOf((await everySection(two, ALICE)).body);
    expect(team).not.toContain(ONLY_KEEPER);
    expect(team).not.toContain("data-invite-earliest");
    const invite = team.split('action="/authority/keeper.invite/draft"')[1]?.split("</form>")[0];
    expect(invite).not.toMatch(/Allow 0 minutes|waits 0 minutes/);
    expect(team).toContain("the new approver can sign immediately");
    expect(people).toContain("data-invite-earliest");
  });

  it("lists the approvers, and offers Invite and Remove (never your own removal) as drafts the kernel decides", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    const page = (await everySection(h, ALICE)).body;
    const people = peopleOf(page);
    expect(people).toContain("AB");
    expect(people).toContain("Bea");
    const invite = formOf(people, "/authority/keeper.invite/draft", {
      email: "dee@example.com",
      display: "DE",
      note: "Our new engineer.",
    });
    expect(invite).not.toBeNull();
    expect((await h.post(ALICE, "/authority/keeper.invite/draft", invite as Record<string, string>)).status).toBe(200);
    const remove = formOf(people, "/authority/keeper.remove/draft", { note: "Bea left." });
    expect(JSON.parse(remove?.fields ?? "{}")).toEqual({ keeper_id: K2 });
    const review = await h.post(ALICE, "/authority/keeper.remove/draft", remove as Record<string, string>);
    expect(review.status).toBe(200);
    expect(review.body).toContain(K2);
    expect(people.match(/action="\/authority\/keeper.remove\/draft"/g)).toHaveLength(1);
  });

  it("lists the viewers with Remove, and invites a viewer by address as a people.set", async () => {
    const t = twoKeepers();
    const s = run(t.L);
    const html = peopleSection({
      state: { ...s, people: [{ email_hmac: emailHmac(KEY, CAM), display: "Cam", role: "viewer" }] },
      person: null,
      signing: { keeper: K1, intent: "i", bodies: new Map() },
      canInvite: true,
      now_ms: t.L.t,
    });
    expect(html).toContain("Cam");
    const remove = formOf(html, "/authority/people.set/draft", { note: "Cam moved on." });
    expect(remove?.class).toBe("restraint");
    expect(JSON.parse(remove?.fields ?? "{}")).toEqual({
      email_hmac: emailHmac(KEY, CAM),
      display: "Cam",
      role: "none",
    });
    const h = await harness(t);
    const invite = formOf(peopleOf((await everySection(h, ALICE)).body), "/authority/people.set/draft", {
      email: "rae@example.com",
      display: "Rae",
      note: "Reads the console.",
    });
    expect(invite?.class).toBe("access");
    const review = await h.post(ALICE, "/authority/people.set/draft", invite as Record<string, string>);
    expect(review.status).toBe(200);
    expect(review.body).toContain(emailHmac(KEY, "rae@example.com"));
  });

  it("shows who signs, the holds and what invitees do before submitting", async () => {
    const h = await harness(oneKeeper());
    const people = peopleOf((await everySection(h, ALICE)).body);
    const approver = people.match(/action="\/authority\/keeper\.invite\/draft">([\s\S]*?)<\/form>/)?.[1] ?? "";
    const viewer = people.match(/action="\/authority\/people\.set\/draft">([\s\S]*?)<\/form>/)?.[1] ?? "";
    expect(approver.match(/<li>/g)).toHaveLength(4);
    expect(approver).toContain(
      "The confirmation waits 1 hour so someone can stop an unexpected change in who can approve.",
    );
    expect(viewer.match(/<li>/g)).toHaveLength(3);
    expect(viewer).toContain("1 hour");
    expect(viewer).toContain("1 passkey signature");
  });

  it("show the signed lock values before drafting", async () => {
    const h = await harness(oneKeeper());
    const table = await h.get(ALICE, "/settings/change/assurance.solo_locks");
    expect(table.status).toBe(200);
    const rows = table.body.match(/<dl class="setting-waits">(.*?)<\/dl>/)?.[1] ?? "";
    expect(rows.match(/<dd>\d+ (?:minutes?|hours?|days?)<\/dd>/g)).toHaveLength(18);
    const deployer = await h.get(ALICE, "/settings/change/allowlists.deployer_principals");
    expect(deployer.status).toBe(200);
    expect(deployer.body).toContain("Adding a deployer needs 1 passkey signature. It waits 1 hour");
  });

  it("says in one sentence why a viewer's sign-in waits a day and what shortens it, or that the pager was told", () => {
    const t = oneKeeper();
    const cam = emailHmac(KEY, CAM);
    t.L.put("people.set", K1, { email_hmac: cam, display: "Cam", role: "viewer" }, { key: t.a });
    const s = run(t.L);
    const door = `wd-p_${cam.slice(0, 32)}`;
    const section = (state: string) =>
      peopleSection({
        state: s,
        person: null,
        signing: null,
        canInvite: false,
        now_ms: t.L.t,
        doors: [{ username: door, record_sha256: null, state: state as "held_day" }],
      });
    expect(section("held_day")).toContain(PEOPLE_WORDS.viewer_held_day);
    expect(PEOPLE_WORDS.viewer_held_day).toBe(
      "Their sign-in waits a day because nothing confirmed can tell you first; confirming your pager mail shortens it to the viewer hold.",
    );
    expect(section("notice_refused")).toContain(PEOPLE_WORDS.viewer_notice_refused);
    expect(section("held")).toContain(PEOPLE_WORDS.viewer_held);
    expect(section("invited")).not.toContain(PEOPLE_WORDS.viewer_held_day);
    // A held sign-in never also promises the record's earlier reading time.
    expect(section("held_day")).not.toContain("Can read from");
    expect(section("invited")).toContain("Can read from");
    // Once the record applies, a sign-in still held says so on the reader's own line.
    t.L.wait(20 * MIN + 10_000);
    const applied = run(t.L);
    const later = peopleSection({
      state: applied,
      person: null,
      signing: null,
      canInvite: false,
      now_ms: t.L.t,
      doors: [{ username: door, record_sha256: null, state: "held_day" }],
    });
    expect(later).toContain(PEOPLE_WORDS.viewer_held_day);
  });

  it("lists a viewer as in only once their sign-in exists, and says why one is not in and what to do", () => {
    const t = twoKeepers();
    const cam = emailHmac(KEY, CAM);
    const door = `wd-p_${cam.slice(0, 32)}`;
    const state = { ...run(t.L), people: [{ email_hmac: cam, display: "Cam", role: "viewer" as const }] };
    const line = (doors: Parameters<typeof peopleSection>[0]["doors"]) => {
      const html = peopleSection({
        state,
        person: null,
        signing: { keeper: K1, intent: "i", bodies: new Map() },
        canInvite: false,
        now_ms: t.L.t,
        ...(doors === undefined ? {} : { doors }),
      });
      const at = html.indexOf("<li>Cam");
      return html.slice(at, html.indexOf("</li>", at));
    };
    const row = (
      state:
        | "open"
        | "invited"
        | "resent"
        | "address_taken"
        | "mail_failed"
        | "create_refused"
        | "not_accepted"
        | "mismatch",
    ) => [{ username: door, record_sha256: null, state }];
    for (const s of ["open", "invited", "resent"] as const) expect(line(row(s))).not.toContain("Not ");
    for (const s of ["address_taken", "mail_failed", "create_refused"] as const) {
      expect(line(row(s))).toContain(escHtml(PEOPLE_WORDS.viewer_no_sign_in[s]));
      expect(line(row(s))).toContain("Remove Cam");
    }
    expect(PEOPLE_WORDS.viewer_no_sign_in.address_taken).toBe(
      "No sign-in was made because the pool reported that the address was already in use. Resolve the conflict, then sign a new invitation.",
    );
    expect(line(row("not_accepted"))).toContain(escHtml(PEOPLE_WORDS.viewer_not_accepted));
    expect(line(row("mismatch"))).toContain("stored address did not match the signature. Sign a new invitation");
    // A report read with no row for them is "not yet"; a report that could not be read claims no cause.
    expect(line([])).toContain(escHtml(PEOPLE_WORDS.viewer_not_in_yet));
    for (const doors of [null, undefined]) {
      expect(line(doors)).toContain(escHtml(PEOPLE_WORDS.viewer_door_unknown));
      expect(line(doors)).not.toContain("next run");
    }
  });

  it("says a viewer in the hold whose sign-in the pool refused is not getting one, instead of a time", () => {
    const t = oneKeeper();
    const cam = emailHmac(KEY, CAM);
    t.L.put("people.set", K1, { email_hmac: cam, display: "Cam", role: "viewer" }, { key: t.a });
    // Install, Door names a viewer still in the hold, not their username.
    expect(doorNames(run(t.L)).get(`wd-p_${cam.slice(0, 32)}`)).toBe("Cam");
    const html = peopleSection({
      state: run(t.L),
      person: null,
      signing: null,
      canInvite: false,
      now_ms: t.L.t,
      doors: [{ username: `wd-p_${cam.slice(0, 32).toUpperCase()}`, record_sha256: null, state: "address_taken" }],
    });
    expect(html).toContain(escHtml(PEOPLE_WORDS.viewer_no_sign_in.address_taken));
    expect(html).not.toContain("Can read from");
  });

  it("refuses to draft a viewer at an address that already signs in here, naming its role, before any signing", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    const invite = formOf(peopleOf((await everySection(h, ALICE)).body), "/authority/people.set/draft", {
      email: " Alice@Example.com ",
      display: "Al",
      note: "Reads the console.",
    });
    const res = await h.post(ALICE, "/authority/people.set/draft", invite as Record<string, string>);
    expect(res.status).toBe(422);
    expect(unesc(res.body)).toContain(PEOPLE_WORDS.address_signs_in(PEOPLE_WORDS.sign_in_roles.approver));
    expect(res.body).not.toContain("/warrant#");
  });

  it("drafts a viewer again at their own address, and refuses an approver invite at a viewer's address", async () => {
    const t = twoKeepers();
    const cam = emailHmac(KEY, CAM);
    const h = await harness(t, {
      fold: () => Promise.resolve({ ...run(t.L), people: [{ email_hmac: cam, display: "Cam", role: "viewer" }] }),
    });
    const page = peopleOf((await everySection(h, ALICE)).body);
    const again = formOf(page, "/authority/people.set/draft", { email: CAM, display: "Cam R", note: "Renamed." });
    expect((await h.post(ALICE, "/authority/people.set/draft", again as Record<string, string>)).status).toBe(200);
    const promote = formOf(page, "/authority/keeper.invite/draft", { email: CAM, display: "Cam", note: "Approves." });
    const res = await h.post(ALICE, "/authority/keeper.invite/draft", promote as Record<string, string>);
    expect(res.status).toBe(422);
    expect(unesc(res.body)).toContain(PEOPLE_WORDS.viewer_to_approver(PEOPLE_WORDS.sign_in_roles.viewer));
    expect(res.body).not.toContain("/warrant#");
  });

  it("shows a viewer on their way in with the time they can read, and one short of approvals as waiting", () => {
    const t = oneKeeper();
    const cam = emailHmac(KEY, CAM);
    const add = t.L.put("people.set", K1, { email_hmac: cam, display: "Cam", role: "viewer" }, { key: t.a });
    const s = run(t.L);
    const view = s.decisions.find((d) => d.body_sha256 === add.body_sha256);
    expect(view?.status).toBe("locked");
    const at = view?.apply_at ?? 0;
    const html = peopleSection({ state: s, person: null, signing: null, canInvite: false, now_ms: t.L.t });
    const viewers = html.slice(html.indexOf("<h3>Viewers</h3>"));
    expect(viewers).not.toContain("Nobody else reads the console.");
    // The cancel deadline is the end of the lock, before the read-from time; each is named.
    const cancel = Math.floor((view?.effective_at ?? 0) / MIN) * MIN;
    expect(cancel).toBeLessThan(viewerReadsFrom(at));
    expect(viewers.replace(/<\/?a[^>]*>/g, "")).toContain(
      escHtml(
        `Can read from ${dateTimeWords(viewerReadsFrom(at))}. Their invitation is on its way; it can be canceled with Veto under Needs you before ${dateTimeWords(cancel)}.`,
      ),
    );
    const late = peopleSection({
      state: s,
      person: null,
      signing: null,
      canInvite: false,
      now_ms: view?.effective_at ?? 0,
    });
    expect(late).toContain(
      escHtml(
        `Can read from ${dateTimeWords(viewerReadsFrom(at))}. Their invitation is on its way; it can no longer be canceled.`,
      ),
    );
    expect(late).not.toContain("under Needs you before");
    expect(viewers).toContain('<a href="/needs">Needs you</a>');
    expect(viewers).toMatch(/<li>Cam/);

    const two = twoKeepers();
    const rae = emailHmac(KEY, "rae@example.com");
    two.L.put("people.set", K1, { email_hmac: rae, display: "Rae", role: "viewer" }, { key: two.a });
    const short = run(two.L);
    expect(viewersWaiting(short).map((w) => w.status)).toEqual(["pending"]);
    const pending = peopleSection({ state: short, person: null, signing: null, canInvite: false, now_ms: two.L.t });
    expect(pending).toContain(PEOPLE_WORDS.viewer_waiting_pending(1, 2));

    // A rename of someone who already reads is not a newcomer: no second line, no invitation promised.
    t.L.wait(DAY + 10 * MIN);
    t.L.put("people.set", K1, { email_hmac: cam, display: "Cam R", role: "viewer" }, { key: t.a });
    const renamed = run(t.L);
    expect(viewersWaiting(renamed).map((w) => w.display)).toEqual(["Cam R"]);
    const again = peopleSection({ state: renamed, person: null, signing: null, canInvite: false, now_ms: t.L.t });
    expect(again).not.toContain("Cam R");
    expect(again).not.toContain("Their invitation is on its way");
  });

  it("reads a passkey freeze in force at part of a second", async () => {
    const t = twoKeepers();
    t.L.put(
      "credential.freeze",
      K1,
      { credential_id: t.b.credential_id, reason: "lost" },
      { key: t.a, link: "anchor" },
    );
    t.L.wait(MIN);
    const h = await harness(t);
    const whole = await h.get(ALICE, "/settings?tab=people");
    h.clock.now = new Date(t.L.t + 437);
    const part = await h.get(ALICE, "/settings?tab=people");
    expect([whole.status, part.status]).toEqual([200, 200]);
    // Each form's own token holds the moment it was issued.
    const shown = (body: string) => peopleOf(body).replace(/name="intent" value="[^"]*"/g, "");
    expect(shown(part.body)).toBe(shown(whole.body));
    expect((await h.get(ALICE, "/settings")).status).toBe(200);
    expect((await everySection(h, ALICE)).status).toBe(200);
  });

  it("shows your passkeys with their class, and Freeze, Remove and Add for your own", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    const people = peopleOf((await everySection(h, ALICE)).body);
    const mine = run(t.L).roster.keepers.find((k) => k.keeper_id === K1)?.credentials[0];
    expect(people).toContain("Your passkeys");
    expect(people).toContain(mine?.spki_sha256);
    const revoke = formOf(people, "/authority/credential.revoke/draft", { note: "Old laptop." });
    expect(revoke?.class).toBe("restraint");
    expect(JSON.parse(revoke?.fields ?? "{}")).toMatchObject({
      credential_id: mine?.credential_id,
      spki_sha256: mine?.spki_sha256,
    });
    expect(people).toContain('action="/authority/credential.freeze/draft"');
    expect(people).toContain('action="/authority/credential.add/draft"');
    // The first-signature receipt links here as "Add a spare passkey": the button it lands on reads the same.
    expect(people).toContain('<h3 id="your-passkeys">');
    expect(people).toContain(SPARE_BUTTON);
    expect(people).not.toMatch(/>Add a passkey</);
  });

  it("warns an approver with one live passkey, linking recovery, until a spare is added", async () => {
    const one = peopleOf((await everySection(await harness(oneKeeper()), ALICE)).body);
    expect(one).toContain(
      `<p class="banner warn" role="status" id="one-passkey">${escHtml(PEOPLE_WORDS.one_passkey)} <a href="/recover">${escHtml(PEOPLE_WORDS.one_passkey_link)}</a>.</p>`,
    );
    const L = new Ledger();
    L.genesis([newKey(K1), newKey(K1, true)]);
    const two = peopleOf((await everySection(await harness({ L }), ALICE)).body);
    expect(two).toContain('<h3 id="your-passkeys">');
    expect(two).not.toContain('id="one-passkey"');
  });

  it("sets Approvals needed with one number per kind of change, drafted as quorum.set", async () => {
    const t = twoKeepers();
    const notary = createNotary(notaryDeps(t.L, new Clock(t.L.t)).deps);
    const h = await harness(t, { invoke: (p) => notary(p) }, true);
    const people = peopleOf((await everySection(h, ALICE)).body);
    expect(people).toContain("Approvals needed");
    const form = fillDraftForm(people, "quorum.set", { root: "2", note: "Two of us for who decides." });
    expect(form).toMatchObject({ quiet: "1", access: "1", root: "2", defend: "1", class: "root" });
    const review = await h.post(ALICE, "/authority/quorum.set/draft", form);
    expect(review.body).toContain("2 for who decides");
    const signed = await checkWarrant("quorum.set", review, t.L.t, t.a, "console.wd.example.test");
    expect(signed.body.quorum).toEqual({ quiet: 1, access: 1, root: 2, defend: 1 });
    const { submission } = signed;
    const result = await h.post(ALICE, new URL(submission.action).pathname, submission.fields);
    expect(result.status, result.body).toBe(200);
    const state = run(t.L);
    registerDraftWalk(signed, form, state);
    expect(state.refused, "quorum.set fold refusals").toEqual([]);
    expect(
      state.decisions.some((d) => d.kind === "quorum.set"),
      "quorum.set folded",
    ).toBe(true);
  });

  it("shows the recorded wait without offering commitment recovery", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    const page = (await everySection(h, ALICE)).body;
    const people = peopleOf(page);
    const details = /<details[^>]*><summary>Security<\/summary>([\s\S]*?)<\/details>/.exec(people)?.[1] ?? "";
    expect(details).toContain("Recovery by commitment is not offered in this release.");
    expect(details).toContain("The recorded wait for a recovery claim is 7 days.");
    expect(details).not.toContain('action="/authority/recovery.set/draft"');
    expect(details).toContain('action="/authority/trust.restrict/draft"');
    const restrict = formOf(details, "/authority/trust.restrict/draft", {
      aaguid: "F1D0C0DE-0000-4000-8000-00000000000A",
      note: "A recalled model.",
    });
    const r = await h.post(ALICE, "/authority/trust.restrict/draft", restrict as Record<string, string>);
    expect(r.status).toBe(200);
    expect(r.body).toContain("f1d0c0de-0000-4000-8000-00000000000a");
    expect(dumpViolations(page)).toEqual([]);
  });

  it("Settings, Recover and runbooks use the recorded wait and same recovery steps", async () => {
    const t = twoKeepers();
    const h = await harness(t, {
      fold: () => Promise.resolve({ ...run(t.L), recovery_lock_days: 14 }),
    });
    const book = buildRunbooks(join(ROOT, "runbooks"));
    h.deps.runbooks = () => ({ ...book, pages: [...book.pages] });
    const words = [
      "Recovery by commitment is not offered in this release. The recorded wait for a recovery claim is 14 days.",
      "Use a spare passkey to revoke the lost one. If another approver still has a passkey, they can arrange removal and invite you again. If every approver passkey is lost, ask the account administrator to remove Warden and reinstall it.",
    ];
    // Settings opens as an index now; this stands on its People page.
    for (const path of ["/settings?tab=people", "/runbooks", "/runbooks/R-lost-key", "/recover"]) {
      const page = await h.get(ALICE, path);
      expect(page.status, path).toBe(200);
      expect(page.body, path).toContain(words[0]);
      if (path === "/recover") {
        expect(page.body).not.toContain(words[1]);
        expect(page.body).toContain('href="/runbooks/R-lost-key"');
        expect(page.body).toContain('href="/runbooks/R-new-generation"');
      } else expect(page.body, path).toContain(words[1]);
      expect(page.body, path).not.toContain("7-day recovery");
    }
  });

  it("shows a viewer the people and offers them no button", async () => {
    const h = await harness(twoKeepers());
    const people = peopleOf((await everySection(h, VIEWER)).body);
    expect(people).toContain("Bea");
    expect(people).not.toContain("<form");
  });

  it("tells an invitee they are invited, in People", async () => {
    const t = twoKeepers();
    const inv = t.L.put(
      "keeper.invite",
      K1,
      { person: { keeper_id: K3, email_hmac: emailHmac(KEY, VIEWER), display: "Cy" }, expires: iso(t.L.t + 6 * DAY) },
      { key: t.a },
    );
    t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
    t.L.wait(DAY + 10 * MIN);
    const h = await harness(t);
    expect(peopleOf((await everySection(h, VIEWER)).body)).toContain("You are invited");
  });

  it("links to /sign-in/passkey only when PasskeySignIn is on and the return callback is present, and states when off", async () => {
    const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
    const setupWithMode = async (mode: "on" | "off", includeReturnCallback = true) => {
      const L = new Ledger();
      const a = newKey(K1),
        b = newKey(K2);
      L.genesis([a], undefined, {}, [{ stack: "edge", name: "PasskeySignIn", value_sha256: sha(mode), shown: mode }]);
      const inv = L.put(
        "keeper.invite",
        K1,
        { person: { keeper_id: K2, email_hmac: emailHmac(KEY, BOB), display: "Bea" }, expires: iso(L.t + 6 * DAY) },
        { key: a },
      );
      L.wait(DAY + MIN);
      const acc = L.enrolling("keeper.accept", K2, { invite: inv.body_sha256 }, [b]);
      L.put("keeper.confirm", K1, { accept: acc.body_sha256 }, { key: a });
      L.wait(DAY + MIN);
      const h = await consoleHarness(undefined, { edge: true });
      const host = h.deps.config.config.console.hostname ?? "";
      h.clock.now = new Date(L.t);
      h.deps.signInCallbacks = async () => [
        `https://${host}/oauth2/idpresponse`,
        ...(includeReturnCallback ? [`https://${host}/sign-in/passkey/return`] : []),
      ];
      h.deps.authority = {
        fold: () => Promise.resolve(run(L)),
        invoke: () => Promise.reject(new Error("unused")),
        keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB ? K2 : null),
        outcomes: new SignOutcomes(),
        body: bodiesOf(L),
        emailHmac: hmacOf,
      };
      return h;
    };

    const onH = await setupWithMode("on", true);
    const approverOn = peopleOf((await everySection(onH, ALICE)).body);
    expect(approverOn).toContain('href="/sign-in/passkey"');
    expect(approverOn).toContain("Add a sign-in passkey");
    expect(approverOn).not.toContain(PEOPLE_WORDS.sign_in_passkey_off);
    const viewerOn = peopleOf((await everySection(onH, VIEWER)).body);
    expect(viewerOn).toContain('href="/sign-in/passkey"');
    expect(viewerOn).toContain("Add a sign-in passkey");
    expect(viewerOn).not.toContain("<form");

    const noCallbackH = await setupWithMode("on", false);
    const noCallback = peopleOf((await everySection(noCallbackH, ALICE)).body);
    expect(noCallback).not.toContain('href="/sign-in/passkey"');
    expect(noCallback).not.toContain(PEOPLE_WORDS.sign_in_passkey_off);
    noCallbackH.deps.signInCallbacks = async () => null;
    const unreadCallbacks = peopleOf((await everySection(noCallbackH, ALICE)).body);
    expect(unreadCallbacks).not.toContain('href="/sign-in/passkey"');
    expect(unreadCallbacks).not.toContain(PEOPLE_WORDS.sign_in_passkey_off);

    const offH = await setupWithMode("off", true);
    const offPage = (await everySection(offH, ALICE)).body;
    const approverOff = peopleOf(offPage);
    expect(approverOff).not.toContain('href="/sign-in/passkey"');
    expect(approverOff).not.toContain("Add a sign-in passkey");
    expect(approverOff).toContain(PEOPLE_WORDS.sign_in_passkey_off);
    const viewerOff = peopleOf((await everySection(offH, VIEWER)).body);
    expect(viewerOff).not.toContain('href="/sign-in/passkey"');
    expect(viewerOff).toContain(PEOPLE_WORDS.sign_in_passkey_off);
    expect(dumpViolations(offPage)).toEqual([]);
  });

  // /passkeys still lists the console's credential ledger, which the legacy decision path signs with; it redirects here
  // when retires that ledger. People links it meanwhile.
  it("answers /keepers with a redirect to People, and links the credential ledger's page", async () => {
    const h = await harness(twoKeepers());
    const res = await h.get(ALICE, "/keepers");
    expect(res.status).toBe(301);
    expect(res.headers.location).toBe("/settings#people");
    expect(peopleOf((await everySection(h, ALICE)).body)).toContain('href="/passkeys"');
  });

  it("shows solo-lock invitation steps when a raised key floor leaves only one eligible approver", async () => {
    const t = oneKeeper();
    const base = run(t.L);
    const k1 = base.roster.keepers[0];
    const c1 = k1?.credentials[0];
    if (k1 === undefined || c1 === undefined) throw new Error("no founder");
    const k2Key = newKey(K2, true);
    const raised = {
      ...base,
      policy: { ...base.policy, "assurance.key_floor.authority": "device_bound" },
      roster: {
        ...base.roster,
        keepers: [
          k1,
          {
            ...k1,
            keeper_id: K2,
            email_hmac: "c".repeat(64),
            display: "Bea",
            credentials: [
              {
                ...c1,
                credential_id: k2Key.credential_id,
                spki: k2Key.spki,
                key_class: "synced" as const,
                backup_eligible: true,
                backed_up: true,
              },
            ],
            confirmed_seq: 1,
          },
        ],
      },
    };
    const h = await harness(t, { fold: () => Promise.resolve(raised) });
    const res = await everySection(h, ALICE);
    expect(res.status).toBe(200);
    const people = peopleOf(res.body);
    expect(people).toContain('action="/authority/keeper.invite/draft"');
    const approver = people.split('action="/authority/keeper.invite/draft"')[1]?.split("</form>")[0] ?? "";
    expect(approver).toContain("collect 1 passkey signature");
    expect(approver).not.toContain("collect 2 passkey signatures");
    expect(approver).toMatch(/confirmation waits 1 hour/);
  });

  it("shows configured SessionHours on Settings and omits the stale lede claim", async () => {
    const h = await harness(oneKeeper());
    const body = (await everySection(h, ALICE)).body;
    expect(body).not.toContain("nothing else is needed");
    expect(peopleOf(body)).toContain("You stay signed in for 8 hours.");
    expect(dumpViolations(body)).toEqual([]);
  });
});
