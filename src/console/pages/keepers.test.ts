import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { describeWarrant, type WarrantFacts } from "../../authority/kernel/describe.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { parseEnvelope } from "../../authority/kernel/record.js";
import { bodyChallenge } from "../../authority/kernel/webauthn.js";
import {
  KEY_CLASS_NEEDS,
  keyClassAnchor,
  keyClassLabel,
  SPARE_BUTTON,
  SPARE_CHECK,
} from "../../authority/words/keyclass.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import {
  bytesOf,
  credentialsOfDevices,
  fakeRegistrar,
  ledgerAuthenticator,
  openDraftWarrant,
  openPage,
} from "../../signer/__fixtures__/browser.js";
import { PEOPLE_DRAFT_CASES, SPARE_DRAFT_PAGES } from "../../signer/__fixtures__/draft-form-cases.js";
import {
  checkWarrant,
  fillDraftForm,
  placeDraftSubmission,
  registerEnrolmentWalk,
  verifySignedLeaves,
} from "../../signer/__fixtures__/draft-roundtrip.js";
import { handleSignerRequest } from "../../signer/server.js";
import { iso, RP_ID } from "../../testing/authority-ledger.js";
import { everySection } from "../__fixtures__/settings-pages.js";
import { ALICE, BOB, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { emailHmac, personOf } from "../roles.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { KEEPER_WORDS } from "../words/keepers.js";
import {
  attackViolations,
  claimViolations,
  dumpViolations,
  plainViolations,
  remnantViolations,
  screenText,
} from "../words/plain.js";
import { SETTINGS_PAGE } from "../words/settings.js";
import { bodiesOf, DAY, invite, K1, K2, K3, Ledger, MIN, newKey, run, twoKeepers } from "./__fixtures__/authority.js";
import {
  census,
  KEEPER_REFUSAL_WORDS,
  KEY_CLASS_SENTENCES,
  keepersBody,
  ONE_KEEPER,
  SECOND_KEEPER_BUYS,
  SPARE_OFFER,
} from "./keepers.js";
import { sealWords } from "./ledger.js";

// (3.9 to, 2.2, 2.4, 4.3, 9): the Keepers page shows every keeper and each passkey's key class with its sentence, the
// invitee's "You are invited", fingerprints to read aloud and the confirm button, the invite form, what a second keeper
// buys, the spare offer, freeze and countermand, Cancel before effective and Cancel all waiting. Every form posted
// exactly as rendered reaches the draft's review page.

const KEY = new Uint8Array(32).fill(9);
const hmacOf = (email: string) => (email === ALICE ? "a".repeat(64) : emailHmac(KEY, email));

function fold(t: ReturnType<typeof twoKeepers>): FoldState {
  return run(t.L);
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

function unesc(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

/** The first form posting to `action`, as a browser submits it, with `typed` filled in. */
function formOf(html: string, action: string, typed: Record<string, string>): Record<string, string> | null {
  for (const m of html.matchAll(/<form method="post" action="([^"]+)">([\s\S]*?)<\/form>/g)) {
    if (m[1] !== action) continue;
    const fields: Record<string, string> = {};
    for (const i of (m[2] ?? "").matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
      fields[i[1] ?? ""] = unesc(i[2] ?? "");
    }
    const select = /<select name="([^"]+)"[^>]*><option value="([^"]+)"/.exec(m[2] ?? "");
    if (select !== null) fields[select[1] ?? ""] = select[2] ?? "";
    return { ...fields, ...typed };
  }
  return null;
}

/** invited by VIEWER's address, approved, past its lock, and accepted: waiting for confirmation. */
function invitedAndAccepted() {
  const t = twoKeepers();
  const inv = t.L.put(
    "keeper.invite",
    K1,
    { person: { keeper_id: K3, email_hmac: emailHmac(KEY, VIEWER), display: "Cy" }, expires: iso(t.L.t + 6 * DAY) },
    { key: t.a },
  );
  t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
  t.L.wait(DAY + 10 * MIN);
  return { ...t, inv };
}

// A note opens its own sentence on the page.
const SHOWN_NEVER_USED = `${KEEPER_WORDS.never_used.charAt(0).toUpperCase()}${KEEPER_WORDS.never_used.slice(1)}`;

describe("the Approvers page body", () => {
  it("shows each passkey's key class with its sentence and fingerprint", () => {
    const t = twoKeepers();
    const s = fold(t);
    const body = keepersBody({ state: s, person: null, signing: null, canInvite: false });
    const cred = s.roster.keepers[0]?.credentials[0];
    expect(body).toContain("AB");
    expect(body).toContain(cred?.spki_sha256);
    expect(body).toContain(KEY_CLASS_SENTENCES[cred?.key_class ?? "synced"]);
    expect(census(s)).toBe(2);
  });

  it("says what one approver means and what a second buys, only while there is one", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const one = keepersBody({ state: run(L), person: null, signing: null, canInvite: false });
    expect(one).toContain(ONE_KEEPER);
    expect(one).toContain(SECOND_KEEPER_BUYS.replace(/'/g, "&#39;"));
    const two = keepersBody({ state: fold(twoKeepers()), person: null, signing: null, canInvite: false });
    expect(two).not.toContain(ONE_KEEPER);
  });

  it("offers a spare to an approver with one live passkey, and not to a viewer", () => {
    const t = twoKeepers();
    const s = fold(t);
    const signing = { keeper: K1, intent: "i", bodies: new Map<string, string>() };
    const body = keepersBody({ state: s, person: null, signing, canInvite: false });
    expect(body).toContain(SPARE_OFFER.replace(/'/g, "&#39;"));
    expect(body).toContain("remove Warden and reinstall it");
    expect(body).not.toContain("seven-day recovery");
    expect(keepersBody({ state: s, person: null, signing: null, canInvite: false })).not.toContain("Add a spare");
  });

  it("has words for every approver refusal, and shows a refused confirm in them", () => {
    const t = invitedAndAccepted();
    t.L.enrolling("keeper.accept", K3, Ledger.ref(t.inv), [newKey(K3)]);
    const s = fold(t);
    const acc = s.roster.keepers.find((k) => k.keeper_id === K3)?.accept;
    if (acc === null || acc === undefined) throw new Error("no accept");
    const accept = t.L.hub.find((v) => v.key.endsWith(`${String(acc.seq).padStart(12, "0")}.json`));
    const body = (JSON.parse(Buffer.from(accept?.bytes ?? []).toString("utf8")) as { body_c14n: string }).body_c14n;
    t.L.put(
      "keeper.confirm",
      K1,
      { ref: { seq: acc.seq, body_sha256: acc.body_sha256 }, ref_body_c14n: body, spki_sha256: ["0".repeat(64)] },
      { key: t.a, refused: true },
    );
    const out = keepersBody({ state: fold(t), person: null, signing: null, canInvite: false });
    expect(out).toContain(KEEPER_REFUSAL_WORDS.fingerprint_mismatch.replace(/'/g, "&#39;"));
  });
});

// the Keepers page is folded into Settings › People; /keepers answers with a redirect there, so these read the same
// content where it now lives.
describe("the Approvers route", () => {
  it.each(PEOPLE_DRAFT_CASES)(
    "$kind: $variant signs the form's record and is accepted",
    async ({ kind, variant, person: actor, values }) => {
      const person = actor === "alice" ? ALICE : BOB;
      const invited = kind === "keeper.confirm" ? invitedAndAccepted() : null;
      const t =
        invited ??
        (variant === "own spare key"
          ? (() => {
              const L = new Ledger();
              const a = newKey(K1);
              const b = newKey(K1);
              L.genesis([a, b]);
              return { L, a, b };
            })()
          : twoKeepers());
      if (kind === "recovery.set") {
        const commitment = "c".repeat(64);
        const record = t.L.put("recovery.set", K1, { lock_days: 7, commitment }, { key: t.a });
        t.L.put("approve", K2, Ledger.ref(record), { key: t.b });
        t.L.wait(3 * DAY + 10 * MIN);
        t.L.recovery = commitment;
        expect(run(t.L).recovery_commitment).toBe(commitment);
      }
      if (variant === "remove a viewer") {
        const invite = t.L.put(
          "people.set",
          K1,
          { email_hmac: hmacOf(VIEWER), display: "Cam", role: "viewer" },
          { key: t.a },
        );
        t.L.put("approve", K2, Ledger.ref(invite), { key: t.b });
        t.L.wait(DAY + 10 * MIN);
      }
      if (invited) t.L.enrolling("keeper.accept", K3, Ledger.ref(invited.inv), [newKey(K3)]);
      if (kind === "withdraw") invite(t.L, t.a, K3);
      const h = await harness(t, {}, true);
      // Settings opens as an index now, so this is read on its section page.
      const response = await h.get(person, "/settings?tab=people");
      expect(response.status).toBe(200);
      const path = `/authority/${kind}/draft`;
      const html =
        variant === "legacy invitation panel"
          ? keepersBody({
              state: run(t.L),
              person: null,
              canInvite: true,
              signing: { keeper: K1, intent: h.intent(ALICE, "authority-draft"), bodies: new Map() },
            })
          : response.body;
      const selected = [...html.matchAll(/<form method="post" action="([^"]+)">([\s\S]*?)<\/form>/g)]
        .filter((m) => m[1] === path)
        .find((m, index) => {
          if (kind === "withdraw")
            return (m[2]?.includes("all_waiting") ?? false) === (variant === "all waiting records");
          if (kind === "people.set")
            return (m[2]?.includes('name="email"') ?? false) === (variant === "invite a viewer");
          return variant === "own spare key" ? index === 1 : true;
        });
      if (selected === undefined) throw new Error(`missing form for ${variant}`);
      const form = fillDraftForm(selected[0], kind, {
        note: "Review the change.",
        ...Object.fromEntries(Object.entries(values)),
      });
      const reviewed = await h.post(person, path, form);
      const signed = await checkWarrant(kind, reviewed, t.L.t, person === BOB ? t.b : t.a, "console.wd.example.test");
      const placed = placeDraftSubmission(t.L, signed, form);
      const state = run(t.L);
      expect(state.refused.find((record) => record.body_sha256 === placed.body_sha256)).toBeUndefined();
      expect(state.head?.hash).toBe(placed.hash);
    },
  );

  it.each(SPARE_DRAFT_PAGES)(
    "adds a spare from %s with the browser's own claim and approval signature",
    async (pagePath) => {
      const t = twoKeepers();
      const h = await harness(t, {}, true);
      if (pagePath === "/passkeys") {
        const operators = await h.deps.store.operators();
        vi.spyOn(h.deps.store, "operators").mockResolvedValue({
          ...operators,
          operators: operators.operators.filter((operator) => operator.email !== ALICE),
        });
      }
      const html =
        pagePath === "legacy Approvers panel"
          ? keepersBody({
              state: run(t.L),
              person: null,
              canInvite: true,
              signing: { keeper: K1, intent: h.intent(ALICE, "authority-draft"), bodies: new Map() },
            })
          : (await h.get(ALICE, pagePath === "/settings" ? "/settings?tab=people" : pagePath)).body;
      const path = "/authority/credential.add/draft";
      const form = fillDraftForm(html, "credential.add", { note: "Add a spare." });
      const draft = await h.post(ALICE, path, form);
      expect(draft.status).toBe(200);
      const fragment = /href="https:\/\/[^"]+\/enrol#([A-Za-z0-9_-]+)"/.exec(draft.body)?.[1];
      if (!fragment) throw new Error("missing enrolment link");
      const link = JSON.parse(Buffer.from(fragment, "base64url").toString()) as { body: string; facts: WarrantFacts };
      const response = handleSignerRequest(
        { method: "GET", url: "/enrol", headers: { host: RP_ID } },
        {
          consoleHostname: "console.wd.example.test",
          signingHostname: RP_ID,
          instanceId: t.L.instance,
          loginOrigin: null,
        },
      );
      expect(response.status).toBe(200);
      const spare = fakeRegistrar(-7, RP_ID);
      const tab = openPage(response.body, {
        hash: fragment,
        hostname: RP_ID,
        now: t.L.t,
        create: (options) => spare.create(options),
        get: credentialsOfDevices([ledgerAuthenticator(t.a, RP_ID)]),
      });
      await tab.until("the spare form", () => tab.button("Make a passkey") !== undefined);
      tab.button("Make a passkey")?.click();
      await tab.until("the approval", () => tab.button("Approve with a passkey you already have") !== undefined);
      const registration = tab.creates[0] as { publicKey: { challenge: unknown } };
      expect(bytesOf(registration.publicKey.challenge).toString("base64url")).toBe(
        enrolChallenge(JSON.parse(link.body)),
      );
      tab.button("Approve with a passkey you already have")?.click();
      await tab.until("the signed spare", () => tab.document.submissions.length === 1);
      const record = tab.document.submissions[0]?.fields.record ?? "";
      const envelope = parseEnvelope(Buffer.from(record), { source: "mailbox" });
      if (!envelope.ok) throw new Error(envelope.stray);
      const text = envelope.record.body_c14n;
      const body = JSON.parse(text);
      const get = tab.gets[0] as { publicKey: { challenge: unknown } };
      expect(bytesOf(get.publicKey.challenge).toString("base64url")).toBe(bodyChallenge(text));
      expect(body.credential.credential_id).toBe(spare.credential.id);
      const warrant = describeWarrant(text, link.facts);
      if (!warrant.ok) throw new Error(warrant.reason);
      expect(tab.sections().at(-1)).toEqual({
        heading: "Add a passkey to your approver.",
        rows: warrant.warrant.rows.map(({ label, value }) => [label, value]),
      });
      const sheet = tab.root.children.filter((element) => element.className.split(" ").includes("decision")).at(-1);
      if (sheet === undefined) throw new Error("missing completed spare passkey sheet");
      verifySignedLeaves(body, sheet);
      const placed = placeDraftSubmission(t.L, { body, text, record }, form);
      expect(run(t.L).head?.hash).toBe(placed.hash);
    },
  );

  it("tells the invitee they are invited, and nobody else", async () => {
    const t = invitedAndAccepted();
    const h = await harness(t);
    const invited = await h.get(VIEWER, "/settings?tab=people");
    expect(invited.status).toBe(200);
    expect(invited.body).toContain("You are invited");
    expect((await h.get(BOB, "/settings?tab=people")).body).not.toContain("You are invited");
  });

  it("offers Enroll your passkeys only to the invited person, and drafts only for them", async () => {
    const t = invitedAndAccepted();
    const h = await harness(t, {}, true);
    const invited = await h.get(VIEWER, "/settings?tab=people");
    expect(invited.body).toContain("Enroll your passkeys");
    expect(invited.body).toContain('action="/authority/keeper.accept/draft"');
    expect((await h.get(BOB, "/settings?tab=people")).body).not.toContain('action="/authority/keeper.accept/draft"');
    expect((await h.get(ALICE, "/settings?tab=people")).body).not.toContain('action="/authority/keeper.accept/draft"');
    // Another approver posting the same route with an intent of their own drafts nothing.
    const foreign = await h.post(BOB, "/authority/keeper.accept/draft", {
      intent: h.intent(BOB, "authority-draft"),
      class: "special",
      fields: "{}",
      note: "Not my invitation.",
    });
    expect(foreign.status).toBe(422);
    expect(foreign.body).toContain("This invitation is not open for you");
    expect(foreign.body).not.toContain("/enrol#");
    // The invited person's own form drafts their acceptance for the signer's enrolment page.
    const form = formOf(invited.body, "/authority/keeper.accept/draft", { note: "I join as the second approver." });
    expect(form).not.toBeNull();
    const review = await h.post(VIEWER, "/authority/keeper.accept/draft", form as Record<string, string>);
    expect(review.status).toBe(200);
    const fragment = /href="https:\/\/[^"]+\/enrol#([A-Za-z0-9_-]+)"/.exec(review.body)?.[1];
    if (fragment === undefined) throw new Error("missing enrolment link");
    const link = JSON.parse(Buffer.from(fragment, "base64url").toString()) as {
      body: string;
      return: string;
      facts: WarrantFacts;
    };
    expect(link.return).toBe("/authority/keeper.accept/decide");
    const pre = JSON.parse(link.body) as Record<string, unknown>;
    expect(pre.kind).toBe("keeper.accept");
    expect(pre.actor).toBe(K3);
    expect(pre).not.toHaveProperty("credentials");
    expect(enrolChallenge(pre as never)).not.toBeNull();
    expect(describeWarrant(link.body, link.facts, { enrolling: true }).ok).toBe(true);
  });

  it("offers no enrolment action once the invitation has ended", async () => {
    const t = invitedAndAccepted();
    t.L.wait(7 * DAY);
    const h = await harness(t);
    const page = await h.get(VIEWER, "/settings?tab=people");
    expect(page.body).not.toContain("You are invited");
    expect(page.body).not.toContain('action="/authority/keeper.accept/draft"');
    const post = await h.post(VIEWER, "/authority/keeper.accept/draft", {
      intent: h.intent(VIEWER, "authority-draft"),
      class: "special",
      fields: "{}",
      note: "Too late.",
    });
    expect(post.status).toBe(422);
    expect(post.body).toContain("This invitation is not open for you");
  });

  it("invites by a keyed fingerprint of the address, never the address", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    const page = await h.get(ALICE, "/settings?tab=people");
    const fields = formOf(page.body, "/authority/keeper.invite/draft", {
      email: "Dee@Example.com",
      display: "DE",
      note: "Our second engineer.",
    });
    expect(fields).not.toBeNull();
    const review = await h.post(ALICE, "/authority/keeper.invite/draft", fields as Record<string, string>);
    expect(review.status).toBe(200);
    expect(review.body).toContain(emailHmac(KEY, "dee@example.com"));
    expect(review.body.toLowerCase()).not.toContain("dee@example.com");
    // Without a people key the console offers no invite at all.
    const none = await harness(t, { emailHmac: undefined });
    expect((await none.get(ALICE, "/settings?tab=people")).body).not.toContain("/authority/keeper.invite/draft");
  });

  it("shows the fingerprints to read aloud and a confirm that drafts exactly that confirmation", async () => {
    const t = invitedAndAccepted();
    const k3 = newKey(K3);
    t.L.enrolling("keeper.accept", K3, Ledger.ref(t.inv), [k3]);
    const s = fold(t);
    const fp = s.roster.keepers.find((k) => k.keeper_id === K3)?.accept?.fingerprints[0] ?? "";
    const h = await harness(t);
    const page = await h.get(BOB, "/settings?tab=people");
    expect(page.body).toContain(fp);
    const fields = formOf(page.body, "/authority/keeper.confirm/draft", { note: "Read aloud, all match." });
    expect(JSON.parse(fields?.fields ?? "{}").spki_sha256).toEqual([fp]);
    const review = await h.post(BOB, "/authority/keeper.confirm/draft", fields as Record<string, string>);
    expect(review.status).toBe(200);
    expect(review.body).toContain("Review before you sign");
  });

  it("freezes another approver's passkey as a stand-down with a closed reason", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    const page = await h.get(ALICE, "/settings?tab=people");
    // Bob's under Keepers (stand-down), then Alice's own under Your passkeys (restraint).
    const forms = [
      ...page.body.matchAll(/action="\/authority\/credential\.freeze\/draft">[\s\S]*?name="class" value="([a-z]+)"/g),
    ];
    expect(forms.map((m) => m[1])).toEqual(["standdown", "restraint"]);
    const fields = formOf(page.body, "/authority/credential.freeze/draft", { note: "Laptop lost." });
    const review = await h.post(ALICE, "/authority/credential.freeze/draft", fields as Record<string, string>);
    expect(review.status).toBe(200);
    expect(review.body).toContain("&quot;reason&quot;:&quot;suspect&quot;");
  });

  it("lets the author cancel a record before it is effective, one or all", async () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3);
    const h = await harness(t);
    const page = await h.get(ALICE, "/settings?tab=people");
    expect(page.body).toContain("Cancel all waiting");
    const one = formOf(page.body, "/authority/withdraw/draft", { note: "Wrong person." });
    expect(JSON.parse(one?.fields ?? "{}").ref).toBeDefined();
    expect((await h.post(ALICE, "/authority/withdraw/draft", one as Record<string, string>)).status).toBe(200);
    const all = [...page.body.matchAll(/<form method="post" action="\/authority\/withdraw\/draft">([\s\S]*?)<\/form>/g)]
      .map((m) => m[1] ?? "")
      .find((f) => f.includes("all_waiting"));
    expect(all).toBeDefined();
    const form = formOf(
      `<form method="post" action="/authority/withdraw/draft">${all}</form>`,
      "/authority/withdraw/draft",
      {
        note: "Cancel both changes.",
      },
    );
    const review = await h.post(ALICE, "/authority/withdraw/draft", form as Record<string, string>);
    expect(review.status).toBe(200);
    const fragment = /\/warrant#([A-Za-z0-9_-]+)/.exec(review.body)?.[1] ?? "";
    const signer = await openDraftWarrant(fragment, t.L.instance);
    expect(signer.sections()[0]?.rows, signer.lede.textContent).toContainEqual(["Cancel all waiting", "Yes"]);
    const link = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8")) as { body: string };
    const placed = t.L.put(
      "withdraw",
      K1,
      {},
      { key: t.a, lm: t.L.t + MIN, mailbox: true, header: JSON.parse(link.body) },
    );
    expect(placed.body_c14n).toBe(link.body);
    expect(run(t.L).refused, "withdraw(all_waiting) fold refusals").toEqual([]);
    // Bob authored nothing: nothing of his to cancel.
    expect((await h.get(BOB, "/settings?tab=people")).body).not.toContain("Cancel all waiting");
  });

  it("answers /keepers with a redirect to People, which says when the ledger cannot be read", async () => {
    const h = await consoleHarness();
    const res = await h.get(ALICE, "/keepers");
    expect(res.status).toBe(301);
    expect(res.headers.location).toBe("/settings#people");
    expect((await h.get(ALICE, "/settings?tab=people")).body).toContain(SETTINGS_PAGE.no_ledger);
  });

  it("invites, enrols two passkeys from the panel, confirms, and the pair then decides together", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const clock = new Clock(L.t);
    const notary = createNotary(
      notaryDeps(L, clock, { bucket: L.bucket, instance_id: L.instance, hub_account_id: L.account }).deps,
    );
    const people = { fold: () => Promise.resolve(run(L)), emailHmac: hmacOf };
    const h = await consoleHarness(undefined, {
      hosts: { signer: RP_ID, console: "console.wd.example.test" },
      people,
    });
    const sync = (): void => {
      clock.t = L.t;
      h.clock.now = new Date(L.t);
    };
    sync();
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: (p) => notary(p),
      keeperOf: (identity, state) => {
        const p = personOf(state, hmacOf(identity.email), L.t);
        return p?.as === "keeper" ? p.keeper.keeper_id : null;
      },
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
      emailHmac: hmacOf,
    };
    const decide = async (
      who: string,
      kind: string,
      fields: Record<string, string> | undefined,
    ): Promise<{ status: number; body: string }> => {
      if (fields === undefined) throw new Error(`no signer submission for ${kind}`);
      sync();
      return await h.post(who, `/authority/${kind}/decide`, fields);
    };

    // A invites B through the real form, warrant and decide return.
    const settingsA = await h.get(ALICE, "/settings?tab=people");
    const inviteForm = formOf(settingsA.body, "/authority/keeper.invite/draft", {
      email: VIEWER,
      display: "Cy",
      note: "Our second approver.",
    });
    expect(inviteForm).not.toBeNull();
    const inviteReview = await h.post(ALICE, "/authority/keeper.invite/draft", inviteForm as Record<string, string>);
    const inviteSigned = await checkWarrant("keeper.invite", inviteReview, L.t, a, "console.wd.example.test");
    expect((await decide(ALICE, "keeper.invite", inviteSigned.submission?.fields)).status).toBe(200);
    L.wait(DAY + 10 * MIN);
    sync();
    const invitedState = run(L);
    const invite = invitedState.roster.invites.find((i) => !i.used);
    if (invite === undefined) throw new Error("the invitation did not take effect");

    // B signs in, sees only their own action, and drafts the acceptance from the panel.
    const panel = await h.get(VIEWER, "/settings?tab=people");
    expect(panel.status).toBe(200);
    expect(panel.body).toContain("Enroll your passkeys");
    const acceptForm = fillDraftForm(panel.body, "keeper.accept", { note: "I join as an approver." });
    const acceptReview = await h.post(VIEWER, "/authority/keeper.accept/draft", acceptForm);
    expect(acceptReview.status).toBe(200);
    const fragment = /href="https:\/\/[^"]+\/enrol#([A-Za-z0-9_-]+)"/.exec(acceptReview.body)?.[1];
    if (fragment === undefined) throw new Error("missing enrolment link");
    const link = JSON.parse(Buffer.from(fragment, "base64url").toString()) as { body: string };

    // B enrols two passkeys on the signer's page, which shows the invitation first.
    const signerPageRes = handleSignerRequest(
      { method: "GET", url: "/enrol", headers: { host: RP_ID } },
      { consoleHostname: "console.wd.example.test", signingHostname: RP_ID, instanceId: L.instance, loginOrigin: null },
    );
    expect(signerPageRes.status).toBe(200);
    const one = fakeRegistrar(-7, RP_ID);
    const two = fakeRegistrar(-8, RP_ID, { backupEligible: true });
    const devices = [one, two];
    let n = 0;
    const tab = openPage(signerPageRes.body, {
      hash: fragment,
      hostname: RP_ID,
      now: L.t,
      create: (o) => (devices[n++] as typeof one).create(o),
    });
    await tab.until("the enrolment sheet", () => tab.button("Make a passkey") !== undefined);
    expect(tab.root.textContent).toContain(sealWords(invite.body_sha256));
    expect(tab.root.textContent).toContain("Cy");
    const sheet = tab.root.children.find((element) => element.className === "decision warrant");
    const reference = tab.root.children.find((element) => element.className === "decision approving");
    if (sheet === undefined) throw new Error("missing enrolment sheet");
    verifySignedLeaves(JSON.parse(link.body), sheet, reference);
    tab.button("Make a passkey")?.click();
    await tab.until("the first key", () => tab.button("Finish") !== undefined);
    tab.button("Add a spare passkey")?.click();
    await tab.until(
      "the second key",
      () => tab.creates.length === 2 && tab.root.all("p").filter((p) => p.className === "fingerprint").length === 2,
    );
    for (const o of tab.creates) {
      expect(bytesOf((o as { publicKey: { challenge: unknown } }).publicKey.challenge).toString("base64url")).toBe(
        enrolChallenge(JSON.parse(link.body)),
      );
    }
    tab.button("Finish")?.click();
    await tab.until("the acceptance post", () => tab.document.submissions.length === 1);
    const acceptFields = tab.document.submissions[0]?.fields;

    // A third person cannot spend B's return; B's own return folds, and B cannot enrol twice.
    expect((await decide(ALICE, "keeper.accept", acceptFields)).status).not.toBe(200);
    expect(run(L).roster.keepers.some((k) => k.keeper_id === invite.keeper_id)).toBe(false);
    expect((await decide(VIEWER, "keeper.accept", acceptFields)).status).toBe(200);
    const acceptEnv = parseEnvelope(Buffer.from(acceptFields?.record ?? ""), { source: "mailbox" });
    if (!acceptEnv.ok) throw new Error("the acceptance record did not parse");
    registerEnrolmentWalk(
      { body: JSON.parse(link.body), text: link.body },
      { body: JSON.parse(acceptEnv.record.body_c14n), text: acceptEnv.record.body_c14n },
      acceptForm,
      run(L),
    );
    const pending = run(L).roster.keepers.find((k) => k.keeper_id === invite.keeper_id);
    expect(pending?.state).toBe("pending_confirm");
    const fingerprints = devices.map((d) => createHash("sha256").update(d.spki).digest("hex"));
    expect(pending?.accept?.fingerprints).toEqual(fingerprints);
    sync();
    const waiting = await h.get(VIEWER, "/settings?tab=people");
    expect(waiting.body).toContain("Waiting for confirmation");
    for (const fp of fingerprints) expect(waiting.body).toContain(fp);
    expect(waiting.body).not.toContain('action="/authority/keeper.accept/draft"');
    const again = await h.post(VIEWER, "/authority/keeper.accept/draft", acceptForm as Record<string, string>);
    expect(again.status).toBe(422);
    expect(again.body).toContain("This invitation is not open for you");

    // A confirms after the call, through the shipped confirm form.
    const confirmPage = await h.get(ALICE, "/settings?tab=people");
    for (const fp of fingerprints) expect(confirmPage.body).toContain(fp);
    const confirmForm = formOf(confirmPage.body, "/authority/keeper.confirm/draft", {
      note: "Read aloud, all match.",
    });
    expect(confirmForm).not.toBeNull();
    const confirmReview = await h.post(ALICE, "/authority/keeper.confirm/draft", confirmForm as Record<string, string>);
    const confirmSigned = await checkWarrant("keeper.confirm", confirmReview, L.t, a, "console.wd.example.test");
    expect((await decide(ALICE, "keeper.confirm", confirmSigned.submission?.fields)).status).toBe(200);
    L.wait(3 * DAY + 10 * MIN);
    sync();
    expect(run(L).roster.keepers.find((k) => k.keeper_id === invite.keeper_id)?.state).toBe("confirmed");
    expect(census(run(L))).toBe(2);

    // A change that needs two: A drafts and signs, it stands at one of two with the pair's facts, B approves.
    const pairPage = await h.get(ALICE, "/settings?tab=people");
    const restrictForm = formOf(pairPage.body, "/authority/trust.restrict/draft", {
      aaguid: "01234567-abcd-4032-bcde-0123456789ab",
      note: "Refuse this model.",
    });
    expect(restrictForm).not.toBeNull();
    const restrictReview = await h.post(
      ALICE,
      "/authority/trust.restrict/draft",
      restrictForm as Record<string, string>,
    );
    expect(restrictReview.status).toBe(200);
    const restrictFragment = /\/warrant#([A-Za-z0-9_-]+)/.exec(restrictReview.body)?.[1];
    if (restrictFragment === undefined) throw new Error("missing restrict warrant link");
    const restrictLink = JSON.parse(Buffer.from(restrictFragment, "base64url").toString()) as { facts: WarrantFacts };
    expect(restrictLink.facts).toMatchObject({ quorum: 2, keepers: 2, solo: false });
    const restrictSigned = await checkWarrant("trust.restrict", restrictReview, L.t, a, "console.wd.example.test");
    expect((await decide(ALICE, "trust.restrict", restrictSigned.submission?.fields)).status).toBe(200);
    const waitingDecision = run(L).decisions.find((d) => d.kind === "trust.restrict" && d.status === "pending");
    expect(waitingDecision?.counted).toEqual([K1]);
    expect(waitingDecision?.need).toBe(2);

    const pendingPage = await h.get(VIEWER, "/pending");
    expect(pendingPage.status).toBe(200);
    const approveForm = formOf(pendingPage.body, "/authority/approve/draft", { note: "Agreed on our call." });
    expect(approveForm).not.toBeNull();
    const approveReview = await h.post(VIEWER, "/authority/approve/draft", approveForm as Record<string, string>);
    expect(approveReview.status).toBe(200);
    const approveHref = /href="(https:\/\/[^"\s]+\/warrant#([A-Za-z0-9_-]+))"/.exec(approveReview.body);
    if (approveHref === null) throw new Error("missing approve warrant link");
    const warrantPageRes = handleSignerRequest(
      { method: "GET", url: "/warrant", headers: { host: RP_ID } },
      { consoleHostname: "console.wd.example.test", signingHostname: RP_ID, instanceId: L.instance, loginOrigin: null },
    );
    const approveTab = openPage(warrantPageRes.body, {
      hash: approveHref[2] as string,
      hostname: RP_ID,
      now: L.t,
      get: credentialsOfDevices([one]),
    });
    await approveTab.until("the approve warrant", () => approveTab.button("Sign with your passkey") !== undefined);
    approveTab.button("Sign with your passkey")?.click();
    await approveTab.until("the approval post", () => approveTab.document.submissions.length === 1);
    expect((await decide(VIEWER, "approve", approveTab.document.submissions[0]?.fields)).status).toBe(200);
    L.wait(DAY + 10 * MIN);
    sync();
    expect(run(L).roster.deny_aaguids).toContain("01234567-abcd-4032-bcde-0123456789ab");
  });
});

// Every badge comes from the words table and links to its one sentence; a passkey that
// has never signed says so and offers the quarterly check; the spare offer is a form that drafts a `credential.add` for
// the signer's enrolment page.
describe("the Approvers page's key-class badges and the spare", () => {
  it("links every badge to its class's one sentence, in the table's words", () => {
    const L = new Ledger();
    L.genesis([newKey(K1), newKey(K1, true)]);
    const body = keepersBody({ state: run(L), person: null, signing: null, canInvite: false });
    for (const cls of ["device_bound", "synced"] as const) {
      expect(body).toContain(`<a class="badge" href="#${keyClassAnchor(cls)}"`);
      expect(body).toContain(`id="${keyClassAnchor(cls)}"`);
      expect(body).toContain(KEY_CLASS_NEEDS[cls]);
      expect(body).toContain(keyClassLabel(cls));
    }
  });

  it("says never used, with the quarterly check, until a passkey signs", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a, newKey(K1)]);
    const count = (html: string) => html.split(SHOWN_NEVER_USED).length - 1;
    const idle = keepersBody({ state: run(L), person: null, signing: null, canInvite: false });
    expect(count(idle)).toBe(2);
    expect(idle).toContain(SPARE_CHECK);
    invite(L, a, K2);
    const busy = keepersBody({ state: run(L, MIN), person: null, signing: null, canInvite: false });
    expect(count(busy)).toBe(1);
  });

  it("says a passkey has signed nothing since it was enrolled, each note a sentence of its own", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const body = keepersBody({ state: run(L), person: null, signing: null, canInvite: false });
    expect(body).toContain("live. Has signed no change since the first signature");
    expect(body).not.toMatch(/\. [a-z]/);
  });

  it("gives a keeper's only passkey no spare's check", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const body = keepersBody({ state: run(L), person: null, signing: null, canInvite: false });
    expect(body).toContain(SHOWN_NEVER_USED);
    expect(body).not.toContain(SPARE_CHECK);
    expect(body).not.toContain("never used");
  });

  it("offers the spare as a credential.add draft form", () => {
    const t = twoKeepers();
    const signing = { keeper: K1, intent: "i", bodies: new Map<string, string>() };
    const body = keepersBody({ state: fold(t), person: null, signing, canInvite: false });
    const form = formOf(body, "/authority/credential.add/draft", { note: "A spare on my phone." });
    expect(form).toMatchObject({ class: "root", fields: "{}" });
    expect(body).toContain(`>${SPARE_BUTTON}</button>`);
  });
});

// synced passkey warning, accurate approvals_lede, pre-draft disabled forms + "After this change"
// approver list, kernel floor/quorum refusals before Review, and danger styling on lockout controls only.
describe("Settings › People pre-draft checks, danger styling, and synced passkey copy", () => {
  const sectionOf = (html: string, id: string): string => {
    const at = html.indexOf(`id="${id}"`);
    return at === -1 ? "" : html.slice(at, html.indexOf("</section>", at));
  };

  const disclosureForAction = (html: string, action: string): string => {
    const matches = [...html.matchAll(/<details class="([^"]+)">([\s\S]*?)<\/details>/g)];
    const hit = matches.find((m) => (m[2] ?? "").includes(`action="${action}"`));
    return hit ? hit[0] : "";
  };

  it("shows synced passkey copy, accurate approvals lede, and disabled pre-draft checks for a sole synced approver", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1, true)]);
    const h = await harness({ L });
    const res = await everySection(h, ALICE);
    expect(res.status).toBe(200);
    const people = sectionOf(res.body, "people");

    // T1: synced passkey warning says synced / passkey vault, never "losing that device" or "that device".
    const banner = /<p[^>]*id="one-passkey"[^>]*>([\s\S]*?)<\/p>/.exec(people)?.[1] ?? "";
    expect(banner).toContain("synced");
    expect(banner).toContain("passkey vault");
    expect(banner).not.toContain("losing that device");
    expect(banner).not.toContain("that device");

    // Approvals lede does not contradict quorum_exceeds_keepers.
    expect(people).not.toContain("holds that kind of change until more join");
    expect(people).toContain("Approvals needed cannot exceed the number of confirmed approvers who can sign today");

    // T2: Remove on the only passkey is disabled with danger styling; Freeze stays open (it lapses by itself)
    // with the "nobody" after-change line and a plain warning.
    const revoke = disclosureForAction(people, "/authority/credential.revoke/draft");
    expect(revoke).toContain('class="setting-change draft-action danger"');
    expect(revoke).toContain('class="button danger"');
    expect(revoke).toContain("After this change: nobody can approve.");
    expect(revoke).toContain("Add a spare passkey or confirm a second approver first.");
    expect(revoke).toMatch(/<button type="submit"[^>]*class="danger"[^>]*disabled/);

    const freeze = disclosureForAction(people, "/authority/credential.freeze/draft");
    expect(freeze).toContain('class="setting-change draft-action danger"');
    expect(freeze).toContain('class="button danger"');
    expect(freeze).toContain("After this change: nobody can approve.");
    expect(freeze).toContain("stops every approval until the freeze ends by itself, 72 hours");
    expect(freeze).not.toMatch(/<button type="submit"[^>]*disabled/);

    // Approvals needed (quorum.set) surfaces the kernel refusal before Review and disables submit when only 1 approver exists.
    const quorum = disclosureForAction(people, "/authority/quorum.set/draft");
    expect(quorum).toContain("Confirm at least 2 approvers before setting approvals needed to 2.");
    expect(quorum).toMatch(/<button type="submit"[^>]*disabled/);

    // Weakest passkey (assurance.key_floor.authority) surfaces kernel floor_unmeetable before Review and disables submit.
    const floorRow = people.slice(people.indexOf('id="s-assurance-key_floor-authority"'));
    const floorRowEnd = floorRow.indexOf("</tr>");
    const floorHtml = floorRow.slice(0, floorRowEnd);
    expect(floorHtml).toContain(
      "At least 1 approver must hold a passkey on one device before raising this minimum key type.",
    );
    expect(floorHtml).toContain("At least 1 approver must hold a hardware key before raising this minimum key type.");
    expect(floorHtml).toMatch(/<button type="submit" class="primary" disabled>/);

    // Same on the row's own change page.
    const floorPage = await h.get(ALICE, "/settings/change/assurance.key_floor.authority");
    expect(floorPage.status).toBe(200);
    expect(floorPage.body).toContain(
      "At least 1 approver must hold a hardware key before raising this minimum key type.",
    );
    expect(floorPage.body).toMatch(/<button type="submit" class="primary" disabled>/);

    // T3: non-destructive controls (Send Pager test, Add a spare passkey, Invite an approver) do NOT carry danger class.
    const alerts = sectionOf(res.body, "alerts");
    expect(alerts).toContain("Send Pager test");
    const witnessForm =
      /<form[^>]*action="\/authority\/witness\.test\/draft"[^>]*>[\s\S]*?<\/form>/.exec(alerts)?.[0] ?? "";
    expect(witnessForm).not.toContain("danger");
    const spare = disclosureForAction(people, "/authority/credential.add/draft");
    expect(spare).not.toContain("danger");
    const inviteForm = disclosureForAction(people, "/authority/keeper.invite/draft");
    expect(inviteForm).not.toContain("danger");

    // Plain-words and dump guards stay clean on the rendered page.
    const text = screenText(res.body);
    expect(plainViolations(text, { keepers: 1 })).toEqual([]);
    expect(remnantViolations(text)).toEqual([]);
    expect(claimViolations(text)).toEqual([]);
    expect(attackViolations(people)).toEqual([]);
    expect(dumpViolations(res.body)).toEqual([]);
  });

  it("enables Remove/Freeze with the remaining approver list once a second synced passkey exists", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1, true), newKey(K1, true)]);
    const h = await harness({ L });
    const res = await h.get(ALICE, "/settings?tab=people");
    expect(res.status).toBe(200);
    const people = sectionOf(res.body, "people");

    const revoke = disclosureForAction(people, "/authority/credential.revoke/draft");
    expect(revoke).toContain('class="setting-change draft-action danger"');
    expect(revoke).toContain("After this change: AB (1 approver) can still approve.");
    expect(revoke).not.toMatch(/<button type="submit"[^>]*disabled/);

    const fields = fillDraftForm(revoke, "credential.revoke", { note: "Retiring old synced passkey." });
    const review = await h.post(ALICE, "/authority/credential.revoke/draft", fields);
    expect(review.status).toBe(200);
    expect(review.body).toContain("Review before you sign");
    const fragment = /\/warrant#([A-Za-z0-9_-]+)/.exec(review.body)?.[1] ?? "";
    expect(fragment).not.toBe("");
    const signer = await openDraftWarrant(fragment, L.instance);
    expect(signer.sections().length).toBeGreaterThan(0);
  });

  it("marks keeper.remove with danger style and remaining approvers when two approvers exist", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    const res = await h.get(ALICE, "/settings?tab=people");
    expect(res.status).toBe(200);
    const people = sectionOf(res.body, "people");

    const removeKeeper = disclosureForAction(people, "/authority/keeper.remove/draft");
    expect(removeKeeper).toContain('class="setting-change draft-action danger"');
    expect(removeKeeper).toContain('class="button danger"');
    expect(removeKeeper).toContain("After this change: AB (1 approver) can still approve.");
    expect(removeKeeper).not.toMatch(/<button type="submit"[^>]*disabled/);

    const quorum = disclosureForAction(people, "/authority/quorum.set/draft");
    expect(quorum).toContain("Confirm at least 3 approvers before setting approvals needed to 3.");
    expect(quorum).not.toMatch(/<button type="submit"[^>]*disabled/);
  });
});
