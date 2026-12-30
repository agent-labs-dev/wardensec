import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { fold } from "../../authority/kernel/fold.js";
import { emailHmac } from "../../authority/people-hmac.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import { assertion, keeperId, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { doorSealer } from "../door-seal.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";

// the invite form sends the typed address with the decide call. The console is stateless and never reads a cookie, so
// the address rides the signer link sealed (AES-256-GCM under a key derived from the people key, bound to the drafted
// body's hash) and comes back beside the record; the console opens it, checks it hashes to the body's email_hmac, and
// hands it to the notary with the record. It never shows or logs it.

const KEY = new Uint8Array(32).fill(9);
const K1 = keeperId(1);
const DEE = "dee@example.com";

type Link = { body: string; intent: string; return: string; door?: string };

async function setup() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const clock = new Clock(L.t);
  const notary = createNotary(notaryDeps(L, clock).deps);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  const sent: Record<string, unknown>[] = [];
  const sealer = doorSealer(KEY);
  const authority: AuthorityConsoleDeps = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: (p) => {
      sent.push(p);
      return notary({ op: p.op, record: p.record });
    },
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    emailHmac: (e) => emailHmac(KEY, e),
    sealDoor: (address, sha) => sealer.seal(address, sha),
    openDoor: (token, sha) => sealer.open(token, sha),
  };
  h.deps.authority = authority;
  return { L, a, h, clock, sent };
}

function linkOf(html: string): Link {
  const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as Link;
}

async function draftInvite(t: Awaited<ReturnType<typeof setup>>, email: string) {
  return await t.h.post(
    ALICE,
    "/authority/keeper.invite/draft",
    { class: "root", email, display: "Dee", note: "Our second engineer." },
    AUTHORITY_DRAFT_FORM,
  );
}

async function decide(t: Awaited<ReturnType<typeof setup>>, link: Link, door: string | undefined) {
  const record = canon({ v: 2, body_c14n: link.body, sig: assertion(t.a, link.body) });
  t.clock.t = t.L.t + MIN;
  return await t.h.post(ALICE, link.return, {
    intent: link.intent,
    record,
    ...(door === undefined ? {} : { door }),
  });
}

describe("the door seal", () => {
  it("opens only under the body it was sealed for, and holds no address in the clear", () => {
    const s = doorSealer(KEY);
    const body = "a".repeat(64);
    const token = s.seal(DEE, body);
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Buffer.from(token, "base64url").toString("latin1")).not.toContain("dee");
    expect(s.open(token, body)).toBe(DEE);
    expect(s.open(token, "b".repeat(64))).toBeNull();
    expect(doorSealer(new Uint8Array(32).fill(1)).open(token, body)).toBeNull();
    const flipped = Buffer.from(token, "base64url");
    flipped[20] = (flipped[20] ?? 0) ^ 1;
    expect(s.open(flipped.toString("base64url"), body)).toBeNull();
    expect(s.open("not a token", body)).toBeNull();
    // Two seals of one address differ: the token says nothing about who was invited.
    expect(s.seal(DEE, body)).not.toBe(token);
  });
});

describe("an invite carries its address to the notary, sealed", () => {
  it("puts a sealed door in the signer link and hands the lower-cased address to the notary with the record", async () => {
    const t = await setup();
    const res = await draftInvite(t, "Dee@Example.com");
    expect(res.status).toBe(200);
    expect(res.body.toLowerCase()).not.toContain(DEE);
    const link = linkOf(res.body);
    expect(typeof link.door).toBe("string");
    expect(JSON.parse(link.body).person.email_hmac).toBe(emailHmac(KEY, DEE));
    const out = await decide(t, link, link.door);
    expect(out.status).toBe(200);
    expect(out.body).not.toContain(DEE);
    expect(t.sent).toHaveLength(1);
    expect(t.sent[0]).toMatchObject({ op: "submit", door: DEE });
  });

  it("refuses an address past 254 characters where it is typed, and names the email field", async () => {
    const t = await setup();
    // 64 characters before the @ and 189 or 190 after it, each label within its own limit.
    const domain = (last: number) => `${"d".repeat(63)}.${"e".repeat(63)}.${"f".repeat(last)}`;
    const longest = `${"a".repeat(64)}@${domain(61)}`;
    const over = `${"a".repeat(64)}@${domain(62)}`;
    expect([longest.length, over.length]).toEqual([254, 255]);
    expect((await draftInvite(t, longest)).status).toBe(200);
    const viewer = (email: string) =>
      t.h.post(
        ALICE,
        "/authority/people.set/draft",
        { class: "access", email, display: "Dee", note: "Read access." },
        AUTHORITY_DRAFT_FORM,
      );
    expect((await viewer(longest)).status).toBe(200);
    for (const bad of [over, "a".repeat(400), "dee@", ""]) {
      for (const res of [await draftInvite(t, bad), await viewer(bad)]) {
        expect(res.status, bad).toBe(422);
        expect(res.body, bad).toContain("Check the email address");
        expect(res.body, bad).toContain("254 characters");
        expect(res.body, bad).not.toContain("not a decision the console can draft");
      }
    }
    expect(t.sent).toEqual([]);
  });

  it("holds each invite form to the same length without cutting a pasted address", async () => {
    const t = await setup();
    const page = (await t.h.get(ALICE, "/settings?tab=people")).body;
    const fields = [...page.matchAll(/<input type="email"[^>]* name="email"[^>]*>/g)].map((m) => m[0]);
    expect(fields).toHaveLength(2);
    for (const field of fields) {
      expect(field).toContain('pattern=".{1,254}"');
      expect(field).toContain('title="At most 254 characters."');
      // maxlength would shorten a paste, and a shortened address can be somebody else's.
      expect(field).not.toContain("maxlength");
    }
  });

  it("records an invite whose reply carries no door, and sends the notary none", async () => {
    const t = await setup();
    const link = linkOf((await draftInvite(t, DEE)).body);
    expect((await decide(t, link, undefined)).status).toBe(200);
    expect(Object.keys(t.sent[0] ?? {}).sort()).toEqual(["op", "record"]);
  });

  it("refuses a door sealed for another body, or one that does not hash to the body's email_hmac, and sends nothing", async () => {
    const t = await setup();
    const first = linkOf((await draftInvite(t, DEE)).body);
    t.L.wait(MIN);
    const second = linkOf((await draftInvite(t, "eve@example.com")).body);
    const crossed = await decide(t, first, second.door);
    expect(crossed.status).toBe(400);
    const forged = doorSealer(KEY).seal("mallory@example.com", sha(first.body));
    expect((await decide(t, first, forged)).status).toBe(400);
    expect(t.sent).toEqual([]);
  });

  it("refuses a door on a kind that names no person", async () => {
    const t = await setup();
    const link = linkOf((await draftInvite(t, DEE)).body);
    const res = await t.h.post(ALICE, "/authority/quorum.set/decide", {
      intent: link.intent,
      record: canon({ v: 2, body_c14n: link.body, sig: assertion(t.a, link.body) }),
      door: link.door ?? "",
    });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(t.sent).toEqual([]);
  });

  it("drafts a reader by the keyed hash of the typed address, with a sealed door", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/authority/people.set/draft",
      { class: "access", email: " Rae@Example.com ", display: "Rae", note: "Reads the console." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    const body = JSON.parse(link.body) as Record<string, unknown>;
    expect(body).toMatchObject({ email_hmac: emailHmac(KEY, "rae@example.com"), display: "Rae", role: "viewer" });
    expect(doorSealer(KEY).open(link.door ?? "", sha(link.body))).toBe("rae@example.com");
  });
});

function sha(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}
