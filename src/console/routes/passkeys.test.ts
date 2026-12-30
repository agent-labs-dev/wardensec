import { randomBytes } from "node:crypto";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { createObsLogger } from "../../log.js";
import { setUntrustedKey, untrustedDigest } from "../../obs/untrusted.js";
import { canonical } from "../../policy/canonical.js";
import { NO_ENROLMENT_ANCHOR, readEnrolments, resolveOperators, spkiFingerprint } from "../../policy/enrolments.js";
import { credentialsOfDevices, fakeRegistrar, openPage, testAuthenticator } from "../../signer/__fixtures__/browser.js";
import {
  ALICE,
  BOB,
  consoleHarness,
  enrolFields,
  flash,
  type Harness,
  HIGH,
  HOST,
  type handoffFrom,
  INSTANCE,
  NOKEY,
  revokeFields,
  SIGN_HOST,
  signedFields,
  signerHtml,
  subFor,
  tail,
} from "../__fixtures__/signing.js";
import { REGISTER_FORM, REVOKE_FORM, registerFormFor, targetPaths } from "../review.js";

const RUN_FORM = targetPaths({ kind: "run" }).draftForm;

// Registering a passkey on the console. The owner's complaint was exact: registering wrote no
// server-side state at all, so the page was empty again after a refresh and stayed that way until a pull request had
// been merged and the pod rolled. These tests hold the fix to the property that makes it safe — every record the
// console appends is one the scanner can verify by itself, and no console action adds a key to anybody's name without
// either that person's own signed sign-in or a passkey they already hold.

const REGISTERED = "/passkeys?enrolled=";

function recorded(res: { status: number; headers: Record<string, string>; body: string }): string {
  const location = res.headers.location ?? "";
  if (res.status !== 303 || !location.startsWith(REGISTERED)) {
    throw new Error(`not recorded (HTTP ${res.status}): ${flash(res as never)}`);
  }
  return location.slice(REGISTERED.length);
}

// The credential set the next run will verify signatures against: the operators file as the ledger leaves it.
async function asTheRunReadsIt(h: Harness) {
  const set = await readEnrolments(h.state, {
    instanceId: INSTANCE,
    anchor: NO_ENROLMENT_ANCHOR,
    operators: h.deps.operators,
    rpId: SIGN_HOST,
    now: h.clock.now,
    edge: h.store.enrolmentContext().edge,
    edgeKeys: h.store.enrolmentContext().edgeKeys,
  });
  return {
    set,
    operators: resolveOperators(h.deps.operators, set),
    revokedIds: set.revoked.map((r) => r.credential_id),
  };
}

describe("POST /passkeys/register", () => {
  it("records a first passkey against the operator's own signed sign-in, and the page has it after a refresh", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const before = await h.get(ALICE, "/passkeys");
    expect(before.body).toContain("You hold no passkey yet");

    const { fields, body, challenge } = await enrolFields(device, { actor: ALICE, first: true, label: "MacBook" });
    const id = recorded(await h.post(ALICE, "/passkeys/register", fields, registerFormFor(challenge)));
    expect(id).toMatch(/^E-[0-9A-HJKMNP-TV-Z]{26}$/);

    // The refresh the owner made shows the passkey.
    const after = await h.get(ALICE, `/passkeys?enrolled=${id}`);
    expect(after.status).toBe(200);
    expect(after.body).toContain("Passkey registered.");
    expect(after.body).toContain("MacBook");
    expect(after.body).toContain(spkiFingerprint(device.spki.toString("base64")).slice(0, 4));
    expect(after.body).toContain("first, on this console");
    expect((await h.get(ALICE, "/passkeys")).body).toContain("MacBook");
    // The hooks the page's own script needs: the row it marks as this device, and the id it reads the new
    // credential from. Registration renders a row the moment the tab leaves for the signer, and that row either
    // resolves into this one or turns into a named error here; neither is a dead end.
    expect(after.body).toContain(`<span id="just-enrolled" hidden data-credential="${body.credential?.id}">`);
    expect(after.body).toContain('id="passkey-rows"');
    expect(after.body).toContain('id="register-start"');
    expect(after.body).toContain('<span class="this-device">');

    // And the scanner reaches the same answer from the bucket alone, with no console in the trust path: the record
    // carries the load balancer's token and the PEM it verifies under, and the run re-checks both.
    const run = await asTheRunReadsIt(h);
    expect(run.set.broken).toBeNull();
    expect(run.set.refused).toEqual([]);
    expect(run.set.enrolled.map((e) => [e.actor, e.first, e.credential.id])).toEqual([
      [ALICE, true, body.credential?.id],
    ]);
    expect(run.operators.operators.find((o) => o.email === ALICE)?.credentials).toEqual([body.credential]);
  });

  it("refuses a further passkey that no passkey the operator already holds authorized", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const device = fakeRegistrar(-7, SIGN_HOST);
    // No `existing` assertion, and the operator already holds a key: neither door is open.
    const lone = await enrolFields(device, { actor: ALICE, first: false });
    const refused = await h.post(ALICE, "/passkeys/register", lone.fields, registerFormFor(lone.challenge));
    expect(refused.status).toBe(400);
    expect(flash(refused)).toContain("A further passkey has to be authorized by one you already hold");

    // Claiming to be a first enrolment does not help: the ledger recomputes first-ness from what the person holds.
    const claimed = await enrolFields(device, { actor: ALICE, first: true });
    const second = await h.post(ALICE, "/passkeys/register", claimed.fields, registerFormFor(claimed.challenge));
    expect(flash(second)).toContain("You already hold a passkey");
    expect((await asTheRunReadsIt(h)).set.enrolled).toEqual([]);

    // With Alice's existing passkey signing the record, it lands.
    const proper = await enrolFields(device, { actor: ALICE, existing: h.alice });
    const id = recorded(await h.post(ALICE, "/passkeys/register", proper.fields, registerFormFor(proper.challenge)));
    const run = await asTheRunReadsIt(h);
    expect(run.set.enrolled.map((e) => e.id)).toEqual([id]);
    expect(run.operators.operators.find((o) => o.email === ALICE)?.credentials).toHaveLength(2);
  });

  it("refuses an enrolment for someone else, and one signed by another operator's passkey", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const device = fakeRegistrar(-7, SIGN_HOST);
    // Alice cannot enrol a key in Bob's name: the console takes the actor from the sign-in, not from the body.
    const forBob = await enrolFields(device, { actor: BOB, existing: h.alice });
    const wrongActor = await h.post(ALICE, "/passkeys/register", forBob.fields, registerFormFor(forBob.challenge));
    expect(wrongActor.status).toBe(403);
    expect(flash(wrongActor)).toContain(`That record was drafted for ${BOB}`);

    // And Bob cannot authorise a key of Alice's with his own passkey: the assertion has to be by a key SHE holds.
    const byBob = await enrolFields(device, { actor: ALICE, existing: h.bob });
    const wrongSigner = await h.post(ALICE, "/passkeys/register", byBob.fields, registerFormFor(byBob.challenge));
    expect(wrongSigner.status).toBe(422);
    expect(flash(wrongSigner)).toContain("The signature did not verify");
    expect((await asTheRunReadsIt(h)).set.enrolled).toEqual([]);
  });

  it("refuses a person the roster does not know, so no console action creates a signer", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const { fields, challenge } = await enrolFields(device, { actor: "stranger@example.com", first: true });
    const res = await h.post("stranger@example.com", "/passkeys/register", fields, registerFormFor(challenge));
    // The stranger never reaches the route: a person the roster does not know has no role at all.
    expect(res.status).toBe(403);
    expect(res.body).toContain("Ask an approver to invite you");
  });

  it("refuses a second record that reuses one registration ceremony", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const challenge = Buffer.from("a challenge the console issued once".padEnd(32, "-")).toString("base64url");
    const one = await enrolFields(device, { actor: ALICE, first: true, challenge });
    recorded(await h.post(ALICE, "/passkeys/register", one.fields, registerFormFor(one.challenge)));
    // A different body, the same ceremony: the ledger is the only place two stateless replicas can agree that a
    // challenge has been spent, so this is where single use is enforced.
    const again = await enrolFields(device, { actor: ALICE, existing: h.alice, challenge });
    const res = await h.post(ALICE, "/passkeys/register", again.fields, registerFormFor(again.challenge));
    expect(res.status).toBe(409);
    expect(flash(res)).toContain("That registration was already used once");
  });

  it("refuses a record whose key is not the key the device made", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const other = fakeRegistrar(-7, SIGN_HOST);
    const { fields, body, challenge } = await enrolFields(device, { actor: ALICE, existing: h.alice });
    // Swap in another device's public key, exactly as a console that had been tampered with would: the attestation
    // still verifies for the signer, and the substitution is caught by comparing it with the key inside the ceremony.
    const swapped = JSON.parse(fields.body ?? "{}") as { credential: { public_key: string } };
    swapped.credential.public_key = other.spki.toString("base64");
    const res = await h.post(
      ALICE,
      "/passkeys/register",
      { ...fields, body: canonical(swapped) },
      registerFormFor(challenge),
    );
    expect(res.status).toBe(422);
    expect(flash(res)).toContain("The device's registration did not verify");
    expect(body.credential?.public_key).not.toBe(other.spki.toString("base64"));
    expect((await asTheRunReadsIt(h)).set.enrolled).toEqual([]);
  });

  it("binds the registration intent to the server-issued attestation challenge", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const { fields } = await enrolFields(device, { actor: ALICE, first: true, label: "Forged" });
    // An intent for the bare static form id or a different challenge must be refused before any write.
    const bare = await h.post(ALICE, "/passkeys/register", fields, REGISTER_FORM);
    expect(bare.status).toBe(400);
    const otherChallenge = randomBytes(32).toString("base64url");
    const mismatched = await h.post(ALICE, "/passkeys/register", fields, registerFormFor(otherChallenge));
    expect(mismatched.status).toBe(400);
    expect((await asTheRunReadsIt(h)).set.enrolled).toEqual([]);
  });
});

describe("a passkey recorded here signs decisions", () => {
  // The loop the owner's complaint left open: a key registered on the console could not sign anything until a pull
  // request had been merged. It signs now, through the same review-and-sign path every decision takes, because the
  // resolved credential set the console checks a signature against is the file's plus this ledger's.
  // The decision ledger is frozen, so a recorded passkey signs no D- record any more; the
  // signer's run request below is what it still signs. This replaces the "accepted on a decision" test: its subject
  // was deleted.
  // that draft address has no route now, so it answers 404.
  it("is recorded, and the decision-ledger draft it once signed meets no route", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const { fields, challenge } = await enrolFields(device, { actor: ALICE, first: true, label: "Phone" });
    recorded(await h.post(ALICE, "/passkeys/register", fields, registerFormFor(challenge)));
    const draft = await h.post(ALICE, `/f/${tail(HIGH)}/draft`, { note: "x" }, `draft:f:${tail(HIGH)}`);
    expect(draft.status).toBe(404);
  });
});

describe("a passkey the console enrolled", () => {
  // "Run a scan now" is signed on the signer like a decision, so it must take the same passkeys a decision takes. It
  // checked the file's keys alone and refused every console-enrolled passkey as unknown_credential.
  it("signs a run request", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const { fields, challenge } = await enrolFields(device, { actor: ALICE, first: true, label: "Phone" });
    recorded(await h.post(ALICE, "/passkeys/register", fields, registerFormFor(challenge)));
    const draft = await h.post(ALICE, "/runs/request", { note: "checking the new bucket policy" }, RUN_FORM);
    // handoffFrom narrows to decisions; a run request is the same hand-off with a run body.
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/sign#([A-Za-z0-9_-]+)"/.exec(draft.body);
    if (draft.status !== 200 || m?.[1] === undefined) throw new Error(`no signer link (HTTP ${draft.status})`);
    const handoff = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as ReturnType<typeof handoffFrom>;
    expect(handoff.credentials).toEqual([device.credential.id]);
    const res = await h.post(ALICE, handoff.return, signedFields(handoff.intent, handoff.body, device));
    expect(res.status).toBe(303);
    expect(res.headers.location).toMatch(/^\/runs\?requested=/);
  });
});

// Who acted, on the three lines a console action writes for the audit: the identity's key, as its hash under the
// install's key, so the console can resolve it from evidence and no line names a person in clear.
describe("the lines a recorded action writes", () => {
  const KEY = Buffer.alloc(32, 11);
  afterEach(() => {
    setUntrustedKey(randomBytes(32));
  });

  // a decision is not recorded (the decision ledger is frozen); the passkey and the run request remain.
  it("name the identity that acted, by the hash of its key, on a passkey and a run request", async () => {
    setUntrustedKey(KEY);
    const lines: string[] = [];
    const log = createObsLogger({
      level: "info",
      destination: new Writable({
        write(chunk, _enc, cb) {
          lines.push(String(chunk));
          cb();
        },
      }),
    });
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] }, log });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const { fields, challenge } = await enrolFields(device, { actor: ALICE, first: true, label: "Phone" });
    recorded(await h.post(ALICE, "/passkeys/register", fields, registerFormFor(challenge)));
    const run = await h.post(ALICE, "/runs/request", { note: "checking the new bucket policy" }, RUN_FORM);
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/sign#([A-Za-z0-9_-]+)"/.exec(run.body);
    if (m?.[1] === undefined) throw new Error(`no signer link (HTTP ${run.status})`);
    const runHandoff = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as ReturnType<typeof handoffFrom>;
    const asked = await h.post(ALICE, runHandoff.return, signedFields(runHandoff.intent, runHandoff.body, device));
    expect(asked.headers.location).toMatch(/^\/runs\?requested=/);

    const alice = untrustedDigest(KEY, `cognito:${subFor(ALICE)}`);
    const records = lines.map((l) => JSON.parse(l) as { msg: string; sub?: { h: string } });
    for (const msg of ["console.passkey.recorded", "console.run_request.recorded"]) {
      const line = records.find((r) => r.msg === msg);
      expect(line?.sub?.h, msg).toBe(alice);
    }
    expect(alice).not.toBe(untrustedDigest(KEY, `cognito:${subFor(BOB)}`));
    expect(lines.join("")).not.toContain(subFor(ALICE));
  });
});

describe("POST /passkeys/revoke", () => {
  it("removes one of your own passkeys, signed by another of yours, and keeps it removed", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const second = fakeRegistrar(-7, SIGN_HOST);
    const added = await enrolFields(second, { actor: ALICE, existing: h.alice });
    recorded(await h.post(ALICE, "/passkeys/register", added.fields, registerFormFor(added.challenge)));

    const gone = revokeFields(h.alice.credential, second);
    const res = await h.post(ALICE, "/passkeys/revoke", gone.fields, REVOKE_FORM);
    expect(res.status).toBe(303);
    expect(res.headers.location).toMatch(/^\/passkeys\?removed=E-/);

    const page = await h.get(ALICE, "/passkeys");
    expect(page.body).toContain("Removed");
    // the git floor is retired, so the page names no file beside a removed key.
    expect(page.body).not.toContain("operators.yaml");
    const run = await asTheRunReadsIt(h);
    // The ledger subtracted the key the operators file still lists: git says who may sign, the ledger may take a
    // key out and never put one in.
    expect(run.operators.operators.find((o) => o.email === ALICE)?.credentials.map((c) => c.id)).toEqual([
      added.body.credential?.id,
    ]);

    // Permanent: the same key cannot be enrolled again, whatever the file says.
    const back = await enrolFields(
      {
        ...second,
        credential: h.alice.credential,
        spki: Buffer.from(h.alice.credential.public_key, "base64"),
      } as never,
      { actor: ALICE, existing: second },
    );
    expect(back.body.credential?.id).not.toBe(h.alice.credential.id);
  });

  it("refuses to remove a passkey that is not yours, or to let a passkey sign its own removal", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const second = fakeRegistrar(-7, SIGN_HOST);
    const added = await enrolFields(second, { actor: ALICE, existing: h.alice });
    recorded(await h.post(ALICE, "/passkeys/register", added.fields, registerFormFor(added.challenge)));
    // One admin revoking every other admin's passkeys is the lock-out this refuses: there is no console path to
    // another person's key at all, so the number of operators who can sign cannot fall.
    const bobs = revokeFields(h.bob.credential, second, { actor: ALICE });
    const notYours = await h.post(ALICE, "/passkeys/revoke", bobs.fields, REVOKE_FORM);
    expect(notYours.status).toBe(403);
    expect(flash(notYours)).toContain("not one of yours to remove");

    const itself = revokeFields(h.alice.credential, h.alice);
    const ownSignature = await h.post(ALICE, "/passkeys/revoke", itself.fields, REVOKE_FORM);
    expect(flash(ownSignature)).toContain("A passkey cannot sign its own removal");
    const run = await asTheRunReadsIt(h);
    expect(run.set.revoked).toEqual([]);
    expect(run.operators.operators.find((o) => o.email === BOB)?.credentials).toHaveLength(1);
  });
});

describe("the console's own links, read by the signer", () => {
  // The two links this page renders are the whole product surface for a passkey, and each is read by a page the
  // console cannot serve. A link the signer refuses is a dead end with a fingerprint on it, so both are driven here
  // exactly as a browser drives them: console page, signer page, console route.
  it("hands the signer a removal it can complete, and takes the reply", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const second = fakeRegistrar(-7, SIGN_HOST);
    const added = await enrolFields(second, { actor: ALICE, existing: h.alice });
    recorded(await h.post(ALICE, "/passkeys/register", added.fields, registerFormFor(added.challenge)));
    const page = await h.get(ALICE, "/passkeys");
    const links = [...page.body.matchAll(/\/register#([A-Za-z0-9_-]+)"/g)].map((m) => m[1] ?? "");
    const hash = links.find((l) => Buffer.from(l, "base64url").toString("utf8").includes("revoke_credential")) ?? "";
    const tab = openPage(signerHtml("register"), {
      hash,
      hostname: SIGN_HOST,
      now: h.clock.now.getTime(),
      get: credentialsOfDevices([h.alice, second]),
    });
    expect(tab.lede.textContent).toBe(`Removing a passkey for ${ALICE}`);
    tab.button("Remove this passkey")?.click();
    await tab.until("the reply", () => tab.document.submissions.length === 1);
    const post = tab.document.submissions[0];
    expect(post?.action).toBe(`https://${HOST}/passkeys/revoke`);
    const res = await h.post(ALICE, "/passkeys/revoke", post?.fields ?? {});
    expect(res.status).toBe(303);
    expect((await asTheRunReadsIt(h)).revokedIds).toEqual([h.alice.credential.id]);
  });

  it("hands the signer a registration it can complete, and takes the reply", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const page = await h.get(ALICE, "/passkeys");
    const hash = /\/register#([A-Za-z0-9_-]+)"/.exec(page.body)?.[1] ?? "";
    const device = fakeRegistrar(-7, SIGN_HOST);
    const tab = openPage(signerHtml("register"), {
      hash,
      hostname: SIGN_HOST,
      now: h.clock.now.getTime(),
      create: (o) => device.create(o),
      get: credentialsOfDevices([device]),
    });
    tab.button("Create passkey")?.click();
    await tab.until("the new passkey", () => tab.button("Confirm and record") !== undefined);
    tab.button("Confirm and record")?.click();
    await tab.until("the reply", () => tab.document.submissions.length === 1);
    const post = tab.document.submissions[0];
    expect(post?.action).toBe(`https://${HOST}/passkeys/register`);
    const res = await h.post(ALICE, "/passkeys/register", post?.fields ?? {});
    expect(res.status).toBe(303);
    const run = await asTheRunReadsIt(h);
    expect(run.operators.operators.find((o) => o.email === ALICE)?.credentials.map((c) => c.id)).toEqual([
      device.credential.id,
    ]);
  });
});

describe("GET /passkeys", () => {
  it("shows a used key's time, never for an unused key of a complete read, and not measured when the read failed", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const id = h.alice.credential.id;
    const cell = async (lastUsed: unknown) => {
      (h.deps as { authority?: unknown }).authority = { lastUsed };
      const body = (await h.get(ALICE, "/passkeys")).body;
      return body.includes("<td>5 Oct 2026, 08:30 UTC</td>")
        ? "time"
        : (/<td>(never|not measured)<\/td>/.exec(body)?.[1] ?? "none");
    };
    expect(await cell(async () => ({ at: new Map([[id, "2026-10-05T08:30:15Z"]]), complete: true }))).toBe("time");
    expect(
      await cell(async () => ({
        at: new Map([["other"]].map(([k]) => [k, "2026-10-05T08:30:15Z"] as const)),
        complete: true,
      })),
    ).toBe("never");
    expect(await cell(async () => ({ at: new Map(), complete: false }))).toBe("not measured");
    expect(await cell(async () => Promise.reject(new Error("down")))).toBe("not measured");
  });

  it("shows each passkey with where it came from and the way to register another, and a measured last use", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const res = await h.get(ALICE, "/passkeys");
    expect(res.status).toBe(200);
    // The passkey page is marked inside Settings.
    expect(res.body).toContain('<a href="/passkeys" aria-current="page">Passkeys</a>');
    expect(res.body).toContain("<td>Test key<br>");
    expect(res.body).toContain(spkiFingerprint(h.alice.credential.public_key).slice(0, 4));
    expect(res.body).toContain("added before registrations were recorded · ES256 (P-256)");
    // Nothing of anyone else's is on this page.
    expect(res.body).not.toContain(h.bob.credential.id);
    // Last use is measured from the authority ledger; this console has no ledger read, so it says so rather than
    // "never" beside a key that may sign (principle 7).
    expect(res.body).not.toContain("<td>never</td>");
    expect(res.body).toContain("<th>Last used</th>");
    expect(res.body).toContain("<td>not measured</td>");

    // The link hands the signer a ceremony to run, and no key material at all. Every row carries one of its own for
    // removal, so the registration link is the one whose kind says so.
    const links = [...res.body.matchAll(/\/register#([A-Za-z0-9_-]+)"/g)].map((m) => m[1] ?? "");
    const hash = links.find((l) => Buffer.from(l, "base64url").toString("utf8").includes("enroll_credential")) ?? "";
    const handoff = JSON.parse(Buffer.from(hash, "base64url").toString("utf8")) as Record<string, unknown>;
    expect(handoff).toMatchObject({
      v: 1,
      kind: "enroll_credential",
      actor: ALICE,
      instance_id: INSTANCE,
      first: false,
    });
    expect(handoff.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(handoff.exclude).toEqual([h.alice.credential.id]);
    expect(JSON.stringify(handoff)).not.toContain(h.alice.credential.public_key);

    // And the signer's page reads it, which is what the console cannot do for it.
    const tab = openPage(signerHtml("register"), {
      hash,
      hostname: SIGN_HOST,
      now: h.clock.now.getTime(),
      get: credentialsOfDevices([h.alice]),
    });
    expect(tab.lede.textContent).toBe(`Registering a passkey for ${ALICE}`);
  });

  it("offers a first registration to an operator with no passkey, and says what stands behind it", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const res = await h.get(NOKEY, "/passkeys");
    expect(res.body).toContain("You hold no passkey yet, so you cannot sign a decision.");
    expect(res.body).toContain("This is your first passkey");
    expect(res.body).toContain("reported in the next digest");
    const first = /\/register#([A-Za-z0-9_-]+)"/.exec(res.body)?.[1] ?? "";
    expect(JSON.parse(Buffer.from(first, "base64url").toString("utf8"))).toMatchObject({ first: true, exclude: [] });
  });

  it("names the last time each passkey signed a decision", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const device = testAuthenticator(ALICE, SIGN_HOST);
    expect(device.credential.id).not.toBe(h.alice.credential.id);
    const res = await h.get(ALICE, "/passkeys");
    // A date cell in the console's one format ("11 Sep 2026"), not an ISO day.
    expect(res.body).toMatch(/<td>\d{1,2} [A-Z][a-z]{2} 20\d\d(, \d\d:\d\d UTC)?<\/td>/);
  });
});
