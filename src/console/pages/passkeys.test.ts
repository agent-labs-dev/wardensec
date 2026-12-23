import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { fakeRegistrar } from "../../signer/__fixtures__/browser.js";
import { rosterSource, rosterState } from "../__fixtures__/roster.js";
import { ALICE, BOB, consoleHarness, enrolFields, flash, SIGN_HOST } from "../__fixtures__/signing.js";
import { registerFormFor } from "../review.js";
import { signInPasskeyOffer } from "../sign-in-passkey.js";
import { PASSKEY_WORDS } from "../words/passkeys.js";
import { KEY_CLASS_WORDS } from "./passkeys.js";

// The Passkeys page's class column. Any passkey qualifies, so the page has to say which kind each one is: the class is
// read from the registration ceremony's own flags, never from a label, and a key that arrived without a ceremony says
// so rather than guessing.

const REGISTERED = "/passkeys?enrolled=";

async function registerFirst(backup: { backupEligible?: boolean; backedUp?: boolean }, label: string) {
  const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
  const device = fakeRegistrar(-7, SIGN_HOST, backup);
  const { fields, challenge } = await enrolFields(device, { actor: ALICE, first: true, label });
  const res = await h.post(ALICE, "/passkeys/register", fields, registerFormFor(challenge));
  if (res.status !== 303 || !(res.headers.location ?? "").startsWith(REGISTERED)) {
    throw new Error(`not recorded (HTTP ${res.status}): ${flash(res as never)}`);
  }
  return (await h.get(ALICE, "/passkeys")).body;
}

function rowOf(page: string, label: string): string {
  const row = page.split("<tr").find((r) => r.includes(label));
  if (row === undefined) throw new Error(`no row for ${label}`);
  return row;
}

describe("Passkeys page: the key class column", () => {
  it("has a column for the kind of passkey", async () => {
    const page = await registerFirst({}, "Laptop");
    expect(page).toContain("<th>Kind of passkey</th>");
    expect(page).toContain("<h2>Add a spare passkey</h2>");
  });

  it("shows a synced passkey in the words of 2.4, with the one sentence that explains it", async () => {
    const row = rowOf(await registerFirst({ backupEligible: true }, "Vault"), "Vault");
    expect(row).toContain("Synced passkey (password manager or keychain)");
    expect(row).toContain(
      "To sign as this approver, someone needs the password-manager or keychain account, or a device signed in to it, and its unlock.",
    );
    expect(row).not.toContain("backed up since");
  });

  it("records BS as information, never as a refusal: a backed-up synced passkey says since when", async () => {
    const row = rowOf(await registerFirst({ backupEligible: true, backedUp: true }, "Vault"), "Vault");
    expect(row).toContain("Synced passkey (password manager or keychain)");
    expect(row).toMatch(/backed up since \d{1,2} [A-Z][a-z]{2} 20\d\d/);
  });

  it("shows a key that reports no backup as a passkey on one device, as the key reports", async () => {
    const row = rowOf(await registerFirst({}, "Laptop"), "Laptop");
    expect(row).toContain("Passkey on one device (as the key reports)");
    expect(row).toContain("Someone needs that device and its unlock. Warden cannot prove the key stays on one device.");
    // Version 1 asks for no attestation, so it never claims a verified hardware model.
    expect(row).not.toContain("Hardware key, verified");
  });

  it("refuses a ceremony whose flags say backed up but not backup-eligible, and records nothing", async () => {
    const h = await consoleHarness(undefined, { edge: true, credentials: { [ALICE]: [] } });
    const device = fakeRegistrar(-7, SIGN_HOST, { backedUp: true });
    const { fields, challenge } = await enrolFields(device, { actor: ALICE, first: true, label: "Odd" });
    const res = await h.post(ALICE, "/passkeys/register", fields, registerFormFor(challenge));
    expect(res.status).toBe(422);
    expect((await h.get(ALICE, "/passkeys")).body).toContain("You hold no passkey yet");
  });

  // Principle 7: "Last used" is measured from the authority ledger. A key the ledger shows signing carries that
  // record's time; "never" is said only of a key the whole ledger window was read for; anything less is "not measured".
  async function lastUsedCell(read: unknown): Promise<string> {
    const h = await consoleHarness(undefined, { edge: true });
    (h.deps as { authority?: unknown }).authority = read === undefined ? undefined : { lastUsed: read };
    const page = (await h.get(ALICE, "/passkeys")).body;
    expect(page).toContain("<th>Last used</th>");
    const cells = rowOf(page.split('id="passkey-rows"')[1] ?? "", "Test key").split("</td>");
    return cells[3]?.replace(/^.*<td>/, "") ?? "";
  }

  it("shows the time of the newest ledger record the key signed", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const id = h.alice.credential.id;
    (h.deps as { authority?: unknown }).authority = {
      lastUsed: async () => ({ at: new Map([[id, "2026-10-05T08:30:15Z"]]), complete: true }),
    };
    const page = (await h.get(ALICE, "/passkeys")).body;
    expect(rowOf(page.split('id="passkey-rows"')[1] ?? "", "Test key")).toContain("<td>5 Oct 2026, 08:30 UTC</td>");
  });
  it("shows registration instead of never for a genesis key without a later signature", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const id = h.alice.credential.id;
    (h.deps as { authority?: unknown }).authority = {
      lastUsed: async () => ({
        at: new Map(),
        firstRegistration: new Map([[id, "2026-10-05T08:30:15Z"]]),
        complete: true,
      }),
    };
    const html = (await h.get(ALICE, "/passkeys")).body;
    const row = rowOf(html.split('id="passkey-rows"')[1] ?? "", "Test key");
    expect(row).toContain("<td>Registered 5 Oct 2026, 08:30 UTC</td>");
    expect(row).not.toContain("<td>never</td>");
  });

  it("says never for a key a complete read found unused", async () => {
    expect(await lastUsedCell(async () => ({ at: new Map(), complete: true }))).toBe("never");
  });
  it("says not measured when the read was partial, failed, or does not exist", async () => {
    expect(await lastUsedCell(async () => ({ at: new Map(), complete: false }))).toBe("not measured");
    expect(await lastUsedCell(async () => Promise.reject(new Error("unreadable")))).toBe("not measured");
    expect(await lastUsedCell(undefined)).toBe("not measured");
  });

  it("says a key added before registrations were recorded has no recorded class, rather than guessing one", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const page = (await h.get(ALICE, "/passkeys")).body;
    const rows = page.split('id="passkey-rows"')[1] ?? "";
    expect(rows).toContain(KEY_CLASS_WORDS.unknown.label);
    expect(rows).not.toContain(KEY_CLASS_WORDS.synced.label);
    expect(rows).not.toContain(KEY_CLASS_WORDS.device_bound.label);
  });
});

// The git credential floor is retired. The page and every refusal it can show say where a passkey came from in the
// console's own words and never send anyone to a file or a pull request.
describe("Passkeys page: no git floor", () => {
  const FILE_WORDS = /operators\.yaml|pull request|by git|in git/;

  it("names no file in the page, its class words or its source column", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    const page = (await h.get(ALICE, "/passkeys")).body;
    expect(page).toContain("added before registrations were recorded");
    expect(page).not.toMatch(FILE_WORDS);
    for (const w of Object.values(KEY_CLASS_WORDS)) expect(w.sentence).not.toMatch(FILE_WORDS);
  });

  it("refuses a registration the older ledger cannot count in words that point at the Approvers page", async () => {
    const h = await consoleHarness(undefined, { edge: true, people: rosterSource([ALICE, BOB, "cam@example.com"]) });
    const device = fakeRegistrar(-7, SIGN_HOST);
    const { fields, challenge } = await enrolFields(device, { actor: "cam@example.com", first: true, label: "Cam" });
    const res = await h.post("cam@example.com", "/passkeys/register", fields, registerFormFor(challenge));
    expect(res.status).toBe(403);
    expect(flash(res as never)).toContain("Approvers add passkeys on the Approvers page");
    expect(res.body).not.toMatch(FILE_WORDS);
  });

  it("offers console sign-in passkey enrollment only when PasskeySignIn is on and applied with the return callback, and states off only when signed off", async () => {
    const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
    const recordSha = "a".repeat(64);
    const stateFor = (mode: "on" | "off", by: string | null = null): FoldState => {
      const base = rosterState([ALICE, BOB]);
      const genesisParam = {
        stack: "edge",
        name: "PasskeySignIn",
        value_sha256: sha(by === null ? mode : "off"),
        shown: by === null ? mode : "off",
        by: null,
      };
      const param = { stack: "edge", name: "PasskeySignIn", value_sha256: sha(mode), shown: mode, by };
      return {
        ...base,
        degraded: null,
        genesis: { params: [genesisParam] },
        install_records: { params: [param] },
      } as unknown as FoldState;
    };

    let currentState = stateFor("on");
    const h = await consoleHarness(undefined, {
      edge: true,
      people: { fold: async () => currentState, emailHmac: rosterSource([ALICE]).emailHmac },
    });
    const host = h.deps.config.config.console.hostname ?? "";
    const withReturn = [`https://${host}/oauth2/idpresponse`, `https://${host}/sign-in/passkey/return`];

    h.deps.signInCallbacks = async () => null;
    expect(await signInPasskeyOffer(h)).toBe("none");
    const nullCallbacksPage = (await h.get(ALICE, "/passkeys")).body;
    expect(nullCallbacksPage).not.toContain('href="/sign-in/passkey"');
    expect(nullCallbacksPage).not.toContain(PASSKEY_WORDS.sign_in_off);

    h.deps.signInCallbacks = async () => [`https://${host}/oauth2/idpresponse`];
    expect(await signInPasskeyOffer(h)).toBe("none");
    const missingCallbackPage = (await h.get(ALICE, "/passkeys")).body;
    expect(missingCallbackPage).not.toContain('href="/sign-in/passkey"');
    expect(missingCallbackPage).not.toContain(PASSKEY_WORDS.sign_in_off);

    currentState = stateFor("on", recordSha);
    h.deps.signInCallbacks = async () => withReturn;
    h.deps.gateJournal = async () => [{ record_sha256: recordSha, outcome: "pending" }];
    expect(await signInPasskeyOffer(h)).toBe("none");
    const notAppliedPage = (await h.get(ALICE, "/passkeys")).body;
    expect(notAppliedPage).not.toContain('href="/sign-in/passkey"');
    expect(notAppliedPage).not.toContain(PASSKEY_WORDS.sign_in_off);

    h.deps.gateJournal = async () => [{ record_sha256: recordSha, outcome: "applied" }];
    expect(await signInPasskeyOffer(h)).toBe("on");
    const onPage = (await h.get(ALICE, "/passkeys")).body;
    expect(onPage).toContain('href="/sign-in/passkey"');
    expect(onPage).toContain("Add a sign-in passkey");
    expect(onPage).toContain("separate signing passkey");
    expect(onPage).not.toContain(PASSKEY_WORDS.sign_in_off);

    currentState = stateFor("off");
    expect(await signInPasskeyOffer(h)).toBe("off");
    const offPage = (await h.get(ALICE, "/passkeys")).body;
    expect(offPage).not.toContain('href="/sign-in/passkey"');
    expect(offPage).not.toContain("Add a sign-in passkey");
    expect(offPage).toContain(PASSKEY_WORDS.sign_in_off);
  });
});
