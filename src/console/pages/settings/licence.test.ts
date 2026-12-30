import { describe, expect, it, vi } from "vitest";
import { canon } from "../../../authority/kernel/canon.js";
import type { Now } from "../../../authority/kernel/clock.js";
import { fold } from "../../../authority/kernel/fold.js";
import type { LicenseStatus } from "../../../authority/kernel/licstate.js";
import { licenseViewOf } from "../../../license/source.js";
import { LICENCE_DRAFT_KIND } from "../../../signer/__fixtures__/draft-form-cases.js";
import { checkDraft, fillDraftForm } from "../../../signer/__fixtures__/draft-roundtrip.js";
import hybrid from "../../../testing/__fixtures__/hybrid-licence.json" with { type: "json" };
import { DAY, MIN, RP_ID } from "../../../testing/authority-ledger.js";
import { testLicense } from "../../../testing/license-keys.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../../authority/draft.js";
import { K1, Ledger, newKey, run } from "../__fixtures__/authority.js";
import { LICENCE_DRAFT_ACTION, licenceSection } from "./licence.js";

vi.mock("../../../authority/kernel/data/license-keys.json", async () => {
  const { default: fixture } = await import("../../../testing/__fixtures__/hybrid-licence.json", {
    with: { type: "json" },
  });
  return (await import("../../../testing/license-keys.js")).testLicenseKeyModule([fixture.key]);
});

// Settings › Licence. Plan, features and expiry; Add licence by paste or file, which drafts a `license.install`;
// /license redirects here.

const NOW_MS = Date.parse("2026-09-12T10:00:00Z");
const now: Now = { early: NOW_MS, late: NOW_MS };
const valid: LicenseStatus = {
  state: "valid",
  position: 0,
  license: {
    license_id: "00000000-0000-4000-8000-000000000001",
    kid: "wd1-6540bc2b7d5f5437",
    plan: "community",
    hub_account_id: null,
    issued_at: "2026-09-01T00:00:00Z",
    not_before: "2026-09-01T00:00:00Z",
    expires_at: "2027-10-02T00:00:00Z",
  },
  features: ["watch"],
};
const WDL = `WDL1.${"A".repeat(40)}.${"B".repeat(86)}`;

describe("Settings › License", () => {
  it("shows the plan, what it turns on and when it ends, with the checks behind Details", () => {
    const html = licenceSection({ status: valid, now }, { kind: "read" });
    expect(html).toContain("Licensed until 2 Oct 2027");
    expect(html).toContain("<dt>Plan</dt><dd>Watch</dd>");
    // the features in plain words, never their ids.
    expect(html).toContain("<dt>Turns on</dt><dd>Watching and alerts</dd>");
    expect(html).toContain("<dt>Ends</dt><dd>2 Oct 2027</dd>");
    expect(html.indexOf("At most 16 KiB")).toBeGreaterThan(html.indexOf("<summary>Details</summary>"));
  });

  it("says watching only and no license when there is none, and that it could not read one rather than guessing", () => {
    const none = licenceSection({ status: { state: "unlicensed" }, now }, { kind: "read" });
    expect(none).toContain("Unlicensed: watching only");
    expect(none).toContain("No license is installed.");
    const unread = licenceSection(null, { kind: "read" });
    expect(unread).toContain("could not read the license");
    expect(unread).not.toContain("Unlicensed");
  });

  it("offers an approver Add license by paste or file, as a license.install draft, and a viewer no form", () => {
    const keeper = licenceSection({ status: valid, now }, { kind: "keeper", intent: "tok" });
    expect(keeper).toContain(`action="${LICENCE_DRAFT_ACTION}"`);
    expect(keeper).toContain('name="license"');
    expect(keeper).toContain('type="file"');
    expect(keeper).toContain('data-fill="license"');
    expect(keeper).toContain('name="class" value="restraint"');
    expect(keeper).toContain('name="intent" value="tok"');
    const viewer = licenceSection({ status: valid, now }, { kind: "read" });
    expect(viewer).not.toContain("<form");
  });

  it("signs and folds a verified license posted from the Settings form", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: async () => run(L),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const license = testLicense({ hub: L.account, issued: L.t - DAY, expires: L.t + 10 * DAY, features: ["watch"] });
    const page = await everySection(h, ALICE);
    const values = fillDraftForm(page.body, LICENCE_DRAFT_KIND, { license, note: "Install this license." });
    expect((await checkDraft({ L, a, h }, LICENCE_DRAFT_KIND, values)).license).toBe(license);
    expect(run(L).license.state).toMatch(/valid|expiring/);
  });

  it("shows the issued hybrid licence and renews it through Settings, Signer and the adopted ledger", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, { license: hybrid.initial });
    L.wait(MIN);
    const release = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
    const read = () => {
      const input = L.input({ trust: { models: [], release }, sts_account_id: L.account });
      const now = L.now();
      return { input, now, state: fold(input, now) };
    };
    const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
    h.clock.now = new Date(L.t);
    h.deps.license = async () => licenseViewOf(read());
    h.deps.authority = {
      fold: async () => read().state,
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const before = await everySection(h, ALICE);
    expect(before.body).toContain("Licensed until 1 Jul 2027");
    expect(before.body).toContain('accept=".wdl,.wdl2,.txt,text/plain"');
    const values = fillDraftForm(before.body, LICENCE_DRAFT_KIND, {
      license: hybrid.renewal,
      note: "Renew the license.",
    });
    expect((await checkDraft({ L, a, h }, LICENCE_DRAFT_KIND, values)).license).toBe(hybrid.renewal);
    expect(read().state.license).toMatchObject({
      state: "valid",
      position: 1,
      features: ["watch", "defend"],
      license: { kid: hybrid.key.kid, expires_at: "2027-08-01T00:00:00Z" },
    });
    const after = await everySection(h, ALICE);
    expect(after.body).toContain("Licensed until 1 Aug 2027");
    expect(after.body).toContain("Ed25519 signature verifies and WDL2 also verifies ML-DSA: passed");
    expect(after.body).not.toContain(hybrid.renewal);

    const [prefix, payload, signature] = hybrid.renewal.split(".");
    const bad = L.put("license.install", K1, { license: [prefix, payload, signature].join(".") }, { key: a });
    expect(read().state.refused).toContainEqual(
      expect.objectContaining({
        body_sha256: bad.body_sha256,
        reason: "license_refused",
      }),
    );
    expect(read().state.licenses).toHaveLength(2);
    expect(run(L).license).toMatchObject({ state: "valid", position: 1 });
  });

  it("drafts the pasted text as a license.install, line breaks and all, and refuses text that is no license", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const wrapped = `${WDL.slice(0, 50)}\n${WDL.slice(50)}\n`;
    const res = await h.post(
      ALICE,
      LICENCE_DRAFT_ACTION,
      { class: "restraint", license: wrapped, note: "Our license." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    const m = /warrant#([A-Za-z0-9_-]+)"/.exec(res.body);
    const body = JSON.parse(JSON.parse(Buffer.from(m?.[1] ?? "", "base64url").toString("utf8")).body);
    expect(body).toMatchObject({ kind: "license.install", license: WDL });
    expect(canon(body.license)).toBe(JSON.stringify(WDL));
    const bad = await h.post(
      ALICE,
      LICENCE_DRAFT_ACTION,
      { class: "restraint", license: "not a license", note: "Our license." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(bad.status).toBe(422);
  });

  it("sits in Settings, and /license redirects there", async () => {
    const h = await consoleHarness();
    h.deps.license = async () => ({ status: valid, now });
    const page = await h.get(VIEWER, "/settings");
    expect(page.body).toContain('id="s-licence"');
    expect(page.body.indexOf('id="s-licence"')).toBeGreaterThan(page.body.indexOf('id="licence"'));
    const moved = await h.get(VIEWER, "/license");
    expect(moved.status).toBe(301);
    expect(moved.headers.location).toBe("/settings#licence");
  });
});
