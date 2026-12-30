import { describe, expect, it, vi } from "vitest";
import { defendConfig, defendOn } from "../../authority/kernel/defend-on.js";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import { signedDeployAssumers } from "../../authority/kernel/kinds/defend.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { bodyChallenge } from "../../authority/kernel/webauthn.js";
import { defendDeploy } from "../../gate/derived/defend.js";
import { BUILT_IN_ROOT_SHA256 } from "../../release/root-pin.js";
import { bytesOf, credentialsOfDevices, openPage, testAuthenticator } from "../../signer/__fixtures__/browser.js";
import { checkDraft, fillDraftForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { signerPage } from "../../signer/page.js";
import { ACCOUNT, DAY, HOUR, Ledger, newKey, RP_ID } from "../../testing/authority-ledger.js";
import {
  estate,
  foldNow,
  K1,
  offAfterSettings,
  PROTECTED,
  SIGNED_LATER,
  SIGNED_LIMITS,
} from "../../testing/defend-authority.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { pauseStands } from "../../verifier/authority.js";
import { readPlanRequest } from "../../verifier/parse.js";
import { actBody } from "../../verifier/testing/judge.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { IntentSigner } from "../intent.js";
import { defendSection } from "../pages/settings/defend.js";
import { SignOutcomes } from "./decide.js";
import { actRequestText, DEFEND_FORM_FIELD, DEFEND_FORM_KINDS, defendForm, isDefendForm } from "./defend-forms.js";
import { AUTHORITY_DRAFT_FORM, draftAuthority, signLink } from "./draft.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// (4.8; 5.2 section 3): each Settings › Defend control drafts one record the kernel reads, from what the person chose
// and what the ledger holds. The tests put each drafted body on a real ledger and fold it.

const form = (entries: [string, string][]) => new URLSearchParams([[DEFEND_FORM_FIELD, "1"], ...entries]);
const fieldsOf = (o: { ok: boolean; fields?: string }) => JSON.parse(o.fields ?? "null") as Record<string, Json>;

/** The Witness's checkpoint naming each record mailed so far: a solo install's record matures only once named. */
function noticer(L: Ledger) {
  const notices: Json[] = [];
  return (p: { readonly hash: string; readonly lm: number }) => {
    notices.push({ record_hash: p.hash, sent_at: new Date(p.lm + 60_000).toISOString().replace(/\.\d{3}Z$/, "Z") });
    L.signCheckpoint({ account_id: ACCOUNT, notices: [...notices] });
  };
}

/** A founded install with Defend never chosen, with a Defend licence unless `licensed` is false. */
function offLedger(licensed = true) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, licensed ? { license: defendTestLicense(ACCOUNT, L.t - DAY) } : {});
  return { L, a };
}

describe("which forms are Defend's", () => {
  // This test's subject changed: Standing orders' Start an overnight freeze and End are Defend forms now. It changed again:
  // the rehearsal report's review is the eighth.
  it("are the eight kinds, carrying the Defend form field", () => {
    expect([...DEFEND_FORM_KINDS]).toEqual([
      "defend.enable",
      "defend.disable",
      "defend.pause",
      "defend.resume",
      "defend.settings",
      "defend.order",
      "defend.order_end",
      "defend.order_review",
    ]);
    expect(isDefendForm("defend.enable", form([]))).toBe(true);
    expect(isDefendForm("defend.enable", new URLSearchParams())).toBe(false);
    expect(isDefendForm("defend.order", new URLSearchParams())).toBe(false);
    expect(isDefendForm("license.install", form([]))).toBe(false);
    expect(isDefendForm("policy.change", form([]))).toBe(false);
  });
});

describe("Turn on", () => {
  it("drafts a defend.enable over the hub account, held per account, naming the root this build holds", () => {
    const { L } = offLedger();
    const s = foldNow(L);
    const out = defendForm(
      "defend.enable",
      form([
        ["defend_class", "exposure"],
        ["defend_class", "identity"],
      ]),
      s,
      "x",
    );
    expect(out).toMatchObject({ ok: true, kind: "defend.enable", cls: "defend" });
    expect(fieldsOf(out as never)).toEqual({
      classes: ["identity", "exposure"],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: BUILT_IN_ROOT_SHA256,
      settings: {},
    });
  });

  it("turns Defend on once the kernel applies the drafted body after its wait", () => {
    const { L, a } = offLedger();
    const out = defendForm("defend.enable", form([["defend_class", "contain"]]), foldNow(L), "x");
    if (!out.ok) throw new Error(out.refusal);
    L.put("defend.enable", K1, JSON.parse(out.fields) as Record<string, Json>, { key: a });
    L.wait(73 * HOUR);
    const s = fold(L.input(), L.now());
    expect(defendOn(s)).toBe(true);
    expect(defendConfig(s)?.classes).toEqual(["contain"]);
  });

  // review: the deploy-assumer snapshot reaches a real install only by a signature. Turn on carries the one the keeper
  // reviewed, and the gate then plans the member-defend stack to spare those roles.
  it("carries the deploy-assumer snapshot the approver signs into the configuration and the gate's protected list", () => {
    const { L, a } = offLedger();
    const lines = [
      `arn:aws:iam::${ACCOUNT}:role/release-operator AROAEXAMPLEDEPLOYR02`,
      `arn:aws:iam::${ACCOUNT}:role/ops AROAEXAMPLEDEPLOYR01`,
    ].join("\n");
    const out = defendForm(
      "defend.enable",
      form([
        ["defend_class", "contain"],
        ["deploy_assumers", lines],
      ]),
      foldNow(L),
      "x",
    );
    if (!out.ok) throw new Error(out.refusal);
    L.put("defend.enable", K1, JSON.parse(out.fields) as Record<string, Json>, { key: a });
    L.wait(73 * HOUR);
    const s = fold(L.input(), L.now());
    const cfg = defendConfig(s);
    if (cfg === null) throw new Error("Defend is off");
    const signed = [
      { arn: `arn:aws:iam::${ACCOUNT}:role/ops`, unique_id: "AROAEXAMPLEDEPLOYR01" },
      { arn: `arn:aws:iam::${ACCOUNT}:role/release-operator`, unique_id: "AROAEXAMPLEDEPLOYR02" },
    ];
    expect(signedDeployAssumers(cfg)).toEqual(signed);
    const plan = defendDeploy({
      defend: s.defend as never,
      hub_account_id: ACCOUNT,
      home_region: "eu-central-1",
      own_cluster_arn: null,
      keepers: [],
      channels: [],
      channel_addresses: new Map(),
      principal_arns: new Map(signed.map(({ unique_id, arn }) => [unique_id, arn])),
    });
    if (plan === null || "refusal" in plan) throw new Error("no Defend plan");
    const member = plan.stacks.find((x) => x.kind === "member-defend");
    for (const r of signed) expect((member?.params.ProtectedPrincipals ?? "").split(",")).toContain(r.arn);
  });

  it("re-snapshots the deploy assumers by a signed defend.settings, and refuses a user or a bad line", () => {
    const { L, a } = estate(true);
    const line = `arn:aws:iam::${ACCOUNT}:role/ops AROAEXAMPLEDEPLOYR01`;
    const out = defendForm("defend.settings", form([["deploy_assumers", line]]), foldNow(L), "x");
    if (!out.ok) throw new Error(out.refusal);
    expect(fieldsOf(out)).toEqual({
      deploy_assumers: [{ arn: `arn:aws:iam::${ACCOUNT}:role/ops`, unique_id: "AROAEXAMPLEDEPLOYR01" }],
    });
    noticer(L)(L.put("defend.settings", K1, JSON.parse(out.fields) as Record<string, Json>, { key: a }));
    L.wait(DAY + HOUR);
    const after = foldNow(L);
    const cfg = defendConfig(after);
    expect(cfg === null ? null : signedDeployAssumers(cfg)).toEqual([
      { arn: `arn:aws:iam::${ACCOUNT}:role/ops`, unique_id: "AROAEXAMPLEDEPLOYR01" },
    ]);
    const f = (v: string) => defendForm("defend.settings", form([["deploy_assumers", v]]), after, "x");
    expect(f(line)).toEqual({ ok: false, refusal: "no_change" });
    expect(f(`arn:aws:iam::${ACCOUNT}:user/alice AIDAEXAMPLEDEPLOYU01`)).toEqual({
      ok: false,
      refusal: "bad_identity",
    });
    expect(f(`arn:aws:iam::${ACCOUNT}:role/ops`)).toEqual({ ok: false, refusal: "bad_identity" });
  });

  // the console form path. Without a Defend licence Turn on is refused in plain words, and a body drafted anyway (by
  // hand, outside the console) is refused by the kernel: Defend stays off.
  it("is refused without a Defend licence, and the kernel refuses the record too", () => {
    const { L, a } = offLedger(false);
    const s = foldNow(L);
    expect(defendForm("defend.enable", form([["defend_class", "contain"]]), s, "x")).toEqual({
      ok: false,
      refusal: "no_licence",
    });
    const licensed = defendForm("defend.enable", form([["defend_class", "contain"]]), foldNow(offLedger().L), "x");
    if (!licensed.ok) throw new Error(licensed.refusal);
    const rec = L.put("defend.enable", K1, JSON.parse(licensed.fields) as Record<string, Json>, { key: a });
    L.wait(73 * HOUR);
    const after = fold(L.input(), L.now());
    expect(defendOn(after)).toBe(false);
    expect(after.refused.find((r) => r.body_sha256 === rec.body_sha256)?.reason).toBe("unlicensed");
  });

  it("is refused with no kind chosen, an unknown kind, or while Defend is on", () => {
    const { L } = offLedger();
    const s = foldNow(L);
    expect(defendForm("defend.enable", form([]), s, "x")).toEqual({ ok: false, refusal: "no_class" });
    expect(defendForm("defend.enable", form([["defend_class", "everything"]]), s, "x")).toEqual({
      ok: false,
      refusal: "no_class",
    });
    const on = foldNow(estate(true).L);
    expect(defendForm("defend.enable", form([["defend_class", "identity"]]), on, "x")).toEqual({
      ok: false,
      refusal: "is_on",
    });
  });
});

describe("Turn on again after Turn off", () => {
  const enable = (entries: [string, string][] = []) => form([["defend_class", "contain"], ...entries]);
  const turnOn = (f: URLSearchParams, state: FoldState, standing: Parameters<typeof defendForm>[8]) =>
    defendForm("defend.enable", f, state, "x", undefined, null, false, undefined, standing);

  it("carries every identity, limit and role signed after the first signature, and the kernel applies them", () => {
    const e = offAfterSettings();
    const before = defendConfig(e.standing);
    if (before === null) throw new Error("Defend was not on");
    expect(before.protected).toEqual([...PROTECTED, ...SIGNED_LATER.protected_add]);
    const off = foldNow(e.L);
    expect(defendOn(off)).toBe(false);
    const out = turnOn(enable(), off, before);
    if (!out.ok) throw new Error(out.refusal);
    expect(fieldsOf(out)).toMatchObject({
      classes: ["contain"],
      settings: { ...SIGNED_LATER, protected_add: before.protected },
    });
    e.put("defend.enable", JSON.parse(out.fields) as Record<string, Json>);
    const again = defendConfig(foldNow(e.L));
    expect(again).toMatchObject({
      classes: ["contain"],
      protected: before.protected,
      breakglass: before.breakglass,
      settings: before.settings,
      hold: before.hold,
      signed_scope: before.signed_scope,
    });
  });

  it("stops protecting only the identities ticked, and refuses one that was not protected", () => {
    const e = offAfterSettings();
    const draft = (id: string) => turnOn(enable([["protect_remove", id]]), foldNow(e.L), defendConfig(e.standing));
    expect(fieldsOf(draft(PROTECTED[0] as string)).settings).toMatchObject({
      protected_add: SIGNED_LATER.protected_add,
      breakglass: SIGNED_LATER.breakglass,
    });
    expect(draft("AROAEXAMPLENOTPROT01")).toEqual({ ok: false, refusal: "bad_identity" });
  });

  it.each([undefined, "unread"] as const)("drafts nothing when the settings before Turn off are %s", (standing) => {
    const off = foldNow(offAfterSettings().L);
    expect(turnOn(enable(), off, standing)).toEqual({
      ok: false,
      refusal: "prior_unread",
    });
  });

  it("refuses a carried list the stack cannot hold, and names every identity that would be lost", () => {
    const e = offAfterSettings();
    const before = defendConfig(e.standing);
    if (before === null) throw new Error("Defend was not on");
    const many = Array.from({ length: 65 }, (_, n) => `AROAEXAMPLEMANY${String(n).padStart(5, "0")}`);
    const draft = (extra: [string, string][]) =>
      turnOn(enable(extra), foldNow(e.L), {
        ...before,
        protected: many,
      });
    // The break-glass role and the deploy role take two of the 64 places.
    expect(draft([])).toEqual({ ok: false, refusal: "protected_full", names: many.slice(62) });
    expect(draft(many.slice(0, 3).map((id) => ["protect_remove", id]))).toMatchObject({ ok: true });
    // An activation signs its preparation's list, so this longer one does not hold it back.
    const stage = (retained: "prepare" | "activate") =>
      defendForm("defend.enable", enable(), foldNow(e.L), "x", undefined, null, retained, undefined, {
        ...before,
        protected: many,
      });
    expect(stage("prepare")).toMatchObject({ ok: false, refusal: "protected_full" });
    expect(stage("activate")).toMatchObject({ ok: true });
  });
});

describe("Turn off, Pause now and Resume", () => {
  it("drafts each only where it means something, in the kernel's class", () => {
    const on = foldNow(estate(true).L);
    expect(defendForm("defend.disable", form([]), on, "x")).toEqual({
      ok: true,
      kind: "defend.disable",
      cls: "defend",
      fields: "{}",
    });
    expect(defendForm("defend.pause", form([]), on, "Looking into it.")).toEqual({
      ok: true,
      kind: "defend.pause",
      cls: "standdown",
      fields: '{"reason":"Looking into it."}',
    });
    expect(defendForm("defend.resume", form([]), on, "x")).toMatchObject({ ok: true, cls: "defend", fields: "{}" });
    const off = foldNow(offLedger().L);
    expect(defendForm("defend.disable", form([]), off, "x")).toEqual({ ok: false, refusal: "is_off" });
    expect(defendForm("defend.pause", form([]), off, "x")).toEqual({ ok: false, refusal: "is_off" });
  });

  it("pauses and resumes through the kernel with the drafted bodies", () => {
    const { L, a } = estate(true);
    const noticed = noticer(L);
    const pause = defendForm("defend.pause", form([]), foldNow(L), "Hold.");
    if (!pause.ok) throw new Error(pause.refusal);
    noticed(L.put("defend.pause", K1, JSON.parse(pause.fields) as Record<string, Json>, { key: a, link: "anchor" }));
    L.wait(10 * 60_000);
    expect(pauseStands(foldNow(L), L.now())).toBe(true);
    const resume = defendForm("defend.resume", form([]), foldNow(L), "Back.");
    if (!resume.ok) throw new Error(resume.refusal);
    noticed(L.put("defend.resume", K1, JSON.parse(resume.fields) as Record<string, Json>, { key: a }));
    L.wait(2 * HOUR);
    expect(pauseStands(foldNow(L), L.now())).toBe(false);
  });

  it("draft through the console's one draft path for an approver", () => {
    const { L } = estate(true);
    const s = foldNow(L);
    const out = defendForm("defend.disable", form([]), s, "x");
    if (!out.ok) throw new Error(out.refusal);
    const d = draftAuthority(
      s,
      { kind: out.kind, cls: out.cls, fields: out.fields, note: "Off.", actor: K1 },
      new Date(L.t),
    );
    expect(d.ok).toBe(true);
  });
});

describe("Limits", () => {
  it("shows and signs all the values the limits form drafts, including long identity lists", async () => {
    // 24 protected identities, 24 deploy roles and 3 break-glass roles: a long list the stack still holds.
    const identityIds = (prefix: string) =>
      Array.from({ length: 24 }, (_, index) => `AROA${prefix}${"A".repeat(60)}${String(index)}`);
    const protectedIds = identityIds("NEW");
    const priorIds = identityIds("OLD");
    const { L, a } = estate(true, { protected_add: priorIds });
    const state = foldNow(L);
    const roles = Array.from({ length: 24 }, (_, index) => ({
      arn: `arn:aws:iam::${ACCOUNT}:role/deployment-role-${index}`,
      unique_id: `AROADEPLOYROLE${String(index).padStart(10, "0")}`,
    }));
    const breakGlass = ["privileged-access", "emergency-access", "contingency-access"].map((team, index) => ({
      arn: `arn:aws:iam::${ACCOUNT}:role/${Array.from({ length: 8 }, () => "operations".repeat(6)).join("/")}/${team.repeat(3)}`,
      unique_id: `AROA${"B".repeat(116)}${index}`,
    }));
    const identities = (list: typeof roles) => list.map(({ arn, unique_id }) => `${arn} ${unique_id}`).join("\n");
    const out = defendForm(
      "defend.settings",
      form([
        ["deploy_assumers", identities(roles)],
        ["protect_add", protectedIds.join("\n")],
        ...priorIds.map((id): [string, string] => ["protect_remove", id]),
        ["breakglass", identities(breakGlass)],
        ["cap_live_acts", "9"],
      ]),
      state,
      "Update deployment roles.",
    );
    if (!out.ok) throw new Error(out.refusal);
    const result = draftAuthority(state, { ...out, actor: K1, note: "Update deployment roles." }, new Date(L.t));
    if (!result.ok) throw new Error(result.refusal);
    const { draft } = result;
    const placed = L.put(draft.kind, K1, {}, { header: JSON.parse(draft.text), key: a });
    expect(placed.body_c14n).toBe(draft.text);
    noticer(L)(placed);
    L.wait(DAY + HOUR);
    const effective = defendConfig(foldNow(L));
    expect(effective === null ? null : signedDeployAssumers(effective)).toEqual(roles);

    const hostname = "sign.wardensec.example.com";
    const device = testAuthenticator("", hostname);
    const intent = new IntentSigner(Buffer.alloc(32, 3)).issue("alice", "decide:config", L.t);
    // The ledger fixture and browser fixture produce different keys. Keep the draft body and facts and
    // provide the browser's passkey in the unsigned credential hints so it can exercise the challenge.
    const url = new URL(
      signLink(
        hostname,
        {
          ...draft,
          credentials: [{ id: device.credential.id, key_class: "device_bound" }],
        },
        intent,
      ),
    );
    const tab = openPage(
      signerPage({
        page: "warrant",
        nonce: "bm9uY2U=",
        consoleOrigin: "https://wardensec.example.com",
        instanceId: "wardensec",
        signingHostname: hostname,
      }),
      {
        hash: url.hash.slice(1),
        hostname,
        now: Date.parse(JSON.parse(draft.text).created),
        get: credentialsOfDevices([device]),
      },
    );
    await tab.until(
      "the warrant or a refusal",
      () => tab.sections().length > 0 || tab.lede.className.includes("error"),
    );
    expect(tab.lede.className, tab.lede.textContent).not.toContain("error");
    const rows = new Map(tab.sections()[0]?.rows);
    for (const [label, value] of [
      ["Roles that may use the deploy role", roles],
      ["Protect", protectedIds],
      ["Stop protecting", priorIds],
      ["Break-glass identities", breakGlass],
      ["Limits", { ...SIGNED_LIMITS, live_acts: 9 }],
    ] as const) {
      expect(rows.has(label), label).toBe(true);
      expect(JSON.parse(rows.get(label) ?? ""), label).toEqual(value);
    }
    const button = tab.button("Sign with your passkey");
    expect(button).toBeDefined();
    button?.click();
    await tab.until("the signed settings record", () => tab.document.submissions.length === 1);
    const options = tab.gets[0] as { publicKey: { challenge: unknown } };
    expect(bytesOf(options.publicKey.challenge).toString("base64url")).toBe(bodyChallenge(draft.text));
    expect(JSON.parse(tab.document.submissions[0]?.fields.record ?? "").body_c14n).toBe(draft.text);
  });

  it("signs an explicit block-set choice and rejects ambiguous input", async () => {
    const { L, a } = estate(true);
    const s = foldNow(L);
    const draft = (...choices: string[]) =>
      defendForm("defend.settings", form(choices.map((value) => ["block_sets", value])), s, "x");
    const enabled = draft("on");
    expect(enabled.ok && JSON.parse(enabled.fields)).toEqual({ block_sets: true });
    expect(draft("on", "off")).toEqual({ ok: false, refusal: "bad_settings" });
    expect(draft("enabled")).toEqual({ ok: false, refusal: "bad_settings" });

    const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: async () => foldNow(L),
      invoke: () => Promise.reject(new Error("unexpected notary call")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const html = defendSection(s, L.t, {
      access: { kind: "keeper", intent: h.intent(ALICE, AUTHORITY_DRAFT_FORM) },
      holds: [],
    });
    const values = fillDraftForm(html, "defend.settings", { block_sets: "on", note: "Provision WAF block sets." });
    const body = await checkDraft({ L, a, h }, "defend.settings", values);
    expect(body.block_sets).toBe(true);
    if (!L.head) throw new Error("missing signed settings");
    noticer(L)(L.head);
    L.wait(DAY + HOUR);
    expect(defendConfig(foldNow(L))?.settings.block_sets).toBe(true);
  });

  it("keeps every signed cap and changes only the one the person moved", () => {
    const s = foldNow(estate(true).L);
    const out = defendForm(
      "defend.settings",
      form([
        ["cap_live_acts", "9"],
        ["cap_manual_acts_per_hour", "8"],
      ]),
      s,
      "x",
    );
    expect(out).toMatchObject({ ok: true, kind: "defend.settings", cls: "defend" });
    // manual_acts_per_hour is already 8: only live_acts moved, over the limits signed before.
    expect(fieldsOf(out as never)).toEqual({ limits: { ...SIGNED_LIMITS, live_acts: 9 } });
  });

  it("protects and stops protecting identities, and sets break-glass identities", () => {
    const s = foldNow(estate(true).L);
    const out = defendForm(
      "defend.settings",
      form([
        ["protect_add", "AROAEXAMPLENEWPROT01\n\nAROAEXAMPLENEWPROT01"],
        ["protect_remove", PROTECTED[0] as string],
        ["breakglass", "arn:aws:iam::111122223333:role/break-glass AROAEXAMPLEBREAKGL01"],
      ]),
      s,
      "x",
    );
    expect(fieldsOf(out as never)).toEqual({
      protected_add: ["AROAEXAMPLENEWPROT01"],
      protected_remove: [PROTECTED[0]],
      breakglass: [{ arn: "arn:aws:iam::111122223333:role/break-glass", unique_id: "AROAEXAMPLEBREAKGL01" }],
    });
  });

  it("applies through the kernel: the caps and the protected list change, nothing else", () => {
    const { L, a } = estate(true);
    const out = defendForm("defend.settings", form([["cap_live_acts", "9"]]), foldNow(L), "x");
    if (!out.ok) throw new Error(out.refusal);
    noticer(L)(L.put("defend.settings", K1, JSON.parse(out.fields) as Record<string, Json>, { key: a }));
    L.wait(DAY + HOUR);
    const cfg = defendConfig(foldNow(L));
    expect(cfg?.settings.limits).toEqual({ ...SIGNED_LIMITS, live_acts: 9 });
    expect(cfg?.protected).toEqual([...PROTECTED]);
  });

  it("refuses to draft more than 64 protected identities, naming the ones without room", () => {
    const s = foldNow(estate(true).L);
    const ids = Array.from({ length: 64 }, (_, n) => `AROAEXAMPLEMANY${String(n).padStart(5, "0")}`);
    const draft = (add: string[]) => defendForm("defend.settings", form([["protect_add", add.join("\n")]]), s, "x");
    // One identity is protected already.
    expect(draft(ids)).toEqual({ ok: false, refusal: "protected_full", names: ids.slice(63) });
    expect(draft(ids.slice(0, 63))).toMatchObject({ ok: true });
  });

  it("refuses to draft a protected list over 4,096 bytes, though it names fewer than 64 identities", () => {
    const s = foldNow(estate(true).L);
    const roles = Array.from({ length: 32 }, (_, n) => ({
      arn: `arn:aws:iam::${ACCOUNT}:role/${"operations/".repeat(9)}deployer-${String(n).padStart(2, "0")}`,
      unique_id: `AROAEXAMPLEDEPLOY${String(n).padStart(3, "0")}`,
    }));
    const draft = (count: number) =>
      defendForm(
        "defend.settings",
        form([
          [
            "deploy_assumers",
            roles
              .slice(0, count)
              .map((r) => `${r.arn} ${r.unique_id}`)
              .join("\n"),
          ],
        ]),
        s,
        "x",
      );
    const refused = draft(32);
    expect(refused).toMatchObject({ ok: false, refusal: "protected_full" });
    const names = refused.ok ? [] : (refused.names ?? []);
    expect(names.length).toBeGreaterThan(0);
    // The deploy roles come first, so the last of them and the identity protected before are the ones without room.
    expect([...roles.map((r) => r.unique_id), ...PROTECTED]).toEqual(expect.arrayContaining([...names]));
    expect(draft(20)).toMatchObject({ ok: true });
  });

  it("still shortens a protected list that is already too long", () => {
    const ids = Array.from({ length: 70 }, (_, n) => `AROAEXAMPLEMANY${String(n).padStart(5, "0")}`);
    const s = foldNow(estate(true, { protected_add: ids }).L);
    const draft = (entries: [string, string][]) => defendForm("defend.settings", form(entries), s, "x");
    expect(draft([["protect_remove", ids[0] as string]])).toMatchObject({ ok: true });
    expect(draft([["cap_live_acts", "9"]])).toMatchObject({ ok: true });
    expect(draft([["protect_add", "AROAEXAMPLENEWPROT01"]])).toMatchObject({ ok: false, refusal: "protected_full" });
  });

  it("refuses a cap outside its bounds, an unreadable identity, a form that changes nothing, and Defend off", () => {
    const s = foldNow(estate(true).L);
    const f = (e: [string, string][]) => defendForm("defend.settings", form(e), s, "x");
    expect(f([["cap_live_acts", "26"]])).toEqual({ ok: false, refusal: "bad_cap" });
    expect(f([["cap_live_acts", "0"]])).toEqual({ ok: false, refusal: "bad_cap" });
    expect(f([["cap_live_acts", "1e3"]])).toEqual({ ok: false, refusal: "bad_cap" });
    expect(f([["protect_add", "not-an-id"]])).toEqual({ ok: false, refusal: "bad_identity" });
    expect(f([["protect_remove", "AROAEXAMPLENOTPROT01"]])).toEqual({ ok: false, refusal: "bad_identity" });
    expect(f([["breakglass", "arn:aws:iam::111122223333:role/x"]])).toEqual({ ok: false, refusal: "bad_identity" });
    expect(f([["cap_live_acts", String(SIGNED_LIMITS.live_acts)]])).toEqual({ ok: false, refusal: "no_change" });
    expect(f([])).toEqual({ ok: false, refusal: "no_change" });
    expect(defendForm("defend.settings", form([["cap_live_acts", "9"]]), foldNow(offLedger().L), "x")).toEqual({
      ok: false,
      refusal: "is_off",
    });
  });
});

describe("Undo and Renew requests", () => {
  // The recorded act vector's items, as an act body carries them (with the verifier's own fields beside these three).
  const ITEMS = (actBody().plan as { items: Record<string, Json>[] }).items;
  const ITEM = ITEMS.map((i) => ({ action: i.action, target: i.target, time_box_s: i.time_box_s }));
  const input = {
    instance_id: "wd-test-0001",
    created_ms: Date.UTC(2027, 3, 4),
    actor_sub: "a".repeat(64),
    act_hash: "b".repeat(64),
    items: ITEMS as Json[],
    statement: "Done with it.",
  };

  it("is a plan request the verifier reads, naming the act, its items and the approver's words", () => {
    for (const intent of ["revert", "renew"] as const) {
      const text = actRequestText({ ...input, intent });
      expect(text, intent).not.toBeNull();
      const req = JSON.parse(text ?? "null") as Record<string, Json>;
      expect(() => readPlanRequest(req)).not.toThrow();
      expect(req).toMatchObject({
        intent,
        act_ref: input.act_hash,
        items: ITEM,
        evidence: { kind: "keeper_statement", statement: "Done with it." },
      });
    }
  });

  it("is refused without words, with too many, or for something that is no act", () => {
    expect(actRequestText({ ...input, intent: "revert", statement: "" })).toBeNull();
    expect(actRequestText({ ...input, intent: "revert", statement: "x".repeat(201) })).toBeNull();
    expect(actRequestText({ ...input, intent: "revert", act_hash: "zz" })).toBeNull();
    expect(actRequestText({ ...input, intent: "revert", items: [] })).toBeNull();
  });
});
