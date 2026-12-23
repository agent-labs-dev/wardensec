import { describe, expect, it } from "vitest";
import { readBody } from "../../authority/kernel/body.js";
import { type LockRowId, lockSeconds } from "../../authority/kernel/classes.js";
import { fold } from "../../authority/kernel/fold.js";
import { exceptionHashes } from "../../authority/kernel/kinds/exceptions.js";
import { valueSha256 } from "../../authority/kernel/policykeys.js";
import { recoveryCommitment } from "../../authority/kernel/regenesis.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { sha256Hex } from "../../model/primitives.js";
import { DAY, hex, iso, keeperId, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { twoKeepers } from "../pages/__fixtures__/authority.js";
import { authorityFormId, DRAFT_REFUSALS, draftAuthority, signLink } from "./draft.js";
import { draftPolicyChange } from "./effect-draft.js";

// (step 1): the console drafts from its fold. An exact-link class takes the head as `prev`, a floating class as
// `anchor`; the body is the kind's own fields and nothing else the person did not choose; the warrant's facts come from
// the same fold; the intent is bound to the body's hash.

const K1 = keeperId(1);
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });

function folded() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const state = fold(L.input(), L.now());
  return { L, a, state, now: new Date(L.t) };
}

const invite = (L: Ledger) => JSON.stringify({ person: person(keeperId(2)), expires: iso(L.t + 6 * DAY) });

describe("drafting an authority record", () => {
  it("links an exact-link class to the head as prev, stamps the header, and binds the form to the body's hash", () => {
    const { L, a, state, now } = folded();
    const out = draftAuthority(
      state,
      { kind: "keeper.invite", cls: "root", fields: invite(L), note: "Invite a second approver.", actor: K1 },
      now,
    );
    if (!out.ok) throw new Error(out.refusal);
    const d = out.draft;
    const body = readBody(d.text);
    if (!body.ok) throw new Error(body.reason);
    expect(body.header.link).toEqual({ prev: { seq: state.head?.seq, hash: state.head?.hash } });
    expect(body.header).toMatchObject({ kind: "keeper.invite", actor: K1, instance_id: "a2b3c4d5", generation: 1 });
    expect(Date.parse(body.header.sign_by) - Date.parse(body.header.created)).toBe(15 * 60_000);
    expect(d.floating).toBe(false);
    expect(d.bodySha256).toBe(sha256Hex(d.text));
    expect(authorityFormId(d.bodySha256)).toBe(`authority:${d.bodySha256}`);
    expect(d.credentials).toEqual([{ id: a.credential_id, key_class: expect.any(String) }]);
    expect(d.facts).toMatchObject({ class: "root", quorum: 1, keepers: 1, solo: true, license_blocks: false });
    expect(d.facts.install_sha256).toBe(state.install?.genesis_hash);
  });

  it("anchors a floating class on the head instead", () => {
    const { state, now } = folded();
    const out = draftAuthority(
      state,
      { kind: "credential.freeze", cls: "restraint", fields: "{}", note: "Invite a second approver.", actor: K1 },
      now,
    );
    // The kind's own fields are the kernel's to judge; the link is the console's.
    if (out.ok) {
      expect(out.draft.floating).toBe(true);
      expect(
        readBody(out.draft.text).ok && (readBody(out.draft.text) as { header: { link: unknown } }).header.link,
      ).toEqual({
        anchor: { seq: state.head?.seq, hash: state.head?.hash },
      });
    } else expect(out.refusal).toBe("bad_body");
  });

  it("never lets the form set a header field, a hidden character, a class the kind does not take, or a ceremony kind", () => {
    const { L, state, now } = folded();
    const base: { kind: string; cls: string; fields: string; note: string; actor: string | null } = {
      kind: "keeper.invite",
      cls: "root",
      fields: invite(L),
      note: "Invite a second approver.",
      actor: K1,
    };
    const refusal = (over: Partial<typeof base>) => {
      const out = draftAuthority(state, { ...base, ...over }, now);
      return out.ok ? "drafted" : out.refusal;
    };
    expect(refusal({ fields: JSON.stringify({ actor: keeperId(3) }) })).toBe("header_field");
    expect(refusal({ fields: JSON.stringify({ link: null }) })).toBe("header_field");
    expect(refusal({ fields: "not json" })).toBe("bad_fields");
    expect(refusal({ fields: "[]" })).toBe("bad_fields");
    expect(refusal({ note: "look‮here" })).toBe("hidden_character");
    expect(refusal({ note: "x".repeat(201) })).toBe("bad_note");
    expect(refusal({ note: "" })).toBe("bad_note");
    expect(refusal({ cls: "quiet" })).toBe("wrong_class");
    expect(refusal({ kind: "genesis" })).toBe("enrolment_kind");
    expect(refusal({ kind: "keeper.accept" })).toBe("enrolment_kind");
    expect(refusal({ kind: "made.up" })).toBe("unknown_kind");
    expect(refusal({ actor: keeperId(9) })).toBe("not_a_keeper");
    expect(refusal({ actor: null })).toBe("not_a_keeper");
    expect(refusal({})).toBe("drafted");
  });

  it("refuses a ledger with no genesis, and every refusal is a closed word", () => {
    const L = new Ledger();
    const empty = fold(L.input(), L.now());
    const out = draftAuthority(
      empty,
      { kind: "keeper.invite", cls: "root", fields: "{}", note: "Invite a second approver.", actor: K1 },
      new Date(L.t),
    );
    expect(out).toEqual({ ok: false, refusal: "ledger_not_folded" });
    for (const r of DRAFT_REFUSALS) expect(r).toMatch(/^[a-z_]+$/);
  });

  it("hands the signer a version 2 link that names the decide page of its own kind and its intent", () => {
    const { L, state, now } = folded();
    const out = draftAuthority(
      state,
      { kind: "keeper.invite", cls: "root", fields: invite(L), note: "Invite a second approver.", actor: K1 },
      now,
    );
    if (!out.ok) throw new Error(out.refusal);
    const link = signLink("sign.wd.example.test", out.draft, "0123abcd.1790000000000.x");
    const [base, frag] = link.split("#");
    expect(base).toBe("https://sign.wd.example.test/warrant");
    const req = JSON.parse(Buffer.from(frag ?? "", "base64url").toString("utf8"));
    expect(Object.keys(req).sort()).toEqual(["body", "credentials", "facts", "intent", "return", "v"]);
    expect(req).toMatchObject({ v: 2, body: out.draft.text, return: "/authority/keeper.invite/decide" });
  });
});

describe("drafting with a frozen passkey", () => {
  it("offers it only for its own revocation, withdrawal, licence, quieting revoke and recovery veto", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const spare = newKey(K1);
    const code = "QRSTUVWXYZ234567ABCDEFGH";
    const commitment = recoveryCommitment(code);
    L.genesis([a, spare], undefined, { recovery: { lock_days: 7, commitment } });
    L.recovery = commitment;
    const target = {
      rule_id: "V-014",
      fingerprint: "1".repeat(64),
      ahash: "2".repeat(64),
      max_severity: "high",
      finding_id: "7Hx2abcdEF",
    };
    const quiet = L.put(
      "suppress",
      K1,
      {
        target,
        reason: "Known batch job",
        expires: iso(L.t + DAY),
        effect: {
          class: "quiet.narrow",
          ...exceptionHashes(target as never),
          basis: { run_id: "run-2026-10-20", report_hash: "e".repeat(64) },
          quiets: [target.finding_id],
          quiets_total: 1,
          ceiling: 1,
        },
      },
      { key: a },
    );
    const invitation = L.put("keeper.invite", K1, JSON.parse(invite(L)), { key: a });
    L.put("credential.freeze", K1, { credential_id: a.credential_id, reason: "lost" }, { key: spare, link: "anchor" });
    L.put(
      "credential.freeze",
      K1,
      { credential_id: spare.credential_id, reason: "lost" },
      { key: spare, link: "anchor" },
    );
    const claim = L.regenesis(code, [newKey(keeperId(9))]);
    const state = fold(L.input(), L.now());
    expect(state.refused).toEqual([]);
    const keys = (kind: string, fields: Record<string, Json>, cls = "restraint") => {
      const result = draftAuthority(
        state,
        { kind, cls, fields: JSON.stringify(fields), note: "Restore access.", actor: K1 },
        new Date(L.t),
      );
      return result.ok ? result.draft.credentials.map((k) => k.id) : result.refusal;
    };
    const both = [a.credential_id, spare.credential_id];
    expect(
      keys("credential.revoke", {
        credential_id: a.credential_id,
        spki_sha256: hex(Buffer.from(a.spki, "base64url")),
        reason: "Lost",
      }),
    ).toEqual([a.credential_id]);
    expect(keys("withdraw", Ledger.ref(invitation))).toEqual(both);
    expect(keys("withdraw", { all_waiting: true })).toEqual(both);
    expect(keys("withdraw", Ledger.ref(claim))).toBe("no_live_key");
    expect(keys("license.install", { license: "updated" })).toEqual(both);
    expect(keys("revoke", Ledger.ref(quiet))).toEqual(both);
    expect(keys("veto", { ...Ledger.ref(claim), reason: "Stop recovery" })).toEqual(both);
    expect(keys("veto", Ledger.ref(invitation))).toBe("no_live_key");
    expect(keys("revoke", Ledger.ref(invitation))).toBe("no_live_key");
    expect(keys("revoke", { ...Ledger.ref(quiet), ref_body_c14n: invitation.body_c14n })).toBe("no_live_key");
    expect(keys("credential.revoke", { credential_id: "other" }, "root")).toBe("no_live_key");
    expect(keys("keeper.invite", JSON.parse(invite(L)), "root")).toBe("no_live_key");
    expect(keys("credential.freeze", { credential_id: a.credential_id })).toBe("no_live_key");
  });
});

describe("governance warrants match the signed ledger", () => {
  const fp = (key: ReturnType<typeof newKey>) => hex(Buffer.from(key.spki, "base64url"));
  function compare(
    L: Ledger,
    a: ReturnType<typeof newKey>,
    kind: string,
    fields: Record<string, Json>,
    row: LockRowId,
    keepers: number,
    coSigner?: ReturnType<typeof newKey>,
  ) {
    const state = fold(L.input(), L.now());
    const out = draftAuthority(
      state,
      { kind, cls: "root", fields: JSON.stringify(fields), note: "Update governance.", actor: K1 },
      new Date(L.t),
    );
    if (!out.ok) throw new Error(out.refusal);
    const record = L.put(kind, K1, fields, { key: a });
    if (coSigner) L.put("approve", coSigner.keeper, Ledger.ref(record), { key: coSigner });
    const after = fold(L.input(), L.now());
    expect(after.refused).toEqual([]);
    const decision = after.decisions.find((d) => d.body_sha256 === record.body_sha256);
    if (!decision) throw new Error("missing decision");
    expect(out.draft.facts).toMatchObject({ keepers, quorum: decision.need, solo: decision.solo, lock_row: row });
    expect(lockSeconds(row, decision.solo)).toBe(decision.lock_s);
  }

  it("excludes the removed keeper and waits for a census drop", () => {
    const { L, a, b } = twoKeepers();
    compare(L, a, "keeper.remove", { keeper_id: b.keeper, reason: "left" }, "census.drop", 1);
  });

  it("excludes the other keeper when revoking their last key", () => {
    const { L, a, b } = twoKeepers();
    compare(
      L,
      a,
      "credential.revoke",
      { credential_id: b.credential_id, spki_sha256: fp(b), reason: "Lost" },
      "census.drop",
      1,
    );
  });

  it("recognizes confirmation of a post-genesis invitation that raises the census", () => {
    const { L, a } = folded();
    const b = newKey(keeperId(2));
    const invitation = L.put("keeper.invite", K1, JSON.parse(invite(L)), { key: a });
    L.wait(DAY + 10 * MIN);
    const accepted = L.enrolling("keeper.accept", b.keeper, Ledger.ref(invitation), [b]);
    compare(
      L,
      a,
      "keeper.confirm",
      { ...Ledger.ref(accepted), spki_sha256: [fp(b)] },
      "keeper.confirm.census_raise",
      1,
    );
  });

  it("uses the long lock when lowering a quorum", () => {
    const { L, a, b } = twoKeepers();
    const quorum = { quiet: 1, access: 1, root: 1, defend: 1 };
    const raise = L.put("quorum.set", K1, { quorum: { ...quorum, quiet: 2 } }, { key: a });
    L.put("approve", b.keeper, Ledger.ref(raise), { key: b });
    L.wait(DAY);
    compare(L, a, "quorum.set", { quorum }, "root.long", 2, b);
  });
});

// every Settings row drafts through `draftPolicyChange`, which hands the kernel's lock facts to the draft, so the facts
// the signer shows wait the row the kernel will (turning text-sending on waits 72 hours, not 24).
describe("drafting a policy change through the one path", () => {
  it("drafts the lock row the kernel computes, the 24-hour row for a long root change", () => {
    const { L, state } = folded();
    const off = { ...state, policy: { ...state.policy, "llm.enabled": false } };
    const out = draftPolicyChange(
      off,
      {
        change: { key: "llm.enabled", op: "set", value: true },
        expires: null,
        ceiling: null,
        basis: null,
        note: "Turn the agents back on.",
        actor: K1,
      },
      new Date(L.t),
    );
    if (!out.ok) throw new Error(out.refusal);
    expect(out.policy.draft).toMatchObject({ kind: "policy.change", cls: "root" });
    expect(out.policy.draft.facts.lock_row).toBe("root.long");
    expect(out.policy.words).toBe("Changes how Warden itself is controlled. Waits 24 hours, then takes effect.");
  });

  it("refuses a policy change from someone who is not an approver, as any draft does", () => {
    const { L, state } = folded();
    const out = draftPolicyChange(
      state,
      {
        change: { key: "rules.packs", op: "add", value: "cognito" },
        expires: null,
        ceiling: null,
        basis: null,
        note: "More.",
        actor: keeperId(9),
      },
      new Date(L.t),
    );
    expect(out).toEqual({ ok: false, refusal: "not_a_keeper" });
  });

  it("counts only keepers meeting the effective key floor for solo lock and quorum facts", () => {
    const { L, a } = folded();
    L.put(
      "policy.change",
      K1,
      {
        change: { key: "assurance.key_floor.authority", op: "set", value: "device_bound" },
        effect: {
          class: "restraint",
          before_sha256: valueSha256("synced"),
          after_sha256: valueSha256("device_bound"),
        },
        reason: "Require stronger signing keys.",
      },
      { key: a, link: "anchor" },
    );
    L.wait(10 * MIN);
    const other = keeperId(2);
    const weakKey = newKey(other, true);
    const invitation = L.put("keeper.invite", K1, { person: person(other), expires: iso(L.t + 6 * DAY) }, { key: a });
    L.wait(DAY + 10 * MIN);
    const accepted = L.enrolling("keeper.accept", other, Ledger.ref(invitation), [weakKey]);
    L.put(
      "keeper.confirm",
      K1,
      { ...Ledger.ref(accepted), spki_sha256: [hex(Buffer.from(weakKey.spki, "base64url"))] },
      {
        key: a,
      },
    );
    L.wait(4 * DAY);
    const raised = fold(L.input(), L.now());
    expect(raised.roster.keepers.find((keeper) => keeper.keeper_id === other)?.state).toBe("confirmed");
    expect(raised.policy["assurance.key_floor.authority"]).toBe("device_bound");
    const drafted = draftAuthority(
      raised,
      {
        kind: "keeper.invite",
        cls: "root",
        fields: JSON.stringify({ person: person(keeperId(3)), expires: iso(L.t + 6 * DAY) }),
        note: "Invite another approver.",
        actor: K1,
      },
      new Date(L.t),
    );
    if (!drafted.ok) throw new Error(drafted.refusal);
    expect(drafted.draft.facts).toMatchObject({ keepers: 1, quorum: 1, solo: true });

    const quiet = draftPolicyChange(
      raised,
      {
        change: { key: "rules.status", op: "set", subject: "V-012", value: "shadow" },
        expires: null,
        ceiling: null,
        basis: { run_id: "run-2026-10-19", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 },
        note: "Move the rule to shadow.",
        actor: K1,
      },
      new Date(L.t),
    );
    if (!quiet.ok) throw new Error(quiet.refusal);
    expect(quiet.policy.draft.facts).toMatchObject({ keepers: 1, quorum: 1, solo: true });
    expect(quiet.policy.words).toContain("Waits 1 hour");
    expect(quiet.policy.words).not.toContain("Needs 2 approvers");
    expect(quiet.policy.words).not.toContain("Waits 12 hours");
  });
});
