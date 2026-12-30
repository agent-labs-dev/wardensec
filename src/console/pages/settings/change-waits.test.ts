import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { CHANGE_WAIT_ROWS, type ChangeWaitRowId } from "../../../authority/kernel/change-waits.js";
import { lockRow } from "../../../authority/kernel/classes.js";
import { changeWaitRowFor, draftLockSeconds, draftWait, judgeDraftWait } from "../../../authority/kernel/draft-wait.js";
import { type FoldState, fold } from "../../../authority/kernel/fold.js";
import {
  evaluateChange,
  POLICY_DEFAULTS,
  POLICY_KEY_TABLE,
  POLICY_KEYS,
  type PolicyChange,
  type PolicyRow,
  valueSha256,
} from "../../../authority/kernel/policykeys.js";
import { census } from "../../../authority/kernel/quorum.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { draftedAt, openPage } from "../../../signer/__fixtures__/browser.js";
import { signerPage } from "../../../signer/page.js";
import {
  ACCOUNT,
  DAY,
  HOUR,
  hex,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
} from "../../../testing/authority-ledger.js";
import { ALICE, BOB, consoleHarness, HOST, INSTANCE, SIGN_HOST } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { AUTHORITY_DRAFT_FORM, draftAuthority } from "../../authority/draft.js";
import { draftPolicyChange, policyWarrantFromBody } from "../../authority/effect-draft.js";
import { REVIEW_WORDS } from "../../words/review.js";
import { durationWords, WAIT_WORDS } from "../../words/settings.js";
import { bodiesOf, invite, K2, twoKeepers } from "../__fixtures__/authority.js";
import { changeWaits, timeWords } from "./row.js";
import { deployerWait, keyWaitRows, quietWait } from "./waits.js";

// The waits a setting's Change form states come from the fold's own lock rule, so each holds where the kernel's
// differs from a row's plain lock: recovery below floor, per-key root rows, restraint vs capped loud, first week,
// release floors, notice and away mode.

vi.mock("../../../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../../authority/kernel/licstate.js")>();
  return {
    ...real,
    licenseAdmits: (need: Parameters<typeof real.licenseAdmits>[0], st: Parameters<typeof real.licenseAdmits>[1]) =>
      need === "license" ? { ok: true } : real.licenseAdmits(need, st),
  };
});

// A release whose floors hold a quiet change alone longer than this kernel's own rows do.
const FLOOR_S = 22 * 3600;
const longer = vi.hoisted(() => ({ on: false }));
vi.mock("../../../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => {
      const t = real.ownTrust(models);
      if (!longer.on) return t;
      const floors = JSON.parse(JSON.stringify(t.floors)) as {
        locks: { quiet: { solo_lock_s: number; max_s: number } };
      };
      floors.locks.quiet.solo_lock_s = FLOOR_S;
      floors.locks.quiet.max_s = 2 * FLOOR_S;
      return { ...t, floors: floors as unknown as Json };
    },
  };
});

const K1 = keeperId(1);
const ME = { kind: "keeper", intent: "tok", keeper: K1 } as const;
const RUN = "01JA0000000000000000000000";
const RUN_CRIT = "01JA0000000000000000000001";
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);

function change(L: Ledger, by: Key, raw: Json, before: Json, at_ms?: number): Placed {
  const v = evaluateChange(raw, before, {
    ...(at_ms === undefined ? {} : { at_ms: at_ms as never }),
    assurance: {
      keepers: [{ confirmed: true, live: [by.synced ? "synced" : "device_bound"], frozen: [] }],
      floor_authority: "synced",
    },
  });
  if (!v.ok) throw new Error(v.reason);
  return L.put(
    "policy.change",
    by.keeper,
    {
      change: raw,
      effect: {
        class: v.class,
        before_sha256: v.before_sha256,
        after_sha256: v.after_sha256,
        ...(v.class === "quiet" ? { basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64) } } : {}),
      },
      reason: "Tune.",
      ...(v.class === "quiet" ? { expires: iso(L.t + 7 * DAY) } : {}),
    },
    { key: by, link: v.class === "restraint" ? "anchor" : "prev" },
  );
}

const BASIS = { run_id: "run-2026-10-19", report_hash: "e".repeat(64), quiets: ["fa", "fb"], quiets_total: 2 };
const draft = (c: PolicyChange) => ({
  change: c,
  expires: null,
  ceiling: null,
  basis: null,
  note: "Tune.",
  actor: K1,
});

async function settingsHarness(L: Ledger, s: FoldState) {
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(s),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    body: bodiesOf(L),
  };
  return h;
}

describe("the waits a Change form states before Review", () => {
  it("keeps the first-week shortening closed when the quiet solo lock already matches the baseline", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const facts = {
      first_complete_ms: L.t - DAY,
      runs: [
        { run_id: RUN, at_ms: L.t - HOUR, critical: false },
        { run_id: RUN_CRIT, at_ms: L.t - HOUR / 2, critical: true },
      ],
    };
    const before = fold(L.input({ run_facts: facts }), L.now());
    const waits = before.change_waits;
    if (waits == null) throw new Error("expected change waits");
    // The quiet solo lock (1 hour) already matches the baseline lock, so the
    // first-week shortening offers nothing and stays closed.
    expect(waits.first_week).toBeNull();
    const quietRow = waits.rows.quiet;
    if (!quietRow.available) throw new Error("expected the quiet row to be available");
    expect(quietWait(before)).toBe("waits 1 hour after signing");
    expect(quietWait(null)).toBe(WAIT_WORDS.wait_unknown);
    expect(quietWait({ ...before, change_waits: undefined })).toBe(WAIT_WORDS.wait_unknown);
    expect(
      quietWait({
        ...before,
        change_waits: { ...waits, rows: { ...waits.rows, quiet: { ...quietRow, lock_s: 5400 } } },
      }),
    ).toContain("1 hour 30 minutes");
    const words = changeWaits(before, ME, "allowlists.known_external_accounts") ?? "";
    expect(words).toContain(`quieter waits ${durationWords(quietRow.lock_s)}.`);
    expect(words).not.toContain("the first week");
    // A non-ceiling quiet row never carries a quiet basis, so it states no first-week text either.
    expect(changeWaits(before, ME, "rules.shadow_days")).not.toContain("the first week");
    // The fold's own lock for such a record is the one the words state, never more.
    const entry = { id: "999999999999", reason: "Vendor audit account.", expires: iso(L.t + 20 * DAY) };
    const q = L.put(
      "policy.change",
      K1,
      {
        change: { key: "allowlists.known_external_accounts", op: "add", value: entry },
        effect: {
          class: "quiet",
          before_sha256: valueSha256([]),
          after_sha256: valueSha256([entry]),
          basis: { run_id: RUN, report_hash: "d".repeat(64) },
          quiets: ["7Hx2abcdEF"],
          quiets_total: 1,
          ceiling: 1,
        },
        reason: "The vendor reviews our accounts.",
        expires: iso(L.t + 14 * DAY),
      },
      { key: a },
    );
    const lock = decisionOf(fold(L.input({ run_facts: facts }), L.now()), q)?.lock_s;
    expect(lock).toBe(quietRow.lock_s);
    expect(words).toContain(`waits ${durationWords(lock ?? 0)}.`);
    const quiet = { ceiling: 1, run_id: RUN, report_hash: "d".repeat(64), quiets: ["7Hx2abcdEF"], quiets_total: 1 };
    expect(draftLockSeconds(waits, { row: "quiet", cls: "quiet", author: K1, at_ms: q.lm, quiet })).toBe(lock);
    // An earlier scan that had an open critical finding does not get the first-week wait.
    expect(
      draftLockSeconds(waits, {
        row: "quiet",
        cls: "quiet",
        author: K1,
        at_ms: q.lm,
        quiet: { ...quiet, run_id: RUN_CRIT },
      }),
    ).toBe(waits.rows.quiet.available ? waits.rows.quiet.lock_s : null);
    const review = draftPolicyChange(
      before,
      {
        change: { key: "allowlists.known_external_accounts", op: "add", value: entry },
        expires: iso(L.t + 14 * DAY),
        ceiling: 1,
        basis: { run_id: RUN, report_hash: "d".repeat(64), quiets: ["7Hx2abcdEF"], quiets_total: 1 },
        note: "The vendor reviews our accounts.",
        actor: K1,
      },
      new Date(L.t),
    );
    expect(review.ok ? review.policy.words : review.refusal).toContain(
      `Waits ${durationWords(lock ?? 0)}, then takes effect.`,
    );
    // With two approvers, firstWeek never applies (solo is false), so first_week stays absent.
    const two = twoKeepers().L;
    const twoFacts = { first_complete_ms: two.t - DAY, runs: [{ run_id: RUN, at_ms: two.t - HOUR, critical: false }] };
    const twoState = fold(two.input({ run_facts: twoFacts }), two.now());
    expect(twoState.change_waits?.first_week).toBeNull();
    expect(changeWaits(twoState, ME, "allowlists.known_external_accounts")).not.toContain("the first week");
  });

  it("qualifies the deployer page's wait with solo notice and away hold", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, {
      witness: {
        account_id: ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
      },
    });
    const back = L.t + 3 * DAY;
    change(L, a, { key: "assurance.away_until", op: "set", value: iso(back) }, null, L.t);
    const facts = { first_complete_ms: L.t - DAY, runs: [{ run_id: RUN, at_ms: L.t - HOUR, critical: false }] };
    const s = fold(L.input({ run_facts: facts }), L.now());
    // The first-week shortening stays closed: the quiet solo lock already matches the baseline lock.
    expect(s.change_waits?.first_week).toBeNull();
    const away = s.change_waits?.away_hold_until_ms;
    if (away == null) throw new Error("expected away hold");
    const h = await settingsHarness(L, s);
    const deployer = await h.get(ALICE, "/settings/change/allowlists.deployer_principals");
    expect(deployer.status).toBe(200);
    const expected = [
      WAIT_WORDS.deployer_add(1, "1 hour"),
      WAIT_WORDS.solo_notice_one,
      ` ${WAIT_WORDS.held_away(timeWords(away))}`,
    ].join("");
    expect(deployer.body).toContain(`<p>${expected}</p>`);
    // With two approvers, none of those solo qualifiers appear on the deployer paragraph.
    const two = twoKeepers().L;
    const twoFacts = { first_complete_ms: two.t - DAY, runs: [{ run_id: RUN, at_ms: two.t - HOUR, critical: false }] };
    const twoState = fold(two.input({ run_facts: twoFacts }), two.now());
    for (const key of ["rules.custom", "rules.packs", "rules.status"])
      expect(quietWait(twoState, key)).toBe("takes effect after both approvers sign");
    expect(changeWaits(twoState, ME, "rules.status")).toContain("after both approvers sign");
    const waits = twoState.change_waits;
    if (!waits?.rows.quiet.available) throw new Error("expected an available quiet row");
    const three = {
      ...twoState,
      change_waits: { ...waits, rows: { ...waits.rows, quiet: { ...waits.rows.quiet, keepers: 3 } } },
    };
    expect(quietWait(three)).toBe("takes effect after two approvers sign");
    expect(changeWaits(three, ME, "rules.status")).toContain("after two approvers sign");
    const h2 = await settingsHarness(two, twoState);
    const deployerTwo = await h2.get(ALICE, "/settings/change/allowlists.deployer_principals");
    // With two approvers the quiet pair lock is zero, and no first-week shortening applies.
    expect(deployerTwo.body).toContain(`<p>${WAIT_WORDS.deployer_add(2, durationWords(0))}</p>`);
  });

  it("states a release floor longer than this release's own, as the fold applies it", async () => {
    longer.on = true;
    try {
      const L = new Ledger();
      const a = newKey(K1);
      L.genesis([a]);
      const s = fold(L.input(), L.now());
      expect(s.change_waits?.rows.quiet).toMatchObject({ available: true, lock_s: FLOOR_S });
      expect(changeWaits(s, ME, "rules.shadow_days")).toContain(`quieter waits ${durationWords(FLOOR_S)}.`);
      const h = await settingsHarness(L, s);
      const deployer = await h.get(ALICE, "/settings/change/allowlists.deployer_principals");
      expect(deployer.status).toBe(200);
      expect(deployer.body).toContain(WAIT_WORDS.deployer_add(1, durationWords(FLOOR_S)));
      // Review states the same wait for the drafted change.
      const review = draftPolicyChange(
        s,
        { ...draft({ key: "rules.shadow_days", op: "set", value: 8 }), basis: BASIS },
        new Date(L.t),
      );
      expect(review.ok ? review.policy.words : review.refusal).toContain(
        `Waits ${durationWords(FLOOR_S)}, then takes effect.`,
      );
      const q = change(L, a, { key: "rules.shadow_days", op: "set", value: 8 }, 7);
      expect(decisionOf(fold(L.input(), L.now()), q)?.lock_s).toBe(FLOOR_S);
    } finally {
      longer.on = false;
    }
  });

  it("uses recordFloor for recovery after revoking a strong key, while refusing loud changes on their own row", () => {
    const L = new Ledger();
    const strong = newKey(K1);
    const synced = newKey(K1, true);
    L.genesis([strong, synced]);
    const raise = change(
      L,
      strong,
      { key: "assurance.key_floor.authority", op: "set", value: "device_bound" },
      "synced",
    );
    expect(decisionOf(fold(L.input(), L.now()), raise)?.status).toBe("applied");
    // The sole keeper revokes their strong key (restraint); only the synced passkey remains live.
    const spkiHash = createHash("sha256").update(Buffer.from(strong.spki, "base64url")).digest("hex");
    L.put(
      "credential.revoke",
      K1,
      { credential_id: strong.credential_id, spki_sha256: spkiHash, reason: "Lost on a train." },
      { key: strong, link: "anchor" },
    );
    const s = fold(L.input(), L.now());
    expect(s.change_waits?.rows.restraint).toEqual({
      available: true,
      keepers: 1,
      quorum: 1,
      solo: false,
      lock_s: 0,
      floor: "synced",
      signers: [{ keeper_id: K1, credential_ids: [synced.credential_id] }],
    });
    expect(s.change_waits?.rows.loud).toEqual({
      available: false,
      reason: "below_floor",
      until_ms: null,
      keepers: 0,
      floor: "device_bound",
      signers: [],
    });
    expect(s.change_waits?.rows.root).toEqual({
      available: false,
      reason: "below_floor",
      until_ms: null,
      keepers: 0,
      floor: "device_bound",
      signers: [],
    });
    expect(s.change_waits?.rows["root.long"]).toEqual({
      available: false,
      reason: "below_floor",
      until_ms: null,
      keepers: 0,
      floor: "device_bound",
      signers: [],
    });
    expect(s.change_waits?.rows["assurance.long"]).toEqual({
      available: true,
      keepers: 1,
      quorum: 1,
      solo: true,
      lock_s: lockRow("root.long").solo_lock_s,
      floor: "synced",
      signers: [{ keeper_id: K1, credential_ids: [synced.credential_id] }],
    });
    // Floor-lowering recovery still drafts and matches the fold's 24-hour root.long solo lock.
    const recovery = draftPolicyChange(
      s,
      draft({ key: "assurance.key_floor.authority", op: "set", value: "synced" }),
      new Date(L.t),
    );
    expect(recovery.ok ? recovery.policy.words : recovery.refusal).toContain("Waits 24 hours, then takes effect.");
    expect(changeWaits(s, ME, "assurance.key_floor.authority")).toContain("waits 1 day");
    // In the same state, no loud change is drafted (loud is not merged into restraint).
    expect(draftPolicyChange(s, draft({ key: "rules.shadow_days", op: "set", value: 6 }), new Date(L.t))).toEqual({
      ok: false,
      refusal: "below_floor",
    });
    // Non-assurance root.long is also refused, while restraint still drafts.
    expect(
      draftPolicyChange(s, draft({ key: "agents.allow_global_profile", op: "set", value: true }), new Date(L.t)),
    ).toEqual({ ok: false, refusal: "below_floor" });
    const rest = draftPolicyChange(s, draft({ key: "llm.enabled", op: "set", value: false }), new Date(L.t));
    expect(rest.ok ? rest.policy.words : rest.refusal).toBe("Only takes power away. Takes effect once signed.");
  });

  it("states each key's own root.long or assurance.away_end wait on Settings, matching Review", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    // Turn llm.enabled off (restraint) so turning it back on is root.long (24 hours solo / 1 day).
    change(L, a, { key: "llm.enabled", op: "set", value: false }, true);
    const back = L.t + 3 * DAY;
    change(L, a, { key: "assurance.away_until", op: "set", value: iso(back) }, null, L.t);
    const s = fold(L.input(), L.now());
    const h = await settingsHarness(L, s);

    // llm.enabled (currently false -> turning on is root.long, 1 day / 24 hours, never 3 days).
    const llmWaits = changeWaits(s, ME, "llm.enabled") ?? "";
    expect(llmWaits).toContain("waits 1 day");
    expect(llmWaits).not.toContain("3 days");
    const llmPage = (await h.get(ALICE, "/settings/change/llm.enabled")).body;
    expect(llmPage).toContain("waits 1 day");
    const llmReview = draftPolicyChange(s, draft({ key: "llm.enabled", op: "set", value: true }), new Date(L.t));
    expect(llmReview.ok ? llmReview.policy.words : llmReview.refusal).toContain("Waits 24 hours, then takes effect.");

    // agents.allow_global_profile (default false -> turning on is root.long, 1 day / 24 hours).
    expect(changeWaits(s, ME, "agents.allow_global_profile")).toContain("waits 1 day");
    expect(changeWaits(s, ME, "agents.allow_global_profile")).not.toContain("3 days");

    // Assurance loosening (assurance.critical_hold, 1 day / 24 hours, never 3 days).
    const holdWaits = changeWaits(s, ME, "assurance.critical_hold") ?? "";
    expect(holdWaits).toContain("waits 1 day");
    expect(holdWaits).not.toContain("3 days");
    const holdPage = (await h.get(ALICE, "/settings/change/assurance.critical_hold")).body;
    expect(holdPage).toContain("waits 1 day");
    const holdReview = draftPolicyChange(
      s,
      draft({ key: "assurance.critical_hold", op: "set", value: 600 }),
      new Date(L.t),
    );
    expect(holdReview.ok ? holdReview.policy.words : holdReview.refusal).toContain(
      "Waits 24 hours, then takes effect.",
    );

    // Ending away mode early (assurance.away_until -> assurance.away_end, 12 hours, never 1 day, never held by away).
    const awayWaits = changeWaits(s, ME, "assurance.away_until") ?? "";
    expect(awayWaits).toContain("ending away mode early waits 12 hours");
    expect(awayWaits).not.toContain("1 day");
    expect(awayWaits).not.toContain("away mode is on");
    const awayPage = (await h.get(ALICE, "/settings/change/assurance.away_until")).body;
    expect(awayPage).toContain("ending away mode early waits 12 hours");
    expect(awayPage).not.toContain("away mode is on");
    const awayReview = draftPolicyChange(
      s,
      draft({ key: "assurance.away_until", op: "set", value: null }),
      new Date(L.t),
    );
    expect(awayReview.ok ? awayReview.policy.words : awayReview.refusal).toContain(
      "Waits 12 hours, then takes effect.",
    );
    expect(awayReview.ok ? awayReview.policy.words : awayReview.refusal).not.toContain("Away mode keeps it");
  });

  it("never caps restraint, and states 1 hour with no notice or away sentence for a capped solo keeper's loud change", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, {
      witness: {
        account_id: ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
      },
    });
    const back = L.t + 3 * DAY;
    change(L, a, { key: "assurance.away_until", op: "set", value: iso(back) }, null, L.t);
    change(L, a, { key: "assurance.unlocked_caps", op: "set", subject: "authority", value: 5 }, {});
    L.wait(HOUR);
    for (let i = 0; i < 5; i += 1) change(L, a, { key: "rules.shadow_days", op: "set", value: 6 - i }, 7 - i);
    const s = fold(L.input(), L.now());
    const waits = s.change_waits;
    if (waits === undefined) throw new Error("no waits");
    expect(waits.capped).toEqual([K1]);
    expect(waits.solo_notice).toBe(true);
    expect(waits.away_hold_until_ms).toBe(back + 12 * HOUR);

    // Capped keeper drafting restraint (llm.enabled is true, so the only change is turning it off): no wait stated.
    const restraintSettings = changeWaits(s, ME, "llm.enabled") ?? "";
    expect(restraintSettings).toBe("Before Review: taking power away takes effect once signed.");
    expect(restraintSettings).not.toContain("waits");
    expect(restraintSettings).not.toContain("hour");
    expect(restraintSettings).not.toContain("notice");
    expect(restraintSettings).not.toContain("away mode");
    const restraintReview = draftPolicyChange(s, draft({ key: "llm.enabled", op: "set", value: false }), new Date(L.t));
    expect(restraintReview.ok && restraintReview.policy.words).toBe("Only takes power away. Takes effect once signed.");

    // Capped solo keeper drafting loud: 1 hour wait, NO solo-notice or away-hold sentence on Settings or Review.
    const loudSettings = changeWaits(s, ME, "digest.timezone") ?? "";
    expect(loudSettings).toBe(
      `Before Review: ${WAIT_WORDS.clause_capped(WAIT_WORDS.wait_kind.loud, durationWords(waits.past_cap_s))}.`,
    );
    expect(loudSettings).toContain("1 hour");
    expect(loudSettings).not.toContain("notice");
    expect(loudSettings).not.toContain("away");
    expect(changeWaits(s, { kind: "keeper", intent: "tok" }, "digest.timezone")).toContain(
      WAIT_WORDS.past_cap_loud(durationWords(waits.past_cap_s)),
    );
    const preview = draftLockSeconds(waits, { row: "loud", cls: "loud", author: K1, at_ms: L.t, quiet: null });
    const loudReview = draftPolicyChange(s, draft({ key: "rules.shadow_days", op: "set", value: 1 }), new Date(L.t));
    expect(loudReview.ok && loudReview.policy.words).toBe(
      `Makes Warden louder. Waits ${durationWords(waits.past_cap_s)}, then takes effect.`,
    );
    expect(loudReview.ok ? loudReview.policy.words : "").not.toContain("notice");
    expect(loudReview.ok ? loudReview.policy.words : "").not.toContain("Away");
    // On a mixed key (loud + quiet), notice and away name only making Warden quieter, never the capped loud change.
    const mixed = changeWaits(s, ME, "rules.shadow_days") ?? "";
    expect(mixed).toContain(WAIT_WORDS.clause_capped(WAIT_WORDS.wait_kind.loud, "1 hour"));
    expect(mixed).toContain(WAIT_WORDS.solo_notice_for(WAIT_WORDS.wait_kind.quiet, false));
    expect(mixed).toContain(WAIT_WORDS.away_hold_for(WAIT_WORDS.wait_kind.quiet, false, timeWords(back + 12 * HOUR)));
    // And the fold itself holds the capped loud change for 1 hour only (not notice or away) and applies restraint at once.
    const nextLoud = change(L, a, { key: "rules.shadow_days", op: "set", value: 1 }, 2);
    const nextRestraint = change(L, a, { key: "llm.enabled", op: "set", value: false }, true);
    const after = fold(L.input(), L.now());
    const dLoud = decisionOf(after, nextLoud);
    expect(dLoud?.status).toBe("locked");
    expect(((dLoud?.effective_at ?? 0) - nextLoud.lm) / 1000).toBe(preview);
    expect(preview).toBe(waits.past_cap_s);
    expect(dLoud?.notice_held).toBeFalsy();
    expect(decisionOf(after, nextRestraint)).toMatchObject({ status: "applied", lock_s: 0 });
  });

  it("says a single approver's wait counts from the notice when a Watchdog is bound, on Settings and Review", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, {
      witness: {
        account_id: ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
      },
    });
    const s = fold(L.input(), L.now());
    expect(s.change_waits?.solo_notice).toBe(true);
    expect(changeWaits(s, ME, "rules.shadow_days")).toContain(
      WAIT_WORDS.solo_notice_for(WAIT_WORDS.wait_kind.quiet, false),
    );
    const review = draftPolicyChange(
      s,
      { ...draft({ key: "rules.shadow_days", op: "set", value: 8 }), basis: BASIS },
      new Date(L.t),
    );
    expect(review.ok ? review.policy.words : review.refusal).toContain(WAIT_WORDS.from_notice);
    // An unlocked louder change does not count from a solo notice.
    const loud = draftPolicyChange(s, draft({ key: "rules.shadow_days", op: "set", value: 6 }), new Date(L.t));
    expect(loud.ok ? loud.policy.words : loud.refusal).not.toContain(WAIT_WORDS.from_notice);
    // The fold itself holds a signed solo quiet change for its notice past the lock window.
    const q = change(L, a, { key: "rules.shadow_days", op: "set", value: 8 }, 7);
    L.wait(13 * HOUR);
    expect(decisionOf(fold(L.input(), L.now()), q)?.notice_held).toBe(true);
  });

  it("says away mode holds waiting solo changes until away ends plus 12 hours, on Settings and Review", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const back = L.t + 3 * DAY;
    change(L, a, { key: "assurance.away_until", op: "set", value: iso(back) }, null, L.t);
    const s = fold(L.input(), L.now());
    const until = s.change_waits?.away_hold_until_ms;
    expect(until).toBe(back + 12 * HOUR);
    expect(changeWaits(s, ME, "rules.shadow_days")).toContain(
      WAIT_WORDS.away_hold_for(WAIT_WORDS.wait_kind.quiet, false, timeWords(until ?? 0)),
    );
    const review = draftPolicyChange(
      s,
      { ...draft({ key: "rules.shadow_days", op: "set", value: 8 }), basis: BASIS },
      new Date(L.t),
    );
    expect(review.ok ? review.policy.words : review.refusal).toContain(WAIT_WORDS.held_away(timeWords(until ?? 0)));
    // Ending away mode early is the one solo record away mode does not hold.
    const endAway = draftPolicyChange(s, draft({ key: "assurance.away_until", op: "set", value: null }), new Date(L.t));
    expect(endAway.ok ? endAway.policy.words : endAway.refusal).not.toContain("Away mode keeps it");
    // The fold itself holds a signed solo quiet change until away ends plus 12 hours.
    const q = change(L, a, { key: "rules.shadow_days", op: "set", value: 8 }, 7);
    expect(decisionOf(fold(L.input(), L.now()), q)?.effective_at).toBe(until);
  });

  it("derives valid change-wait rows for every key in the policy table", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const s = fold(L.input(), L.now());
    for (const key of POLICY_KEYS) {
      const row = POLICY_KEY_TABLE[key] as PolicyRow;
      const rows = keyWaitRows(row, POLICY_DEFAULTS[key] ?? null);
      if (key === "dns.providers" || key === "assurance.second_path") {
        expect(rows, key).toEqual([]);
      } else {
        expect(rows.length, key).toBeGreaterThan(0);
        expect(changeWaits(s, ME, key), key).toBeTruthy();
      }
    }
  });

  it("shows the waits for later signed model changes", () => {
    const key = "agents.model_target";
    const row = POLICY_KEY_TABLE[key] as PolicyRow;
    expect(keyWaitRows(row, POLICY_DEFAULTS[key] ?? null)).toEqual([
      { row: "restraint", cls: "restraint" },
      { row: "root", cls: "root" },
      { row: "root.long", cls: "root" },
    ]);
  });

  it("agrees with fold() on admission, quorum, solo and lock_s across every change_waits row and state", () => {
    type BuiltState = {
      readonly L: Ledger;
      readonly submitKey: Key;
      readonly cosignKey?: Key;
    };

    const seedBase = (L: Ledger, founderKeys: readonly Key[], extraPolicy: readonly Json[] = []): void => {
      L.genesis(founderKeys, undefined, {
        policy: [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT] } }, ...extraPolicy],
      });
      // Seed a past away_until so `assurance.away_until -> null` classifies as `assurance.away_end` without holding locks.
      const k = founderKeys[0] as Key;
      const pastEnd = iso(L.t + HOUR);
      L.put(
        "policy.change",
        k.keeper,
        {
          change: { key: "assurance.away_until", op: "set", value: pastEnd },
          effect: { class: "restraint", before_sha256: valueSha256(null), after_sha256: valueSha256(pastEnd) },
          reason: "Seed away value.",
        },
        { key: k, link: "anchor" },
      );
      L.wait(2 * DAY);
    };

    const addSecondApprover = (L: Ledger, by: Key, secondKeys: readonly Key[]): void => {
      const inv = invite(L, by, K2, "Bea");
      L.wait(DAY + 10 * MIN);
      const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), secondKeys);
      L.put(
        "keeper.confirm",
        by.keeper,
        { ...Ledger.ref(acc), spki_sha256: secondKeys.map((k) => hex(Buffer.from(k.spki, "base64url"))) },
        { key: by },
      );
      L.wait(3 * DAY + 10 * MIN);
    };

    const states: readonly { readonly name: string; readonly build: () => BuiltState }[] = [
      {
        name: "no floor (one approver)",
        build: () => {
          const L = new Ledger();
          const a = newKey(K1);
          seedBase(L, [a]);
          return { L, submitKey: a };
        },
      },
      {
        name: "no floor (two approvers)",
        build: () => {
          const L = new Ledger();
          const a = newKey(K1);
          const b = newKey(K2);
          seedBase(L, [a]);
          addSecondApprover(L, a, [b]);
          return { L, submitKey: a, cosignKey: b };
        },
      },
      {
        name: "authority key floor device_bound with one device_bound and one synced approver",
        build: () => {
          const L = new Ledger();
          const strong = newKey(K1);
          const synced = newKey(K2, true);
          seedBase(L, [strong], [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }]);
          addSecondApprover(L, strong, [synced]);
          return { L, submitKey: strong, cosignKey: synced };
        },
      },
      {
        name: "the floor key frozen alongside a live synced key",
        build: () => {
          const L = new Ledger();
          const strong = newKey(K1);
          const synced = newKey(K1, true);
          seedBase(L, [strong, synced], [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }]);
          L.put(
            "credential.freeze",
            K1,
            { credential_id: strong.credential_id, reason: "suspect" },
            { key: synced, link: "anchor" },
          );
          L.wait(MIN);
          return { L, submitKey: synced };
        },
      },
      {
        name: "the floor key frozen as the sole key",
        build: () => {
          const L = new Ledger();
          const strong = newKey(K1);
          seedBase(L, [strong], [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }]);
          L.put(
            "credential.freeze",
            K1,
            { credential_id: strong.credential_id, reason: "suspect" },
            { key: strong, link: "anchor" },
          );
          L.wait(MIN);
          return { L, submitKey: strong };
        },
      },
      {
        name: "a sole approver with only below-floor keys",
        build: () => {
          const L = new Ledger();
          const strong = newKey(K1);
          const synced = newKey(K1, true);
          seedBase(L, [strong, synced], [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }]);
          L.put(
            "credential.revoke",
            K1,
            {
              credential_id: strong.credential_id,
              spki_sha256: hex(Buffer.from(strong.spki, "base64url")),
              reason: "Lost device.",
            },
            { key: strong, link: "anchor" },
          );
          L.wait(MIN);
          return { L, submitKey: synced };
        },
      },
      {
        name: "2-to-1 approver drop inside census_drop_unavailable_s",
        build: () => {
          const L = new Ledger();
          const a = newKey(K1);
          const b = newKey(K2);
          seedBase(L, [a]);
          addSecondApprover(L, a, [b]);
          L.put("keeper.remove", K1, { keeper_id: K2, reason: "left" }, { key: a });
          L.wait(3 * DAY + HOUR);
          return { L, submitKey: a };
        },
      },
      {
        name: "2-to-1 approver drop after census_drop_unavailable_s",
        build: () => {
          const L = new Ledger();
          const a = newKey(K1);
          const b = newKey(K2);
          seedBase(L, [a]);
          addSecondApprover(L, a, [b]);
          L.put("keeper.remove", K1, { keeper_id: K2, reason: "left" }, { key: a });
          L.wait(3 * DAY + 7 * DAY + HOUR);
          return { L, submitKey: a };
        },
      },
      {
        name: "away mode active",
        build: () => {
          const L = new Ledger();
          const a = newKey(K1);
          seedBase(L, [a]);
          const back = iso(L.t + 3 * DAY);
          const prev = fold(L.input(), L.now()).policy["assurance.away_until"] ?? null;
          L.put(
            "policy.change",
            K1,
            {
              change: { key: "assurance.away_until", op: "set", value: back },
              effect: { class: "restraint", before_sha256: valueSha256(prev), after_sha256: valueSha256(back) },
              reason: "Travelling.",
            },
            { key: a, link: "anchor" },
          );
          L.wait(MIN);
          return { L, submitKey: a };
        },
      },
      {
        name: "post-away hold",
        build: () => {
          const L = new Ledger();
          const a = newKey(K1);
          seedBase(L, [a]);
          const backMs = L.t + 2 * DAY;
          const back = iso(backMs);
          const prev = fold(L.input(), L.now()).policy["assurance.away_until"] ?? null;
          L.put(
            "policy.change",
            K1,
            {
              change: { key: "assurance.away_until", op: "set", value: back },
              effect: { class: "restraint", before_sha256: valueSha256(prev), after_sha256: valueSha256(back) },
              reason: "Travelling.",
            },
            { key: a, link: "anchor" },
          );
          // Advance past `backMs` into the 12-hour post-away hold window (`backMs < L.t < backMs + 12h`).
          L.wait(2 * DAY + HOUR);
          return { L, submitKey: a };
        },
      },
    ];

    const sampleFor = (id: ChangeWaitRowId): PolicyChange => {
      switch (id) {
        case "restraint":
          return { key: "llm.enabled", op: "set", value: false };
        case "loud":
          return { key: "rules.shadow_days", op: "set", value: 6 };
        case "quiet":
          return { key: "rules.shadow_days", op: "set", value: 8 };
        case "access":
          return { key: "scope.accounts", op: "set", value: { mode: "all", accounts: [] } };
        case "root":
          return { key: "budget.region_concurrency", op: "set", value: 9 };
        case "root.long":
          return { key: "agents.allow_global_profile", op: "set", value: true };
        case "assurance.long":
          return { key: "assurance.critical_hold", op: "set", value: 600 };
        case "assurance.away_end":
          return { key: "assurance.away_until", op: "set", value: null };
      }
    };

    for (const st of states) {
      for (const rowId of CHANGE_WAIT_ROWS) {
        const { L, submitKey, cosignKey } = st.build();
        const beforeState = fold(L.input(), L.now());
        const waits = beforeState.change_waits;
        if (waits === undefined) throw new Error(`missing change_waits in ${st.name}`);
        const row = waits.rows[rowId];
        const sample = sampleFor(rowId);
        const beforeVal = Object.hasOwn(beforeState.policy, sample.key)
          ? (beforeState.policy[sample.key] as Json)
          : (POLICY_DEFAULTS[sample.key] ?? null);
        const evalVerdict = evaluateChange(sample, beforeVal, {
          at_ms: L.t as never,
          scope: {
            hub_account_id: beforeState.install?.hub_account_id ?? null,
            own_cluster_arn: beforeState.genesis?.hub?.cluster_arn ?? null,
            held_accounts: [],
            held_clusters: [],
          },
          assurance: {
            keepers: [{ confirmed: true, live: ["device_bound"], frozen: [] }],
            floor_authority: "synced",
          },
        });
        if (!evalVerdict.ok) throw new Error(`${st.name} ${rowId}: ${evalVerdict.reason}`);
        expect(
          changeWaitRowFor(evalVerdict.class, { long: evalVerdict.long, away_end: evalVerdict.away_end }, sample.key),
          `${st.name} -> ${rowId}`,
        ).toBe(rowId);

        const placed = L.put(
          "policy.change",
          submitKey.keeper,
          {
            change: sample as unknown as Json,
            effect: {
              class: evalVerdict.class,
              before_sha256: evalVerdict.before_sha256,
              after_sha256: evalVerdict.after_sha256,
              ...(evalVerdict.class === "quiet"
                ? { basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64) } }
                : {}),
            },
            reason: "Agreement probe.",
            ...(evalVerdict.class === "quiet" ? { expires: iso(L.t + 7 * DAY) } : {}),
          },
          {
            key: submitKey,
            lm: L.t,
            link: evalVerdict.class === "restraint" ? "anchor" : "prev",
            refused: !row.available,
          },
        );
        if (row.available && row.quorum === 2 && cosignKey !== undefined) {
          L.put("approve", cosignKey.keeper, Ledger.ref(placed), { key: cosignKey, lm: L.t });
        }
        const afterState = fold(L.input(), L.now());
        const label = `${st.name} / ${rowId}`;
        if (row.available) {
          expect(
            afterState.refused.find((r) => r.body_sha256 === placed.body_sha256),
            label,
          ).toBeUndefined();
          const d = decisionOf(afterState, placed);
          expect(d, label).toBeDefined();
          expect(d?.need, label).toBe(row.quorum);
          expect(d?.solo, label).toBe(row.solo);
          expect(d?.lock_s, label).toBe(row.lock_s);
        } else {
          expect(decisionOf(afterState, placed), label).toBeUndefined();
          expect(afterState.refused.find((r) => r.body_sha256 === placed.body_sha256)?.reason, label).toBe(row.reason);
        }
      }
    }
  });

  it("renders Review, warrant facts and the Signer page with quorum 1, solo and 1-hour wait under an authority key floor", async () => {
    const L = new Ledger();
    const k1Strong = newKey(K1);
    const k1Synced = newKey(K1, true);
    const k2Synced = newKey(K2, true);
    L.genesis([k1Strong, k1Synced], undefined, {
      policy: [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }],
    });
    const inv = invite(L, k1Strong, K2, "Bea");
    L.wait(DAY + 10 * MIN);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [k2Synced]);
    L.put(
      "keeper.confirm",
      K1,
      { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(k2Synced.spki, "base64url"))] },
      { key: k1Strong },
    );
    L.wait(3 * DAY + 10 * MIN);
    const s = fold(L.input(), L.now());
    // Unfloored roster census is 2, whereas floor-filtered quiet census is 1 (solo, 1-hour wait).
    expect(census(s.roster.keepers)).toBe(2);
    expect(s.change_waits?.rows.quiet).toEqual({
      available: true,
      keepers: 1,
      quorum: 1,
      solo: true,
      lock_s: 3600,
      floor: "device_bound",
      signers: [{ keeper_id: K1, credential_ids: [k1Strong.credential_id] }],
    });

    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(s),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB ? K2 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
      quietBasis: () => Promise.resolve(BASIS),
    };

    const res = await h.post(
      ALICE,
      "/authority/policy.change/draft",
      { key: "rules.shadow_days", op: "set", v: "8", note: "Longer shadow." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    expect(res.body).toContain(REVIEW_WORDS.keepers(1));
    expect(res.body).not.toContain(REVIEW_WORDS.keepers(2));
    expect(res.body).toContain("Waits 1 hour, then takes effect.");

    const match = new RegExp(`href="https://${SIGN_HOST.replaceAll(".", "\\.")}/warrant#([A-Za-z0-9_-]+)"`).exec(
      res.body,
    );
    if (match?.[1] === undefined) throw new Error("missing signer warrant link");
    const link = JSON.parse(Buffer.from(match[1], "base64url").toString("utf8")) as {
      readonly body: string;
      readonly facts: Record<string, unknown>;
      readonly credentials: readonly { readonly id: string; readonly key_class: string }[];
    };
    expect(link.facts).toMatchObject({
      class: "quiet",
      keepers: 1,
      quorum: 1,
      solo: true,
      lock_row: "quiet",
      signer_key_class: "device_bound",
    });
    expect(link.credentials).toEqual([{ id: k1Strong.credential_id, key_class: "device_bound" }]);

    // Open the actual Signer warrant page on the link's fragment and verify quorum 1, solo and 1-hour wait.
    const parsedBody = JSON.parse(link.body) as { readonly instance_id: string };
    const pageHtml = signerPage({
      page: "warrant",
      nonce: "bm9uY2U=",
      consoleOrigin: `https://${HOST}`,
      instanceId: parsedBody.instance_id || INSTANCE,
      signingHostname: SIGN_HOST,
    });
    const tab = openPage(pageHtml, { hash: match[1], hostname: SIGN_HOST, now: draftedAt(link.body) });
    await tab.until("warrant rendered", () => tab.root.all("section").some((x) => x.className.includes("warrant")));
    const quorumText = tab.root.all("p").find((x) => x.className.split(" ").includes("quorum"))?.textContent ?? "";
    const lockText = tab.root.all("p").find((x) => x.className.split(" ").includes("lock"))?.textContent ?? "";
    expect(quorumText).toBe("Approvals needed: 1, yours.");
    expect(lockText).toContain("Its standard wait is 1 hour after the last approval");
    expect(lockText).toContain("because you are the only approver");

    // Submitting the change signed by the first approver's device_bound key locks on 1 signature for 1 hour in fold().
    const placed = change(L, k1Strong, { key: "rules.shadow_days", op: "set", value: 8 }, 7);
    expect(decisionOf(fold(L.input(), L.now()), placed)).toMatchObject({
      status: "locked",
      need: 1,
      solo: true,
      lock_s: 3600,
    });
  });

  it("enforces signer floor eligibility and frozen strong keys in scenarios (a) frozen sole keeper and (b) synced second keeper", () => {
    // Scenario (a): sole keeper's device_bound key is frozen while their synced spare remains live.
    const La = new Ledger();
    const strongA = newKey(K1);
    const spareA = newKey(K1, true);
    La.genesis([strongA, spareA], undefined, {
      policy: [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }],
    });
    La.put(
      "credential.freeze",
      K1,
      { credential_id: strongA.credential_id, reason: "suspect" },
      { key: spareA, link: "anchor" },
    );
    La.wait(MIN);
    const sa = fold(La.input(), La.now());
    const waitsA = sa.change_waits;
    if (waitsA === undefined) throw new Error("missing change_waits");
    expect(waitsA.rows.restraint).toMatchObject({
      available: true,
      floor: "synced",
      signers: [{ keeper_id: K1, credential_ids: [spareA.credential_id] }],
    });
    for (const r of ["loud", "quiet", "access", "root", "root.long", "assurance.long", "assurance.away_end"] as const) {
      expect(waitsA.rows[r], r).toEqual({
        available: false,
        reason: "below_floor",
        until_ms: null,
        keepers: 1,
        floor: "device_bound",
        signers: [],
      });
      expect(
        draftWait(waitsA, {
          row: r,
          cls: r === "loud" || r === "quiet" || r === "access" ? r : "root",
          author: K1,
          at_ms: La.t,
          quiet: null,
        }),
      ).toBeNull();
      expect(
        judgeDraftWait(waitsA, {
          row: r,
          cls: r === "loud" || r === "quiet" || r === "access" ? r : "root",
          author: K1,
          at_ms: La.t,
          quiet: null,
        }),
      ).toEqual({ ok: false, reason: "below_floor", until_ms: null, floor: "device_bound" });
    }
    expect(draftPolicyChange(sa, draft({ key: "rules.shadow_days", op: "set", value: 6 }), new Date(La.t))).toEqual({
      ok: false,
      refusal: "below_floor",
    });
    expect(
      draftPolicyChange(
        sa,
        draft({ key: "assurance.key_floor.authority", op: "set", value: "synced" }),
        new Date(La.t),
      ),
    ).toEqual({ ok: false, refusal: "below_floor" });
    const restraintDraftA = draftPolicyChange(
      sa,
      draft({ key: "llm.enabled", op: "set", value: false }),
      new Date(La.t),
    );
    if (!restraintDraftA.ok) throw new Error(restraintDraftA.refusal);
    expect(restraintDraftA.policy.draft.credentials).toEqual([{ id: spareA.credential_id, key_class: "synced" }]);
    // fold() refuses lowering the floor with spareA (`below_floor`) and admits restraint with spareA.
    const refusedLower = La.put(
      "policy.change",
      K1,
      {
        change: { key: "assurance.key_floor.authority", op: "set", value: "synced" },
        effect: {
          class: "root",
          before_sha256: valueSha256("device_bound"),
          after_sha256: valueSha256("synced"),
        },
        reason: "Try lower while frozen.",
      },
      { key: spareA, lm: La.t, refused: true },
    );
    const admittedRestraint = La.put(
      "policy.change",
      K1,
      {
        change: { key: "llm.enabled", op: "set", value: false },
        effect: { class: "restraint", before_sha256: valueSha256(true), after_sha256: valueSha256(false) },
        reason: "Pause model.",
      },
      { key: spareA, lm: La.t, link: "anchor" },
    );
    const afterA = fold(La.input(), La.now());
    expect(afterA.refused.find((r) => r.body_sha256 === refusedLower.body_sha256)?.reason).toBe("below_floor");
    expect(decisionOf(afterA, admittedRestraint)?.status).toBe("applied");

    // Scenario (b): two approvers under device_bound floor; the first holds device_bound + synced, the second synced only.
    const Lb = new Ledger();
    const k1Strong = newKey(K1);
    const k1Spare = newKey(K1, true);
    const k2Synced = newKey(K2, true);
    Lb.genesis([k1Strong, k1Spare], undefined, {
      policy: [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }],
    });
    const inv = invite(Lb, k1Strong, K2, "Bea");
    Lb.wait(DAY + 10 * MIN);
    const acc = Lb.enrolling("keeper.accept", K2, Ledger.ref(inv), [k2Synced]);
    Lb.put(
      "keeper.confirm",
      K1,
      { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(k2Synced.spki, "base64url"))] },
      { key: k1Strong },
    );
    Lb.wait(3 * DAY + 10 * MIN);
    const sb = fold(Lb.input(), Lb.now());
    const waitsB = sb.change_waits;
    if (waitsB === undefined) throw new Error("missing change_waits");
    // The first approver drafts loud offering only k1Strong; the second is refused across draftWait, draftAuthority, draftPolicyChange and policyWarrantFromBody.
    const k1Loud = draftPolicyChange(sb, draft({ key: "rules.shadow_days", op: "set", value: 6 }), new Date(Lb.t));
    if (!k1Loud.ok) throw new Error(k1Loud.refusal);
    expect(k1Loud.policy.draft.credentials).toEqual([{ id: k1Strong.credential_id, key_class: "device_bound" }]);
    expect(draftWait(waitsB, { row: "loud", cls: "loud", author: K2, at_ms: Lb.t, quiet: null })).toBeNull();
    expect(judgeDraftWait(waitsB, { row: "loud", cls: "loud", author: K2, at_ms: Lb.t, quiet: null })).toEqual({
      ok: false,
      reason: "below_floor",
      until_ms: null,
      floor: "device_bound",
    });
    expect(
      draftAuthority(
        sb,
        {
          kind: "policy.change",
          cls: "loud",
          fields: JSON.stringify({
            change: { key: "rules.shadow_days", op: "set", value: 6 },
            effect: { class: "loud", before_sha256: valueSha256(7), after_sha256: valueSha256(6) },
            reason: "Tune.",
          }),
          note: "Tune.",
          actor: K2,
        },
        new Date(Lb.t),
      ),
    ).toEqual({ ok: false, refusal: "below_floor" });
    expect(
      draftPolicyChange(sb, { ...draft({ key: "rules.shadow_days", op: "set", value: 6 }), actor: K2 }, new Date(Lb.t)),
    ).toEqual({ ok: false, refusal: "below_floor" });
    // Forging the second approver as actor on the drafted body is also refused by policyWarrantFromBody with below_floor.
    const forgedK2Body = JSON.stringify({ ...JSON.parse(k1Loud.policy.draft.text), actor: K2 });
    expect(policyWarrantFromBody(sb, forgedK2Body, new Date(Lb.t))).toEqual({ ok: false, refusal: "below_floor" });
    // The second approver can still draft and sign restraint, while fold() refuses their loud signature with below_floor.
    const k2Restraint = draftPolicyChange(
      sb,
      { ...draft({ key: "llm.enabled", op: "set", value: false }), actor: K2 },
      new Date(Lb.t),
    );
    expect(k2Restraint.ok).toBe(true);
    const k2LoudPlaced = Lb.put(
      "policy.change",
      K2,
      {
        change: { key: "rules.shadow_days", op: "set", value: 6 },
        effect: { class: "loud", before_sha256: valueSha256(7), after_sha256: valueSha256(6) },
        reason: "Tune.",
      },
      { key: k2Synced, lm: Lb.t, refused: true },
    );
    const k2RestraintPlaced = Lb.put(
      "policy.change",
      K2,
      {
        change: { key: "llm.enabled", op: "set", value: false },
        effect: { class: "restraint", before_sha256: valueSha256(true), after_sha256: valueSha256(false) },
        reason: "Pause model.",
      },
      { key: k2Synced, lm: Lb.t, link: "anchor" },
    );
    const afterB = fold(Lb.input(), Lb.now());
    expect(afterB.refused.find((r) => r.body_sha256 === k2LoudPlaced.body_sha256)?.reason).toBe("below_floor");
    expect(decisionOf(afterB, k2RestraintPlaced)?.status).toBe("applied");
  });

  it("reports census_drop_unavailable and its end time across Settings, deployerWait, draftPolicyChange and the scope API inside the window, and restores solo waits after", async () => {
    const { L, a } = twoKeepers();
    const rm = L.put("keeper.remove", K1, { keeper_id: K2, reason: "left" }, { key: a });
    L.wait(3 * DAY + HOUR);
    const inside = fold(L.input(), L.now());
    const dropEffectiveAt = decisionOf(inside, rm)?.effective_at;
    if (dropEffectiveAt === undefined) throw new Error("expected keeper.remove to be applied");
    const untilMs = dropEffectiveAt + 7 * DAY;
    const untilText = timeWords(untilMs);
    const waitsInside = inside.change_waits;
    if (waitsInside === undefined) throw new Error("missing change_waits");

    expect(waitsInside.rows.restraint).toMatchObject({ available: true, lock_s: 0, solo: false });
    expect(waitsInside.rows.loud).toMatchObject({ available: true, lock_s: 0, solo: false });
    const pairRows: readonly ChangeWaitRowId[] = [
      "quiet",
      "access",
      "root",
      "root.long",
      "assurance.long",
      "assurance.away_end",
    ];
    for (const r of pairRows) {
      expect(waitsInside.rows[r], r).toEqual({
        available: false,
        reason: "census_drop_unavailable",
        until_ms: untilMs,
        keepers: 1,
        floor: "synced",
        signers: [],
      });
    }

    // Settings (changeWaits + rendered pages) and deployerWait state unavailability and the exact end time.
    const shadowWords = changeWaits(inside, ME, "rules.shadow_days") ?? "";
    expect(shadowWords).toContain(WAIT_WORDS.clause_at_once(WAIT_WORDS.wait_kind.loud));
    expect(shadowWords).toContain(WAIT_WORDS.clause_census_drop(WAIT_WORDS.wait_kind.quiet, untilText));
    const rootWords = changeWaits(inside, ME, "agents.allow_global_profile") ?? "";
    expect(rootWords).toBe(
      `${WAIT_WORDS.before_review_prefix}${WAIT_WORDS.clause_census_drop(WAIT_WORDS.wait_kind["root.long"], untilText)}.`,
    );
    expect(deployerWait(inside)).toBe(WAIT_WORDS.deployer_census_drop(untilText));

    const h = await settingsHarness(L, inside);
    const deployerPage = await h.get(ALICE, "/settings/change/allowlists.deployer_principals");
    expect(deployerPage.status).toBe(200);
    expect(deployerPage.body).toContain(WAIT_WORDS.deployer_census_drop(untilText));
    const profilePage = await h.get(ALICE, "/settings/change/agents.allow_global_profile");
    expect(profilePage.body).toContain(WAIT_WORDS.clause_census_drop(WAIT_WORDS.wait_kind["root.long"], untilText));

    // draftPolicyChange and POST /authority/policy.change/draft refuse with census_drop_unavailable and end time.
    expect(
      draftPolicyChange(
        inside,
        { ...draft({ key: "rules.shadow_days", op: "set", value: 8 }), basis: BASIS },
        new Date(L.t),
      ),
    ).toEqual({ ok: false, refusal: "census_drop_unavailable" });
    const draftRes = await h.post(
      ALICE,
      "/authority/policy.change/draft",
      { key: "agents.allow_global_profile", op: "set", v: "true", note: "Turn on." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(draftRes.status).toBe(422);
    expect(draftRes.body).toContain(WAIT_WORDS.census_drop_refused(untilText));

    // Scope API (`judgeDraftWait` / `draftLockSeconds` / `draftWait`) reports census_drop_unavailable + until_ms.
    for (const [row, cls] of [
      ["quiet", "quiet"],
      ["access", "access"],
    ] as const) {
      expect(
        judgeDraftWait(waitsInside, { row, cls, key: "scope.regions", author: K1, at_ms: L.t, quiet: null }),
      ).toEqual({
        ok: false,
        reason: "census_drop_unavailable",
        until_ms: untilMs,
        floor: "synced",
      });
      expect(
        draftWait(waitsInside, { row, cls, key: "scope.regions", author: K1, at_ms: L.t, quiet: null }),
      ).toBeNull();
      expect(
        draftLockSeconds(waitsInside, { row, cls, key: "scope.regions", author: K1, at_ms: L.t, quiet: null }),
      ).toBeNull();
    }

    // Advance past the 7-day window: all six solo pair-class rows become available again.
    L.wait(7 * DAY);
    const after = fold(L.input(), L.now());
    const waitsAfter = after.change_waits;
    if (waitsAfter === undefined) throw new Error("missing change_waits after window");
    for (const r of pairRows) {
      expect(waitsAfter.rows[r], r).toMatchObject({ available: true, keepers: 1, quorum: 1, solo: true });
    }
    expect(changeWaits(after, ME, "agents.allow_global_profile")).toContain("waits 1 day");
    expect(changeWaits(after, ME, "agents.allow_global_profile")).not.toContain("unavailable");
    expect(deployerWait(after)).toBe(WAIT_WORDS.deployer_add(1, "1 hour"));
    const draftedAfter = draftPolicyChange(
      after,
      { ...draft({ key: "rules.shadow_days", op: "set", value: 8 }), basis: BASIS },
      new Date(L.t),
    );
    expect(draftedAfter.ok && draftedAfter.policy.words).toContain("Waits 1 hour, then takes effect.");
    expect(
      judgeDraftWait(waitsAfter, {
        row: "access",
        cls: "access",
        key: "scope.regions",
        author: K1,
        at_ms: L.t,
        quiet: null,
      }),
    ).toMatchObject({ ok: true, solo: true, lock_s: 3600 });
  });

  it("uses 'While away mode is on' during away mode and post-away hold wording after away_until has passed", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const back = L.t + 2 * DAY;
    change(L, a, { key: "assurance.away_until", op: "set", value: iso(back) }, null, L.t);
    const facts = { first_complete_ms: L.t - HOUR, runs: [{ run_id: RUN, at_ms: L.t - MIN, critical: false }] };

    // While away mode is on (`L.t < back`).
    const duringAway = fold(L.input({ run_facts: facts }), L.now());
    const holdUntil = back + 12 * HOUR;
    expect(duringAway.change_waits).toMatchObject({ away_now: true, away_hold_until_ms: holdUntil });
    const duringWords = changeWaits(duringAway, ME, "allowlists.known_external_accounts") ?? "";
    expect(duringWords).toContain(
      `While away mode is on, making Warden quieter does not take effect before ${timeWords(holdUntil)}.`,
    );

    // After `away_until` has passed (`back < L.t < back + 12h`): post-away hold is still active, away mode is over.
    L.wait(2 * DAY + HOUR);
    const postAway = fold(L.input({ run_facts: facts }), L.now());
    expect(postAway.change_waits).toMatchObject({ away_now: false, away_hold_until_ms: holdUntil });
    const postWords = changeWaits(postAway, ME, "allowlists.known_external_accounts") ?? "";
    expect(postWords).toContain(
      `Away mode keeps making Warden quieter from taking effect before ${timeWords(holdUntil)}.`,
    );
    expect(postWords).not.toContain("While away mode is on");

    // Review and fold() also hold a first-week quiet change signed during the post-away hold until `holdUntil`.
    const entry = { id: "999999999999", reason: "Vendor audit account.", expires: iso(L.t + 20 * DAY) };
    const review = draftPolicyChange(
      postAway,
      {
        change: { key: "allowlists.known_external_accounts", op: "add", value: entry },
        expires: iso(L.t + 14 * DAY),
        ceiling: 1,
        basis: { run_id: RUN, report_hash: "d".repeat(64), quiets: ["7Hx2abcdEF"], quiets_total: 1 },
        note: "Vendor audit.",
        actor: K1,
      },
      new Date(L.t),
    );
    expect(review.ok ? review.policy.words : review.refusal).toContain(WAIT_WORDS.held_away(timeWords(holdUntil)));
    const placed = L.put(
      "policy.change",
      K1,
      {
        change: { key: "allowlists.known_external_accounts", op: "add", value: entry },
        effect: {
          class: "quiet",
          before_sha256: valueSha256([]),
          after_sha256: valueSha256([entry]),
          basis: { run_id: RUN, report_hash: "d".repeat(64) },
          quiets: ["7Hx2abcdEF"],
          quiets_total: 1,
          ceiling: 1,
        },
        reason: "Vendor audit.",
        expires: iso(L.t + 14 * DAY),
      },
      { key: a, lm: L.t },
    );
    expect(decisionOf(fold(L.input({ run_facts: facts }), L.now()), placed)?.effective_at).toBe(holdUntil);
  });
});
