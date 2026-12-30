import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { FLOORS } from "../../authority/kernel/classes.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { fold } from "../../authority/kernel/fold.js";
import { evaluateChange, POLICY_DEFAULTS, type PolicyChange, policyRow } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { RUN_ID as BOARD_RUN_ID } from "../../model/__fixtures__/samples.js";
import { emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/html-escape.js";
import { ulid } from "../../run/lifecycle.js";
import { fillDraftForm, fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import {
  ACCOUNT,
  DAY,
  INSTANCE,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  ORIGIN,
  RP_ID,
} from "../../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../../testing/authority-run.js";
import { ALICE, consoleHarness, HIGH, seedBoard } from "../__fixtures__/signing.js";
import { newestRunBasis } from "../command.js";
import { settingsBody } from "../pages/settings/index.js";
import { accountsPicker } from "../pages/settings/watching.js";
import {
  EFFECT_REFUSAL_WORDS,
  SCAN_FIRST_WORDS,
  SCOPE_FORM_WORDS,
  settingHeadline,
  WAIT_WORDS,
} from "../words/settings.js";
import { dateTimeWords } from "../words/when.js";
import { SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import { policyForm, renderPolicyForm } from "./policy-form.js";
import { scopeEffectOf } from "./scope-effect.js";

vi.mock("../../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const K1 = keeperId(1);
const K2 = keeperId(2);
const OWN = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/platform-hub`;
const EU = "arn:aws:eks:eu-west-1:123456789012:cluster/prod-eu";
const SPOKE = "2".repeat(12);
const RUN_ID = "run-01";
const REPORT_HASH = "a".repeat(64);
const hex = (b: Buffer) => createHash("sha256").update(b).digest("hex");

const row = (key: string) => {
  const r = policyRow(key);
  if (r === null) throw new Error(key);
  return r;
};

function installFacts(L: Ledger) {
  return {
    signing_rp_id: RP_ID,
    signing_origin: ORIGIN,
    console_origin: "https://console.wd.example.test",
    authority_bucket: L.bucket,
    release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 },
    params: [],
    accepted_gaps: [],
    hub: { account_id: ACCOUNT, home_region: "us-east-1", cluster_arn: OWN, install_id: INSTANCE },
  };
}

function runFactsAt(L: Ledger) {
  return { first_complete_ms: L.t - MIN, runs: [{ run_id: RUN_ID, at_ms: L.t - MIN, critical: false }] };
}

function licensedLedger(
  opts: { withWitness?: boolean; unlicensed?: boolean; key?: Key; policy?: readonly Json[] } = {},
) {
  const L = new Ledger();
  const a = opts.key ?? newKey(K1);
  L.genesis([a], undefined, {
    ...(opts.unlicensed
      ? {}
      : { license: testLicense({ hub: ACCOUNT, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch"] }) }),
    install: installFacts(L),
    ...(opts.policy === undefined ? {} : { policy: [...opts.policy] }),
    ...(opts.withWitness
      ? {
          witness: {
            account_id: ACCOUNT,
            region: "eu-west-1",
            checkpoint_spki: L.witnessSpki(),
            notice_policy_sha256: "d".repeat(64),
          },
        }
      : {}),
  });
  L.wait(10 * MIN);
  return { L, a };
}

function addSecondKeeper(L: Ledger, k1Key: Key, k2Key: Key) {
  const inv = L.put(
    "keeper.invite",
    K1,
    {
      person: { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" },
      expires: formatUtcSeconds(L.t + 6 * DAY),
    },
    { key: k1Key },
  );
  L.wait(DAY + 10 * MIN);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [k2Key]);
  L.put(
    "keeper.confirm",
    K1,
    { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(k2Key.spki, "base64url"))] },
    { key: k1Key },
  );
  L.wait(3 * DAY + 10 * MIN);
}

const labelOf = (doc: string, needle: string) => {
  const at = doc.indexOf(needle);
  return at < 0 ? "" : doc.slice(at, doc.indexOf("</label>", at));
};
const effectOf = (doc: string, needle: string) =>
  /data-effect="(\w+)">([^<]*)</.exec(labelOf(doc, needle))?.slice(1) ?? [];

describe("scope-form waits and admission from the kernel fold", () => {
  it("shows the signed solo lock when assurance.solo_locks is longer than 1 hour", () => {
    const { L, a } = licensedLedger();
    const lockChange = { key: "assurance.solo_locks", op: "set" as const, subject: "quiet", value: 2 * 3600 };
    const v = evaluateChange(lockChange, POLICY_DEFAULTS["assurance.solo_locks"] ?? null, { at_ms: L.t as never });
    if (!v.ok) throw new Error(v.reason);
    const placed = L.put(
      "policy.change",
      K1,
      {
        change: v.change as unknown as Json,
        effect: { class: v.class, before_sha256: v.before_sha256, after_sha256: v.after_sha256 },
        reason: "Longer solo quiet lock.",
      },
      { key: a, link: "anchor" },
    );
    L.wait(MIN);
    const state = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    expect(state.refused.filter((r) => r.body_sha256 === placed.body_sha256)).toEqual([]);
    const html = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "c",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(state, K1, L.t),
        },
      },
    );
    expect(effectOf(html, `value="${EU}"`)).toEqual([
      "quiet",
      "Narrows what Warden watches: needs an end date, and waits 2 hours after the last approval.",
    ]);
  });

  it("shows the past-cap wait and cap words once the approver has used today's unlocked count", () => {
    const { L, a } = licensedLedger();
    const cap = FLOORS.assurance.unlocked_caps.authority.default;
    for (let i = 0; i < cap; i++) {
      const before = i === 0 ? (POLICY_DEFAULTS["scan.interval_seconds"] ?? null) : 86_400 - i * 60;
      const ch = { key: "scan.interval_seconds", op: "set" as const, value: 86_400 - (i + 1) * 60 };
      const v = evaluateChange(ch, before, { at_ms: L.t as never });
      if (!v.ok) throw new Error(`${i}: ${v.reason}`);
      L.put(
        "policy.change",
        K1,
        {
          change: v.change as unknown as Json,
          effect: { class: v.class, before_sha256: v.before_sha256, after_sha256: v.after_sha256 },
          reason: `Cap step ${i}.`,
        },
        { key: a },
      );
      L.wait(MIN);
    }
    const state = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    expect(state.refused).toEqual([]);
    const html = renderPolicyForm(
      policyForm(row("scope.regions")),
      { mode: "only", regions: ["us-east-1"] },
      {
        intent: "t",
        id: "r",
        choices: {
          items: [
            { value: "us-east-1", label: "us-east-1", fixed: true },
            { value: "eu-west-1", label: "eu-west-1" },
          ],
          effect: scopeEffectOf(state, K1, L.t),
        },
      },
    );
    expect(effectOf(html, 'value="eu-west-1"')).toEqual([
      "loud",
      escHtml(
        `Widens what Warden watches: in effect 1 hour after the last approval. ${SCOPE_FORM_WORDS.effect.capped}`,
      ),
    ]);
  });

  it("shows the scope_holds_live refusal when unticking a cluster while holds may be live, never Narrows... waits", () => {
    const { L } = licensedLedger();
    const base = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    const defended = { ...base, genesis_defend: { classes: [], effective: true } };
    const html = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "h",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(defended, K1, L.t),
        },
      },
    );
    expect(effectOf(html, `value="${EU}"`)).toEqual(["refused", EFFECT_REFUSAL_WORDS.scope_holds_live]);
    expect(labelOf(html, `value="${EU}"`)).not.toContain("Narrows");
    expect(labelOf(html, `value="${EU}"`)).not.toContain("waits");
  });

  it("refuses widening and narrowing on an unlicensed install instead of claiming in effect or waits", () => {
    const { L } = licensedLedger({ unlicensed: true });
    const state = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    const html = renderPolicyForm(
      policyForm(row("scope.regions")),
      { mode: "only", regions: ["us-east-1"] },
      {
        intent: "t",
        id: "u",
        choices: {
          items: [
            { value: "us-east-1", label: "us-east-1", fixed: true },
            { value: "eu-west-1", label: "eu-west-1" },
          ],
          effect: scopeEffectOf(state, K1, L.t),
        },
      },
    );
    expect(effectOf(html, 'value="eu-west-1"')).toEqual(["refused", escHtml(EFFECT_REFUSAL_WORDS.unlicensed)]);
    expect(labelOf(html, 'value="eu-west-1"')).not.toContain("in effect");
  });

  it("refuses narrowing before the first complete full scan while admitting widening", () => {
    const { L } = licensedLedger();
    const preScan = fold(L.input(), L.now());
    const html = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "b",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(preScan, K1, L.t),
        },
      },
    );
    expect(effectOf(html, `value="${EU}"`)).toEqual(["refused", escHtml(EFFECT_REFUSAL_WORDS.basis_unavailable)]);
    expect(effectOf(html, 'value="all"')[0]).toBe("access");
  });

  it("refuses when the row is unavailable after an approver removal, naming the until time", () => {
    const { L, a } = licensedLedger();
    const b = newKey(K2);
    addSecondKeeper(L, a, b);
    L.put("keeper.remove", K1, { keeper_id: K2, reason: "left" }, { key: a });
    L.wait(3 * DAY + 3600_000);
    const state = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    const untilMs =
      state.change_waits?.rows.access.available === false ? state.change_waits.rows.access.until_ms : null;
    if (untilMs === null || untilMs === undefined) throw new Error("expected census_drop_unavailable until_ms");
    const html = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "d",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(state, K1, L.t),
        },
      },
    );
    const expected = escHtml(WAIT_WORDS.census_drop_refused(dateTimeWords(untilMs)));
    expect(effectOf(html, 'value="all"')).toEqual(["refused", expected]);
    expect(effectOf(html, `value="${EU}"`)).toEqual(["refused", expected]);
  });

  it("refuses a below-floor signer with below_floor and a keeper whose only key is frozen with credential_frozen", () => {
    const { L, a } = licensedLedger({
      key: newKey(K1),
      policy: [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }],
    });
    const bSynced = newKey(K2, true);
    addSecondKeeper(L, a, bSynced);
    const state = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    const forK2 = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "bf",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(state, K2, L.t),
        },
      },
    );
    expect(effectOf(forK2, 'value="all"')).toEqual(["refused", escHtml(EFFECT_REFUSAL_WORDS.below_floor)]);
    expect(labelOf(forK2, 'value="all"')).not.toContain("in effect");

    // When a second approver holds a live device_bound key and the first approver's only passkey is frozen, the first approver sees credential_frozen, not below_floor.
    const L2 = new Ledger();
    const k1Key = newKey(K1);
    const k2Strong = newKey(K2);
    L2.genesis([k1Key], undefined, {
      license: testLicense({ hub: ACCOUNT, issued: L2.t - DAY, expires: L2.t + 300 * DAY, features: ["watch"] }),
      install: installFacts(L2),
    });
    L2.wait(10 * MIN);
    addSecondKeeper(L2, k1Key, k2Strong);
    L2.put(
      "credential.freeze",
      K2,
      { credential_id: k1Key.credential_id, reason: "suspect" },
      { key: k2Strong, link: "anchor" },
    );
    L2.wait(MIN);
    const frozenState = fold(L2.input({ run_facts: runFactsAt(L2) }), L2.now());
    expect(frozenState.change_waits?.rows.access.available).toBe(true);
    const forFrozenK1 = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "fr",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(frozenState, K1, L2.t),
        },
      },
    );
    expect(effectOf(forFrozenK1, 'value="all"')).toEqual(["refused", escHtml(EFFECT_REFUSAL_WORDS.credential_frozen)]);
  });

  it("states solo away holds (away_until + 12h), solo Witness-notice starts, and multi-keeper quorum", () => {
    const { L, a } = licensedLedger({ withWitness: true });
    const awayUntil = L.t + 3 * DAY;
    const awayIso = formatUtcSeconds(awayUntil);
    const av = evaluateChange(
      { key: "assurance.away_until", op: "set", value: awayIso },
      POLICY_DEFAULTS["assurance.away_until"] ?? null,
      { at_ms: L.t as never },
    );
    if (!av.ok) throw new Error(av.reason);
    L.put(
      "policy.change",
      K1,
      {
        change: av.change as unknown as Json,
        effect: { class: av.class, before_sha256: av.before_sha256, after_sha256: av.after_sha256 },
        reason: "Away for three days.",
      },
      { key: a, link: "anchor" },
    );
    L.wait(MIN);
    const state = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    const holdWords = WAIT_WORDS.held_away(dateTimeWords(awayUntil + 12 * 3600_000));
    const html = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "aw",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(state, K1, L.t),
        },
      },
    );
    expect(effectOf(html, 'value="all"')).toEqual([
      "access",
      escHtml(`Widens what Warden watches: waits 1 hour. Counts from the notice sent to the owner. ${holdWords}`),
    ]);
    expect(effectOf(html, `value="${EU}"`)).toEqual([
      "quiet",
      escHtml(
        `Narrows what Warden watches: needs an end date, and waits 1 hour. Counts from the notice sent to the owner. ${holdWords}`,
      ),
    ]);

    // Multi-keeper quorum (2 of 2 once the second approver is confirmed): states Approvals needed: 2 and the 1-hour quiet lock.
    const L2 = new Ledger();
    const k1Key = newKey(K1);
    const k2Key = newKey(K2);
    L2.genesis([k1Key], undefined, {
      license: testLicense({ hub: ACCOUNT, issued: L2.t - DAY, expires: L2.t + 300 * DAY, features: ["watch"] }),
      install: installFacts(L2),
    });
    L2.wait(10 * MIN);
    addSecondKeeper(L2, k1Key, k2Key);
    const twoState = fold(L2.input({ run_facts: runFactsAt(L2) }), L2.now());
    const twoHtml = renderPolicyForm(
      policyForm(row("scope.clusters")),
      { mode: "only", clusters: [EU, OWN] },
      {
        intent: "t",
        id: "mk",
        choices: {
          items: [
            { value: OWN, label: "platform-hub", fixed: true },
            { value: EU, label: "prod-eu" },
          ],
          effect: scopeEffectOf(twoState, K1, L2.t),
        },
      },
    );
    expect(effectOf(twoHtml, 'value="all"')).toEqual([
      "access",
      "Widens what Warden watches: takes effect once 2 approvers have approved.",
    ]);
    expect(effectOf(twoHtml, `value="${EU}"`)).toEqual([
      "quiet",
      "Narrows what Warden watches: needs an end date, and takes effect once 2 approvers have approved.",
    ]);
  });

  it("attaches the kernel effect line to scope.accounts in accountsPicker and Settings > Watching > AWS accounts", () => {
    const { L } = licensedLedger();
    const postScan = fold(L.input({ run_facts: runFactsAt(L) }), L.now());
    const picker = accountsPicker({
      intent: "t",
      id: "s-scope-accounts",
      scope: { mode: "only", accounts: [ACCOUNT, SPOKE] },
      hubAccount: ACCOUNT,
      accounts: [
        { id: ACCOUNT, alias: "hub" },
        { id: SPOKE, alias: "prod" },
      ],
      effect: scopeEffectOf(postScan, K1, L.t),
    });
    expect(effectOf(picker, 'name="mode" value="all"')).toEqual([
      "access",
      "Widens what Warden watches: in effect 1 hour after the last approval.",
    ]);
    expect(effectOf(picker, `value="${SPOKE}"`)).toEqual([
      "quiet",
      "Narrows what Warden watches: needs an end date, and waits 1 hour after the last approval.",
    ]);

    // Through settingsBody (Settings > Watching > AWS accounts), before a complete scan -> basis_unavailable on narrowing.
    const preScan = fold(L.input(), L.now());
    const page = settingsBody({
      state: preScan,
      access: { kind: "keeper", intent: "t", keeper: K1 },
      pendingKeys: new Map(),
      journal: null,
      now_ms: L.t,
      board: null,
      // Settings opens as an index; the row stands on its section's page.
      tab: "watching",
    });
    const accountsRow = /<tr class="setting" id="s-scope-accounts"[\s\S]*?<\/tr>/.exec(page)?.[0] ?? "";
    expect(effectOf(accountsRow, 'name="mode" value="only"')).toEqual([
      "refused",
      escHtml(EFFECT_REFUSAL_WORDS.basis_unavailable),
    ]);
  });

  it("agrees with fold() on admitted vs refused outcome and lock across scope rows and states", () => {
    const cases: {
      name: string;
      build: (seedPolicy?: readonly Json[]) => { L: Ledger; signer: Key; keeper: string; hasBasis: boolean };
    }[] = [
      {
        name: "licensed post-scan solo",
        build: (policy) => {
          const { L, a } = licensedLedger({ ...(policy === undefined ? {} : { policy }) });
          return { L, signer: a, keeper: K1, hasBasis: true };
        },
      },
      {
        name: "unlicensed install",
        build: (policy) => {
          const { L, a } = licensedLedger({ unlicensed: true, ...(policy === undefined ? {} : { policy }) });
          return { L, signer: a, keeper: K1, hasBasis: true };
        },
      },
      {
        name: "before first complete scan",
        build: (policy) => {
          const { L, a } = licensedLedger({ ...(policy === undefined ? {} : { policy }) });
          return { L, signer: a, keeper: K1, hasBasis: false };
        },
      },
      {
        name: "census_drop_unavailable window",
        build: (policy) => {
          const { L, a } = licensedLedger({ ...(policy === undefined ? {} : { policy }) });
          const b = newKey(K2);
          addSecondKeeper(L, a, b);
          L.put("keeper.remove", K1, { keeper_id: K2, reason: "left" }, { key: a });
          L.wait(3 * DAY + 3600_000);
          return { L, signer: a, keeper: K1, hasBasis: true };
        },
      },
      {
        name: "below-floor second keeper",
        build: (policy) => {
          const { L, a } = licensedLedger({
            key: newKey(K1),
            policy: [{ key: "assurance.key_floor.authority", op: "set", value: "device_bound" }, ...(policy ?? [])],
          });
          const bSynced = newKey(K2, true);
          addSecondKeeper(L, a, bSynced);
          return { L, signer: bSynced, keeper: K2, hasBasis: true };
        },
      },
    ];

    const transitions: { key: string; seed?: Json; after: Json }[] = [
      { key: "scope.accounts", after: { mode: "only", accounts: [ACCOUNT] } },
      {
        key: "scope.accounts",
        seed: { mode: "only", accounts: [ACCOUNT] },
        after: { mode: "all", accounts: [] },
      },
      { key: "scope.regions", after: { mode: "only", regions: ["us-east-1"] } },
      {
        key: "scope.regions",
        seed: { mode: "only", regions: ["us-east-1"] },
        after: { mode: "all", regions: [] },
      },
      { key: "scope.clusters", after: { mode: "only", clusters: [OWN] } },
      {
        key: "scope.clusters",
        seed: { mode: "only", clusters: [OWN] },
        after: { mode: "all", clusters: [] },
      },
    ];

    for (const c of cases) {
      for (const t of transitions) {
        const seedPolicy = t.seed === undefined ? undefined : [{ key: t.key, op: "set", value: t.seed }];
        const { L, signer, keeper, hasBasis } = c.build(seedPolicy);
        const foldIn = hasBasis ? L.input({ run_facts: runFactsAt(L) }) : L.input();
        const state = fold(foldIn, L.now());
        const before = (state.policy[t.key] ?? POLICY_DEFAULTS[t.key]) as Json;
        const formVerdict = scopeEffectOf(state, keeper, L.t, { hasBasis })?.(t.key, before, t.after) ?? null;
        if (formVerdict === null) throw new Error(`${c.name} ${t.key}: unexpected null`);
        const formAdmitted = !("refused" in formVerdict);

        // Submit the same change to fold(): without basis when hasBasis is false, with basis when true.
        const change: PolicyChange = { key: t.key, op: "set", value: t.after };
        const ev = evaluateChange(change, before, {
          at_ms: L.t as never,
          scope: {
            hub_account_id: ACCOUNT,
            own_cluster_arn: OWN,
            held_accounts: [],
            held_clusters: [],
          },
        });
        if (!ev.ok) {
          expect(formAdmitted, `${c.name} ${t.key}`).toBe(false);
          continue;
        }
        const effectField: Record<string, Json> = {
          class: ev.class,
          before_sha256: ev.before_sha256,
          after_sha256: ev.after_sha256,
          ...(ev.class === "quiet" && hasBasis ? { basis: { run_id: RUN_ID, report_hash: REPORT_HASH } } : {}),
        };
        const fields: Record<string, Json> = {
          change: ev.change as unknown as Json,
          effect: effectField,
          reason: "Agreement check.",
          ...(ev.class === "quiet" ? { expires: formatUtcSeconds(L.t + 7 * DAY) } : {}),
        };
        const placed = L.put("policy.change", keeper, fields, { key: signer, lm: L.t, created: L.t });
        const afterFold = fold(hasBasis ? L.input({ run_facts: runFactsAt(L) }) : L.input(), L.now());
        const foldRefusal = afterFold.refused.find((r) => r.body_sha256 === placed.body_sha256);
        expect(foldRefusal === undefined, `${c.name} ${t.key}: fold=${foldRefusal?.reason}`).toBe(formAdmitted);
        if (formAdmitted) {
          const dec = afterFold.decisions.find((d) => d.body_sha256 === placed.body_sha256);
          expect(dec?.lock_s, `${c.name} ${t.key} lock_s`).toBe(formVerdict.lock_s);
          expect(dec?.need, `${c.name} ${t.key} quorum`).toBe(formVerdict.quorum);
        }
      }
    }
  });
});

// A full scan that stopped at a limit is still a scan. One read of 416 that stopped early must not make every change of
// Regions impossible, and a refusal must never throw away what the person typed.
describe("a change of Regions, judged by the newest finished scan", () => {
  const PAGE = "/settings/change/scope.regions";
  const DRAFT = "/authority/policy.change/draft";
  const NOT_SAVED = "Warden needs one finished full scan first.";

  const scan = (L: Ledger, state: string): Partial<DashboardInput> => {
    const empty = emptyDashboardInput();
    return {
      run: {
        ...empty.run,
        run_id: BOARD_RUN_ID,
        started: new Date(L.t - 20 * MIN).toISOString(),
        finished: new Date(L.t - 10 * MIN).toISOString(),
        state: state as DashboardInput["run"]["state"],
      },
      coverage: {
        ...empty.coverage,
        receipts: ["us-east-1", "eu-west-1", "ap-south-1"].map((region) => ({
          collector: "s3",
          account: ACCOUNT,
          region,
          ...(region === "ap-south-1" && state !== "COMPLETE"
            ? { status: "FAILED", reason: "Throttled" }
            : { status: "OK" }),
        })),
      },
    };
  };

  /** The console over a licensed install whose newest full scan ended in `state`; null before any scan. */
  async function withScan(state: string | null) {
    const { L } = licensedLedger();
    const h = await consoleHarness(undefined, state === null ? { empty: true } : {});
    h.clock.now = new Date(L.t);
    if (state !== null) await seedBoard(h.state, [HIGH], scan(L, state), h.bucket);
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input({ run_facts: runFactsAt(L) }), L.now())),
      invoke: () => Promise.reject(new Error("nothing is signed here")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      quietBasis: newestRunBasis(h.store),
    };
    h.deps.kube = {
      cronJob: () => Promise.resolve({ schedule: "*/5 * * * *", suspend: false, lastScheduleTime: null }),
      activeJobs: () => Promise.resolve([]),
    };
    const page = await h.get(ALICE, PAGE);
    const typed = fillDraftForm(page.body, "policy.change", {
      "v.mode": "only",
      ...(state === null ? {} : { "v.item": ["eu-west-1"] }),
      note: 'Only where we run "things"',
      expires: new Date(L.t + 20 * DAY).toISOString().slice(0, 16),
    });
    return { L, h, page, typed };
  }

  it.each(["PARTIAL", "DEGRADED"])("reaches the review with a %s scan, which says what was not read", async (state) => {
    const t = await withScan(state);
    expect(t.page.body).not.toContain('data-effect="refused"');
    const res = await t.h.post(ALICE, DRAFT, t.typed);
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Review before you sign");
    expect(res.body).toMatch(
      /Based on the scan of \d+ \w+(?: \d{4})?, \d\d:\d\d UTC\. It finished 2 of 3 reads\. Findings from the missing read are not counted here\./,
    );
  });

  it("names a whole scan by its time alone", async () => {
    const t = await withScan("COMPLETE");
    const res = await t.h.post(ALICE, DRAFT, t.typed);
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Based on the scan of");
    expect(res.body).not.toContain("It finished");
  });

  it.each(["FAILED", "FAILED_POST", null])("asks for a scan after %s and keeps everything typed", async (state) => {
    const t = await withScan(state);
    const res = await t.h.post(ALICE, DRAFT, t.typed);
    expect(res.status).toBe(422);
    const notice = /<div [^>]*data-not-saved[\s\S]*?<\/div>/.exec(res.body)?.[0] ?? "";
    expect(notice).toContain(`Not saved.</strong> ${NOT_SAVED} The next one starts at `);
    expect(notice).toMatch(/starts at \d\d:\d\d UTC(?: tomorrow)?\./);
    // The words are about Regions: nothing here is quieted, and no board is blamed.
    expect(notice).not.toMatch(/quiet|board/i);
    expect(res.body).toContain(`<h1>${settingHeadline("scope.regions")}</h1>`);
    // The form comes back as it was sent, and its link leads to it.
    expect({ ...fillDraftForm(res.body, "policy.change", {}), intent: "" }).toEqual({ ...t.typed, intent: "" });
    const form = /href="#([\w-]+)">the form below</.exec(notice)?.[1];
    expect(res.body).toContain(`id="${form}"`);

    // The button starts a scan, in a tab of its own.
    expect(notice).toContain('target="_blank"');
    const ask = await t.h.post(ALICE, "/runs/request", fillPostForm(res.body, "/runs/request", {}, "Start a scan now"));
    expect(ask.status, ask.body).toBe(200);
    expect(ask.body).toContain(SCAN_FIRST_WORDS.why(settingHeadline("scope.regions")));

    // Forty minutes later that scan has finished, and the same form is good as it stands.
    t.h.clock.now = new Date(t.L.t + 40 * MIN);
    const again = fillDraftForm(res.body, "policy.change", {});
    await seedBoard(t.h.state, [HIGH], scan(t.L, "COMPLETE"), t.h.bucket);
    const done = await t.h.post(ALICE, DRAFT, again);
    expect(done.status, done.body).toBe(200);
    expect(done.body).toContain("Based on the scan of");
  });

  it("leaves the time out when nobody can tell it, and offers no second scan while the first one runs", async () => {
    const t = await withScan(null);
    const noticeNow = async () => {
      const res = await t.h.post(ALICE, DRAFT, t.typed);
      expect(res.status).toBe(422);
      return /<div [^>]*data-not-saved[\s\S]*?<\/div>/.exec(res.body)?.[0] ?? "";
    };
    t.h.deps.kube = { cronJob: () => Promise.resolve(null), activeJobs: () => Promise.resolve([]) };
    const unknown = await noticeNow();
    expect(unknown).toContain(`Not saved.</strong> ${NOT_SAVED}</p>`);
    expect(unknown).toContain("Start a scan now");

    const started = t.L.t - 15 * MIN;
    t.h.deps.kube = {
      cronJob: () => Promise.resolve({ schedule: "*/5 * * * *", suspend: false, lastScheduleTime: null }),
      activeJobs: () => Promise.resolve([{ name: "scan", startTime: new Date(started).toISOString() }]),
    };
    t.h.state.listRuns = () =>
      Promise.resolve([{ run_id: ulid(started) as never, manifest: false, post: false, started: true }]);
    const running = await noticeNow();
    expect(running).toContain(`${NOT_SAVED} One started at ${new Date(started).toISOString().slice(11, 16)} UTC`);
    expect(running).toContain(" and is still running.");
    expect(running).not.toContain("<button");
  });

  it("gives the accounts checklist back with its ticks", async () => {
    const { L, h } = await withScan("FAILED");
    const path = "/settings/accounts/draft";
    const other = "3".repeat(12);
    const accounts = [{ id: SPOKE }, { id: other, alias: "sandbox" }];
    await seedBoard(h.state, [HIGH], { ...scan(L, "FAILED"), accounts }, h.bucket);
    const page = await h.get(ALICE, "/settings/change/scope.accounts");
    const sent = fillPostForm(page.body, path, {
      mode: "except",
      account: [other],
      expires: new Date(L.t + 20 * DAY).toISOString().slice(0, 16),
      note: "Sandbox account.",
    });
    const res = await h.post(ALICE, path, sent, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain(NOT_SAVED);
    const back = fillPostForm(res.body, path, {});
    expect(back).toMatchObject({ mode: "except", account: other, note: "Sandbox account." });
    expect({ ...back, intent: "" }).toEqual({ ...sent, intent: "" });
  });

  it("passes over a failed scan to the last one that finished", async () => {
    const t = await withScan("PARTIAL");
    const store = t.h.store;
    const finished = await store.dashboard();
    if (finished === null) throw new Error("no board");
    const failed = {
      ...finished,
      run: { ...finished.run, run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKZZ" as never, state: "FAILED" as const },
      history: {
        schema_version: 1 as const,
        runs: [
          {
            ...(finished.history.runs[0] as DashboardInput["history"]["runs"][number]),
            run_id: BOARD_RUN_ID,
            started: finished.run.started,
            state: "PARTIAL",
          },
        ],
      },
    };
    store.dashboard = async () => failed;
    const res = await t.h.post(ALICE, DRAFT, t.typed);
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("It finished 2 of 3 reads.");
  });
});
