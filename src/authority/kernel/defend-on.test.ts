import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { decodeExport, encodeExport } from "../../cli/authority.js";
import { defendNow } from "../../console/pages/settings/defend.js";
import { defendEnabled } from "../../gate/apply/consent.js";
import {
  ACCOUNT,
  DAY,
  HOUR,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
} from "../../testing/authority-ledger.js";
import { defendTestLicense, testLicense } from "../../testing/license-keys.js";
import { signPolicy } from "../../testing/policy-change.js";
import { defendAuthority, pauseStands } from "../../verifier/authority.js";
import { warrantCases } from "../__fixtures__/warrant.js";
import { decodeLkg, encodeLkg, foldLkg, lkgOf } from "../lkg.js";
import { defendView } from "../project.js";
import { defendConfig, defendOn, defendPending } from "./defend-on.js";
import { describeWarrant } from "./describe.js";
import { type FoldState, fold } from "./fold.js";
import { A17_READBACK_TAG, a17ReadbackRecord } from "./genesiscarry.js";
import type { Json } from "./strictjson.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// (the authority design's Defend kinds). Defend can be turned on at launch without a Witness: the A17 terminal readback,
// recorded as the hub role's tag and bound to the genesis hash, makes genesis's Defend choice effective; an applied
// defend.enable turns it on after its 1-hour solo wait; defend.settings changes it; defend.disable turns it off, and a
// later defend.enable turns it on again. One predicate serves the gate, the verifier's judge and the console.

const K1 = keeperId(1);
const OTHER = "999988887777";
const KEYSET = "9".repeat(64);
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Admin`;
const ROLE2 = `arn:aws:iam::${ACCOUNT}:role/Ops`;

const choice = (over: Record<string, Json> = {}): Record<string, Json> => ({
  classes: ["identity", "contain"],
  scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`] },
  hold: [{ account_id: ACCOUNT, mode: "account" }],
  release_keyset_sha256: KEYSET,
  settings: { breakglass: [{ arn: ROLE, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
  ...over,
});

function founded(genesisOver: Record<string, Json> = {}): { L: Ledger; a: Key; g: Placed } {
  const L = new Ledger();
  const a = newKey(K1);
  // Defend turns on only with a Defend licence; genesis carries one unless a test says otherwise.
  const g = L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), ...genesisOver });
  return { L, a, g };
}

/** The fold with the hub role's readback tag set to `tag` (absent when undefined). */
function run(L: Ledger, tag?: string | null | "unread", at = 0): FoldState {
  const base = L.input();
  return fold(
    L.input({ commitments: { ...base.commitments, ...(tag === undefined ? {} : { a17_readback: tag }) } }),
    L.now(at),
  );
}

/** The judge's, the gate's and the console's readings of one fold agree with `defendOn`. */
function agree(s: FoldState): boolean {
  const on = defendOn(s);
  const judge = defendAuthority({
    fold: s,
    lkg: null,
    anchor: null,
    kernel_sha256: s.trust.adopted?.kernel_sha256 ?? "",
    defend_marks: new Map(),
    now: { early: s.install === null ? 0 : Date.now(), late: s.install === null ? 0 : Date.now() },
  });
  expect(defendEnabled(s)).toBe(on);
  expect(judge.enablement.state === "enabled").toBe(on);
  expect(defendNow(s, Date.now()).on).toBe(on);
  return on;
}

// Defend ships in every release but turns on only with a Defend licence, in every path the kernel reads.
describe("Defend turns on only with a Defend licence", () => {
  const WATCH_ONLY = {
    license: testLicense({ hub: ACCOUNT, issued: Date.UTC(2026, 9, 1), expires: Date.UTC(2027, 9, 1) }),
  };

  it("accepts an unstaged enable once its pending preparation has been withdrawn", () => {
    const { L, a } = founded();
    const prepare = L.put(
      "defend.enable",
      K1,
      choice({
        defend_deployment: {
          v: 1,
          stage: "prepare",
          plan_id: "1".repeat(64),
          release_sha256: "a".repeat(64),
          deployment_intents_sha256: "2".repeat(64),
          expires: new Date(L.t + HOUR).toISOString().replace(".000Z", "Z"),
        },
      }),
      { key: a },
    );
    const blocked = L.put("defend.enable", K1, choice(), { key: a, refused: true });
    expect(run(L).refused.find((r) => r.body_sha256 === blocked.body_sha256)?.reason).toBe("bad_body");
    L.put("withdraw", K1, Ledger.ref(prepare), { key: a, mailbox: true });
    const next = L.put("defend.enable", K1, choice(), { key: a });
    L.wait(2 * HOUR);
    const state = run(L);
    expect(state.decisions.find((d) => d.body_sha256 === prepare.body_sha256)?.status).toBe("withdrawn");
    expect(state.decisions.find((d) => d.body_sha256 === next.body_sha256)?.status).toBe("applied");
    expect(defendOn(state)).toBe(true);
  });

  it("refuses a defend.enable signed without one, unlicensed, and Defend stays off with nothing waiting", () => {
    for (const over of [{ license: null }, WATCH_ONLY]) {
      const { L, a } = founded(over);
      const enable = L.put("defend.enable", K1, choice(), { key: a });
      L.wait(73 * HOUR);
      const s = run(L);
      expect(s.refused.find((r) => r.body_sha256 === enable.body_sha256)?.reason).toBe("unlicensed");
      expect(agree(s)).toBe(false);
      expect(defendPending(s)).toEqual([]);
    }
  });

  it("rechecks a waiting scope narrowing when Defend is enabled during its hold", () => {
    const { L, a } = founded();
    const change = { key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT] } };
    const scope = { hub_account_id: ACCOUNT, own_cluster_arn: null, held_accounts: [], held_clusters: [] };
    const record = signPolicy(L, a, change, { scope });
    expect(run(L).decisions.find((d) => d.body_sha256 === record.body_sha256)?.status).toBe("locked");
    L.put("defend.enable", K1, choice(), { key: a });
    L.wait(5 * DAY);
    const state = run(L);
    expect(state.decisions.find((d) => d.body_sha256 === record.body_sha256)?.failed).toBe("scope_holds_live");
    expect(state.policy["scope.accounts"]).toBeUndefined();
  });

  it("never puts a genesis choice into effect without one, even with the readback recorded, and says why", () => {
    for (const over of [{ license: null }, WATCH_ONLY]) {
      const { L, g } = founded({ ...over, defend: choice() });
      const s = run(L, a17ReadbackRecord(g.hash) as string);
      expect(s.a17_readback).toBe(true);
      expect(s.genesis_defend).toEqual({ classes: ["identity", "contain"], effective: false });
      expect(agree(s)).toBe(false);
      expect(defendPending(s)).toEqual([{ path: "licence" }]);
      expect(defendNow(s, L.t)).toMatchObject({ on: false, starting: false });
    }
  });

  it("does not turn Defend off when the licence lapses: what it holds ends at its own time", () => {
    const { L, g } = founded({ defend: choice() });
    L.wait(301 * DAY);
    const s = run(L, a17ReadbackRecord(g.hash) as string);
    expect(s.license.state).toBe("expired");
    expect(agree(s)).toBe(true);
  });
});

describe("at once: genesis carries Defend, effective once the A17 readback is recorded (D3-8)", () => {
  it("stays off with no readback and no Witness, and says the readback is what it waits for", () => {
    const { L } = founded({ defend: choice() });
    const s = run(L);
    expect(s.genesis_defend).toEqual({ classes: ["identity", "contain"], effective: false });
    expect(s.a17_readback).toBe(false);
    expect(agree(s)).toBe(false);
    expect(defendPending(s)).toEqual([{ path: "readback" }]);
    expect(defendNow(s, L.t)).toMatchObject({ on: false, starting: true, classes: ["identity", "contain"] });
  });

  it("is on once the readback record for this genesis is on the hub role, with genesis's configuration", () => {
    const { L, g } = founded({ defend: choice() });
    const s = run(L, a17ReadbackRecord(g.hash) as string);
    expect(s.a17_readback).toBe(true);
    expect(s.genesis_defend?.effective).toBe(true);
    expect(agree(s)).toBe(true);
    expect(defendPending(s)).toEqual([]);
    expect(defendConfig(s)).toMatchObject({
      source: "genesis",
      by: null,
      since_ms: g.lm,
      classes: ["identity", "contain"],
      scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: KEYSET,
      breakglass: [{ arn: ROLE, unique_id: "AROAEXAMPLEEXAMPLE01" }],
    });
  });

  it("refuses a forged readback: another genesis's record, any other value, an unread tag, a degraded fold", () => {
    const { L, g } = founded({ defend: choice() });
    const other = founded({ defend: choice() });
    expect(other.g.hash).not.toBe(g.hash);
    for (const tag of [
      a17ReadbackRecord(other.g.hash) as string,
      g.hash,
      "f".repeat(64),
      (a17ReadbackRecord(g.hash) as string).toUpperCase(),
      ` ${a17ReadbackRecord(g.hash)}`,
      "unread" as const,
      null,
    ]) {
      const s = run(L, tag);
      expect(s.genesis_defend?.effective, String(tag)).toBe(false);
      expect(agree(s), String(tag)).toBe(false);
    }
    // A degraded fold (the genesis commitment does not match) holds no Defend, whatever the tag says.
    const base = L.input();
    const degraded = fold(
      L.input({
        commitments: { ...base.commitments, genesis: "e".repeat(64), a17_readback: a17ReadbackRecord(g.hash) },
      }),
      L.now(),
    );
    expect(degraded.degraded).not.toBeNull();
    expect(defendOn(degraded)).toBe(false);
    expect(a17ReadbackRecord("not a hash")).toBeNull();
  });

  it("cannot be made by a console page: no ledger record carries the readback, whatever its body says", () => {
    const { L, a, g } = founded({ defend: choice() });
    const value = a17ReadbackRecord(g.hash) as string;
    L.put("a17.readback", K1, { tag: A17_READBACK_TAG, value }, { key: a, refused: true });
    L.put("a17.readback", K1, { tag: A17_READBACK_TAG, value }, { key: a, mailbox: true });
    L.wait(4 * DAY);
    const s = run(L);
    expect(s.genesis_defend?.effective).toBe(false);
    expect(agree(s)).toBe(false);
  });

  it("does nothing for a genesis that carried no Defend choice", () => {
    const { L, g } = founded();
    const s = run(L, a17ReadbackRecord(g.hash) as string);
    expect(s.genesis_defend).toBeNull();
    expect(agree(s)).toBe(false);
    expect(defendPending(s)).toEqual([]);
  });
});

describe("without a terminal: an applied defend.enable turns Defend on after its wait (D3-8)", () => {
  it("waits its 1 hour alone, says when it takes effect, then turns Defend on with the record's configuration", () => {
    const { L, a } = founded();
    const enable = L.put("defend.enable", K1, choice({ classes: ["exposure"] }), { key: a });
    L.wait(MIN);
    let s = run(L);
    const view = s.decisions.find((d) => d.body_sha256 === enable.body_sha256);
    expect(view).toMatchObject({ kind: "defend.enable", cls: "defend", lock_s: 3600 });
    expect(agree(s)).toBe(false);
    const pending = defendPending(s);
    expect(pending).toEqual([
      {
        path: "enable",
        body_sha256: enable.body_sha256,
        seq: enable.seq,
        apply_at_ms: expect.any(Number),
        // The waiting enable carries its fields, for its notice to the owner address.
        defend: expect.objectContaining({ classes: ["exposure"], release_keyset_sha256: KEYSET }),
      },
    ]);
    const at = (pending[0] as { apply_at_ms: number }).apply_at_ms;
    expect(at).toBeGreaterThanOrEqual(enable.lm + HOUR);
    expect(defendNow(s, L.t)).toMatchObject({ on: false, starting: false, enable_at: at });
    // Ten minutes before the end of the wait it is still off.
    L.wait(at - L.t - 10 * MIN);
    expect(agree(run(L))).toBe(false);
    L.wait(20 * MIN);
    s = run(L);
    expect(agree(s)).toBe(true);
    expect(defendConfig(s)).toMatchObject({ source: "record", by: enable.body_sha256, classes: ["exposure"] });
    expect(defendPending(s)).toEqual([]);
  });

  it("never turns Defend on once canceled", () => {
    const { L, a } = founded();
    const enable = L.put("defend.enable", K1, choice(), { key: a });
    L.put("withdraw", K1, Ledger.ref(enable), { key: a, link: "anchor" });
    L.wait(4 * DAY);
    const s = run(L);
    expect(s.decisions.find((d) => d.body_sha256 === enable.body_sha256)?.status).toBe("withdrawn");
    expect(agree(s)).toBe(false);
    expect(defendPending(s)).toEqual([]);
  });

  it("intersects the signed scope with the watch scope in effect, keeping what was signed", () => {
    const { L, a } = founded({
      policy: [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT] } }],
    });
    const wide = choice({
      scope: {
        accounts: [ACCOUNT, OTHER],
        clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`, `arn:aws:eks:eu-west-1:${OTHER}:cluster/x`],
      },
      hold: [
        { account_id: ACCOUNT, mode: "account" },
        { account_id: OTHER, mode: "account" },
      ],
    });
    L.put("defend.enable", K1, wide, { key: a });
    L.wait(4 * DAY);
    const s = run(L);
    expect(agree(s)).toBe(true);
    expect(defendConfig(s)).toMatchObject({
      scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`] },
      signed_scope: { accounts: [ACCOUNT, OTHER] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
    });
  });

  it("renders every Defend field for the signer and the notice: scope, holds, keyset, break-glass (4.13 rule 4)", () => {
    const sha = (t: string) => createHash("sha256").update(t).digest("hex");
    const c = warrantCases(sha).find((x) => x.kind === "defend.enable");
    if (c === undefined) throw new Error("no case");
    const w = describeWarrant(c.text, c.facts);
    if (!w.ok) throw new Error(w.reason);
    const rows = Object.fromEntries(w.warrant.rows.map((r) => [r.label, r.value]));
    expect(rows.Accounts).toBe("111122223333");
    expect(rows.Clusters).toBe("None");
    expect(rows["Hold mode per account"]).toContain('"mode":"account"');
    expect(rows["Release keyset"]).toBe("9".repeat(64));
    expect(rows["Limits, protected and break-glass identities"]).toContain("AROAEXAMPLEEXAMPLE01");
  });

  it("refuses a body that is not the shape genesis carries", () => {
    const { L, a } = founded();
    const bad = L.put("defend.enable", K1, choice({ classes: ["everything"] }), { key: a, refused: true });
    const extra = L.put("defend.enable", K1, { ...choice(), more: 1 }, { key: a, refused: true });
    const s = run(L);
    expect(s.refused.find((r) => r.body_sha256 === bad.body_sha256)?.reason).toBe("bad_body");
    expect(s.refused.find((r) => r.body_sha256 === extra.body_sha256)?.reason).toBe("bad_body");
    expect(defendOn(s)).toBe(false);
  });
});

describe("defend.settings and defend.disable", () => {
  /** Genesis Defend, read back. */
  function on() {
    const f = founded({ defend: choice() });
    const tag = a17ReadbackRecord(f.g.hash) as string;
    return { ...f, tag };
  }

  it("changes only the fields a settings record names, and only while Defend is on", () => {
    const { L, a, tag } = on();
    const limits = { live_acts: 6, manual_acts_per_hour: 4, renewal_lifetime_s: 86_400 };
    const set = L.put("defend.settings", K1, { limits }, { key: a });
    L.wait(2 * DAY);
    const s = run(L, tag);
    expect(defendConfig(s)).toMatchObject({
      breakglass: [{ arn: ROLE, unique_id: "AROAEXAMPLEEXAMPLE01" }],
      settings: { limits },
      settings_by: [set.body_sha256],
    });
    const bg = L.put(
      "defend.settings",
      K1,
      { breakglass: [{ arn: ROLE2, unique_id: "AROAEXAMPLEEXAMPLE02" }] },
      { key: a },
    );
    L.wait(2 * DAY);
    expect(defendConfig(run(L, tag))).toMatchObject({
      breakglass: [{ arn: ROLE2, unique_id: "AROAEXAMPLEEXAMPLE02" }],
      settings: { limits },
      settings_by: [set.body_sha256, bg.body_sha256],
    });
    // While Defend is off (no readback) the same records change nothing that is on.
    expect(defendConfig(run(L))).toBeNull();
  });

  it("turns Defend off with an applied disable, the judge seeing it disabled (renewals only)", () => {
    const { L, a, tag } = on();
    const off = L.put("defend.disable", K1, {}, { key: a });
    L.wait(HOUR);
    expect(agree(run(L, tag))).toBe(true);
    L.wait(DAY);
    const s = run(L, tag);
    expect(agree(s)).toBe(false);
    expect(s.defend.off_by).toBe(off.body_sha256);
    // The readback is not pending once a keeper turned Defend off.
    expect(defendPending(s)).toEqual([]);
    const judge = defendAuthority({
      fold: s,
      lkg: null,
      anchor: null,
      kernel_sha256: s.trust.adopted?.kernel_sha256 ?? "",
      defend_marks: new Map(),
      now: L.now(),
    });
    expect(judge.enablement.state).toBe("disabled");
  });

  // The ruling (kinds/defend.ts): a disable is not final for the generation. Both ways.
  it("turns Defend on again with a defend.enable that takes effect after the disable", () => {
    const { L, a, tag } = on();
    L.put("defend.disable", K1, {}, { key: a });
    L.wait(2 * DAY);
    expect(agree(run(L, tag))).toBe(false);
    const again = L.put("defend.enable", K1, choice({ classes: ["identity"] }), { key: a });
    // The enable's 1-hour solo lock passes: on again.
    L.wait(HOUR + 10 * MIN);
    const s = run(L, tag);
    expect(agree(s)).toBe(true);
    expect(defendConfig(s)).toMatchObject({ source: "record", by: again.body_sha256, classes: ["identity"] });
    expect(s.defend.off_by).toBeNull();
  });

  it("lets the record that takes effect last decide, whatever order they were signed in", () => {
    const { L, a } = founded();
    L.put("defend.disable", K1, {}, { key: a });
    L.wait(HOUR);
    // Signed after the disable; both wait the 1-hour solo lock, so the enable applies last: on.
    L.put("defend.enable", K1, choice(), { key: a });
    L.wait(2 * DAY);
    expect(agree(run(L))).toBe(true);
    const off = L.put("defend.disable", K1, {}, { key: a });
    L.wait(2 * DAY);
    const s = run(L);
    expect(agree(s)).toBe(false);
    expect(s.defend.off_by).toBe(off.body_sha256);
  });

  it("ranks genesis before every record: a disable applied before the readback is recorded keeps Defend off", () => {
    const { L, a, tag } = on();
    L.put("defend.disable", K1, {}, { key: a });
    L.wait(2 * DAY);
    expect(agree(run(L, tag))).toBe(false);
    expect(agree(run(L))).toBe(false);
  });
});

// (WIRING-AUDIT): Settings › Defend's Resume is a record the kernel reads. Before this, every `defend.resume` was
// refused `kind_not_in_kernel`, so no pause could end but by its lapse or a countermand.
describe("defend.resume ends a keeper's pause", () => {
  function onWithPause() {
    const f = founded({ defend: choice() });
    const tag = a17ReadbackRecord(f.g.hash) as string;
    f.L.put("defend.pause", K1, { reason: "Hold." }, { key: f.a, link: "anchor" });
    f.L.wait(5 * 60_000);
    return { ...f, tag };
  }
  it("applies after its lock, class defend, and the pause no longer stands", () => {
    const { L, a, tag } = onWithPause();
    expect(pauseStands(run(L, tag), L.now())).toBe(true);
    const r = L.put("defend.resume", K1, {}, { key: a });
    L.wait(2 * HOUR);
    const s = run(L, tag);
    const d = s.decisions.find((x) => x.body_sha256 === r.body_sha256);
    expect(d).toMatchObject({ kind: "defend.resume", cls: "defend", status: "applied" });
    expect(pauseStands(s, L.now())).toBe(false);
    expect(defendView(s, L.now()).paused).toBe(false);
  });

  it("refuses a body that names anything", () => {
    const { L, a, tag } = onWithPause();
    const r = L.put("defend.resume", K1, { why: "x" }, { key: a, refused: true });
    L.wait(2 * HOUR);
    const s = run(L, tag);
    expect(s.refused.find((x) => x.body_sha256 === r.body_sha256)?.reason).toBe("bad_body");
    expect(pauseStands(s, L.now())).toBe(true);
  });
});

describe("a readback-enabled Defend survives the last known good and an export (v1-18kd review 1)", () => {
  function readBack() {
    const f = founded({ defend: choice() });
    const tag = a17ReadbackRecord(f.g.hash) as string;
    const base = f.L.input();
    const input = f.L.input({ commitments: { ...base.commitments, a17_readback: tag } });
    return { ...f, tag, input };
  }

  it("a degraded fold with a held LKG keeps Defend on, with no signature", () => {
    const { L, tag, input } = readBack();
    const now = L.now();
    const clean = fold(input, now);
    expect(defendOn(clean)).toBe(true);
    const lkg = lkgOf(input, clean, now);
    expect(lkg?.commitments.a17_readback).toBe(tag);
    const stored = decodeLkg(encodeLkg(lkg as NonNullable<typeof lkg>), {
      instance_id: (clean.install as NonNullable<FoldState["install"]>).instance_id,
      generation: (clean.install as NonNullable<FoldState["install"]>).generation,
      bucket: input.bucket.name,
    });
    expect(stored?.commitments.a17_readback).toBe(tag);
    L.wait(HOUR);
    // The bucket and the role tags both unreadable: the case the LKG exists for.
    const degraded = {
      ...input,
      hub: null,
      commitments: { genesis: "unread", recovery: "unread", a17_readback: "unread" } as const,
    };
    expect(defendOn(fold(degraded, L.now()))).toBe(false);
    const held = foldLkg(stored as NonNullable<typeof stored>, degraded, L.now());
    expect(held.degraded).toBeNull();
    expect(agree(held)).toBe(true);
    expect(defendConfig(held)?.source).toBe("genesis");
  });

  it("keeps no LKG while the readback tag is unread", () => {
    const { L, input } = readBack();
    const unread = { ...input, commitments: { ...input.commitments, a17_readback: "unread" as const } };
    expect(lkgOf(unread, fold(unread, L.now()), L.now())).toBeNull();
  });

  it("an exported read refolds to the same Defend reading", () => {
    const { L, tag, input } = readBack();
    const now = L.now();
    const back = decodeExport(Buffer.from(encodeExport({ input, now, aws_answers: 1 })));
    expect(back?.input.commitments.a17_readback).toBe(tag);
    expect(defendOn(fold((back as NonNullable<typeof back>).input, now))).toBe(true);
  });
});

describe("protected ids fold as signed deltas (v1-18kd review 2)", () => {
  const A = "AROAEXAMPLEPROTECTA1";
  const B = "AROAEXAMPLEPROTECTB1";
  function judged(s: FoldState, L: Ledger): readonly string[] {
    const v = defendAuthority({
      fold: s,
      lkg: null,
      anchor: null,
      kernel_sha256: s.trust.adopted?.kernel_sha256 ?? "",
      defend_marks: new Map(),
      now: L.now(),
    });
    return v.protected_ids;
  }
  function on() {
    const f = founded({ defend: choice() });
    return { ...f, tag: a17ReadbackRecord(f.g.hash) as string };
  }

  it('add then remove: "Stop protecting A" ends A\'s protection', () => {
    const { L, a, tag } = on();
    L.put("defend.settings", K1, { protected_add: [A] }, { key: a });
    L.wait(2 * DAY);
    expect(judged(run(L, tag), L)).toEqual([A]);
    L.put("defend.settings", K1, { protected_remove: [A] }, { key: a });
    L.wait(2 * DAY);
    const s = run(L, tag);
    expect(defendConfig(s)?.protected).toEqual([]);
    expect(judged(s, L)).toEqual([]);
    expect(defendConfig(s)?.settings).not.toHaveProperty("protected_add");
  });

  it('add then add: "Protect B" keeps A protected, and a repeat adds no duplicate', () => {
    const { L, a, tag } = on();
    L.put("defend.settings", K1, { protected_add: [A] }, { key: a });
    L.wait(2 * DAY);
    L.put("defend.settings", K1, { protected_add: [B, A] }, { key: a });
    L.wait(2 * DAY);
    expect(judged(run(L, tag), L)).toEqual([A, B]);
  });

  it("genesis's own protected ids are the starting list; a record that adds and removes one id leaves it unprotected", () => {
    const { L, a, g } = founded({ defend: choice({ settings: { protected_add: [A] } }) });
    const tag = a17ReadbackRecord(g.hash) as string;
    L.put("defend.settings", K1, { protected_remove: [B], protected_add: [B] }, { key: a });
    L.wait(2 * DAY);
    // Add, then remove, within one record: B ends unprotected; A stays.
    expect(judged(run(L, tag), L)).toEqual([A]);
  });
});
