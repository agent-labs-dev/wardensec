import { describe, expect, it, vi } from "vitest";
import { genesisReadback } from "../../setup/genesis.js";
import {
  ACCOUNT,
  DAY,
  hex,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  ORIGIN,
  RP_ID,
  WITNESS_ACCOUNT,
} from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { canon } from "./canon.js";
import { type FoldState, fold } from "./fold.js";
import { readGenesis } from "./genesis.js";
import {
  a17Proceed,
  a17Readback,
  a17ReadbackRecord,
  GENESIS_CHOICES,
  MAX_POLICY_CHANGES,
  MAX_SETTING_BYTES,
  readbackList,
  witnessMailList,
} from "./genesiscarry.js";
import { seal, sealText } from "./seal.js";
import type { Json } from "./strictjson.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Genesis II: genesis carries the install-day choices (channels, assurance rows, Defend with its settings and
// break-glass identities, egress hosts, the model choice, one co-founder's invite) and each is effective at position 0.
// A genesis Defend choice takes effect only once the Witness has read genesis back (a Witness carried in genesis, or a
// separate Witness's checkpoint naming it), and A17 deploys a write path only after its own terminal readback, which
// stops unless the founder types yes. The readback list is the mail's list.

const K1 = keeperId(1);
const K2 = keeperId(2);
const run = (L: Ledger): FoldState => fold(L.input(), L.now());
const codes = (s: FoldState) => s.alarms.map((a) => a.code);
const fp = (k: Key) => hex(Buffer.from(k.spki, "base64url"));
const KEYSET = "9".repeat(64);
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Admin`;

function witnessField(L: Ledger): Record<string, Json> {
  return {
    account_id: ACCOUNT,
    region: "eu-west-1",
    checkpoint_spki: L.witnessSpki(),
    notice_policy_sha256: "d".repeat(64),
  };
}

const channels = (): Json => [
  { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
  { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
  {
    channel_id: "C-0000000c",
    role: "report",
    kind: "webhook",
    fp: "3".repeat(64),
    format: "chat",
    events: ["run", "alarm"],
  },
];

const defend = (over: Record<string, Json> = {}): Json => ({
  classes: ["identity", "contain"],
  scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`] },
  hold: [{ account_id: ACCOUNT, mode: "account" }],
  release_keyset_sha256: KEYSET,
  settings: { breakglass: [{ arn: ROLE, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
  ...over,
});

/** Every choice; an `over` value of null leaves that choice out. */
const everything = (L: Ledger, over: Record<string, Json> = {}): Record<string, Json> =>
  drop({
    witness: witnessField(L),
    channels: channels(),
    assurance: [{ key: "assurance.critical_hold", op: "set", value: 1800 }],
    // A carried Defend choice takes effect only with a Defend licence genesis carries too.
    license: defendTestLicense(ACCOUNT, L.t - DAY),
    defend: defend(),
    egress: { hosts: ["hooks.chat.example.test", "models.example.test"] },
    model: {
      planner_endpoint: { kind: "host", host: "models.example.test", model_slug: "planner-large" },
      llm_enabled: true,
    },
    invite: { keeper_id: K2, email_hmac: "b".repeat(64), display: "CF" },
    ...over,
  });

function drop(o: Record<string, Json>): Record<string, Json> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== null));
}

function founded(over: (L: Ledger) => Record<string, Json>) {
  const L = new Ledger();
  const a = newKey(K1);
  const g = L.genesis([a], undefined, over(L));
  return { L, a, g };
}

describe("every carried field is effective at position 0", () => {
  it("reads each choice and puts it into effect with the first signature", () => {
    const { L } = founded((L) => everything(L));
    const s = run(L);
    expect(s.degraded).toBeNull();
    expect(s.genesis?.channels?.map((c) => c.role)).toEqual(["alarm", "notice", "report"]);
    expect(s.policy["assurance.critical_hold"]).toBe(1800);
    expect(s.genesis?.egress).toEqual(["hooks.chat.example.test", "models.example.test"]);
    expect(s.genesis?.model?.planner_endpoint).toMatchObject({ kind: "host", host: "models.example.test" });
    expect(s.roster.invites).toMatchObject([{ seq: 0, keeper_id: K2, used: false }]);
    expect(s.genesis_defend).toMatchObject({ classes: ["identity", "contain"], effective: true });
    expect(s.decisions).toEqual([]);
  });

  it("raises AUTHORITY_GENESIS naming every carried choice, in fixed words", () => {
    const { L } = founded((L) => everything(L));
    const g = run(L).alarms.find((a) => a.code === "AUTHORITY_GENESIS");
    expect(g?.severity).toBe("info");
    expect(g?.carried).toEqual(["witness", "channels", "assurance", "defend", "egress", "model", "invite"]);
    expect([...GENESIS_CHOICES]).toEqual(expect.arrayContaining(g?.carried as string[]));
    const plain = founded(() => ({}));
    expect(run(plain.L).alarms.find((a) => a.code === "AUTHORITY_GENESIS")?.carried).toEqual([]);
  });

  it("lets the invited co-founder join without the 72-hour one-to-two lock", () => {
    const { L, a, g } = founded((L) => everything(L));
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(g), [b]);
    const confirm = L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fp(b)] }, { key: a });
    L.wait(10 * MIN);
    const s = run(L);
    expect(s.decisions.find((d) => d.body_sha256 === confirm.body_sha256)).toMatchObject({
      lock_s: 0,
      status: "applied",
    });
    expect(s.roster.keepers.map((k) => [k.keeper_id, k.state])).toEqual([
      [K1, "confirmed"],
      [K2, "confirmed"],
    ]);
  });

  it("lets the first signature invite lapse after seven days like any invite", () => {
    const { L, g } = founded((L) => everything(L));
    L.wait(8 * DAY);
    const late = L.enrolling("keeper.accept", K2, Ledger.ref(g), [newKey(K2)], { refused: true });
    expect(run(L).refused.find((r) => r.body_sha256 === late.body_sha256)?.reason).toBe("invite_expired");
  });
});

describe("Defend carried in the first signature waits for the Watchdog readback or the A17 readback record", () => {
  it("is not effective until a separate Watchdog's checkpoint names this first signature", () => {
    const { L, a } = founded((L) => everything(L, { witness: null }));
    let s = run(L);
    expect(s.genesis_defend).toMatchObject({ effective: false });
    L.put(
      "witness.bind",
      K1,
      {
        account_id: WITNESS_ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
        // witness.bind carries the resilience extension.
        ...L.witnessKeys(),
      },
      { key: a },
    );
    L.wait(3 * DAY + 10 * MIN);
    expect(run(L).genesis_defend?.effective).toBe(false);
    L.signCheckpoint();
    s = run(L);
    expect(s.genesis_witness).toBe("checkpoint");
    expect(s.genesis_defend?.effective).toBe(true);
  });

  // The launch release has no Witness; the founder's A17 terminal readback, recorded on the hub role and bound to this genesis,
  // makes the choice effective instead.
  it("is effective without a Watchdog once the A17 readback record for this first signature is on the hub role", () => {
    const { L, g } = founded((L) => everything(L, { witness: null }));
    const tags = (a17_readback: string | null) => L.input({ commitments: { ...L.input().commitments, a17_readback } });
    expect(fold(tags(null), L.now()).genesis_defend?.effective).toBe(false);
    const other = founded((L) => everything(L, { witness: null }));
    expect(fold(tags(a17ReadbackRecord(other.g.hash)), L.now()).genesis_defend?.effective).toBe(false);
    const s = fold(tags(a17ReadbackRecord(g.hash)), L.now());
    expect(s.a17_readback).toBe(true);
    expect(s.genesis_defend).toEqual({ classes: ["identity", "contain"], effective: true });
    expect(s.genesis_witness).toBe("waiting");
  });

  it("is never effective in a degraded fold", () => {
    const { L } = founded((L) => everything(L));
    const s = fold(L.input({ commitments: { genesis: "f".repeat(64), recovery: null } }), L.now());
    expect(s.genesis_defend).toBeNull();
  });
});

describe("what first signature refuses to carry", () => {
  const refusedBody = (over: (L: Ledger) => Record<string, Json>) => {
    const { g, L } = founded((L) => everything(L));
    return readGenesis(canon({ ...g.body, ...over(L) }));
  };
  const bad = { ok: false, reason: "bad_genesis" };

  it("refuses malformed or inconsistent choices", () => {
    const variants: ((L: Ledger) => Record<string, Json>)[] = [
      // Channels: no notice channel for the first keeper, no alarm channel, a duplicate id, an address not a hash.
      () => ({ channels: [{ channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) }] }),
      () => ({
        channels: [{ channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 }],
      }),
      () => ({
        channels: [
          { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
          { channel_id: "C-0000000a", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
        ],
      }),
      () => ({
        channels: [
          { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "someone@example.test" },
          { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
        ],
      }),
      // Assurance: a key that is not an assurance row, a row out of its bounds, an unknown key.
      () => ({ assurance: [{ key: "llm.enabled", op: "set", value: false }] }),
      () => ({ assurance: [{ key: "assurance.critical_hold", op: "set", value: 1 }] }),
      () => ({ assurance: [{ key: "assurance.nonsense", op: "set", value: 1 }] }),
      // Defend: a scope account without a hold mode, an unknown class, a bad break-glass identity, a bad keyset.
      () => ({ defend: defend({ scope: { accounts: [ACCOUNT, WITNESS_ACCOUNT], clusters: [] } }) }),
      () => ({ defend: defend({ classes: ["identity", "destroy"] }) }),
      () => ({ defend: defend({ settings: { breakglass: [{ arn: ROLE, unique_id: "nope" }] } }) }),
      () => ({ defend: defend({ settings: { unknown_setting: 1 } }) }),
      () => ({ defend: defend({ release_keyset_sha256: "x" }) }),
      // Egress: a host nothing carried needs; a model host outside the egress list.
      () => ({ egress: { hosts: ["a.example.test", "b.example.test", "c.example.test"] } }),
      () => ({ egress: { hosts: ["hooks.chat.example.test"] } }),
      // Model: llm_enabled must be true; an unknown endpoint kind.
      () => ({
        model: { planner_endpoint: { kind: "aws_account", region: "eu-west-1", model_slug: "m" }, llm_enabled: false },
      }),
      () => ({ model: { planner_endpoint: { kind: "ftp", model_slug: "m" }, llm_enabled: true } }),
      // Invite: the founder themself, or not a person.
      () => ({ invite: { keeper_id: K1, email_hmac: "b".repeat(64), display: "CF" } }),
      () => ({ invite: { keeper_id: K2, email_hmac: "b".repeat(64) } }),
    ];
    for (const [i, v] of variants.entries()) expect(refusedBody(v), `variant ${i}`).toEqual(bad);
  });

  it("refuses at the fold an assurance row no key at the first signature could meet", () => {
    const { L } = founded((L) =>
      everything(L, { assurance: [{ key: "assurance.key_floor.authority", op: "set", value: "attested_hardware" }] }),
    );
    const s = run(L);
    expect(s.degraded).toBe("genesis_mismatch");
    expect(codes(s)).toContain("AUTHORITY_GENESIS_MISMATCH");
  });

  it("accepts the in-account model with no egress host", () => {
    const r = refusedBody(() => ({
      egress: { hosts: ["hooks.chat.example.test"] },
      model: {
        planner_endpoint: { kind: "aws_account", region: "eu-west-1", model_slug: "planner" },
        llm_enabled: true,
      },
    }));
    expect(r.ok).toBe(true);
  });
});

describe("the A17 terminal readback and the Watchdog mail", () => {
  it("prints every carried Defend field and each first signature key's class, and the keyset as seal words", () => {
    const { L } = founded((L) => everything(L));
    const s = run(L);
    const r = a17Readback(s, KEYSET);
    if (!r.ok) throw new Error(r.why);
    const text = r.lines.join("\n");
    for (const want of [
      /identity, containment/,
      new RegExp(ACCOUNT),
      /prod-main/,
      /re-assertion/i,
      /15 minutes|30 minutes/,
    ]) {
      expect(text).toMatch(want);
    }
    expect(text).toContain("AROAEXAMPLEEXAMPLE01");
    expect(text).toMatch(/Passkey 1: /);
    const words = sealText(seal(KEYSET) as NonNullable<ReturnType<typeof seal>>);
    expect(r.carried_keyset).toBe(words);
    expect(r.verified_keyset).toBe(words);
    expect(r.keyset_match).toBe(true);
  });

  it("stops on no, on anything but yes, and on a keyset that differs from the one the launcher verified", () => {
    const { L } = founded((L) => everything(L));
    const s = run(L);
    const r = a17Readback(s, KEYSET);
    expect(a17Proceed(r, "no")).toBe(false);
    expect(a17Proceed(r, "")).toBe(false);
    expect(a17Proceed(r, "y")).toBe(false);
    expect(a17Proceed(r, "yes please")).toBe(false);
    expect(a17Proceed(r, "yes")).toBe(true);
    expect(a17Proceed(r, " yes\n")).toBe(true);
    const other = a17Readback(s, "8".repeat(64));
    expect(other.ok && other.keyset_match).toBe(false);
    expect(a17Proceed(other, "yes")).toBe(false);
  });

  // The readback is what makes a genesis choice effective at launch (no Witness), so it is
  // offered before the choice is in effect. It still has nothing to read back without a genesis Defend choice.
  it("has nothing to read back without a first signature Defend choice, and reads one back before it is in effect", () => {
    expect(a17Readback(run(founded(() => ({})).L), KEYSET).ok).toBe(false);
    const waiting = founded((L) => everything(L, { witness: null }));
    const s = run(waiting.L);
    expect(s.genesis_defend?.effective).toBe(false);
    const r = a17Readback(s, KEYSET);
    expect(r.ok && r.keyset_match).toBe(true);
  });

  it.each(["Wardensec-Deploy", "Wardensec-DeployV2"])(
    "names the signed %s identity in the A17 and Watchdog readback",
    (role) => {
      const { L } = founded((L) =>
        everything(L, {
          defend: defend({
            settings: {
              deploy_assumers: [{ arn: `arn:aws:iam::${ACCOUNT}:role/${role}`, unique_id: "AROAEXAMPLEEXAMPLE01" }],
            },
          }),
        }),
      );
      const state = run(L);
      const readback = a17Readback(state, KEYSET);
      if (!readback.ok) throw new Error(readback.why);
      const protection = readback.list.find((line) => line.startsWith("Defend never acts on:"));
      expect(protection).toContain(`the account root user, ${role}, roles that may assume it`);
      expect(witnessMailList(state)).toContain(protection);
      expect(state.genesis?.hub).toBeNull();
      const setup = genesisReadback(state);
      if (!setup.ok) throw new Error(setup.why);
      expect(setup.carried.find((line) => line.includes("Defend never acts on"))).toContain(protection);
    },
  );

  it("keeps the alpha.4 deployment role name without a signed assumer snapshot", () => {
    const state = run(founded((L) => everything(L)).L);
    const setup = genesisReadback(state);
    if (!setup.ok) throw new Error(setup.why);
    const expected = "the account root user, Wardensec-Deploy, roles that may assume it";
    expect(setup.carried.join("\n")).toContain(expected);
    expect(witnessMailList(state)?.join("\n")).toContain(expected);
  });

  it("is the Watchdog mail's list", () => {
    const { L } = founded((L) => everything(L));
    const s = run(L);
    const r = a17Readback(s, KEYSET);
    if (!r.ok) throw new Error(r.why);
    expect(r.list).toEqual(witnessMailList(s));
    expect(readbackList(s)).toEqual(witnessMailList(s));
    // Every carried choice has its line.
    const list = (witnessMailList(s) ?? []).join("\n");
    // the enrolled cluster readers, in the signing page's words, never read as a scope.
    expect(list).toMatch(/^Clusters enrolled: /m);
    expect(list).not.toMatch(/^Clusters: /m);
    for (const w of [
      /Watchdog:/,
      /Channels:/,
      /Approval settings:/,
      /Defend requested in the first signature/,
      /Hosts it may reach:/,
      /Model:/,
      /Invited:/,
    ]) {
      expect(list).toMatch(w);
    }
  });

  it("never reads an empty reader list as the clusters Warden watches", () => {
    const list = readbackList(run(founded(() => ({})).L)) ?? [];
    expect(list).toContain(
      "Clusters enrolled: no cluster reader keys (this does not limit which clusters Warden watches)",
    );
    expect(list).not.toContain("Clusters enrolled: none");
  });
});

// Genesis carries `policy` over every row, at most 48 changes, each checked by its row with its class recomputed and no
// lock at position 0; no quieting but the first generation's enrolment boundary; a refused change fails genesis by the
// row's word.
describe("first signature carries policy", () => {
  const refusedWord = (s: FoldState) => s.refused.find((r) => r.seq === 0)?.reason;
  const carrying = (policy: Json) => founded((L) => everything(L, { assurance: null, policy }));

  it("puts every carried change into effect at position 0, with no lock and no decision", () => {
    const { L } = carrying([
      { key: "scan.interval_seconds", op: "set", value: 43_200 },
      { key: "digest.max_items", op: "set", value: 10 },
      { key: "agents.proposals", op: "remove", value: "suppress" },
      { key: "assurance.critical_hold", op: "set", value: 1800 },
    ]);
    const s = run(L);
    expect(s.degraded).toBeNull();
    expect(s.policy["scan.interval_seconds"]).toBe(43_200);
    expect(s.policy["digest.max_items"]).toBe(10);
    expect(s.policy["agents.proposals"]).toEqual(["harden", "lead"]);
    expect(s.policy["assurance.critical_hold"]).toBe(1800);
    expect(s.policy_changes["scan.interval_seconds"]).toEqual([expect.objectContaining({ seq: 0, class: "loud" })]);
    expect(s.decisions).toEqual([]);
    expect(s.genesis?.assurance.map((c) => c.key)).toEqual(["assurance.critical_hold"]);
    const genesisAlarm = s.alarms.find((a) => a.code === "AUTHORITY_GENESIS");
    expect(JSON.stringify(genesisAlarm)).toContain("policy");
  });

  it("still reads a built first signature's assurance field as its policy", () => {
    const { L } = founded((L) => everything(L));
    const s = run(L);
    expect(s.genesis?.policy).toEqual([{ key: "assurance.critical_hold", op: "set", value: 1800 }]);
  });

  it("refuses any quieting by name: first signature carries none", () => {
    for (const change of [
      { key: "digest.max_items", op: "set", value: 3 },
      { key: "assets.public_by_design", op: "add", value: "arn:aws:s3:::site" },
      { key: "network.org_egress_cidrs", op: "add", value: "10.0.0.0/8" },
      { key: "agents.max_cases", op: "set", value: 2 },
      { key: "digest.min_severity", op: "set", value: "critical" },
    ]) {
      const s = run(carrying([change]).L);
      expect(s.degraded, change.key).toBe("genesis_mismatch");
      expect(refusedWord(s), change.key).toBe("genesis_carries_no_quiet");
    }
  });

  it("fails first signature with the row's own word when the row refuses a change", () => {
    const cases: [Json, string][] = [
      [{ key: "scope.accounts", op: "set", value: { mode: "except", accounts: [ACCOUNT] } }, "scope_self_excluded"],
      [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: [] } }, "scope_empty"],
      [{ key: "network.org_egress_cidrs", op: "add", value: "0.0.0.0/0" }, "cidr_too_wide"],
      [{ key: "rules.packs", op: "remove", value: "core" }, "fixed_key"],
    ];
    for (const [change, word] of cases) {
      const s = run(carrying([change]).L);
      expect(s.degraded).toBe("genesis_mismatch");
      expect(refusedWord(s)).toBe(word);
    }
  });

  it("carries the watch boundary as only or except: the enrolment boundary, the hub account always in", () => {
    const policy: Json = [
      { key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT, WITNESS_ACCOUNT] } },
      { key: "scope.regions", op: "set", value: { mode: "only", regions: ["eu-west-1"] } },
    ];
    expect(refusedWord(run(carrying(policy).L))).toBe("scope_self_excluded");
    const L = new Ledger();
    const region = "eu-west-1";
    L.genesis([newKey(K1)], undefined, everything(L, { assurance: null, policy }), [
      { stack: "hub", name: "HomeRegion", value_sha256: hex(region), shown: region },
    ]);
    const s = run(L);
    expect(s.degraded).toBeNull();
    expect(s.policy["scope.regions"]).toEqual({ mode: "only", regions: [region] });
    expect(s.policy["scope.accounts"]).toEqual({ mode: "only", accounts: [ACCOUNT, WITNESS_ACCOUNT] });
    // The boundary does not decay: it carries no expiry.
    expect(s.policy_changes["scope.accounts"]?.[0]?.expires_ms).toBeUndefined();
  });

  it("refuses a cluster boundary while Warden's own cluster is not known to the fold (fail closed)", () => {
    const value = { mode: "except", clusters: [`arn:aws:eks:eu-west-1:${WITNESS_ACCOUNT}:cluster/other`] };
    const s = run(carrying([{ key: "scope.clusters", op: "set", value }]).L);
    expect(refusedWord(s)).toBe("scope_self_excluded");
  });

  // (WIRING-AUDIT): Warden's own cluster reaches the scope rows from genesis's `install.hub`, so a cluster boundary
  // carries when it watches that cluster and is refused by its word when it leaves it out.
  it("knows Warden's own cluster from the first signature's hub, and refuses only a boundary that leaves it out", () => {
    const INSTALL_ID = "abcdefgh";
    const own = `arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/home`;
    const other = `arn:aws:eks:eu-west-1:${WITNESS_ACCOUNT}:cluster/other`;
    const withHub = (value: Json) => {
      const L = new Ledger(ACCOUNT, INSTALL_ID);
      const a = newKey(K1);
      const base = everything(L, { assurance: null, policy: [{ key: "scope.clusters", op: "set", value }] });
      L.genesis([a], undefined, {
        ...base,
        install: {
          signing_rp_id: RP_ID,
          signing_origin: ORIGIN,
          console_origin: "https://console.wd.example.test",
          authority_bucket: L.bucket,
          release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 },
          params: [],
          accepted_gaps: [],
          hub: { account_id: ACCOUNT, home_region: "eu-west-1", cluster_arn: own, install_id: INSTALL_ID },
        },
      });
      return run(L);
    };
    const kept = withHub({ mode: "except", clusters: [other] });
    expect(kept.degraded).toBeNull();
    expect(kept.policy["scope.clusters"]).toEqual({ mode: "except", clusters: [other] });
    expect(withHub({ mode: "only", clusters: [own, other] }).degraded).toBeNull();
    expect(refusedWord(withHub({ mode: "except", clusters: [own] }))).toBe("scope_self_excluded");
    expect(refusedWord(withHub({ mode: "only", clusters: [other] }))).toBe("scope_self_excluded");
  });

  it("reads at most 48 changes, refuses a malformed one, and never both fields", () => {
    expect(MAX_POLICY_CHANGES).toBe(48);
    const { g } = founded((L) => everything(L));
    const body = (over: Record<string, Json>) => readGenesis(canon({ ...g.body, ...over }));
    const one = { key: "digest.max_items", op: "set", value: 10 };
    const bad = { ok: false, reason: "bad_genesis" };
    // Both fields at once.
    expect(body({ policy: [one] })).toEqual(bad);
    const { assurance: _a, ...rest } = g.body as Record<string, Json>;
    expect(readGenesis(canon({ ...rest, policy: Array.from({ length: 49 }, () => one) }))).toEqual(bad);
    expect(readGenesis(canon({ ...rest, policy: [{ key: "nope.key", op: "set", value: 1 }] }))).toEqual(bad);
    expect(readGenesis(canon({ ...rest, policy: [] }))).toEqual(bad);
    expect(readGenesis(canon({ ...rest, policy: Array.from({ length: 48 }, () => one) })).ok).toBe(true);
  });

  it("admits Defend settings up to 16 000 bytes", () => {
    expect(MAX_SETTING_BYTES).toBe(16_000);
    const limits = { note: "x".repeat(12_000) };
    const ok = founded((L) => everything(L, { defend: defend({ settings: { limits } }) }));
    expect(readGenesis(canon(ok.g.body)).ok).toBe(true);
    const over = founded((L) =>
      everything(L, { defend: defend({ settings: { limits: { note: "x".repeat(16_001) } } }) }),
    );
    expect(readGenesis(canon(over.g.body)).ok).toBe(false);
  });

  it("names policy among the carried choices", () => {
    expect(GENESIS_CHOICES).toContain("policy");
  });
});
