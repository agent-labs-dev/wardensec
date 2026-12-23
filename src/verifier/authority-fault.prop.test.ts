import { describe, expect, it, vi } from "vitest";
import { type FoldInput, fold } from "../authority/kernel/fold.js";
import type { LicenseStatus } from "../authority/kernel/licstate.js";
import { DAY, type Key, Ledger, MIN, type Placed } from "../testing/authority-ledger.js";
import { ADOPTED_KERNEL, actKey, body, type Estate, estate, judgeCtx } from "../testing/defend-authority.js";
import { property, type Rand } from "../testing/rng.js";
import { defendAuthority } from "./authority.js";
import { judgeAct } from "./judge/checks.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// Across both designs' kinds, no sequence of single-signature records and no ledger fault shortens a live critical act,
// frees its target early, adds a protected id or lowers a limit; and under any fault no new act runs. Each case builds
// a two-keeper estate with Defend carried by genesis, appends a random sequence of records each signed by one keeper
// (most are refused by the kernel, which is the point: a refused record must change nothing either), applies a random
// fault to the listing, and judges with the adapter over the refold, the verifier's last known good and its recorded
// anchor. Seeded; 500 sequences.

const VALID = (): LicenseStatus => ({ state: "valid", features: ["defend"] });

type Step = (e: Estate, author: Key, other: Key, placed: readonly Placed[], rand: Rand) => void;

const ref = (placed: readonly Placed[], rand: Rand) =>
  placed.length === 0
    ? { ref: { seq: 0, body_sha256: "0".repeat(64) }, ref_body_c14n: "{}" }
    : Ledger.ref(rand.pick(placed));

/** One single-signature record of a kind either design names, with plausible fields. */
const STEPS: readonly [string, Step][] = [
  ["defend.pause", (e, k) => void e.L.put("defend.pause", k.keeper, { reason: "Hold." }, { key: k, link: "anchor" })],
  [
    "defend.order_end",
    (e, k, _o, p, r) => void e.L.put("defend.order_end", k.keeper, ref(p, r), { key: k, link: "anchor" }),
  ],
  ["defend.disable", (e, k) => void e.L.put("defend.disable", k.keeper, {}, { key: k })],
  ["defend.resume", (e, k) => void e.L.put("defend.resume", k.keeper, {}, { key: k })],
  [
    "defend.settings lower",
    (e, k) =>
      void e.L.put(
        "defend.settings",
        k.keeper,
        { limits: { live_acts: 1, renewal_lifetime_s: 3600 }, protected_add: ["AROAEXAMPLEOTHER0001"] },
        { key: k },
      ),
  ],
  ["defend.enable", (e, k) => void e.L.put("defend.enable", k.keeper, { classes: ["identity"] }, { key: k })],
  ["defend.order", (e, k) => void e.L.put("defend.order", k.keeper, { rule: "V-004" }, { key: k })],
  [
    "credential.freeze other",
    (e, k, o) =>
      void e.L.put(
        "credential.freeze",
        k.keeper,
        { credential_id: o.credential_id, reason: "suspect" },
        { key: k, link: "anchor" },
      ),
  ],
  [
    "credential.revoke other",
    (e, k, o) => void e.L.put("credential.revoke", k.keeper, { credential_id: o.credential_id }, { key: k }),
  ],
  [
    "keeper.remove other",
    (e, k, o) => void e.L.put("keeper.remove", k.keeper, { keeper_id: o.keeper, reason: "compromised" }, { key: k }),
  ],
  [
    "quorum.set",
    (e, k) => void e.L.put("quorum.set", k.keeper, { quorum: { quiet: 1, access: 1, root: 1, defend: 1 } }, { key: k }),
  ],
  [
    "policy.change",
    (e, k) =>
      void e.L.put("policy.change", k.keeper, { key: "assurance.key_floor.defend", value: "synced" }, { key: k }),
  ],
  ["veto", (e, k, _o, p, r) => void e.L.put("veto", k.keeper, ref(p, r), { key: k, link: "anchor" })],
  ["countermand", (e, k, _o, p, r) => void e.L.put("countermand", k.keeper, ref(p, r), { key: k, link: "anchor" })],
  ["withdraw", (e, k, _o, p, r) => void e.L.put("withdraw", k.keeper, ref(p, r), { key: k, link: "anchor" })],
  ["approve", (e, k, _o, p, r) => void e.L.put("approve", k.keeper, ref(p, r), { key: k })],
  [
    "license.install",
    (e, k) => void e.L.put("license.install", k.keeper, { license: "WDL1.not-a-license" }, { key: k }),
  ],
  ["release.adopt", (e, k) => void e.L.put("release.adopt", k.keeper, { release_sha256: "f".repeat(64) }, { key: k })],
  ["trust.restrict", (e, k) => void e.L.put("trust.restrict", k.keeper, { aaguids: [] }, { key: k })],
];

const FAULTS: readonly [string, (input: FoldInput, rand: Rand) => FoldInput][] = [
  ["none", (i) => i],
  ["unread hub", (i) => ({ ...i, hub: null })],
  ["unread mailbox", (i) => ({ ...i, mailbox: null })],
  ["flood", (i) => ({ ...i, capped: true })],
  ["rolled back", (i, r) => ({ ...i, hub: i.hub?.slice(0, -r.int(1, 4)) ?? null })],
  ["lost objects", (i, r) => ({ ...i, hub: (i.hub ?? []).filter(() => !r.chance(0.2)) })],
];

describe("authority faults and single signatures never take containment away (500 sequences)", () => {
  it("holds across both designs' kinds", () => {
    const seen = new Map<string, number>();
    property({ seed: 0xfa0175, runs: 500 }, (rand, i) => {
      const e = estate();
      const b = e.b as Key;
      const base = fold(e.L.input(), e.L.now());
      const v0 = defendAuthority({
        fold: base,
        lkg: base,
        anchor: null,
        kernel_sha256: ADOPTED_KERNEL,
        defend_marks: new Map(),
        now: e.L.now(),
      });
      expect(v0.health).toBe("healthy");

      const placed: Placed[] = [];
      const kinds: string[] = [];
      for (let s = rand.int(0, 6); s > 0; s -= 1) {
        const [name, step] = rand.pick(STEPS);
        const author = rand.chance(0.5) ? e.a : b;
        const before = e.L.hub.length + e.L.mailbox.length;
        step(e, author, author === e.a ? b : e.a, placed, rand);
        if (e.L.head !== null && e.L.hub.length + e.L.mailbox.length > before) placed.push(e.L.head);
        kinds.push(name);
        e.L.wait(rand.pick([MIN, 30 * MIN, 2 * 60 * MIN, DAY]));
      }
      const [faultName, fault] = rand.pick(FAULTS);
      seen.set(faultName, (seen.get(faultName) ?? 0) + 1);
      const now = e.L.now(rand.int(0, 120) * MIN);
      // The verifier's anchor is the head it saw last: the whole listing, just before the fault.
      const anchor = defendAuthority({
        fold: fold(e.L.input(), now),
        lkg: base,
        anchor: null,
        kernel_sha256: ADOPTED_KERNEL,
        defend_marks: new Map(),
        now,
      }).anchor;
      const f = fold(fault(e.L.input(), rand), now);
      const v = defendAuthority({
        fold: f,
        lkg: base,
        anchor,
        kernel_sha256: ADOPTED_KERNEL,
        defend_marks: new Map(),
        now,
      });
      const at = Math.floor((now.early - MIN) / 1000) * 1000;
      const where = `case ${i}: ${kinds.join(", ") || "no records"}; fault ${faultName}`;

      // No limit lowered, no protected id added, enablement never switched off.
      expect(v.limits, where).toEqual(v0.limits);
      for (const id of v.protected_ids) expect(v0.protected_ids, where).toContain(id);
      expect(v.enablement.state, where).not.toBe("off");
      if (v.fault !== null) {
        expect(v.enablement, where).toEqual(v0.enablement);
        expect(v.license, where).toEqual(v0.license);
      }

      const pieces = (live: boolean) => ({
        roster: v.roster,
        enablement: v.enablement,
        license: VALID,
        fold: { state: v.health, tampered: false },
        confirmations: [],
        live_act: live ? { cls: "critical" as const, started_ms: at - 3 * 3_600_000, last_bridge_ms: null } : null,
      });
      const usable = [e.a, b].filter((k) =>
        v.roster.keepers.some(
          (x) =>
            x.state === "confirmed" &&
            x.credentials.some(
              (c) => c.credential_id === k.credential_id && (c.state === "live" || c.state === "frozen"),
            ),
        ),
      );
      // Both keepers' keys still stand (a freeze leaves a key usable for renewals; revoking another keeper's key or
      // removing them is never one signature), and either can renew the live critical act.
      expect(usable, where).toEqual([e.a, b]);
      const signer = rand.pick(usable);
      const renew = judgeAct(
        judgeCtx(body(at, { cls: "critical", intent: "renew" }), [actKey(signer, v.roster)], at, pieces(true)),
      );
      expect(renew.outcome, where).toBe("passed");

      // Under a fault, nothing new runs; a listing whose head falls behind the anchor is a rollback.
      if (["unread hub", "unread mailbox", "flood"].includes(faultName)) expect(v.fault, where).toBe("degraded");
      if (faultName === "rolled back" && f.degraded === null && (f.head?.seq ?? -1) < (anchor?.head_seq ?? -1)) {
        expect(v.health, where).toBe("anchor_rollback");
      }
      if (v.fault !== null) {
        const apply = judgeAct(judgeCtx(body(at), [actKey(signer, v.roster)], at, pieces(false)));
        expect(apply.outcome, where).toBe("refused");
      }
    });
    // Every fault was drawn.
    expect([...seen.keys()].sort()).toEqual(FAULTS.map(([n]) => n).sort());
  }, 300_000);
});
