import { describe, expect, it } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { localAuthority } from "../console/__fixtures__/local-authority.js";
import { wireAuthority } from "../console/command.js";
import { stateKeys } from "../model/manifest.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { baselineFacts } from "./__fixtures__/posture.js";
import { assuranceOf, parsePosture, summaryLines } from "./assurance.js";
import { licenceOf, NOTHING_LIVE, postureFactsOf } from "./facts.js";
import { decodePosture, encodePosture, POSTURE_MAX_AGE_MS, storedPosture } from "./store.js";

// (wiring audit 2 D6): the run's producer of the assurance panel's facts, over a real folded ledger. What the ledger
// signed is read from the fold; what only the account can say is null unless a run read it, and a null is a row that
// says "not read", never a row that is "as signed".

const NOW = Date.UTC(2026, 9, 20, 12, 0, 0);

async function foldedState() {
  const local = localAuthority(() => NOW);
  const wired = wireAuthority(local.source, () => NOW, silentLog, 0);
  return await wired.authority.fold();
}

describe("the producer of the assurance panel's facts", () => {
  it("reads the signed half from the fold and leaves every unread live value null", async () => {
    const state = await foldedState();
    const facts = postureFactsOf(state, { licence: "watch" });
    expect(facts).not.toBeNull();
    // Alice and Bob, both confirmed with a synced passkey; the demo ledger signs no Witness.
    expect(facts?.keepers.map((k) => k.name)).toEqual(["Alice", "Bob"]);
    expect(facts?.keepers.every((k) => k.key_class === "device_bound" && k.keys === 1)).toBe(true);
    expect(facts?.witness).toEqual({ signed: "none", live: "none", checks_ok: null });
    // Two keepers: the default waits (quiet and access at once, trust one hour; critical 15 minutes).
    expect(facts?.locks).toMatchObject({ quiet_h: 0, access_h: 0, trust_h: 1, critical_min: 15, revert_min: 30 });
    expect(facts?.floors).toEqual({ authority: "synced", defend: "synced", defend_critical: "synced" });
    expect(facts?.confirmation).toEqual({ signed: "email", live: "email" });
    expect(facts?.licence).toBe("watch");
    // Nothing the run did not read is stated.
    expect(facts?.guard.live).toBeNull();
    expect(facts?.containment.live).toBeNull();
    expect(facts?.defend_code).toBeNull();
    expect(facts?.records.locked).toBeNull();
    expect(facts?.audit_log).toBeNull();
    expect(facts?.channels).toBeNull();
    expect(facts?.node.live_dedicated).toBeNull();
    // The panel draws what was read, names what was not, and never says every row is as signed.
    const rows = assuranceOf(facts as NonNullable<typeof facts>);
    const unread = rows.filter((r) => r.unread === true).map((r) => r.id);
    expect(unread).toEqual(
      expect.arrayContaining(["guard", "containment_hold", "defend_code", "records_kept", "cluster_audit_log", "node"]),
    );
    expect(rows.some((r) => r.drift)).toBe(false);
    const said = summaryLines(rows).join(" ");
    expect(said).not.toContain("Every row is as signed");
    expect(said).toContain("not read");
  });

  it("states a live value only when a run was given it", async () => {
    const state = await foldedState();
    const facts = postureFactsOf(state, {
      licence: "defend",
      live: {
        ...NOTHING_LIVE,
        guard: { live: "none", member_account: false },
        containment: "reassertion",
        defend_code: { identities: 1, at_signed: 1 },
        records_locked: true,
        audit_log: { signed: "off", live: "off" },
        node_dedicated: false,
      },
    });
    expect(facts?.guard).toEqual({ signed: "none", live: "none", member_account: false });
    expect(facts?.defend_code).toEqual({ identities: 1, at_signed: 1 });
    const rows = assuranceOf(facts as NonNullable<typeof facts>);
    expect(rows.find((r) => r.id === "guard")?.unread).toBeUndefined();
  });

  it("says the hosting only for ECS, so an EKS install's facts are the bytes they were", async () => {
    const state = await foldedState();
    const eks = postureFactsOf(state, { licence: "watch" });
    expect(eks).not.toHaveProperty("hosting");
    const ecs = postureFactsOf(state, { licence: "watch", hosting: "ecs" });
    expect(ecs?.hosting).toBe("ecs");
    expect({ ...ecs, hosting: undefined }).toEqual({ ...eks, hosting: undefined });
    // The stored object carries it and reads back; the panel's rows then say what ECS has in place of an audit log.
    const back = decodePosture(
      encodePosture({ run_id: "01JAAAAAAAAAAAAAAAAAAAAAAA", at_ms: NOW, facts: ecs as NonNullable<typeof ecs> }),
      NOW,
    );
    expect(back?.hosting).toBe("ecs");
    expect(parsePosture({ ...baselineFacts(), hosting: "eks" })).toBeNull();
    expect(parsePosture(baselineFacts({ hosting: "ecs" }))?.hosting).toBe("ecs");
  });

  it("says nothing about a fold that cannot speak", async () => {
    const state = await foldedState();
    expect(postureFactsOf({ ...state, status: "awaiting_genesis" })).toBeNull();
    expect(postureFactsOf({ ...state, degraded: "no_genesis" as never })).toBeNull();
  });

  it("does not excuse an unread organization policy when a signed hold requires it", async () => {
    const state = await foldedState();
    const live = { ...NOTHING_LIVE, guard: { live: null, member_account: true } };
    if (!state.install) throw new Error("no install");
    const account_id = state.install.hub_account_id;
    const scope = { accounts: [account_id], clusters: [] };
    const on: NonNullable<typeof state.defend.on> = {
      source: "genesis",
      by: null,
      since_ms: NOW,
      classes: ["contain"],
      scope,
      signed_scope: scope,
      hold: [
        { account_id, mode: "organisation", policy_ids: { hold: "p-example1", hub: "p-example2", sts: "p-example3" } },
      ],
      release_keyset_sha256: "9".repeat(64),
      breakglass: [],
      protected: [],
      settings: {},
      settings_by: [],
    };
    const facts = postureFactsOf({ ...state, defend: { ...state.defend, on } }, { live });
    if (facts === null) throw new Error("no signed posture");
    expect(assuranceOf(facts).find((r) => r.id === "guard")?.unread).toBe(true);
  });

  it("maps a licence status to a plan token, and an unknown plan to not read", () => {
    expect(licenceOf({ state: "unlicensed" } as never)).toBe("none");
    expect(licenceOf({ state: "valid", license: { plan: "watch" } } as never)).toBe("watch");
    expect(licenceOf({ state: "valid", license: { plan: "enterprise-gold" } } as never)).toBeNull();
    expect(licenceOf({ state: "expired", license: { plan: "watch" } } as never)).toBeNull();
    expect(licenceOf({ state: "invalid" } as never)).toBeNull();
  });
});

describe("the stored panel", () => {
  const facts = baselineFacts();
  const enc = (id: string, at: number, f: unknown = facts) =>
    new TextEncoder().encode(JSON.stringify({ v: 1, run_id: id, at: new Date(at).toISOString(), facts: f }));
  const ID = "01JAAAAAAAAAAAAAAAAAAAAAAA";

  it("round-trips, and anything but exactly the shape, a stale object or a future one is not read", () => {
    expect(decodePosture(encodePosture({ run_id: ID, at_ms: NOW, facts }), NOW)).toEqual(facts);
    expect(decodePosture(enc(ID, NOW - POSTURE_MAX_AGE_MS - 1), NOW)).toBeNull();
    expect(decodePosture(enc(ID, NOW + 3_600_000), NOW)).toBeNull();
    expect(decodePosture(enc(ID, NOW, { ...facts, extra: 1 }), NOW)).toBeNull();
    expect(decodePosture(enc("not-a-run-id", NOW), NOW)).toBeNull();
    expect(decodePosture(new Uint8Array([1, 2, 3]), NOW)).toBeNull();
    expect(parsePosture(decodePosture(enc(ID, NOW), NOW))).toEqual(facts);
  });

  it("is read from its declared state key, and a missing object is null", async () => {
    const scope = "abc12345" as never;
    const seen: string[] = [];
    const bytes = encodePosture({ run_id: ID, at_ms: NOW, facts });
    const read = storedPosture(
      {
        getBytes: (k) => {
          seen.push(k);
          return Promise.resolve(seen.length === 1 ? bytes : null);
        },
      },
      scope,
      () => NOW,
    );
    expect(await read()).toEqual(facts);
    expect(seen[0]).toBe(stateKeys.posture(scope));
    expect(await read()).toBeNull();
  });
});

void fold;
