import { describe, expect, it } from "vitest";
import { DAY, hex, keeperId, Ledger, MIN, newKey, type Placed } from "../../testing/authority-ledger.js";
import { lockRow } from "./classes.js";
import { FOLD_REFUSALS, type FoldState, fold } from "./fold.js";
import { lockRowFor } from "./kinds/index.js";
import { deltaLines, MAX_DELTA_LINES, readAdoptBody, TRUST_PATH_FILES } from "./kinds/release-adopt.js";
import type { Json } from "./strictjson.js";
import { type GuardHashes, ownTrust, trustHashes } from "./trust.js";

// `release.adopt` with distribution's fields. The kernel recomputes the capability and detection deltas from derived
// manifests the folder supplies by hash, chooses the class and lock from them, and refuses a body whose lines disagree
// (`wrong_class`). A trust-path change, a schema raise and a declared/derived disagreement each wait the
// widening row. So does a change to the verifier, the fence writer or the enclave image, or a release that names no guarded code.

const K1 = keeperId(1);
/** The guarded code every release here ships unless a test changes it. */
const G: GuardHashes = { verifier: "3".repeat(64), fence_writer: "4".repeat(64), enclave: "5".repeat(64) };
const GENESIS = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), guards: G };
const HASHES = trustHashes(ownTrust([])) as Record<string, Json>;
const KID = "wdr-0123456789abcdef";
const LONG = lockRow("root.long").solo_lock_s;
const SHORT = lockRow("root").solo_lock_s;

const h = (c: string): string => c.repeat(64);
const paths = (c = "1", over: Record<string, string> = {}): Record<string, Json> => ({
  ...Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, h(c)])),
  ...over,
});

interface Derived {
  v: 1;
  release_sha256: string;
  capabilities: string[];
  detection: string[];
  schema_writes: { authority: number; config: number; ledger: number; state: number };
  declared: { capabilities_sha256: string; capabilities_defend_sha256: string; detection_sha256: string };
  declared_agrees: boolean;
}

const SCHEMA = { authority: 1, config: 1, ledger: 1, state: 1 };
const DECLARED = { capabilities_sha256: h("c"), capabilities_defend_sha256: h("d"), detection_sha256: h("e") };
const CAPS = ["read s3:GetObject wardensec-state", "write s3:PutObject wardensec-state"];
const DETECTION = ["detector alarm wardensec-root-login 1111", "rule V-014b 2222", "scenario silence-01"];

function derived(release: string, over: Partial<Derived> = {}): Derived {
  return {
    v: 1,
    release_sha256: release,
    capabilities: CAPS,
    detection: DETECTION,
    schema_writes: SCHEMA,
    declared: DECLARED,
    declared_agrees: true,
    ...over,
  };
}

/** A folder: the running release (the genesis one, so its trust is adopted) and the manifests it holds. */
class Folder {
  readonly manifests = new Map<string, Uint8Array>();
  put(d: Derived | string): string {
    const bytes = Buffer.from(typeof d === "string" ? d : JSON.stringify(d));
    const sha = hex(bytes);
    this.manifests.set(sha, new Uint8Array(bytes));
    return sha;
  }
  run(L: Ledger, now = L.now()): FoldState {
    const s = fold(L.input({ trust: { models: [], release: GENESIS, manifests: this.manifests } }), now);
    for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
    return s;
  }
}

function body(release: string, derivedSha: string, over: Record<string, Json> = {}): Record<string, Json> {
  return {
    version: "1.0.1",
    release_sha256: release,
    kernel_sha256: GENESIS.kernel_sha256,
    guards: G,
    trust: HASHES,
    seq: 2,
    root_serial: 1,
    counted_kids: [KID],
    ...DECLARED,
    params_sha256: h("f"),
    derived_sha256: derivedSha,
    trust_paths: paths(),
    capability_delta: [],
    detection_delta: [],
    source_delta_sha256: h("9"),
    from: { version: "1.0.0", seq: 1, release_sha256: GENESIS.release_sha256 },
    rollback: false,
    below_floor: false,
    ...over,
  };
}

const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;

const R1 = h("2");
const R2 = h("3");
const FROM_R1 = { version: "1.0.1", seq: 2, release_sha256: R1 };

/** Genesis, then release R1 adopted in distribution's form and past its lock. */
function adopted() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const F = new Folder();
  const first = L.put("release.adopt", K1, body(R1, F.put(derived(R1))), { key: a });
  // Nothing of genesis's release is known to compare with: the widening row.
  let s = F.run(L);
  expect(decisionOf(s, first)).toMatchObject({ cls: "root", lock_s: LONG, status: "locked" });
  expect(s.install_records.adopt_widens[first.body_sha256]).toEqual(["not_comparable"]);
  L.wait(3 * DAY + 10 * MIN);
  s = F.run(L);
  expect(decisionOf(s, first)?.status).toBe("applied");
  expect(s.trust.adopted?.release_sha256).toBe(R1);
  return { L, a, F };
}

/** Adopts R2 (seq 3) from R1 with the given derived manifest and body fields. */
function next(over: Partial<Derived> = {}, fields: Record<string, Json> = {}) {
  const t = adopted();
  const d = derived(R2, over);
  const p = t.L.put(
    "release.adopt",
    K1,
    body(R2, t.F.put(d), {
      version: "1.0.2",
      seq: 3,
      from: FROM_R1,
      capability_delta: [...deltaLines(CAPS, d.capabilities)],
      detection_delta: [...deltaLines(DETECTION, d.detection)],
      ...fields,
    }),
    { key: t.a, refused: true },
  );
  return { ...t, p, s: t.F.run(t.L) };
}

describe("release.adopt, distribution's form", () => {
  it("reads both forms, and nothing between them", () => {
    const full = body(R1, h("4"));
    const r = readAdoptBody(full);
    expect(r?.form).toBe("distribution");
    expect(readAdoptBody({ version: "1.0.1", release_sha256: R1, kernel_sha256: h("b"), trust: HASHES })?.form).toBe(
      "authority",
    );
    const { seq: _seq, ...partial } = full;
    expect(readAdoptBody(partial)).toBeNull();
    expect(readAdoptBody({ ...full, extra: 1 })).toBeNull();
    expect(readAdoptBody({ ...full, deployment_intents_sha256: h("7") })?.form).toBe("distribution");
    expect(readAdoptBody({ ...full, deployment_intents_sha256: ["bad"] })).toBeNull();
    expect(readAdoptBody({ ...full, trust_paths: paths("1", { "other.zip": h("1") }) })).toBeNull();
    const { "wardensec-gate.zip": _gate, ...short } = paths();
    expect(readAdoptBody({ ...full, trust_paths: short })).toBeNull();
    expect(readAdoptBody({ ...full, below_floor: true, rollback: false })).toBeNull();
    expect(readAdoptBody({ ...full, counted_kids: [] })).toBeNull();
    expect(readAdoptBody({ ...full, counted_kids: [KID, KID] })).toBeNull();
    expect(readAdoptBody({ ...full, capability_delta: ["write s3:PutObject x"] })).toBeNull();
  });

  it("reads the guarded code in either form, exactly or not at all", () => {
    const full = body(R1, h("4"));
    expect(readAdoptBody(full)?.guards).toEqual(G);
    const { guards: _g, ...unguarded } = full;
    expect(readAdoptBody(unguarded)).toMatchObject({ form: "distribution", guards: null });
    const authority = { version: "1.0.1", release_sha256: R1, kernel_sha256: h("b"), trust: HASHES };
    expect(readAdoptBody({ ...authority, guards: G })).toMatchObject({ form: "authority", guards: G });
    expect(readAdoptBody(authority)).toMatchObject({ form: "authority", guards: null });
    for (const b of [full, authority]) {
      expect(readAdoptBody({ ...b, guards: { ...G, kernel: h("6") } })).toBeNull();
      expect(readAdoptBody({ ...b, guards: { verifier: G.verifier, enclave: G.enclave } })).toBeNull();
      expect(readAdoptBody({ ...b, guards: null })).toBeNull();
    }
  });

  it("waits the widening row when the verifier, the fence writer or the enclave image changes", () => {
    for (const c of ["verifier", "fence_writer", "enclave"] as const) {
      const { s, p } = next({}, { guards: { ...G, [c]: h("6") } });
      expect(decisionOf(s, p)?.lock_s, c).toBe(LONG);
      expect(s.install_records.adopt_widens[p.body_sha256], c).toEqual(["guard_changed"]);
    }
  });

  it("waits the widening row when a release names no guarded code", () => {
    // With the same guarded code nothing widens (the 24-hour case above); without it the kernel cannot compare.
    const t = adopted();
    const { guards: _g, ...unguarded } = body(R2, t.F.put(derived(R2)), { version: "1.0.2", seq: 3, from: FROM_R1 });
    const none = t.L.put("release.adopt", K1, unguarded, { key: t.a });
    const s = t.F.run(t.L);
    expect(decisionOf(s, none)?.lock_s).toBe(LONG);
    expect(s.install_records.adopt_widens[none.body_sha256]).toEqual(["not_comparable"]);
  });

  it("names a guarded-code change beside every other reason it waits", () => {
    const { s, p } = next(
      { schema_writes: { ...SCHEMA, ledger: 2 } },
      { kernel_sha256: h("8"), guards: { ...G, enclave: h("6") } },
    );
    expect(decisionOf(s, p)?.lock_s).toBe(LONG);
    expect(s.install_records.adopt_widens[p.body_sha256]).toEqual(["trust_widens", "guard_changed", "schema_raised"]);
  });

  it("waits the ordinary row when nothing widens: same trust, same trust paths, only a new read", () => {
    const caps = [...CAPS, "read ec2:DescribeInstances *"].sort();
    const { s, p } = next({ capabilities: caps });
    expect(decisionOf(s, p)).toMatchObject({ cls: "root", lock_s: SHORT, status: "locked" });
    expect(s.install_records.adopt_widens[p.body_sha256]).toBeUndefined();
  });

  it("waits the widening row when a trust-path file changes", () => {
    const { s, p } = next({}, { trust_paths: paths("1", { "wardensec-gate.zip": h("7") }) });
    expect(decisionOf(s, p)?.lock_s).toBe(LONG);
    expect(s.install_records.adopt_widens[p.body_sha256]).toEqual(["trust_path_changed"]);
  });

  it("waits the widening row when a schema's writes rises", () => {
    const { s, p } = next({ schema_writes: { ...SCHEMA, ledger: 2 } });
    expect(decisionOf(s, p)?.lock_s).toBe(LONG);
    expect(s.install_records.adopt_widens[p.body_sha256]).toEqual(["schema_raised"]);
  });

  it("waits the widening row when the release's declared manifests disagree with the derived ones", () => {
    const { s, p } = next({ declared_agrees: false });
    expect(decisionOf(s, p)?.lock_s).toBe(LONG);
    expect(s.install_records.adopt_widens[p.body_sha256]).toEqual(["declared_disagrees"]);
  });

  it("waits the widening row when a write, dial, egress host, secret or unmodelled capability is added", () => {
    for (const line of [
      "write ec2:TerminateInstances *",
      "dial wardensec-gate",
      "egress api.example.test",
      "secret wardensec-egress-model-key",
      "unmodelled: AWS::Custom::Thing",
    ]) {
      const { s, p } = next({ capabilities: [...CAPS, line].sort() });
      expect(decisionOf(s, p)?.lock_s, line).toBe(LONG);
      expect(s.install_records.adopt_widens[p.body_sha256], line).toEqual(["capability_added"]);
    }
  });

  it("waits the widening row when a detector, rule, statement or caught scenario is removed", () => {
    for (const gone of DETECTION) {
      const { s, p } = next({ detection: DETECTION.filter((l) => l !== gone) });
      expect(decisionOf(s, p)?.lock_s, gone).toBe(LONG);
      expect(s.install_records.adopt_widens[p.body_sha256], gone).toEqual(["detection_removed"]);
    }
  });

  it("waits the widening row when the trust delta widens", () => {
    const { s, p } = next({}, { kernel_sha256: h("8") });
    expect(decisionOf(s, p)?.lock_s).toBe(LONG);
    expect(s.install_records.adopt_widens[p.body_sha256]).toEqual(["trust_widens"]);
  });

  it("refuses a body whose delta lines are not the ones it recomputes (wrong_class)", () => {
    const caps = [...CAPS, "write ec2:TerminateInstances *"].sort();
    // The warrant hides the new write.
    let r = next({ capabilities: caps }, { capability_delta: [] });
    expect(reasonOf(r.s, r.p)).toBe("wrong_class");
    // A detection line the derivation does not have.
    r = next({}, { detection_delta: ["- rule V-014b 2222"] });
    expect(reasonOf(r.s, r.p)).toBe("wrong_class");
  });

  it("refuses a body whose declared hashes, release, from or rollback disagree (wrong_class)", () => {
    expect(reasonOf(...pick(next({}, { detection_sha256: h("0") })))).toBe("wrong_class");
    expect(reasonOf(...pick(next({ release_sha256: h("6") })))).toBe("wrong_class");
    expect(reasonOf(...pick(next({}, { from: { ...FROM_R1, seq: 1 } })))).toBe("wrong_class");
    expect(reasonOf(...pick(next({}, { from: null })))).toBe("wrong_class");
    expect(reasonOf(...pick(next({}, { rollback: true })))).toBe("wrong_class");
  });

  it("waits the widening row when a derived manifest is not held here or does not hash to its name", () => {
    const t = adopted();
    const missing = t.L.put("release.adopt", K1, body(R2, h("5"), { version: "1.0.2", seq: 3, from: FROM_R1 }), {
      key: t.a,
    });
    let s = t.F.run(t.L);
    expect(decisionOf(s, missing)?.lock_s).toBe(LONG);
    expect(s.install_records.adopt_widens[missing.body_sha256]).toEqual(["not_comparable"]);
    // Bytes filed under a name they do not hash to are not that manifest.
    t.F.manifests.set(h("5"), new Uint8Array(Buffer.from(JSON.stringify(derived(R2)))));
    s = t.F.run(t.L);
    expect(decisionOf(s, missing)?.lock_s).toBe(LONG);
  });

  it("a rollback below the floor waits its own row: 1 hour alone, at once with two keepers", () => {
    expect(lockRowFor("release.adopt", "root", { below_floor: true })).toBe("release.adopt.below_floor");
    expect(lockRow("release.adopt.below_floor")).toMatchObject({ lock_s: 0, solo_lock_s: 3_600 });
    const t = adopted();
    const back = t.L.put(
      "release.adopt",
      K1,
      body(GENESIS.release_sha256, t.F.put(derived(GENESIS.release_sha256)), {
        version: "1.0.0",
        seq: 1,
        from: FROM_R1,
        rollback: true,
        below_floor: true,
      }),
      { key: t.a },
    );
    const s = t.F.run(t.L);
    expect(decisionOf(s, back)).toMatchObject({ cls: "root", lock_s: 3_600, status: "locked" });
    expect(s.install_records.adopt_widens[back.body_sha256]).toBeUndefined();
    // Before any rules are turned on, that rollback takes effect: the genesis release is adopted again.
    t.L.wait(4 * DAY);
    const back2 = t.F.run(t.L);
    expect(decisionOf(back2, back)?.status).toBe("applied");
    expect(back2.trust.adopted?.release_sha256).toBe(GENESIS.release_sha256);
  });

  it("the turn-on record leaves the base naming the adopted release, and forecloses the rollback", () => {
    const t = adopted();
    const turnOn = t.L.put(
      "release.adopt",
      K1,
      {
        version: "1.0.1",
        release_sha256: R1,
        kernel_sha256: GENESIS.kernel_sha256,
        trust: HASHES,
        guards: G,
        fold_rules: ["cap_unattested", "last_credential"],
      },
      { key: t.a, link: "anchor" },
    );
    const s = t.F.run(t.L);
    expect(decisionOf(s, turnOn)).toMatchObject({ cls: "restraint", lock_s: 0, status: "applied" });
    // The next distribution adoption is still judged from R1 as seq 2: a body naming any other seq as its
    // `from` is refused, which it could not be if the turn-on had replaced the base with its own nulls.
    const wrongFrom = t.L.put(
      "release.adopt",
      K1,
      body(R2, t.F.put(derived(R2)), {
        version: "1.0.2",
        seq: 3,
        from: { version: "1.0.1", seq: 1, release_sha256: R1 },
        fold_rules: ["cap_unattested", "last_credential"],
        capability_delta: [...deltaLines(CAPS, CAPS)],
        detection_delta: [...deltaLines(DETECTION, DETECTION)],
      }),
      { key: t.a, refused: true },
    );
    expect(reasonOf(t.F.run(t.L), wrongFrom)).toBe("wrong_class");
    // The rollback target is still the release adopted before the current one (the genesis release, seq 1),
    // never R1 itself — and after the turn-on that rollback is refused for dropping the rules in force.
    const back = t.L.put(
      "release.adopt",
      K1,
      body(GENESIS.release_sha256, t.F.put(derived(GENESIS.release_sha256)), {
        version: "1.0.0",
        seq: 1,
        from: FROM_R1,
        rollback: true,
        below_floor: true,
      }),
      { key: t.a, refused: true },
    );
    const end = t.F.run(t.L);
    expect(reasonOf(end, back)).toBe("rules_dropped");
    expect(end.trust.adopted?.release_sha256).toBe(R1);
  });
});

function pick(r: { s: FoldState; p: Placed }): [FoldState, Placed] {
  return [r.s, r.p];
}

describe("deltaLines", () => {
  it("lists additions and removals, sorted, and caps the warrant at forty lines", () => {
    expect(deltaLines(["read a", "write b"], ["read a", "write c"])).toEqual(["+ write c", "- write b"]);
    const many = Array.from({ length: 50 }, (_, i) => `write p${String(i).padStart(2, "0")}`);
    const lines = deltaLines([], many);
    expect(lines).toHaveLength(MAX_DELTA_LINES);
    expect(lines.at(-1)).toBe("and 11 more");
  });
});

describe("release.adopt, the authority form (review fix)", () => {
  it("cannot shorten the wait: it carries no manifests, so it always waits the widening row", () => {
    const t = adopted();
    const p = t.L.put(
      "release.adopt",
      K1,
      { version: "1.0.2", release_sha256: R2, kernel_sha256: GENESIS.kernel_sha256, trust: HASHES },
      { key: t.a },
    );
    const s = t.F.run(t.L);
    expect(decisionOf(s, p)).toMatchObject({ cls: "root", lock_s: LONG, status: "locked" });
    expect(s.install_records.adopt_widens[p.body_sha256]).toEqual(["not_comparable"]);
  });
});

describe("install.params names an older adopted release (review fix)", () => {
  const paramsJson = (effect: string): string =>
    JSON.stringify({
      v: 1,
      widening: [],
      time_boxed: [],
      never_replace: {},
      templates: {
        "wardensec-hub.yaml": {
          AlertEmail: { class: "keeper", effect, because: "Where alarm mail goes.", public: true },
        },
      },
    });

  it("is judged by the stronger of the named and the adopted release's params.json", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const F = new Folder();
    const weak = F.put(paramsJson("neutral"));
    const strong = F.put(paramsJson("widens"));
    const first = L.put("release.adopt", K1, body(R1, F.put(derived(R1)), { params_sha256: weak }), { key: a });
    L.wait(3 * DAY + 10 * MIN);
    expect(decisionOf(F.run(L), first)?.status).toBe("applied");
    const d = derived(R2);
    const second = L.put(
      "release.adopt",
      K1,
      body(R2, F.put(d), { version: "1.0.2", seq: 3, from: FROM_R1, params_sha256: strong }),
      { key: a },
    );
    L.wait(DAY + 10 * MIN);
    let s = F.run(L);
    expect(decisionOf(s, second)?.status).toBe("applied");
    expect(s.trust.adopted?.release_sha256).toBe(R2);
    const change = (effect: string): Record<string, Json> => ({
      stack: "hub",
      name: "AlertEmail",
      before_sha256: h("0"),
      after_sha256: h("1"),
      shown: null,
      effect,
    });
    // The older release classed AlertEmail neutral; the adopted one says widens. Naming the older one cannot make it
    // a loud, unlocked-by-a-day change.
    const sneaky = L.put(
      "install.params",
      K1,
      { release_sha256: R1, changes: [change("neutral")], expires: null },
      {
        key: a,
        refused: true,
      },
    );
    const honest = L.put(
      "install.params",
      K1,
      { release_sha256: R1, changes: [change("widens")], expires: null },
      {
        key: a,
      },
    );
    s = F.run(L);
    expect(reasonOf(s, sneaky)).toBe("wrong_class");
    expect(decisionOf(s, honest)).toMatchObject({ cls: "root", lock_s: SHORT, status: "locked" });
  });
});
