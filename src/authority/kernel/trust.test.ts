import { describe, expect, it } from "vitest";
import hybrid from "../../testing/__fixtures__/hybrid-licence.json" with { type: "json" };
import { DAY, keeperId, Ledger, MIN, newKey, type Placed } from "../../testing/authority-ledger.js";
import { type FoldState, fold } from "./fold.js";
import { HYBRID_LICENSE_ALG } from "./license.js";
import type { Json } from "./strictjson.js";
import {
  fileHash,
  GUARDED_CODE,
  type GuardHashes,
  meetTrust,
  ownTrust,
  readReleaseAdopt,
  readTrust,
  resolveTrust,
  type TrustSet,
  trustDelta,
  trustHashes,
} from "./trust.js";

// Trust data, the history archive, the meet and `release.adopt`. The kernel computes the delta from the files
// themselves; a widening adoption waits the root.long row, anything else the root row; until a release is adopted a folder uses the meet
// of the adopted files and its own.

type Obj = Record<string, Json>;
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const own = ownTrust();
const K = "0".repeat(64);
const L1 = "1".repeat(64);
const G: GuardHashes = { verifier: "3".repeat(64), fence_writer: "4".repeat(64), enclave: "5".repeat(64) };

function edit(set: TrustSet, file: keyof TrustSet, change: (raw: Obj) => void): TrustSet {
  const raw = clone(set[file]) as Obj;
  change(raw);
  return { ...set, [file]: raw };
}
const changes = (a: TrustSet, b: TrustSet, kernels = { adopted: K, next: K }) =>
  trustDelta(a, b, kernels).items.map((i) => `${i.change}:${i.subject}`);

const MODEL_A = "f1d0c0de-0000-4000-8000-00000000000a";
const model = (status: "trusted" | "denied", roots: string[] = ["AAAA"]) => ({
  aaguid: MODEL_A,
  status,
  aaguid_ext: "optional",
  roots,
});
const withModels = (models: Json[]): TrustSet => ({ ...own, roots: { models } });

describe("trust files", () => {
  it("name each file by the sha256 of its canonical JSON and read this release's own set", () => {
    const h = trustHashes(own);
    expect(h).not.toBeNull();
    expect(h?.floors).toBe(fileHash(own.floors));
    expect(fileHash({ b: 1, a: 2 })).toBe(fileHash({ a: 2, b: 1 }));
    expect(readTrust(own)).not.toBeNull();
    expect(readTrust({ ...own, floors: { version: 2 } })).toBeNull();
  });

  it("resolve a set from this release's files, and refuse one this release does not hold", () => {
    const h = trustHashes(own);
    if (h === null) throw new Error("own set has no hashes");
    expect(resolveTrust(h, own)).toEqual(own);
    expect(resolveTrust({ ...h, defaults: "f".repeat(64) }, own)).toBeNull();
  });
});

describe("the delta", () => {
  it("is empty between a set and itself, and names a kernel change as widening", () => {
    expect(trustDelta(own, own, { adopted: K, next: K })).toEqual({ widens: false, items: [] });
    expect(trustDelta(own, own, { adopted: K, next: L1 }).widens).toBe(true);
  });

  it("prices a release that adds the viewer row as a widening: the floors before it are unreadable to this kernel", () => {
    const before = edit(own, "floors", (r) => {
      delete (r.locks as Obj)["access.viewer"];
    });
    expect(changes(before, own)).toEqual(["unreadable:adopted"]);
    expect(trustDelta(before, own, { adopted: K, next: L1 }).widens).toBe(true);
  });

  it("widens on a key added, a never-quiet entry removed, a quieter default, a lower floor", () => {
    const twoKeys = edit(own, "license_keys", (r) => {
      (r.keys as Obj[]).push({
        kid: "wd1-0123456789abcdef",
        alg: "Ed25519",
        public_key: "A".repeat(43),
        not_after: "2028-01-01T00:00:00Z",
      });
    });
    expect(changes(own, twoKeys)).toEqual(["license_key_added:wd1-0123456789abcdef"]);
    expect(changes(twoKeys, own)).toEqual(["license_key_removed:wd1-0123456789abcdef"]);
    expect(trustDelta(twoKeys, own, { adopted: K, next: K }).widens).toBe(false);

    const fewer = edit(own, "never_quiet", (r) => {
      r.rules = (r.rules as string[]).filter((x) => x !== "V-016");
    });
    expect(changes(own, fewer)).toEqual(["never_quiet_removed:V-016"]);
    expect(changes(fewer, own)).toEqual(["never_quiet_added:V-016"]);

    const morePacks = edit(own, "defaults", (r) => {
      (r.keys as Obj)["rules.packs"] = ["core", "cognito"];
    });
    expect(changes(morePacks, own)).toEqual(["default_quieter:rules.packs"]);
    expect(changes(own, morePacks)).toEqual(["default_louder:rules.packs"]);

    const shorter = edit(own, "floors", (r) => {
      ((r.locks as Obj).root as Obj).solo_lock_s = 60;
      ((r.locks as Obj).root as Obj).max_s = 120;
    });
    expect(changes(own, shorter)).toEqual(["floor_lowered:locks.root.max_s", "floor_lowered:locks.root.solo_lock_s"]);
    expect(changes(shorter, own)).toEqual(["floor_raised:locks.root.max_s", "floor_raised:locks.root.solo_lock_s"]);
    const onePerson = edit(own, "floors", (r) => {
      ((r.classes as Obj).root as Obj).floor = "one";
    });
    expect(changes(own, onePerson)).toEqual(["floor_lowered:classes.root.floor"]);
  });

  it("widens on a model added or moved from denied to trusted, and names a denial as narrowing", () => {
    expect(changes(withModels([]), withModels([model("trusted")]))).toEqual([`root_added:${MODEL_A}`]);
    expect(changes(withModels([model("denied")]), withModels([model("trusted")]))).toEqual([
      `model_trusted:${MODEL_A}`,
    ]);
    expect(changes(withModels([model("trusted")]), withModels([model("trusted", ["AAAA", "BBBB"])]))).toEqual([
      `root_added:${MODEL_A}`,
    ]);
    const deny = trustDelta(withModels([model("trusted")]), withModels([model("denied")]), { adopted: K, next: K });
    expect(deny).toEqual({ widens: false, items: [{ file: "roots", change: "model_denied", subject: MODEL_A }] });
  });
});

describe("the meet", () => {
  it("meets the entire adopted issuer pair with the earlier horizon", () => {
    const view = readTrust(own);
    const pair = view?.license_keys.ok ? view.license_keys.keys.find((k) => k.alg === HYBRID_LICENSE_ALG) : undefined;
    if (!pair) throw new Error("missing hybrid issuer");
    const modify = (change: (key: Obj) => void) =>
      edit(own, "license_keys", (r) => {
        const entry = (r.keys as Obj[]).find((k) => k.kid === pair.kid);
        if (!entry) throw new Error("missing issuer entry");
        change(entry);
      });
    const met = (held: TrustSet) => {
      const keys = meetTrust(held, own)?.view.license_keys;
      if (!keys?.ok) throw new Error("missing effective keys");
      return keys.keys;
    };
    const shortened = modify((k) => {
      k.not_after = "2027-01-01T00:00:00Z";
    });
    expect(met(shortened).find((k) => k.kid === pair.kid)).toMatchObject({
      not_after: "2027-01-01T00:00:00Z",
      alg: HYBRID_LICENSE_ALG,
    });
    const different = modify((k) => {
      k.pq_public_key = hybrid.key.pq_public_key;
    });
    expect(changes(own, different)).toEqual([`license_key_added:${pair.kid}`, `license_key_removed:${pair.kid}`]);
    const missing = modify((k) => {
      delete k.pq_public_key;
    });
    for (const adopted of [different, missing]) {
      expect(met(adopted).map((k) => k.alg)).toEqual(["Ed25519", "Ed25519"]);
    }
  });

  it("keeps keys both hold with the earlier horizon, the union of never-quiet, louder defaults, stricter floors", () => {
    const adopted = edit(
      edit(
        edit(own, "license_keys", (r) => {
          const keys = r.keys as Obj[];
          (keys[0] as Obj).not_after = "2027-01-01T00:00:00Z";
          r.keys = keys.slice(0, 1);
        }),
        "defaults",
        (r) => {
          (r.keys as Obj)["rules.packs"] = ["core", "cognito"];
        },
      ),
      "floors",
      (r) => {
        ((r.locks as Obj).root as Obj).lock_s = 100_000;
        ((r.locks as Obj).root as Obj).solo_lock_s = 100_000;
        ((r.locks as Obj).root as Obj).max_s = 200_000;
        ((r.locks as Obj).quiet as Obj).lock_s = 60;
        ((r.locks as Obj).quiet as Obj).min_s = 60;
        ((r.classes as Obj).quiet as Obj).floor = "one";
      },
    );
    const withExtraNever = edit(adopted, "never_quiet", (r) => {
      r.self_codes = [...(r.self_codes as string[]), "ZZ_ADOPTED_ONLY"].sort();
    });
    const m = meetTrust(withExtraNever, own);
    expect(m).not.toBeNull();
    if (m === null) return;
    const keys = m.view.license_keys.ok ? m.view.license_keys.keys : [];
    expect(keys.map((k) => [k.kid, k.not_after])).toEqual([
      [(own.license_keys as { keys: Obj[] }).keys[0]?.kid, "2027-01-01T00:00:00Z"],
    ]);
    expect(m.view.never_quiet.self_codes).toContain("ZZ_ADOPTED_ONLY");
    expect(m.view.defaults["rules.packs"]).toEqual(["core", "cognito"]);
    expect(m.view.floors.locks.root.lock_s).toBe(100_000);
    expect(m.view.floors.locks.quiet.lock_s).toBe(60);
    expect(m.view.floors.classes.quiet.floor).toBe("pair");
    expect(m.view.floors.locks.root).toMatchObject({ solo_lock_s: 100_000, max_s: 200_000 });
  });

  it("keeps the adopted roots and names a model this release denies without freezing it", () => {
    const m = meetTrust(withModels([model("trusted")]), withModels([model("denied")]));
    expect(m?.view.models.map((x) => x.status)).toEqual(["trusted"]);
    expect(m?.distrust_pending).toEqual([MODEL_A]);
  });
});

describe("release.adopt in the fold", () => {
  const K1 = keeperId(1);
  const run = (
    L: Ledger,
    release?: { release_sha256: string; kernel_sha256: string; guards?: GuardHashes },
    now = L.now(),
  ): FoldState => fold(L.input({ trust: { models: [], ...(release === undefined ? {} : { release }) } }), now);
  const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
  const hashes = trustHashes(own) as Record<string, Json>;
  // The harness's genesis names release "a"*64 with kernel "b"*64: a folder knows its own guarded code.
  const GENESIS_RELEASE = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), guards: G };

  it("genesis adopts its own release: a folder running it is current", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const s = run(L, GENESIS_RELEASE);
    expect(s.trust).toMatchObject({ current: true, own: hashes, delta: { widens: false, items: [] } });
    expect(s.alarms.map((a) => a.code)).not.toContain("RELEASE_NOT_ADOPTED");
    const newer = run(L, { ...GENESIS_RELEASE, kernel_sha256: "c".repeat(64) });
    expect(newer.trust.current).toBe(false);
    expect(newer.trust.delta?.widens).toBe(true);
    expect(newer.alarms.map((a) => a.code)).toContain("RELEASE_NOT_ADOPTED");
  });

  // The authority form carries no capability, detection or trust-path manifests, so it always waits the
  // widening row, even for a same-files, same-kernel adoption in this form.
  it("adopts a release whose files this kernel holds: the authority form always waits the widening row", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    // A release.adopt names the release's guarded code too.
    const body = (kernel: string) => ({
      version: "1.0.1",
      release_sha256: "d".repeat(64),
      kernel_sha256: kernel,
      guards: G,
      trust: hashes,
    });
    // A folder that does not know the genesis release cannot read its files, so the delta is unknown: the widening row.
    let s = run(L);
    expect(s.trust.current).toBe(false);
    expect(s.trust.adopted?.trust).toBeNull();
    const adoptLong = L.put("release.adopt", K1, body("b".repeat(64)), { key: a });
    s = run(L);
    expect(decisionOf(s, adoptLong)).toMatchObject({ cls: "root", lock_s: 86_400, status: "locked" });
    L.wait(3 * DAY + 10 * MIN);
    s = run(L, { release_sha256: "d".repeat(64), kernel_sha256: "b".repeat(64), guards: G });
    expect(s.trust).toMatchObject({ current: true, adopted: { version: "1.0.1", guards: G } });
    expect(s.alarms.map((x) => x.code)).not.toContain("RELEASE_NOT_ADOPTED");
    // Same files, same kernel, same guarded code: the trust delta does not widen, but the form proves nothing else,
    // so the widening row.
    const adoptShort = L.put(
      "release.adopt",
      K1,
      { ...body("b".repeat(64)), version: "1.0.2", release_sha256: "e".repeat(64) },
      { key: a },
    );
    s = run(L);
    expect(decisionOf(s, adoptShort)?.lock_s).toBe(86_400);
    expect(s.install_records.adopt_widens[adoptShort.body_sha256]).toEqual(["not_comparable"]);
    // A new kernel widens.
    const adoptKernel = L.put(
      "release.adopt",
      K1,
      { ...body("f".repeat(64)), version: "1.0.3", release_sha256: "9".repeat(64) },
      { key: a },
    );
    s = run(L);
    expect(decisionOf(s, adoptKernel)?.lock_s).toBe(86_400);
    expect(s.install_records.adopt_widens[adoptKernel.body_sha256]).toEqual(["trust_widens", "not_comparable"]);
  });

  it("refuses a release whose trust files this kernel does not hold", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const p = L.put(
      "release.adopt",
      K1,
      {
        version: "2.0.0",
        release_sha256: "d".repeat(64),
        kernel_sha256: K,
        trust: { ...hashes, floors: "f".repeat(64) },
      },
      { key: a, refused: true },
    );
    expect(run(L).refused.find((r) => r.body_sha256 === p.body_sha256)?.reason).toBe("trust_unknown");
  });

  it("reads exactly the release.adopt fields", () => {
    const good = { version: "1.0.1", release_sha256: "d".repeat(64), kernel_sha256: K, trust: hashes };
    expect(readReleaseAdopt(good)).not.toBeNull();
    expect(readReleaseAdopt({ ...good, extra: 1 })).toBeNull();
    expect(readReleaseAdopt({ ...good, trust: { ...hashes, kernel: K } })).toBeNull();
    expect(readReleaseAdopt({ ...good, version: "latest" })).toBeNull();
  });
});

// A release that changes the verifier, the fence writer or the enclave image widens trust, whatever its trust files
// say, so adopting it waits the widening lock with notices. Guarded code this kernel cannot compare widens too.
describe("guarded code", () => {
  const OTHER = "6".repeat(64);
  const denied = withModels([model("denied")]);

  it("counts a change to the verifier, the fence writer or the enclave image as widening, whatever else narrows", () => {
    expect(GUARDED_CODE).toEqual(["verifier", "fence_writer", "enclave"]);
    const same = trustDelta(own, denied, { adopted: K, next: K, guards: { adopted: G, next: G } });
    expect(same.widens).toBe(false);
    for (const c of GUARDED_CODE) {
      const d = trustDelta(own, denied, { adopted: K, next: K, guards: { adopted: G, next: { ...G, [c]: OTHER } } });
      expect(d.widens).toBe(true);
      expect(d.items.map((i) => `${i.file}:${i.change}:${i.subject}`)).toEqual([
        `guard:guard_changed:${c}`,
        `roots:model_denied:${MODEL_A}`,
      ]);
    }
  });

  it("widens when either side's guarded code is unknown, and when the trust files cannot be read", () => {
    const g = (adopted: GuardHashes | null, next: GuardHashes | null) =>
      trustDelta(own, own, { adopted: K, next: K, guards: { adopted, next } });
    expect(g(null, G)).toEqual({
      widens: true,
      items: [{ file: "guard", change: "guard_unknown", subject: "adopted" }],
    });
    expect(g(G, null).items).toEqual([{ file: "guard", change: "guard_unknown", subject: "next" }]);
    const unreadable = trustDelta(
      own,
      { ...own, floors: { version: 2 } },
      {
        adopted: K,
        next: K,
        guards: { adopted: G, next: { ...G, enclave: OTHER } },
      },
    );
    expect(unreadable.items.map((i) => i.change)).toEqual(["guard_changed", "unreadable"]);
  });

  it("reads a release.adopt's guarded code exactly, and none as unknown", () => {
    const hashes = trustHashes(own) as Record<string, Json>;
    const good = { version: "1.0.1", release_sha256: "d".repeat(64), kernel_sha256: K, guards: G, trust: hashes };
    expect(readReleaseAdopt(good)?.guards).toEqual(G);
    const { guards: _, ...without } = good;
    expect(readReleaseAdopt(without)?.guards).toBeNull();
    expect(readReleaseAdopt({ ...good, guards: { ...G, kernel: K } })).toBeNull();
    expect(readReleaseAdopt({ ...good, guards: { verifier: G.verifier, enclave: G.enclave } })).toBeNull();
    expect(readReleaseAdopt({ ...good, guards: { ...G, verifier: "X".repeat(64) } })).toBeNull();
  });

  // The authority form always waits the widening row; the guarded code is named beside that, so the warrant says the verifier,
  // fence writer or enclave changed. Distribution's form, where it alone decides the ordinary or widening row, is in
  // release-adopt.test.ts.
  it("holds an authority-form release.adopt to the widening lock and names a guarded-code change", () => {
    const K1 = keeperId(1);
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const hashes = trustHashes(own) as Record<string, Json>;
    const running = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), guards: G };
    const at = () => fold(L.input({ trust: { models: [], release: running } }), L.now());
    // Genesis adopts the release the folder runs, guarded code included.
    expect(at().trust).toMatchObject({ current: true, adopted: { guards: G }, delta: { widens: false, items: [] } });
    const adopt = (release: string, guards: GuardHashes | null) =>
      L.put(
        "release.adopt",
        K1,
        {
          version: "1.0.1",
          release_sha256: release.repeat(64),
          kernel_sha256: "b".repeat(64),
          ...(guards === null ? {} : { guards }),
          trust: hashes,
        },
        { key: a },
      );
    const same = adopt("c", G);
    const verifier = adopt("d", { ...G, verifier: OTHER });
    const fence = adopt("e", { ...G, fence_writer: OTHER });
    const enclave = adopt("f", { ...G, enclave: OTHER });
    const none = adopt("9", null);
    const s = at();
    const lockOf = (p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256)?.lock_s;
    const widensOf = (p: Placed) => s.install_records.adopt_widens[p.body_sha256];
    for (const p of [same, verifier, fence, enclave, none]) expect(lockOf(p)).toBe(86_400);
    expect(widensOf(same)).toEqual(["not_comparable"]);
    for (const p of [verifier, fence, enclave]) expect(widensOf(p)).toEqual(["guard_changed", "not_comparable"]);
    expect(widensOf(none)).toEqual(["not_comparable"]);
  });

  it("tells a folder still running the verifier an adopted release replaced that it is not current", () => {
    const K1 = keeperId(1);
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const running = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), guards: G };
    const at = () => fold(L.input({ trust: { models: [], release: running } }), L.now());
    const body = {
      version: "1.0.1",
      release_sha256: "d".repeat(64),
      kernel_sha256: "b".repeat(64),
      guards: { ...G, verifier: OTHER },
      trust: trustHashes(own) as Record<string, Json>,
    };
    L.put("release.adopt", K1, body, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    const newer = at();
    expect(newer.trust.adopted?.release_sha256).toBe("d".repeat(64));
    expect(newer.trust.current).toBe(false);
    expect(newer.trust.delta?.items).toContainEqual({ file: "guard", change: "guard_changed", subject: "verifier" });
    expect(newer.alarms.map((x) => x.code)).toContain("RELEASE_NOT_ADOPTED");
  });
});
