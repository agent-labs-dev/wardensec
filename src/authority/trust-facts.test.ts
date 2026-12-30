import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { DERIVED_PREFIX as GATE_DERIVED_PREFIX } from "../gate/apply/derive.js";
import { DAY, hex, keeperId, Ledger, MIN, newKey, type Placed } from "../testing/authority-ledger.js";
import {
  derivedBytes,
  FIXTURE_GUARDS,
  FIXTURE_KERNEL,
  FIXTURE_PARAMS,
  FIXTURE_PARAMS_SHA,
  fixtureLedger,
  fixtureObjects,
  fixtureRelease,
  MemoryReleaseObjects,
  trustOutcome,
} from "./__fixtures__/trust-release.js";
import { evidenceOf, foldEvidence } from "./evidence.js";
import { lockRow } from "./kernel/classes.js";
import { HISTORY_RELEASES } from "./kernel/data/history/index.js";
import { type FoldState, type FoldTrust, fold } from "./kernel/fold.js";
import { TRUST_PATH_FILES } from "./kernel/kinds/release-adopt.js";
import type { Json } from "./kernel/strictjson.js";
import { ownTrust, trustHashes } from "./kernel/trust.js";
import {
  baseTrust,
  DERIVED_PREFIX,
  MAX_DERIVED,
  MAX_RECORDED,
  needsReleaseFacts,
  readTrustFacts,
  recordReleaseObjects,
  replayReleaseObjects,
} from "./trust-facts.js";

// one reader returns, for the release a folder runs, the derived manifests the gate caches, its params.json hash and
// its release.json guards; a fact that is not held is left out, never defaulted.

const foldWith = (L: Ledger, trust: FoldTrust): FoldState => fold(L.input({ trust }), L.now());

describe("readTrustFacts", () => {
  it("reads the same prefix the gate writes its derivations under", () => {
    expect(DERIVED_PREFIX).toBe(GATE_DERIVED_PREFIX);
  });

  it("returns params_sha256, the guards and every manifest by the hash of its bytes", async () => {
    const { store, release, running } = fixtureObjects();
    const { trust, report } = await readTrustFacts(store, running);
    expect(trust.release).toEqual({ ...running, params_sha256: FIXTURE_PARAMS_SHA, guards: FIXTURE_GUARDS });
    const derived = store.objects.get(`gate/derived/${release.release_sha256}.json`)?.bytes as Uint8Array;
    expect([...(trust.manifests?.keys() ?? [])].sort()).toEqual([FIXTURE_PARAMS_SHA, hex(derived)].sort());
    expect(report).toEqual({
      release: "known",
      release_txt: "read",
      params: "read",
      guards: "read",
      derived: 1,
      capped: false,
      unread: 0,
    });
  });

  // the gate stocks a release's vendor rule pack into trust.manifests by its hash, so an adoption of
  // `rules.vendor_pack` is classed from the bodies; bytes that do not hash to the line are left out.
  it("stocks the release's rule pack into the manifests by its hash, and only the bytes the line names", async () => {
    const pack = new TextEncoder().encode('{"fixture":"pack"}');
    const { store, running } = fixtureObjects({ pack });
    const { trust } = await readTrustFacts(store, running);
    expect(trust.manifests?.get(hex(pack))).toEqual(pack);
    const tampered = fixtureObjects({ pack });
    tampered.store.put(`sha256/${hex(pack)}`, new TextEncoder().encode('{"fixture":"other"}'));
    expect((await readTrustFacts(tampered.store, tampered.running)).trust.manifests?.has(hex(pack))).toBe(false);
    const none = fixtureObjects();
    expect([...((await readTrustFacts(none.store, none.running)).trust.manifests?.keys() ?? [])]).not.toContain(
      hex(pack),
    );
  });

  it("retries a named pack that is missing on the first read", async () => {
    const pack = Buffer.from('{"v":1,"ctx":"wardensec.rulepack.v1","serial":1,"rules":[]}');
    const { store, running } = fixtureObjects({ pack });
    const name = `sha256/${hex(pack)}`;
    let reads = 0;
    const result = await readTrustFacts(
      {
        list: (prefix) => store.list(prefix),
        get: (key) => (key === name && ++reads === 1 ? Promise.resolve(null) : store.get(key)),
      },
      running,
    );
    expect(result.report.gaps).toBeUndefined();
    expect(reads).toBe(2);
    expect(result.trust.manifests?.get(hex(pack))).toEqual(pack);
  });

  it("reads another release's params.json from a release.txt whose file set this build does not list", async () => {
    const { store, running } = fixtureObjects();
    const params = new TextEncoder().encode(
      '{"v":1,"widening":[],"time_boxed":[],"never_replace":{},"templates":{}}\n',
    );
    const later = new TextEncoder().encode(
      Buffer.from(fixtureRelease().text)
        .toString("latin1")
        .replace(FIXTURE_PARAMS_SHA, hex(params))
        .replace(/(\nfile [^\n]*)(\ncanon )/, `$1\nfile zz-later.json sha256:${"1".repeat(64)} 10$2`),
    );
    store.put(`sha256/${hex(later)}`, later).put(`sha256/${hex(params)}`, params);
    store.put(`gate/derived/${hex(later)}.json`, derivedBytes(hex(later)), 5);
    const { trust } = await readTrustFacts(store, running);
    expect(trust.manifests?.get(hex(params))).toEqual(params);
  });

  it("with no running release, or no bucket, passes only what the folder knows", async () => {
    const { store, running } = fixtureObjects();
    expect((await readTrustFacts(store, undefined)).trust).toEqual({ models: [] });
    expect(store.gets + store.lists).toBe(0);
    const none = await readTrustFacts(null, running);
    expect(none.trust).toEqual(baseTrust(running));
    expect(none.report).toMatchObject({ release: "known", params: "unread", guards: "unread" });
  });

  it("folds install.params by the release's params.json; without it the fold says params_unknown", async () => {
    const { L, params } = fixtureLedger();
    const whole = await readTrustFacts(fixtureObjects().store, fixtureObjects().running);
    expect(trustOutcome(foldWith(L, whole.trust), params)).toEqual({
      status: "folded",
      decision: { cls: "root", lock_s: lockRow("root").solo_lock_s },
      refused: null,
    });
    // Every folder passes the record as well as its models, or the record could not be judged.
    expect(trustOutcome(foldWith(L, { models: [] }), params).refused).toBe("params_unknown");
    // params.json not held: no default stands in for it.
    const missing = await readTrustFacts(fixtureObjects({ params: false }).store, fixtureObjects().running);
    expect(missing.trust.release?.params_sha256).toBe(FIXTURE_PARAMS_SHA);
    expect(missing.report.params).toBe("absent");
    expect(trustOutcome(foldWith(L, missing.trust), params).refused).toBe("params_unknown");
  });

  it("leaves out bytes that do not hash to their name, and guards release.txt does not bind", async () => {
    const { store, release, running } = fixtureObjects();
    store.put(`sha256/${FIXTURE_PARAMS_SHA}`, new Uint8Array(Buffer.from("{}\n")));
    let r = await readTrustFacts(store, running);
    expect(r.trust.manifests?.has(FIXTURE_PARAMS_SHA) ?? false).toBe(false);
    expect(r.report).toMatchObject({ params: "unread", unread: 1 });

    // A release.json whose facts are not release.txt's names no guards the folder will pass.
    const other = fixtureObjects();
    const m = JSON.parse(Buffer.from(other.release.json).toString("utf8")) as Record<string, Json>;
    const forged = new Uint8Array(Buffer.from(JSON.stringify({ ...m, seq: 16, rollback_floor: 14, from: 13 })));
    const forgedSha = createHash("sha256").update(forged).digest("hex");
    other.store
      .put(`sha256/${forgedSha}`, forged)
      .put(`stock/${release.release_sha256}.txt`, Buffer.from(`json sha256:${forgedSha}\n`));
    r = await readTrustFacts(other.store, running);
    expect(r.trust.release?.guards).toBeUndefined();
    expect(r.report.guards).toBe("unread");

    // release.txt that is not the running release's: no params hash at all.
    const swapped = fixtureObjects();
    swapped.store.put(`sha256/${release.release_sha256}`, new Uint8Array(Buffer.from("wardensec-release 2\n")));
    r = await readTrustFacts(swapped.store, running);
    expect(r.trust.release).toEqual(running);
    expect(r.report.release_txt).toBe("unread");
  });

  // Guards are bound to release.txt's own file lines, as ReleaseManifestV2 binds them. Someone who can stock a
  // release.json with release.txt's facts and other guards must not choose FoldTrust.release.guards.
  it("passes no guards that disagree with release.txt's file lines or name a shipped enclave", async () => {
    const { store, release, running } = fixtureObjects();
    const m = JSON.parse(Buffer.from(release.json).toString("utf8")) as Record<string, Json>;
    const real = m.guards as Record<string, string>;
    for (const guards of [
      { ...real, verifier: "3".repeat(64) },
      { ...real, fence_writer: "4".repeat(64) },
      { ...real, enclave: "5".repeat(64) },
    ]) {
      const forged = new Uint8Array(Buffer.from(JSON.stringify({ ...m, guards })));
      const forgedSha = createHash("sha256").update(forged).digest("hex");
      store
        .put(`sha256/${forgedSha}`, forged)
        .put(`stock/${release.release_sha256}.txt`, Buffer.from(`json sha256:${forgedSha}\n`));
      const r = await readTrustFacts(store, running);
      expect(r.trust.release?.guards, JSON.stringify(guards)).toBeUndefined();
      expect(r.report.guards).toBe("unread");
    }
  });

  it("a legacy release.json without guards passes none: unknown, which widens", async () => {
    const { store, running } = fixtureObjects({ guards: null });
    const r = await readTrustFacts(store, running);
    expect(r.trust.release?.guards).toBeUndefined();
    expect(r.trust.release?.params_sha256).toBe(FIXTURE_PARAMS_SHA);
    expect(r.report.guards).toBe("absent");
  });

  it("never throws: a failed read is counted and the rest still arrives", async () => {
    const { store, running } = fixtureObjects();
    store.fail = (key) => key.startsWith("stock/") || key === DERIVED_PREFIX;
    const r = await readTrustFacts(store, running);
    expect(r.trust.release?.params_sha256).toBe(FIXTURE_PARAMS_SHA);
    expect(r.trust.release?.guards).toBeUndefined();
    expect(r.report).toMatchObject({ guards: "unread", derived: 1, unread: 2 });
    store.fail = () => true;
    const all = await readTrustFacts(store, running);
    expect(all.trust).toEqual(baseTrust(running));
    expect(all.report).toMatchObject({ release_txt: "unread", params: "unread", derived: 0 });
  });

  it("bounds derived history and rechecks non-content-addressed evidence when warm", async () => {
    const { store, running } = fixtureObjects();
    for (let i = 0; i < MAX_DERIVED + 3; i++) {
      const r = i.toString(16).padStart(64, "9");
      store.put(`gate/derived/${r}.json`, derivedBytes(r), 100 + i);
    }
    store.put("gate/derived/not-a-release.json", derivedBytes("a".repeat(64)), 10_000);
    const cache = new Map<string, Uint8Array>();
    const r = await readTrustFacts(store, running, cache);
    expect(r.report).toMatchObject({ derived: MAX_DERIVED + 1, capped: true });
    const oldest = (0).toString(16).padStart(64, "9");
    expect(r.trust.manifests?.has(hex(derivedBytes(oldest))) ?? false).toBe(false);
    const before = store.gets;
    const again = await readTrustFacts(store, running, cache);
    expect(again.trust).toEqual(r.trust);
    expect(again.report.gaps).toEqual(r.report.gaps);
    // One look for each archived release, which this bucket does not hold.
    expect(store.gets - before).toBe(3 * MAX_DERIVED + 2 + Object.keys(HISTORY_RELEASES).length);
  });
});

describe("release files carried with an export", () => {
  it("replays a recorded read to the same trust, with nothing else to read from", async () => {
    const pack = Buffer.from('{"v":1,"ctx":"wardensec.rulepack.v1","serial":1,"rules":[]}');
    const { store, running } = fixtureObjects({ pack });
    const recorded = recordReleaseObjects(store);
    const live = await readTrustFacts(recorded.objects, running);
    expect([...recorded.held.keys()].sort()).toEqual([...store.objects.keys()].sort());
    const again = await readTrustFacts(replayReleaseObjects(recorded.held), running);
    expect(again.trust).toEqual(live.trust);
    expect(again.report).toEqual(live.report);
  });

  it("keeps a bounded number of files, and passes on what the bucket said", async () => {
    const small = Uint8Array.of(1);
    const over = new Uint8Array(1_048_577);
    const { objects, held } = recordReleaseObjects({
      get: (key) =>
        key === "fail"
          ? Promise.reject(new Error("AccessDenied"))
          : Promise.resolve(key === "none" ? null : key === "over" ? over : small),
    });
    await expect(objects.get("fail")).rejects.toThrow("AccessDenied");
    expect(await objects.get("none")).toBeNull();
    expect(await objects.get("over")).toBe(over);
    expect(held.size).toBe(0);
    for (let i = 0; i < MAX_RECORDED + 5; i++) expect(await objects.get(`k${i}`)).toBe(small);
    expect(held.size).toBe(MAX_RECORDED);
    expect(objects.list).toBeUndefined();
  });

  it("says which ledgers are judged by release files", () => {
    const { L: settings } = fixtureLedger();
    expect(needsReleaseFacts(settings.input())).toBe(true);
    const of = (put: (L: Ledger, key: ReturnType<typeof newKey>) => void) => {
      const L = new Ledger();
      const key = newKey(keeperId(1));
      L.genesis([key]);
      put(L, key);
      return needsReleaseFacts(L.input());
    };
    const policy = (key: string) => (L: Ledger, k: ReturnType<typeof newKey>) =>
      void L.put("policy.change", keeperId(1), { change: { key, op: "set", value: 1 }, effect: {} }, { key: k });
    expect(of(() => undefined)).toBe(false);
    expect(of(policy("rules.vendor_pack"))).toBe(true);
    expect(of(policy("digest.max_items"))).toBe(false);
    expect(of((L, key) => void L.put("release.adopt", keeperId(1), { version: "1.0.1" }, { key }))).toBe(true);
    expect(needsReleaseFacts({ ...settings.input(), hub: null })).toBe(false);
  });
});

// A distribution-form adoption is judged against the derived manifests the reader supplies: with them it waits what its
// delta says; without them it cannot be compared and waits the widening row.
describe("release.adopt with the reader's manifests", () => {
  const K1 = keeperId(1);
  const h = (c: string) => c.repeat(64);
  const G = { verifier: h("3"), fence_writer: h("4"), enclave: h("5") };
  const GENESIS = { release_sha256: h("a"), kernel_sha256: h("b") };
  const body = (release: string, derived: string, over: Record<string, Json> = {}): Record<string, Json> => ({
    version: "1.0.1",
    release_sha256: release,
    kernel_sha256: GENESIS.kernel_sha256,
    guards: G,
    trust: trustHashes(ownTrust([])) as Record<string, Json>,
    seq: 2,
    root_serial: 1,
    counted_kids: ["wdr-0123456789abcdef"],
    capabilities_sha256: h("c"),
    capabilities_defend_sha256: h("d"),
    detection_sha256: h("e"),
    params_sha256: h("f"),
    derived_sha256: derived,
    trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, h("1")])),
    capability_delta: [],
    detection_delta: [],
    source_delta_sha256: h("9"),
    from: { version: "1.0.0", seq: 1, release_sha256: GENESIS.release_sha256 },
    rollback: false,
    below_floor: false,
    ...over,
  });
  const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);

  it("withholds a conclusion when a signed adoption names missing historical evidence", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const release = h("2");
    const bytes = derivedBytes(release);
    const derived = hex(bytes);
    L.put("release.adopt", K1, body(release, derived, { params_sha256: FIXTURE_PARAMS_SHA }), { key: a });
    const manifests = new Map<string, Uint8Array>([
      [derived, bytes],
      [FIXTURE_PARAMS_SHA, FIXTURE_PARAMS],
    ]);
    const trust = { models: [], release: { ...GENESIS, guards: G }, manifests };
    const input = L.input({ trust });
    const healthy = foldEvidence(input, L.now());
    expect(healthy).toEqual(fold(input, L.now()));
    expect(healthy.decisions.some((decision) => decision.kind === "release.adopt")).toBe(true);
    for (const [kind, hash] of [
      ["derived release", derived],
      ["parameters", FIXTURE_PARAMS_SHA],
    ] as const) {
      const remaining = new Map(manifests);
      remaining.delete(hash);
      const partial = { ...input, trust: { ...trust, manifests: remaining } };
      expect(fold(partial, L.now()).degraded).toBeNull();
      const refused = foldEvidence(partial, L.now());
      expect(refused.degraded).toBe("unread");
      expect(evidenceOf(refused)).toContainEqual({ kind, key: `sha256/${hash}` });
    }
  });

  async function adoptTwice(hold: boolean) {
    const R1 = h("2");
    const R2 = h("6");
    const store = new MemoryReleaseObjects()
      .put(`gate/derived/${R1}.json`, derivedBytes(R1), 1)
      .put(`gate/derived/${R2}.json`, derivedBytes(R2), 2);
    const running = { ...GENESIS };
    // The running release is genesis's; its guards come from its release.json, which this bucket does not hold.
    const read = async (): Promise<FoldTrust> => {
      const f = await readTrustFacts(store, running);
      return { ...f.trust, release: { ...running, guards: G } };
    };
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    L.put("release.adopt", K1, body(R1, hex(derivedBytes(R1))), { key: a });
    L.wait(3 * DAY + 10 * MIN);
    expect(foldWith(L, await read()).trust.adopted?.release_sha256).toBe(R1);
    if (!hold) store.objects.delete(`gate/derived/${R2}.json`);
    const p = L.put(
      "release.adopt",
      K1,
      body(R2, hex(derivedBytes(R2)), {
        version: "1.0.2",
        seq: 3,
        from: { version: "1.0.1", seq: 2, release_sha256: R1 },
      }),
      { key: a },
    );
    return { s: foldWith(L, await read()), p };
  }

  it("waits 24 hours when the gate's derivation is held, the root.long lock when it is not", async () => {
    const held = await adoptTwice(true);
    expect(decisionOf(held.s, held.p)?.lock_s).toBe(lockRow("root").solo_lock_s);
    const blind = await adoptTwice(false);
    expect(decisionOf(blind.s, blind.p)?.lock_s).toBe(lockRow("root.long").solo_lock_s);
    expect(blind.s.install_records.adopt_widens[blind.p.body_sha256]).toEqual(["not_comparable"]);
  });

  it("still reads a setting signed on the founding release after a later release runs", async () => {
    const { L, key, params } = fixtureLedger();
    const first = fixtureRelease();
    L.wait(3 * DAY + 10 * MIN); // the setting takes effect
    const nextText = new TextEncoder().encode(
      Buffer.from(first.text)
        .toString("latin1")
        .replace(/(\nfile [^\n]*)(\ncanon )/, `$1\nfile zz-later.json sha256:${"1".repeat(64)} 10$2`),
    );
    const next = hex(nextText);
    const { store } = fixtureObjects();
    store.put(`sha256/${next}`, nextText);
    store.put(`gate/derived/${next}.json`, derivedBytes(next), 5);
    L.put(
      "release.adopt",
      K1,
      body(next, hex(derivedBytes(next)), {
        version: "1.4.3",
        seq: 16,
        params_sha256: FIXTURE_PARAMS_SHA,
        from: { version: "1.4.2", seq: 15, release_sha256: first.release_sha256 },
      }),
      { key },
    );
    L.wait(3 * DAY + 10 * MIN); // the adoption takes effect
    const running = { release_sha256: next, kernel_sha256: FIXTURE_KERNEL };
    const { trust } = await readTrustFacts(store, running, undefined, [first.release_sha256]);
    const state = foldEvidence(L.input({ trust }), L.now());
    expect(evidenceOf(state)).toEqual([]);
    expect(state.degraded).toBeNull();
    expect(state.trust.adopted?.release_sha256).toBe(next);
    expect(trustOutcome(state, params).refused).toBeNull();
  });

  it("keeps the founding setting refused when that release's text or params.json cannot be read", async () => {
    for (const lost of ["text", "params"] as const) {
      const { L, params } = fixtureLedger();
      const { store, release } = fixtureObjects({ derived: false });
      const running = { release_sha256: h("2"), kernel_sha256: FIXTURE_KERNEL };
      store.objects.delete(`sha256/${lost === "text" ? release.release_sha256 : FIXTURE_PARAMS_SHA}`);
      const read = await readTrustFacts(store, running, undefined, [release.release_sha256]);
      expect(read.report.gaps?.some((g) => g.key.includes(release.release_sha256)) ?? false).toBe(false);
      expect(trustOutcome(foldWith(L, read.trust), params).refused).toBe("params_unknown");
      expect(foldEvidence(L.input({ trust: read.trust }), L.now()).degraded).toBe("unread");
    }
  });

  it("looks for every archived release when no ledger was read, and one the bucket lacks is no gap", async () => {
    const { store, running } = fixtureObjects();
    const asked: string[] = [];
    const { report } = await readTrustFacts(
      {
        list: (prefix) => store.list(prefix),
        get: (key) => {
          asked.push(key);
          return store.objects.has(key) ? store.get(key) : Promise.reject(new Error("AccessDenied"));
        },
      },
      running,
    );
    const archive = Object.keys(HISTORY_RELEASES);
    expect(archive.length).toBeGreaterThan(0);
    for (const sha of archive) expect(asked).toContain(`sha256/${sha}`);
    expect(report.unread).toBe(0);
    expect(report.gaps).toBeUndefined();
  });
});
