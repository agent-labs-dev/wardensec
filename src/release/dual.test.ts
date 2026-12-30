import { describe, expect, it } from "vitest";
import { checkStocked, loadRelease, type ReleaseStore } from "../gate/release-load.js";
import { loadReleaseDir } from "../setup/release-dir.js";
import { CHAIN_ROOT1, CHAIN_ROOT2 } from "./__fixtures__/chain.js";
import { dualOne, dualTwo, signatures } from "./__fixtures__/dual.js";
import { aged, release, witnessFixture } from "./__fixtures__/witness.js";
import { INDEX_NAMESPACE } from "./index.js";
import { type CountAt, countSignatures, parseRoot, ROOT_NAMESPACE, sha256Hex, verifyRootChain } from "./root.js";
import { stockKey } from "./stock.js";
import { RELEASE_NAMESPACE } from "./verify.js";

const { files, index } = witnessFixture({ root: dualTwo });
const full = new Map([...files, ...signatures()]);
const sha = sha256Hex(release.text);

function setup(map: typeof full) {
  return loadReleaseDir(
    {
      read: (path) => map.get(path.slice(1)) ?? null,
      list: (path) =>
        [...map.keys()]
          .filter((name) => name.startsWith(path.slice(1)))
          .map((name) => name.slice(path === "/" ? 0 : path.length))
          .filter((name) => !name.includes("/")),
    },
    "/",
    { builtInRoot: dualOne },
  );
}
function gate(map: typeof full) {
  const objects = new Map<string, Uint8Array>();
  const put = (bytes: Uint8Array) => {
    const hash = sha256Hex(bytes);
    objects.set(`sha256/${hash}`, bytes);
    return hash;
  };
  const lines = [`json sha256:${put(release.json)}`, `root 2 sha256:${put(dualTwo)}`];
  for (const [name, data] of map) {
    const m = /^(.*)\.(wd[rp]-[a-f0-9]+)\.sig$/.exec(name);
    if (m) lines.push(`sig ${name.startsWith("root/") ? "root" : m[1]} ${m[2]} sha256:${put(data)}`);
    else put(data);
  }
  objects.set(stockKey(sha), Buffer.from(`${lines.join("\n")}\n`));
  const store: ReleaseStore = {
    get: async (key) => objects.get(key) ?? null,
    list: async (prefix) => [...objects.keys()].filter((key) => key.startsWith(prefix)),
    putIfAbsent: (key, data) => {
      if (objects.has(key)) return Promise.resolve("exists" as const);
      objects.set(key, data);
      return Promise.resolve("put" as const);
    },
  };
  return {
    store,
    load: () =>
      loadRelease(store, {
        builtInRoot: dualOne,
        release_sha256: sha,
        allowCandidate: false,
        now: aged,
        index_chain: [sha256Hex(index)],
      }),
  };
}

describe("hybrid release directory and stocked gate", () => {
  it("carries post-quantum retire bounds and enforces them on historical signatures", () => {
    const parsed = parseRoot(dualTwo);
    if (!parsed.ok) throw new Error(parsed.code);
    const record = parsed.root;
    const kid = record.pqSigning?.find((k) => k.role === "release")?.kid;
    const rootKid = record.pqSigning?.find((k) => k.role === "root")?.kid;
    if (!kid || !rootKid) throw new Error("Missing signing keys");
    const retire = (lines: string, base = CHAIN_ROOT2) =>
      parseRoot(Buffer.from(base.toString().replace("end\n", `${lines}\nend\n`)));
    const line = `retire ${kid} serial 7 seq 3`;
    const later = retire(`${line}\nretire ${rootKid} serial 7 seq 3`);
    if (!later.ok) throw new Error(later.code);
    expect(later.root.retireSoftware.get(kid)).toEqual({ serial: 7, seq: 3 });
    expect(later.root.retireLines).toContain(line);
    expect(retire(line, dualTwo)).toMatchObject({ code: "ROOT_RETIRED_KEY_LISTED" });
    for (const invalid of [
      `retire ${kid} 1`,
      `retire ${kid} feed-seq 1`,
      `${line}\n${line}`,
      line.replace("seq 3", "seq 0"),
    ])
      expect(retire(invalid)).toMatchObject({ code: "ROOT_GRAMMAR" });

    const count = (path: string, message: Buffer, namespace: string, at?: CountAt) =>
      countSignatures({
        message,
        sigs: [...full].filter(([name]) => name.startsWith(`${path}.`)).map(([, bytes]) => bytes),
        record,
        role: namespace === ROOT_NAMESPACE ? "root" : "release",
        namespace,
        distrusted: new Set(),
        retiredSoftware: later.root.retireSoftware,
        at,
      });
    expect(count("index.txt", index, INDEX_NAMESPACE, { index_serial: 7 })).toHaveLength(2);
    expect(count("index.txt", index, INDEX_NAMESPACE, { index_serial: 8 })).toEqual([]);
    expect(count("release.txt", release.text, RELEASE_NAMESPACE, { release_seq: 3 })).toHaveLength(2);
    expect(count("release.txt", release.text, RELEASE_NAMESPACE, { release_seq: 4 })).toEqual([]);
    expect(count("release.txt", release.text, RELEASE_NAMESPACE)).toEqual([]);
    expect(count("root/2.txt", dualTwo, ROOT_NAMESPACE)).toEqual([]);
  });

  it("keeps both thresholds across setup, stock and stored index replay", async () => {
    const local = setup(full);
    expect(local).toMatchObject({ ok: true });
    if (!local.ok) throw new Error(local.why);
    expect(local.bytes.sigs.filter((s) => s.kid.startsWith("wdp-"))).toHaveLength(6);
    const { store, load } = gate(full);
    const first = await load();
    expect(first).toMatchObject({ ok: true, stored: [1] });
    if (!first.ok) throw new Error(first.detail);
    expect(
      await checkStocked(store, {
        release_sha256: sha,
        index_chain: [],
        builtInRoot: dualOne,
        now: aged,
        storedIndexOnly: true,
      }),
    ).toMatchObject({ ok: true, index: { serial: 1 } });
  });
  for (const path of ["root/2.txt", "index.txt", "release.txt"]) {
    for (const family of ["wdr", "wdp"]) {
      it(`requires both distinct ${family} signers for ${path}`, async () => {
        const entries = [...full.keys()].filter((name) => name.startsWith(`${path}.${family}-`));
        const bad = new Map(full);
        const [first, second] = entries;
        const copy = second && bad.get(second);
        if (!first || !copy) throw new Error("Missing signatures");
        bad.set(first, copy);
        expect(setup(bad).ok).toBe(false);
        expect((await gate(bad).load()).ok).toBe(false);
      });
    }
  }
  it("rejects a role substitution, a dropped PQ policy and a classical-only introduction", () => {
    expect(parseRoot(Buffer.from(dualTwo.toString().replace(" root MII", " release MII"))).ok).toBe(false);
    expect(verifyRootChain(dualOne, [{ bytes: CHAIN_ROOT2, sigs: [] }])).toMatchObject({ code: "ROOT_DOWNGRADE" });
    expect(verifyRootChain(CHAIN_ROOT1, [{ bytes: dualTwo, sigs: [] }])).toMatchObject({ code: "ROOT_DOWNGRADE" });
  });
});
