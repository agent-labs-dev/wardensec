import { describe, expect, it } from "vitest";
import { FIXTURE_ROOT_1, FIXTURE_ROOT_1_SHA256, R1_RELEASE, R1_ROOT } from "./__fixtures__/root-1.js";
import {
  attestHash,
  curator,
  feedKey,
  logKey,
  type RootSpec,
  rootText,
  WITNESSES,
  witness,
} from "./__fixtures__/roots.js";
import { signer, type TestSigner } from "./__fixtures__/sshsig/sign.js";
import vectors from "./__fixtures__/witness-transition.v1.json" with { type: "json" };
import {
  countSignatures,
  feedKeyId,
  loadBuiltInRoot,
  parseRoot,
  RELEASE_APPLICATION,
  ROOT_APPLICATION,
  ROOT_NAMESPACE,
  type RootFile,
  requirementLowered,
  sha256Hex,
  spkiAlg,
  thresholdMet,
  verifyRootChain,
} from "./root.js";
import { ED25519 } from "./sshsig.js";

// Root 1 of these suites is the fixture test root, never src/release/data/root-1.txt: the root this build ships is the
// real one once the ceremony has run, and no suite holds its keys.
const ROOT1 = FIXTURE_ROOT_1;

const rootKeys = (gen: string, n = 3) =>
  Array.from({ length: n }, (_, i) => signer(`${gen} root ${i}`, undefined, ROOT_APPLICATION));
const relKeys = (gen: string, n = 3) => Array.from({ length: n }, (_, i) => signer(`${gen} rel ${i}`));

function signed(bytes: Buffer, by: TestSigner[]): RootFile {
  return { bytes, sigs: by.map((k, i) => k.sign(bytes, ROOT_NAMESPACE, { counter: i + 1 })) };
}

// Root 1's software keys, re-made from the same labels the fixture root was built from.
const r1 = R1_ROOT;
const g2 = { root: rootKeys("g2"), release: relKeys("g2") };
const g3 = { root: rootKeys("g3"), release: relKeys("g3") };
const root2 = rootText({ serial: 2, ...g2 });
const root3 = rootText({ serial: 3, ...g3 });
const step2 = signed(root2, [r1[0], r1[1], g2.root[0], g2.root[2]] as TestSigner[]);
const step3 = signed(root3, [g2.root[1], g2.root[2], g3.root[0], g3.root[1]] as TestSigner[]);
const test = { allowTestRoots: true };

describe("root 1", () => {
  it("of the suites is the test root that shipped before the ceremony, and a product build refuses it", () => {
    expect(sha256Hex(ROOT1)).toBe(FIXTURE_ROOT_1_SHA256);
    const parsed = parseRoot(ROOT1);
    expect(parsed.ok && [parsed.root.serial, parsed.root.test, parsed.root.keys.length]).toEqual([1, true, 6]);
    expect(parsed.ok && parsed.root.keys.map((k) => k.kid)).toEqual([...r1, ...R1_RELEASE].map((k) => k.kid));
    // the `test` line, not the software keys, makes it a test root.
    expect(ROOT1.toString().split("\n")[1]).toBe("test");
    expect(loadBuiltInRoot(ROOT1)).toEqual({ ok: false, code: "ROOT_TEST" });
    expect(verifyRootChain(ROOT1, [], test).ok).toBe(true);
  });

  // The ceremony's root (docs/release-ceremony.md, "Root 1, once"): no `test` line, so a product build loads it and
  // every later root must be signed by its root keys; a root signed under the test root's keys is refused.
  it("from the ceremony loads in a product build, and only its own root keys can sign root 2", () => {
    const p1 = { root: rootKeys("p1"), release: relKeys("p1") };
    const prod1 = rootText({ serial: 1, ...p1 });
    expect(loadBuiltInRoot(prod1).ok).toBe(true);
    const byProd1 = signed(root2, [p1.root[0], p1.root[1], g2.root[0], g2.root[1]] as TestSigner[]);
    expect(verifyRootChain(prod1, [byProd1]).ok).toBe(true);
    const byTestRoot = signed(root2, [r1[0], r1[1], g2.root[0], g2.root[1]] as TestSigner[]);
    expect(verifyRootChain(prod1, [byTestRoot])).toEqual({ ok: false, code: "ROOT_UNSIGNED_BY_PREVIOUS" });
    expect(verifyRootChain(ROOT1, [byTestRoot], test).ok).toBe(true);
    const byOne = signed(root2, [p1.root[0], g2.root[0], g2.root[1]] as TestSigner[]);
    expect(verifyRootChain(prod1, [byOne])).toEqual({ ok: false, code: "ROOT_UNSIGNED_BY_PREVIOUS" });
  });

  it("must be serial 1", () => {
    expect(verifyRootChain(root2, [], test)).toEqual({ ok: false, code: "ROOT_NOT_BUILT_IN" });
  });

  // This test's subject changed: a test root is one carrying the `test` line, refused anywhere in a chain (ROOT_TEST);
  // software keys alone do not make one.
  it("is refused anywhere in a chain when it carries the `test` line, unless the suite allows test roots", () => {
    const soft = rootText({ serial: 2, root: g2.root, release: [signer("soft", ED25519), ...g2.release] });
    const file = signed(soft, [r1[0], r1[1], g2.root[0], g2.root[1]] as TestSigner[]);
    expect(verifyRootChain(ROOT1, [file], test).ok).toBe(true);
    const sk1 = rootText({ serial: 1, ...g2 });
    expect(verifyRootChain(sk1, [file])).toEqual({ ok: false, code: "ROOT_TEST" });
    const sk2 = rootText({ serial: 2, ...g2, test: true });
    expect(verifyRootChain(sk1, [signed(sk2, [...g2.root.slice(0, 2), ...g2.root.slice(0, 2)])])).toEqual({
      ok: false,
      code: "ROOT_TEST",
    });
  });
});

describe("the chain", () => {
  it("walks 1 to N and ends on the newest root", () => {
    const r = verifyRootChain(ROOT1, [step2, step3], test);
    expect(r.ok && [r.state.current.serial, [...r.state.roots.keys()]]).toEqual([3, [1, 2, 3]]);
  });

  it("needs both thresholds at each step", () => {
    expect(verifyRootChain(ROOT1, [signed(root2, [g2.root[0], g2.root[1]] as TestSigner[])], test)).toEqual({
      ok: false,
      code: "ROOT_UNSIGNED_BY_PREVIOUS",
    });
    expect(verifyRootChain(ROOT1, [signed(root2, [r1[0], r1[1]] as TestSigner[])], test)).toEqual({
      ok: false,
      code: "ROOT_UNSIGNED_BY_ITSELF",
    });
    expect(verifyRootChain(ROOT1, [signed(root2, [r1[0], g2.root[0], g2.root[1]] as TestSigner[])], test)).toEqual({
      ok: false,
      code: "ROOT_UNSIGNED_BY_PREVIOUS",
    });
    // Release keys sign nothing in the root chain.
    const byRelease = signed(root2, [r1[0], r1[1], g2.release[0], g2.release[1]] as TestSigner[]);
    expect(verifyRootChain(ROOT1, [byRelease], test)).toEqual({ ok: false, code: "ROOT_UNSIGNED_BY_ITSELF" });
  });

  it("refuses a skipped serial and a downgrade", () => {
    const root4 = rootText({ serial: 4, ...g3 });
    expect(verifyRootChain(ROOT1, [step2, signed(root4, [...g2.root, ...g3.root])], test)).toEqual({
      ok: false,
      code: "ROOT_SERIAL_SKIPPED",
    });
    expect(verifyRootChain(ROOT1, [step2, step2], test)).toEqual({ ok: false, code: "ROOT_DOWNGRADE" });
    expect(verifyRootChain(ROOT1, [signed(Buffer.from(ROOT1), r1)], test)).toEqual({
      ok: false,
      code: "ROOT_DOWNGRADE",
    });
  });

  it("counts a key once however many signatures it made", () => {
    const k = g2.root[0] as TestSigner;
    const twice: RootFile = {
      bytes: root2,
      sigs: [r1[0], r1[1]]
        .map((s) => (s as TestSigner).sign(root2, ROOT_NAMESPACE))
        .concat([k.sign(root2, ROOT_NAMESPACE, { counter: 1 }), k.sign(root2, ROOT_NAMESPACE, { counter: 2 })]),
    };
    expect(verifyRootChain(ROOT1, [twice], test)).toEqual({ ok: false, code: "ROOT_UNSIGNED_BY_ITSELF" });
  });

  it("carries every distrust line forward and never counts a distrusted key", () => {
    const bad = g2.root[0] as TestSigner;
    const root3d = rootText({ serial: 3, ...g3, distrust: [bad.kid] });
    // Signed by the distrusted key and one other old root key: one counts, threshold 2 is not met.
    expect(
      verifyRootChain(ROOT1, [step2, signed(root3d, [bad, g2.root[1], ...g3.root] as TestSigner[])], test),
    ).toEqual({ ok: false, code: "ROOT_UNSIGNED_BY_PREVIOUS" });
    const ok3 = signed(root3d, [g2.root[1], g2.root[2], ...g3.root] as TestSigner[]);
    const r = verifyRootChain(ROOT1, [step2, ok3], test);
    expect(r.ok && [...r.state.distrusted]).toEqual([bad.kid]);
    const g4 = { root: rootKeys("g4"), release: relKeys("g4") };
    const dropped = rootText({ serial: 4, ...g4 });
    expect(verifyRootChain(ROOT1, [step2, ok3, signed(dropped, [...g3.root, ...g4.root])], test)).toEqual({
      ok: false,
      code: "ROOT_DISTRUST_DROPPED",
    });
    const kept = rootText({ serial: 4, ...g4, distrust: [bad.kid] });
    expect(verifyRootChain(ROOT1, [step2, ok3, signed(kept, [...g3.root, ...g4.root])], test).ok).toBe(true);
  });

  it("carries every retire line forward, fills the retired bound and honors it", () => {
    const old = g2.release[0] as TestSigner;
    const root3r = rootText({ serial: 3, ...g3, retire: [[old.kid, 40]] });
    const ok3 = signed(root3r, [g2.root[1], g2.root[2], ...g3.root] as TestSigner[]);
    const r = verifyRootChain(ROOT1, [step2, ok3], test);
    if (!r.ok) throw new Error(r.code);
    expect([...r.state.retired]).toEqual([[old.kid, 40]]);
    // A release signed under root 2 by the retired key counts at or below its counter and never above it.
    const msg = Buffer.from("a release\n");
    const count = (counter: number) =>
      countSignatures({
        message: msg,
        sigs: [old.sign(msg, "wardensec-release-v1", { counter })],
        record: r.state.roots.get(2) as never,
        role: "release",
        namespace: "wardensec-release-v1",
        distrusted: r.state.distrusted,
        retired: r.state.retired,
      }).length;
    expect([count(39), count(40), count(41)]).toEqual([1, 1, 0]);
    const g4 = { root: rootKeys("g4"), release: relKeys("g4") };
    const dropped = rootText({ serial: 4, ...g4 });
    expect(verifyRootChain(ROOT1, [step2, ok3, signed(dropped, [...g3.root, ...g4.root])], test)).toEqual({
      ok: false,
      code: "ROOT_RETIRE_DROPPED",
    });
    const changed = rootText({ serial: 4, ...g4, retire: [[old.kid, 41]] });
    expect(verifyRootChain(ROOT1, [step2, ok3, signed(changed, [...g3.root, ...g4.root])], test)).toEqual({
      ok: false,
      code: "ROOT_RETIRE_DROPPED",
    });
    const kept = rootText({ serial: 4, ...g4, retire: [[old.kid, 40]] });
    const r4 = verifyRootChain(ROOT1, [step2, ok3, signed(kept, [...g3.root, ...g4.root])], test);
    expect(r4.ok && [...r4.state.retired]).toEqual([[old.kid, 40]]);
  });

  it("exposes the newest root's `reset` and does not carry it", () => {
    const target = "cd".repeat(32);
    const root3r = rootText({ serial: 3, ...g3, reset: [41, target] });
    const ok3 = signed(root3r, [g2.root[1], g2.root[2], ...g3.root] as TestSigner[]);
    const r = verifyRootChain(ROOT1, [step2, ok3], test);
    expect(r.ok && r.state.current.reset).toEqual({ serial: 41, sha256: target });
    const g4 = { root: rootKeys("g4"), release: relKeys("g4") };
    const r4 = verifyRootChain(
      ROOT1,
      [step2, ok3, signed(rootText({ serial: 4, ...g4 }), [...g3.root, ...g4.root])],
      test,
    );
    expect(r4.ok && r4.state.current.reset).toBe(null);
  });
});

describe("a root file", () => {
  const parse = (b: Buffer) => {
    const r = parseRoot(b);
    return r.ok ? "ok" : r.code;
  };

  it("refuses a key in two roles, a duplicate key and a kid that is not its key's", () => {
    const k = g2.root[0] as TestSigner;
    expect(
      parse(
        rootText({ serial: 2, root: g2.root, release: [...g2.release], extraKeys: [`key ${k.kid} release ${k.line}`] }),
      ),
    ).toBe("ROOT_KEY_TWO_ROLES");
    const both = signer("both", undefined, RELEASE_APPLICATION);
    const asRoot = signer("both", undefined, ROOT_APPLICATION);
    expect(parse(rootText({ serial: 2, root: [...g2.root, asRoot], release: [...g2.release, both] }))).toBe(
      "ROOT_KEY_TWO_ROLES",
    );
    expect(parse(rootText({ serial: 2, root: [...g2.root, k], release: g2.release }))).toBe("ROOT_DUPLICATE_KEY");
    const other = g2.root[1] as TestSigner;
    const wrongKid = rootText({ serial: 2, ...g2 })
      .toString()
      .replace(`key ${k.kid}`, `key ${other.kid}`);
    expect(parse(Buffer.from(wrongKid))).toBe("ROOT_KID_MISMATCH");
  });

  it("refuses a security key made for another application", () => {
    expect(parse(rootText({ serial: 2, root: [...g2.root.slice(0, 2), signer("x")], release: g2.release }))).toBe(
      "ROOT_KEY_APPLICATION",
    );
  });

  it("holds each threshold to at least 2 and at most the role's key count", () => {
    expect(parse(rootText({ serial: 2, ...g2, thresholds: [1, 2] }))).toBe("ROOT_THRESHOLD");
    expect(parse(rootText({ serial: 2, ...g2, thresholds: [2, 4] }))).toBe("ROOT_THRESHOLD");
    expect(parse(rootText({ serial: 2, ...g2, thresholds: [3, 3] }))).toBe("ok");
  });

  it("v1.0: one release key at threshold 1, with no witness role and no log, and only that shape", () => {
    const one = { root: g2.root, release: [g2.release[0] as TestSigner], witnesses: [], log: [] };
    const r = parseRoot(rootText({ serial: 2, ...one, thresholds: [2, 1, 0] }));
    expect(r.ok && [r.root.thresholds, r.root.test, r.root.log]).toEqual([
      { root: 2, release: 1, witness: 0 },
      false,
      null,
    ]);
    // Threshold 1 is the one-key root only: any one of several release keys is never enough.
    expect(parse(rootText({ serial: 2, ...g2, witnesses: [], log: [], thresholds: [2, 1, 0] }))).toBe("ROOT_THRESHOLD");
    expect(parse(rootText({ serial: 2, ...one, thresholds: [2, 0, 0] }))).toBe("ROOT_GRAMMAR");
    // The root role keeps its floor of 2.
    expect(parse(rootText({ serial: 2, ...one, thresholds: [1, 1, 0] }))).toBe("ROOT_THRESHOLD");
    // Witness keys listed but not required, or a witness threshold with no log key, stay refused.
    expect(parse(rootText({ serial: 2, ...one, witnesses: WITNESSES, thresholds: [2, 1, 0] }))).toBe("ROOT_THRESHOLD");
    expect(parse(rootText({ serial: 2, ...one, witnesses: WITNESSES, thresholds: [2, 1, 1] }))).toBe(
      "ROOT_LOG_MISSING",
    );
  });

  it("names a witness role and threshold: at least 1 when witnesses are listed, at most the witness count", () => {
    const r = parseRoot(root2);
    expect(r.ok && [r.root.thresholds, r.root.keys.filter((k) => k.role === "witness").map((k) => k.kid)]).toEqual([
      { root: 2, release: 2, witness: 1 },
      WITNESSES.map((w) => w.wkid),
    ]);
    // Witness keys are software keys by design; they do not make a root a test root.
    expect(r.ok && r.root.test).toBe(false);
    expect(parse(rootText({ serial: 2, ...g2, thresholds: [2, 2, 2] }))).toBe("ok");
    expect(parse(rootText({ serial: 2, ...g2, thresholds: [2, 2, 0] }))).toBe("ROOT_THRESHOLD");
    expect(parse(rootText({ serial: 2, ...g2, thresholds: [2, 2, 3] }))).toBe("ROOT_THRESHOLD");
    // At launch a production root may name no witness role at all; it then needs no log key either.
    expect(parse(rootText({ serial: 2, ...g2, witnesses: [], thresholds: [2, 2, 0] }))).toBe("ok");
    // A test root may run without witnesses until the first production root.
    const t = parseRoot(ROOT1);
    expect(t.ok && t.root.thresholds.witness).toBe(0);
    const good = root2.toString();
    expect(parse(Buffer.from(good.replace("threshold witness 1\n", "")))).toBe("ROOT_GRAMMAR");
    expect(parse(Buffer.from(good.replace("threshold witness 1", "threshold witness 01")))).toBe("ROOT_GRAMMAR");
  });

  it("holds witness keys to software `ssh-ed25519` keys under a `wdw-` id, in no other role", () => {
    const w = WITNESSES[0] as TestSigner & { wkid: string };
    const good = root2.toString();
    expect(parse(Buffer.from(good.replace(`key ${w.wkid}`, `key ${w.kid}`)))).toBe("ROOT_GRAMMAR");
    const wdwOther = good.replace(`key ${w.wkid}`, `key ${(WITNESSES[1] as { wkid: string }).wkid}`);
    expect(parse(Buffer.from(wdwOther))).toBe("ROOT_KID_MISMATCH");
    const skWitness = signer("sk witness");
    expect(
      parse(rootText({ serial: 2, ...g2, witnesses: [{ ...skWitness, wkid: `wdw-${skWitness.kid.slice(4)}` }] })),
    ).toBe("ROOT_WITNESS_KEY_TYPE");
    const rel = g2.release[0] as TestSigner;
    // The same key as a release key and a witness (same raw key, any key type) is refused.
    const twin = signer("g2 rel 0", ED25519);
    expect(
      parse(rootText({ serial: 2, ...g2, witnesses: [witness("a"), { ...twin, wkid: `wdw-${twin.kid.slice(4)}` }] })),
    ).toBe("ROOT_KEY_TWO_ROLES");
    // A release key line after the witnesses is out of order.
    const late = good.replace("attest ", `key ${rel.kid} release ${rel.line}\nattest `);
    expect(parse(Buffer.from(late))).toBe("ROOT_GRAMMAR");
  });

  // This test's subject changed: `attest` is optional per security key, and required for every one only under `require
  // attested-security-key`.
  it("reads optional `attest` lines, required for every security key only under `require attested-security-key`", () => {
    const r = parseRoot(root2);
    const k = g2.release[1] as TestSigner;
    expect(r.ok && r.root.attest.get(k.kid)).toBe(attestHash(k.kid));
    expect(r.ok && r.root.attest.size).toBe(6);
    const all = [...g2.root, ...g2.release].map((x) => `attest ${x.kid} sha256:${attestHash(x.kid)}`);
    const without = all.filter((l) => !l.includes(k.kid));
    const lacking = parseRoot(rootText({ serial: 2, ...g2, attest: without }));
    expect(lacking.ok && [lacking.root.attest.size, lacking.root.attest.has(k.kid)]).toEqual([5, false]);
    expect(parse(rootText({ serial: 2, ...g2, attest: [] }))).toBe("ok");
    const strict = { serial: 2, ...g2, require: "attested-security-key" } as const;
    expect(parse(rootText({ ...strict, attest: without }))).toBe("ROOT_KEY_UNATTESTED");
    expect(parse(rootText({ ...strict, attest: all.filter((l) => !l.includes(g2.root[0]?.kid as string)) }))).toBe(
      "ROOT_KEY_UNATTESTED",
    );
    for (const bad of [
      [...all, all[0] as string],
      [...all.slice(1), all[0] as string],
      [...all, `attest ${(WITNESSES[0] as { wkid: string }).wkid} sha256:${attestHash("w")}`],
      [...all, `attest ${signer("stranger").kid} sha256:${attestHash("s")}`],
      all.map((l, i) => (i === 0 ? l.replace("sha256:", "sha512:") : l)),
      all.map((l, i) => (i === 0 ? l.replace("sha256:", "") : l)),
      all.map((l, i) => (i === 0 ? l.toUpperCase().replace("ATTEST WDR", "attest wdr") : l)),
    ]) {
      expect(parse(rootText({ serial: 2, ...g2, attest: bad }))).toBe("ROOT_GRAMMAR");
    }
    // A software key cannot be attested, so a test key carries no attest line.
    const soft = signer("soft", ED25519);
    expect(parse(rootText({ serial: 2, root: g2.root, release: [soft, ...g2.release] }))).toBe("ok");
    expect(
      parse(
        rootText({
          serial: 2,
          root: g2.root,
          release: [soft, ...g2.release],
          attest: [...all, `attest ${soft.kid} sha256:${attestHash(soft.kid)}`],
        }),
      ),
    ).toBe("ROOT_GRAMMAR");
  });

  it("carries one transparency-log key whose id is the SHA-256 of its DER bytes", () => {
    const r = parseRoot(root2);
    expect(r.ok && r.root.log?.id).toBe(logKey().id);
    expect(r.ok && r.root.log?.key.equals(logKey().der)).toBe(true);
    expect(parse(rootText({ serial: 2, ...g2, log: [] }))).toBe("ROOT_LOG_MISSING");
    const other = logKey("other");
    expect(parse(rootText({ serial: 2, ...g2, log: [`log ${logKey().id} ${other.der.toString("base64")}`] }))).toBe(
      "ROOT_LOG_KEY",
    );
    const junk = Buffer.from("not a key");
    expect(parse(rootText({ serial: 2, ...g2, log: [`log ${sha256Hex(junk)} ${junk.toString("base64")}`] }))).toBe(
      "ROOT_LOG_KEY",
    );
    expect(parse(rootText({ serial: 2, ...g2, log: [logKey().line, other.line] }))).toBe("ROOT_GRAMMAR");
    expect(parse(rootText({ serial: 2, ...g2, log: [`${logKey().line}=`] }))).not.toBe("ok");
    expect(parse(rootText({ serial: 2, ...g2, log: [`log ${logKey().id}`] }))).toBe("ROOT_GRAMMAR");
  });

  it("reads `retire` and `reset` lines, and refuses malformed ones", () => {
    const gone = signer("gone");
    const r = parseRoot(rootText({ serial: 2, ...g2, retire: [[gone.kid, 4411]], reset: [41, "ab".repeat(32)] }));
    expect(r.ok && [[...r.root.retire], r.root.reset]).toEqual([
      [[gone.kid, 4411]],
      { serial: 41, sha256: "ab".repeat(32) },
    ]);
    expect(parse(rootText({ serial: 2, ...g2, retire: [[gone.kid, 0]] }))).toBe("ok");
    expect(parse(rootText({ serial: 2, ...g2, retire: [[gone.kid, 4294967295]] }))).toBe("ok");
    expect(parse(rootText({ serial: 2, ...g2, retire: [[gone.kid, 4294967296]] }))).toBe("ROOT_GRAMMAR");
    const good = rootText({ serial: 2, ...g2, retire: [[gone.kid, 7]], reset: [41, "ab".repeat(32)] }).toString();
    for (const bad of [
      good.replace(`retire ${gone.kid} 7`, `retire ${gone.kid} 07`),
      good.replace(`retire ${gone.kid} 7`, `retire ${gone.kid} 7\nretire ${gone.kid} 8`),
      good.replace(`retire ${gone.kid} 7`, `retire wdw-${gone.kid.slice(4)} 7`),
      good.replace(`reset 41 ${"ab".repeat(32)}`, `reset 41 ${"ab".repeat(32)}\nreset 42 ${"cd".repeat(32)}`),
      good.replace(`reset 41 ${"ab".repeat(32)}`, `reset 0 ${"ab".repeat(32)}`),
      good.replace(`reset 41 ${"ab".repeat(32)}`, `reset 41 ${"AB".repeat(32)}`),
      ...["x", "-1", "1.5", "041", "1e3"].map((n) => good.replace("reset 41 ", `reset ${n} `)),
      good.replace(`reset 41 ${"ab".repeat(32)}`, `reset 41 ${"ab".repeat(31)}`),
      good.replace(`reset 41 ${"ab".repeat(32)}`, "reset 41"),
      good.replace(`reset 41 ${"ab".repeat(32)}`, `reset 41 ${"ab".repeat(32)} 7`),
      // Lines keep their order: retire after distrust, reset last.
      good.replace(`retire ${gone.kid} 7\nreset`, `reset`).replace("end\n", `retire ${gone.kid} 7\nend\n`),
    ]) {
      expect(parse(Buffer.from(bad))).toBe("ROOT_GRAMMAR");
    }
    // The highest serial a reset may name, and the first it may not: the launcher draws the same line.
    const named = (n: number) => parseRoot(Buffer.from(good.replace("reset 41 ", `reset ${n} `)));
    const highest = named(999_999_999);
    expect(highest.ok && highest.root.reset).toEqual({ serial: 999_999_999, sha256: "ab".repeat(32) });
    for (const n of [1_000_000_000, 2_147_483_647, Number.MAX_SAFE_INTEGER])
      expect(named(n)).toEqual({ ok: false, code: "ROOT_GRAMMAR" });
    // A retired key cannot come back in any role.
    const back = g2.release[0] as TestSigner;
    expect(parse(rootText({ serial: 2, ...g2, retire: [[back.kid, 5]] }))).toBe("ROOT_RETIRED_KEY_LISTED");
  });

  it("is ASCII, LF, single-spaced, ends with one LF and an `end` line", () => {
    const good = root2.toString("latin1");
    for (const bad of [
      good.replace(/\n/g, "\r\n"),
      good.replace("serial 2", "serial  2"),
      good.replace("serial 2", "serial 2 "),
      good.replace("serial 2", "serial\t2"),
      `${good}\n`,
      good.slice(0, -1),
      good.replace("end\n", ""),
      good.replace("end\n", "end\nend\n"),
      good.replace("issued 2027-01-01T00:00:00Z", "issued 2027-01-01"),
      good.replace("serial 2", "serial 02"),
      good.replace("end\n", "comment x\nend\n"),
      good.replace("wardensec-root 1", "wardensec-root 2"),
      good.replace("2027-01-01T00:00:00Z", "2027-01-01T00:00:00Zé"),
    ]) {
      expect(parse(Buffer.from(bad, "latin1"))).not.toBe("ok");
    }
    expect(parse(root2)).toBe("ok");
  });
});

describe("counting signatures", () => {
  const parsed = parseRoot(root2);
  if (!parsed.ok) throw new Error("fixture");
  const record = parsed.root;
  const msg = Buffer.from("an index\n");
  const ns = "wardensec-index-v1";
  const count = (sigs: string[], retired?: Map<string, number>, distrusted = new Set<string>()) =>
    countSignatures({
      message: msg,
      sigs,
      record,
      role: "release",
      namespace: ns,
      distrusted,
      ...(retired ? { retired } : {}),
    }).map((c) => c.kid);
  const [a, b] = g2.release as [TestSigner, TestSigner];

  it("reads each kid from the key in the signature, whatever the file was called", () => {
    expect(count([a.sign(msg, ns), b.sign(msg, ns)])).toEqual([a.kid, b.kid]);
    expect(count([a.sign(msg, ns), a.sign(msg, ns, { counter: 9 })])).toEqual([a.kid]);
  });

  it("never counts a key the record does not list in the role, or a distrusted key", () => {
    expect(count([(g2.root[0] as TestSigner).sign(msg, ns), signer("stranger").sign(msg, ns)])).toEqual([]);
    expect(count([a.sign(msg, ns), b.sign(msg, ns)], undefined, new Set([a.kid]))).toEqual([b.kid]);
  });

  it("counts a retired key at or below its retire counter and never above it", () => {
    const retired = new Map([[a.kid, 40]]);
    expect(count([a.sign(msg, ns, { counter: 40 })], retired)).toEqual([a.kid]);
    expect(count([a.sign(msg, ns, { counter: 39 })], retired)).toEqual([a.kid]);
    expect(count([a.sign(msg, ns, { counter: 41 })], retired)).toEqual([]);
  });
});

describe("software release keys without hardware tokens", () => {
  const parse = (b: Buffer) => {
    const r = parseRoot(b);
    return r.ok ? "ok" : r.code;
  };
  const soft = (gen: string, role: string, n = 3) =>
    Array.from({ length: n }, (_, i) => signer(`${gen} ${role} soft ${i}`, ED25519));
  const s1 = { root: soft("s1", "root"), release: soft("s1", "rel"), witnesses: [], log: [] };
  const s2 = { root: soft("s2", "root"), release: soft("s2", "rel"), witnesses: [], log: [] };
  const lines = (b: Buffer) => b.toString().split("\n");

  it("admits software keys in the root and release roles of a product root, and records each key's class", () => {
    const sw1 = rootText({ serial: 1, ...s1, test: false, thresholds: [2, 2, 0] });
    const mixed = rootText({
      serial: 2,
      root: [...s2.root.slice(0, 2), g2.root[0] as TestSigner],
      release: [...s2.release.slice(0, 1), g2.release[0] as TestSigner],
      witnesses: [],
      log: [],
      test: false,
      thresholds: [2, 2, 0],
    });
    const p = parseRoot(mixed);
    expect(p.ok && [p.root.test, p.root.keys.map((k) => [k.role, k.class])]).toEqual([
      false,
      [
        ["root", "software"],
        ["root", "software"],
        ["root", "security_key"],
        ["release", "software"],
        ["release", "security_key"],
      ],
    ]);
    const file = signed(mixed, [s1.root[0], s1.root[2], s2.root[1], g2.root[0]] as TestSigner[]);
    const chain = verifyRootChain(sw1, [file]);
    expect(chain.ok && [chain.state.current.serial, chain.state.current.test]).toEqual([2, false]);
    // A witness key stays a software key and is classed as one.
    const w = parseRoot(root2);
    expect(w.ok && w.root.keys.filter((k) => k.role === "witness").map((k) => k.class)).toEqual([
      "software",
      "software",
    ]);
  });

  it("reads `test` only as the line after the header, alone", () => {
    const sw = rootText({ serial: 2, ...s1, test: true, thresholds: [2, 2, 0] });
    expect(lines(sw).slice(0, 3)).toEqual(["wardensec-root 1", "test", "serial 2"]);
    const p = parseRoot(sw);
    expect(p.ok && p.root.test).toBe(true);
    const text = sw.toString();
    for (const bad of [
      text.replace("test\nserial 2\n", "serial 2\ntest\n"),
      text.replace("test\n", "test yes\n"),
      text.replace("test\n", "test\ntest\n"),
      text.replace("test\n", "TEST\n"),
      text.replace("end\n", "test\nend\n"),
    ]) {
      expect(parse(Buffer.from(bad))).toBe("ROOT_GRAMMAR");
    }
  });

  it("refuses any root or release key below `require`, never counting witnesses", () => {
    const p = parseRoot(rootText({ serial: 2, ...g2, require: "security-key" }));
    expect(p.ok && p.root.require).toBe("security-key");
    const plain = parseRoot(root2);
    expect(plain.ok && plain.root.require).toBe(null);
    const sw = signer("below", ED25519);
    for (const spec of [
      { root: [...g2.root.slice(0, 2), sw], release: g2.release },
      { root: g2.root, release: [...g2.release.slice(0, 2), sw] },
    ]) {
      expect(parse(rootText({ serial: 2, ...spec, test: false, require: "security-key" }))).toBe(
        "ROOT_KEY_CLASS_BELOW_REQUIRED",
      );
      expect(parse(rootText({ serial: 2, ...spec, test: false }))).toBe("ok");
    }
    // This build cannot verify an attestation, so every security key is `security_key`, below the attested floor.
    expect(parse(rootText({ serial: 2, ...g2, require: "attested-security-key" }))).toBe(
      "ROOT_KEY_CLASS_BELOW_REQUIRED",
    );
    const text = rootText({ serial: 2, ...g2, require: "security-key" }).toString();
    for (const bad of [
      text.replace("require security-key", "require hardware"),
      text.replace("require security-key", "require security-key security-key"),
      text.replace("require security-key", "require"),
      text.replace("require security-key", "require security-key\nrequire security-key"),
      text.replace("require security-key\n", "").replace("threshold root 2", "require security-key\nthreshold root 2"),
    ]) {
      expect(parse(Buffer.from(bad))).toBe("ROOT_GRAMMAR");
    }
  });

  it("says when a later root lowers the requirement", () => {
    const base = parseRoot(root2);
    if (!base.ok) throw new Error(base.code);
    const req = (r?: "security-key" | "attested-security-key") => ({ ...base.root, require: r ?? null });
    expect(requirementLowered(req("security-key"), req())).toBe(true);
    expect(requirementLowered(req("attested-security-key"), req("security-key"))).toBe(true);
    expect(requirementLowered(req(), req("security-key"))).toBe(false);
    expect(requirementLowered(req("security-key"), req("security-key"))).toBe(false);
  });

  it("reads `custody` labels in key order, every one under `distinct-custody`, and refuses an unreachable threshold", () => {
    const [ra, rb, rc] = s1.root as [TestSigner, TestSigner, TestSigner];
    const [la, lb, lc] = s1.release as [TestSigner, TestSigner, TestSigner];
    const custody = {
      [ra.kid]: "vault-a",
      [rb.kid]: "kms-1",
      [rc.kid]: "vault-a",
      [la.kid]: "vault-a",
      [lb.kid]: "kms-1",
      [lc.kid]: "kms-1",
    };
    const spec = { serial: 2, ...s1, test: false, thresholds: [2, 2, 0] as [number, number, number], custody };
    const p = parseRoot(rootText({ ...spec, distinctCustody: true, delay: 24 }));
    expect(p.ok && [p.root.distinctCustody, p.root.delayHours, p.root.keys.map((k) => k.custody)]).toEqual([
      true,
      24,
      ["vault-a", "kms-1", "vault-a", "vault-a", "kms-1", "kms-1"],
    ]);
    // Labels without the line are recorded and shown, not counted.
    const loose = parseRoot(rootText({ ...spec, custody: { [ra.kid]: "vault-a" } }));
    expect(loose.ok && [loose.root.distinctCustody, loose.root.keys.map((k) => k.custody)]).toEqual([
      false,
      ["vault-a", null, null, null, null, null],
    ]);
    // Under distinct-custody every root and release key carries a label.
    const { [lc.kid]: _gone, ...partial } = custody;
    expect(parse(rootText({ ...spec, custody: partial, distinctCustody: true }))).toBe("ROOT_GRAMMAR");
    // Two custodies cannot meet a threshold of three.
    expect(parse(rootText({ ...spec, thresholds: [3, 2, 0], distinctCustody: true }))).toBe("ROOT_THRESHOLD");
    expect(parse(rootText({ ...spec, thresholds: [3, 2, 0] }))).toBe("ok");
    const text = rootText({ ...spec, distinctCustody: true }).toString();
    for (const bad of [
      text.replace(`custody ${ra.kid} vault-a`, `custody ${ra.kid} Vault-A`),
      text.replace(`custody ${ra.kid} vault-a`, `custody ${ra.kid} ${"a".repeat(33)}`),
      text.replace(`custody ${ra.kid} vault-a`, `custody ${ra.kid} vault a`),
      text.replace(`custody ${ra.kid} vault-a`, `custody ${ra.kid}`),
      text.replace(`custody ${ra.kid} vault-a\n`, "").replace("\nend", `\ncustody ${ra.kid} vault-a\nend`),
      text.replace(`custody ${rb.kid} kms-1\n`, `custody ${rb.kid} kms-1\ncustody ${rb.kid} kms-2\n`),
      text.replace(`custody ${ra.kid} vault-a\n`, `custody ${signer("stranger").kid} vault-a\n`),
      text.replace("distinct-custody\n", "distinct-custody\ndistinct-custody\n"),
      text.replace("distinct-custody\n", "distinct-custody yes\n"),
    ]) {
      expect(parse(Buffer.from(bad))).toBe("ROOT_GRAMMAR");
    }
  });

  it("reads `delay <hours>` from 1 to 168", () => {
    const at = (d: number) => parse(rootText({ serial: 2, ...g2, delay: d }));
    expect([at(1), at(24), at(168)]).toEqual(["ok", "ok", "ok"]);
    expect([at(0), at(169)]).toEqual(["ROOT_GRAMMAR", "ROOT_GRAMMAR"]);
    const p = parseRoot(root2);
    expect(p.ok && p.root.delayHours).toBe(0);
    const text = rootText({ serial: 2, ...g2, delay: 24 }).toString();
    for (const bad of ["delay 024", "delay 24h", "delay", "delay 24\ndelay 24"]) {
      expect(parse(Buffer.from(text.replace("delay 24", bad)))).toBe("ROOT_GRAMMAR");
    }
  });

  it("refuses two counted root signatures of one custody under `distinct-custody` (ROOT_CUSTODY_DUPLICATE)", () => {
    const sw1 = rootText({ serial: 1, ...s1, test: false, thresholds: [2, 2, 0] });
    const [a, b, c] = s2.root as [TestSigner, TestSigner, TestSigner];
    const custody = Object.fromEntries([
      [a.kid, "vault-a"],
      [b.kid, "vault-a"],
      [c.kid, "kms-1"],
      ...s2.release.map((k, i) => [k.kid, i === 0 ? "vault-a" : "kms-1"]),
    ]);
    const dc2 = rootText({ serial: 2, ...s2, test: false, thresholds: [2, 2, 0], custody, distinctCustody: true });
    const step = signed(dc2, [s1.root[0], s1.root[1], a, c] as TestSigner[]);
    expect(verifyRootChain(sw1, [step]).ok).toBe(true);
    expect(verifyRootChain(sw1, [signed(dc2, [s1.root[0], s1.root[1], a, b] as TestSigner[])])).toEqual({
      ok: false,
      code: "ROOT_CUSTODY_DUPLICATE",
    });
    // The custody rule binds the previous root too: root 3 signed by two of root 2's keys in one custody.
    const r3 = rootText({ serial: 3, ...g3, witnesses: [], log: [], thresholds: [2, 2, 0] });
    expect(verifyRootChain(sw1, [step, signed(r3, [a, b, ...g3.root.slice(0, 2)] as TestSigner[])])).toEqual({
      ok: false,
      code: "ROOT_CUSTODY_DUPLICATE",
    });
    expect(verifyRootChain(sw1, [step, signed(r3, [a, c, ...g3.root.slice(0, 2)] as TestSigner[])]).ok).toBe(true);
    // Too few keys at all is still the plain refusal.
    expect(verifyRootChain(sw1, [step, signed(r3, [a, ...g3.root.slice(0, 2)] as TestSigner[])])).toEqual({
      ok: false,
      code: "ROOT_UNSIGNED_BY_PREVIOUS",
    });
  });

  it("counts release signatures against distinct custodies only under `distinct-custody`", () => {
    const [x, y, z] = s1.release as [TestSigner, TestSigner, TestSigner];
    const custody = { [x.kid]: "vault-a", [y.kid]: "vault-a", [z.kid]: "kms-1" };
    const both = Object.fromEntries(s1.root.map((k, i) => [k.kid, i === 0 ? "vault-a" : "kms-1"]));
    const spec = { serial: 2, ...s1, test: false, thresholds: [2, 2, 0] as [number, number, number] };
    const strict = parseRoot(rootText({ ...spec, custody: { ...custody, ...both }, distinctCustody: true }));
    const loose = parseRoot(rootText({ ...spec, custody: { ...custody, ...both } }));
    if (!strict.ok || !loose.ok) throw new Error("fixture");
    const msg = Buffer.from("an index\n");
    const ns = "wardensec-index-v1";
    const run = (record: typeof strict.root, by: TestSigner[]) => {
      const counted = countSignatures({
        message: msg,
        sigs: by.map((k) => k.sign(msg, ns)),
        record,
        role: "release",
        namespace: ns,
        distrusted: new Set(),
      });
      return [counted.map((c) => [c.class, c.custody]), thresholdMet(counted, record, "release")];
    };
    expect(run(strict.root, [x, y])).toEqual([
      [
        ["software", "vault-a"],
        ["software", "vault-a"],
      ],
      "custody_duplicate",
    ]);
    expect(run(strict.root, [x, z])[1]).toBe("met");
    expect(run(strict.root, [x])[1]).toBe("short");
    expect(run(loose.root, [x, y])[1]).toBe("met");
  });

  it("reads both `retire` forms and carries them forward", () => {
    const gone = signer("gone soft", ED25519);
    const old = signer("gone sk");
    const r = parseRoot(
      rootText({ serial: 2, ...g2, retire: [[old.kid, 4411]], retireSoftware: [[gone.kid, 57, 31]] }),
    );
    expect(r.ok && [[...r.root.retire], [...r.root.retireSoftware], r.root.retireLines]).toEqual([
      [[old.kid, 4411]],
      [[gone.kid, { serial: 57, seq: 31 }]],
      [`retire ${old.kid} 4411`, `retire ${gone.kid} serial 57 seq 31`],
    ]);
    const good = rootText({ serial: 2, ...g2, retireSoftware: [[gone.kid, 57, 31]] }).toString();
    const line = `retire ${gone.kid} serial 57 seq 31`;
    for (const bad of [
      good.replace(line, `retire ${gone.kid} serial 0 seq 31`),
      good.replace(line, `retire ${gone.kid} serial 57 seq 0`),
      good.replace(line, `retire ${gone.kid} serial 057 seq 31`),
      good.replace(line, `retire ${gone.kid} seq 31 serial 57`),
      good.replace(line, `retire ${gone.kid} serial 57`),
      good.replace(line, `retire ${gone.kid} serial 57 seq 31 x`),
      good.replace(line, `retire ${gone.kid} counter 57 seq 31`),
      good.replace(line, `${line}\nretire ${gone.kid} 9`),
      good.replace(line, `retire ${gone.kid} 9\n${line}`),
    ]) {
      expect(parse(Buffer.from(bad))).toBe("ROOT_GRAMMAR");
    }
    // A retired software key cannot come back either.
    const back = signer("back", ED25519);
    expect(
      parse(rootText({ serial: 2, root: g2.root, release: [...g2.release, back], retireSoftware: [[back.kid, 1, 1]] })),
    ).toBe("ROOT_RETIRED_KEY_LISTED");
    // The chain carries a software retire line forward unchanged.
    const r3 = rootText({ serial: 3, ...g3, retireSoftware: [[gone.kid, 57, 31]] });
    const ok3 = signed(r3, [g2.root[0], g2.root[1], g3.root[0], g3.root[1]] as TestSigner[]);
    const chain = verifyRootChain(ROOT1, [step2, ok3], test);
    expect(chain.ok && [...chain.state.retiredSoftware]).toEqual([[gone.kid, { serial: 57, seq: 31 }]]);
    const g4 = { root: rootKeys("g4"), release: relKeys("g4") };
    const r4 = rootText({ serial: 4, ...g4 });
    expect(
      verifyRootChain(ROOT1, [step2, ok3, signed(r4, [...g3.root.slice(0, 2), ...g4.root.slice(0, 2)])], test),
    ).toEqual({ ok: false, code: "ROOT_RETIRE_DROPPED" });
  });

  it("counts a retired software key only on what its retire line bounds, and never without one", () => {
    const [a] = s1.release as [TestSigner];
    const p = parseRoot(rootText({ serial: 2, ...s1, thresholds: [2, 2, 0] }));
    if (!p.ok) throw new Error("fixture");
    const msg = Buffer.from("an index\n");
    const ns = "wardensec-index-v1";
    const retiredSoftware = new Map([[a.kid, { serial: 57, seq: 31 }]]);
    const run = (at?: { index_serial: number } | { release_seq: number }) =>
      countSignatures({
        message: msg,
        sigs: [a.sign(msg, ns)],
        record: p.root,
        role: "release",
        namespace: ns,
        distrusted: new Set(),
        retiredSoftware,
        ...(at ? { at } : {}),
      }).map((c) => c.kid);
    expect(run()).toEqual([]);
    expect([run({ index_serial: 57 }), run({ index_serial: 1 }), run({ index_serial: 58 })]).toEqual([
      [a.kid],
      [a.kid],
      [],
    ]);
    expect([run({ release_seq: 31 }), run({ release_seq: 32 })]).toEqual([[a.kid], []]);
  });
});

describe("the feed and curator roles", () => {
  const parse = (b: Buffer) => {
    const r = parseRoot(b);
    return r.ok ? "ok" : r.code;
  };
  const fa = feedKey("a");
  const fb = feedKey("b", "p256");
  const fc = feedKey("c");
  const cu = curator("one");
  const custody = { [fa.kid]: "feed-a", [fb.kid]: "feed-check", [fc.kid]: "feed-c" };
  const withFeed = (o: Partial<RootSpec> = {}) =>
    rootText({ serial: 2, ...g2, feed: [fa, fb], curators: [cu], custody, ...o });

  it("reads `spki <wdf-kid> feed <DER>` lines and `key <wdc-kid> curator` lines into their own lists", () => {
    const r = parseRoot(withFeed());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.root.feed.map((k) => [k.kid, k.alg, k.custody])).toEqual([
      [fa.kid, "ed25519", "feed-a"],
      [fb.kid, "p256", "feed-check"],
    ]);
    expect(r.root.curators.map((k) => k.kid)).toEqual([cu.ckid]);
    // Nothing that reads `keys` (release counting, the trust card) sees either role.
    expect(r.root.keys.some((k) => k.kid.startsWith("wdf-") || k.kid.startsWith("wdc-"))).toBe(false);
    expect(feedKeyId(fa.der)).toBe(fa.kid);
    // A root may ship before the feed: no feed and no curator keys at all.
    expect(parse(rootText({ serial: 2, ...g2 }))).toBe("ok");
  });

  it("holds the feed role to two to four keys, the curator role to at most four", () => {
    expect(parse(withFeed({ feed: [fa] }))).toBe("ROOT_THRESHOLD");
    const five = ["1", "2", "3", "4", "5"].map((l) => feedKey(l));
    const c5 = Object.fromEntries(five.map((k, i) => [k.kid, `c${i}`]));
    expect(parse(withFeed({ feed: five.slice(0, 4), custody: c5 }))).toBe("ok");
    expect(parse(withFeed({ feed: five, custody: c5 }))).toBe("ROOT_GRAMMAR");
    const cs = ["1", "2", "3", "4", "5"].map((l) => curator(l));
    expect(parse(withFeed({ curators: cs.slice(0, 4) }))).toBe("ok");
    expect(parse(withFeed({ curators: cs }))).toBe("ROOT_GRAMMAR");
  });

  it("refuses two feed keys with one custody label, and a feed key without one", () => {
    expect(parse(withFeed({ custody: { [fa.kid]: "same", [fb.kid]: "same" } }))).toBe("ROOT_CUSTODY_DUPLICATE");
    expect(parse(withFeed({ custody: { [fa.kid]: "feed-a" } }))).toBe("ROOT_GRAMMAR");
    // Three keys over two labels still reach the threshold.
    expect(parse(withFeed({ feed: [fa, fb, fc], custody: { ...custody, [fc.kid]: "feed-a" } }))).toBe("ok");
  });

  it("checks the line grammar, the kid derivation and the key type", () => {
    const text = withFeed().toString();
    const swap = (a: string, b: string) => parse(Buffer.from(text.replace(a, b)));
    expect(swap(`spki ${fa.kid} feed`, `spki ${fa.kid} release`)).toBe("ROOT_GRAMMAR");
    expect(swap(`spki ${fa.kid} feed`, `spki wdr-${fa.kid.slice(4)} feed`)).toBe("ROOT_GRAMMAR");
    expect(swap(`spki ${fa.kid} feed`, `spki ${fc.kid} feed`)).toBe("ROOT_KID_MISMATCH");
    expect(swap(`key ${cu.ckid} curator`, `key wdc-${"0".repeat(16)} curator`)).toBe("ROOT_KID_MISMATCH");
    expect(swap(`key ${cu.ckid} curator`, `key ${cu.kid} curator`)).toBe("ROOT_GRAMMAR");
    // An RSA or X25519 SPKI is not a feed key.
    const x25519 = Buffer.from("302a300506032b656e032100".padEnd(88, "1"), "hex");
    const bad = `wdf-${sha256Hex(x25519).slice(0, 16)}`;
    expect(parse(withFeed({ extraSpki: [`spki ${bad} feed ${x25519.toString("base64")}`] }))).toBe("ROOT_FEED_KEY");
    // A security-key curator must carry the curator application.
    const wrongApp = { ...signer("curator wrong"), ckid: `wdc-${signer("curator wrong").kid.slice(4)}` };
    expect(parse(withFeed({ curators: [wrongApp] }))).toBe("ROOT_KEY_APPLICATION");
    // Order: curators after witnesses, feed keys after curators.
    const lines = text.split("\n");
    const at = lines.findIndex((l) => l.startsWith("spki "));
    const curLine = lines.findIndex((l) => l.startsWith(`key ${cu.ckid}`));
    const moved = [...lines];
    moved.splice(curLine, 1);
    // After removing the curator line, the two feed lines sit at at-1 and at; the curator now follows them.
    moved.splice(at + 1, 0, lines[curLine] as string);
    expect(parse(Buffer.from(moved.join("\n")))).toBe("ROOT_GRAMMAR");
  });

  it("lets a feed or curator key hold no other role", () => {
    // The feed key's Ed25519 key, listed again as an SSH release key.
    const same = signer("feed a");
    expect(parse(withFeed({ release: [...g2.release, same] }))).toBe("ROOT_KEY_TWO_ROLES");
    const asCurator = curator("x");
    const relSame = signer("curator x");
    expect(parse(withFeed({ release: [...g2.release, relSame], curators: [asCurator] }))).toBe("ROOT_KEY_TWO_ROLES");
    // A feed key that is also the transparency-log key.
    const logLine = `log ${sha256Hex(fa.der)} ${fa.der.toString("base64")}`;
    expect(parse(withFeed({ test: false, log: [logLine] }))).toBe("ROOT_KEY_TWO_ROLES");
    expect(parse(withFeed({ feed: [fa, fb, fa] }))).toBe("ROOT_DUPLICATE_KEY");
  });

  it("accepts `distrust` for wdf- and wdc- kids and `retire <wdf-kid> feed-seq <n>`, carried forward", () => {
    const r = parseRoot(rootText({ serial: 2, ...g2, distrust: [fc.kid, cu.ckid], retireFeed: [[fc.kid, 4096]] }));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect([...r.root.distrust.keys()]).toEqual([fc.kid, cu.ckid]);
    expect(r.root.retireFeed.get(fc.kid)).toBe(4096);
    const text = rootText({ serial: 2, ...g2, retireFeed: [[fc.kid, 4096]] }).toString();
    expect(parse(Buffer.from(text.replace("feed-seq 4096", "feed-seq 0")))).toBe("ROOT_GRAMMAR");
    expect(parse(Buffer.from(text.replace("feed-seq 4096", "serial 1 seq 2")))).toBe("ROOT_GRAMMAR");
    expect(parse(Buffer.from(text.replace(`retire ${fc.kid}`, `retire wdc-${fc.kid.slice(4)}`)))).toBe("ROOT_GRAMMAR");
    // A retired feed key cannot come back.
    expect(parse(withFeed({ feed: [fa, fb], retireFeed: [[fa.kid, 1]] }))).toBe("ROOT_RETIRED_KEY_LISTED");
    // The chain carries the line and fills the state's bound.
    const r3 = rootText({ serial: 3, ...g3, retireFeed: [[fc.kid, 4096]] });
    const up = verifyRootChain(ROOT1, [step2, signed(r3, [...g2.root, ...g3.root])], test);
    expect(up.ok && up.state.retiredFeed.get(fc.kid)).toBe(4096);
    const r4 = rootText({ serial: 4, root: g2.root, release: g2.release });
    const dropped = verifyRootChain(
      ROOT1,
      [step2, signed(r3, [...g2.root, ...g3.root]), signed(r4, [...g3.root, ...g2.root])],
      test,
    );
    expect(dropped.ok ? "ok" : dropped.code).toBe("ROOT_RETIRE_DROPPED");
  });

  it("never counts a feed or curator key as a root or release key", () => {
    const r = parseRoot(withFeed());
    if (!r.ok) throw new Error(r.code);
    const message = Buffer.from("release.txt bytes");
    // The feed key's own Ed25519 key, signing a release as an SSH signature, and its raw SPKI signature.
    const sshForm = signer("feed a");
    const sigs = [sshForm.sign(message, "wardensec-release-v1"), fa.sign(message).toString("base64")];
    const curSig = cu.sign(message, "wardensec-release-v1");
    for (const role of ["release", "root"] as const) {
      const counted = countSignatures({
        message,
        sigs: [...sigs, curSig],
        record: r.root,
        role,
        namespace: role === "root" ? ROOT_NAMESPACE : "wardensec-release-v1",
        distrusted: new Set(),
      });
      expect(counted).toEqual([]);
    }
  });
});

it("admits canonical ml-dsa-87 feed and companion witness keys without replacing classical witnesses", () => {
  const bytes = (i: number) => Buffer.from(vectors.keyLines[i]?.split(" ").at(-1) ?? "", "base64");
  const feed = bytes(0),
    witness = bytes(1);
  const line = (der: Buffer) => `spki wdw-${sha256Hex(der).slice(0, 16)} witness ${der.toString("base64")}`;
  const other = feedKey("first", "p256");
  const second = feedKey("second");
  const root = (extraSpki: string[], der = feed) =>
    rootText({
      serial: 1,
      root: R1_ROOT,
      release: R1_RELEASE,
      test: false,
      thresholds: [2, 2, 2],
      feed: [
        other,
        second,
        { ...other, kid: feedKeyId(der), der, line: `spki ${feedKeyId(der)} feed ${der.toString("base64")}` },
      ],
      extraSpki,
      custody: { [other.kid]: "a", [second.kid]: "b", [feedKeyId(der)]: "c" },
    });
  expect([other.der, second.der, feed].map(spkiAlg)).toEqual(["p256", "ed25519", "ml-dsa-87"]);
  expect(parseRoot(root([]))).toMatchObject({
    ok: true,
    root: {
      feed: [{ alg: "p256" }, { alg: "ed25519" }],
      pqFeed: [{ alg: "ml-dsa-87", kid: feedKeyId(feed), der: feed, custody: "c" }],
    },
  });
  expect(parseRoot(root([line(witness)]))).toMatchObject({
    ok: true,
    root: {
      feed: [{ alg: "p256" }, { alg: "ed25519" }],
      pqFeed: [{ alg: "ml-dsa-87" }],
      pqWitnesses: [{ der: witness }],
    },
  });
  const fresh = feedKey("independent witness", "p256");
  expect(parseRoot(root([line(fresh.der)]))).toEqual({ ok: false, code: "ROOT_GRAMMAR" });
  const wrongKid = line(witness).replace(/wdw-[0-9a-f]{16}/, "wdw-0000000000000000");
  expect(parseRoot(root([wrongKid]))).toEqual({ ok: false, code: "ROOT_KID_MISMATCH" });
  for (const lines of [
    [line(feed)],
    [line(witness), line(witness)],
    [line(other.der)],
    [line(witness.subarray(1))],
    [`${line(witness)}=`],
  ]) {
    expect(parseRoot(root(lines)).ok).toBe(false);
  }
  for (const der of [feed.subarray(1), Buffer.concat([feed, Buffer.of(0)])])
    expect(parseRoot(root([], der)).ok).toBe(false);
});
