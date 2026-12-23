import { afterEach, describe, expect, it, vi } from "vitest";
import { ROOT1_RELEASE, ROOT2_RELEASE, ROOT2_ROOT, sampleRelease, testRoots } from "./__fixtures__/release.js";
import { FIXTURE_ROOT_1, R1_ROOT } from "./__fixtures__/root-1.js";
import { rootText } from "./__fixtures__/roots.js";
import { signer, type TestSigner } from "./__fixtures__/sshsig/sign.js";
import { INDEX_NAMESPACE, verifyIndex } from "./index.js";
import { ROOT_NAMESPACE, type RootState, sha256Hex, verifyRootChain } from "./root.js";
import { ED25519 } from "./sshsig.js";
import { inVerifiedIndex, RELEASE_NAMESPACE, type SigFile, verifyRelease } from "./verify.js";

const ROOTS = testRoots();
const { text, json } = sampleRelease();
const [a, b, c] = ROOT2_RELEASE;
const sig = (k: TestSigner, o: { counter?: number; ns?: string; name?: string; bytes?: Buffer } = {}): SigFile => ({
  name: o.name ?? `release.txt.${k.kid}.sig`,
  bytes: k.sign(o.bytes ?? text, o.ns ?? RELEASE_NAMESPACE, { counter: o.counter ?? 7 }),
});
const verdict = (sigs: SigFile[], roots = ROOTS, t = text, m = json) => {
  const r = verifyRelease(t, sigs, roots, m);
  return r.ok ? `ok ${r.release.counted.length}` : r.code;
};

afterEach(() => {
  vi.useRealTimers();
});

describe("verifyRelease", () => {
  it("counts distinct trusted release keys of the named root, and names the release by its hash", () => {
    const r = verifyRelease(text, [sig(a), sig(b), sig(c)], ROOTS, json);
    expect(r.ok && r.release).toMatchObject({
      counted: [a.kid, b.kid, c.kid].sort(),
      release_sha256: sha256Hex(text),
      root_serial: 2,
    });
    expect(verdict([sig(a)])).toBe("RELEASE_UNSIGNED");
    expect(verdict([sig(a), sig(a, { counter: 8 })])).toBe("RELEASE_UNSIGNED");
  });

  it("counts a signature filed under another key's name once, for the key inside it", () => {
    const misnamed = sig(a, { name: `release.txt.${b.kid}.sig` });
    expect(verdict([sig(a), misnamed])).toBe("RELEASE_UNSIGNED");
    expect(verdict([misnamed, sig(c)])).toBe("ok 2");
  });

  it("never counts a distrusted key", () => {
    expect(verdict([sig(a), sig(b)], testRoots({ distrust: [a.kid] }))).toBe("RELEASE_UNSIGNED");
    expect(verdict([sig(a), sig(b), sig(c)], testRoots({ distrust: [a.kid] }))).toBe("ok 2");
  });

  it("counts a retired key at or below its retire counter, never above", () => {
    const retired = { ...ROOTS, retired: new Map([[a.kid, 40]]) };
    expect(verdict([sig(a, { counter: 40 }), sig(b)], retired)).toBe("ok 2");
    expect(verdict([sig(a, { counter: 41 }), sig(b)], retired)).toBe("RELEASE_UNSIGNED");
  });

  it("refuses a license key, a root key, another root's release keys and an index signature", () => {
    const license = signer("license wd1-test", ED25519);
    expect(verdict([sig(license), sig(a)])).toBe("RELEASE_UNSIGNED");
    expect(verdict([sig(ROOT2_ROOT[0] as TestSigner), sig(ROOT2_ROOT[1] as TestSigner), sig(a)])).toBe(
      "RELEASE_UNSIGNED",
    );
    expect(verdict(ROOT1_RELEASE.map((k) => sig(k)))).toBe("RELEASE_UNSIGNED");
    expect(verdict([sig(a, { ns: INDEX_NAMESPACE }), sig(b, { ns: INDEX_NAMESPACE }), sig(c)])).toBe(
      "RELEASE_UNSIGNED",
    );
    // A release under root 1 is verified by root 1's release keys.
    const under1 = sampleRelease({ root: 1 });
    const r = verifyRelease(
      under1.text,
      ROOT1_RELEASE.map((k) => sig(k, { bytes: under1.text })),
      ROOTS,
      under1.json,
    );
    expect(r.ok).toBe(true);
    const unknown = sampleRelease({ root: 9 });
    expect(
      verdict([sig(a, { bytes: unknown.text }), sig(b, { bytes: unknown.text })], ROOTS, unknown.text, unknown.json),
    ).toBe("RELEASE_ROOT_UNKNOWN");
  });

  it("refuses a release whose two forms disagree", () => {
    const other = sampleRelease({ seq: 16 });
    expect(verdict([sig(a), sig(b)], ROOTS, text, other.json)).toBe("RELEASE_FORMS_DISAGREE");
    expect(verdict([sig(a), sig(b)], ROOTS, text, Buffer.from("{}"))).toBe("RELEASE_MANIFEST_INVALID");
  });

  it("verifies a release declaring fold rules, and one declaring none, under the fixture roots", () => {
    const declared = sampleRelease({ foldRules: ["cap_unattested", "last_credential"] });
    const r = verifyRelease(
      declared.text,
      [sig(a, { bytes: declared.text }), sig(b, { bytes: declared.text })],
      ROOTS,
      declared.json,
    );
    expect(r.ok && r.release.manifest.fold_rules).toEqual(["cap_unattested", "last_credential"]);
    const plain = verifyRelease(text, [sig(a), sig(b)], ROOTS, json);
    expect(plain.ok && plain.release.manifest.fold_rules).toBeUndefined();
  });

  it("holds the declared fold rules inside the signed bytes", () => {
    const declared = sampleRelease({ foldRules: ["cap_unattested", "last_credential"] });
    const sigs = [sig(a, { bytes: declared.text }), sig(b, { bytes: declared.text })];
    // Both forms narrowed together: the forms agree, but the fixture signatures do not count for them.
    const narrowed = sampleRelease({ foldRules: ["cap_unattested"] });
    expect(verdict(sigs, ROOTS, narrowed.text, narrowed.json)).toBe("RELEASE_UNSIGNED");
    // The json alone narrowed against the signed text: the forms disagree before any signature counts.
    expect(verdict(sigs, ROOTS, declared.text, narrowed.json)).toBe("RELEASE_FORMS_DISAGREE");
  });

  // The install reads its advisory feed from wardensec.ai/feed alone, so no release names another source.
  it("refuses a release.txt with a feed-bucket line, and a release.json that names a feed bucket", () => {
    const FEED = "wardensec-feed-123456789012";
    const m = JSON.parse(json.toString("utf8")) as Record<string, unknown>;
    const added = Buffer.from(JSON.stringify({ ...m, feed_bucket: FEED }));
    expect(verdict([sig(a), sig(b)], ROOTS, text, added)).not.toMatch(/^ok/);
    const lines = text.toString("latin1").split("\n");
    const at = lines.findIndex((l) => l.startsWith("chart ")) + 1;
    const stated = Buffer.from([...lines.slice(0, at), `feed-bucket ${FEED}`, ...lines.slice(at)].join("\n"), "latin1");
    expect(verdict([sig(a, { bytes: stated }), sig(b, { bytes: stated })], ROOTS, stated, json)).toBe(
      "RELEASE_TEXT_GRAMMAR",
    );
  });

  it("gives the same answer under fake clocks at 1970 and 2100", () => {
    const cases = [[sig(a), sig(b)], [sig(a)], [sig(a), sig(b, { ns: INDEX_NAMESPACE })]];
    const now = cases.map((s) => verdict(s));
    vi.useFakeTimers();
    for (const at of [new Date("1970-01-01T00:00:00Z"), new Date("2100-01-01T00:00:00Z")]) {
      vi.setSystemTime(at);
      expect(cases.map((s) => verdict(s))).toEqual(now);
    }
  });
});

describe("inVerifiedIndex", () => {
  const releaseSha = sha256Hex(text);
  const idx = Buffer.from(
    [
      "wardensec-index 1",
      "serial 1",
      "prev genesis",
      "root 2",
      "issued 2027-04-04T00:00:00Z",
      "expires 2027-07-05T00:00:00Z",
      `release v1.4.1 14 ${"1".repeat(64)} 2027-03-02T00:00:00Z stable`,
      `release v1.4.2 15 ${releaseSha} 2027-04-04T00:00:00Z stable`,
      "revoke v1.4.1 cve",
      "minimum 13",
      `installer ${"e".repeat(64)}`,
      "end",
      "",
    ].join("\n"),
  );
  const index = verifyIndex(null, { bytes: idx, sigs: [a, b].map((k) => k.sign(idx, INDEX_NAMESPACE)) }, ROOTS, null);
  if (!index.ok) throw new Error(index.code);

  it("finds a release only by its exact hash, with its revocation", () => {
    expect(inVerifiedIndex(releaseSha, index.index)).toMatchObject({ name: "v1.4.2", seq: 15, revoked: null });
    expect(inVerifiedIndex("1".repeat(64), index.index)).toMatchObject({ name: "v1.4.1", revoked: "cve" });
    expect(inVerifiedIndex(sha256Hex(Buffer.concat([text, Buffer.from("\n")])), index.index)).toBeNull();
  });
});

// (5.): release counting for software keys.
describe("verifyRelease with software release keys", () => {
  const soft = [0, 1, 2].map((i) => signer(`verify soft ${i}`, ED25519)) as [TestSigner, TestSigner, TestSigner];
  const r1 = R1_ROOT;
  const rootsWith = (o: Parameters<typeof rootText>[0]): RootState => {
    const bytes = rootText(o);
    const c = verifyRootChain(
      FIXTURE_ROOT_1,
      [
        {
          bytes,
          sigs: [r1[0], r1[1], ROOT2_ROOT[0], ROOT2_ROOT[1]].map((k) => (k as TestSigner).sign(bytes, ROOT_NAMESPACE)),
        },
      ],
      { allowTestRoots: true },
    );
    if (!c.ok) throw new Error(c.code);
    return c.state;
  };
  const SOFT = rootsWith({ serial: 2, root: ROOT2_ROOT, release: soft });

  it("counts software keys like any other, with no counter", () => {
    expect(verdict([sig(soft[0]), sig(soft[1])], SOFT)).toBe("ok 2");
    expect(verdict([sig(soft[0]), sig(soft[0])], SOFT)).toBe("RELEASE_UNSIGNED");
  });

  it("counts a retired software key only on release seqs at or below its retire line", () => {
    // The sample release is seq 15.
    const at = (seq: number) => ({ ...SOFT, retiredSoftware: new Map([[soft[0].kid, { serial: 99, seq }]]) });
    expect(verdict([sig(soft[0]), sig(soft[1])], at(15))).toBe("ok 2");
    expect(verdict([sig(soft[0]), sig(soft[1])], at(14))).toBe("RELEASE_UNSIGNED");
    expect(verdict([sig(soft[0]), sig(soft[1]), sig(soft[2])], at(14))).toBe("ok 2");
  });

  it("refuses counted signatures of one custody under distinct-custody", () => {
    const custody = Object.fromEntries([
      ...ROOT2_ROOT.map((k, n) => [k.kid, n === 0 ? "vault-a" : "kms-1"]),
      [soft[0].kid, "vault-a"],
      [soft[1].kid, "vault-a"],
      [soft[2].kid, "kms-1"],
    ]);
    const DC = rootsWith({ serial: 2, root: ROOT2_ROOT, release: soft, custody, distinctCustody: true });
    expect(verdict([sig(soft[0]), sig(soft[1])], DC)).toBe("ROOT_CUSTODY_DUPLICATE");
    expect(verdict([sig(soft[0]), sig(soft[2])], DC)).toBe("ok 2");
    expect(verdict([sig(soft[0]), sig(soft[1]), sig(soft[2])], DC)).toBe("ok 3");
  });

  it("reads a withdrawn release in a verified index as revoked `withdrawn`", () => {
    const releaseSha = sha256Hex(text);
    const idx = Buffer.from(
      [
        "wardensec-index 1",
        "serial 1",
        "prev genesis",
        "root 2",
        "issued 2027-04-04T00:00:00Z",
        "expires 2027-07-05T00:00:00Z",
        `release v1.4.2 15 ${releaseSha} 2027-04-04T00:00:00Z stable`,
        "withdraw 15",
        "minimum 13",
        `installer ${"e".repeat(64)}`,
        "end",
        "",
      ].join("\n"),
    );
    const v = verifyIndex(null, { bytes: idx, sigs: [a, b].map((k) => k.sign(idx, INDEX_NAMESPACE)) }, ROOTS, null);
    if (!v.ok) throw new Error(v.code);
    expect(inVerifiedIndex(releaseSha, v.index)).toMatchObject({ seq: 15, revoked: "withdrawn" });
  });
});
