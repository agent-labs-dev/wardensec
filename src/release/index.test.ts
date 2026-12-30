import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FIXTURE_ROOT_1, R1_RELEASE, R1_ROOT } from "./__fixtures__/root-1.js";
import { rootText } from "./__fixtures__/roots.js";
import { signer, type TestSigner } from "./__fixtures__/sshsig/sign.js";
import {
  adoptable,
  extendStoredRun,
  INDEX_NAMESPACE,
  type IndexFile,
  linkStoredIndexes,
  PUBLICATION_HOLD_MS,
  packAdoptable,
  packStanding,
  parseIndex,
  publicationAge,
  releaseInIndex,
  revocationOf,
  rulePackInIndex,
  type StoredRun,
  type VerifiedIndex,
  verifyIndex,
  verifyIndexChain,
} from "./index.js";
import { ROOT_APPLICATION, ROOT_NAMESPACE, type RootState, sha256Hex, verifyRootChain } from "./root.js";
import { ED25519 } from "./sshsig.js";

// Root 1 (the fixture test root) and a root 2 of security keys, which the indexes below are signed under.
const r1 = R1_ROOT;
const rel1 = R1_RELEASE;
const root2Keys = [0, 1, 2].map((i) => signer(`idx root ${i}`, undefined, ROOT_APPLICATION));
const rel = [0, 1, 2].map((i) => signer(`idx rel ${i}`)) as [TestSigner, TestSigner, TestSigner];
const root2 = rootText({ serial: 2, root: root2Keys, release: rel });
const chain = verifyRootChain(
  FIXTURE_ROOT_1,
  [
    {
      bytes: root2,
      sigs: [...(r1.slice(0, 2) as TestSigner[]), ...root2Keys].map((k) => k.sign(root2, ROOT_NAMESPACE)),
    },
  ],
  { allowTestRoots: true },
);
if (!chain.ok) throw new Error(`fixture root chain: ${chain.code}`);
const ROOTS: RootState = chain.state;

const HASH = (c: string) => c.repeat(64);
const T0 = Date.parse("2027-04-04T00:00:00Z");
const DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");

type Spec = {
  serial: number;
  prev?: string;
  root?: number;
  issued?: number;
  days?: number;
  releases?: ([string, number] | [string, number, string])[];
  revokes?: [string, string][];
  withdraws?: number[];
  // rule pack lines, `[serial, hash letter, issued offset in days]`, then their revokes and withdraws.
  rulepacks?: [number, string][];
  packRevokes?: [number, string][];
  packWithdraws?: number[];
  minimum?: number;
};

function text(s: Spec): Buffer {
  const issued = s.issued ?? T0 + (s.serial - 1) * DAY;
  return Buffer.from(
    [
      "wardensec-index 1",
      `serial ${s.serial}`,
      `prev ${s.prev ?? "genesis"}`,
      `root ${s.root ?? 2}`,
      `issued ${iso(issued)}`,
      `expires ${iso(issued + (s.days ?? 92) * DAY)}`,
      ...(s.releases ?? []).map(
        ([name, seq, channel]) =>
          `release ${name} ${seq} ${HASH(String(seq % 10))} 2027-03-02T00:00:00Z ${channel ?? "stable"}`,
      ),
      ...(s.revokes ?? []).map(([name, reason]) => `revoke ${name} ${reason}`),
      ...(s.withdraws ?? []).map((seq) => `withdraw ${seq}`),
      ...(s.rulepacks ?? []).map(([serial, h]) => `rulepack ${serial} ${HASH(h)} 2027-03-03T00:00:00Z`),
      ...(s.packRevokes ?? []).map(([serial, reason]) => `rulepack-revoke ${serial} ${reason}`),
      ...(s.packWithdraws ?? []).map((serial) => `rulepack-withdraw ${serial}`),
      `minimum ${s.minimum ?? 1}`,
      `installer ${HASH("e")}`,
      "end",
      "",
    ].join("\n"),
  );
}

function file(
  bytes: Buffer,
  by: [TestSigner, number][] = [
    [rel[0], 1],
    [rel[1], 1],
  ],
): IndexFile {
  return { bytes, sigs: by.map(([k, counter]) => k.sign(bytes, INDEX_NAMESPACE, { counter })) };
}

function ok(r: ReturnType<typeof verifyIndex>): VerifiedIndex {
  if (!r.ok) throw new Error(r.code);
  return r.index;
}
const code = (r: ReturnType<typeof verifyIndex>) => (r.ok ? "ok" : r.code);

const i1 = text({ serial: 1, releases: [["v1.0.0", 1]] });
const v1 = ok(verifyIndex(null, file(i1), ROOTS, null));
const i2 = text({
  serial: 2,
  prev: sha256Hex(i1),
  releases: [
    ["v1.0.0", 1],
    ["v1.1.0", 2],
  ],
});
const f2 = file(i2, [
  [rel[0], 2],
  [rel[1], 2],
]);

describe("the chain of indexes", () => {
  it("starts at genesis and links each serial to the exact bytes of the one before", () => {
    expect(v1.serial).toBe(1);
    expect(code(verifyIndex(v1, f2, ROOTS, null))).toBe("ok");
    expect(code(verifyIndex(null, file(text({ serial: 1, prev: HASH("a") })), ROOTS, null))).toBe("INDEX_GENESIS");
    expect(code(verifyIndex(null, file(text({ serial: 2 })), ROOTS, null))).toBe("INDEX_GENESIS");
    const wrongPrev = text({ serial: 2, prev: HASH("a"), releases: [["v1.0.0", 1]] });
    expect(
      code(
        verifyIndex(
          v1,
          file(wrongPrev, [
            [rel[0], 2],
            [rel[1], 2],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("INDEX_HISTORY_FORKED");
  });

  it("refuses an older serial and a different index under a serial already seen", () => {
    const v2 = ok(verifyIndex(v1, f2, ROOTS, null));
    expect(code(verifyIndex(v2, file(i1), ROOTS, null))).toBe("INDEX_ROLLBACK");
    expect(verifyIndex(v2, f2, ROOTS, null)).toEqual({ ok: true, index: v2 });
    const other = text({
      serial: 2,
      prev: sha256Hex(i1),
      releases: [
        ["v1.0.0", 1],
        ["v1.1.1", 3],
      ],
    });
    expect(
      code(
        verifyIndex(
          v2,
          file(other, [
            [rel[0], 3],
            [rel[1], 3],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("INDEX_HISTORY_FORKED");
  });

  it("fills a gap only by walking every serial in it", () => {
    const i3 = text({
      serial: 3,
      prev: sha256Hex(i2),
      releases: [
        ["v1.0.0", 1],
        ["v1.1.0", 2],
      ],
    });
    const f3 = file(i3, [
      [rel[0], 3],
      [rel[2], 1],
    ]);
    expect(code(verifyIndex(v1, f3, ROOTS, null))).toBe("INDEX_GAP");
    const walked = verifyIndexChain(v1, [f2, f3], ROOTS, null);
    expect(walked.ok && walked.index.serial).toBe(3);
    const fromNothing = verifyIndexChain(null, [file(i1), f2, f3], ROOTS, null);
    expect(fromNothing.ok && fromNothing.index.serial).toBe(3);
  });

  it("keeps every release and revoke line of the previous serial, unchanged", () => {
    const withRevoke = text({
      serial: 2,
      prev: sha256Hex(i1),
      releases: [["v1.0.0", 1]],
      revokes: [["v1.0.0", "cve"]],
    });
    const v2 = ok(
      verifyIndex(
        v1,
        file(withRevoke, [
          [rel[0], 2],
          [rel[1], 2],
        ]),
        ROOTS,
        null,
      ),
    );
    const dropRelease = text({ serial: 2, prev: sha256Hex(i1), releases: [["v1.1.0", 2]] });
    expect(
      code(
        verifyIndex(
          v1,
          file(dropRelease, [
            [rel[0], 2],
            [rel[1], 2],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("INDEX_NOT_APPEND_ONLY");
    const changed = text({
      serial: 3,
      prev: sha256Hex(withRevoke),
      releases: [["v1.0.0", 1]],
      revokes: [["v1.0.0", "broken"]],
    });
    expect(
      code(
        verifyIndex(
          v2,
          file(changed, [
            [rel[0], 3],
            [rel[1], 3],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("INDEX_NOT_APPEND_ONLY");
  });

  it("never lowers `minimum`", () => {
    const v2 = ok(
      verifyIndex(
        v1,
        file(
          text({
            serial: 2,
            prev: sha256Hex(i1),
            releases: [
              ["v1.0.0", 1],
              ["v1.1.0", 2],
            ],
            minimum: 2,
          }),
          [
            [rel[0], 2],
            [rel[1], 2],
          ],
        ),
        ROOTS,
        null,
      ),
    );
    const lower = text({
      serial: 3,
      prev: sha256Hex(v2.bytes),
      releases: [
        ["v1.0.0", 1],
        ["v1.1.0", 2],
      ],
      minimum: 1,
    });
    expect(
      code(
        verifyIndex(
          v2,
          file(lower, [
            [rel[0], 3],
            [rel[1], 3],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("INDEX_MINIMUM_REGRESSED");
  });
});

describe("signatures and counters", () => {
  it("need `threshold release` distinct release keys of the named root", () => {
    expect(code(verifyIndex(null, file(i1, [[rel[0], 1]]), ROOTS, null))).toBe("INDEX_UNSIGNED");
    expect(
      code(
        verifyIndex(
          null,
          file(i1, [
            [rel[0], 1],
            [rel[0], 2],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("INDEX_UNSIGNED");
    const byRoot = {
      bytes: i1,
      sigs: [rel[0].sign(i1, INDEX_NAMESPACE), (root2Keys[0] as TestSigner).sign(i1, INDEX_NAMESPACE)],
    };
    expect(code(verifyIndex(null, byRoot, ROOTS, null))).toBe("INDEX_UNSIGNED");
    const wrongNs = { bytes: i1, sigs: rel.map((k) => k.sign(i1, "wardensec-release-v1")) };
    expect(code(verifyIndex(null, wrongNs, ROOTS, null))).toBe("INDEX_UNSIGNED");
    // An index under root 1 is signed by root 1's release keys, not root 2's.
    const under1 = text({ serial: 1, root: 1 });
    expect(code(verifyIndex(null, file(under1), ROOTS, null))).toBe("INDEX_UNSIGNED");
    expect(
      code(verifyIndex(null, { bytes: under1, sigs: rel1.map((k) => k.sign(under1, INDEX_NAMESPACE)) }, ROOTS, null)),
    ).toBe("ok");
    expect(code(verifyIndex(null, file(text({ serial: 1, root: 7 })), ROOTS, null))).toBe("INDEX_ROOT_UNKNOWN");
  });

  it("refuse a key whose counter does not rise from one serial to the next", () => {
    expect(v1.counted).toEqual(
      new Map([
        [rel[0].kid, 1],
        [rel[1].kid, 1],
      ]),
    );
    expect(
      code(
        verifyIndex(
          v1,
          file(i2, [
            [rel[0], 1],
            [rel[1], 2],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("SIGNATURE_COUNTER_REGRESSED");
    expect(
      code(
        verifyIndex(
          v1,
          file(i2, [
            [rel[0], 2],
            [rel[1], 0x7fffffff],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("ok");
    // A key that did not sign the previous serial has nothing to rise from.
    expect(
      code(
        verifyIndex(
          v1,
          file(i2, [
            [rel[0], 2],
            [rel[2], 1],
          ]),
          ROOTS,
          null,
        ),
      ),
    ).toBe("ok");
  });
});

describe("expiry", () => {
  it("is at most 92 days after issue", () => {
    expect(code(verifyIndex(null, file(text({ serial: 1, days: 92 })), ROOTS, null))).toBe("ok");
    expect(code(verifyIndex(null, file(text({ serial: 1, days: 93 })), ROOTS, null))).toBe("INDEX_EXPIRY_TOO_LONG");
  });

  it("is checked against the caller's clock, and the boundary itself is expired", () => {
    const expires = T0 + 92 * DAY;
    expect(code(verifyIndex(null, file(i1), ROOTS, expires - 1))).toBe("ok");
    expect(code(verifyIndex(null, file(i1), ROOTS, expires))).toBe("INDEX_EXPIRED");
    expect(code(verifyIndex(null, file(i1), ROOTS, null))).toBe("ok");
  });

  it("applies to the stored index served again: a frozen mirror cannot pass an expired index as current", () => {
    const expires = T0 + 92 * DAY;
    expect(code(verifyIndex(v1, file(i1), ROOTS, expires - 1))).toBe("ok");
    expect(code(verifyIndex(v1, file(i1), ROOTS, expires))).toBe("INDEX_EXPIRED");
    expect(code(verifyIndex(v1, file(i1), ROOTS, expires + 30 * DAY))).toBe("INDEX_EXPIRED");
  });

  it("applies to an empty chain, which answers with the stored index", () => {
    const expires = T0 + 92 * DAY;
    expect(code(verifyIndexChain(v1, [], ROOTS, expires - 1))).toBe("ok");
    expect(code(verifyIndexChain(v1, [], ROOTS, expires))).toBe("INDEX_EXPIRED");
    expect(code(verifyIndexChain(v1, [], ROOTS, null))).toBe("ok");
  });
});

describe("the grammar", () => {
  const parse = (b: Buffer | string) => {
    const r = parseIndex(typeof b === "string" ? Buffer.from(b) : b);
    return r.ok ? "ok" : r.code;
  };
  it("refuses out-of-order, duplicate and malformed lines", () => {
    const good = text({
      serial: 1,
      releases: [
        ["v1.0.0", 1],
        ["v1.1.0", 2],
      ],
      revokes: [["v1.0.0", "cve"]],
    }).toString();
    expect(parse(good)).toBe("ok");
    for (const bad of [
      good.replace("release v1.1.0 2", "release v1.1.0 1"),
      good.replace("v1.1.0", "v1.0.0"),
      good.replace("revoke v1.0.0 cve", "revoke v1.0.0 because"),
      good.replace("revoke v1.0.0 cve", "revoke v9.9.9 cve"),
      good.replace("minimum 1\n", ""),
      good.replace(`installer ${HASH("e")}`, `installer ${HASH("E")}`),
      good.replace("v1.1.0", "1.1.0"),
      good.replace("end\n", "end\nextra\n"),
      good.replace("end\n", "end"),
      good.replace(/\n/g, "\r\n"),
    ]) {
      expect(parse(bad)).not.toBe("ok");
    }
  });
});

describe("channels", () => {
  const parse = (b: Buffer | string) => {
    const r = parseIndex(typeof b === "string" ? Buffer.from(b) : b);
    return r.ok ? "ok" : r.code;
  };
  const both = text({
    serial: 1,
    releases: [
      ["v1.0.0", 1, "stable"],
      ["v1.1.0-rc.1", 2, "candidate"],
    ],
  });

  it("end every release line, stable or candidate", () => {
    const r = parseIndex(both);
    expect(r.ok && r.index.releases.map((x) => x.channel)).toEqual(["stable", "candidate"]);
    const good = both.toString();
    for (const bad of [
      good.replace(" candidate\n", "\n"),
      good.replace(" candidate\n", " beta\n"),
      good.replace(" candidate\n", " Candidate\n"),
      good.replace(" stable\n", " stable candidate\n"),
    ]) {
      expect(parse(bad)).toBe("INDEX_GRAMMAR");
    }
  });

  it("must equal the release's own channel, name and seq, and be dated no earlier than its commit", () => {
    const v = ok(verifyIndex(null, file(both), ROOTS, null));
    const sha = HASH("2");
    const release = (o: { release?: string; seq?: number; channel?: "stable" | "candidate"; created?: string }) => ({
      release_sha256: sha,
      text: { release: "v1.1.0-rc.1", seq: 2, channel: "candidate" as const, created: "2027-03-02T00:00:00Z", ...o },
    });
    const r = releaseInIndex(v, release({}));
    expect(r.ok && [r.entry.name, r.entry.channel, r.revoked]).toEqual(["v1.1.0-rc.1", "candidate", null]);
    expect(releaseInIndex(v, release({ channel: "stable" }))).toEqual({ ok: false, code: "INDEX_RELEASE_MISMATCH" });
    expect(releaseInIndex(v, release({ seq: 3 }))).toEqual({ ok: false, code: "INDEX_RELEASE_MISMATCH" });
    expect(releaseInIndex(v, release({ release: "v1.1.0" }))).toEqual({ ok: false, code: "INDEX_RELEASE_MISMATCH" });
    // The line is dated 2027-03-02T00:00:00Z: a release committed after it would skip part of the install wait.
    expect(releaseInIndex(v, release({ created: "2027-03-01T23:59:59Z" })).ok).toBe(true);
    expect(releaseInIndex(v, release({ created: "2027-03-02T00:00:01Z" }))).toEqual({
      ok: false,
      code: "INDEX_RELEASE_PREDATED",
    });
    expect(releaseInIndex(v, { ...release({}), release_sha256: HASH("9") })).toEqual({
      ok: false,
      code: "INDEX_RELEASE_ABSENT",
    });
    const revoked = ok(
      verifyIndex(
        null,
        file(text({ serial: 1, releases: [["v1.0.0", 1]], revokes: [["v1.0.0", "withdrawn"]] })),
        ROOTS,
        null,
      ),
    );
    const rv = releaseInIndex(revoked, {
      release_sha256: HASH("1"),
      text: { release: "v1.0.0", seq: 1, channel: "stable", created: "2027-03-02T00:00:00Z" },
    });
    expect(rv.ok && rv.revoked).toBe("withdrawn");
  });
});

describe("a root `reset` line", () => {
  // Serial 3 is a bad index: it revokes the good release and raises `minimum` to a bad one. Root 3 names serial 2.
  const i3bad = text({
    serial: 3,
    prev: sha256Hex(i2),
    releases: [
      ["v1.0.0", 1],
      ["v1.1.0", 2],
      ["v6.6.6", 6],
    ],
    revokes: [["v1.1.0", "broken"]],
    minimum: 6,
  });
  const by = (n: number): [TestSigner, number][] => [
    [rel[0], n],
    [rel[1], n],
  ];
  const v2 = ok(verifyIndex(v1, f2, ROOTS, null));
  const v3 = ok(verifyIndex(v2, file(i3bad, by(3)), ROOTS, null));
  const root3Keys = [0, 1, 2].map((i) => signer(`idx root3 ${i}`, undefined, ROOT_APPLICATION));
  const root3 = rootText({ serial: 3, root: root3Keys, release: rel, reset: [2, sha256Hex(i2)] });
  const rootsWith = (third: Buffer): RootState => {
    const chain3 = verifyRootChain(
      FIXTURE_ROOT_1,
      [
        {
          bytes: root2,
          sigs: [...(r1.slice(0, 2) as TestSigner[]), ...root2Keys].map((k) => k.sign(root2, ROOT_NAMESPACE)),
        },
        { bytes: third, sigs: [...root2Keys, ...root3Keys].map((k) => k.sign(third, ROOT_NAMESPACE)) },
      ],
      { allowTestRoots: true },
    );
    if (!chain3.ok) throw new Error(`fixture root 3: ${chain3.code}`);
    return chain3.state;
  };
  const ROOTS3 = rootsWith(root3);
  const resetSpec = {
    serial: 4,
    prev: sha256Hex(i2),
    root: 3,
    releases: [
      ["v1.0.0", 1],
      ["v1.1.0", 2],
      ["v1.1.1", 7],
    ] as [string, number][],
    minimum: 1,
  };
  const f4 = file(text(resetSpec), by(4));

  it("lets a client that stored a bad index return to the named target, dropping the lines added after it", () => {
    const r = verifyIndex(v3, f4, ROOTS3, null, { resetTarget: i2 });
    expect(r.ok && [r.index.serial, r.index.minimum, r.index.revokes]).toEqual([4, 1, []]);
    // The next ordinary index chains to the reset index as usual.
    const v4 = ok(r);
    const i5 = text({ ...resetSpec, serial: 5, prev: sha256Hex(v4.bytes) });
    expect(code(verifyIndex(v4, file(i5, by(5)), ROOTS3, null))).toBe("ok");
  });

  it("needs the target's exact bytes when the client stored past it", () => {
    expect(code(verifyIndex(v3, f4, ROOTS3, null))).toBe("INDEX_RESET_TARGET");
    expect(code(verifyIndex(v3, f4, ROOTS3, null, { resetTarget: i1 }))).toBe("INDEX_RESET_TARGET");
    expect(code(verifyIndex(v3, f4, ROOTS3, null, { resetTarget: Buffer.concat([i2, Buffer.from("x")]) }))).toBe(
      "INDEX_RESET_TARGET",
    );
  });

  it("takes the stored index as the target only when the reset names its serial as well as its hash", () => {
    const named = (serial: number) =>
      rootsWith(rootText({ serial: 3, root: root3Keys, release: rel, reset: [serial, sha256Hex(i2)] }));
    const far = file(text({ ...resetSpec, serial: 65 }), by(65));
    expect(code(verifyIndex(v2, far, named(2), null))).toBe("ok");
    expect(code(verifyIndex(v2, far, named(1), null))).toBe("INDEX_RESET_TARGET");
    expect(code(verifyIndex(v2, far, named(1), null, { resetTarget: i2 }))).toBe("INDEX_RESET_TARGET");
    expect(code(verifyIndex(v2, far, named(3), null, { resetTarget: i2 }))).toBe("INDEX_GAP");
    // A stored index already under the resetting root keeps its exemption by the same pair.
    const under3 = { ...v2, root: 3 };
    expect(code(verifyIndex(under3, far, named(2), null))).toBe("ok");
    expect(code(verifyIndex(under3, far, named(1), null))).toBe("INDEX_RESET_ROOT");
  });

  it("needs nothing more from a client that stored the target itself, and a full walk from one behind it", () => {
    expect(code(verifyIndex(v2, f4, ROOTS3, null))).toBe("ok");
    expect(code(verifyIndex(v1, f4, ROOTS3, null, { resetTarget: i2 }))).toBe("INDEX_GAP");
    const walked = verifyIndexChain(v1, [f2, f4], ROOTS3, null);
    expect(walked.ok && walked.index.serial).toBe(4);
  });

  it("is the only way back: without it the same index is a fork, and it moves nothing but the history", () => {
    expect(code(verifyIndex(v3, f4, ROOTS, null, { resetTarget: i2 }))).toBe("INDEX_HISTORY_FORKED");
    const under2 = file(text({ ...resetSpec, root: 2 }), by(4));
    expect(code(verifyIndex(v3, under2, ROOTS, null, { resetTarget: i2 }))).toBe("INDEX_HISTORY_FORKED");
    // Under the resetting root, the reset index must be named under that root.
    expect(code(verifyIndex(v3, under2, ROOTS3, null, { resetTarget: i2 }))).toBe("INDEX_RESET_ROOT");
    // Its serial must be above the newest the client stored.
    const same = file(text({ ...resetSpec, serial: 3 }), by(4));
    expect(code(verifyIndex(v3, same, ROOTS3, null, { resetTarget: i2 }))).toBe("INDEX_HISTORY_FORKED");
    // Append-only and `minimum` still hold against the target.
    const dropped = file(text({ ...resetSpec, releases: [["v1.1.0", 2]] }), by(4));
    expect(code(verifyIndex(v3, dropped, ROOTS3, null, { resetTarget: i2 }))).toBe("INDEX_NOT_APPEND_ONLY");
    // Counters still rise from the newest index the client stored, not the target.
    expect(code(verifyIndex(v3, file(text(resetSpec), by(3)), ROOTS3, null, { resetTarget: i2 }))).toBe(
      "SIGNATURE_COUNTER_REGRESSED",
    );
    // It is still signed by the release keys.
    expect(code(verifyIndex(v3, file(text(resetSpec), [[rel[0], 4]]), ROOTS3, null, { resetTarget: i2 }))).toBe(
      "INDEX_UNSIGNED",
    );
    // A prev that names neither the stored index nor the reset target is a fork.
    const elsewhere = file(text({ ...resetSpec, prev: sha256Hex(i1) }), by(4));
    expect(code(verifyIndex(v3, elsewhere, ROOTS3, null, { resetTarget: i1 }))).toBe("INDEX_HISTORY_FORKED");
  });
});

// A verifier that keeps its indexes reads them back under the roots of today. A key those roots distrust signed the old
// ones, so an old one stands by its place in the chain, and only the newest index of all by its signatures.
describe("a stored run read back under newer roots", () => {
  const root3Keys = [0, 1, 2].map((i) => signer(`idx lost root ${i}`, undefined, ROOT_APPLICATION));
  const rel3 = [0, 1].map((i) => signer(`idx lost rel ${i}`)) as [TestSigner, TestSigner];
  const under3 = (o: Partial<Parameters<typeof rootText>[0]>): RootState => {
    const root3 = rootText({ serial: 3, root: root3Keys, release: [...rel3], ...o });
    const c = verifyRootChain(
      FIXTURE_ROOT_1,
      [
        {
          bytes: root2,
          sigs: [...(r1.slice(0, 2) as TestSigner[]), ...root2Keys].map((k) => k.sign(root2, ROOT_NAMESPACE)),
        },
        { bytes: root3, sigs: [...root2Keys, ...root3Keys].map((k) => k.sign(root3, ROOT_NAMESPACE)) },
      ],
      { allowTestRoots: true },
    );
    if (!c.ok) throw new Error(`fixture root 3: ${c.code}`);
    return c.state;
  };
  const LOST = under3({ distrust: [rel[1].kid] });
  const both: [string, number][] = [
    ["v1.0.0", 1],
    ["v1.1.0", 2],
  ];
  const by3 = (n: number): [TestSigner, number][] => [
    [rel3[0], n],
    [rel3[1], n],
  ];
  const i3 = text({ serial: 3, root: 3, prev: sha256Hex(i2), releases: both });
  const f3 = file(i3, by3(1));
  const run = (files: IndexFile[], roots: RootState): StoredRun | null => {
    const r = linkStoredIndexes(files, roots);
    if (!r.ok) throw new Error(r.code);
    return r.stored;
  };

  it("keeps an index whose signer is now distrusted as history, and answers only with one signed today", () => {
    expect(code(verifyIndex(null, file(i1), LOST, null))).toBe("INDEX_UNSIGNED");
    const stored = run([file(i1), f2], LOST);
    expect([stored?.link.serial, stored?.short]).toEqual([2, "INDEX_UNSIGNED"]);
    const next = extendStoredRun(stored, [f3], LOST, null);
    expect(next.ok && [next.index.serial, next.index.releases.length]).toEqual([3, 2]);
    // The whole run read back, and a second read with nothing newer offered.
    expect(code(extendStoredRun(run([file(i1), f2, f3], LOST), [], LOST, null))).toBe("ok");
  });

  it("never answers with the short index itself, offered nothing, offered it again, or offered it alone", () => {
    const stored = run([file(i1), f2], LOST);
    expect(code(extendStoredRun(stored, [], LOST, null))).toBe("INDEX_UNSIGNED");
    expect(code(extendStoredRun(stored, [f2], LOST, null))).toBe("INDEX_UNSIGNED");
    expect(code(extendStoredRun(null, [file(i1), f2], LOST, null))).toBe("INDEX_UNSIGNED");
    expect(code(extendStoredRun(null, [], LOST, null))).toBe("INDEX_GRAMMAR");
  });

  it("carries a short index between the stored one and the newest, held by the hash the newest names", () => {
    expect(code(extendStoredRun(run([file(i1)], LOST), [f2, f3], LOST, null))).toBe("ok");
    const other = text({ serial: 2, prev: sha256Hex(i1), releases: [...both, ["v6.6.6", 6]] });
    expect(
      code(
        extendStoredRun(
          run([file(i1)], LOST),
          [
            file(other, [
              [rel[0], 2],
              [rel[1], 2],
            ]),
            f3,
          ],
          LOST,
          null,
        ),
      ),
    ).toBe("INDEX_HISTORY_FORKED");
  });

  it("holds the newest index to the threshold, the chain, the append-only rules and the clock", () => {
    const stored = run([file(i1), f2], LOST);
    const next = (f: IndexFile, now: number | null = null) => code(extendStoredRun(stored, [f], LOST, now));
    expect(next(file(i3, [[rel3[0], 1]]))).toBe("INDEX_UNSIGNED");
    expect(
      next(
        file(i3, [
          [signer("idx stranger a"), 1],
          [signer("idx stranger b"), 1],
        ]),
      ),
    ).toBe("INDEX_UNSIGNED");
    // Signed under the old root by the pair that holds the lost key.
    expect(
      next(
        file(text({ serial: 3, prev: sha256Hex(i2), releases: both }), [
          [rel[0], 5],
          [rel[1], 5],
        ]),
      ),
    ).toBe("INDEX_UNSIGNED");
    expect(next(file(text({ serial: 3, root: 3, prev: HASH("9"), releases: both }), by3(1)))).toBe(
      "INDEX_HISTORY_FORKED",
    );
    expect(next(file(text({ serial: 4, root: 3, prev: sha256Hex(i3), releases: both }), by3(1)))).toBe("INDEX_GAP");
    expect(next(file(text({ serial: 3, root: 3, prev: sha256Hex(i2), releases: [["v1.1.0", 2]] }), by3(1)))).toBe(
      "INDEX_NOT_APPEND_ONLY",
    );
    expect(next(file(i1))).toBe("INDEX_ROLLBACK");
    expect(next(file(text({ serial: 3, root: 4, prev: sha256Hex(i2), releases: both }), by3(1)))).toBe(
      "INDEX_ROOT_UNKNOWN",
    );
    expect(next(f3, T0 + 200 * DAY)).toBe("INDEX_EXPIRED");
  });

  it("refuses a stored run that does not join, whatever its signatures", () => {
    const joined = (files: IndexFile[]) => {
      const r = linkStoredIndexes(files, ROOTS);
      return r.ok ? "ok" : r.code;
    };
    expect(joined([file(i1), f2])).toBe("ok");
    const forged = text({ serial: 2, prev: HASH("9"), releases: both });
    expect(
      joined([
        file(i1),
        file(forged, [
          [rel[0], 2],
          [rel[1], 2],
        ]),
      ]),
    ).toBe("INDEX_HISTORY_FORKED");
    expect(joined([f2, file(i1)])).toBe("INDEX_ROLLBACK");
  });

  describe("a reset in the run", () => {
    const bad = text({ serial: 3, prev: sha256Hex(i2), releases: [...both, ["v6.6.6", 6]], minimum: 6 });
    const f3bad = file(bad, [
      [rel[0], 3],
      [rel[1], 3],
    ]);
    const after = [...both, ["v1.1.1", 7]] as [string, number][];
    const onto = { root: 3, prev: sha256Hex(i2), releases: after };
    const i4 = text({ serial: 4, ...onto });
    const f4 = file(i4, by3(4));
    const f5 = file(text({ serial: 5, root: 4, prev: sha256Hex(i4), releases: after }), by3(5));
    const root4Keys = [0, 1, 2].map((i) => signer(`idx lost root4 ${i}`, undefined, ROOT_APPLICATION));
    /** Root 3 resets to `reset`; root 4, when asked for, follows it and carries no reset. */
    const resetting = (reset: [number, string], later = false): RootState => {
      const three = under3({ reset });
      if (!later) return three;
      const root4 = rootText({ serial: 4, root: root4Keys, release: [...rel3] });
      const c = verifyRootChain(
        FIXTURE_ROOT_1,
        [
          {
            bytes: root2,
            sigs: [...(r1.slice(0, 2) as TestSigner[]), ...root2Keys].map((k) => k.sign(root2, ROOT_NAMESPACE)),
          },
          {
            bytes: three.current.bytes,
            sigs: [...root2Keys, ...root3Keys].map((k) => k.sign(three.current.bytes, ROOT_NAMESPACE)),
          },
          { bytes: root4, sigs: [...root3Keys, ...root4Keys].map((k) => k.sign(root4, ROOT_NAMESPACE)) },
        ],
        { allowTestRoots: true },
      );
      if (!c.ok) throw new Error(`fixture root 4: ${c.code}`);
      return c.state;
    };
    const NOW3 = resetting([2, sha256Hex(i2)]);
    const NOW4 = resetting([2, sha256Hex(i2)], true);
    const linked = (files: IndexFile[], roots: RootState, targets?: Uint8Array[]) => {
      const r = linkStoredIndexes(files, roots, targets);
      return r.ok ? r.stored?.link.serial : r.code;
    };

    it("recovers a run that stored past the target, from the target it stored, and reads it back", () => {
      const next = extendStoredRun(run([file(i1), f2, f3bad], NOW3), [f4], NOW3, null);
      expect(next.ok && [next.index.serial, next.index.minimum, next.index.releases.map((r) => r.name)]).toEqual([
        4,
        1,
        ["v1.0.0", "v1.1.0", "v1.1.1"],
      ]);
      for (const roots of [NOW3, NOW4]) {
        expect(linked([file(i1), f2, f3bad, f4], roots)).toBe(4);
        // Reset onto the index it stored last.
        expect(linked([file(i1), f2, f4], roots)).toBe(4);
      }
      // The same index under a root that names no reset stays a gap or a fork.
      const plain = file(text({ serial: 4, ...onto, root: 2 }), [
        [rel[0], 4],
        [rel[1], 4],
      ]);
      expect(linked([file(i1), f2, plain], NOW4)).toBe("INDEX_GAP");
      expect(linked([file(i1), f2, f3bad, plain], NOW4)).toBe("INDEX_HISTORY_FORKED");
    });

    it("needs the target handed to it when the run never held it, and takes only the bytes the root names", () => {
      const stored = run([f3bad], NOW3);
      expect(code(extendStoredRun(stored, [f4], NOW3, null, [i2]))).toBe("ok");
      expect(linked([f3bad, f4], NOW4, [i1, i2])).toBe(4);
      for (const targets of [[], [i1], [bad], [Buffer.concat([i2, Buffer.from("x")])]]) {
        expect(code(extendStoredRun(stored, [f4], NOW3, null, targets))).toBe("INDEX_RESET_TARGET");
        expect(linked([f3bad, f4], NOW4, targets)).toBe("INDEX_RESET_TARGET");
      }
      // A root whose reset pairs the hash with another serial names no index at all.
      const mismatched = resetting([1, sha256Hex(i2)]);
      expect(code(extendStoredRun(run([file(i1), f2, f3bad], mismatched), [f4], mismatched, null, [i2]))).toBe(
        "INDEX_RESET_TARGET",
      );
    });

    it("holds the recovering index to the target's lines and to its signatures", () => {
      const stored = run([file(i1), f2, f3bad], NOW3);
      const dropped = file(text({ serial: 4, ...onto, releases: [["v1.1.1", 7]] }), by3(4));
      expect(code(extendStoredRun(stored, [dropped], NOW3, null))).toBe("INDEX_NOT_APPEND_ONLY");
      expect(code(extendStoredRun(stored, [file(i4, [[rel3[0], 4]])], NOW3, null))).toBe("INDEX_UNSIGNED");
    });

    it("carries a reset a later root has passed, once: only as the first index under the root that made it", () => {
      expect(code(extendStoredRun(run([f3bad], NOW4), [f4, f5], NOW4, null, [i2]))).toBe("ok");
      // A run already on root 3 cannot be taken back again by an index only a later one vouches for.
      const again = text({ serial: 5, ...onto });
      const top = file(text({ serial: 6, root: 4, prev: sha256Hex(again), releases: after }), by3(9));
      const moved = run([file(i1), f2, f3bad, f4], NOW4);
      expect(code(extendStoredRun(moved, [file(again, by3(5)), top], NOW4, null))).toBe("INDEX_RESET_ROOT");
    });

    it("refuses a spent reset on the newest index too, and keeps what the root's history added since", () => {
      const i5 = text({ serial: 5, ...onto, prev: sha256Hex(i4), revokes: [["v1.1.1", "cve"]], minimum: 2 });
      const newer = file(i5, by3(5));
      const again = file(text({ serial: 6, ...onto }), by3(6));
      const files = [file(i1), f2, f3bad, f4, newer];
      const stored = run(files, NOW3);
      expect(code(extendStoredRun(stored, [again], NOW3, null, [i2]))).toBe("INDEX_RESET_ROOT");
      expect(code(verifyIndex(stored?.link ?? null, again, NOW3, null, { resetTarget: i2 }))).toBe("INDEX_RESET_ROOT");
      // The same from a run one behind, and from one that takes the recovery in the same walk.
      expect(code(extendStoredRun(run(files.slice(0, 4), NOW3), [newer, again], NOW3, null))).toBe("INDEX_RESET_ROOT");
      expect(code(extendStoredRun(run(files.slice(0, 3), NOW3), [f4, newer, again], NOW3, null))).toBe(
        "INDEX_RESET_ROOT",
      );
      // The stored run still reads back, and goes on from index 5 with its revocation and minimum.
      const held = extendStoredRun(run(files, NOW3), [], NOW3, null);
      expect(held.ok && [held.index.serial, held.index.minimum, held.index.revokes.length]).toEqual([5, 2, 1]);
      const i6 = text({ serial: 6, ...onto, prev: sha256Hex(i5), revokes: [["v1.1.1", "cve"]], minimum: 2 });
      expect(code(extendStoredRun(stored, [file(i6, by3(6))], NOW3, null))).toBe("ok");
      // A run that already stored such an index is still readable: what is stored is history.
      expect(linked([...files, again], NOW3)).toBe(6);
    });

    it("lets an index extend the target a run stored last, even one already under the root that names it", () => {
      const target = text({ serial: 2, root: 3, prev: sha256Hex(i1), releases: both });
      const roots = resetting([2, sha256Hex(target)]);
      const four = text({ serial: 4, ...onto, prev: sha256Hex(target) });
      const five = file(text({ serial: 5, ...onto, prev: sha256Hex(four) }), by3(5));
      const at = [file(i1), file(target, by3(2))];
      // Nothing is set aside, so nothing is spent: as the newest index, or below a newer one.
      expect(code(extendStoredRun(run(at, roots), [file(four, by3(4))], roots, null))).toBe("ok");
      expect(code(extendStoredRun(run(at, roots), [file(four, by3(4)), five], roots, null))).toBe("ok");
      const past = file(text({ serial: 3, ...onto, prev: sha256Hex(target) }), by3(3));
      expect(code(extendStoredRun(run([...at, past], roots), [file(four, by3(4))], roots, null))).toBe(
        "INDEX_RESET_ROOT",
      );
    });
  });
});

// The website's publish script verifies with a byte-for-byte copy of sshsig.ts, root.ts and index.ts. Those three may
// import only each other and node built-ins, or the copy stops compiling on its own.
describe("the verifier the website copies", () => {
  it.each(["sshsig.ts", "root.ts", "index.ts"])("%s imports only the other two and node built-ins", (name) => {
    const src = readFileSync(join(import.meta.dirname, name), "utf8");
    const from = [...src.matchAll(/^import[^;]*?from "([^"]+)";/gms)].map((m) => m[1] ?? "");
    expect(from.length).toBeGreaterThan(0);
    for (const f of from)
      expect(["./sshsig.js", "./root.js", "./index.js"].includes(f) || f.startsWith("node:")).toBe(true);
  });
});

// and 5: software release keys, the publication delay and withdraw.
describe("software keys, publication delay and withdrawal", () => {
  const soft = [0, 1, 2].map((i) => signer(`idx soft ${i}`, ED25519)) as [TestSigner, TestSigner, TestSigner];
  const root1 = FIXTURE_ROOT_1;
  const rootsOf = (files: { bytes: Buffer; by: TestSigner[] }[]): RootState => {
    const c = verifyRootChain(
      root1,
      files.map((f) => ({ bytes: f.bytes, sigs: f.by.map((k) => k.sign(f.bytes, ROOT_NAMESPACE)) })),
      { allowTestRoots: true },
    );
    if (!c.ok) throw new Error(`fixture root chain: ${c.code}`);
    return c.state;
  };
  const by1 = [...(r1.slice(0, 2) as TestSigner[]), ...root2Keys];
  // Two security keys and two software keys, any two of them; a publication delay of 24 hours.
  const mixed2 = rootText({ serial: 2, root: root2Keys, release: [rel[0], rel[1], soft[0], soft[1]], delay: 24 });
  const MIXED = rootsOf([{ bytes: mixed2, by: by1 }]);
  const signedBy = (bytes: Buffer, by: [TestSigner, number][]): IndexFile => file(bytes, by);

  describe("seen state per key", () => {
    it("records the newest index each key counted on, and software keys carry no counter", () => {
      const a = ok(
        verifyIndex(
          null,
          signedBy(i1, [
            [soft[0], 0],
            [rel[0], 3],
          ]),
          MIXED,
          null,
        ),
      );
      expect(a.counted).toEqual(
        new Map([
          [soft[0].kid, null],
          [rel[0].kid, 3],
        ]),
      );
      expect(a.seen).toEqual(
        new Map([
          [soft[0].kid, { serial: 1, sha256: sha256Hex(i1) }],
          [rel[0].kid, { serial: 1, sha256: sha256Hex(i1) }],
        ]),
      );
      const b = ok(
        verifyIndex(
          a,
          signedBy(i2, [
            [soft[1], 0],
            [rel[0], 4],
          ]),
          MIXED,
          null,
        ),
      );
      expect(b.seen).toEqual(
        new Map([
          [soft[0].kid, { serial: 1, sha256: sha256Hex(i1) }],
          [rel[0].kid, { serial: 2, sha256: sha256Hex(i2) }],
          [soft[1].kid, { serial: 2, sha256: sha256Hex(i2) }],
        ]),
      );
    });

    it("counts a key on an index at or below its seen serial only on the identical bytes (SIGNATURE_SERIAL_REGRESSED)", () => {
      const a = ok(
        verifyIndex(
          null,
          signedBy(i1, [
            [soft[0], 0],
            [soft[1], 0],
          ]),
          MIXED,
          null,
        ),
      );
      const i3 = text({
        serial: 2,
        prev: sha256Hex(i1),
        releases: [
          ["v1.0.0", 1],
          ["v1.2.0", 3],
        ],
      });
      // The stored state says soft[0] already counted on a different serial 2 (or a later serial).
      for (const serial of [2, 5]) {
        const stale = { ...a, seen: new Map([...a.seen, [soft[0].kid, { serial, sha256: HASH("9") }]]) };
        expect(
          code(
            verifyIndex(
              stale,
              signedBy(i3, [
                [soft[0], 0],
                [soft[1], 0],
              ]),
              MIXED,
              null,
            ),
          ),
        ).toBe("SIGNATURE_SERIAL_REGRESSED");
        // A key with no such record is not affected.
        expect(
          code(
            verifyIndex(
              stale,
              signedBy(i3, [
                [soft[1], 0],
                [rel[0], 1],
              ]),
              MIXED,
              null,
            ),
          ),
        ).toBe("ok");
      }
      // The identical bytes count again.
      const same = { ...a, seen: new Map([...a.seen, [soft[0].kid, { serial: 2, sha256: sha256Hex(i3) }]]) };
      expect(
        code(
          verifyIndex(
            same,
            signedBy(i3, [
              [soft[0], 0],
              [soft[1], 0],
            ]),
            MIXED,
            null,
          ),
        ),
      ).toBe("ok");
    });

    it("property: over interleaved software and security-key signers, only a falling counter or a stale seen refuses", () => {
      let seed = 0x5eed;
      const rand = () => {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        return seed / 0x80000000;
      };
      const signers = [rel[0], rel[1], soft[0], soft[1]];
      for (let run = 0; run < 60; run++) {
        let stored: VerifiedIndex | null = null;
        let prevBytes: Buffer | null = null;
        const counters = new Map<string, number>();
        const seenModel = new Map<string, number>();
        for (let serial = 1; serial <= 6; serial++) {
          const releases = Array.from({ length: serial }, (_, k) => [`v1.${k}.0`, k + 1] as [string, number]);
          const bytes = text({ serial, prev: prevBytes ? sha256Hex(prevBytes) : "genesis", releases });
          const chosen = signers.filter(() => rand() < 0.6);
          while (chosen.length < 2) chosen.push(signers.find((k) => !chosen.includes(k)) as TestSigner);
          let regress = false;
          const by: [TestSigner, number][] = chosen.map((k) => {
            if (k.type === ED25519) return [k, 0];
            const last = counters.get(k.kid) ?? 0;
            const back = rand() < 0.15 && last > 0;
            const n = back ? Math.max(1, last - Math.floor(rand() * 2)) : last + 1 + Math.floor(rand() * 3);
            if (back && stored?.counted.get(k.kid) !== undefined) regress = true;
            return [k, n];
          });
          // Now and then the stored state carries a seen line from elsewhere for one software signer.
          const staleKid = rand() < 0.1 ? chosen.find((k) => k.type === ED25519)?.kid : undefined;
          let prev = stored;
          const stale = prev !== null && staleKid !== undefined;
          if (prev !== null && staleKid !== undefined) {
            prev = { ...prev, seen: new Map([...prev.seen, [staleKid, { serial: serial + 1, sha256: HASH("7") }]]) };
          }
          const r = verifyIndex(prev, signedBy(bytes, by), MIXED, null);
          const want = regress ? "SIGNATURE_COUNTER_REGRESSED" : stale ? "SIGNATURE_SERIAL_REGRESSED" : "ok";
          expect([run, serial, code(r)]).toEqual([run, serial, want]);
          if (!r.ok) break;
          for (const [k, n] of by) {
            if (k.type !== ED25519) counters.set(k.kid, n);
            seenModel.set(k.kid, serial);
          }
          for (const [kid, n] of r.index.counted) expect(n === null).toBe(soft.some((k) => k.kid === kid));
          expect(new Map([...r.index.seen].map(([kid, v]) => [kid, v.serial]))).toEqual(seenModel);
          stored = r.index;
          prevBytes = bytes;
        }
      }
    });
  });

  it("counts a retired software key only on index serials at or below its retire line", () => {
    const root3Keys = [0, 1, 2].map((i) => signer(`idx root3 ${i}`, undefined, ROOT_APPLICATION));
    const rel3 = [0, 1, 2].map((i) => signer(`idx rel3 ${i}`));
    const root3 = rootText({ serial: 3, root: root3Keys, release: rel3, retireSoftware: [[soft[0].kid, 2, 1]] });
    const R3 = rootsOf([
      { bytes: mixed2, by: by1 },
      { bytes: root3, by: [...root2Keys.slice(0, 2), ...root3Keys.slice(0, 2)] },
    ]);
    const a = ok(
      verifyIndex(
        null,
        signedBy(i1, [
          [soft[0], 0],
          [soft[1], 0],
        ]),
        R3,
        null,
      ),
    );
    const b = ok(
      verifyIndex(
        a,
        signedBy(i2, [
          [soft[0], 0],
          [soft[1], 0],
        ]),
        R3,
        null,
      ),
    );
    const i3 = text({
      serial: 3,
      prev: sha256Hex(i2),
      releases: [
        ["v1.0.0", 1],
        ["v1.1.0", 2],
      ],
    });
    expect(
      code(
        verifyIndex(
          b,
          signedBy(i3, [
            [soft[0], 0],
            [soft[1], 0],
          ]),
          R3,
          null,
        ),
      ),
    ).toBe("INDEX_UNSIGNED");
    expect(
      code(
        verifyIndex(
          b,
          signedBy(i3, [
            [rel[0], 9],
            [soft[1], 0],
          ]),
          R3,
          null,
        ),
      ),
    ).toBe("ok");
  });

  it("refuses an index whose counted signatures share a custody under distinct-custody", () => {
    const custody = Object.fromEntries([
      ...root2Keys.map((k, n) => [k.kid, n === 0 ? "vault-a" : "kms-1"]),
      [soft[0].kid, "vault-a"],
      [soft[1].kid, "vault-a"],
      [soft[2].kid, "kms-1"],
    ]);
    const dc = rootText({ serial: 2, root: root2Keys, release: soft, custody, distinctCustody: true });
    const DC = rootsOf([{ bytes: dc, by: by1 }]);
    expect(
      code(
        verifyIndex(
          null,
          signedBy(i1, [
            [soft[0], 0],
            [soft[1], 0],
          ]),
          DC,
          null,
        ),
      ),
    ).toBe("ROOT_CUSTODY_DUPLICATE");
    expect(
      code(
        verifyIndex(
          null,
          signedBy(i1, [
            [soft[0], 0],
            [soft[2], 0],
          ]),
          DC,
          null,
        ),
      ),
    ).toBe("ok");
    expect(code(verifyIndex(null, signedBy(i1, [[soft[0], 0]]), DC, null))).toBe("INDEX_UNSIGNED");
  });

  describe("the publication delay", () => {
    const HOUR = 3_600_000;
    const sign2 = (b: Buffer) =>
      signedBy(b, [
        [soft[0], 0],
        [soft[1], 0],
      ]);
    const entry = (v: VerifiedIndex, seq: number) =>
      v.releases.find((r) => r.seq === seq) as VerifiedIndex["releases"][number];
    const verdict = (v: VerifiedIndex, seq: number, now: number, roots = MIXED) => {
      const r = adoptable(v, entry(v, seq), roots, now);
      return r.ok ? "ok" : r.code;
    };

    it("makes an index line adoptable only `delay` hours after the index that first carried it (INDEX_NOT_YET_ADOPTABLE)", () => {
      const a = ok(verifyIndex(null, sign2(i1), MIXED, null));
      expect(verdict(a, 1, T0)).toBe("INDEX_NOT_YET_ADOPTABLE");
      expect(verdict(a, 1, T0 + 24 * HOUR - 1)).toBe("INDEX_NOT_YET_ADOPTABLE");
      expect(verdict(a, 1, T0 + 24 * HOUR)).toBe("ok");
      const r = adoptable(a, entry(a, 1), MIXED, T0);
      expect(!r.ok && r.at).toBe(T0 + 24 * HOUR);
      // The next index (issued a day later) carries v1.0.0 from serial 1 and adds v1.1.0, pending from its own issue.
      const b = ok(verifyIndex(a, sign2(i2), MIXED, null));
      expect(b.firstIssued).toEqual(
        new Map([
          [1, iso(T0)],
          [2, iso(T0 + DAY)],
        ]),
      );
      expect([verdict(b, 1, T0 + DAY), verdict(b, 2, T0 + DAY), verdict(b, 2, T0 + DAY + 24 * HOUR)]).toEqual([
        "ok",
        "INDEX_NOT_YET_ADOPTABLE",
        "ok",
      ]);
      // A verifier with no history knows only the index it holds: every line waits from that index's issue.
      const fresh = ok(verifyIndex(null, sign2(i2), MIXED, null));
      expect(verdict(fresh, 1, T0 + DAY)).toBe("INDEX_NOT_YET_ADOPTABLE");
    });

    it("is not applied by a root without a `delay` line, and the longer of the named and newest roots' delays binds", () => {
      const a = ok(verifyIndex(null, file(i1), ROOTS, null));
      expect(verdict(a, 1, T0, ROOTS)).toBe("ok");
      const root3Keys = [0, 1, 2].map((i) => signer(`idx delay3 ${i}`, undefined, ROOT_APPLICATION));
      const root3 = rootText({ serial: 3, root: root3Keys, release: rel, delay: 48 });
      const R3 = rootsOf([
        { bytes: mixed2, by: by1 },
        { bytes: root3, by: [...root2Keys.slice(0, 2), ...root3Keys.slice(0, 2)] },
      ]);
      const under2 = ok(verifyIndex(null, sign2(i1), R3, null));
      expect([verdict(under2, 1, T0 + 24 * HOUR, R3), verdict(under2, 1, T0 + 48 * HOUR, R3)]).toEqual([
        "INDEX_NOT_YET_ADOPTABLE",
        "ok",
      ]);
    });

    // `issued` is the signer's claim. A thief holding both custodies backdates it; the delay must still
    // run from when this verifier first saw the line.
    it("starts a line new to a stateful verifier at the later of its issue and when the verifier first saw it", () => {
      const a = ok(verifyIndex(null, sign2(i1), MIXED, null));
      const NOW = T0 + 3 * DAY;
      const backdated = text({
        serial: 2,
        prev: sha256Hex(i1),
        issued: NOW - 25 * HOUR,
        releases: [
          ["v1.0.0", 1],
          ["v1.1.0", 2],
        ],
      });
      const b = ok(verifyIndex(a, sign2(backdated), MIXED, NOW));
      expect(b.firstIssued.get(1)).toBe(iso(T0));
      expect(Date.parse(b.firstIssued.get(2) ?? "")).toBe(NOW);
      expect(verdict(b, 2, NOW)).toBe("INDEX_NOT_YET_ADOPTABLE");
      expect(verdict(b, 2, NOW + 24 * HOUR - 1)).toBe("INDEX_NOT_YET_ADOPTABLE");
      expect(verdict(b, 2, NOW + 24 * HOUR)).toBe("ok");
      // Walked as the middle of a gap, where freshness is asked of the last index only, it still waits.
      const i3 = text({
        serial: 3,
        prev: sha256Hex(backdated),
        issued: NOW - HOUR,
        releases: [
          ["v1.0.0", 1],
          ["v1.1.0", 2],
        ],
      });
      const c = ok(verifyIndexChain(a, [sign2(backdated), sign2(i3)], MIXED, NOW));
      expect(verdict(c, 2, NOW)).toBe("INDEX_NOT_YET_ADOPTABLE");
      expect(verdict(c, 2, NOW + 24 * HOUR)).toBe("ok");
    });

    it("refuses an index issued before the stored one (INDEX_ISSUED_REGRESSED) or ahead of the clock (INDEX_ISSUED_FUTURE)", () => {
      const a = ok(verifyIndex(null, sign2(i1), MIXED, null));
      const earlier = text({ serial: 2, prev: sha256Hex(i1), issued: T0 - HOUR, releases: [["v1.0.0", 1]] });
      expect(code(verifyIndex(a, sign2(earlier), MIXED, null))).toBe("INDEX_ISSUED_REGRESSED");
      expect(code(verifyIndex(a, sign2(earlier), MIXED, T0 + DAY))).toBe("INDEX_ISSUED_REGRESSED");
      const ahead = text({ serial: 2, prev: sha256Hex(i1), issued: T0 + 2 * DAY, releases: [["v1.0.0", 1]] });
      expect(code(verifyIndex(a, sign2(ahead), MIXED, T0 + DAY))).toBe("INDEX_ISSUED_FUTURE");
      expect(code(verifyIndex(null, sign2(ahead), MIXED, T0 + DAY))).toBe("INDEX_ISSUED_FUTURE");
      // Within the skew allowance an index is taken as issued now.
      expect(code(verifyIndex(a, sign2(ahead), MIXED, T0 + 2 * DAY - 60_000))).toBe("ok");
    });
  });

  describe("withdraw", () => {
    const sign2 = (b: Buffer) =>
      signedBy(b, [
        [soft[0], 0],
        [soft[1], 0],
      ]);
    const two = [
      ["v1.0.0", 1],
      ["v1.1.0", 2],
    ] as [string, number][];

    it.each(["broken", "cve"])("reads a release that was revoked as %s and later withdrawn as withdrawn", (reason) => {
      const lines = { serial: 1, releases: two, revokes: [["v1.1.0", reason]] as [string, string][] };
      const revoked = ok(verifyIndex(null, sign2(text(lines)), MIXED, null));
      const both = ok(verifyIndex(null, sign2(text({ ...lines, withdraws: [2] })), MIXED, null));
      const [, second] = both.releases;
      if (second === undefined) throw new Error("no second release");
      expect(revocationOf(revoked, second)).toBe(reason);
      expect(revocationOf(both, second)).toBe("withdrawn");
    });

    it("names a pending release seq in a later index, which then reads as withdrawn", () => {
      const a = ok(verifyIndex(null, sign2(text({ serial: 1, releases: two })), MIXED, null));
      const w = text({ serial: 2, prev: sha256Hex(text({ serial: 1, releases: two })), releases: two, withdraws: [2] });
      const b = ok(verifyIndex(a, sign2(w), MIXED, null));
      expect(b.withdraws.map((x) => x.seq)).toEqual([2]);
      const sha2 = (b.releases[1] as { sha256: string }).sha256;
      const t = { release: "v1.1.0", seq: 2, channel: "stable" as const, created: "2027-03-02T00:00:00Z" };
      expect(releaseInIndex(b, { release_sha256: sha2, text: t })).toMatchObject({ ok: true, revoked: "withdrawn" });
      const sha1 = (b.releases[0] as { sha256: string }).sha256;
      expect(
        releaseInIndex(b, {
          release_sha256: sha1,
          text: { release: "v1.0.0", seq: 1, channel: "stable", created: "2027-03-02T00:00:00Z" },
        }),
      ).toMatchObject({ ok: true, revoked: null });
    });

    it("is carried forward unchanged by every later index", () => {
      const w1 = text({ serial: 1, releases: two, withdraws: [2] });
      const a = ok(verifyIndex(null, sign2(w1), MIXED, null));
      const dropped = text({ serial: 2, prev: sha256Hex(w1), releases: two });
      expect(code(verifyIndex(a, sign2(dropped), MIXED, null))).toBe("INDEX_NOT_APPEND_ONLY");
      const kept = text({ serial: 2, prev: sha256Hex(w1), releases: two, withdraws: [2] });
      expect(code(verifyIndex(a, sign2(kept), MIXED, null))).toBe("ok");
    });

    it("refuses a withdraw out of place, of an unlisted seq, twice or out of order", () => {
      const parse = (b: string) => {
        const r = parseIndex(Buffer.from(b));
        return r.ok ? "ok" : r.code;
      };
      const good = text({ serial: 1, releases: two, revokes: [["v1.0.0", "cve"]], withdraws: [1, 2] }).toString();
      expect(parse(good)).toBe("ok");
      for (const bad of [
        good.replace("withdraw 1\nwithdraw 2", "withdraw 2\nwithdraw 1"),
        good.replace("withdraw 1\nwithdraw 2", "withdraw 1\nwithdraw 1"),
        good.replace("withdraw 2", "withdraw 3"),
        good.replace("withdraw 2", "withdraw 02"),
        good.replace("withdraw 2", "withdraw v1.1.0"),
        good.replace("withdraw 2", "withdraw 2 now"),
        good.replace("revoke v1.0.0 cve\nwithdraw 1", "withdraw 1\nrevoke v1.0.0 cve"),
        good.replace("withdraw 2\nminimum 1", "minimum 1\nwithdraw 2"),
      ]) {
        expect(parse(bad)).toBe("INDEX_GRAMMAR");
      }
    });
  });

  // 4.2: a rule pack is signed like a release. Its line rides the index, so the same signatures, the same delay and the
  // same append-only rule cover it, and it can be taken back or revoked the same ways.
  describe("rule pack lines", () => {
    const HOUR = 3_600_000;
    const sign2 = (b: Buffer) =>
      signedBy(b, [
        [soft[0], 0],
        [soft[1], 0],
      ]);
    const one = [["v1.0.0", 1]] as [string, number][];
    const parse = (b: string) => {
      const r = parseIndex(Buffer.from(b));
      return r.ok ? "ok" : r.code;
    };

    it("reads the lines, in ascending serial order, and keeps an index without them as it was", () => {
      const plain = parseIndex(text({ serial: 1, releases: one }));
      expect(plain.ok && plain.index.rulepacks).toEqual([]);
      const r = parseIndex(
        text({
          serial: 1,
          releases: one,
          rulepacks: [
            [3, "a"],
            [4, "b"],
          ],
          packRevokes: [[3, "cve"]],
          packWithdraws: [4],
        }),
      );
      if (!r.ok) throw new Error(r.code);
      expect(r.index.rulepacks.map((p) => [p.serial, p.sha256, p.issued])).toEqual([
        [3, HASH("a"), "2027-03-03T00:00:00Z"],
        [4, HASH("b"), "2027-03-03T00:00:00Z"],
      ]);
      expect(r.index.packRevokes.map((x) => [x.serial, x.reason])).toEqual([[3, "cve"]]);
      expect(r.index.packWithdraws.map((x) => x.serial)).toEqual([4]);
    });

    it("refuses a line out of place, repeated, out of order, malformed or naming an unlisted serial", () => {
      const good = text({
        serial: 1,
        releases: one,
        rulepacks: [
          [3, "a"],
          [4, "b"],
        ],
        packRevokes: [[3, "cve"]],
        packWithdraws: [4],
      }).toString();
      expect(parse(good)).toBe("ok");
      for (const bad of [
        good.replace("rulepack 3 ", "rulepack 5 "),
        good.replace("rulepack 4 ", "rulepack 3 "),
        good.replace(/rulepack 3 (a+) /, "rulepack 3 x "),
        good.replace("rulepack-revoke 3 cve", "rulepack-revoke 3 oops"),
        good.replace("rulepack-revoke 3 cve", "rulepack-revoke 9 cve"),
        good.replace("rulepack-withdraw 4", "rulepack-withdraw 9"),
        good.replace("rulepack-withdraw 4", "rulepack-withdraw 4 now"),
        good.replace("minimum 1\n", "").replace("end", `minimum 1\nrulepack 9 ${HASH("c")} 2027-03-03T00:00:00Z\nend`),
        good.replace("rulepack-revoke 3 cve\nrulepack-withdraw 4", "rulepack-withdraw 4\nrulepack-revoke 3 cve"),
      ]) {
        expect(parse(bad)).toBe("INDEX_GRAMMAR");
      }
    });

    it("is carried forward unchanged by every later index", () => {
      const first = text({ serial: 1, releases: one, rulepacks: [[3, "a"]] });
      const a = ok(verifyIndex(null, sign2(first), MIXED, null));
      const dropped = text({ serial: 2, prev: sha256Hex(first), releases: one });
      expect(code(verifyIndex(a, sign2(dropped), MIXED, null))).toBe("INDEX_NOT_APPEND_ONLY");
      const kept = text({
        serial: 2,
        prev: sha256Hex(first),
        releases: one,
        rulepacks: [
          [3, "a"],
          [4, "b"],
        ],
      });
      expect(code(verifyIndex(a, sign2(kept), MIXED, null))).toBe("ok");
      const changed = text({ serial: 2, prev: sha256Hex(first), releases: one, rulepacks: [[3, "c"]] });
      expect(code(verifyIndex(a, sign2(changed), MIXED, null))).toBe("INDEX_NOT_APPEND_ONLY");
      const withRevoke = text({
        serial: 2,
        prev: sha256Hex(first),
        releases: one,
        rulepacks: [[3, "a"]],
        packRevokes: [[3, "broken"]],
      });
      const r = ok(verifyIndex(a, sign2(withRevoke), MIXED, null));
      expect(
        code(
          verifyIndex(
            r,
            sign2(text({ ...{ serial: 3, prev: sha256Hex(withRevoke), releases: one, rulepacks: [[3, "a"]] } })),
            MIXED,
            null,
          ),
        ),
      ).toBe("INDEX_NOT_APPEND_ONLY");
    });

    it("is counted under the same release-key threshold: a pack line on an index too few keys signed is not verified", () => {
      const first = text({ serial: 1, releases: one, rulepacks: [[3, "a"]] });
      expect(code(verifyIndex(null, signedBy(first, [[soft[0], 0]]), MIXED, null))).toBe("INDEX_UNSIGNED");
      expect(code(verifyIndex(null, sign2(first), MIXED, null))).toBe("ok");
    });

    it("waits out the publication delay from when the verifier first saw the line", () => {
      const first = text({ serial: 1, releases: one });
      const a = ok(verifyIndex(null, sign2(first), MIXED, null));
      const second = text({ serial: 2, prev: sha256Hex(first), releases: one, rulepacks: [[3, "a"]] });
      const b = ok(verifyIndex(a, sign2(second), MIXED, null));
      expect(b.packFirstIssued).toEqual(new Map([[3, iso(T0 + DAY)]]));
      const entry = b.rulepacks[0] as VerifiedIndex["rulepacks"][number];
      const at = (now: number) => {
        const r = packAdoptable(b, entry, MIXED, now);
        return r.ok ? "ok" : r.code;
      };
      expect([at(T0 + DAY), at(T0 + DAY + 24 * HOUR - 1), at(T0 + DAY + 24 * HOUR)]).toEqual([
        "INDEX_NOT_YET_ADOPTABLE",
        "INDEX_NOT_YET_ADOPTABLE",
        "ok",
      ]);
      // A later index keeps the time the line was first seen.
      const third = text({
        serial: 3,
        prev: sha256Hex(second),
        issued: T0 + 10 * DAY,
        releases: one,
        rulepacks: [[3, "a"]],
      });
      const c = ok(verifyIndex(b, sign2(third), MIXED, null));
      expect(c.packFirstIssued.get(3)).toBe(iso(T0 + DAY));
    });

    it("answers a pack by serial and hash together, and says when the index took it back", () => {
      const first = text({
        serial: 1,
        releases: one,
        rulepacks: [
          [3, "a"],
          [4, "b"],
        ],
        packRevokes: [[3, "cve"]],
        packWithdraws: [4],
      });
      const a = ok(verifyIndex(null, sign2(first), MIXED, null));
      expect(rulePackInIndex(a, { serial: 3, sha256: HASH("a") })).toMatchObject({ ok: true, standing: "revoked" });
      expect(rulePackInIndex(a, { serial: 4, sha256: HASH("b") })).toMatchObject({ ok: true, standing: "withdrawn" });
      expect(rulePackInIndex(a, { serial: 3, sha256: HASH("b") })).toEqual({ ok: false, code: "INDEX_PACK_MISMATCH" });
      expect(rulePackInIndex(a, { serial: 9, sha256: HASH("a") })).toEqual({ ok: false, code: "INDEX_PACK_ABSENT" });
      const listed = ok(
        verifyIndex(null, sign2(text({ serial: 1, releases: one, rulepacks: [[3, "a"]] })), MIXED, null),
      );
      expect(packStanding(listed, listed.rulepacks[0] as VerifiedIndex["rulepacks"][number])).toBe("listed");
    });
  });
});

describe("independent publication evidence", () => {
  const bytes = Buffer.from("the exact release record");
  const entry = { sha256: sha256Hex(bytes), date: "2000-01-01T00:00:00Z" };
  const publishedAt = "2026-12-02T16:00:00Z";
  const receipt = { bytes, publishedAt };
  const at = Date.parse(publishedAt) + PUBLICATION_HOLD_MS;

  it("starts the hold at the independently observed date and admits at exact equality", () => {
    expect(publicationAge(entry, receipt, at - 1)).toEqual({ ok: false, code: "RELEASE_TOO_YOUNG", at });
    expect(publicationAge(entry, receipt, at)).toEqual({ ok: true, at });
  });

  it("refuses to reuse an older release's receipt for another digest", () => {
    const older = { bytes: Buffer.from("another release record"), publishedAt: "2026-10-01T00:00:00Z" };
    expect(publicationAge(entry, older, at)).toEqual({ ok: false, code: "RELEASE_HASH" });
  });

  it("refuses missing evidence, malformed dates and a future receipt", () => {
    for (const evidence of [null, { bytes, publishedAt: null }, { bytes, publishedAt: "2026-02-29T16:00:00Z" }])
      expect(publicationAge(entry, evidence, at)).toEqual({ ok: false, code: "RELEASE_PUBLICATION_UNPROVEN" });
    expect(publicationAge(entry, receipt, Date.parse(publishedAt) - 1)).toEqual({
      ok: false,
      code: "RELEASE_PUBLICATION_UNPROVEN",
    });
  });
});
