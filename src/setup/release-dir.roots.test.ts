import { describe, expect, it } from "vitest";
import {
  CHAIN_ROOT1,
  CHAIN_ROOT2,
  CHAIN_ROOT3,
  chainRoot,
  G1,
  G2,
  G3,
  generation,
  root2Sigs,
  root3Sigs,
  rootSigs,
  samePair,
} from "../release/__fixtures__/chain.js";
import { sampleRelease } from "../release/__fixtures__/release.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { releaseDirPortOf } from "./a02.js";
import { loadReleaseDir } from "./release-dir.js";

// The release directory the launcher mounts carries the root chain after root 1 as `root/<n>.txt` with
// `root/<n>.txt.<kid>.sig`, the layout the website serves under releases/root/. loadReleaseDir verifies that chain from
// the root built into the image (root 1, never replaced) before it trusts any key a newer root adds.

type Files = Record<string, Uint8Array>;
const dirOf = (files: Files) => ({
  read: (p: string) => files[p.replace(/^\/release\//, "")] ?? null,
  list: (d: string) => {
    const prefix = d.replace(/^\/release\/?/, "");
    return Object.keys(files)
      .filter((n) =>
        prefix === "" ? !n.includes("/") : n.startsWith(`${prefix}/`) && !n.slice(prefix.length + 1).includes("/"),
      )
      .map((n) => (prefix === "" ? n : n.slice(prefix.length + 1)));
  },
});
const trust = { builtInRoot: CHAIN_ROOT1 };

const put = (files: Files, n: number, bytes: Uint8Array, sigs: { kid: string; bytes: Uint8Array }[]) => {
  files[`root/${n}.txt`] = bytes;
  for (const s of sigs) files[`root/${n}.txt.${s.kid}.sig`] = s.bytes;
};

/** A release under root N as the launcher stores it: release.txt, two release signatures of root N's keys. */
function releaseFiles(root: 1 | 2 | 3): Files {
  const rel = sampleRelease({ root });
  const g = root === 1 ? G1 : root === 2 ? G2 : G3;
  const files: Files = { "release.txt": rel.text, "wardensec-gate.zip": new TextEncoder().encode("zip") };
  for (const k of [g.release[0], g.release[1]]) {
    files[`release.txt.${k?.kid}.sig`] = Buffer.from(k?.sign(rel.text, RELEASE_NAMESPACE, { counter: 7 }) ?? "");
  }
  return files;
}

/** A directory whose release is signed under root 2 and which carries root 2 and its signatures. */
function underRoot2(): Files {
  const files = releaseFiles(2);
  put(files, 2, CHAIN_ROOT2, root2Sigs());
  return files;
}

const why = (files: Files, t: Parameters<typeof loadReleaseDir>[2] = trust) => {
  const out = loadReleaseDir(dirOf(files), "/release", t);
  return out.ok ? "ok" : out.why;
};

describe("a release directory that carries the root chain", () => {
  it("verifies roots 2 and up from the built-in root and then the release under them", () => {
    const out = loadReleaseDir(dirOf(underRoot2()), "/release", trust);
    expect(out.ok ? "ok" : out.why).toBe("ok");
    if (!out.ok) return;
    expect(out.release.verified.text.root).toBe(2);
    // A03 stocks the exact bytes the chain was verified from, each root signature under its key id.
    expect(out.bytes.roots).toEqual([{ serial: 2, bytes: CHAIN_ROOT2 }]);
    expect(
      out.bytes.sigs
        .filter((s) => s.file === "root")
        .map((s) => s.kid)
        .sort(),
    ).toEqual(
      root2Sigs()
        .map((s) => s.kid)
        .sort(),
    );
  });

  it("walks a chain of several roots in serial order", () => {
    const files = underRoot2();
    put(files, 3, CHAIN_ROOT3, root3Sigs());
    const out = loadReleaseDir(dirOf(files), "/release", trust);
    expect(out.ok ? out.bytes.roots.map((r) => r.serial) : out).toEqual([2, 3]);
  });

  it("refuses a release signed under root 2 when the directory carries no root 2", () => {
    const files = releaseFiles(2);
    expect(why(files)).toContain("does not verify");
    // Nothing of root 2 is read from anywhere else: its release keys count for nothing without the chain.
    expect(why({ ...files, "root/2.txt.sig": new Uint8Array() })).toContain("does not verify");
  });

  it("keeps an older release that names root 1 working exactly as before, with or without roots", () => {
    const plain = loadReleaseDir(dirOf(releaseFiles(1)), "/release", trust);
    expect(plain.ok ? plain.bytes.roots : plain).toEqual([]);
    expect(plain.ok && plain.bytes.sigs.every((s) => s.file !== "root")).toBe(true);
    // The same release in a directory that also carries a verified root 2 still verifies under root 1's keys.
    const files = releaseFiles(1);
    put(files, 2, CHAIN_ROOT2, root2Sigs());
    const withRoots = loadReleaseDir(dirOf(files), "/release", trust);
    expect(withRoots.ok ? withRoots.bytes.roots.map((r) => r.serial) : withRoots).toEqual([2]);
  });

  it("refuses a root that fewer than two of the previous root's root keys signed (ROOT_UNSIGNED_BY_PREVIOUS)", () => {
    const files = releaseFiles(2);
    put(files, 2, CHAIN_ROOT2, root2Sigs({ prev: [G1.root[0] as never] }));
    expect(why(files)).toContain("ROOT_UNSIGNED_BY_PREVIOUS");
    const none = releaseFiles(2);
    put(none, 2, CHAIN_ROOT2, root2Sigs({ prev: [] }));
    expect(why(none)).toContain("ROOT_UNSIGNED_BY_PREVIOUS");
  });

  it("refuses a root signed by two keys of one custody of the previous root (ROOT_CUSTODY_DUPLICATE)", () => {
    const files = releaseFiles(2);
    put(files, 2, CHAIN_ROOT2, root2Sigs({ prev: samePair(G1) }));
    expect(why(files)).toContain("ROOT_CUSTODY_DUPLICATE");
  });

  it("refuses a root its own keys did not sign (ROOT_UNSIGNED_BY_ITSELF)", () => {
    const files = releaseFiles(2);
    put(files, 2, CHAIN_ROOT2, root2Sigs({ own: [] }));
    expect(why(files)).toContain("ROOT_UNSIGNED_BY_ITSELF");
  });

  it("refuses a signature by a release key, and a signature over other bytes", () => {
    const files = releaseFiles(2);
    put(
      files,
      2,
      CHAIN_ROOT2,
      rootSigs(CHAIN_ROOT2, [G1.release[0], G1.release[1], G2.release[0], G2.release[1]] as never),
    );
    expect(why(files)).toContain("ROOT_UNSIGNED_BY_PREVIOUS");
    const other = releaseFiles(2);
    const stray = chainRoot(2, G2, { issued: "2027-02-02T00:00:00Z" });
    put(
      other,
      2,
      CHAIN_ROOT2,
      rootSigs(stray, [...samePair(G1).slice(0, 1), G1.root[2], ...G2.root.slice(0, 2)] as never),
    );
    expect(why(other)).toContain("ROOT_UNSIGNED_BY_PREVIOUS");
  });

  it("refuses a chain that skips a serial (ROOT_SERIAL_SKIPPED), whether the gap is first or in the middle", () => {
    const first = releaseFiles(3);
    put(first, 3, CHAIN_ROOT3, root3Sigs());
    expect(why(first)).toContain("ROOT_SERIAL_SKIPPED");
    const middle = underRoot2();
    const root4 = chainRoot(4, generation("four"));
    put(
      middle,
      4,
      root4,
      rootSigs(root4, [
        ...G3.root.slice(0, 1),
        G3.root[2] as never,
        ...generation("four").root.slice(0, 1),
        generation("four").root[2] as never,
      ]),
    );
    expect(why(middle)).toContain("ROOT_SERIAL_SKIPPED");
  });

  it("never lets a directory replace the built-in root 1: a different root/1.txt is refused, the same one is ignored", () => {
    const forged = chainRoot(1, generation("forged"));
    const files = underRoot2();
    files["root/1.txt"] = forged;
    expect(why(files)).toContain("root 1");
    expect(why(files)).toContain("built into this image");
    // A directory that carries root 1 itself (the website serves it) is the same root: read, compared, not used.
    const same = underRoot2();
    same["root/1.txt"] = CHAIN_ROOT1;
    const out = loadReleaseDir(dirOf(same), "/release", trust);
    expect(out.ok ? out.bytes.roots.map((r) => r.serial) : out).toEqual([2]);
    // A release signed by a forged root 1's keys, with that root 1 in the directory, is not accepted either.
    const f = generation("forged");
    const rel = sampleRelease({ root: 1 });
    const takeover: Files = {
      "release.txt": rel.text,
      "root/1.txt": forged,
      ...Object.fromEntries(
        [f.release[0], f.release[1]].map((k) => [
          `release.txt.${k?.kid}.sig`,
          Buffer.from(k?.sign(rel.text, RELEASE_NAMESPACE) ?? ""),
        ]),
      ),
    };
    expect(loadReleaseDir(dirOf(takeover), "/release", trust).ok).toBe(false);
  });

  it("uses no key of an unverified root: a bad chain refuses the whole directory, index and release included", () => {
    // The release is signed by root 1's own keys and would verify alone; a root 2 beside it that does not verify
    // refuses the directory, so nothing in it rests on a root nobody proved.
    const files = releaseFiles(1);
    put(files, 2, CHAIN_ROOT2, root2Sigs({ prev: samePair(G1) }));
    expect(why(files)).toContain("ROOT_CUSTODY_DUPLICATE");
    // A release under root 2 whose root 2 is unsigned by root 1 is refused the same, though its release keys sign it.
    const forgedRoot2 = releaseFiles(2);
    put(forgedRoot2, 2, CHAIN_ROOT2, root2Sigs({ prev: [] }));
    expect(why(forgedRoot2)).toContain("ROOT_UNSIGNED_BY_PREVIOUS");
  });

  it("ignores names that are not root files and reads no more than a bounded number of signatures per root", () => {
    const files = underRoot2();
    files["root/notes.txt"] = new Uint8Array([1]);
    files["root/2.txt.nonsense.sig"] = new Uint8Array([1]);
    files["root/02.txt"] = CHAIN_ROOT3;
    files["root/9999999.txt"] = CHAIN_ROOT3;
    const out = loadReleaseDir(dirOf(files), "/release", trust);
    expect(out.ok ? out.bytes.roots.map((r) => r.serial) : out).toEqual([2]);
    expect(out.ok ? out.bytes.sigs.filter((s) => s.file === "root").length : 0).toBe(4);
  });

  it("says why a directory was refused to whoever asked, so the run can name the root chain", () => {
    const files = releaseFiles(2);
    put(files, 2, CHAIN_ROOT2, root2Sigs({ prev: samePair(G1) }));
    const said: string[] = [];
    const port = releaseDirPortOf({ dir: dirOf(files), builtInRoot: CHAIN_ROOT1, refused: (w) => said.push(w) });
    expect(port).toBeNull();
    expect(said).toHaveLength(1);
    expect(said[0]).toContain("root chain");
    expect(said[0]).toContain("ROOT_CUSTODY_DUPLICATE");
    const ok = releaseDirPortOf({ dir: dirOf(underRoot2()), builtInRoot: CHAIN_ROOT1, refused: (w) => said.push(w) });
    expect(ok).not.toBeNull();
    expect(said).toHaveLength(1);
  });
});
