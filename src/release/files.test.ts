import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTechniqueMap } from "../selfplay/map.js";
import { sampleManifest, sampleRelease } from "./__fixtures__/release.js";
import {
  BASELINE_FILES,
  deliveryOf,
  INSTALL_SKILL_FILE,
  isTemplate,
  PROOF_FILES,
  RELEASE_FILES_V2,
  RULEPACK_FILE,
  releaseFileNames,
  releaseFileNamesFor,
  TRUST_PATH_FILES,
  WITNESS_FILES,
} from "./files.js";
import { manifestText } from "./manifest.js";
import { parseReleaseText, releaseText } from "./text.js";

// The release files intelligence ships (observability fit 1.4): each with its RELEASE_FILES_V2 line, signed like every
// other file, carrying the generator version that made it.
describe("the install skill in the release", () => {
  it("is a plain signed file of every release, off the trust paths, delivered to nothing but the release", () => {
    expect(INSTALL_SKILL_FILE).toBe("warden-install.md");
    expect(RELEASE_FILES_V2 as readonly string[]).toContain(INSTALL_SKILL_FILE);
    expect(releaseFileNames("1.0.0", false)).toContain(INSTALL_SKILL_FILE);
    expect(releaseFileNames("1.0.0")).toContain(INSTALL_SKILL_FILE);
    expect(TRUST_PATH_FILES as readonly string[]).not.toContain(INSTALL_SKILL_FILE);
    expect(isTemplate(INSTALL_SKILL_FILE)).toBe(false);
    expect(deliveryOf(INSTALL_SKILL_FILE)).toEqual(["local"]);
  });
});

describe("release files shipped with the contain benchmark", () => {
  it("ships contain-bench.json, a plain signed file off the trust paths", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain("contain-bench.json");
    expect(releaseFileNames("1.0.0")).toContain("contain-bench.json");
    expect(isTemplate("contain-bench.json")).toBe(false);
    expect(TRUST_PATH_FILES as readonly string[]).not.toContain("contain-bench.json");
  });
});

describe("release files shipped by intelligence", () => {
  it("ships selfplay-score.json, a plain signed file off the trust paths, with its generator version", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain("selfplay-score.json");
    expect(releaseFileNames("1.0.0")).toContain("selfplay-score.json");
    expect(isTemplate("selfplay-score.json")).toBe(false);
    expect(TRUST_PATH_FILES as readonly string[]).not.toContain("selfplay-score.json");
    const score = JSON.parse(readFileSync(new URL("../../tools/selfplay-score.json", import.meta.url), "utf8")) as {
      generator?: unknown;
      label?: unknown;
      ratchet?: unknown;
    };
    expect(score.generator).toMatch(/^wardensec-selfplay \d+$/);
    expect(score.label).toMatch(/^Synthetic and offline/);
    expect(Array.isArray(score.ratchet)).toBe(true);
  });

  it("ships techniques.json, the release technique map, made by the same generator as the score", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain("techniques.json");
    expect(releaseFileNames("1.0.0")).toContain("techniques.json");
    expect(isTemplate("techniques.json")).toBe(false);
    expect(TRUST_PATH_FILES as readonly string[]).not.toContain("techniques.json");
    const map = parseTechniqueMap(readFileSync(new URL("../../techniques.json", import.meta.url), "utf8"));
    const score = JSON.parse(readFileSync(new URL("../../tools/selfplay-score.json", import.meta.url), "utf8")) as {
      generator: string;
    };
    expect(map?.generator).toBe(score.generator);
  });
});

// (wiring audit 2, E1): the Witness's five files come after launch. The launch release carries none of them, a release after launch all
// five; release.txt with some and not the others is refused, as is one short of any other file.
describe("the v1.0 release file set", () => {
  const W = new Set<string>(WITNESS_FILES);
  const sample = sampleRelease().text.toString("latin1");
  const witnessLine = (n: string) => new RegExp(`^file ${n.replace(/[.]/g, "\\.")} [^\\n]*\\n`, "m");
  const canonLine = (n: string) => new RegExp(`^canon ${n.replace(/[.]/g, "\\.")} [^\\n]*\\n`, "m");
  const without = (names: readonly string[]) =>
    names.reduce((t, n) => t.replace(witnessLine(n), "").replace(canonLine(n), ""), sample);
  const code = (t: string) => {
    const r = parseReleaseText(Buffer.from(t, "latin1"));
    return r.ok ? "ok" : r.code;
  };

  it("the Witness files are five release files, all on the trust paths", () => {
    expect(WITNESS_FILES).toHaveLength(5);
    for (const f of WITNESS_FILES) {
      expect(RELEASE_FILES_V2 as readonly string[]).toContain(f);
      expect(TRUST_PATH_FILES as readonly string[]).toContain(f);
    }
  });

  it("the v1.0 set is every file but the Witness's; a name list picks its set by whether it names any", () => {
    const all = releaseFileNames("1.0.0");
    const v10 = releaseFileNames("1.0.0", false);
    // This line's subject changed: the launch set is also the one without the advisory baseline, which a release carries
    // whole or not at all.
    expect(v10).toEqual(all.filter((n) => !W.has(n) && !(BASELINE_FILES as readonly string[]).includes(n)));
    expect(releaseFileNamesFor("1.0.0", v10)).toEqual(v10);
    expect(releaseFileNamesFor("1.0.0", all)).toEqual(all);
    expect(releaseFileNamesFor("1.0.0", [...v10, "witness-duties.json"])).toEqual(
      releaseFileNames("1.0.0", true, false),
    );
  });

  it("release.txt is read with all five Witness files or with none", () => {
    expect(code(sample)).toBe("ok");
    expect(code(without(WITNESS_FILES))).toBe("ok");
  });

  it("release.txt with some Witness files and not the others is refused", () => {
    for (const n of WITNESS_FILES) expect(code(without([n])), n).toBe("RELEASE_FILES_MISMATCH");
    expect(code(without(WITNESS_FILES.slice(0, 3)))).toBe("RELEASE_FILES_MISMATCH");
  });

  it("a v1.0 release.txt short of any other file is refused", () => {
    for (const n of releaseFileNames("1.4.2", false).filter((f) => !isTemplate(f) && f !== "image-index.json")) {
      if (n === "warden-1.4.2.tgz") continue;
      expect(code(without([...WITNESS_FILES, n])), n).toBe("RELEASE_FILES_MISMATCH");
    }
  });
});

// (wiring audit 2, A3): the WDC1 field table ships, so a release's rules and a keeper's rules name one table.
describe("rule-fields.json ships in the release tree", () => {
  it("is a release file, off the trust paths", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain("rule-fields.json");
    expect(TRUST_PATH_FILES as readonly string[]).not.toContain("rule-fields.json");
  });
});

// (wiring audit 2): the advisory baseline's flat names are a release's all or none, as the Witness's files are.
describe("the advisory baseline in release.txt", () => {
  const sample = sampleRelease().text.toString("latin1");
  const lineOf = (n: string) => new RegExp(`^file ${n.replace(/[.]/g, "\\.")} [^\\n]*\\n`, "m");
  const without = (names: readonly string[]) => names.reduce((t, n) => t.replace(lineOf(n), ""), sample);
  const code = (t: string) => {
    const r = parseReleaseText(Buffer.from(t, "latin1"));
    return r.ok ? "ok" : r.code;
  };

  it("is read with all of its files or none of them", () => {
    expect(code(sample)).toBe("ok");
    expect(code(without(BASELINE_FILES))).toBe("ok");
  });

  it("is refused with some of its files and not the others", () => {
    expect(code(without([BASELINE_FILES[0] as string]))).toBe("RELEASE_FILES_MISMATCH");
    expect(code(without(BASELINE_FILES.slice(2)))).toBe("RELEASE_FILES_MISMATCH");
  });
});

// the vendor rule pack rides a release as one optional flat file, `rulepack.json`, listed or not like the baseline; its
// signature stays the verified index's rulepack line (src/run/vendor-pack.ts), never release.txt alone.
describe("the vendor rule pack in release.txt", () => {
  const withPack = () => {
    const m = sampleManifest();
    m.files[RULEPACK_FILE] = { sha256: "a".repeat(64), bytes: 321, delivery: ["bucket"] };
    return Buffer.from(releaseText(manifestText(m)), "latin1");
  };
  const code = (t: Uint8Array | string) => {
    const r = parseReleaseText(typeof t === "string" ? Buffer.from(t, "latin1") : t);
    return r.ok ? "ok" : r.code;
  };

  it("is one flat release file, off the trust paths, that no release carries unless asked", () => {
    expect(RELEASE_FILES_V2 as readonly string[]).toContain(RULEPACK_FILE);
    expect(RULEPACK_FILE).not.toContain("/");
    expect(TRUST_PATH_FILES as readonly string[]).not.toContain(RULEPACK_FILE);
    expect(releaseFileNames("1.0.0")).not.toContain(RULEPACK_FILE);
    expect(releaseFileNames("1.0.0", false, false, true)).toContain(RULEPACK_FILE);
  });

  it("a name list picks the set with the pack exactly when it names it", () => {
    const v10 = releaseFileNames("1.0.0", false, false);
    expect(releaseFileNamesFor("1.0.0", v10)).toEqual(v10);
    const packed = [...v10, RULEPACK_FILE];
    expect(releaseFileNamesFor("1.0.0", packed)).toEqual(releaseFileNames("1.0.0", false, false, true));
  });

  it("release.txt reads with the pack's file line and without it, and the exact list holds either way", () => {
    const text = withPack();
    expect(code(text)).toBe("ok");
    const r = parseReleaseText(text);
    expect(r.ok && r.text.files.some((f) => f.name === RULEPACK_FILE && f.sha256 === "a".repeat(64))).toBe(true);
    expect(code(sampleRelease().text)).toBe("ok");
    // A file the exact list does not know is still refused: the pack's name is the only one added.
    const stray = text.toString("latin1").replace(`file ${RULEPACK_FILE} `, "file rulepack-2.json ");
    expect(code(stray)).not.toBe("ok");
  });
});

// Proof is out of the product: the seven names its code gives its release objects are in no release
// file set, whatever flags are passed, and a release.txt that lists one reads as a different set.
describe("the Proof's files are not release files", () => {
  const seven = Object.values(PROOF_FILES);
  const sample = sampleRelease().text.toString("latin1");
  const read = (t: string) => {
    const r = parseReleaseText(Buffer.from(t, "latin1"));
    return r.ok ? "ok" : r.code;
  };
  /** The sample with a file line for `name` inserted in byte order. */
  const withLine = (name: string): string => {
    const lines = sample.split("\n");
    const files = lines.filter((l) => l.startsWith("file "));
    const after = files.find((l) => (l.split(" ")[1] as string) > name) as string;
    const like = (files[0] as string).split(" ");
    like[1] = name;
    return lines.flatMap((l) => (l === after ? [like.join(" "), l] : [l])).join("\n");
  };

  it("are in no file set, with or without the Witness, the baseline and the rule pack", () => {
    expect(seven).toHaveLength(7);
    for (const f of seven) {
      expect(RELEASE_FILES_V2 as readonly string[]).not.toContain(f);
      for (const witness of [true, false])
        for (const baseline of [true, false])
          for (const pack of [true, false])
            expect(releaseFileNames("1.0.0", witness, baseline, pack), f).not.toContain(f);
      expect(releaseFileNamesFor("1.0.0", [f])).toEqual(releaseFileNames("1.0.0", false, false, false));
    }
  });

  it("a release.txt that lists any of them is refused; the sample reads", () => {
    expect(read(sample)).toBe("ok");
    for (const f of seven) expect(read(withLine(f)), f).toBe("RELEASE_FILES_MISMATCH");
  });
});
