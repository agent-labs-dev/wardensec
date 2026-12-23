import { createHash, randomBytes, randomInt } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { sampleManifest, sampleRelease } from "./__fixtures__/release.js";
import { CHART_TGZ, fileMatches, RELEASE_FILES_V2, releaseFileNames, TRUST_PATH_FILES } from "./files.js";
import { formsAgree, manifestText, ReleaseManifestV2 } from "./manifest.js";
import { parseReleaseText, readStockedFacts, releaseText } from "./text.js";

const { text: GOOD } = sampleRelease();
const good = GOOD.toString("latin1");
const code = (s: string | Buffer) => {
  const r = parseReleaseText(typeof s === "string" ? Buffer.from(s, "latin1") : s);
  return r.ok ? "ok" : r.code;
};
const lineOf = (prefix: string) => good.split("\n").find((l) => l.startsWith(prefix)) as string;

describe("the release text", () => {
  it.each(["v0.1.0-alpha.1", "v0.1.0-alpha.2", "v0.1.0-alpha.3", "v0.1.0-alpha.4"])(
    "parses the published record for %s",
    (release) => {
      const bytes = readFileSync(new URL(`./__fixtures__/release-records/${release}.txt`, import.meta.url));
      expect(parseReleaseText(bytes)).toMatchObject({ ok: true, text: { release } });
    },
  );

  it("parses the sample and writes it back byte for byte", () => {
    const r = parseReleaseText(GOOD);
    expect(r.ok).toBe(true);
    if (r.ok) expect(releaseText(r.text)).toBe(good);
  });

  it("round-trips random valid releases", () => {
    for (let n = 0; n < 40; n++) {
      const seq = randomInt(4, 1_000_000);
      const chart = `${randomInt(0, 50)}.${randomInt(0, 50)}.${randomInt(0, 50)}`;
      const { manifest, text } = sampleRelease({
        seq,
        chart,
        salt: randomBytes(8).toString("hex"),
        root: randomInt(1, 9),
      });
      const r = parseReleaseText(text);
      expect(r.ok && r.text).toEqual(manifestText(manifest));
      if (r.ok) expect(releaseText(r.text)).toBe(text.toString("latin1"));
    }
  });

  it("refuses each grammar break", () => {
    const fileLine = lineOf("file acts.json");
    const cases: [string, string][] = [
      [good.replace("\nend\n", "\n"), "RELEASE_TEXT_GRAMMAR"],
      [`${good.split("\n").slice(0, 30).join("\n")}\n`, "RELEASE_TEXT_GRAMMAR"],
      [good.slice(0, good.length - 200), "RECORD_FORMAT"],
      [good.replace("\nend\n", "\nend"), "RECORD_FORMAT"],
      [good.replace(/\n/g, "\r\n"), "RECORD_FORMAT"],
      [good.replace("release v1.4.2", "release v1.4.2é"), "RECORD_FORMAT"],
      [good.replace("seq 15\nchannel stable", "channel stable\nseq 15"), "RELEASE_TEXT_GRAMMAR"],
      [good.replace("min-launcher 2", "Min-launcher 2"), "RELEASE_TEXT_GRAMMAR"],
      [good.replace("channel stable", "channel nightly"), "RELEASE_TEXT_GRAMMAR"],
      [good.replace(fileLine, `${fileLine}\n${fileLine}`), "RELEASE_TEXT_GRAMMAR"],
      [good.replace("schema config 4 3", "schema config 3 4"), "RELEASE_TEXT_RULE"],
      [
        good.replace("schema authority 2 1\nschema config 4 3", "schema config 4 3\nschema authority 2 1"),
        "RELEASE_TEXT_GRAMMAR",
      ],
      [good.replace("rollback-floor 13", "rollback-floor 16"), "RELEASE_TEXT_RULE"],
      [good.replace("from 12", "from 15"), "RELEASE_TEXT_RULE"],
      [good.replace(/(file acts\.json sha256:[0-9a-f]{64}) \d+/, "$1 1073741824"), "RELEASE_TEXT_RULE"],
      [good.replace(/(file acts\.json sha256:[0-9a-f]{64}) \d+/, "$1 0"), "RELEASE_TEXT_GRAMMAR"],
      [
        good.replace(
          /file acts\.json sha256:([0-9a-f]{64})/,
          (_, x: string) => `file acts.json sha256:${x.toUpperCase()}`,
        ),
        "RELEASE_TEXT_GRAMMAR",
      ],
      [good.replace(/canon wardensec-address\.yaml[^\n]*\n/, ""), "RELEASE_CANON_MISMATCH"],
      [
        good.replace(
          /(canon wardensec-address\.yaml[^\n]*\n)/,
          "$1canon wardensec-address2.yaml sha256:".concat("0".repeat(64), "\n"),
        ),
        "RELEASE_CANON_MISMATCH",
      ],
      [
        good.replace(
          /(canon wardensec-address\.yaml[^\n]*\n)/,
          "canon acts.json sha256:".concat("0".repeat(64), "\n$1"),
        ),
        "RELEASE_CANON_MISMATCH",
      ],
      [good.replace(fileLine, ""), "RECORD_FORMAT"],
      [good.replace(`${fileLine}\n`, ""), "RELEASE_FILES_MISMATCH"],
      [
        good.replace(`${fileLine}\n`, `${fileLine}\n${fileLine.replace("acts.json", "acts2.json")}\n`),
        "RELEASE_FILES_MISMATCH",
      ],
      [good.replace("file warden-1.4.2.tgz", "file warden-1.4.3.tgz"), "RELEASE_FILES_MISMATCH"],
      [
        good.replace(
          /chart wardensec 1\.4\.2 (\S+) sha256:[0-9a-f]{64}/,
          `chart wardensec 1.4.2 $1 sha256:${"1".repeat(64)}`,
        ),
        "RELEASE_TEXT_RULE",
      ],
      [good.replace(/image index sha256:[0-9a-f]{64}/, `image index sha256:${"1".repeat(64)}`), "RELEASE_TEXT_RULE"],
    ];
    for (const [text, want] of cases) expect([want, code(text)]).toEqual([want, want]);
  });
});

describe("the declared fold rules in the signed text", () => {
  const declared = sampleRelease({ foldRules: ["cap_unattested", "last_credential"] });
  const stated = declared.text.toString("latin1");

  it("states them on one line after min-launcher and reads them back", () => {
    expect(stated).toContain("min-launcher 2\nfold-rules cap_unattested last_credential\nimage index ");
    const r = parseReleaseText(declared.text);
    expect(r.ok && r.text.fold_rules).toEqual(["cap_unattested", "last_credential"]);
    if (r.ok) expect(releaseText(r.text)).toBe(stated);
    expect(declared.manifest.fold_rules).toEqual(["cap_unattested", "last_credential"]);
    expect(formsAgree(declared.manifest, declared.text)).toBe(true);
  });

  it("refuses an unsorted, repeated, malformed or misplaced declaration", () => {
    for (const s of [
      stated.replace("cap_unattested last_credential", "last_credential cap_unattested"),
      stated.replace("cap_unattested last_credential", "cap_unattested cap_unattested"),
      stated.replace("cap_unattested", "Cap_Unattested"),
      stated
        .replace("fold-rules cap_unattested last_credential\n", "")
        .replace("\nend\n", "\nfold-rules cap_unattested\nend\n"),
    ]) {
      expect(code(s)).toBe("RELEASE_TEXT_GRAMMAR");
    }
  });

  it("reads every published record as declaring nothing", () => {
    for (const release of ["v0.1.0-alpha.1", "v0.1.0-alpha.2", "v0.1.0-alpha.3", "v0.1.0-alpha.4"]) {
      const bytes = readFileSync(new URL(`./__fixtures__/release-records/${release}.txt`, import.meta.url));
      const r = parseReleaseText(bytes);
      expect(r.ok && r.text.fold_rules).toBeUndefined();
      if (r.ok) expect(releaseText(r.text)).toBe(bytes.toString("latin1"));
    }
    const plain = parseReleaseText(GOOD);
    expect(plain.ok && plain.text.fold_rules).toBeUndefined();
  });
});

describe("a release names no feed bucket", () => {
  // The install fetches its advisory feed from wardensec.ai/feed alone; no release line names another source.
  it("refuses a feed-bucket line wherever it stands, and writes none", () => {
    const FEED = "wardensec-feed-123456789012";
    const lines = good.split("\n");
    const chart = lines.findIndex((l) => l.startsWith("chart "));
    for (const at of [chart + 1, 1, lines.length - 2]) {
      const withLine = [...lines.slice(0, at), `feed-bucket ${FEED}`, ...lines.slice(at)].join("\n");
      expect(code(withLine), `at line ${at}`).toBe("RELEASE_TEXT_GRAMMAR");
    }
    expect(good).not.toMatch(/feed-bucket/);
  });

  it("has no feed_bucket field on the parsed text, the manifest or release.json", () => {
    const r = parseReleaseText(GOOD);
    expect(r.ok && "feed_bucket" in r.text).toBe(false);
    expect("feed_bucket" in manifestText(sampleManifest())).toBe(false);
    const m = ReleaseManifestV2.safeParse({ ...sampleManifest(), feed_bucket: "wardensec-feed-123456789012" });
    expect(m.success).toBe(false);
  });
});

describe("the file list", () => {
  it("is closed, sorted by name once the chart version is known, and holds every trust-path file", () => {
    expect(new Set(RELEASE_FILES_V2).size).toBe(RELEASE_FILES_V2.length);
    expect(RELEASE_FILES_V2).toContain(CHART_TGZ);
    expect(RELEASE_FILES_V2).not.toContain("wardensec-embers.yaml");
    // release.json hashes every file, so it cannot be one of them (bound to release.txt by formsAgree instead).
    expect(RELEASE_FILES_V2 as readonly string[]).not.toContain("release.json");
    const names = releaseFileNames("1.4.2");
    expect(names).toEqual([...names].sort());
    expect(names).toContain("warden-1.4.2.tgz");
    for (const f of TRUST_PATH_FILES) expect(RELEASE_FILES_V2).toContain(f);
  });

  it("matches a file by name, size and hash", () => {
    const bytes = Buffer.from("hello\n");
    const line = { name: "acts.json", sha256: createHash("sha256").update(bytes).digest("hex"), bytes: 6 };
    expect(fileMatches("acts.json", bytes, line)).toBe(true);
    expect(fileMatches("params.json", bytes, line)).toBe(false);
    expect(fileMatches("acts.json", Buffer.from("hellO\n"), line)).toBe(false);
    expect(fileMatches("acts.json", bytes, { ...line, bytes: 7 })).toBe(false);
  });
});

describe("a release signed with an earlier file set", () => {
  it.each(["alpha.1-and-2", "selftest-with-skill", "selftest-before-skill"] as const)(
    "reads the pinned %s set and verifies its release.json against it",
    (earlierFiles) => {
      const { manifest, text } = sampleRelease({ earlierFiles });
      expect(code(text)).toBe("ok");
      expect(ReleaseManifestV2.safeParse(manifest).success).toBe(true);
      expect(formsAgree(manifest, text)).toBe(true);
      if (earlierFiles === "alpha.1-and-2") expect(Object.keys(manifest.files)).toHaveLength(48);
    },
  );

  it.each(["wardensec-ecs.yaml", "standing-templates.json", "swarm-bench.json"])(
    "rejects a partial alpha.3 manifest missing %s",
    (file) => {
      const m = sampleManifest();
      delete m.files[file];
      expect(() => manifestText(m)).toThrow("RELEASE_FILES_MISMATCH");
      expect(ReleaseManifestV2.safeParse(m).success).toBe(false);
    },
  );

  it("refuses a set no release was signed with", () => {
    const g2 = sampleRelease({ earlierFiles: "selftest-with-skill" }).text.toString("latin1");
    expect(code(good.replace(/\nfile warden-install\.md [^\n]*/, ""))).toBe("RELEASE_FILES_MISMATCH");
    expect(code(g2.replace(/\nfile acts\.json [^\n]*/, ""))).toBe("RELEASE_FILES_MISMATCH");
    expect(code(g2.replace(/\n(file|canon) wardensec-selftest\.yaml/g, "\n$1 wardensec-selfcheck.yaml"))).toBe(
      "RELEASE_FILES_MISMATCH",
    );
  });
});

describe("the stocked facts of a release.txt", () => {
  const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
  const read = (s: string) => {
    const b = Buffer.from(s, "latin1");
    return readStockedFacts(b, sha(b));
  };
  const later = good.replace(/(\nfile [^\n]*)(\ncanon )/, `$1\nfile zz-later.json sha256:${"1".repeat(64)} 10$2`);
  const earlier = good.replace(/\nfile warden-install\.md [^\n]*/, "");

  it("reads the name, seq and every file hash of an earlier or a later file set", () => {
    expect(code(later)).toBe("RELEASE_FILES_MISMATCH");
    expect(code(earlier)).toBe("RELEASE_FILES_MISMATCH");
    for (const s of [good, later, earlier]) {
      const r = read(s);
      expect(r.ok && [r.facts.release, r.facts.seq]).toEqual(["v1.4.2", 15]);
      expect(r.ok && r.facts.files.get("wardensec-gate.zip")).toBe(
        lineOf("file wardensec-gate.zip").split(" ")[2]?.slice(7),
      );
    }
    const r = read(later);
    expect(r.ok && r.facts.files.get("zz-later.json")).toBe("1".repeat(64));
  });

  it("refuses bytes that do not hash to their name, and a text outside its grammar, saying why", () => {
    expect(readStockedFacts(GOOD, "0".repeat(64))).toEqual({ ok: false, why: "does not hash to its name" });
    for (const [s, why] of [
      [good.replace("wardensec-release 2", "wardensec-release 3"), "is not a wardensec-release 2 text"],
      [good.replace(/\nend\n$/, "\n"), "is not a wardensec-release 2 text"],
      [good.replace("release v1.4.2", "release 1.4.2"), "names no release and seq"],
      [good.replace(/\nseq \d+/, "\nseq x"), "names no release and seq"],
      [later.replace("zz-later.json sha256:", "zz-later.json md5:"), "has a file line outside its grammar"],
      [later.replace("zz-later.json", "acts.json"), "has a file line outside its grammar"],
    ] as const) {
      expect(read(s), why).toEqual({ ok: false, why });
    }
  });
});
