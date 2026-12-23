import { describe, expect, it } from "vitest";
import { advisory, affect, lang, rec, res } from "./__fixtures__/feed.js";
import { indexFeed, matchAll } from "./index.js";

// a malicious-package match is confirmed only by artefact evidence; a name and version alone is name_only.

const ID = "purl:pkg:npm/wd-build-helpers";
const H = `sha256:${"1".repeat(64)}`;
const mal = (extra: Partial<Parameters<typeof affect>[2]> = {}, ranges = [{ introduced: "0" }]) =>
  advisory({
    id: "MAL-2026-1234",
    kind: "malicious",
    affects: [affect({ purl: "pkg:npm/wd-build-helpers" }, ranges, extra)],
  });
const one = (c: ReturnType<typeof lang>, a = mal({ artefacts: [{ registry: "npm", digest: H }] })) =>
  matchAll([res("img", { packages: [c] })], indexFeed([rec(ID, a)]));

describe("malicious packages", () => {
  it("a private package named like a squatter is name_only", () => {
    const m = one(lang("npm", "wd-build-helpers", "1.0.0", { repository_url: "https://registry.internal.test/npm/" }));
    expect(m).toHaveLength(1);
    expect(m[0]).toMatchObject({ advisory: "MAL-2026-1234", confidence: "name_only", basis: "malicious_name_only" });
  });

  it("a component whose hash equals a listed artifact is confirmed", () => {
    const m = one(lang("npm", "wd-build-helpers", "1.0.0", { hash: H }));
    expect(m[0]).toMatchObject({ confidence: "confirmed", basis: "malicious_artefact_hash" });
    // Hex case is normalised; any other difference is a different artefact.
    const ab = `sha256:${"ab".repeat(32)}`;
    const a = mal({ artefacts: [{ registry: "npm", digest: ab }] });
    expect(one(lang("npm", "wd-build-helpers", "1.0.0", { hash: ab.toUpperCase() }), a)[0]?.basis).toBe(
      "malicious_artefact_hash",
    );
    expect(one(lang("npm", "wd-build-helpers", "1.0.0", { hash: `${ab}0` }), a)[0]?.basis).toBe("malicious_name_only");
  });

  it("a component fetched from the named public registry is confirmed", () => {
    const m = one(lang("npm", "wd-build-helpers", "1.0.0", { repository_url: "https://registry.npmjs.org/" }));
    expect(m[0]).toMatchObject({ confidence: "confirmed", basis: "malicious_registry" });
  });

  it("an installed version the record names as the squatter's is confirmed; an all-versions range is not evidence", () => {
    const a = mal({ squat_versions: ["9.9.9"] });
    expect(one(lang("npm", "wd-build-helpers", "9.9.9"), a)[0]?.basis).toBe("malicious_squat_version");
    expect(one(lang("npm", "wd-build-helpers", "1.0.0"), a)[0]?.basis).toBe("malicious_name_only");
  });

  it("an unparseable version is could-not-tell unless the hash matches", () => {
    expect(one(lang("npm", "wd-build-helpers", "not a version"))[0]).toMatchObject({
      status: "could_not_tell",
      reason: "version_not_understood",
    });
    expect(one(lang("npm", "wd-build-helpers", "not a version", { hash: H }))[0]?.basis).toBe(
      "malicious_artefact_hash",
    );
  });

  it("a version outside the record's range is no match; a withdrawn record is none", () => {
    expect(one(lang("npm", "wd-build-helpers", "1.0.0"), mal({}, [{ introduced: "2.0.0" }]))).toEqual([]);
    const w = advisory({ ...mal(), withdrawn: "2026-02-01T00:00:00Z" });
    expect(one(lang("npm", "wd-build-helpers", "1.0.0", { hash: H }), w)).toEqual([]);
  });

  it("name case follows the ecosystem's folding on both sides", () => {
    const m = matchAll(
      [res("img", { packages: [lang("npm", "WD-Build-Helpers", "1.0.0")] })],
      indexFeed([rec("purl:pkg:npm/WD-Build-Helpers", mal())]),
    );
    expect(m[0]?.basis).toBe("malicious_name_only");
  });
});
