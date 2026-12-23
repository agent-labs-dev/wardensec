import { describe, expect, it } from "vitest";
import { sampleManifest, sampleRelease } from "./__fixtures__/release.js";
import { formsAgree, INLINE_TEMPLATE_MAX, parseManifest, ReleaseManifestV2 } from "./manifest.js";

const ok = (m: unknown) => ReleaseManifestV2.safeParse(m).success;
const clone = () => structuredClone(sampleManifest());

describe("release.json", () => {
  it("accepts the sample and refuses an unknown key at any level", () => {
    expect(ok(sampleManifest())).toBe(true);
    expect(ok({ ...clone(), extra: 1 })).toBe(false);
    const m = clone();
    (m.image as Record<string, unknown>).signer = "x";
    expect(ok(m)).toBe(false);
    const f = clone();
    (f.files["acts.json"] as Record<string, unknown>).note = "x";
    expect(ok(f)).toBe(false);
  });

  it("reads declared fold rules when present, and only as sorted names", () => {
    const declared = clone();
    declared.fold_rules = ["cap_unattested", "last_credential"];
    expect(ok(declared)).toBe(true);
    const parsed = ReleaseManifestV2.safeParse(declared);
    expect(parsed.success && parsed.data.fold_rules).toEqual(["cap_unattested", "last_credential"]);
    const unsorted = clone();
    unsorted.fold_rules = ["last_credential", "cap_unattested"];
    expect(ok(unsorted)).toBe(false);
    const shaped = clone();
    shaped.fold_rules = ["Not A Rule"];
    expect(ok(shaped)).toBe(false);
  });

  it("holds the schema pairs, the floor, `from` and the builders", () => {
    const pair = clone();
    pair.schema.ledger = { writes: 2, reads_min: 3 };
    expect(ok(pair)).toBe(false);
    const floor = clone();
    floor.rollback_floor = floor.seq + 1;
    expect(ok(floor)).toBe(false);
    const from = clone();
    from.from = from.seq;
    expect(ok(from)).toBe(false);
    const builders = clone();
    builders.builders[1].digest_set_sha256 = "0".repeat(64);
    expect(ok(builders)).toBe(false);
  });

  it("holds the file set to RELEASE_FILES_V2 and the catalog hashes to their files", () => {
    const missing = clone();
    delete missing.files["witness-duties.json"];
    expect(ok(missing)).toBe(false);
    const extra = clone();
    extra.files["wardensec-embers.yaml"] = {
      sha256: "0".repeat(64),
      bytes: 1,
      canon_sha256: "0".repeat(64),
      delivery: ["inline"],
    };
    expect(ok(extra)).toBe(false);
    const cat = clone();
    cat.detection_sha256 = "0".repeat(64);
    expect(ok(cat)).toBe(false);
    const canon = clone();
    (canon.files["acts.json"] as { canon_sha256?: string }).canon_sha256 = "0".repeat(64);
    expect(ok(canon)).toBe(false);
    const noCanon = clone();
    delete (noCanon.files["wardensec-base.yaml"] as { canon_sha256?: string }).canon_sha256;
    expect(ok(noCanon)).toBe(false);
    const big = clone();
    (big.files["wardensec-base.yaml"] as { bytes: number }).bytes = INLINE_TEMPLATE_MAX + 1;
    expect(ok(big)).toBe(false);
  });

  it("names every entry point of the one image, and nothing else", () => {
    const fewer = clone();
    fewer.image.entrypoints = ["scan", "console", "egress", "setup"];
    expect(ok(fewer)).toBe(false);
    const signer = clone();
    (signer.image.entrypoints as string[]).push("signer");
    expect(ok(signer)).toBe(false);
  });

  it("is not JSON that fails to decode", () => {
    expect(parseManifest(Buffer.from("{")).ok).toBe(false);
    expect(parseManifest(Buffer.from([0xff])).ok).toBe(false);
  });
});

describe("the two forms", () => {
  const { manifest, text } = sampleRelease();

  it("agree on the sample", () => {
    expect(formsAgree(manifest, text)).toBe(true);
    const parsed = parseManifest(Buffer.from(JSON.stringify(manifest)));
    expect(parsed.ok && formsAgree(parsed.manifest, text)).toBe(true);
  });

  it("disagree when either side changes one fact", () => {
    const m = structuredClone(manifest);
    m.min_launcher = 4;
    expect(formsAgree(m, text)).toBe(false);
    expect(formsAgree(manifest, Buffer.from(text.toString("latin1").replace("min-launcher 2", "min-launcher 4")))).toBe(
      false,
    );
    // Delivery metadata is the manifest's alone.
    const d = structuredClone(manifest);
    (d.files["acts.json"] as { delivery: string[] }).delivery = ["local"];
    expect(formsAgree(d, text)).toBe(true);
  });

  it("binds the declared fold rules between the two forms", () => {
    const declared = sampleRelease({ foldRules: ["cap_unattested", "last_credential"] });
    expect(formsAgree(declared.manifest, declared.text)).toBe(true);
    const dropped = structuredClone(declared.manifest);
    delete dropped.fold_rules;
    expect(formsAgree(dropped, declared.text)).toBe(false);
    const narrowed = structuredClone(declared.manifest);
    narrowed.fold_rules = ["cap_unattested"];
    expect(formsAgree(narrowed, declared.text)).toBe(false);
    // A manifest that declares rules its signed text does not state disagrees with that text.
    expect(formsAgree(declared.manifest, text)).toBe(false);
    expect(manifest.fold_rules).toBeUndefined();
  });
});
