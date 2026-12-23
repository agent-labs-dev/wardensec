import { describe, expect, it } from "vitest";
import { readAdoptBody, TRUST_PATH_ABSENT_UNTIL_WITNESS, TRUST_PATH_FILES } from "./kinds/release-adopt.js";
import { ownTrust, trustHashes } from "./trust.js";

// (wiring audit 2, E1): the launch release carries no Witness file (they come after launch). The kernel's own data names those files as
// absent until the Witness ships, so an adoption body states each of them null; the other trust-path files are always
// hashed. Tested both ways: a launch adoption (Witness null) and a post-launch adoption (every file hashed) are read; a mix, a
// null for any other file, or a missing key is refused; and a release that adds the Witness is a trust-path change
// against one that did not carry it.

const h = (c: string) => c.repeat(64);
const WITNESS = new Set(TRUST_PATH_ABSENT_UNTIL_WITNESS);

function adopt(trust_paths: Record<string, string | null>) {
  return {
    version: "1.0.1",
    release_sha256: h("2"),
    kernel_sha256: h("b"),
    trust: trustHashes(ownTrust([])) as Record<string, string>,
    seq: 2,
    root_serial: 1,
    counted_kids: ["wdr-0123456789abcdef"],
    capabilities_sha256: h("c"),
    capabilities_defend_sha256: h("d"),
    detection_sha256: h("e"),
    params_sha256: h("f"),
    derived_sha256: h("7"),
    trust_paths,
    capability_delta: [],
    detection_delta: [],
    source_delta_sha256: h("9"),
    from: null,
    rollback: false,
    below_floor: false,
  };
}

/** The trust_paths an adoption body was read with, or undefined when it was refused. */
const pathsOf = (b: ReturnType<typeof readAdoptBody>) =>
  b !== null && "trust_paths" in b ? (b.trust_paths as Readonly<Record<string, string | null>>) : undefined;

const v11 = Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, h("1")]));
const v10 = Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, WITNESS.has(f) ? null : h("1")]));

describe("trust paths without the Witness", () => {
  it("names the five Witness files, every one a trust-path file", () => {
    expect([...TRUST_PATH_ABSENT_UNTIL_WITNESS].sort()).toEqual([
      "wardensec-witness-seed.yaml",
      "wardensec-witness-updater.zip",
      "wardensec-witness.yaml",
      "wardensec-witness.zip",
      "witness-duties.json",
    ]);
    for (const f of TRUST_PATH_ABSENT_UNTIL_WITNESS) expect(TRUST_PATH_FILES).toContain(f);
    expect(Object.isFrozen(TRUST_PATH_ABSENT_UNTIL_WITNESS)).toBe(true);
  });

  it("reads a v1.0 adoption, Witness files null, and a v1.1 adoption, every file hashed", () => {
    expect(pathsOf(readAdoptBody(adopt(v10)))).toEqual(v10);
    expect(pathsOf(readAdoptBody(adopt(v11)))).toEqual(v11);
  });

  it("refuses some Witness files null and others hashed", () => {
    const [first] = TRUST_PATH_ABSENT_UNTIL_WITNESS;
    expect(readAdoptBody(adopt({ ...v11, [first as string]: null }))).toBeNull();
    expect(readAdoptBody(adopt({ ...v10, [first as string]: h("1") }))).toBeNull();
  });

  it("refuses null for a file that is always carried, and a missing Witness key", () => {
    for (const f of TRUST_PATH_FILES.filter((x) => !WITNESS.has(x))) {
      expect(readAdoptBody(adopt({ ...v10, [f]: null })), f).toBeNull();
    }
    const { [TRUST_PATH_ABSENT_UNTIL_WITNESS[0] as string]: _, ...short } = v10;
    expect(readAdoptBody(adopt(short))).toBeNull();
  });

  it("absent and present differ, so adding the Witness is a trust-path change", () => {
    const a = pathsOf(readAdoptBody(adopt(v10)));
    const b = pathsOf(readAdoptBody(adopt(v11)));
    expect(a).toBeDefined();
    expect(TRUST_PATH_FILES.some((p) => a?.[p] !== b?.[p])).toBe(true);
  });
});
