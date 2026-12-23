import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  TRUST_PATH_FILES as KERNEL_TRUST_PATH_FILES,
  readAdoptBody,
} from "../../src/authority/kernel/kinds/release-adopt.js";
import { ownTrust, trustHashes } from "../../src/authority/kernel/trust.js";
import { RELEASE_FILES_V2, TRUST_PATH_FILES, WITNESS_FILES } from "../../src/release/files.js";

// The closed list of trust-path files lives in src/release/files.ts and is copied into
// the authority kernel's data, so a release cannot shorten the list it is judged by. The two must be equal, and every
// listed file must be a release file.

// the kernel's copy is `{ files, absent_until_witness }`; the second is the Witness's files the launch release does
// not carry.
const KERNEL_COPY = JSON.parse(
  readFileSync(new URL("../../src/authority/kernel/data/trust-paths.json", import.meta.url), "utf8"),
) as { files: unknown; absent_until_witness: unknown };

describe("trust-path files", () => {
  it("equal the kernel's copy, in order", () => {
    expect(Object.keys(KERNEL_COPY)).toEqual(["files", "absent_until_witness"]);
    expect(KERNEL_COPY.files).toEqual([...TRUST_PATH_FILES]);
  });

  it("the kernel's absent-until-Witness files are exactly the release's Witness files, all on the trust paths", () => {
    expect([...(KERNEL_COPY.absent_until_witness as string[])].sort()).toEqual([...WITNESS_FILES].sort());
    for (const f of WITNESS_FILES) expect(TRUST_PATH_FILES as readonly string[]).toContain(f);
  });

  it("are each a release file, once", () => {
    expect(new Set(TRUST_PATH_FILES).size).toBe(TRUST_PATH_FILES.length);
    for (const f of TRUST_PATH_FILES) expect(RELEASE_FILES_V2 as readonly string[]).toContain(f);
  });

  it("are the list the kernel judges adoptions by", () => {
    expect([...KERNEL_TRUST_PATH_FILES]).toEqual([...TRUST_PATH_FILES]);
    expect(Object.isFrozen(KERNEL_TRUST_PATH_FILES)).toBe(true);
  });

  // a release cannot shorten the list it is judged by. An adoption body must hash every listed file, and only them.
  it("must each be hashed by an adoption: one missing, one extra or one malformed is refused", () => {
    const h = (c: string) => c.repeat(64);
    const all = Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, h("1")]));
    const adopt = (trust_paths: Record<string, string>) => ({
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
    });
    expect(readAdoptBody(adopt(all))).not.toBeNull();
    const { [TRUST_PATH_FILES[0]]: _, ...short } = all;
    expect(readAdoptBody(adopt(short))).toBeNull();
    expect(readAdoptBody(adopt({ ...all, "wardensec-extra.zip": h("1") }))).toBeNull();
    expect(readAdoptBody(adopt({ ...all, [TRUST_PATH_FILES[1]]: "x" }))).toBeNull();
  });
});
