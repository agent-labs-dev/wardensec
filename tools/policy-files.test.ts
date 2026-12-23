import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { kernelDefaultPolicy } from "../src/config/ledger-policy.js";
import { futureReviewDay } from "../src/config/load.js";
import { PolicyFile } from "../src/model/config.js";
import { iamDocument } from "./design.js";
import { ROOT } from "./manifests.js";

// policy/*.yaml and the dev config.yaml must satisfy the boot schemas exactly as shipped, and every deny in
// data/content-bearing.txt must be covered by Wardensec-Deny-DataPlane B2/B3/B4.

describe("policy/*.yaml", () => {
  // The policy and allowlists files are retired; their keys' defaults are the kernel's (kernel/data/defaults.json), so
  // these tests hold the kernel's defaults to the documented ones.
  it("the kernel's defaults project to PolicyFile with the documented defaults", () => {
    const p = kernelDefaultPolicy().policy;
    expect(p.rules.packs).toEqual(["core"]);
    expect(p.digest.min_severity).toBe("high");
    expect(p.llm.enabled).toBe(true);
    expect(p.kubernetes.configmap_values).toBe("scan-values");
    expect(p.dns.providers).toEqual([]);
  });
  it("the kernel's default allowlists are empty lists and cdn_provider none", () => {
    const a = kernelDefaultPolicy().allowlists;
    expect(a.cdn_provider).toBe("none");
    expect(a.deployer_principals).toEqual([]);
    expect(a.dormant_by_design).toEqual([]);
  });
  // A populated default would be an estate's allowlist shipped to a stranger.
  it("ships V-041's keys empty", () => {
    expect(kernelDefaultPolicy().allowlists.dormant_by_design).toEqual([]);
    expect(kernelDefaultPolicy().policy.assets.signing_apis).toEqual([]);
  });
  it("no shipped dormant_by_design review is dated later than today", () => {
    const today = futureReviewDay(new Date());
    const ahead = kernelDefaultPolicy().allowlists.dormant_by_design.filter((e) => e.reviewed > today);
    expect(ahead.map((e) => e.reviewed)).toEqual([]);
  });
  // suppressions are signed kernel records; the repository ships no suppressions file to parse.
  it("rejects a widened policy (unknown key, dns.providers, non-core pack list)", () => {
    expect(PolicyFile.safeParse({ ...kernelDefaultPolicy().policy, extra: 1 }).success).toBe(false);
    expect(PolicyFile.safeParse({ dns: { providers: ["x"] } }).success).toBe(false);
    expect(PolicyFile.safeParse({ rules: { packs: ["edge"] } }).success).toBe(false);
  });
});

function globToRe(pattern: string): RegExp {
  return new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i");
}

describe("data/content-bearing.txt ⊆ Deny-DataPlane B2/B3/B4", () => {
  it("every listed action without a landed consumer is denied", () => {
    const lines = readFileSync(join(ROOT, "data", "content-bearing.txt"), "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l !== "" && !l.startsWith("#"));
    const actions = lines.filter((l) => !/consumed-by:/.test(l)).map((l) => l.split(/\s+/)[0] as string);
    expect(actions.length).toBeGreaterThan(80);
    const deny = iamDocument<{ Statement: { Sid: string; Action: string | string[] }[] }>("deny-data-plane");
    expect(deny.Statement.some((st) => st.Sid.startsWith("B1"))).toBe(true);
    const patterns = deny.Statement.filter((s) => /^B[234]/.test(s.Sid))
      .flatMap((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]))
      .map(globToRe);
    const uncovered = actions.filter((a) => !patterns.some((re) => re.test(a)));
    expect(uncovered).toEqual([]);
  });
});
