import { describe, expect, it } from "vitest";
import { ATTESTOR_ROLE, flagPrefix, PROOF_PATH, RUN_TAG } from "./anchor-names.js";
import { globMatches, principalMatch } from "./principal-match.js";
import { sentinelPattern, sentinelPatternJson, sentinelRegions, sentinelRuleName } from "./sentinel.js";

describe("sentinel rule", () => {
  it("matches successful API calls by the three principal clauses, nothing else", () => {
    const m = principalMatch("abc123def");
    expect(sentinelPattern("abc123def")).toEqual({
      "detail-type": ["AWS API Call via CloudTrail"],
      detail: {
        readOnly: [false, { exists: false }],
        errorCode: [{ exists: false }],
        $or: [
          { userIdentity: { arn: [{ wildcard: m.userArn }] } },
          { userIdentity: { sessionContext: { sessionIssuer: { arn: [{ wildcard: m.issuerArn }] } } } },
          { userIdentity: { sessionContext: { sourceIdentity: [{ prefix: "wdp-abc123def-" }] } } },
        ],
      },
    });
    expect(JSON.parse(sentinelPatternJson("abc123def"))).toEqual(sentinelPattern("abc123def"));
  });

  it("uses no consecutive wildcards, which EventBridge refuses", () => {
    expect(sentinelPatternJson("abc123def")).not.toContain("**");
  });

  it("is named as run machinery, never with the flag prefix", () => {
    expect(sentinelRuleName("abc123def")).toBe("wardensec-proof-sentinel-abc123def");
    expect(sentinelRuleName("abc123def").startsWith(flagPrefix("abc123def"))).toBe(false);
  });

  it("runs in every Region in scope and where global-service events arrive", () => {
    expect(sentinelRegions(["eu-west-1", "eu-west-1"])).toEqual(["eu-west-1", "us-east-1"]);
    expect(sentinelRegions(["us-gov-east-1"], "aws-us-gov")).toEqual(["us-gov-east-1", "us-gov-west-1"]);
    expect(() => sentinelRegions([])).toThrow(/Region/);
  });
});

describe("principal match", () => {
  it("renders the frozen wire names", () => {
    expect(RUN_TAG).toBe("wardensec-proof");
    expect(PROOF_PATH).toBe("/wardensec-proof/");
    expect(ATTESTOR_ROLE).toBe("Proof-Attestor");
    expect(principalMatch("abc123def")).toEqual({
      userArn: "arn:aws:iam::*:user/wardensec-proof/*",
      issuerArn: "arn:aws:iam::*:role/wardensec-proof/*",
      sourceIdentityPrefix: "wdp-abc123def-",
    });
  });

  it("globs with * over any characters, slashes included, and nothing else", () => {
    expect(globMatches("arn:aws:iam::*:role/wardensec-proof/*", "arn:aws:iam::1:role/wardensec-proof/a/b")).toBe(true);
    expect(globMatches("arn:aws:iam::*:role/wardensec-proof/*", "arn:aws:iam::1:role/wardensec-proofs/a")).toBe(false);
    expect(globMatches("a*b*c", "abc")).toBe(true);
    expect(globMatches("a*b*c", "acb")).toBe(false);
    expect(globMatches("ab", "ab")).toBe(true);
    expect(globMatches("a*a", "a")).toBe(false);
  });
});
