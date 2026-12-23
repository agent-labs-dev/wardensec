import { checkRegion, checkRun, ProofAnchorError, RUN_TAG } from "./anchor-names.js";
import { type PrincipalMatch, principalMatch } from "./principal-match.js";

// The sentinel matches every successful write by a proof principal; its target decides whether the call left the
// flags and proof-owned resources (a safety breach). The pattern may be wider than that, never narrower: a record
// without `readOnly` still matches, because a missing field must not hide a write.

/** The rule's name in each account and Region: run machinery under the run tag's name, never the flag prefix. */
export const sentinelRuleName = (run: string): string => `${RUN_TAG}-sentinel-${checkRun(run)}`;

function patternOf(m: PrincipalMatch): Record<string, unknown> {
  return {
    "detail-type": ["AWS API Call via CloudTrail"],
    detail: {
      readOnly: [false, { exists: false }],
      errorCode: [{ exists: false }],
      $or: [
        { userIdentity: { arn: [{ wildcard: m.userArn }] } },
        { userIdentity: { sessionContext: { sessionIssuer: { arn: [{ wildcard: m.issuerArn }] } } } },
        { userIdentity: { sessionContext: { sourceIdentity: [{ prefix: m.sourceIdentityPrefix }] } } },
      ],
    },
  };
}

export function sentinelPattern(run: string, partition = "aws"): Record<string, unknown> {
  return patternOf(principalMatch(run, partition));
}

/**
 * The install-level rule's pattern (module/stop.ts): the same three clauses for every run at once, the source identity
 * clause on the prefix every run's executor sessions share. The rule is installed before any run, so it names none;
 * Proof-Stop reads the run from the record and decides whether its target was the run's own.
 */
export const ANY_RUN_SOURCE_PREFIX = "wdp-";

export function moduleSentinelPattern(partition = "aws"): Record<string, unknown> {
  return patternOf({ ...principalMatch("aaaaaa", partition), sourceIdentityPrefix: ANY_RUN_SOURCE_PREFIX });
}

export const moduleSentinelPatternJson = (partition = "aws"): string =>
  JSON.stringify(moduleSentinelPattern(partition));

/** The rule's pattern as the string PutRule takes. */
export const sentinelPatternJson = (run: string, partition = "aws"): string =>
  JSON.stringify(sentinelPattern(run, partition));

/** Every Region in scope, plus the one that receives global-service events, so an IAM write is never missed. */
export function sentinelRegions(scope: readonly string[], partition = "aws"): string[] {
  const home = partition === "aws-us-gov" ? "us-gov-west-1" : partition === "aws-cn" ? "cn-north-1" : "us-east-1";
  const all = [...new Set([...scope.map(checkRegion), home])].sort();
  if (scope.length === 0) throw new ProofAnchorError("the sentinel needs at least one Region in scope");
  return all;
}
