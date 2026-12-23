import { isDeepStrictEqual } from "node:util";
import { type Finding, sevRank } from "../src/model/index.js";
import { ACCOUNT, OTHER_ACCOUNT, REGION, REGION2 } from "../src/rules/__fixtures__/estate.js";
import { FUNDS_KEY_H } from "../src/rules/__fixtures__/V-005.js";
import { cdnStatement, roleArn, rootArn, sessionArn, storedPolicy } from "../src/rules/__fixtures__/V-037.js";
import type { RuleCtxInput } from "../src/rules/ctx.js";

const refusal = "refused request supplies no success condition";
const denied = "capability denied by effective evaluation for every granted write";
const notPrincipal =
  "a NotPrincipal Deny naming the role without its account's ARN may deny the role (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html)";
const notPrincipalSession =
  "a NotPrincipal Deny excepting a role session without the account, role and session ARNs may deny the session (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html)";
// The two session forms the AWS page says may still be denied: what each names, and what its note says is missing.
const sessionForms = [
  ["its role and the account only", [rootArn(OTHER_ACCOUNT), roleArn(OTHER_ACCOUNT)], "the ARN of the session"],
  ["the session only", [sessionArn(OTHER_ACCOUNT)], "the ARN of the account and the ARN of its role"],
] as const;
export const exceptions = [
  {
    fixture: "a refused funds-key read accompanies successful public key enumeration",
    rule: "V-005",
    check: "KEY_ENUMERATION",
    ref: "t/00000501-1234-4abc-8def-0123456789ab",
    from: "critical",
    to: "high",
    ruling: refusal,
  },
  {
    fixture: "a successful GPU launch and a refused root launch",
    rule: "V-026",
    check: "GPU_LAUNCH_NEW",
    ref: "t/00002601-1234-4abc-8def-0123456789ab",
    from: "critical",
    to: "high",
    ruling: refusal,
  },
  {
    fixture: "a refused request in a second Region leaves the fleet at high",
    rule: "V-026",
    check: "FLEET_REQUEST_NEW",
    ref: "t/00002602-1234-4abc-8def-0123456789ab",
    from: "critical",
    to: "high",
    ruling: refusal,
  },
  {
    fixture: "external origin writes with a Deny except s3:GetObject",
    rule: "V-037",
    check: "origin_writable",
    ref: "e/LYaCSBxRgs5Q",
    from: "critical",
    to: "high",
    ruling: denied,
  },
  {
    fixture: "a role write grant with except-role",
    rule: "V-037",
    check: "origin_writable",
    ref: "e/LYaCSBxRgs5Q",
    from: "critical",
    to: "high",
    ruling: notPrincipal,
  },
  ...sessionForms.map(([named, except, missing]) => ({
    fixture: `a write granted to an outside role session a NotPrincipal Deny names with ${named}`,
    rule: "V-037" as const,
    check: "origin_writable" as const,
    ref: "e/LYaCSBxRgs5Q" as const,
    from: "critical" as const,
    to: "high" as const,
    ruling: notPrincipalSession,
    except,
    missing,
  })),
] as const;
export type Exception = (typeof exceptions)[number];

function justified(row: Exception, data: RuleCtxInput, finding: Finding) {
  const citation = finding.evidence.find((item) => item.ref === row.ref);
  if (!citation || finding.account !== ACCOUNT) return false;
  if (row.ruling === notPrincipalSession) {
    const bucket = data.evidence?.find((record) => record.eid === row.ref);
    const session = { Principal: { AWS: [sessionArn(OTHER_ACCOUNT)] }, Resource: ["*"] };
    return (
      finding.title === "CDN origin bucket could accept writes from outside the environment" &&
      !finding.exposure.internet &&
      !finding.exposure.external_principal &&
      finding.coverage_note ===
        `Write may be possible: a Deny excepting the granted role session of account ${OTHER_ACCOUNT} does not name ${row.missing}, so AWS may deny it too.` &&
      citation.fields.includes("material.Policy") &&
      isDeepStrictEqual(
        bucket?.material.Policy,
        storedPolicy([
          cdnStatement(),
          { ...session, Effect: "Allow", Action: ["s3:PutObject", "s3:DeleteObject"] },
          { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: [...row.except] } },
        ]),
      )
    );
  }
  if (row.ruling === notPrincipal) {
    const bucket = data.evidence?.find((record) => record.eid === row.ref);
    const role = { Principal: { AWS: [roleArn(OTHER_ACCOUNT)] }, Resource: ["*"] };
    return (
      finding.title === "CDN origin bucket could accept writes from outside the environment" &&
      !finding.exposure.internet &&
      !finding.exposure.external_principal &&
      finding.coverage_note ===
        `Write may be possible: a Deny excepting the granted role of account ${OTHER_ACCOUNT} does not name the ARN of the account, so AWS may deny it too.` &&
      citation.fields.includes("material.Policy") &&
      isDeepStrictEqual(
        bucket?.material.Policy,
        storedPolicy([
          cdnStatement(),
          { ...role, Effect: "Allow", Action: ["s3:PutObject", "s3:DeleteObject"] },
          { Effect: "Deny", NotPrincipal: role.Principal, Resource: ["*"], Action: ["s3:*"] },
        ]),
      )
    );
  }
  if (row.ruling === denied) {
    const bucket = data.evidence?.find((record) => record.eid === row.ref);
    const scope = { Principal: { AWS: [rootArn(OTHER_ACCOUNT)] }, Resource: ["*"] };
    return (
      finding.coverage_note === "Every granted outside write is denied by the bucket policy." &&
      citation.fields.includes("material.Policy") &&
      isDeepStrictEqual(
        bucket?.material.Policy,
        storedPolicy([
          cdnStatement(),
          { ...scope, Effect: "Allow", Action: ["s3:PutObject", "s3:DeleteObject"] },
          { ...scope, Effect: "Deny", NotAction: ["s3:GetObject"] },
        ]),
      )
    );
  }
  const event = data.events?.find((e) => e.tid === row.ref);
  if (event?.error_code !== "AccessDenied" || event.account !== ACCOUNT || !citation.fields.includes("error_code"))
    return false;
  if (row.check === "KEY_ENUMERATION")
    return (
      event.event_name === "GetPublicKey" &&
      event.region === REGION &&
      event.resources.some((r) => r.arn_h === FUNDS_KEY_H) &&
      finding.coverage_note === "A public key read on a funds key was refused."
    );
  return (
    event.region === REGION2 &&
    finding.coverage_note === "Request refused in us-west-2." &&
    (row.check === "GPU_LAUNCH_NEW"
      ? event.event_name === "RunInstances" &&
        event.principal.type === "Root" &&
        event.request.instanceType === "g5.xlarge"
      : event.event_name === "RequestSpotFleet")
  );
}

export function compareGrade(
  rule: string,
  name: string,
  data: RuleCtxInput,
  f: Finding,
  matches: Finding[],
  used: ReadonlySet<Exception>,
  permitted: readonly Exception[] = exceptions,
) {
  if (
    matches.some(
      (m) =>
        sevRank(m.severity.floor) >= sevRank(f.severity.floor) &&
        sevRank(m.severity.assigned) >= sevRank(f.severity.assigned),
    )
  )
    return true;
  return permitted.find(
    (row) =>
      row.fixture === name &&
      row.rule === rule &&
      row.from === f.severity.assigned &&
      f.severity.floor === (row.ruling === refusal ? "critical" : "high") &&
      !used.has(row) &&
      matches.some(
        (m) =>
          (m.facts.code ?? m.facts.check) === row.check &&
          m.severity.assigned === row.to &&
          m.severity.floor === row.to &&
          justified(row, data, m),
      ),
  );
}
