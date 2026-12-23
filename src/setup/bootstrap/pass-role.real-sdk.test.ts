import { describe, expect, it } from "vitest";
import { realSdkLoader, stubRequestHandler } from "../../install/__fixtures__/real-sdk.js";
import { bootstrapAws } from "./door.js";
import { eksPassRoleEvidence } from "./pass-role.js";

// The IAM pass-role simulation through the REAL IAM client: Warden's request as the SDK serialises it (query protocol)
// and AWS's answer as the SDK parses it, into the schema pass-role.ts holds it to. The fakes elsewhere answer with the
// object a test author typed; here the answer is IAM's documented XML (SimulatePrincipalPolicy, 2010-05-08), with an
// empty list element and a member the schema does not name, as IAM sends them.

const ACCOUNT = "123456789012";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const credentials = Object.freeze({ accessKeyId: "ASIAEXAMPLEPASS", secretAccessKey: "example", sessionToken: "t" });

type Decision = "allowed" | "implicitDeny" | "explicitDeny";
const PRESENT = "aws:MultiFactorAuthPresent";
const AGE = "aws:MultiFactorAuthAge";

function simulation(decision: Decision, missing: string[]) {
  return [
    '<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">',
    "  <SimulatePrincipalPolicyResult>",
    "    <IsTruncated>false</IsTruncated>",
    "    <EvaluationResults>",
    "      <member>",
    "        <MatchedStatements>",
    "          <member>",
    "            <SourcePolicyId>AdministratorAccess</SourcePolicyId>",
    "            <SourcePolicyType>aws-managed</SourcePolicyType>",
    "            <EndPosition><Column>6</Column><Line>8</Line></EndPosition>",
    "            <StartPosition><Column>17</Column><Line>3</Line></StartPosition>",
    "          </member>",
    "        </MatchedStatements>",
    `        <MissingContextValues>${missing.map((key) => `<member>${key}</member>`).join("")}</MissingContextValues>`,
    `        <EvalResourceName>${ROLE}</EvalResourceName>`,
    `        <EvalDecision>${decision}</EvalDecision>`,
    "        <EvalDecisionDetails/>",
    "        <EvalActionName>iam:PassRole</EvalActionName>",
    "      </member>",
    "    </EvaluationResults>",
    "  </SimulatePrincipalPolicyResult>",
    "  <ResponseMetadata><RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId></ResponseMetadata>",
    "</SimulatePrincipalPolicyResponse>",
  ].join("\n");
}

function iamAnswering(decision: Decision, missing: string[] = []) {
  const stub = stubRequestHandler((req) => ({
    status: 200,
    headers: { "content-type": "text/xml" },
    body:
      new URLSearchParams(req.body).get("Action") === "GetContextKeysForPrincipalPolicy"
        ? `<GetContextKeysForPrincipalPolicyResponse><GetContextKeysForPrincipalPolicyResult><ContextKeyNames><member>${AGE}</member></ContextKeyNames></GetContextKeysForPrincipalPolicyResult></GetContextKeysForPrincipalPolicyResponse>`
        : simulation(decision, missing),
  }));
  const { loader } = realSdkLoader(stub.handler);
  return { aws: bootstrapAws({ region: "us-east-1", credentials, loader }), sent: stub.sent };
}

describe("eksPassRoleEvidence through the real IAM client", () => {
  it("sends the simulation for the deploy role as IAM expects it and reads the matched statement back", async () => {
    const { aws, sent } = iamAnswering("allowed");
    const out = await eksPassRoleEvidence(aws, `arn:aws:iam::${ACCOUNT}:role/Admin`, ACCOUNT, "unknown");
    const form = new URLSearchParams(sent[0]?.body ?? "");
    expect(form.get("Action")).toBe("SimulatePrincipalPolicy");
    expect(form.get("PolicySourceArn")).toBe(`arn:aws:iam::${ACCOUNT}:role/Admin`);
    expect(form.get("ActionNames.member.1")).toBe("iam:PassRole");
    expect(form.get("ResourceArns.member.1")).toBe(ROLE);
    expect(form.get("ContextEntries.member.1.ContextKeyName")).toBe("iam:PassedToService");
    expect(form.get("ContextEntries.member.1.ContextKeyValues.member.1")).toBe("cloudformation.amazonaws.com");
    expect(sent[0]?.hostname).toBe("iam.amazonaws.com");
    // A role's simulation cannot see the session, so it is evidence, never a pass; the statement is AWS's own.
    expect(out.state).toBe("incomplete");
    expect(out.detail).toContain("AWS matched AdministratorAccess (aws-managed) at 3:17–8:6.");
  });

  it("allows for an IAM user's long-term key and refuses on IAM's implicit deny", async () => {
    const user = `arn:aws:iam::${ACCOUNT}:user/installer`;
    expect((await eksPassRoleEvidence(iamAnswering("allowed").aws, user, ACCOUNT, "iam-access-key")).state).toBe(
      "allowed",
    );
    const denied = await eksPassRoleEvidence(iamAnswering("implicitDeny").aws, user, ACCOUNT, "iam-access-key");
    expect(denied.state).toBe("denied");
    expect(denied.detail).toContain("no applicable allow");
  });

  it.each([
    ["launcher-mfa", ["aws:SourceVpce"], "incomplete", `aws:SourceVpce, ${AGE}`],
    ["iam-access-key", [PRESENT], "denied", `omits ${PRESENT} in AWS`],
    ["unknown", [PRESENT], "incomplete", `Missing context keys include ${PRESENT}`],
  ] as const)("serializes %s context and preserves an explicit deny from IAM", async (auth, missing, state, detail) => {
    const user = `arn:aws:iam::${ACCOUNT}:user/installer`;
    const { aws, sent } = iamAnswering("explicitDeny", [...missing]);
    const out = await eksPassRoleEvidence(aws, user, ACCOUNT, auth);
    const forms = sent.map(({ body }) => new URLSearchParams(body));
    const mfa = auth === "launcher-mfa";
    expect(forms.map((f) => f.get("Action"))).toEqual([
      "SimulatePrincipalPolicy",
      ...(mfa ? ["GetContextKeysForPrincipalPolicy"] : []),
    ]);
    expect(forms[0]?.get("ContextEntries.member.2.ContextKeyName")).toBe(mfa ? PRESENT : null);
    expect(forms[0]?.get("ContextEntries.member.2.ContextKeyType")).toBe(mfa ? "boolean" : null);
    expect(forms[0]?.get("ContextEntries.member.2.ContextKeyValues.member.1")).toBe(mfa ? "true" : null);
    expect(sent[0]?.body).not.toContain(AGE);
    expect(out.state).toBe(state);
    expect(out.detail).toContain("explicit deny");
    expect(out.detail).toContain(detail);
  });
});
