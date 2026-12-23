import { describe, expect, it } from "vitest";
import { compactCommercialArns } from "./commercial-arns.js";

const arn = ["arn:$", "{AWS::Partition}:iam::$", "{AWS::AccountId}:role/Wardensec-Deploy"].join("");
const base = `# @wardensec compact commercial arns
Rules:
  PartitionSupported:
    Assertions:
      - Assert:
          Fn::Contains: [[aws], !Ref AWS::Partition]
        AssertDescription: Only the commercial partition is supported.
Outputs:
  Deploy:
    Value: !Sub "${arn}"
`;

describe("commercial ARN compaction", () => {
  it("shortens a Sub expression while keeping its exact account and role name", () => {
    const compact = compactCommercialArns(base);
    expect(compact).toContain(arn.replace(["$", "{AWS::Partition}"].join(""), "aws"));
    expect(compact.length).toBeLessThan(base.length);
  });

  it("refuses to compact without an unconditional commercial-only rule", () => {
    expect(() => compactCommercialArns(base.replace("[aws]", "[aws, aws-us-gov]"))).toThrow(/unconditional/);
    expect(() =>
      compactCommercialArns(base.replace("    Assertions:", "    RuleCondition: true\n    Assertions:")),
    ).toThrow(/unconditional/);
  });

  it("does not rewrite what CloudFormation holds as literal text", () => {
    expect(() => compactCommercialArns(base.replace("!Sub ", ""))).toThrow(/outside Fn::Sub/);
  });
  it("does not replace an explicitly bound partition", () => {
    const bound = base.replace(`!Sub "${arn}"`, `!Sub ["${arn}", {"AWS::Partition": aws-us-gov}]`);
    expect(() => compactCommercialArns(bound)).toThrow(/local partition binding/);
  });
});
