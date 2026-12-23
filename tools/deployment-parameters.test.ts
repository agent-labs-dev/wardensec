import { describe, expect, it } from "vitest";
import { parseTemplate } from "./cfn.js";
import {
  administratorKeyExports,
  deploymentParameterFindings,
  shippedDeploymentParameterFindings,
} from "./deployment-parameters.js";

describe("deployment parameter authority sinks", () => {
  it("checks all templates in the same form the release signs", () => {
    expect(shippedDeploymentParameterFindings()).toEqual([]);
  });
  it("walks substitutions, resource attributes, resource guards and both conditional branches", () => {
    const template = parseTemplate(
      `
Parameters:
  Choice: {Type: String}
  PrincipalId: {Type: String}
  Scope: {Type: String}
  Alternate: {Type: String}
Conditions:
  Chosen: !Equals [!Ref Choice, "yes"]
Resources:
  Reader:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Ref PrincipalId
  Access:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Principal: !GetAtt Reader.Arn
            Resource: !If [Chosen, !Sub "arn:aws:s3:::\${Scope}/*", !Ref Alternate]
  OnlySometimes:
    Type: AWS::IAM::ManagedPolicy
    Condition: Chosen
    Properties:
      PolicyDocument: {Statement: []}
`,
    );
    expect(deploymentParameterFindings(template, new Set())).toEqual([
      { sink: "Resources.Reader.Properties.RoleName", input: "PrincipalId" },
      { sink: "Resources.Access.Properties.PolicyDocument", input: "PrincipalId" },
      { sink: "Resources.Access.Properties.PolicyDocument", input: "Choice" },
      { sink: "Resources.Access.Properties.PolicyDocument", input: "Scope" },
      { sink: "Resources.Access.Properties.PolicyDocument", input: "Alternate" },
      { sink: "Resources.OnlySometimes.Properties.PolicyDocument", input: "Choice" },
    ]);
    expect(deploymentParameterFindings(template, new Set(["Choice", "PrincipalId", "Scope", "Alternate"]))).toEqual([]);
  });

  it("flags external values whose names alone are committed", () => {
    const template = parseTemplate(`
Parameters:
  External: {Type: AWS::SSM::Parameter::Value<String>}
  ExportName: {Type: String}
Resources:
  Ingress:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      GroupId: !ImportValue {Ref: ExportName}
      SourceSecurityGroupId: !Ref External
      CidrIp: "{{resolve:ssm:network}}"
`);
    expect(deploymentParameterFindings(template, new Set(["External", "ExportName"]))).toEqual([
      { sink: "Resources.Ingress.Properties", input: "Fn::ImportValue" },
      { sink: "Resources.Ingress.Properties", input: "External SSM value" },
      { sink: "Resources.Ingress.Properties", input: "dynamic reference" },
    ]);
  });

  it("rejects external VPC placement and IAM role names", () => {
    const template = parseTemplate(`
Resources:
  Group:
    Type: AWS::EC2::SecurityGroup
    Properties:
      VpcId: !ImportValue CustomerVpc
  Role:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !ImportValue ExternalRole
`);
    expect(deploymentParameterFindings(template, new Set())).toEqual([
      { sink: "Resources.Group.Properties.VpcId", input: "Fn::ImportValue" },
      { sink: "Resources.Role.Properties.RoleName", input: "Fn::ImportValue" },
    ]);
  });

  it("accepts the named KMS key export only when it comes from the administrator's base", () => {
    const base = parseTemplate(`
Resources:
  ExportKey: {Type: AWS::KMS::Key}
Outputs:
  ExportArn: {Value: !GetAtt ExportKey.Arn, Export: {Name: wardensec-base-sbom-key}}
  OtherArn: {Value: !Ref ExportKey, Export: {Name: wardensec-base-not-an-arn}}
`);
    const keys = administratorKeyExports(base);
    expect([...keys]).toEqual(["wardensec-base-sbom-key"]);
    const consumer = parseTemplate(`
Resources:
  Sender:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Resource: !ImportValue wardensec-base-sbom-key
`);
    expect(deploymentParameterFindings(consumer, new Set(), keys)).toEqual([]);
    expect(deploymentParameterFindings(consumer, new Set(), administratorKeyExports({}))).toEqual([
      { sink: "Resources.Sender.Properties.PolicyDocument", input: "Fn::ImportValue" },
    ]);
  });

  it("walks a StackSet's targets and the signed embedded template's parameter bindings", () => {
    const template = parseTemplate(`
Parameters:
  Accounts: {Type: CommaDelimitedList}
  Trusted: {Type: String}
Resources:
  Members:
    Type: AWS::CloudFormation::StackSet
    Properties:
      StackInstancesGroup:
        - DeploymentTargets: {Accounts: !Ref Accounts}
      Parameters:
        - ParameterKey: Hub
          ParameterValue: !Ref Trusted
      TemplateBody: |
        Parameters:
          Hub: {Type: String}
          Other: {Type: String}
        Resources:
          Role:
            Type: AWS::IAM::Role
            Properties:
              AssumeRolePolicyDocument:
                Statement:
                  - Principal: !Ref Hub
                  - Principal: !Ref Other
`);
    expect(deploymentParameterFindings(template, new Set())).toEqual([
      { sink: "Resources.Members.Properties.StackInstancesGroup", input: "Accounts" },
      { sink: "Resources.Members.Properties.Parameters.Hub", input: "Trusted" },
      {
        sink: "Resources.Members.Properties.TemplateBody.Resources.Role.Properties.AssumeRolePolicyDocument",
        input: "Other",
      },
    ]);
  });
});
