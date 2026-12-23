import { describe, expect, it } from "vitest";
import { PHASE1_COLLECTORS } from "../../model/receipt.js";
import { LANDED_AWS_COLLECTORS } from "./index.js";

describe("AWS collector registry", () => {
  it("every phase-1 AWS collector has landed", () => {
    const aws = PHASE1_COLLECTORS.filter((c) => c !== "k8s");
    expect([...LANDED_AWS_COLLECTORS]).toEqual(aws);
    expect(LANDED_AWS_COLLECTORS).toEqual([
      "iam",
      "orgs",
      "cloudtrail-posture",
      "cloudtrail-events",
      "kms",
      "s3",
      "ec2",
      "rds",
      "eks",
      "guardduty",
      "eks-audit",
      "flowlogs",
      "identity-center",
      "ssm-parameters",
      "secretsmanager",
      "accessanalyzer",
      "config",
      "lambda",
      "sqs",
      "sns",
      "ecr",
      "backup",
      "cicd-identity",
      "ai-surface",
      "cognito",
      "cloudhsm",
      "account-contacts",
      "elb",
      "apigateway",
      "dataservices",
    ]);
  });
});
