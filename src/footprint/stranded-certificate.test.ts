import { describe, expect, it } from "vitest";
import { strandedCertificateLines, strandedCertificates } from "./stranded-certificate.js";

const CERT = "arn:aws:acm:eu-west-1:123456789012:certificate/01234567-89ab-cdef-0123-456789abcdef";
const TYPE = "AWS::CertificateManager::Certificate";

describe("a certificate CloudFormation could not delete", () => {
  it("is named when its last recorded state is a failure", () => {
    expect(
      strandedCertificates([
        { type: TYPE, status: "CREATE_IN_PROGRESS" },
        { type: TYPE, physicalId: CERT, status: "CREATE_FAILED" },
        { type: TYPE, physicalId: CERT, status: "DELETE_FAILED" },
      ]),
    ).toEqual([CERT]);
    expect(strandedCertificates([{ type: TYPE, physicalId: CERT, status: "CREATE_FAILED" }])).toEqual([CERT]);
  });

  it("is not named once deleted, while it stands as created, or when the id is no certificate ARN", () => {
    expect(
      strandedCertificates([
        { type: TYPE, physicalId: CERT, status: "CREATE_FAILED" },
        { type: TYPE, physicalId: CERT, status: "DELETE_COMPLETE" },
      ]),
    ).toEqual([]);
    expect(strandedCertificates([{ type: TYPE, physicalId: CERT, status: "CREATE_COMPLETE" }])).toEqual([]);
    expect(strandedCertificates([{ type: TYPE, physicalId: "Certificate", status: "CREATE_FAILED" }])).toEqual([]);
    expect(strandedCertificates([{ type: "AWS::S3::Bucket", physicalId: CERT, status: "DELETE_FAILED" }])).toEqual([]);
  });

  it("comes with the delete command in its own Region", () => {
    expect(strandedCertificateLines([CERT]).join("\n")).toContain(
      `aws acm delete-certificate --certificate-arn ${CERT} --region eu-west-1`,
    );
    expect(strandedCertificateLines([])).toEqual([]);
  });
});
