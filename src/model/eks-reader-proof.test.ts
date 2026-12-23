import { describe, expect, it } from "vitest";
import { readEksReaderProofs } from "./eks-reader-fields.js";
import { EksReaderProofs } from "./eks-reader-proof.js";

const proof = {
  installId: "abcdefgh",
  arn: "arn:aws:eks:us-east-1:111122223333:cluster/test",
  endpoint: "https://example.invalid",
  caSha256: "1".repeat(64),
  accessPlan: "2".repeat(64),
  roleUid: "role-1",
  bindingUid: "binding-1",
};

describe("the gate and scanner read the same EKS receipts", () => {
  it("preserves every field at the upper row bound", () => {
    const rows = Array.from({ length: 20 }, (_, i) => ({ ...proof, arn: proof.arn + i }));
    expect(readEksReaderProofs(rows)).toEqual(EksReaderProofs.parse(rows));
  });
  it("refuses unknown or missing fields, bad field values, duplicate clusters and excess rows", () => {
    const { bindingUid, ...missing } = proof;
    const invalid = [
      null,
      [missing],
      [{ ...proof, extra: bindingUid }],
      [{ ...proof, endpoint: "x".repeat(301) }],
      ...Object.keys(proof).map((key) => [{ ...proof, [key]: null }]),
      ...["installId", "arn", "caSha256", "accessPlan", "roleUid", "bindingUid"].map((key) => [
        { ...proof, [key]: "!" },
      ]),
      [proof, proof],
      Array.from({ length: 21 }, (_, i) => ({ ...proof, arn: proof.arn + i })),
    ];
    for (const rows of invalid) {
      expect(EksReaderProofs.safeParse(rows).success).toBe(false);
      expect(() => readEksReaderProofs(rows)).toThrow();
    }
  });
});
