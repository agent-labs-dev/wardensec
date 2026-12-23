import { describe, expect, it } from "vitest";
import type { CollectorId, CollectorReceipt, ReceiptStatus } from "../model/index.js";
import { MODELLED as MODELLED_AWS } from "./edges/aws.js";
import { MODELLED_K8S } from "./edges/k8s.js";
import {
  BUILDER_MODELLED,
  CERTAINTIES,
  GRANTED_BY,
  JEWEL_TYPES,
  jewelCompleteness,
  MECHANISM_IDS,
  type MechanismId,
  mechanismStatuses,
} from "./mechanisms.js";

// Mechanisms and per-jewel completeness.

const A = "111111111111";
function receipt(collector: CollectorId, status: ReceiptStatus = "OK", region = "us-east-1"): CollectorReceipt {
  return {
    collector,
    account: A,
    region,
    status,
    ...(status === "OK" ? {} : { reason: status === "SKIPPED" ? "ByPolicy" : "AccessDenied" }),
    pages: 1,
    next_token_exhausted: true,
    items: 1,
    bytes: 1,
    api_calls: 1,
    duration_ms: 1,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  } as CollectorReceipt;
}
const ALL_OK = (["iam", "orgs", "s3", "kms", "k8s", "eks", "ec2"] as const).map((c) => receipt(c));
const statusOf = (s: ReturnType<typeof mechanismStatuses>, id: MechanismId) => s.find((e) => e.id === id)?.status;

describe("the closed lists", () => {
  it("names every mechanism of the design table once, and the certainties", () => {
    expect(new Set(MECHANISM_IDS).size).toBe(MECHANISM_IDS.length);
    expect(MECHANISM_IDS).toHaveLength(26);
    expect(CERTAINTIES).toEqual(["proven", "conditional", "unknown"]);
    for (const m of [...MODELLED_AWS, ...MODELLED_K8S]) expect(MECHANISM_IDS).toContain(m);
    for (const t of JEWEL_TYPES) for (const m of GRANTED_BY[t]) expect(MECHANISM_IDS).toContain(m);
  });
});

describe("mechanismStatuses", () => {
  it("with every receipt OK: the builders' mechanisms are modeled, the rest as the design table says today", () => {
    const s = mechanismStatuses(ALL_OK);
    expect(s.map((e) => e.id)).toEqual([...MECHANISM_IDS]);
    for (const id of [
      "identity_policy",
      "trust_policy",
      "boundary",
      "s3_bucket_policy",
      "s3_acl",
      "kms_key_policy",
      "kms_grant",
      "k8s_rbac",
      "eks_access_entry",
      "aws_auth",
      "pod_identity",
      "irsa",
      "imds",
    ] as const)
      expect(statusOf(s, id)).toBe("modelled");
    // Read, but the graph step does not hand the evaluator organisation policies or build network edges yet.
    expect(statusOf(s, "scp")).toBe("read_not_modelled");
    expect(statusOf(s, "rcp")).toBe("read_not_modelled");
    expect(statusOf(s, "network")).toBe("read_not_modelled");
    for (const id of [
      "s3_access_point",
      "secretsmanager_policy",
      "lambda_policy",
      "sqs_policy",
      "sns_policy",
      "ecr_policy",
      "backup_vault_policy",
      "session_policy",
      "iam_roles_anywhere",
      "identity_center",
    ] as const)
      expect(statusOf(s, id)).toBe("not_read");
  });

  it("the resource-policy collector's receipts move its five mechanisms to modeled, each on its own", () => {
    const five = ["lambda_policy", "sqs_policy", "sns_policy", "ecr_policy", "backup_vault_policy"] as const;
    const withAll = [...ALL_OK, ...(["lambda", "sqs", "sns", "ecr", "backup"] as const).map((c) => receipt(c))];
    for (const id of five) expect(statusOf(mechanismStatuses(withAll), id)).toBe("modelled");
    expect(statusOf(mechanismStatuses(withAll), "secretsmanager_policy")).toBe("not_read");
    const ecrPartial = [...withAll, receipt("ecr", "PARTIAL", "eu-west-1")];
    expect(statusOf(mechanismStatuses(ecrPartial), "ecr_policy")).toBe("not_read");
    expect(statusOf(mechanismStatuses(ecrPartial), "sqs_policy")).toBe("modelled");
    for (const id of five) expect(BUILDER_MODELLED.has(id)).toBe(true);
  });

  it("SCPs and RCPs are modeled when the caller says the evaluator was given them", () => {
    const s = mechanismStatuses(ALL_OK, new Set([...BUILDER_MODELLED, "scp", "rcp"]));
    expect(statusOf(s, "scp")).toBe("modelled");
  });

  it("one receipt that is not OK, or no receipt at all, makes a mechanism not read", () => {
    const partial = [...ALL_OK, receipt("kms", "PARTIAL", "eu-west-1")];
    expect(statusOf(mechanismStatuses(partial), "kms_key_policy")).toBe("not_read");
    expect(statusOf(mechanismStatuses(partial), "identity_policy")).toBe("modelled");
    const noEks = ALL_OK.filter((r) => r.collector !== "eks");
    expect(statusOf(mechanismStatuses(noEks), "pod_identity")).toBe("not_read");
    expect(statusOf(mechanismStatuses(noEks), "k8s_rbac")).toBe("modelled");
    expect(mechanismStatuses([]).every((e) => e.status === "not_read")).toBe(true);
  });
});

describe("jewelCompleteness", () => {
  const ok = mechanismStatuses(ALL_OK);
  it("a KMS key is complete when its three mechanisms are modeled and the search was not capped", () => {
    expect(jewelCompleteness("kms_key", ok, false)).toEqual({ complete: true, reasons: [] });
    expect(jewelCompleteness("kms_key", ok, true)).toEqual({ complete: false, reasons: ["cap"] });
  });

  it("a secret can never be complete before the resource-policy collector", () => {
    expect(jewelCompleteness("secret", ok, false)).toEqual({ complete: false, reasons: ["secretsmanager_policy"] });
  });

  it("a principal names each unmodelled way in; a narrowing-only mechanism never blocks completeness", () => {
    const r = jewelCompleteness("principal", ok, false);
    expect(r.reasons).toEqual(["iam_roles_anywhere", "identity_center"]);
    for (const t of JEWEL_TYPES) {
      for (const narrowing of ["boundary", "scp", "rcp", "session_policy"] as const)
        expect(GRANTED_BY[t]).not.toContain(narrowing);
    }
  });

  it("a mechanism whose receipt failed makes the jewels it grants incomplete", () => {
    const s = mechanismStatuses([...ALL_OK, receipt("s3", "FAILED", "eu-west-1")]);
    expect(jewelCompleteness("s3_bucket", s, false).reasons).toEqual(["s3_bucket_policy", "s3_acl", "s3_access_point"]);
    expect(jewelCompleteness("kms_key", s, false).complete).toBe(true);
  });
});
