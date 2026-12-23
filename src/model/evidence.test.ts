import { describe, expect, it } from "vitest";
import { z } from "zod";
import { ACCOUNT, EID, evidence } from "./__fixtures__/samples.js";
import { EVIDENCE_KINDS, EvidenceKind, EvidenceRecord, eidFor, evidenceRecordOf, KIND_COLLECTOR } from "./evidence.js";
import { Eid } from "./primitives.js";

describe("EvidenceRecord", () => {
  it("parses a valid record", () => {
    expect(EvidenceRecord.parse(evidence())).toEqual(evidence());
  });

  it("lists the 113 kinds and maps each to a collector", () => {
    // 76 since added the flow sensor's egress shape (flow.egress_peer); 81 since added the five resource-policy kinds;
    // 84 since added the three software-inventory kinds; 86 since added the self-admission slice and the node claims
    // (eksaudit.self_admission,.node_identity); 92 since added the Config recorder and delivery channel
    // (config.recorder, config.delivery) to the 90 before it; 94 since added the CodeBuild project and stored source
    // credential (cicd.project, cicd.source_credential); 95 with AI-surface endpoint (ai.endpoint); 101 since added the
    // six Identity Center and Roles Anywhere kinds. 103 with secret and parameter (secretsmanager.secret,
    // ssm.parameter). 104 with Cognito user pool (cognito.pool); 105 with workload write (eksaudit.workload_write); 106
    // with CloudHSM cluster (cloudhsm.cluster); 107 with account contact (account.contact); 109 with volumes and
    // their region default (ec2.volume, ec2.ebs_defaults); 111 with the load balancer and the API Gateway API
    // (elb.load_balancer, apigw.api); 113 with the analyzer inventory and Config's regional state
    // (accessanalyzer.inventory, config.region).
    expect(EVIDENCE_KINDS).toHaveLength(113);
    expect(KIND_COLLECTOR["eksaudit.self_admission"]).toBe("eks-audit");
    expect(KIND_COLLECTOR["eksaudit.node_identity"]).toBe("eks-audit");
    expect(KIND_COLLECTOR["eksaudit.principal"]).toBe("eks-audit");
    for (const kind of EVIDENCE_KINDS) expect(kind in KIND_COLLECTOR).toBe(true);
    expect(KIND_COLLECTOR.canary).toBeNull();
    expect(KIND_COLLECTOR["iam.instance_profile"]).toBe("iam");
    expect(KIND_COLLECTOR["iam.group"]).toBe("iam");
    expect(KIND_COLLECTOR["cloudtrail.trail_bucket"]).toBe("cloudtrail-posture");
    expect(EvidenceKind.safeParse("aa.finding").success).toBe(false);
  });

  it("rejects unknown keys, unknown kinds and raw strings in untrusted", () => {
    expect(EvidenceRecord.safeParse({ ...evidence(), extra: 1 }).success).toBe(false);
    expect(EvidenceRecord.safeParse({ ...evidence(), kind: "iam.server_certificate" }).success).toBe(false);
    const raw = { ...evidence(), untrusted: { "material.UserName": "admin-backup" } };
    expect(EvidenceRecord.safeParse(raw).success).toBe(false);
  });

  it("rejects free text in allowlisted request params and bad hashes", () => {
    const e = evidence();
    e.source.request = { Filter: "User with spaces" };
    expect(EvidenceRecord.safeParse(e).success).toBe(false);
    expect(EvidenceRecord.safeParse({ ...evidence(), ahash: "abc" }).success).toBe(false);
  });

  it("derives stable eids", () => {
    expect(eidFor("iam.user", ACCOUNT, "global", "AIDAEXAMPLE0001")).toBe(EID);
    expect(Eid.safeParse(EID).success).toBe(true);
    expect(eidFor("iam.user", ACCOUNT, "global", "AIDAEXAMPLE0002")).not.toBe(EID);
  });

  it("narrows a record to one kind with typed attributes", () => {
    const User = evidenceRecordOf(
      "iam.user",
      z.object({ PasswordEnabled: z.boolean() }),
      z.record(z.string(), z.unknown()),
    );
    expect(User.safeParse(evidence()).success).toBe(true);
    expect(User.safeParse({ ...evidence(), kind: "iam.role" }).success).toBe(false);
    expect(User.safeParse({ ...evidence(), material: { PasswordEnabled: "yes" } }).success).toBe(false);
  });
});
