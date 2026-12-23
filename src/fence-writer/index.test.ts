import { describe, expect, it } from "vitest";
import { AwsError, type AwsErrorKind } from "../awslite/http.js";
import { FENCE_DOCUMENT, FENCE_RECOVERY_TAG, FENCE_TAG, fencePolicyArn } from "../verifier/actions/fence.js";
import { parseWriterRequest, protectedFromEnvironment, runFenceWriter, type WriterIam } from "./index.js";

const ACCOUNT = "444455556666";
const ACT12 = "1c154ab822a1";
const NOW = 1_800_000_000_000;

function world(kind: "role" | "user") {
  const arn = `arn:aws:iam::${ACCOUNT}:${kind}/app/orders`;
  const id = kind === "role" ? "AROAEXAMPLE000000001" : "AIDAEXAMPLE000000001";
  const policy_arn = fencePolicyArn(arn, "abcdefgh");
  const request = { op: "write", principal_arn: arn, principal_id: id, policy_arn, act12: ACT12, write_until_ms: null };
  const state = {
    attached: new Set<string>(),
    tags: new Map([[FENCE_TAG, ACT12]]),
    error: null as AwsError | null,
    gone: false,
    arn,
    id,
    now: NOW,
    document: JSON.stringify(FENCE_DOCUMENT),
    propagation: 0,
    calls: [] as string[],
  };
  const identity = () => {
    if (state.gone) throw error("NoSuchEntity", "not_found");
    return { arn: state.arn, roleId: state.id, userId: state.id };
  };
  const list = async () => ({
    items: state.propagation-- > 0 ? [] : [...state.attached].map((policyArn) => ({ policyArn })),
    next: null,
  });
  const tags = async () => ({ items: [...state.tags].map(([key, value]) => ({ key, value })), next: null });
  const change = (op: "attach" | "detach", noun: string) => (_name: string, policy: string) => {
    state.calls.push(`${op} ${noun}`);
    if (state.error !== null) return Promise.reject(state.error);
    if (op === "attach") state.attached.add(policy);
    else state.attached.delete(policy);
    return Promise.resolve({ requestId: `${op}-request` });
  };
  const iam: WriterIam = {
    getRole: async () => identity(),
    getUser: async () => identity(),
    getPolicy: async () => ({ defaultVersionId: "v1" }),
    getPolicyVersion: async () => ({ document: state.document }),
    attachRolePolicy: change("attach", "role"),
    attachUserPolicy: change("attach", "user"),
    detachRolePolicy: change("detach", "role"),
    detachUserPolicy: change("detach", "user"),
    listAttachedRolePolicies: list,
    listAttachedUserPolicies: list,
    listRoleTags: tags,
    listUserTags: tags,
  };
  const context = {
    install: "abcdefgh",
    account: ACCOUNT,
    iam,
    protected: [] as string[],
    now: () => state.now,
    sleep: () => Promise.resolve(),
  };
  return { state, request, context, policy_arn };
}

function error(code: string, kind: AwsErrorKind) {
  return new AwsError("iam", "op", kind, 400, code, null);
}

describe.each(["role", "user"] as const)("the managed policy writer on a %s", (kind) => {
  it("attaches only its policy, reads it back, and detaches via signed recovery", async () => {
    const { state, request, context, policy_arn } = world(kind);
    state.propagation = 3;
    expect(await runFenceWriter(request, context)).toEqual({ outcome: "ok", policy_arn, request_id: "attach-request" });
    expect(await runFenceWriter(request, context)).toEqual({ outcome: "already", policy_arn });
    const remove = { ...request, op: "remove" };
    expect(await runFenceWriter(remove, context)).toMatchObject({ outcome: "refused", code: "schema" });
    expect(await runFenceWriter(remove, context, true)).toMatchObject({ outcome: "refused", code: "not_held" });
    state.tags.set(FENCE_RECOVERY_TAG, ACT12);
    state.tags.set(FENCE_TAG, "aaaaaaaaaaaa");
    expect(await runFenceWriter(remove, context, true)).toMatchObject({ outcome: "refused", code: "not_held" });
    state.tags.set(FENCE_TAG, ACT12);
    expect(await runFenceWriter(remove, context, true)).toEqual({
      outcome: "ok",
      policy_arn,
      request_id: "detach-request",
    });
    expect(await runFenceWriter(remove, context, true)).toEqual({ outcome: "already", policy_arn });
    expect(state.attached.size).toBe(0);
    expect(state.calls).toEqual([`attach ${kind}`, `detach ${kind}`]);
  });

  it("reports quota, authorization and vanished-target failures without an attachment", async () => {
    const { state, request, context } = world(kind);
    state.error = error("LimitExceeded", "conflict");
    expect(await runFenceWriter(request, context)).toEqual({ outcome: "refused", code: "FencePolicyQuota" });
    state.error = error("AccessDenied", "denied");
    expect(await runFenceWriter(request, context)).toEqual({ outcome: "refused", code: "FenceAttachDenied" });
    state.error = null;
    state.gone = true;
    expect(await runFenceWriter(request, context)).toEqual({ outcome: "refused", code: "TargetIdentityMissing" });
    expect(state.attached.size).toBe(0);
  });

  it("requires the same principal ID, act tag, open deadline and exact policy document", async () => {
    const { state, request, context } = world(kind);
    expect(await runFenceWriter({ ...request, write_until_ms: NOW }, context)).toMatchObject({
      code: "ForwardWindowClosed",
    });
    state.tags.clear();
    expect(await runFenceWriter(request, context)).toMatchObject({ code: "not_held" });
    state.tags.set(FENCE_TAG, ACT12);
    state.id = state.id.replace(/1$/, "2");
    expect(await runFenceWriter(request, context)).toMatchObject({ code: "TargetIdentityChanged" });
    state.id = request.principal_id;
    state.document = state.document.replace("Deny", "Allow");
    expect(await runFenceWriter(request, context)).toEqual({ outcome: "refused", code: "FencePolicyChanged" });
    expect(state.calls).toEqual([]);
  });

  it("leaves a lost or unconfirmed attachment retryable", async () => {
    const { state, request, context } = world(kind);
    state.error = error("Throttling", "throttled");
    await expect(runFenceWriter(request, context)).rejects.toMatchObject({ code: "Throttling" });
    state.error = null;
    state.propagation = 99;
    expect(await runFenceWriter(request, context)).toMatchObject({ outcome: "unconfirmed" });
    expect(state.attached.size).toBe(1);
    state.propagation = 0;
    expect(await runFenceWriter(request, context)).toMatchObject({ outcome: "already" });
  });
});

describe("writer admission", () => {
  it("rejects the old wire shape, substituted policies and extra fields", async () => {
    const { request, context } = world("role");
    for (const candidate of [
      { ...request, revoke_before: "2026-10-19T03:00:00Z", addresses: [] },
      { ...request, document: "{}" },
      { ...request, policy_arn: `${request.policy_arn}-Copy` },
      { ...request, policy_arn: request.policy_arn.replace(ACCOUNT, "222233334444") },
      { ...request, principal_id: undefined },
    ]) {
      expect(parseWriterRequest(candidate)).toBeNull();
      expect(await runFenceWriter(candidate, context)).toEqual({ outcome: "refused", code: "schema" });
    }
  });

  it("never touches a fence policy that a previous install retained", async () => {
    const { request, context, state } = world("role");
    const old = fencePolicyArn(request.principal_arn, "bcdefghi");
    state.attached.add(old);
    expect(await runFenceWriter({ ...request, policy_arn: old }, context)).toMatchObject({
      code: "FencePolicyUnavailable",
    });
    expect(await runFenceWriter({ ...request, op: "remove", policy_arn: old }, context, true)).toMatchObject({
      code: "FencePolicyUnavailable",
    });
    expect(state.calls).toEqual([]);
    expect(await runFenceWriter(request, context)).toMatchObject({ outcome: "ok" });
    state.tags.set(FENCE_RECOVERY_TAG, ACT12);
    expect(await runFenceWriter({ ...request, op: "remove" }, context, true)).toMatchObject({ outcome: "ok" });
    expect(state.attached).toEqual(new Set([old]));
  });

  it("protects Warden, break-glass names, service-linked and Identity Center roles and other accounts", async () => {
    const { state, request, context } = world("role");
    context.protected.push(`arn:aws:iam::${ACCOUNT}:role/recovery/BreakGlass`);
    for (const [target, code] of [
      [`arn:aws:iam::${ACCOUNT}:role/OrganizationAccountAccessRole`, "protected_principal"],
      [`arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, "protected_principal"],
      [`arn:aws:iam::${ACCOUNT}:role/other/breakglass`, "protected_principal"],
      [`arn:aws:iam::${ACCOUNT}:role/aws-service-role/eks.amazonaws.com/service`, "protected_principal"],
      [`arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/admin`, "identity_center"],
      ["arn:aws:iam::222233334444:role/Customer", "other_account"],
    ] as const) {
      expect(
        await runFenceWriter(
          { ...request, principal_arn: target, policy_arn: fencePolicyArn(target, "abcdefgh") },
          context,
        ),
      ).toMatchObject({ outcome: "refused", code });
    }
    expect(state.calls).toEqual([]);
    expect(protectedFromEnvironment({ WD_PROTECTED_PRINCIPALS: context.protected[0] })).toEqual(context.protected);
    expect(() => protectedFromEnvironment({ WD_PROTECTED_PRINCIPALS: "role/*" })).toThrow();
  });
});
