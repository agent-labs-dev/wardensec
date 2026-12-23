import { describe, expect, it } from "vitest";
import { LaneWindow } from "../window.js";
import { ACCT, context, type Ev, event, T0, USER } from "./__fixtures__/lane.js";
import { evaluate, LANE_SEVERITY_BANDS } from "./index.js";
import { bucketVerdict } from "./lr-policy.js";
import { principalOf } from "./lr-shared.js";

const policyArn = `arn:aws:iam::${ACCT}:policy/example`;
const attach = { name: "AttachRolePolicy", rp: { roleName: "app", policyArn } };
const doc = (Action: string) => ({ Statement: [{ Effect: "Allow", Action, Resource: "*" }] });
const stage = (versionId: string, Action: string, setAsDefault = false) => ({
  name: "CreatePolicyVersion",
  rp: { policyArn, policyDocument: doc(Action), setAsDefault },
  re: { policyVersion: { versionId, isDefaultVersion: setAsDefault } },
});
const select = (versionId: string) => ({ name: "SetDefaultPolicyVersion", rp: { policyArn, versionId } });
const reason = (e: Ev, w = new LaneWindow()) => evaluate(event(e), w, context())[0]?.reason;

describe("live evidence", () => {
  it("attaches only the selected policy version, including after rollback and window carry", () => {
    const w = new LaneWindow();
    expect(reason(stage("v2", "s3:GetObject", true), w)).toBeUndefined();
    expect(reason(stage("v3", "*"), w)).toBeUndefined();
    expect(reason(attach, w)).toBeUndefined();
    expect(reason(select("v3"), w)).toBe("admin_version");
    expect(reason({ ...select("v2"), error: "AccessDenied" }, w)).toBeUndefined();
    const cycle = "20261020T080000Z-0a1b2c3d";
    const saved = LaneWindow.parse(w.serialise(cycle, T0), cycle, T0);
    if (!saved) throw Error("window did not round trip");
    expect(reason(attach, saved)).toBe("admin_customer_attached");
    expect(reason(select("v2"), saved)).toBeUndefined();
    expect(reason(attach, saved)).toBeUndefined();
    expect(reason(select("v9"), saved)).toBe("unread_document");
    expect(reason(attach, saved)).toBe("unread_document");
  });

  it("keeps the default document verdict when CreatePolicyVersion omits its response ID", () => {
    const w = new LaneWindow();
    const create = (policyDocument: unknown, setAsDefault = true) => ({
      name: "CreatePolicyVersion",
      rp: { policyArn, policyDocument, setAsDefault },
    });
    const deny = JSON.stringify({ Statement: [{ Effect: "Deny", Action: "*", Resource: "*" }] });
    expect(reason(stage("v2", "*", true), w)).toBe("admin_version");
    expect(reason(create(deny), w)).toBeUndefined();
    expect(reason(create(doc("*"), false), w)).toBeUndefined();
    expect(reason(attach, w)).toBeUndefined();
    expect(reason(select("v2"), w)).toBe("admin_version");
    expect(reason(attach, w)).toBe("admin_customer_attached");
    expect(reason(select("v3"), w)).toBe("unread_document");
    expect(reason(attach, w)).toBe("unread_document");
  });

  it("still reports administrative and unread defaults without a response ID on attachment", () => {
    const w = new LaneWindow();
    const rp = { policyArn, setAsDefault: true };
    expect(reason({ name: "CreatePolicyVersion", rp: { ...rp, policyDocument: doc("*") } }, w)).toBe("admin_version");
    expect(reason(attach, w)).toBe("admin_customer_attached");
    expect(reason({ name: "CreatePolicyVersion", rp }, w)).toBe("unread_document");
    expect(reason(attach, w)).toBe("unread_document");
  });

  it("an older selection arriving late cannot change the current default", () => {
    const w = new LaneWindow();
    reason(stage("v2", "*"), w);
    reason({ ...stage("v3", "s3:GetObject", true), at: T0 + 10000 }, w);
    reason(select("v2"), w);
    expect(reason({ ...attach, at: T0 + 20000 }, w)).toBeUndefined();
  });

  it("keeps restricted and unreadable bucket policies and block edits distinct from public grants", () => {
    const s3 = (name: string, rp?: unknown) => reason({ name, source: "s3.amazonaws.com", rp });
    const allow = { Effect: "Allow", Action: "s3:GetObject", Principal: "*", Resource: "arn:aws:s3:::example/*" };
    const restricted = { ...allow, Condition: { StringEquals: { "aws:PrincipalOrgID": "o-abcdefghij" } } };
    const verify = "policy_or_block_change_requiring_verification";
    expect(bucketVerdict({ Statement: [restricted] }, context().estateAccounts)).toBe("scoped");
    const wildcard = { ...allow, Condition: { StringLike: { "aws:PrincipalOrgID": "o-*" } } };
    expect(bucketVerdict({ Statement: [wildcard] }, context().estateAccounts)).toBe("verify");
    expect(s3("PutBucketPolicy", { bucketPolicy: { Statement: [restricted] } })).toBe(verify);
    expect(s3("PutBucketPolicy", { bucketPolicy: { Statement: [restricted, allow] } })).toBe("bucket_opened");
    expect(s3("PutBucketPolicy", { bucketPolicy: "unreadable" })).toBe(verify);
    expect(s3("PutBucketPolicy")).toBe(verify);
    expect(s3("PutBucketPolicy", { bucketPolicy: { Statement: [{ ...allow, Effect: "Deny" }] } })).toBeUndefined();
    expect(s3("DeleteBucketPublicAccessBlock")).toBe(verify);
    expect(s3("PutAccountPublicAccessBlock", { PublicAccessBlockConfiguration: { BlockPublicPolicy: false } })).toBe(
      verify,
    );
  });

  it("requires an explicit No on a successful IAM login and still monitors root attempts", () => {
    const login = {
      name: "ConsoleLogin",
      source: "signin.amazonaws.com",
      who: USER("alice"),
      re: { ConsoleLogin: "Success" },
    };
    expect(reason(login)).toBeUndefined();
    expect(
      reason({ ...login, extra: { additionalEventData: { MFAUsed: "No" }, errorMessage: "Failed authentication" } }),
    ).toBeUndefined();
    expect(reason({ ...login, extra: { additionalEventData: { MFAUsed: "Yes" } } })).toBeUndefined();
    expect(reason({ ...login, extra: { additionalEventData: { MFAUsed: "No" } } })).toBe("console_no_mfa");
    expect(reason({ ...login, who: { type: "Root" }, re: { ConsoleLogin: "Failure" } })).toBe("root_activity");
  });

  it("keeps separate Identity Center callers without recording their identifiers", () => {
    const actor = (userId: string, store = "d-1234567890") =>
      principalOf(
        event({
          name: "ListUsers",
          who: {
            type: "IdentityCenterUser",
            onBehalfOf: { userId, identityStoreArn: `arn:aws:identitystore::${ACCT}:identitystore/${store}` },
          },
        }),
      );
    const alice = "11111111-2222-4333-8444-555555555555";
    const bob = "22222222-2222-4333-8444-555555555555";
    expect(actor(alice)).toBeTruthy();
    expect(actor(alice)).not.toContain(alice);
    expect(actor(alice)).toBe(actor(alice));
    expect(actor(alice)).not.toBe(actor(bob));
    expect(actor(alice)).not.toBe(actor(alice, "d-1234567891"));
    expect(actor("bad")).toBeNull();
  });

  it("declares the informational and critical self-protection grades", () => {
    expect(LANE_SEVERITY_BANDS["LR-11"]).toEqual(["info", "critical"]);
  });
});
