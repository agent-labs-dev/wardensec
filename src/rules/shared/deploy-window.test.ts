import { describe, expect, it } from "vitest";
import { installContextOf, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { keyed } from "../__fixtures__/deployment.js";
import { ACCOUNT, NOW, OTHER_ACCOUNT, REGION } from "../__fixtures__/estate.js";
import { fuseClockArn, ownFuseRotation, WINDOW_TAG_KEY } from "./deploy-window.js";

describe("deployment evidence retained by normalization", () => {
  it("recognizes only exact lease, attachment, stack and closure keys", () => {
    const prefix = "wardensec:window:";
    const id = "0123456789abcdef";
    for (const kind of [
      "gate",
      "retire",
      "admin",
      "targets:gate",
      "targets:retire",
      "targets:admin",
      "stack",
      "proof",
    ]) {
      const key = `${prefix}${kind}:${id}`;
      expect(WINDOW_TAG_KEY.test(key)).toBe(true);
      expect(WINDOW_TAG_KEY.test(key.slice(0, -1))).toBe(false);
      expect(WINDOW_TAG_KEY.test(`${key}0`)).toBe(false);
    }
    for (const kind of ["targets", "targets:stack", "targets:proof", "owner", "other"])
      expect(WINDOW_TAG_KEY.test(`${prefix}${kind}:${id}`)).toBe(false);
  });

  it.each(["Wardensec-Deploy-Fuse", "Wardensec-Deploy-Ecs-Fuse"])(
    "binds pruning to the exact hub clock and %s",
    (name) => {
      const issuer = { type: "Role", arn: fuseClockArn("aws", ACCOUNT) };
      const identity = {
        type: "AssumedRole",
        accountId: ACCOUNT,
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Applier-Fuse/clock`,
        sessionContext: { sessionIssuer: issuer },
      };
      const policyArn = `arn:aws:iam::${ACCOUNT}:policy/${name}`;
      const read = (over: Record<string, unknown> = {}) => {
        const r = normaliseCloudTrailRecord(
          {
            eventID: "04302000-1234-4abc-8def-0123456789ab",
            eventTime: NOW,
            awsRegion: REGION,
            eventSource: "iam.amazonaws.com",
            eventName: "DeletePolicyVersion",
            recipientAccountId: ACCOUNT,
            userIdentity: identity,
            requestParameters: { policyArn, versionId: "v12" },
            ...over,
          },
          {
            keyed,
            handles: new HandleTable(),
            ipClass: new IpClassifier([]),
            orgAccounts: new Set([ACCOUNT]),
            ...installContextOf("aws", ACCOUNT, [], "2", name.includes("-Ecs-") ? "ecs" : "eks"),
          },
        );
        if (!r.ok) throw new Error(r.detail);
        return r.record;
      };
      const valid = read();
      expect(ownFuseRotation(valid, ACCOUNT)).toBe(true);
      expect(ownFuseRotation(valid, OTHER_ACCOUNT)).toBe(false);
      expect(
        ownFuseRotation(
          { ...valid, event_name: "CreatePolicyVersion", request: { ...valid.request, setAsDefault: true } },
          ACCOUNT,
        ),
      ).toBe(false);
      for (const over of [
        { recipientAccountId: OTHER_ACCOUNT },
        { errorCode: "AccessDenied" },
        { eventSource: "other.amazonaws.com" },
        { eventName: "SetDefaultPolicyVersion" },
        { userIdentity: { ...identity, accountId: OTHER_ACCOUNT } },
        { userIdentity: { ...identity, sessionContext: {} } },
        { userIdentity: { ...identity, sessionContext: { sessionIssuer: { ...issuer, type: "User" } } } },
        { requestParameters: { policyArn, versionId: "default" } },
        { requestParameters: { policyArn: policyArn.replace(ACCOUNT, OTHER_ACCOUNT), versionId: "v12" } },
      ])
        expect(ownFuseRotation(read(over), ACCOUNT)).toBe(false);
    },
  );
});
