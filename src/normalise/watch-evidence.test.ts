import { describe, expect, it } from "vitest";
import { ACCOUNT, OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier } from "./ipclass.js";

const keyed = keyedHasher();
const ALICE = `arn:aws:iam::${ACCOUNT}:user/alice`;

function ctx(): EventContext {
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(9) }),
    ipClass: IpClassifier.from([], [], [], [], []),
    orgAccounts: new Set([ACCOUNT]),
  };
}

function normalise(fields: Record<string, unknown>, c = ctx()) {
  const r = normaliseCloudTrailRecord(
    {
      eventID: "4b1c9e0a-1234-4abc-8def-0123456789ab",
      eventTime: "2026-09-08T03:12:08Z",
      eventSource: "iam.amazonaws.com",
      eventName: "ListUsers",
      awsRegion: "us-east-1",
      sourceIPAddress: "198.51.100.7",
      recipientAccountId: ACCOUNT,
      userIdentity: { type: "IAMUser", arn: ALICE, accountId: ACCOUNT },
      ...fields,
    },
    c,
  );
  if (!r.ok) throw new Error(r.detail);
  return r.record;
}

describe("CloudTrail identity and request evidence", () => {
  it("separates Identity Center users and stores when the event has no principal ARN", () => {
    const identityStoreArn = `arn:aws:identitystore::${ACCOUNT}:identitystore/d-1234567890`;
    const alice = "11111111-2222-4333-8444-555555555555";
    const bob = "1234567890-22222222-2222-4333-8444-555555555555";
    const c = ctx();
    const actor = (userId: string, store = identityStoreArn, arn?: string) =>
      normalise(
        {
          userIdentity: { type: "IdentityCenterUser", arn, onBehalfOf: { identityStoreArn: store, userId } },
        },
        c,
      ).principal;
    expect(actor(alice)).toEqual(actor(alice));
    expect(actor(alice).arn_h).not.toBe(actor(bob).arn_h);
    expect(actor(alice).handle).not.toBe(actor(bob).handle);
    expect(actor(alice).arn_h).not.toBe(actor(alice, identityStoreArn.replace(ACCOUNT, OTHER_ACCOUNT)).arn_h);
    expect(actor(alice, identityStoreArn, ALICE).arn_h).toBe(keyed(ALICE));
    expect(JSON.stringify(actor(alice))).not.toContain(alice);
    expect(c.handles.expand(actor(alice).handle)?.text).not.toContain(alice);
  });

  it("keys the archive detector and each finding separately without retaining raw targets", () => {
    const detectorId = "a".repeat(32);
    const findingIds = ["b".repeat(32), "c".repeat(32)];
    const record = normalise({
      eventName: "ArchiveFindings",
      eventSource: "guardduty.amazonaws.com",
      requestParameters: { detectorId, findingIds },
    });
    expect(record.request).toMatchObject({
      detectorId_h: keyed(detectorId),
      "findingIds.count": 2,
      "findingIds_h.0": keyed("b".repeat(32)),
      "findingIds_h.1": keyed("c".repeat(32)),
    });
    for (const id of [detectorId, ...findingIds]) expect(JSON.stringify(record.request)).not.toContain(id);
  });

  it("keeps missing console MFA evidence distinct from an explicit No", () => {
    const login = (MFAUsed?: string) =>
      normalise({
        eventName: "ConsoleLogin",
        eventSource: "signin.amazonaws.com",
        additionalEventData: { MFAUsed },
        responseElements: { ConsoleLogin: "Success" },
      }).request.MFAUsed;
    expect([login("Yes"), login("No"), login(), login("bad")]).toEqual(["Yes", "No", "Unknown", "Unknown"]);
  });
});
