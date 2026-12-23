import { describe, expect, it } from "vitest";
import { markerReason } from "../fieldpolicy/finding-value.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { baselineFinding, protectedInputs } from "./__fixtures__/finding-admission.js";
import { citeEvent, eventAhash } from "./build.js";
import { V043 } from "./core/V-043.js";

// eventAhash binds a suppression to an event citation (policy/bind.ts materialAhashOf): it must be the same
// across runs, and the side-table handles are re-seeded every run.

const ACCOUNT = "123456789012";
const keyed = keyedHasher();

function ctx(seed: number): EventContext {
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(seed) }),
    ipClass: new IpClassifier(["198.51.100.0/24"]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [],
  };
}

function raw(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    eventVersion: "1.09",
    userIdentity: {
      type: "IAMUser",
      principalId: "AIDAEXAMPLE0000000001",
      arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
      accountId: ACCOUNT,
      accessKeyId: "AKIAALICE00000000001",
      userName: "alice",
    },
    eventTime: "2026-09-08T03:12:08Z",
    eventSource: "iam.amazonaws.com",
    eventName: "CreateAccessKey",
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.7",
    userAgent: "aws-cli/2.15.0 Python/3.11.6 Linux/5.15.0 exe/x86_64.ubuntu.22 prompt/off",
    requestParameters: { userName: "bob" },
    responseElements: {
      accessKey: { accessKeyId: "AKIABOB0000000000002", status: "Active", userName: "bob", createDate: "x" },
    },
    requestID: "11111111-2222-3333-4444-555555555555",
    eventID: "0123abcd-1111-4222-8333-444444444444",
    readOnly: false,
    resources: [{ accountId: ACCOUNT, type: "AWS::IAM::User", ARN: `arn:aws:iam::${ACCOUNT}:user/bob` }],
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCOUNT,
    ...over,
  };
}

function normalise(record: Record<string, unknown>, seed: number) {
  const r = normaliseCloudTrailRecord(record, ctx(seed));
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  return r.record;
}

describe("eventAhash", () => {
  it("is the same for one record normalised under two handle tables, and differs when the record differs", () => {
    const a = normalise(raw(), 1);
    const b = normalise(raw(), 99);
    // The handles moved: principal, resource and the handle-valued request entry.
    expect(a.principal.handle).not.toBe(b.principal.handle);
    expect(a.resources[0]?.handle).not.toBe(b.resources[0]?.handle);
    expect(a.request.userName).not.toBe(b.request.userName);
    expect(eventAhash(a)).toBe(eventAhash(b));
    expect(citeEvent(a, ["event_name"]).ahash_at_eval).toBe(citeEvent(b, ["event_name"]).ahash_at_eval);
    // Content that is not a handle still counts.
    const denied = normalise(raw({ errorCode: "AccessDenied" }), 1);
    expect(eventAhash(denied)).not.toBe(eventAhash(a));
    const other = normalise(raw({ eventName: "DeleteAccessKey" }), 1);
    expect(eventAhash(other)).not.toBe(eventAhash(a));
    expect(eventAhash(a)).toMatch(/^[0-9a-f]{64}$/);
  });
});

it.each(protectedInputs)("binds the admitted baseline value to the stored and recomputed finding identity", (raw) => {
  const f = baselineFinding(raw);
  expect(JSON.stringify(f)).not.toContain(raw);
  expect(markerReason(String(f.facts.value))).toBe(raw === protectedInputs[0] ? "secret" : "instruction");
  expect(V043.fingerprint(f)).toBe(f.fingerprint);
  expect(baselineFinding(raw).finding_id).toBe(f.finding_id);
  expect(baselineFinding(raw, keyedHasher("other install")).finding_id).not.toBe(f.finding_id);
  expect(baselineFinding(`${raw}2`).finding_id).not.toBe(f.finding_id);
  expect(baselineFinding(String(f.facts.value)).fingerprint).not.toBe(f.fingerprint);
});
