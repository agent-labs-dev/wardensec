import { expect, it } from "vitest";
import { Allowlists, type EventRecord, PolicyFile, type Tid } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type EventObservation, normaliseCloudTrailRecord } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { projectEventPolicy } from "./event-policy.js";

// The signed networks are applied after the calls are read. An address in one of them is the estate's own only when it
// came over the internet or through the estate's own VPC endpoint: whoever owns another endpoint picks its addresses.

const ACCOUNT = "123456789012";
const OUTSIDE = "444455556666";
const SIGNED = ["198.51.100.0/24", "10.20.0.0/16"];

function project(sourceIPAddress: string, vpcEndpointId?: string, vpcEndpointAccountId?: string) {
  const observations = new Map<Tid, EventObservation | null>();
  const read = normaliseCloudTrailRecord(
    {
      eventVersion: "1.09",
      eventID: "7d2e3f40-5162-4a73-8c84-000000000001",
      eventTime: "2026-09-01T12:00:00Z",
      eventName: "ListBuckets",
      eventSource: "s3.amazonaws.com",
      awsRegion: "us-east-1",
      readOnly: true,
      sourceIPAddress,
      userAgent: "aws-cli/2.17.0",
      recipientAccountId: ACCOUNT,
      userIdentity: {
        type: "IAMUser",
        principalId: "AIDAEXAMPLEUSER000001",
        arn: `arn:aws:iam::${ACCOUNT}:user/ana`,
        accountId: ACCOUNT,
        accessKeyId: "AKIAEXAMPLEUSER00001",
      },
      ...(vpcEndpointId === undefined ? {} : { vpcEndpointId }),
      ...(vpcEndpointAccountId === undefined ? {} : { vpcEndpointAccountId }),
    },
    {
      keyed: keyedHasher(),
      handles: new HandleTable({ rng: seededRng(3) }),
      orgAccounts: new Set([ACCOUNT]),
      ipClass: IpClassifier.from(SIGNED, [], [], ["vpce-0listed"], [], [], [], [ACCOUNT]),
      observe: (tid, seen) => observations.set(tid, seen),
    },
  );
  if (!read.ok) throw new Error(read.detail);
  const config = { policy: PolicyFile.parse({}), allowlists: Allowlists.parse({}) };
  config.policy.network.org_egress_cidrs = SIGNED;
  // The preview reads the lists it is given, with no signature behind them.
  const [event] = projectEventPolicy({ eventObservations: observations, authority: null }, [read.record], config, true);
  return (event as EventRecord).src.ip_class;
}

it("never makes a signed address the estate's own when it came through somebody else's endpoint", () => {
  for (const ip of ["198.51.100.42", "10.20.3.4"]) {
    expect(project(ip, "vpce-0evil", OUTSIDE), ip).toBe("unknown");
    expect(project(ip, "vpce-0evil"), ip).toBe("unknown");
  }
});

it("keeps a signed address the estate's own over the internet and through its own endpoint", () => {
  for (const ip of ["198.51.100.42", "10.20.3.4"]) {
    expect(project(ip), ip).toBe("org_egress");
    expect(project(ip, "vpce-0listed"), ip).toBe("org_egress");
    expect(project(ip, "vpce-0replaced", ACCOUNT), ip).toBe("org_egress");
  }
});
