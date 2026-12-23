import { describe, expect, it } from "vitest";
import { ACCOUNT, OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import { type EventRecord, EventRecord as EventRecordSchema } from "../model/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import {
  attributeServiceLinked,
  type EventContext,
  linkEvents,
  normaliseCloudTrailRecord,
  SLR_ATTRIBUTION_MS,
} from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier } from "./ipclass.js";

// Intelligence: a principal under /aws-service-role/ is `slr`; a human call in the same account within 5 minutes that
// causes it is the call the event is judged as.
const keyed = keyedHasher();
const SLR = `arn:aws:iam::${ACCOUNT}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig`;
const T = "2026-09-08T03:00:00Z";
const plus = (s: number) => new Date(Date.parse(T) + s * 1000).toISOString();
let n = 0;

function ctx(): EventContext {
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(4) }),
    ipClass: IpClassifier.from(["198.51.100.0/24"], [], [], [], []),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [],
  };
}

function norm(identity: Record<string, unknown>, source: string, name: string, time: string, account = ACCOUNT) {
  n += 1;
  const r = normaliseCloudTrailRecord(
    {
      eventVersion: "1.08",
      userIdentity: { accountId: account, ...identity },
      eventTime: time,
      eventSource: source,
      eventName: name,
      awsRegion: "us-east-1",
      sourceIPAddress: identity.invokedBy ?? "198.51.100.7",
      userAgent: "aws-cli/2.15.0",
      requestParameters: {},
      eventID: `5b1c9e0a-1234-4abc-8def-${n.toString(16).padStart(12, "0")}`,
      readOnly: false,
      recipientAccountId: account,
    },
    ctx(),
  );
  if (!r.ok) throw new Error(r.detail);
  return r.record;
}

const slrSession = (account = ACCOUNT) => ({
  type: "AssumedRole",
  principalId: "AROASLR:config",
  arn: `arn:aws:sts::${account}:assumed-role/AWSServiceRoleForConfig/config`,
  invokedBy: "config.amazonaws.com",
  sessionContext: {
    sessionIssuer: { type: "Role", principalId: "AROASLR", arn: SLR.replace(ACCOUNT, account) },
    attributes: { creationDate: T, mfaAuthenticated: "false" },
  },
});
const human = { type: "IAMUser", principalId: "AIDAHUMAN", arn: `arn:aws:iam::${ACCOUNT}:user/dana` };
const deleteRule = (at: number, account = ACCOUNT) =>
  norm(slrSession(account), "config.amazonaws.com", "DeleteConfigRule", plus(at), account);
const cause = (name: string, at: number, identity: Record<string, unknown> = human) =>
  norm(identity, "securityhub.amazonaws.com", name, plus(at));

describe("service-linked role sessions", () => {
  it("marks a principal whose role sits under /aws-service-role/ as slr, and nothing else", () => {
    expect(deleteRule(0).principal.slr).toBe(true);
    expect(cause("UpdateStandardsControl", 0).principal.slr).toBeUndefined();
    const lookalike = norm(
      {
        type: "AssumedRole",
        principalId: "AROAX:s",
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/aws-service-role-ish/s`,
        sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/aws-service-role-ish` } },
      },
      "config.amazonaws.com",
      "DeleteConfigRule",
      T,
    );
    expect(lookalike.principal.slr).toBeUndefined();
  });

  it("attributes an slr DeleteConfigRule to the human Security Hub call in the same account within 5 minutes", () => {
    for (const name of ["UpdateStandardsControl", "BatchDisableStandards"]) {
      const h = cause(name, 0);
      const out = attributeServiceLinked([h, deleteRule(120)]);
      expect(out[1]?.caused_by, name).toBe(h.tid);
      expect(EventRecordSchema.safeParse(out[1]).success).toBe(true);
    }
    expect(SLR_ATTRIBUTION_MS).toBe(5 * 60_000);
  });

  it("picks the latest cause, and only one that came first", () => {
    const early = cause("UpdateStandardsControl", 0);
    const late = cause("BatchDisableStandards", 200);
    const after = cause("UpdateStandardsControl", 260);
    const out = attributeServiceLinked([after, deleteRule(240), late, early]);
    expect(out[1]?.caused_by).toBe(late.tid);
  });

  it("leaves it unattributed past 5 minutes, across accounts, from a service principal, or from a failed call", () => {
    const unattributed = (events: EventRecord[]) => attributeServiceLinked(events).at(-1)?.caused_by;
    expect(unattributed([cause("UpdateStandardsControl", 0), deleteRule(301)])).toBeUndefined();
    expect(unattributed([cause("UpdateStandardsControl", 0), deleteRule(60, OTHER_ACCOUNT)])).toBeUndefined();
    expect(unattributed([cause("UpdateStandardsControl", 0, slrSession()), deleteRule(60)])).toBeUndefined();
    const failed = { ...cause("UpdateStandardsControl", 0), error_code: "AccessDenied" };
    expect(unattributed([failed, deleteRule(60)])).toBeUndefined();
    // A call that does not cause a rule deletion is not a cause.
    expect(unattributed([cause("BatchUpdateFindings", 0), deleteRule(60)])).toBeUndefined();
  });

  it("never attributes a human's own DeleteConfigRule", () => {
    const own = norm(human, "config.amazonaws.com", "DeleteConfigRule", plus(60));
    expect(attributeServiceLinked([cause("UpdateStandardsControl", 0), own]).at(-1)?.caused_by).toBeUndefined();
  });

  it("is applied by linkEvents", () => {
    const c = cause("BatchDisableStandards", 0);
    expect(linkEvents([c, deleteRule(30)]).at(-1)?.caused_by).toBe(c.tid);
  });
});
