// Lane events and a rule context for the tests: CloudTrail records as EventBridge delivers them, admitted through the
// real intake (parseLaneMessage), so the rules see exactly what the drain hands them.

import { parseLaneMessage, type TrailEvent } from "../../event.js";
import type { LaneRuleContext } from "../lr-shared.js";

export const ACCT = "111122223333";
export const OTHER = "444455556666";
export const OUTSIDE = "999988887777";
export const T0 = Date.parse("2026-10-20T08:00:00Z");
export const SCOPE = {
  accounts: new Set([ACCT, OTHER]),
  regions: new Set([
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-central-1",
    "ap-south-1",
  ]),
};

let seq = 0;
export function uuid(n?: number): string {
  const v = n ?? ++seq;
  return `00000000-0000-4000-8000-${v.toString(16).padStart(12, "0")}`;
}

export const ROLE = (name: string, acct = ACCT) => ({
  type: "AssumedRole",
  principalId: `AROAEXAMPLE${name.length.toString().padStart(9, "0")}:s`,
  arn: `arn:aws:sts::${acct}:assumed-role/${name}/s`,
  accountId: acct,
  accessKeyId: `ASIA${name
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "")
    .padEnd(16, "0")
    .slice(0, 16)}`,
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      principalId: "AROAEXAMPLE000000001",
      arn: `arn:aws:iam::${acct}:role/${name}`,
      accountId: acct,
    },
    attributes: { mfaAuthenticated: "false" },
  },
});

export const USER = (name: string, key?: string, acct = ACCT) => ({
  type: "IAMUser",
  principalId: "AIDAEXAMPLE000000001",
  arn: `arn:aws:iam::${acct}:user/${name}`,
  accountId: acct,
  ...(key === undefined ? {} : { accessKeyId: key }),
});

export interface Ev {
  name: string;
  source?: string;
  who?: Record<string, unknown>;
  rp?: unknown;
  re?: unknown;
  extra?: Record<string, unknown>;
  at?: number;
  region?: string;
  error?: string;
  readOnly?: boolean;
  id?: string;
  detailType?: string;
  account?: string;
}

/** The EventBridge message body SQS delivers for `e` (drain tests send it through a queue). */
export function messageBody(e: Ev): string {
  const account = e.account ?? ACCT;
  const region = e.region ?? "us-east-1";
  const detail: Record<string, unknown> = {
    eventVersion: "1.09",
    userIdentity: e.who ?? ROLE("Builder"),
    eventTime: new Date(e.at ?? T0).toISOString().replace(/\.\d{3}Z$/, "Z"),
    eventSource: e.source ?? "iam.amazonaws.com",
    eventName: e.name,
    awsRegion: region,
    sourceIPAddress: "198.51.100.7",
    userAgent: "aws-cli/2",
    readOnly: e.readOnly ?? false,
    eventCategory: "Management",
    eventID: e.id ?? uuid(),
    eventType: "AwsApiCall",
    recipientAccountId: account,
    ...(e.rp === undefined ? {} : { requestParameters: e.rp }),
    ...(e.re === undefined ? {} : { responseElements: e.re }),
    ...(e.error === undefined ? {} : { errorCode: e.error }),
    ...(e.extra ?? {}),
  };
  return JSON.stringify({
    version: "0",
    id: "a1b2c3d4-0000-4000-8000-000000000001",
    "detail-type": e.detailType ?? "AWS API Call via CloudTrail",
    source: `aws.${(e.source ?? "iam.amazonaws.com").split(".")[0]}`,
    account,
    time: "2026-10-20T08:00:01Z",
    region,
    resources: [],
    detail,
  });
}

export function event(e: Ev): TrailEvent {
  const p = parseLaneMessage(messageBody(e), SCOPE);
  if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
  return p.event;
}

export function context(over: Partial<LaneRuleContext> = {}): LaneRuleContext {
  return {
    estateAccounts: new Set([ACCT, OTHER]),
    ownPrincipalArns: new Set([
      `arn:aws:iam::${ACCT}:role/Wardensec-Scanner`,
      `arn:aws:iam::${ACCT}:role/Wardensec-Deploy`,
    ]),
    defendRoleArns: new Set([`arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`]),
    installerArns: new Set([`arn:aws:iam::${ACCT}:role/Admin`]),
    ownResourceArns: new Set([`arn:aws:sqs:us-east-1:${ACCT}:lane-queue-x`]),
    embers: null,
    now: () => T0,
    ...over,
  };
}
