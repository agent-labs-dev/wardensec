import type { TrailEvent } from "../trail-event.js";
import { ACCOUNT, HUB_ACCOUNT, HUB_ROLE_ARN, HUB_SESSION_NAME, PREV_RUN_ID, SPOKE_ROLE_ARN } from "./context.js";

export const ASSUME_ROLE_EVENT_ID = "4b1c9e0a-1234-4abc-8def-0123456789ab";
export const PREV_STARTED = "2026-09-07T06:00:00Z";
export const PREV_FINISHED = "2026-09-07T06:18:00Z";

// A readOnly:true AssumeRole as CloudTrail records it in the spoke account (must not filter ReadOnly). Shape follows
// the eventVersion 1.08 record; every identifier is synthetic.
export function assumeRoleEvent(overrides: Partial<TrailEvent> = {}): TrailEvent {
  return {
    eventVersion: "1.08",
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLEHUB000000:${HUB_SESSION_NAME}`,
      arn: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Wardensec-Hub-ReadOnly/${HUB_SESSION_NAME}`,
      accountId: HUB_ACCOUNT,
      accessKeyId: "ASIA" + "EXAMPLE000000001",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLEHUB000000",
          arn: HUB_ROLE_ARN,
          accountId: HUB_ACCOUNT,
          userName: "Wardensec-Hub-ReadOnly",
        },
        attributes: { creationDate: "2026-09-07T05:59:40Z", mfaAuthenticated: "false" },
      },
    },
    eventTime: "2026-09-07T06:02:11Z",
    eventSource: "sts.amazonaws.com",
    eventName: "AssumeRole",
    awsRegion: "eu-west-1",
    sourceIPAddress: "203.0.113.10",
    userAgent: `wardensec/0.1.0 run/${PREV_RUN_ID}`,
    requestParameters: {
      roleArn: SPOKE_ROLE_ARN,
      roleSessionName: `wardensec-${PREV_RUN_ID}`,
      sourceIdentity: `wardensec-run-${PREV_RUN_ID}`,
      externalId: "HIDDEN_DUE_TO_SECURITY_REASONS",
      durationSeconds: 3540,
    },
    responseElements: {
      credentials: {
        accessKeyId: "ASIA" + "EXAMPLE000000002",
        sessionToken: "IQoJb3JpZ2luX2VjEExampleExampleExampleExampleExampleExampleExample",
        expiration: "Sep 7, 2026, 7:01:11 AM",
      },
      assumedRoleUser: {
        assumedRoleId: `AROAEXAMPLESPOKE0000:wardensec-${PREV_RUN_ID}`,
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Spoke-ReadOnly/wardensec-${PREV_RUN_ID}`,
      },
      sourceIdentity: `wardensec-run-${PREV_RUN_ID}`,
    },
    requestID: "0f3b2e7c-aaaa-4bbb-8ccc-0123456789ab",
    eventID: ASSUME_ROLE_EVENT_ID,
    readOnly: true,
    resources: [{ accountId: ACCOUNT, type: "AWS::IAM::Role", ARN: SPOKE_ROLE_ARN }],
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCOUNT,
    eventCategory: "Management",
    ...overrides,
  };
}

// The same AssumeRole as the *trusting* account records it. To a spoke, the caller is a foreign principal: no session
// context at all, `type: "AWSAccount"`, and the hub's account and session name in `principalId`. This is what
// `LookupEvents` returns in the account queries, and requiring `sessionIssuer.arn` made unsatisfiable there — three
// spokes reported SUSPECT_ZERO every run against a footprint that was present.
export function spokeSideAssumeRoleEvent(overrides: Partial<TrailEvent> = {}): TrailEvent {
  return assumeRoleEvent({
    userIdentity: {
      type: "AWSAccount",
      principalId: `AROAEXAMPLEHUB000000:${HUB_SESSION_NAME}`,
      accountId: HUB_ACCOUNT,
    },
    ...overrides,
  });
}

// The LookupEvents row that carries the record above.
export function assumeRoleLookupRow(overrides: Partial<TrailEvent> = {}) {
  const detail = assumeRoleEvent(overrides);
  return {
    EventId: detail.eventID,
    EventName: detail.eventName,
    ReadOnly: "true",
    AccessKeyId: detail.userIdentity?.accessKeyId,
    EventTime: new Date(detail.eventTime),
    EventSource: detail.eventSource,
    Username: HUB_SESSION_NAME,
    Resources: [{ ResourceType: "AWS::IAM::Role", ResourceName: SPOKE_ROLE_ARN }],
    CloudTrailEvent: JSON.stringify(detail),
  };
}

// A generic management event row for family tests.
export function lookupRow(
  eventId: string,
  eventName: string,
  eventTime: string,
  extra: Partial<TrailEvent> = {},
): ReturnType<typeof assumeRoleLookupRow> {
  const detail: TrailEvent = {
    eventVersion: "1.08",
    eventID: eventId,
    eventName,
    eventTime,
    eventSource: "iam.amazonaws.com",
    awsRegion: "us-east-1",
    readOnly: false,
    userAgent: "aws-cli/2.17.0",
    userIdentity: { type: "IAMUser", accountId: ACCOUNT, arn: `arn:aws:iam::${ACCOUNT}:user/example` },
    requestParameters: { userName: "example" },
    ...extra,
  };
  return {
    EventId: eventId,
    EventName: eventName,
    ReadOnly: "false",
    AccessKeyId: "AKIA" + "EXAMPLE000000003",
    EventTime: new Date(eventTime),
    EventSource: detail.eventSource,
    Username: "example",
    Resources: [],
    CloudTrailEvent: JSON.stringify(detail),
  };
}
