import { z } from "zod";
import { collectPages } from "../awslite/protocol.js";
import type { AwsCallOptions } from "./aws-call.js";
import {
  attachmentRecord,
  CLOCK_SKEW_SECONDS,
  DEPLOY_ROLE_NAME,
  WINDOW_TAG_PREFIX,
  WindowDiagnostic,
} from "./deploy-window.js";

const TrailPage = z.object({
  Events: z.array(z.object({ CloudTrailEvent: z.string() })),
  NextToken: z.string().min(1).optional(),
});
const AuditEvent = z.object({
  eventID: z.string(),
  eventName: z.string(),
  eventSource: z.string(),
  eventTime: z.iso.datetime(),
  recipientAccountId: z.string(),
  errorCode: z.string().optional(),
  userIdentity: z.object({ principalId: z.string().optional(), accessKeyId: z.string().optional() }),
  requestParameters: z
    .object({
      roleName: z.string().optional(),
      policyArn: z.string().optional(),
      tags: z.array(z.object({ key: z.string(), value: z.string() })).optional(),
    })
    .nullish(),
});
export interface WindowAuditCaller {
  call<T>(
    service: "cloudtrail",
    action: "LookupEvents",
    input: Readonly<Record<string, unknown>>,
    output: z.ZodType<T>,
    opts?: AwsCallOptions,
  ): Promise<T>;
}

/** Read the IAM history attributable to the exact window receipt and original session. */
export async function readWindowAudit(
  aws: WindowAuditCaller,
  account: string,
  region: string,
  intent: { readonly key: string; readonly policies: readonly string[]; readonly started: number },
  end: number,
  lease: string,
  record: string,
  attached: readonly string[],
) {
  const events = await collectPages(
    async (token) => {
      const page = await aws.call(
        "cloudtrail",
        "LookupEvents",
        {
          LookupAttributes: [{ AttributeKey: "EventSource", AttributeValue: "iam.amazonaws.com" }],
          StartTime: new Date(intent.started - CLOCK_SKEW_SECONDS * 1000),
          EndTime: new Date(end),
          ...(token === null ? {} : { NextToken: token }),
        },
        TrailPage,
        { region },
      );
      return { items: page.Events, next: page.NextToken ?? null };
    },
    { maxPages: 20, maxItems: 1000 },
  );
  const roleEvents = events
    .map((row) => AuditEvent.parse(JSON.parse(row.CloudTrailEvent)))
    .filter(
      (row) =>
        row.eventSource === "iam.amazonaws.com" &&
        row.recipientAccountId === account &&
        row.requestParameters?.roleName === DEPLOY_ROLE_NAME,
    );
  const opens = roleEvents.filter(
    (row) =>
      row.eventName === "TagRole" &&
      row.errorCode === undefined &&
      row.requestParameters?.tags?.some(({ key, value }) => key === intent.key && value === "open") &&
      row.requestParameters.tags.some(
        ({ key, value }) => key === record && value === attachmentRecord(intent.policies),
      ) &&
      row.requestParameters.tags.some(({ key }) => key === lease),
  );
  const open = opens[0];
  if (opens.length !== 1 || !open?.userIdentity.accessKeyId || !open.userIdentity.principalId)
    throw new WindowDiagnostic("IAM audit did not identify one sender for the original receipt and lease");
  const writes = roleEvents.filter(
    (row) => row.eventTime >= open.eventTime && ["AttachRolePolicy", "DetachRolePolicy"].includes(row.eventName),
  );
  if (
    writes.some(
      (row) =>
        row.errorCode === undefined &&
        (row.userIdentity.accessKeyId !== open.userIdentity.accessKeyId ||
          row.userIdentity.principalId !== open.userIdentity.principalId ||
          !intent.policies.includes(row.requestParameters?.policyArn ?? "")),
    )
  )
    throw new WindowDiagnostic("IAM audit found a policy write outside the original sender and policy set");
  for (const arn of intent.policies) {
    const outcomes = writes.filter((row) => row.requestParameters?.policyArn === arn && row.errorCode === undefined);
    const attaches = outcomes.filter((row) => row.eventName === "AttachRolePolicy");
    if (attaches.length === 0) throw new WindowDiagnostic("IAM audit did not confirm every original attachment");
    if (
      !attached.includes(arn) &&
      !outcomes.some(
        (row) => row.eventName === "DetachRolePolicy" && attaches.every((prior) => prior.eventTime < row.eventTime),
      )
    )
      throw new WindowDiagnostic("IAM audit did not confirm why a temporary policy is absent");
  }
  const original = open.requestParameters?.tags ?? [];
  const markers = new Map(
    original.filter(({ key }) => key.startsWith(`${WINDOW_TAG_PREFIX}stack:`)).map(({ key, value }) => [key, value]),
  );
  for (const row of roleEvents) {
    if (
      row === open ||
      row.eventName !== "TagRole" ||
      row.errorCode !== undefined ||
      row.eventTime < open.eventTime ||
      row.userIdentity.accessKeyId !== open.userIdentity.accessKeyId ||
      row.userIdentity.principalId !== open.userIdentity.principalId ||
      !row.requestParameters?.tags?.some(({ key }) => key === lease)
    )
      continue;
    for (const { key, value } of row.requestParameters.tags) {
      if (!key.startsWith(`${WINDOW_TAG_PREFIX}stack:`)) continue;
      if (markers.has(key) && markers.get(key) !== value)
        throw new WindowDiagnostic("IAM audit found multiple values for the same operation marker");
      markers.set(key, value);
    }
  }
  return [...original.filter(({ key }) => !markers.has(key)), ...[...markers].map(([key, value]) => ({ key, value }))];
}
