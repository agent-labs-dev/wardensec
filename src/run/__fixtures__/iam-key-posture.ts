import type { ManagedPolicyDetail } from "@aws-sdk/client-iam";
import { ROOT_REPORT_USER } from "../../collectors/aws/iam.js";
import type { RunClock } from "./estate.js";
import type { installCollectorMocks } from "./estate-collectors.js";

// The report's real columns, last-use included: alice signs in and svc-api's key is used the hour before each run, as
// GetAccessKeyLastUsed says below, and the columns a credential never had say N/A (V-041 reads both).
export const POSTURE_KEY_DATE = "2026-01-01T00:00:00Z";
export interface IamKeyPostureFixture {
  policies: readonly object[];
  groupList?: unknown;
  unreadAttachment?: boolean;
  groupPolicy?: { document: object; versionMatches?: boolean };
  userPath?: string;
  userArnName?: string;
  reportUserName?: string;
  keyDateInput?: string;
  keyUserName?: string;
  reportUnusedSlotDate?: string;
  org?: NonNullable<Parameters<typeof installCollectorMocks>[1]>["iamPostureOrg"];
  generatedHoursAgo?: number;
  userCreated?: string;
  keyCreated?: string;
  reportKeyDate?: string;
}

export function credentialReportCsv(clock: RunClock, hub: string, posture?: IamKeyPostureFixture): string {
  const recent = new Date(clock.now() - 3600_000).toISOString();
  const rows = [
    "user,arn,user_creation_time,password_enabled,password_last_used,mfa_active,access_key_1_active,access_key_1_last_used_date,access_key_2_active,access_key_2_last_used_date,access_key_1_last_rotated,access_key_2_last_rotated",
    `${ROOT_REPORT_USER},arn:aws:iam::${hub}:root,2020-01-01T00:00:00+00:00,not_supported,N/A,true,false,N/A,false,N/A,N/A,N/A`,
    `${posture?.reportUserName ?? "svc-api"},arn:aws:iam::${hub}:user${posture?.userPath ?? "/"}${posture?.userArnName ?? "svc-api"},2021-01-01T00:00:00+00:00,false,N/A,false,true,${recent},false,N/A,${posture?.reportKeyDate ?? POSTURE_KEY_DATE},${posture?.reportUnusedSlotDate ?? "N/A"}`,
    `alice,arn:aws:iam::${hub}:user/alice,2021-06-01T00:00:00+00:00,true,${recent},true,false,N/A,false,N/A,N/A,N/A`,
    "",
  ];
  return rows.join("\n");
}

export function postureGroupPolicy(
  posture: IamKeyPostureFixture | undefined,
  policyArn: string,
): ManagedPolicyDetail[] {
  return posture?.groupPolicy === undefined
    ? []
    : [
        {
          PolicyName: "fixture-posture",
          PolicyId: "ANPAEXAMPLE0000000020",
          Arn: policyArn,
          DefaultVersionId: "v2",
          PolicyVersionList: [
            {
              VersionId: posture.groupPolicy.versionMatches === false ? "v1" : "v2",
              IsDefaultVersion: true,
              Document: encodeURIComponent(JSON.stringify(posture.groupPolicy.document)),
            },
          ],
        },
      ];
}
