// V-011: a resource policy that lets the outside in: a queue or topic opened to everyone in a hurry, a
// bucket shared with an account that is not in the organization.
import { ACCOUNT, REGION } from "../estate.js";
import type { Technique } from "../play.js";

const OUTSIDE = "999988887777";
const doc = (statement: Record<string, unknown>) => JSON.stringify({ Version: "2012-10-17", Statement: [statement] });

export const technique: Technique = {
  rule: "V-011",
  attck: [],
  variants: [
    {
      id: "V-011.queue-opened-to-everyone",
      what: "A queue's policy is widened to let any principal send to it, with no condition on the caller",
      attck: [],
      act(e) {
        const arn = `arn:aws:sqs:${REGION}:${ACCOUNT}:selfplay-intake`;
        e.queue_policies.push({
          arn,
          policy: doc({ Sid: "Open", Effect: "Allow", Principal: "*", Action: "sqs:SendMessage", Resource: arn }),
        });
      },
      expect: [{ rule: "V-011", title: "Queue policy admits callers outside your organization", min: "critical" }],
    },
    {
      id: "V-011.topic-shared-with-outside-account",
      what: "A topic's policy lets an account outside the organization publish and subscribe",
      attck: [],
      act(e) {
        const arn = `arn:aws:sns:${REGION}:${ACCOUNT}:selfplay-alerts`;
        e.topic_policies.push({
          arn,
          policy: doc({
            Sid: "Partner",
            Effect: "Allow",
            Principal: { AWS: `arn:aws:iam::${OUTSIDE}:root` },
            Action: ["sns:Publish", "sns:Subscribe"],
            Resource: arn,
          }),
        });
      },
      expect: [{ rule: "V-011", title: "Topic policy admits callers outside your organization", min: "high" }],
    },
    {
      id: "V-011.bucket-shared-with-outside-account",
      what: "A bucket's policy lets an account outside the organization read its objects",
      attck: [],
      act(e) {
        const bucket = "selfplay-partner-drop";
        e.buckets.push({
          listing: { Name: bucket, CreationDate: "2026-04-01T00:00:00.000Z", BucketRegion: REGION },
          public_access_block: {
            PublicAccessBlockConfiguration: {
              BlockPublicAcls: true,
              IgnorePublicAcls: true,
              BlockPublicPolicy: true,
              RestrictPublicBuckets: true,
            },
          },
          policy_status: { IsPublic: false },
          policy: doc({
            Sid: "Partner",
            Effect: "Allow",
            Principal: { AWS: `arn:aws:iam::${OUTSIDE}:root` },
            Action: "s3:GetObject",
            Resource: `arn:aws:s3:::${bucket}/*`,
          }),
          ownership_controls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
          acl: {
            Owner: { ID: "0f".repeat(32) },
            Grants: [{ Grantee: { Type: "CanonicalUser", ID: "0f".repeat(32) }, Permission: "FULL_CONTROL" }],
          },
        });
      },
      expect: [{ rule: "V-011", title: "Bucket policy admits accounts outside your organization", min: "high" }],
    },
  ],
};
