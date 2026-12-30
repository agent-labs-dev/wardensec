// V-015: a bucket opened to everyone: the account block relaxed, the bucket's own block removed and a bucket policy
// granting any principal GetObject (aws DT-01; the collection that follows is T1530).
import { REGION } from "../estate.js";
import type { Technique } from "../play.js";

const BUCKET = "selfplay-exports";
const OWNER_ID = "0f".repeat(32);

export const technique: Technique = {
  rule: "V-015",
  attck: [],
  variants: [
    {
      id: "V-015.bucket-opened-to-everyone",
      what: "The account block is relaxed and a bucket's policy grants everyone read, its own block removed",
      attck: [],
      act(e) {
        e.account_pab = {
          PublicAccessBlockConfiguration: {
            BlockPublicAcls: true,
            IgnorePublicAcls: true,
            BlockPublicPolicy: false,
            RestrictPublicBuckets: false,
          },
        };
        e.buckets.push({
          listing: { Name: BUCKET, CreationDate: "2026-04-01T00:00:00.000Z", BucketRegion: REGION },
          public_access_block: null,
          policy_status: { IsPublic: true },
          policy: JSON.stringify({
            Version: "2012-10-17",
            Statement: [
              {
                Sid: "PublicRead",
                Effect: "Allow",
                Principal: "*",
                Action: "s3:GetObject",
                Resource: `arn:aws:s3:::${BUCKET}/*`,
              },
            ],
          }),
          ownership_controls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
          acl: {
            Owner: { ID: OWNER_ID },
            Grants: [{ Grantee: { Type: "CanonicalUser", ID: OWNER_ID }, Permission: "FULL_CONTROL" }],
          },
        });
      },
      expect: [
        { rule: "V-015", title: "Bucket readable by anyone", min: "critical" },
        { rule: "V-015", title: "Bucket public access block not fully enabled", min: "high" },
      ],
    },
  ],
};
