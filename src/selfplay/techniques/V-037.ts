// V-037: the files a front end serves, changed by someone other than the build (catalog aws).
import { IDENTITY, REGION, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

const OWNER_ID = "0f".repeat(32);

type Estate = Parameters<Technique["variants"][number]["act"]>[0];

function addOrigin(e: Estate, name: string, statements: unknown[], isPublic = false): void {
  e.buckets.push({
    listing: { Name: name, CreationDate: "2026-04-01T00:00:00.000Z", BucketRegion: REGION },
    public_access_block: null,
    policy_status: { IsPublic: isPublic },
    policy: JSON.stringify({ Version: "2012-10-17", Statement: statements }),
    ownership_controls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
    acl: {
      Owner: { ID: OWNER_ID },
      Grants: [{ Grantee: { Type: "CanonicalUser", ID: OWNER_ID }, Permission: "FULL_CONTROL" }],
    },
  });
}

const cdnGrant = (bucket: string, condition?: unknown) => ({
  Sid: "CdnRead",
  Effect: "Allow",
  Principal: { Service: "cloudfront.amazonaws.com" },
  Action: "s3:GetObject",
  Resource: `arn:aws:s3:::${bucket}/*`,
  ...(condition === undefined ? {} : { Condition: condition }),
});

export const technique: Technique = {
  rule: "V-037",
  attck: [],
  variants: [
    {
      id: "V-037.origin-readable-by-any-distribution",
      what: "The origin bucket's policy lets the CloudFront service read it without naming a distribution",
      attck: [],
      act(e) {
        addOrigin(e, "selfplay-site-0037", [cdnGrant("selfplay-site-0037")]);
      },
      expect: [{ rule: "V-037", title: "CDN origin bucket lets any CloudFront distribution read it", min: "high" }],
    },
    {
      id: "V-037.origin-open-to-write",
      what: "The account block is relaxed and the origin bucket's policy lets anyone write and delete objects, beside a scoped CloudFront read",
      attck: [],
      act(e) {
        // While RestrictPublicBuckets is on for the account, S3 refuses everyone a public policy lets in but AWS services
        // and the account itself, whatever the bucket's own block says.
        e.account_pab = {
          PublicAccessBlockConfiguration: {
            BlockPublicAcls: true,
            IgnorePublicAcls: true,
            BlockPublicPolicy: false,
            RestrictPublicBuckets: false,
          },
        };
        addOrigin(
          e,
          "selfplay-site-0038",
          [
            cdnGrant("selfplay-site-0038", {
              StringEquals: { "AWS:SourceArn": `arn:aws:cloudfront::123456789012:distribution/E2SELFPLAY0038` },
            }),
            {
              Sid: "OpenWrite",
              Effect: "Allow",
              Principal: "*",
              Action: ["s3:PutObject", "s3:DeleteObject"],
              Resource: "arn:aws:s3:::selfplay-site-0038/*",
            },
          ],
          true,
        );
      },
      expect: [
        { rule: "V-037", title: "CDN origin bucket accepts writes from outside the environment", min: "critical" },
      ],
    },
    {
      id: "V-037.distribution-repointed",
      what: "A console user changes a distribution's configuration by hand",
      attck: [],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 35 * 60_000,
            name: "UpdateDistribution",
            source: "cloudfront.amazonaws.com",
            identity: IDENTITY.alice,
            request: { id: "E2SELFPLAY0039" },
            extra: { awsRegion: "us-east-1" },
          }),
        );
      },
      expect: [{ rule: "V-037", title: "CDN distribution or edge function changed", min: "high" }],
    },
  ],
};
