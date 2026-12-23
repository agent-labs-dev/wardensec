// The deploy pipeline at work: the identity the estate names as its deployer creating, widening and tagging what it
// owns, through CloudFormation. No catalogue mechanic names it; it is the everyday activity every rule that asks "who
// did this" must let pass.
import { ACCOUNT, doc, IDENTITY, REGION, trailRecord } from "../estate.js";
import type { BenignGenerator } from "../play.js";

const OWNER = "5e1f0000000000000000000000000000000000000000000000000000000000aa";
// CloudFormation calls on the stack role's behalf: AWS writes the service as the source address and the user agent.
const CLOUDFORMATION = "cloudformation.amazonaws.com";
const PIPELINE_IP = CLOUDFORMATION;
const IAC = CLOUDFORMATION;
const DEPLOYER = { ...IDENTITY.deployer, invokedBy: CLOUDFORMATION };

export const generator: BenignGenerator = {
  id: "deployer",
  mechanics: [],
  variants: [
    {
      id: "deployer.role-rollout",
      what: "The pipeline creates a workload role trusting EC2 and attaches the read-only managed policy to it",
      act(e, at, rand) {
        const when = at - 3 * 3600_000;
        const trust = doc([{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }]);
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: when,
            name: "CreateRole",
            source: "iam.amazonaws.com",
            identity: DEPLOYER,
            ip: PIPELINE_IP,
            agent: IAC,
            request: { roleName: "reports-worker", path: "/", assumeRolePolicyDocument: decodeURIComponent(trust) },
          }),
          trailRecord({
            id: rand.uuid(),
            at: when + 2_000,
            name: "AttachRolePolicy",
            source: "iam.amazonaws.com",
            identity: DEPLOYER,
            ip: PIPELINE_IP,
            agent: IAC,
            request: { roleName: "reports-worker", policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" },
          }),
        );
        e.roles.push({
          RoleName: "reports-worker",
          RoleId: "AROASELFPLAYREPORTS1",
          Arn: `arn:aws:iam::${ACCOUNT}:role/reports-worker`,
          Path: "/",
          CreateDate: new Date(when).toISOString(),
          AssumeRolePolicyDocument: trust,
          AttachedManagedPolicies: [
            { PolicyName: "ReadOnlyAccess", PolicyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" },
          ],
          RolePolicyList: [],
          InstanceProfileList: [],
        });
      },
    },
    {
      id: "deployer.private-bucket",
      what: "The pipeline creates a private bucket: public access block on, owner-enforced, versioned",
      act(e, at, rand) {
        const when = at - 2 * 3600_000;
        const bucket = "selfplay-reports-archive";
        const pab = {
          BlockPublicAcls: true,
          IgnorePublicAcls: true,
          BlockPublicPolicy: true,
          RestrictPublicBuckets: true,
        };
        for (const [i, [name, request]] of (
          [
            ["CreateBucket", { bucketName: bucket }],
            ["PutBucketPublicAccessBlock", { bucketName: bucket, PublicAccessBlockConfiguration: pab }],
            ["PutBucketVersioning", { bucketName: bucket, VersioningConfiguration: { Status: "Enabled" } }],
          ] as const
        ).entries()) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: when + i * 1_000,
              name,
              source: "s3.amazonaws.com",
              identity: DEPLOYER,
              ip: PIPELINE_IP,
              agent: IAC,
              request,
            }),
          );
        }
        e.buckets.push({
          listing: { Name: bucket, CreationDate: new Date(when).toISOString(), BucketRegion: REGION },
          public_access_block: pab,
          policy_status: { IsPublic: false },
          policy: null,
          ownership_controls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
          acl: {
            Owner: { ID: OWNER },
            Grants: [{ Grantee: { Type: "CanonicalUser", ID: OWNER }, Permission: "FULL_CONTROL" }],
          },
        });
      },
    },
  ],
};
