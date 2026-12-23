// Enabling a service or a standard (benign mechanic service-linked-role-creation): AWS creates the service's
// service-linked role, with a trust naming only the service, and the service then works through that role in every
// region it watches, from its own service address.

import type { Rand } from "../../testing/rng.js";
import { ACCOUNT, doc, IDENTITY, type RawEstate, trailRecord } from "../estate.js";
import type { BenignGenerator } from "../play.js";

const REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-central-1"];

interface Linked {
  service: string;
  role: string;
  role_id: string;
  policy: string;
  // What the service reads in each region once it runs.
  reads: readonly [name: string, source: string][];
}

const SECURITY_HUB: Linked = {
  service: "securityhub.amazonaws.com",
  role: "AWSServiceRoleForSecurityHub",
  role_id: "AROASELFPLAYSECHUB01",
  policy: "AWSSecurityHubServiceRolePolicy",
  reads: [
    ["DescribeConfigRules", "config.amazonaws.com"],
    ["GetEventSelectors", "cloudtrail.amazonaws.com"],
  ],
};

const CONFIG: Linked = {
  service: "config.amazonaws.com",
  role: "AWSServiceRoleForConfig",
  role_id: "AROASELFPLAYCONFIG01",
  policy: "AWS_ConfigRole",
  reads: [
    ["DescribeSecurityGroups", "ec2.amazonaws.com"],
    ["ListRoles", "iam.amazonaws.com"],
  ],
};

const AUTOSCALING: Linked = {
  service: "autoscaling.amazonaws.com",
  role: "AWSServiceRoleForAutoScaling",
  role_id: "AROASELFPLAYASG00001",
  policy: "AutoScalingServiceRolePolicy",
  reads: [["DescribeInstances", "ec2.amazonaws.com"]],
};

// The role's creation, as CloudTrail records it when the service makes it on the caller's behalf, and the role as
// GetAccountAuthorizationDetails lists it the next day.
function create(e: RawEstate, at: number, rand: Rand, l: Linked): void {
  const path = `/aws-service-role/${l.service}/`;
  const trust = doc([{ Effect: "Allow", Principal: { Service: l.service }, Action: "sts:AssumeRole" }]);
  const caller = { ...IDENTITY.alice, invokedBy: l.service };
  const request = { awsServiceName: l.service };
  e.trail.push(
    trailRecord({
      id: rand.uuid(),
      at,
      name: "CreateServiceLinkedRole",
      source: "iam.amazonaws.com",
      identity: caller,
      ip: l.service,
      agent: l.service,
      request,
    }),
    trailRecord({
      id: rand.uuid(),
      at: at + 1_000,
      name: "CreateRole",
      source: "iam.amazonaws.com",
      identity: caller,
      ip: l.service,
      agent: l.service,
      request: { roleName: l.role, path, assumeRolePolicyDocument: decodeURIComponent(trust) },
    }),
  );
  e.roles.push({
    RoleName: l.role,
    RoleId: l.role_id,
    Arn: `arn:aws:iam::${ACCOUNT}:role${path}${l.role}`,
    Path: path,
    CreateDate: new Date(at + 1_000).toISOString(),
    AssumeRolePolicyDocument: trust,
    AttachedManagedPolicies: [
      { PolicyName: l.policy, PolicyArn: `arn:aws:iam::aws:policy/aws-service-role/${l.policy}` },
    ],
    RolePolicyList: [],
    InstanceProfileList: [],
  });
}

// The service at work through its role: its reads in every region it watches, inside a minute.
function work(e: RawEstate, at: number, rand: Rand, l: Linked): void {
  const path = `/aws-service-role/${l.service}/`;
  const session = l.service.split(".")[0] as string;
  const identity = {
    type: "AssumedRole",
    principalId: `${l.role_id}:${session}`,
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${l.role}/${session}`,
    accountId: ACCOUNT,
    accessKeyId: `ASIA${l.role_id.slice(4)}`,
    sessionContext: {
      sessionIssuer: {
        type: "Role",
        principalId: l.role_id,
        arn: `arn:aws:iam::${ACCOUNT}:role${path}${l.role}`,
        accountId: ACCOUNT,
        userName: l.role,
      },
      attributes: { mfaAuthenticated: "false" },
    },
    invokedBy: l.service,
  };
  let n = 0;
  for (const region of REGIONS) {
    for (const [name, source] of l.reads) {
      e.trail.push(
        trailRecord({
          id: rand.uuid(),
          at: at + n++ * 4_000,
          name,
          source,
          identity,
          ip: l.service,
          agent: l.service,
          extra: { awsRegion: region, readOnly: true },
        }),
      );
    }
  }
}

function enable(e: RawEstate, at: number, rand: Rand, l: Linked, call: [name: string, source: string]): void {
  const when = at - 5 * 3600_000;
  e.trail.push(
    trailRecord({
      id: rand.uuid(),
      at: when,
      name: call[0],
      source: call[1],
      identity: IDENTITY.alice,
    }),
  );
  create(e, when + 2_000, rand, l);
  work(e, when + 600_000, rand, l);
}

export const generator: BenignGenerator = {
  id: "service-linked",
  mechanics: ["service-linked-role-creation"],
  variants: [
    {
      id: "service-linked.security-hub-standard",
      what: "An operator enables Security Hub and its foundational standard; the service reads six regions",
      act(e, at, rand) {
        enable(e, at, rand, SECURITY_HUB, ["EnableSecurityHub", "securityhub.amazonaws.com"]);
      },
    },
    {
      id: "service-linked.config-recorder",
      what: "An operator turns on the configuration recorder; the service records six regions",
      act(e, at, rand) {
        enable(e, at, rand, CONFIG, ["PutConfigurationRecorder", "config.amazonaws.com"]);
      },
    },
    {
      id: "service-linked.autoscaling-first-use",
      what: "The first auto scaling group is created; the service makes its role and checks the fleet",
      act(e, at, rand) {
        enable(e, at, rand, AUTOSCALING, ["CreateAutoScalingGroup", "autoscaling.amazonaws.com"]);
      },
    },
  ],
};
