import { DescribeAccessEntryCommand, EKSClient, ListAccessEntriesCommand } from "@aws-sdk/client-eks";
import { AwsStub } from "aws-sdk-client-mock";
import { accessEntryFixture } from "../../collectors/aws/__fixtures__/eks.js";
import { CLUSTER, HOME_REGION, HUB, makeOfflineEstate, PLANT } from "./estate.js";
import { WEAK_INSTANCE_ID } from "./estate-collectors.js";
import { type LiveRunOptions, liveRun } from "./live-runs.js";
import { defaults, sdkReplies } from "./s3-predicates.js";

export const POD_UID = "44000000-0000-4000-8000-000000000001";
export const ENTRY_ARN = `arn:aws:eks:${HOME_REGION}:${HUB}:access-entry/${CLUSTER}/role/${HUB}/incident-admin/00000000-0000-4000-8000-00000000000a`;

export async function targetScan(deps: LiveRunOptions["deps"] = {}) {
  const estate = makeOfflineEstate();
  await liveRun(estate, 1);
  estate.clock.advance(60 * 60 * 1000);
  estate.scenario.plants = true;
  estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60 * 1000).toISOString();
  const app = `arn:aws:iam::${HUB}:role/app-role`;
  const call = {
    eventVersion: "1.09",
    eventTime: estate.scenario.planted_at,
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: "203.0.113.55",
    recipientAccountId: HUB,
  };
  estate.scenario.history = [
    {
      ...call,
      eventID: "ca00cafe-0000-4000-8000-000000000001",
      eventName: "PutRolePolicy",
      eventSource: "iam.amazonaws.com",
      userIdentity: {
        type: "AssumedRole",
        accountId: HUB,
        principalId: `AROAEXAMPLE0000000009:${WEAK_INSTANCE_ID}`,
        arn: `arn:aws:sts::${HUB}:assumed-role/app-role/${WEAK_INSTANCE_ID}`,
        sessionContext: {
          ec2RoleDelivery: "2.0",
          sessionIssuer: {
            type: "Role",
            accountId: HUB,
            arn: app,
            userName: "app-role",
            principalId: "AROAEXAMPLE0000000009",
          },
        },
      },
      requestParameters: { roleName: "workload-role" },
      responseElements: null,
    },
    {
      ...call,
      eventID: "ca00cafe-0000-4000-8000-000000000002",
      eventName: "UpdateAccessEntry",
      eventSource: "eks.amazonaws.com",
      userIdentity: { type: "IAMUser", accountId: HUB, arn: `arn:aws:iam::${HUB}:user/example` },
      requestParameters: {
        clusterName: CLUSTER,
        principalArn: PLANT.ACCESS_ENTRY_PRINCIPAL,
        kubernetesGroups: ["system:masters"],
      },
      responseElements: null,
    },
  ];
  estate.transport.collections.get("/apis/batch/v1/cronjobs")?.push({
    apiVersion: "batch/v1",
    kind: "CronJob",
    metadata: { name: "daily-import", namespace: "imports", uid: "54000000-0000-4000-8000-000000000001" },
    spec: {
      schedule: "0 2 * * *",
      jobTemplate: {
        spec: {
          template: {
            spec: {
              containers: [
                { name: "import", image: "registry.example/import:latest", securityContext: { privileged: true } },
              ],
            },
          },
        },
      },
    },
  });
  estate.transport.collections.get("/api/v1/pods")?.push({
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: "worker-ab12",
      namespace: "payments",
      uid: POD_UID,
      ownerReferences: [{ kind: "ReplicaSet", name: "worker", controller: true }],
    },
    spec: {
      containers: [{ name: "worker", image: "registry.example/worker:latest", securityContext: { privileged: true } }],
    },
    status: { phase: "Running" },
  });
  const result = await liveRun(estate, 2, {
    again: true,
    deps,
    around(stages) {
      sdkReplies({ ...defaults, policy: "bad", policyStatus: "bad" });
      const eks = new AwsStub(EKSClient.prototype, EKSClient.prototype.send as never);
      const vendor = `arn:aws:iam::${HUB}:role/${PLANT.ROLE_NAME}`;
      eks.on(ListAccessEntriesCommand).resolves({ accessEntries: [PLANT.ACCESS_ENTRY_PRINCIPAL, app, vendor] });
      eks.on(DescribeAccessEntryCommand).resolves({
        accessEntry: {
          ...accessEntryFixture(CLUSTER, PLANT.ACCESS_ENTRY_PRINCIPAL),
          accessEntryArn: ENTRY_ARN,
          kubernetesGroups: ["system:masters"],
        },
      });
      for (const principalArn of [app, vendor]) {
        eks.on(DescribeAccessEntryCommand, { principalArn }).resolves({
          accessEntry: {
            ...accessEntryFixture(CLUSTER, principalArn),
            accessEntryArn: ENTRY_ARN.replace("incident-admin", principalArn.split("/")[1] ?? ""),
          },
        });
      }
      return stages;
    },
  });
  return { estate, result };
}
