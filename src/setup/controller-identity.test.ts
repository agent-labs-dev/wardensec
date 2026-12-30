import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import type { SetupAws } from "./aws.js";
import {
  approvedControllerDigest,
  CONTROLLER_IDENTITY_SHA256,
  controllerEvidence,
  controllerIdentityDigest,
  readControllerIdentity,
} from "./controller-identity.js";
import { openJournal } from "./journal.js";

const cluster = { name: "prod", arn: "arn:aws:eks:eu-central-1:111122223333:cluster/prod" };
const account = { namespace: "kube-system", name: "aws-load-balancer-controller" };
const association = (associationId: string) => ({
  clusterName: "prod",
  namespace: "kube-system",
  serviceAccount: "aws-load-balancer-controller",
  associationId,
});

// Planning reads the controller's identity before approval, so an ambiguous identity refuses the plan, not a later step.
it("refuses a controller with two Pod Identity associations as ambiguous, before anything is described", async () => {
  const calls: string[] = [];
  const aws = {
    call: (_service: string, action: string) => {
      calls.push(action);
      return Promise.resolve({ associations: [association("a-1"), association("a-2")] });
    },
  } as unknown as SetupAws;
  const read = () =>
    Promise.resolve({
      apiVersion: "v1",
      kind: "ServiceAccount",
      metadata: { namespace: "kube-system", name: "aws-load-balancer-controller" },
    });
  expect(await readControllerIdentity(aws, read, cluster, account)).toEqual({
    code: "GO_CONTROLLER_IDENTITY_AMBIGUOUS",
    sentence: "The load balancer controller has more than one EKS Pod Identity association.",
  });
  expect(calls).toEqual(["ListPodIdentityAssociations"]);
});

// The journal sweep keeps the role names eksctl and CloudFormation generate, and masks a name that holds a random
// segment. The approval must bind the exact identity on the next go in both cases.
it.each([
  {
    names: "generated names, kept",
    masked: false,
    irsa: "eksctl-prod-addon-iamserviceaccount-kube-sys-Role1-Ab3dEf9GhJ2k",
    role: "prod-LoadBalancerControllerRole-X7kP2mQ9rT4v",
    target: "wardensec-base-ScannerPodRole-7HqLm2XvB9cT",
  },
  {
    names: "names with a random segment, masked",
    masked: true,
    irsa: "prod-irsa-Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM",
    role: "prod-controller-Hn5cT8bV1mX4zL7qJ0gF3dS6aP9wK2rY",
    target: "wardensec-scanner-Wd7kR3yN9pT2vB6xM1cQ8hF5jL0sG4zE",
  },
])("binds the exact controller identity through the real journal sweep: $names", ({ masked, irsa, role, target }) => {
  const identity = {
    ...account,
    clusterArn: "arn:aws:eks:eu-central-1:111122223333:cluster/prod",
    irsa: `arn:aws:iam::111122223333:role/${irsa}`,
    podIdentity: {
      roleArn: `arn:aws:iam::111122223333:role/${role}`,
      targetRoleArn: `arn:aws:iam::222222222222:role/${target}`,
    },
  };
  const opened = openJournal(makeTempDir("controller-identity"), {
    install_id: "01J0000000000000000000000A",
    actor: "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/you",
    account: "111122223333",
    sessionExpires: null,
    release: "v0.0.0",
    capabilitiesSha256: null,
    actsSha256: null,
  });
  if (!opened.ok) throw new Error(opened.reason);
  const evidence = [{ label: "controller role", value: identity.irsa }, ...controllerEvidence(identity)];
  const line = opened.journal.append(
    { act_id: "-", event: "approved", status: "go", evidence },
    new Date("2026-12-04T12:17:00Z"),
  );
  const written = (label: string) => line.evidence?.find((entry) => entry.label === label)?.value;
  // The readable copies are swept as any evidence is.
  const swept = (arn: string) => (masked ? arn.replace(/[^/]+$/, "[REDACTED:high_entropy]") : arn);
  const { podIdentity, ...source } = identity;
  expect(written("controller role")).toBe(swept(identity.irsa));
  expect(written("controller sources")).toBe(
    JSON.stringify({ ...source, irsa: swept(identity.irsa), podIdentity: null }),
  );
  expect(written("controller association")).toBe(
    JSON.stringify({ roleArn: swept(podIdentity.roleArn), targetRoleArn: swept(podIdentity.targetRoleArn) }),
  );
  // The digest is exact, and it is all the gate reads.
  const digest = controllerIdentityDigest(identity);
  expect(written(CONTROLLER_IDENTITY_SHA256)).toBe(digest);
  expect(approvedControllerDigest(line.evidence)).toBe(digest);
  expect(approvedControllerDigest(opened.journal.lines().at(-1)?.evidence)).toBe(digest);

  // Every field is bound, in any key order.
  const reordered = {
    podIdentity: { targetRoleArn: identity.podIdentity.targetRoleArn, roleArn: identity.podIdentity.roleArn },
    irsa: identity.irsa,
    clusterArn: identity.clusterArn,
    name: identity.name,
    namespace: identity.namespace,
  };
  expect(controllerIdentityDigest(reordered)).toBe(digest);
  const changed = [
    { ...identity, clusterArn: "arn:aws:eks:us-east-1:111122223333:cluster/other" },
    { ...identity, namespace: "other" },
    { ...identity, name: "other" },
    { ...identity, irsa: `${identity.irsa}x` },
    { ...identity, irsa: null },
    { ...identity, podIdentity: null },
    { ...identity, podIdentity: { ...identity.podIdentity, roleArn: `${identity.podIdentity.roleArn}x` } },
    { ...identity, podIdentity: { ...identity.podIdentity, targetRoleArn: null } },
  ];
  for (const other of changed) expect(controllerIdentityDigest(other)).not.toBe(digest);
});

it("finds no baseline in an approval written before the digest, or in one whose digest is not exact", () => {
  const sources = { label: "controller sources", value: JSON.stringify({ ...account, irsa: null }) };
  expect(approvedControllerDigest(undefined)).toBeUndefined();
  expect(approvedControllerDigest([sources])).toBeUndefined();
  for (const value of ["", "[REDACTED:high_entropy]", "A".repeat(64), "a".repeat(63), `${"a".repeat(64)}\n`])
    expect(approvedControllerDigest([sources, { label: CONTROLLER_IDENTITY_SHA256, value }])).toBeUndefined();
});
