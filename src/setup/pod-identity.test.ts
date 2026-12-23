import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { ZodType } from "zod";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import {
  associationParameters,
  type RecordedAssociation,
  recordedAssociations,
  sameAsRecorded,
  signInHosting,
  signInReadback,
  signInRefusal,
  verifyAssociations,
} from "./pod-identity.js";
import { podIdentityCheck } from "./uninstall/pod-identity.js";

const scope = { partition: "aws", region: "eu-central-1", account: "111122223333" };
const CLUSTER = "prod";
const ARN = (id: string, cluster = CLUSTER, account = scope.account) =>
  `arn:aws:eks:${scope.region}:${account}:podidentityassociation/${cluster}/${id}`;
const SCANNER = "a-0123456789abcdef0";
const CONSOLE = "a-0123456789abcdef1";
const outputs = { ScannerAssociationArn: ARN(SCANNER), ConsoleAssociationArn: ARN(CONSOLE) };
const ACL = `arn:aws:wafv2:${scope.region}:${scope.account}:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000002`;

interface Row {
  clusterName: string;
  namespace: string;
  serviceAccount: string;
  roleArn: string;
  associationArn: string;
  associationId: string;
  targetRoleArn?: string;
  tags?: Record<string, string>;
}
const made = (): Row[] => [
  {
    clusterName: CLUSTER,
    namespace: "wardensec",
    serviceAccount: "wardensec",
    roleArn: `arn:aws:iam::${scope.account}:role/wardensec-pod-scanner`,
    targetRoleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Hub-ReadOnly`,
    associationArn: ARN(SCANNER),
    associationId: SCANNER,
    tags: { "aws:cloudformation:stack-name": "wardensec-base-sign-in" },
  },
  {
    clusterName: CLUSTER,
    namespace: "wardensec",
    serviceAccount: "wardensec-console",
    roleArn: `arn:aws:iam::${scope.account}:role/wardensec-pod-console`,
    targetRoleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Console`,
    associationArn: ARN(CONSOLE),
    associationId: CONSOLE,
  },
];

function eks(
  rows: Row[],
  stack?: Record<string, unknown>,
  resources?: Record<string, unknown> | (() => never),
): AwsCaller & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: ZodType<T>) {
      await Promise.resolve();
      calls.push(`${service}:${action}`);
      if (action === "DescribeStacks") return output.parse(stack);
      if (action === "ListStackResources") {
        if (typeof resources === "function") return resources();
        return output.parse(
          resources ?? {
            StackResourceSummaries: [
              {
                LogicalResourceId: "ScannerPodIdentity",
                ResourceType: "AWS::EKS::PodIdentityAssociation",
                PhysicalResourceId: ARN(SCANNER),
                ResourceStatus: "CREATE_COMPLETE",
              },
              {
                LogicalResourceId: "ConsolePodIdentity",
                ResourceType: "AWS::EKS::PodIdentityAssociation",
                PhysicalResourceId: ARN(CONSOLE),
                ResourceStatus: "CREATE_COMPLETE",
              },
            ],
          },
        );
      }
      if (action === "DescribePodIdentityAssociation") {
        const row = rows.find((r) => r.associationId === input.associationId && r.clusterName === input.clusterName);
        if (!row) throw new AwsCallError("eks", action, "ResourceNotFoundException", 404);
        return output.parse({ association: row });
      }
      if (action === "ListPodIdentityAssociations")
        return output.parse({
          associations: rows.filter(
            (r) =>
              r.clusterName === input.clusterName &&
              r.namespace === input.namespace &&
              r.serviceAccount === input.serviceAccount,
          ),
        });
      throw new Error(`unexpected ${service}:${action}`);
    },
  };
}

const recorded = (): RecordedAssociation[] => recordedAssociations(outputs, CLUSTER, scope);
const refusal = async (rows: Row[], removal = false) =>
  verifyAssociations(eks(rows), recorded(), removal).then(
    () => null,
    (e: Error) => e.message,
  );

describe("the administrator's Pod Identity associations", () => {
  it("records the id, ARN, cluster, namespace, ServiceAccount and role of each, from the stack's outputs", () => {
    expect(recorded()).toEqual([
      {
        name: "scanner",
        "association id": SCANNER,
        "association ARN": ARN(SCANNER),
        cluster: CLUSTER,
        namespace: "wardensec",
        ServiceAccount: "wardensec",
        role: `arn:aws:iam::${scope.account}:role/wardensec-pod-scanner`,
        target: `arn:aws:iam::${scope.account}:role/Wardensec-Hub-ReadOnly`,
      },
      {
        name: "console",
        "association id": CONSOLE,
        "association ARN": ARN(CONSOLE),
        cluster: CLUSTER,
        namespace: "wardensec",
        ServiceAccount: "wardensec-console",
        role: `arn:aws:iam::${scope.account}:role/wardensec-pod-console`,
        target: `arn:aws:iam::${scope.account}:role/Wardensec-Console`,
      },
    ]);
    // An output that names another cluster, account or nothing at all is refused before EKS is asked.
    for (const wrong of [ARN(SCANNER, "other"), ARN(SCANNER, CLUSTER, "999999999999"), "", ARN("a-short")])
      expect(() => recordedAssociations({ ...outputs, ScannerAssociationArn: wrong }, CLUSTER, scope)).toThrow(
        /scanner's Pod Identity association .* differs in association ARN/,
      );
    expect(signInHosting("ecs", "")).toEqual({});
    expect(signInHosting("eks", CLUSTER)).toEqual({ Hosting: "eks", ClusterName: CLUSTER });
  });

  it("accepts the two it made, and refuses a recreated, changed or doubled one by name and field", async () => {
    expect(await refusal(made())).toBeNull();
    const [scanner, console] = made() as [Row, Row];
    const recreated = { ...scanner, associationId: "a-fffffffffffffffff", associationArn: ARN("a-fffffffffffffffff") };
    expect(await refusal([recreated, console])).toBe(
      `The scanner's Pod Identity association ${ARN(SCANNER)} differs in association id: EKS no longer holds it. Setup changes nothing; review the association with the cluster administrator.`,
    );
    expect(await refusal([{ ...scanner, roleArn: `arn:aws:iam::${scope.account}:role/Admin` }, console])).toMatch(
      /scanner's Pod Identity association .* differs in role: recorded arn:aws:iam::111122223333:role\/wardensec-pod-scanner, found arn:aws:iam::111122223333:role\/Admin/,
    );
    expect(await refusal([scanner, { ...console, serviceAccount: "other" }])).toMatch(
      /console's Pod Identity association .* differs in ServiceAccount/,
    );
    // Another target, or none, is another identity for the pods.
    for (const targetRoleArn of ["arn:aws:iam::999999999999:role/X", undefined])
      expect(await refusal([{ ...scanner, targetRoleArn }, console])).toMatch(/differs in target: recorded /);
    expect(await refusal([scanner, console]), "the recorded pair").toBeNull();
    expect(await refusal([{ ...scanner, tags: { "wardensec:install": "abcdefgh" } }, console])).toMatch(
      /differs in tags/,
    );
    // A look-alike for the same ServiceAccount on the same cluster.
    expect(await refusal([scanner, recreated, console])).toMatch(
      /differs in ServiceAccount: arn:aws:eks:.*a-fffffffffffffffff also names wardensec\/wardensec/,
    );
  });

  it("lets a removal run again once one is gone, but never past a recreated one", async () => {
    const [, console] = made() as [Row, Row];
    expect(await refusal([console], true)).toBeNull();
    expect(await refusal([console], false)).toMatch(/differs in association id: EKS no longer holds it/);
    const recreated = { ...(made()[0] as Row), associationId: "a-fffffffffffffffff" };
    const removalMessage = await refusal([recreated, console], true);
    expect(removalMessage).toMatch(/differs in ServiceAccount/);
    expect(removalMessage).toContain(
      "Uninstall deletes nothing more and stops before DeleteStack on wardensec-base-sign-in; review the association with the cluster administrator.",
    );
    expect(removalMessage).not.toContain("Setup changes nothing");
  });

  it("refuses on resume when the receipt names other associations", () => {
    const now = associationParameters(recorded());
    const hashes = Object.fromEntries(
      Object.entries(now).map(([k, v]) => [k, { sha256: createHash("sha256").update(v).digest("hex") }]),
    );
    expect(() => sameAsRecorded(now, hashes)).not.toThrow();
    expect(() => sameAsRecorded(now, undefined)).not.toThrow();
    const moved = { ...now, "scanner association association id": "a-fffffffffffffffff" };
    expect(() => sameAsRecorded(moved, hashes)).toThrow(
      /scanner's Pod Identity association .* differs in association id/,
    );
  });

  it("checks the sign-in stack A02 made, and the readback adds both associations to its receipt", async () => {
    const parameters = { InstallId: "abcdefgh", Hosting: "eks", ClusterName: CLUSTER };
    const signIn = { parameters, outputs: { ...outputs, EdgeWebAclArn: ACL } };
    expect(await signInRefusal(eks(made()), signIn, parameters, scope)).toBeNull();
    expect(await signInRefusal(eks([]), signIn, parameters, scope)).toMatch(/scanner's Pod Identity association/);
    // ECS reads no association and passes no cluster.
    const ecs = { parameters: { InstallId: "abcdefgh" }, outputs: { EdgeWebAclArn: ACL } };
    const none = eks([]);
    expect(await signInRefusal(none, ecs, { InstallId: "abcdefgh" }, scope)).toBeNull();
    expect(none.calls).toEqual([]);

    const base = {
      parameters: { ConsoleHostname: "console.example.com" },
      outputs: { InstallId: "abcdefgh", EdgeClientId: "c", EdgeDomain: "d", EdgeUserPoolId: "p" },
    };
    const live = {
      parameters: { ...base.outputs, ConsoleHostname: "console.example.com", Hosting: "eks", ClusterName: CLUSTER },
      outputs,
    };
    const gate = { parameters: { Hosting: "eks", ClusterName: CLUSTER }, outputs: {} };
    const read: { parameters: Readonly<Record<string, string>> } = await signInReadback(
      eks(made()),
      scope,
      base,
      live,
      gate,
    );
    expect(read.parameters["scanner association association id"]).toBe(SCANNER);
    expect(read.parameters["console association role"]).toBe(
      `arn:aws:iam::${scope.account}:role/wardensec-pod-console`,
    );
    expect(read.parameters["console association target"]).toBe(`arn:aws:iam::${scope.account}:role/Wardensec-Console`);
    await expect(
      signInReadback(eks(made()), scope, base, live, {
        parameters: { Hosting: "eks", ClusterName: "other" },
        outputs: {},
      }),
    ).rejects.toThrow("wardensec-base-sign-in: ClusterName does not match wardensec-gate ClusterName");
  });

  const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-base-sign-in/x`;
  const removal = { ...scope, install: "abcdefgh" };
  const signInStack = (hosting: string, status = "CREATE_COMPLETE", withOutputs = hosting === "eks") => ({
    Stacks: [
      {
        StackId: stackId,
        StackStatus: status,
        Parameters: [
          { ParameterKey: "Hosting", ParameterValue: hosting },
          { ParameterKey: "ClusterName", ParameterValue: hosting === "eks" ? CLUSTER : "" },
        ],
        Outputs: withOutputs
          ? Object.entries(outputs).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue }))
          : [],
      },
    ],
  });

  it("checks both before the administrator's removal of the sign-in stack, and passes an ECS one unread", async () => {
    expect(await podIdentityCheck(eks(made(), signInStack("eks")), removal, stackId)).toEqual({ ok: true });
    expect(await podIdentityCheck(eks([], signInStack("ecs")), removal, stackId)).toEqual({ ok: true });
    const changed = [{ ...(made()[0] as Row), roleArn: "arn:aws:iam::111122223333:role/Admin" }, made()[1] as Row];
    const out = await podIdentityCheck(eks(changed, signInStack("eks")), removal, stackId);
    expect(out.ok).toBe(false);
    if (!out.ok) {
      expect(out.code).toBe("PodIdentityChanged");
      expect(out.lines[0]).toMatch(/scanner's Pod Identity association .* differs in role/);
      expect(out.lines[0]).toContain(
        "Uninstall deletes nothing more and stops before DeleteStack on wardensec-base-sign-in; review the association with the cluster administrator.",
      );
      expect(out.lines[0]).not.toContain("Setup changes nothing");
    }
  });

  it("passes removal when wardensec-base-sign-in has no live association resource", async () => {
    const rolledBack = eks([], signInStack("eks", "ROLLBACK_COMPLETE", false), { StackResourceSummaries: [] });
    expect(await podIdentityCheck(rolledBack, removal, stackId)).toEqual({ ok: true });
    expect(rolledBack.calls).toEqual(["cloudformation:DescribeStacks", "cloudformation:ListStackResources"]);

    const deletedAssociations = eks([], signInStack("eks", "DELETE_FAILED", false), {
      StackResourceSummaries: [
        {
          LogicalResourceId: "ScannerPodIdentity",
          ResourceType: "AWS::EKS::PodIdentityAssociation",
          PhysicalResourceId: ARN(SCANNER),
          ResourceStatus: "DELETE_COMPLETE",
        },
      ],
    });
    expect(await podIdentityCheck(deletedAssociations, removal, stackId)).toEqual({ ok: true });
  });

  it("checks a surviving association's PhysicalResourceId against EKS on a failed sign-in stack with empty Outputs, and refuses a mismatch", async () => {
    const changed = [{ ...(made()[0] as Row), roleArn: "arn:aws:iam::111122223333:role/Admin" }, made()[1] as Row];
    const surviving = {
      StackResourceSummaries: [
        {
          LogicalResourceId: "ScannerPodIdentity",
          ResourceType: "AWS::EKS::PodIdentityAssociation",
          PhysicalResourceId: ARN(SCANNER),
          ResourceStatus: "CREATE_COMPLETE",
        },
        {
          LogicalResourceId: "ConsolePodIdentity",
          ResourceType: "AWS::EKS::PodIdentityAssociation",
          ResourceStatus: "CREATE_FAILED",
        },
      ],
    };
    for (const status of ["ROLLBACK_FAILED", "CREATE_FAILED", "DELETE_FAILED", "UPDATE_ROLLBACK_FAILED"]) {
      const okFailed = eks([made()[0] as Row], signInStack("eks", status, false), surviving);
      expect(await podIdentityCheck(okFailed, removal, stackId)).toEqual({ ok: true });
      expect(okFailed.calls).toContain("eks:DescribePodIdentityAssociation");

      const driftedFailed = eks([changed[0] as Row], signInStack("eks", status, false), surviving);
      const refused = await podIdentityCheck(driftedFailed, removal, stackId);
      expect(refused).toEqual({
        ok: false,
        code: "PodIdentityChanged",
        lines: [
          `The scanner's Pod Identity association ${ARN(SCANNER)} differs in role: recorded arn:aws:iam::${scope.account}:role/wardensec-pod-scanner, found arn:aws:iam::${scope.account}:role/Admin. Uninstall deletes nothing more and stops before DeleteStack on wardensec-base-sign-in; review the association with the cluster administrator.`,
        ],
      });
    }
  });

  it("refuses with PodIdentityUnread when reading the sign-in stack's resource summaries fails", async () => {
    const unread = await podIdentityCheck(
      eks(made(), signInStack("eks"), () => {
        throw new AwsCallError("cloudformation", "ListStackResources", "AccessDenied", 403);
      }),
      removal,
      stackId,
    );
    expect(unread.ok).toBe(false);
    if (!unread.ok) {
      expect(unread.code).toBe("PodIdentityUnread");
      expect(unread.lines[0]).toContain(
        "Warden could not read the administrator's sign-in stack and its resources (cloudformation ListStackResources: AccessDenied), so it deleted nothing.",
      );
    }
    const transportUnread = await podIdentityCheck(
      eks(made(), signInStack("eks"), () => {
        throw new Error("socket hang up");
      }),
      removal,
      stackId,
    );
    expect(transportUnread).toMatchObject({ ok: false, code: "PodIdentityUnread" });
  });

  const summary = (LogicalResourceId: string, PhysicalResourceId: string, ResourceStatus = "CREATE_COMPLETE") => ({
    LogicalResourceId,
    ResourceType: "AWS::EKS::PodIdentityAssociation",
    PhysicalResourceId,
    ResourceStatus,
  });
  const STOP = "Uninstall deletes nothing more and stops before DeleteStack on wardensec-base-sign-in";
  const REVIEW = `${STOP}; review the association with the cluster administrator.`;
  const OTHER = "a-fffffffffffffffff";

  it("refuses a settled stack whose outputs name an association its resource summaries do not hold", async () => {
    const consoleOnly = { StackResourceSummaries: [summary("ConsolePodIdentity", ARN(CONSOLE))] };
    for (const resources of [{}, { StackResourceSummaries: [] }, consoleOnly]) {
      const read = eks(made(), signInStack("eks"), resources);
      expect(await podIdentityCheck(read, removal, stackId)).toEqual({
        ok: false,
        code: "PodIdentityChanged",
        lines: [
          `The scanner's Pod Identity association ${ARN(SCANNER)} differs in resource summary: the stack output records it, but the stack's resource summary list holds no row for it, so what DeleteStack would delete was not read. ${REVIEW}`,
        ],
      });
      expect(read.calls.filter((c) => c.startsWith("eks:"))).toEqual([]);
    }
  });

  it("refuses when the stack output and the resource summary name different associations", async () => {
    const resources = {
      StackResourceSummaries: [summary("ScannerPodIdentity", ARN(OTHER)), summary("ConsolePodIdentity", ARN(CONSOLE))],
    };
    const read = eks(made(), signInStack("eks"), resources);
    expect(await podIdentityCheck(read, removal, stackId)).toEqual({
      ok: false,
      code: "PodIdentityChanged",
      lines: [
        `The scanner's Pod Identity association ${ARN(OTHER)} differs in association ARN: stack output recorded ${ARN(SCANNER)}, resource summary holds ${ARN(OTHER)}. ${REVIEW}`,
      ],
    });
    expect(read.calls.filter((c) => c.startsWith("eks:"))).toEqual([]);
  });

  it("refuses an association summary the sign-in template does not declare, or declares twice", async () => {
    const declared = [summary("ScannerPodIdentity", ARN(SCANNER)), summary("ConsolePodIdentity", ARN(CONSOLE))];
    const cases = [
      ["ExtraPodIdentity", [...declared, summary("ExtraPodIdentity", ARN(OTHER))]],
      ["ScannerPodIdentity", [...declared, summary("ScannerPodIdentity", ARN(OTHER))]],
    ] as const;
    for (const [logical, rows] of cases) {
      expect(
        await podIdentityCheck(eks(made(), signInStack("eks"), { StackResourceSummaries: rows }), removal, stackId),
      ).toEqual({
        ok: false,
        code: "PodIdentityChanged",
        lines: [
          `The ${logical}'s Pod Identity association ${ARN(OTHER)} differs in association ARN: not one the sign-in template declares. ${REVIEW}`,
        ],
      });
    }
  });

  it("checks an association whose delete failed on a DELETE_FAILED stack against EKS", async () => {
    const resources = {
      StackResourceSummaries: [
        summary("ScannerPodIdentity", ARN(SCANNER), "DELETE_FAILED"),
        summary("ConsolePodIdentity", ARN(CONSOLE), "DELETE_COMPLETE"),
      ],
    };
    const intact = eks([made()[0] as Row], signInStack("eks", "DELETE_FAILED"), resources);
    expect(await podIdentityCheck(intact, removal, stackId)).toEqual({ ok: true });
    expect(intact.calls).toContain("eks:DescribePodIdentityAssociation");
    const drifted = { ...(made()[0] as Row), roleArn: `arn:aws:iam::${scope.account}:role/Admin` };
    expect(
      await podIdentityCheck(eks([drifted], signInStack("eks", "DELETE_FAILED"), resources), removal, stackId),
    ).toEqual({
      ok: false,
      code: "PodIdentityChanged",
      lines: [
        `The scanner's Pod Identity association ${ARN(SCANNER)} differs in role: recorded arn:aws:iam::${scope.account}:role/wardensec-pod-scanner, found arn:aws:iam::${scope.account}:role/Admin. ${REVIEW}`,
      ],
    });
  });
});
