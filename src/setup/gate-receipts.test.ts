import { rmSync } from "node:fs";
import { assert, describe, expect, it, vi } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { STACK_NAMES } from "../install/contract.js";
import { deploymentTemplateLocation } from "../install/deployment-intent.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import { applyBootstrapStackChange } from "./a06c.js";
import { ACT } from "./act-record.js";
import { bootstrapDeploymentPolicy, bootstrapStackOps } from "./bootstrap/deployment.js";
import {
  carriesRuntimeSource,
  gateReceiptVerifier,
  parameterHashes,
  RUNTIME_SOURCE_RECEIPT,
  requireRuntimeSource,
  runtimeSourceToCarry,
} from "./gate-receipts.js";
import { openJournal } from "./journal.js";

const account = "111122223333";
const region = "eu-central-1";
const installId = "abcd2345";
const partition = "aws";
const approval = { sha: "a".repeat(64) };
const role = `arn:aws:iam::${account}:role/Wardensec-Deploy`;
const nodeRole = `arn:aws:iam::${account}:role/wardensec-node`;
const authority = `wardensec-authority-${account}-${installId}-g01`;
const uuid = (n: number) => `00000000-0000-0000-0000-${String(n).padStart(12, "0")}`;
const read = "2026-11-30T12:00:00.000Z";
const now = Date.parse(read);
const gateName = STACK_NAMES.gate;
const stackArn = (stack: string, n: number) => `arn:aws:cloudformation:${region}:${account}:stack/${stack}/${uuid(n)}`;
const gateId = stackArn(gateName, 1);
const cases = [
  { hosting: "ecs", act: "a06c" },
  { hosting: "ecs", act: "a11e" },
  { hosting: "eks", act: "a06c" },
  { hosting: "eks", act: "a11" },
] as const;

describe.each(cases)("approved $hosting Gate update $act", ({ hosting, act }) => {
  it.each([
    "unchanged",
    "Gate parameter",
    "Gate identity",
    "hub parameter",
    "hub identity",
    ...(hosting === "eks" ? ["A05 stack identity", "NodeRoleArn"] : []),
  ])("validates the exact approved source before submission (%s)", async (condition) => {
    const dir = makeTempDir("warden-gate-receipt-");
    try {
      const closing = act !== "a06c";
      const node = hosting === "eks" ? nodeRole : "";
      const initial = {
        InstallId: installId,
        GateBootstrap: "yes",
        AuthorityBucket: closing ? authority : "",
        NodeRoleArn: closing ? node : "",
        OwnerEmail: "owner@example.test",
      };
      const held = new Map<
        string,
        {
          id: string;
          parameters: Record<string, string>;
          outputs: Record<string, string>;
          step: (typeof ACT)[keyof typeof ACT];
        }
      >([
        [
          gateName,
          {
            id: gateId,
            parameters: { ...initial } as Record<string, string>,
            outputs: {} as Record<string, string>,
            step: closing ? ACT.gateLearnsHub : ACT.bootstrap,
          },
        ],
        [
          STACK_NAMES.hub,
          {
            id: stackArn(STACK_NAMES.hub, 2),
            parameters: { InstallId: installId, Retrying: "no" },
            outputs: { AuthorityBucketName: authority },
            step: ACT.hub,
          },
        ],
        ...(hosting === "eks"
          ? [
              [
                STACK_NAMES.cluster,
                {
                  id: stackArn(STACK_NAMES.cluster, 3),
                  parameters: { InstallId: installId, NodeRoleArn: "" },
                  outputs: { NodeInstanceRoleArn: nodeRole },
                  step: ACT.cluster,
                },
              ] as const,
            ]
          : []),
      ]);
      const templates = new Map(
        [...held].map(([stack, source]) => [
          `${stack}.yaml`,
          Buffer.from(
            JSON.stringify({
              Parameters: Object.fromEntries(Object.keys(source.parameters).map((name) => [name, { Type: "String" }])),
              Resources: {},
            }),
          ),
        ]),
      );
      const verified = verifiedWith(Object.fromEntries([...templates].map(([name, bytes]) => [name, { bytes }])));
      const release = { verified, read: (name: string) => templates.get(name) ?? null };
      const store = openJournal(dir, {
        install_id: "01J0000000000000000000000B",
        actor: `arn:aws:iam::${account}:role/Admin`,
        account,
        release: "v1.4.2",
        sessionExpires: null,
        actsSha256: null,
        capabilitiesSha256: null,
      });
      assert(store.ok);
      for (const [stack, source] of held) {
        const template = verified.manifest.files[`${stack}.yaml`];
        assert(template);
        store.journal.append(
          {
            act_id: source.step,
            status: RUNTIME_SOURCE_RECEIPT,
            event: "approved",
            stack_id: source.id,
            parameters: parameterHashes(source.parameters),
            evidence: [
              { label: "whole approval", value: approval.sha },
              { label: "stack", value: stack },
              { label: "template", value: template.sha256 },
            ],
          },
          new Date(read),
        );
      }
      const gate = held.get(gateName);
      const hub = held.get(STACK_NAMES.hub);
      const cluster = held.get(STACK_NAMES.cluster);
      assert(gate && hub);
      if (condition === "Gate parameter") gate.parameters.OwnerEmail = "other@example.test";
      if (condition === "Gate identity") gate.id = stackArn(gateName, 11);
      if (condition === "hub parameter") hub.parameters.Retrying = "yes";
      if (condition === "hub identity") hub.id = stackArn(STACK_NAMES.hub, 12);
      if (condition === "A05 stack identity" && cluster) cluster.id = stackArn(STACK_NAMES.cluster, 13);
      const other = `arn:aws:iam::${account}:role/unreviewed-node`;
      if (condition === "NodeRoleArn" && closing && cluster) cluster.outputs.NodeInstanceRoleArn = other;
      const set: Record<string, string> = closing
        ? { GateBootstrap: "no" }
        : {
            AuthorityBucket: authority,
            NodeRoleArn: condition === "NodeRoleArn" ? other : node,
          };

      const pair = (key: string, value: string, rows: Readonly<Record<string, string>>) =>
        Object.entries(rows).map(([k, v]) => ({ [key]: k, [value]: v }));
      const templateSha256 = verified.manifest.files[`${gateName}.yaml`]?.sha256 ?? "";
      const url = deploymentTemplateLocation({
        account,
        installId,
        stack: gateName,
        storeRegion: region,
        sha256: templateSha256,
        version: "fixture-version",
      }).url;
      let proposed: { name: string; id: string } | undefined;
      const aws = recordingAws({
        "cloudformation:DescribeStacks": ({ StackName }) => {
          const selector = String(StackName);
          if (selector === STACK_NAMES.base)
            return {
              Stacks: [
                {
                  StackId: stackArn(STACK_NAMES.base, 4),
                  StackName,
                  StackStatus: "CREATE_COMPLETE",
                  Parameters: [{ ParameterKey: "InstallId", ParameterValue: installId }],
                  Outputs: [{ OutputKey: "DeployRoleArn", OutputValue: role }],
                },
              ],
            };
          const state = selector.startsWith("arn:")
            ? [...held.values()].find(({ id }) => id === selector)
            : held.get(selector);
          if (!state) return { Stacks: [] };
          return {
            Stacks: [
              {
                StackName,
                StackId: state.id,
                StackStatus: "UPDATE_COMPLETE",
                RoleARN: role,
                Parameters: pair("ParameterKey", "ParameterValue", state.parameters),
                Outputs: pair("OutputKey", "OutputValue", state.outputs),
              },
            ],
          };
        },
        "cloudformation:GetTemplate": ({ StackName }) => {
          const stack = String(StackName).split("/")[1];
          assert(stack);
          expect(StackName).toBe(held.get(stack)?.id);
          return { TemplateBody: templates.get(`${stack}.yaml`)?.toString() };
        },
        "cloudformation:CreateChangeSet": (request) => {
          expect(request.StackName).toBe(gateId);
          expect(request.TemplateURL).toBe(url);
          expect(request.ChangeSetType).toBe("UPDATE");
          expect(request.Parameters).toEqual(
            Object.entries({ ...initial, ...set })
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
          );
          const name = String(request.ChangeSetName);
          const id = `arn:aws:cloudformation:${region}:${account}:changeSet/${name}/${uuid(6)}`;
          proposed = { name, id };
          return { Id: id, StackId: gateId };
        },
        "cloudformation:DescribeChangeSet": () => ({
          Status: "CREATE_COMPLETE",
          ExecutionStatus: "AVAILABLE",
          Parameters: pair("ParameterKey", "ParameterValue", { ...initial, ...set }),
          Changes: [
            {
              Type: "Resource",
              ResourceChange: {
                Action: "Modify",
                LogicalResourceId: "GateFunction",
                ResourceType: "AWS::Lambda::Function",
                Replacement: "False",
                Scope: ["Properties"],
                Details: [],
              },
            },
          ],
        }),
        "cloudformation:ExecuteChangeSet": ({ StackName, ChangeSetName }) => {
          expect(StackName).toBe(gateId);
          expect(ChangeSetName).toBe(proposed?.id);
          Object.assign(gate.parameters, set);
          return {};
        },
      });
      const issue = vi.fn((name: string, plannedStackId?: string) => {
        expect(plannedStackId).toBe(gateId);
        const scope = {
          account,
          hosting,
          homeRegion: region,
          region,
          stack: gateName,
          installId,
          name,
          plannedStackId,
          changeSetType: "UPDATE" as const,
          templateSha256,
          templateVersion: "fixture-version",
          windowSeconds: 1800,
          session: { issuedAt: now, deadline: now + 900_000 },
        };
        expect(
          bootstrapDeploymentPolicy(scope)
            .Statement.filter(({ Resource }) => Resource.includes(":stack/"))
            .map(({ Resource }) => Resource),
        ).toEqual([gateId, gateId, gateId]);
        const cf = {
          describeStacks: async () =>
            ({ items: [{ stackId: gateId, stackStatus: "UPDATE_COMPLETE" }], next: null }) as never,
          describeChangeSet: async () =>
            ({
              changeSetId: proposed?.id,
              changeSetName: proposed?.name,
              stackId: gateId,
              stackName: gateName,
              executionStatus: "AVAILABLE",
            }) as never,
          describeStackOperations: async () => ({ items: [], next: null }),
        };
        return Promise.resolve(
          bootstrapStackOps(
            { aws, window: new WindowWorld(account).port() },
            scope,
            () => Promise.resolve("pre_genesis"),
            () => now,
            cf,
          ),
        );
      });
      const gateScope = { account, region, partition, installId };
      const result = await applyBootstrapStackChange(
        { aws, sleep: () => Promise.resolve() },
        {
          url,
          region,
          issue,
          verifyInputs: gateReceiptVerifier({
            aws,
            journal: store.journal,
            release,
            scope: gateScope,
            hosting,
            approval,
          }),
        },
        act,
        initial,
        set,
        () => Promise.resolve(true),
      );
      if (condition === "unchanged") {
        expect(result).toBe("done");
        expect(issue).toHaveBeenCalledOnce();
        if (hosting === "eks")
          expect(aws.calls).toContainEqual({
            service: "cloudformation",
            action: "DescribeStacks",
            input: { StackName: stackArn(STACK_NAMES.cluster, 3) },
          });
      } else {
        expect(result).toContain("Run warden setup go again.");
        expect(issue).not.toHaveBeenCalled();
        const name =
          condition === "Gate parameter"
            ? "OwnerEmail"
            : condition === "hub parameter"
              ? "Retrying"
              : condition === "NodeRoleArn"
                ? "NodeRoleArn"
                : "no approved settings";
        expect(result).toContain(name);
      }
      expect(aws.calls.filter(({ action }) => action === "CreateChangeSet").length).toBe(
        condition === "unchanged" ? 1 : 0,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a later approval carries an applied stack's receipt", () => {
  const earlier = "e".repeat(64);
  const later = "f".repeat(64);
  const stack = STACK_NAMES.runtime;
  const id = stackArn(stack, 7);
  const template = "c".repeat(64);
  const parameters = { InstallId: installId, Workload: "off" };

  it.each([
    ["unchanged", {}, true],
    ["a changed parameter", { parameters: { ...parameters, Workload: "on" } }, false],
    ["an added parameter", { parameters: { ...parameters, Extra: "" } }, false],
    ["another stack", { id: stackArn(stack, 8) }, false],
    ["another template", { template: "d".repeat(64) }, false],
  ] as const)("only while the live stack is exactly the earlier approval's (%s)", (_, live, carries) => {
    const dir = makeTempDir("warden-carry-receipt-");
    try {
      const store = openJournal(dir, {
        install_id: "01J0000000000000000000000B",
        actor: `arn:aws:iam::${account}:role/Admin`,
        account,
        release: "v1.4.2",
        sessionExpires: null,
        actsSha256: null,
        capabilitiesSha256: null,
      });
      assert(store.ok);
      const g = { journal: store.journal };
      expect(runtimeSourceToCarry(g, later, ACT.ecsNetwork, stack)).toBe(false);
      store.journal.append(
        {
          act_id: ACT.ecsNetwork,
          status: RUNTIME_SOURCE_RECEIPT,
          event: "approved",
          plan_sha256: "b".repeat(64),
          parameters: parameterHashes(parameters),
          evidence: [
            { label: "whole approval", value: earlier },
            { label: "stack", value: stack },
            { label: "template", value: template },
          ],
        },
        new Date(read),
      );
      store.journal.append(
        { act_id: ACT.ecsNetwork, event: "submitted", status: "CREATE", plan_sha256: "b".repeat(64), stack_id: id },
        new Date(read),
      );
      expect(runtimeSourceToCarry(g, later, ACT.ecsNetwork, stack)).toBe(true);
      expect(runtimeSourceToCarry(g, earlier, ACT.ecsNetwork, stack)).toBe(false);
      const source = { id, template, parameters, outputs: {}, ...live };
      expect(carriesRuntimeSource(g, later, ACT.ecsNetwork, stack, source)).toBe(carries);
      expect(carriesRuntimeSource(g, later, ACT.ecsDeploy, stack, source)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// A session that ends while A10b's deploy window opens leaves A10b's approved receipt (protection on) and its submitted
// change set, never executed: the live edge still holds A10's receipt (protection off). The resume of the same approved
// plan verifies the edge against the receipt it holds, so A10b can run again.
describe("an approved update whose change set was never executed", () => {
  const stack = STACK_NAMES.edge;
  const id = stackArn(stack, 9);
  const template = "c".repeat(64);
  const created = "1".repeat(64);
  const update = "2".repeat(64);
  const settings = (protection: string) => ({ InstallId: installId, EdgeDeletionProtection: protection });

  const journalOf = (dir: string, a10bExecuted: boolean) => {
    const store = openJournal(dir, {
      install_id: "01J0000000000000000000000B",
      actor: `arn:aws:iam::${account}:role/Admin`,
      account,
      release: "v1.4.2",
      sessionExpires: null,
      actsSha256: null,
      capabilitiesSha256: null,
    });
    assert(store.ok);
    const receipt = (act: string, plan: string, protection: string) =>
      store.journal.append(
        {
          act_id: act,
          status: RUNTIME_SOURCE_RECEIPT,
          event: "approved",
          plan_sha256: plan,
          parameters: parameterHashes(settings(protection)),
          evidence: [
            { label: "whole approval", value: approval.sha },
            { label: "stack", value: stack },
            { label: "template", value: template },
          ],
        },
        new Date(read),
      );
    const row = (act: string, event: "submitted" | "executed", plan: string, status?: string) =>
      store.journal.append(
        { act_id: act, event, plan_sha256: plan, stack_id: id, ...(status ? { status } : {}) },
        new Date(read),
      );
    receipt(ACT.frontDoor, created, "off");
    row(ACT.frontDoor, "submitted", created, "CREATE");
    row(ACT.frontDoor, "executed", created);
    receipt("A10b", update, "on");
    row("A10b", "submitted", update, "UPDATE");
    if (a10bExecuted) row("A10b", "executed", update);
    else store.journal.append({ act_id: "A10b", event: "failed", status: "window_refused" }, new Date(read));
    return { journal: store.journal };
  };

  it.each([
    ["off", false, true],
    ["on", false, true],
    ["maybe", false, false],
    ["off", true, false],
    ["on", true, true],
  ] as const)("verifies live %s (A10b executed: %s): accepted %s", (live, a10bExecuted, accepted) => {
    const dir = makeTempDir("warden-unexecuted-receipt-");
    try {
      const g = journalOf(dir, a10bExecuted);
      const verify = () =>
        requireRuntimeSource(g, approval.sha, stack, { id, template, parameters: settings(live), outputs: {} });
      if (accepted) expect(verify).not.toThrow();
      else expect(verify).toThrow(`${stack}: the approved EdgeDeletionProtection could not be verified`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
