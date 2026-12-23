import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { z } from "zod";
import { parseTemplate } from "../../../tools/cfn.js";
import { STACK_NAMES } from "../../install/contract.js";
import { releaseCommand } from "../../release/command.js";
import { GO_RESUME_EXIT } from "../go.js";
import type { bootstrapEstate } from "./bootstrap-estate.js";
import { observeUpdate } from "./observe-update.js";
import type { Call } from "./verified.js";

export const enc = (s: string) => new TextEncoder().encode(s);
export const dg = (b: Uint8Array) => `sha256:${createHash("sha256").update(b).digest("hex")}`;

export const hashOf = (text: string) => {
  const hash = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha\s+([0-9a-f]{64})/.exec(
    text.replace(/\\\n */g, ""),
  )?.[1];
  assert(hash);
  return hash;
};

const inventoryKinds: readonly [string, RegExp][] = [
  ["A02", /OwnVpc \(AWS::EC2::VPC\)/],
  ["A03", /wardensec-ecs\.yaml/],
  ["A05e", /Cluster \(AWS::ECS::Cluster\)/],
  ["A06", /NoticeTopic \(AWS::SNS::Topic\)/],
  ["A06c", /AuthorityBucket/],
  ["A07", /PagerTopic \(AWS::SNS::Topic\)/],
  ["A08", /NothingToCreate \(AWS::CloudFormation::WaitConditionHandle\)/],
  ["A09", /NameServers/],
  ["A10", /Alb \(AWS::ElasticLoadBalancingV2::LoadBalancer\)/],
  ["A10b", /Modify Alb in place to enable deletion protection/],
  ["A11e", /Modifies 0 resources\. Replaces 0 resources\. Removes 0 resources\./],
  ["A11e close", /GateBootstrap/],
];
const journeys = (["route53-here", "elsewhere"] as const).flatMap((dns) =>
  [null, ...inventoryKinds.slice(1).map(([id]) => id)]
    .filter((id) => id !== "A09" || dns === "elsewhere")
    .map((interruptBefore) => ({ dns, interruptBefore })),
);

type JourneyEstate = {
  estate: ReturnType<typeof bootstrapEstate>;
  admin: { calls: readonly Call[] };
  installer: { calls: readonly Call[] };
  approvedSource: { calls: readonly unknown[] };
  appliedProtected: readonly [string, Record<string, unknown>][];
  runtimeObjects: ReadonlyMap<string, { version: string }>;
  useVpcs(count: number): void;
  useEips(count: number): void;
  setWatcherInventoryUnread(unread: boolean): void;
  delegationPublished(): boolean;
  restore(): void;
  run(options: {
    tty?: true;
    sha?: string;
    installer?: true;
    approvedBootstrap?: true;
    interruptBefore?: string;
    step?: "show";
    act?: "A11e";
  }): Promise<{ code: number; text: string; errors: string }>;
};

export function registerProtectedRegistryJourneys(
  part: "through-a08" | "after-a08",
  goAccount: (
    stopOnce: false,
    startsWithBadImage: false,
    drift: undefined,
    hosting: "ecs",
    trails: [],
    deployed: {
      dns: (typeof journeys)[number]["dns"];
      protected: true;
      wholeWalk: true;
      peerEdge: true;
      deniedOrganization?: true;
    },
  ) => JourneyEstate,
  requestedStackName: (request: Readonly<Record<string, unknown>>) => string,
): void {
  const cut = journeys.findIndex(({ dns, interruptBefore }) => dns === "elsewhere" && interruptBefore === "A08");
  assert(cut >= 0);
  const cases = part === "through-a08" ? journeys.slice(0, cut + 1) : journeys.slice(cut + 1);
  it.each(cases)(
    "completes the protected empty estate for $dns, interruption before $interruptBefore",
    async ({ dns, interruptBefore }) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns,
        protected: true,
        wholeWalk: true,
        peerEdge: true,
        ...(interruptBefore === "A07" ? { deniedOrganization: true as const } : {}),
      });
      try {
        expect(h.estate.stacks.size).toBe(0);
        if (interruptBefore === "A06") {
          h.useVpcs(4);
          h.useEips(4);
        }
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        const whole = plan.text.split("THE WHOLE PLAN")[1] ?? "";
        const stepDetails = (id: string) =>
          whole.split(new RegExp(`^  ${id}  `, "m"))[1]?.split(/^ {2}A\d{2}[a-z]?(?: close)? {2}/m)[0];
        for (const [id, inventory] of inventoryKinds) {
          expect(stepDetails(id), id).toMatch(inventory);
        }
        expect(h.estate.stacks.size).toBe(0);
        expect(h.approvedSource.calls).toEqual([]);
        expect(
          [...h.admin.calls, ...h.estate.aws.calls].filter(({ action }) =>
            /^(Create|Execute|Put|Update|Delete|Assume|Start)/.test(action),
          ),
        ).toEqual([]);
        const bootstrap = await h.run({ sha });
        expect(bootstrap.code, bootstrap.errors).toBe(GO_RESUME_EXIT);
        if (interruptBefore !== null) {
          const paused = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore });
          expect(paused).toMatchObject({ code: 1, interrupted: true });
          if (interruptBefore === "A06") {
            h.useEips(5);
            const drifted = await h.run({ sha, installer: true, approvedBootstrap: true });
            expect(drifted.code).toBe(65);
            expect(drifted.errors).toContain("GO_PREFLIGHT_CHANGED: Preflight changed (ECS_EIP_EXHAUSTED, EIP_QUOTA).");
            h.useEips(4);
            h.useVpcs(5);
            const changedVpc = await h.run({ sha, installer: true, approvedBootstrap: true });
            expect(changedVpc.code).toBe(65);
            expect(changedVpc.errors).toContain("GO_PREFLIGHT_CHANGED: Preflight changed (VPC_QUOTA).");
            h.useVpcs(4);
          }
          if (interruptBefore === "A11e") {
            const shown = await h.run({ installer: true, step: "show", act: "A11e" });
            expect(shown.code).toBe(65);
            expect(shown.errors).toContain(
              `requires the administrator's approved setup session before founding. Run ${releaseCommand("setup", "go", [], "v1.4.2")}.`,
            );
          }
        }
        // The peer edge is in an explicitly excluded Region. Its denial cannot block the home watcher.
        if (interruptBefore === "A07") h.setWatcherInventoryUnread(true);
        const rest = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(rest.code, rest.errors + rest.text.slice(-7000)).toBe(0);
        expect(h.appliedProtected.map(([step]) => step)).toEqual([
          "a05e",
          "a06",
          "a06c",
          "a07",
          "a08",
          "a10",
          "a10b",
          "a11e",
          "a11e",
        ]);
        const updates = h.appliedProtected.filter(([, request]) => request.ChangeSetType === "UPDATE");
        expect(updates.map(([step]) => step)).toEqual(["a06c", "a10b", "a11e", "a11e"]);
        observeUpdate("Gate hub update", "ecs", updates[0]?.[1]);
        observeUpdate("Load balancer protection", "ecs", updates[1]?.[1]);
        observeUpdate("Workload enablement", "ecs", updates[2]?.[1]);
        observeUpdate("Bootstrap close", "ecs", updates[3]?.[1]);
        const total = h.estate.aws.calls.filter(
          ({ action, input }) => action === "CreateChangeSet" && input.ChangeSetType === "UPDATE",
        );
        expect(total.map(({ input }) => requestedStackName(input))).toEqual([
          "wardensec-applier",
          "wardensec-release",
          "wardensec-gate",
          "wardensec-edge",
          "wardensec-ecs",
          "wardensec-gate",
        ]);
        observeUpdate("Applier activation", "ecs", total[0]?.input);
        observeUpdate("Release seal", "ecs", total[1]?.input);
        const requestParams = h.appliedProtected.map(([, request]) =>
          Object.fromEntries(
            z
              .array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() }))
              .parse(request.Parameters)
              .map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]),
          ),
        );
        const runtime = h.estate.stacks.get(STACK_NAMES.runtime);
        const hub = h.estate.stacks.get(STACK_NAMES.hub);
        expect(requestParams).toMatchObject([
          { Workload: "off" },
          {
            Hosting: "ecs",
            ReuseEndpointIds: runtime?.outputs.InterfaceEndpointIds,
            ReuseS3EndpointId: runtime?.outputs.S3EndpointId,
          },
          { AuthorityBucket: hub?.outputs.AuthorityBucketName, GateBootstrap: "yes" },
          {
            HubRegion: "eu-central-1",
            EdgeZoneIds: h.estate.stacks.get(STACK_NAMES.address)?.outputs.ZoneId,
          },
          { WhereDnsLives: dns, ExistingZoneId: dns === "elsewhere" ? "" : "ZFIXTURE123" },
          { ZoneId: h.estate.stacks.get(STACK_NAMES.address)?.outputs.ZoneId, EdgeDeletionProtection: "off" },
          { EdgeDeletionProtection: "on" },
          { Workload: "on", Vpc: runtime?.outputs.VpcId },
          { GateBootstrap: "no" },
        ]);
        const codeVersions = Object.fromEntries(
          ["Notary", "Checks", "Advisories"].map((name) => {
            const bytes = h.estate.deploymentArtifacts;
            const digest = dg(enc(`${name.toLowerCase()} fixture`)).slice(7);
            const archive = bytes.get(`code/${digest}`);
            assert(archive);
            return [`${name}CodeVersion`, archive.version];
          }),
        );
        expect(requestParams[1]).toMatchObject(codeVersions);
        const declaredRuntime = parseTemplate(runtime?.template ?? "");
        const parameterNames = Object.keys(declaredRuntime.Parameters ?? {}).sort();
        expect(Object.keys(requestParams[7] ?? {}).sort()).toEqual(parameterNames);
        for (const name of parameterNames)
          expect(stepDetails("A11e"), name).toMatch(new RegExp(`\\b${name}\\s+(?:<-|=)`));
        for (const key of ["base", "runtime", "hub", "hubGlobal", "edge", "gate", "address"] as const) {
          const id = h.estate.stackIdOf(STACK_NAMES[key]);
          expect(
            h.installer.calls.some(
              ({ action, input }) =>
                action === "GetTemplate" && input.StackName === id && input.TemplateStage === "Original",
            ),
            key,
          ).toBe(true);
        }
        const documentReads = h.installer.calls.filter(
          ({ action, input }) => action === "GetObject" && String(input.Key).startsWith("gate/runtime/"),
        );
        expect(documentReads).toHaveLength(5);
        expect(new Set(documentReads.map(({ input }) => input.VersionId)).size).toBe(5);
        for (const { input } of documentReads)
          expect(input.VersionId).toBe(h.runtimeObjects.get(String(input.Key))?.version);
        expect(runtime?.parameters.Workload).toBe("on");
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
        expect(h.delegationPublished()).toBe(dns === "elsewhere");
        expect(
          h.installer.calls.some(
            ({ action, input }) => action === "DescribeChangeSet" && input.NextToken === "workload-rows-page-2",
          ),
        ).toBe(true);
        if (dns === "elsewhere") {
          expect(
            [...h.admin.calls, ...h.installer.calls].some(
              ({ action, input }) => action === "ListHostedZones" && input.Marker === "zones-page-2",
            ),
          ).toBe(true);
          expect(
            [...h.admin.calls, ...h.installer.calls].some(
              ({ action, input }) => action === "ListResourceRecordSets" && input.StartRecordType === "NS",
            ),
          ).toBe(true);
        }
      } finally {
        h.restore();
      }
    },
    60_000,
  );
}
