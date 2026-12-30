import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { type CfnObject, parseTemplate } from "../../../tools/cfn.js";
import {
  historicalTemplate,
  legacyUpgradeTemplate,
  templateResourceChanges,
} from "../../../tools/cfn-upgrade-fixture.js";
import { PINNED } from "../../../tools/pinned.js";
import { shippedTemplate } from "../../../tools/release/shipped.js";
import { pinGateTemplate } from "../../../tools/release/tree.js";
import { BUILT_IN, Bucket, release as signedRelease, stock as stockSigned } from "../../gate/__fixtures__/stocked.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { serialEstateFixture } from "../../install/__fixtures__/serial-estate.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import {
  FUSE_TEMPLATE_DEADLINE_S,
  fuseDocumentText,
  fusePolicyArn,
  openWindow,
  parseFuseDocument,
} from "../../install/deploy-window.js";
import { serialJournalWindowPort } from "../../install/journal-window-port.js";
import * as closeWriter from "../../install/window-close-writer.js";
import { callerCloseWindowJournal, readSerialWindowEstate } from "../../install/window-journal-caller.js";
import { canonicalJson } from "../../release/canon.js";
import { releaseCommand } from "../../release/command.js";
import { releaseText } from "../../release/text.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_NOW } from "../__fixtures__/bootstrap-estate.js";
import { observeUpdate } from "../__fixtures__/observe-update.js";
import { recordingAws, verifiedWith } from "../__fixtures__/verified.js";
import { readBootstrapRow } from "../a02.js";
import { answersPath } from "../answers.js";
import type { ChangeRow } from "../changeset.js";
import { CREDENTIALS_PKG } from "../credentials.js";
import { readUpgradeStartingState, reviewUpgradeDeployments } from "../deployment-review.js";
import { releaseSetupCommand, type SetupDeps, setupDispatch } from "../dispatch.js";
import { carrierReader, readInstallId } from "../install-id.js";
import { readInstallLogSettings } from "../log-key-upgrade.js";
import { baseChangeLines, baseRowRefusal, baseUpdateLines, declaredParameters, runBaseUpdate } from "./base-update.js";
import { applyGateCode, gateRowRefusal, planGateCode } from "./gate-code.js";
import { runA02 } from "./index.js";

// The administrator's base update over the bootstrap tree's fake estate: a base made by release N whose installer
// trust is broken, release N+1 stored with the fixed one. Setup's verbs run as the installer and cannot assume it, A02
// creates and never updates the base, so only this repairs it.

const enc = (s: string) => new TextEncoder().encode(s);
function earlierAliasReads(base: string) {
  const actions = "lambda:GetAlias, lambda:ListVersionsByFunction";
  const targets = ["", "-kube", "-retire", "-retire-kube"].map((suffix) => `\${G}${suffix}`);
  expect(base).toContain(actions);
  expect(base).toContain(targets.join(","));
  return base
    .replace(actions, "lambda:GetAlias, lambda:GetFunctionConfiguration")
    .replace(targets.join(","), targets.map((arn) => `${arn}:live`).join(","));
}

// A template's parameters, as a released template declares them: base-update keeps the value of each one it still takes.
const declares = (...names: string[]): string =>
  `Parameters:\n${names.map((n) => `  ${n}: {Type: String}\n`).join("")}`;
const BASE_PARAMS = declares(
  "ConsoleHostname",
  "InstallId",
  "InstallerPrincipals",
  "InstallerTrust",
  "NodeRoleArn",
  "OrgId",
  "PermissionSetName",
);
const BROKEN = enc(
  `AWSTemplateFormatVersion: '2010-09-09'\nDescription: base, installer trust without SetSourceIdentity\n${BASE_PARAMS}Resources: {}\n`,
);
const FIXED = enc(
  `AWSTemplateFormatVersion: '2010-09-09'\nDescription: base, installer trust with SetSourceIdentity\n${BASE_PARAMS}Resources: {}\n`,
);
const DEPLOY_N = enc(
  `AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy\n${declares("InstallId", "NodeRoleArn", "Hosting", "ApprovedEksAuditLogGroupArn", "ApprovedPublicZoneId", "ApprovedTrailLogGroupArn", "OwnVpcId", "EdgeUserPoolArn", "EdgeWebAclArn")}Resources: {}\n`,
);
const DEPLOY_N1 = enc(
  `AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy, one grant more\n${declares("InstallId", "NodeRoleArn", "Hosting", "ApprovedEksAuditLogGroupArn", "ApprovedPublicZoneId", "ApprovedTrailLogGroupArn", "OwnVpcId", "EdgeUserPoolArn", "EdgeWebAclArn")}Resources: {}\n`,
);
const STORE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: release store\nResources: {}\n");
const GATE = readFileSync("infra/cloudformation/wardensec-gate.yaml");
const ZIP = enc("PK gate zip bytes");

const releaseOf = (
  base: Uint8Array,
  deploy: Uint8Array,
  gate: Uint8Array = GATE,
  zip = ZIP,
  o: { chart?: string; seq?: number; release?: string } = {},
) => {
  const files: Record<string, Uint8Array> = {
    "wardensec-base.yaml": base,
    "wardensec-base-sign-in.yaml": enc("Resources: {}\n"),
    "wardensec-boundaries.yaml": enc("Resources: {}\n"),
    "wardensec-base-deploy.yaml": deploy,
    "wardensec-base-deploy-ecs.yaml": deploy,
    "wardensec-release.yaml": STORE,
    "wardensec-gate.yaml": gate,
    "wardensec-gate.zip": zip,
  };
  const release = verifiedWith(
    {
      "wardensec-base.yaml": { bytes: base, delivery: ["inline"] },
      "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-base-deploy.yaml": { bytes: deploy, delivery: ["inline"] },
      "wardensec-base-deploy-ecs.yaml": { bytes: deploy, delivery: ["inline"] },
      "wardensec-release.yaml": { bytes: STORE, delivery: ["inline"] },
      "wardensec-gate.yaml": { bytes: gate, delivery: ["bucket"] },
      "wardensec-gate.zip": { bytes: zip },
    },
    o,
  );
  return { release, read: (name: string) => files[name] ?? null };
};
const N = releaseOf(BROKEN, DEPLOY_N);
const N1 = releaseOf(FIXED, DEPLOY_N1);
const ADMIN = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`;
const baseUpdateLoader = (pkg: string) => {
  if (pkg === CREDENTIALS_PKG) return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve({}) });
  if (pkg === "@aws-sdk/client-sts") {
    class GetCallerIdentityCommand {
      constructor(readonly input: unknown) {}
    }
    class STSClient {
      send() {
        return Promise.resolve({ Arn: ADMIN, Account: ESTATE_ACCOUNT });
      }
    }
    return Promise.resolve({ STSClient, GetCallerIdentityCommand });
  }
  return Promise.reject(new Error(`setup mode asked for ${pkg}`));
};

async function installedByN(ecs = false, version = N, orgId = "", exactProposals = false) {
  const e = bootstrapEstate({ eksAudit: exactProposals });
  const out = await runA02(
    {
      aws: e.aws,
      window: new WindowWorld().port(),
      region: "us-east-1",
      confirm: async () => true,
      sleep: () => Promise.resolve(),
    },
    {
      release: version.release,
      read: version.read,
      account: ESTATE_ACCOUNT,
      principalArn: ADMIN,
      base: {
        ConsoleHostname: "console.example.com",
        InstallerTrust: ecs ? "role" : "iam-role",
        InstallerPrincipals: ADMIN,
        NodeRoleArn: "",
        OrgId: orgId,
      },
      gate: {
        ...(ecs ? { Hosting: "ecs" } : {}),
        ClusterName: ecs ? "" : "demo",
        ClusterSecurityGroupId: ecs ? "" : "sg-01234567",
        VpcId: ecs ? "" : "vpc-01234567",
        PrivateSubnetIds: ecs ? "" : "subnet-01234567",
        S3PrefixListId: "pl-01234567",
        OwnerEmail: "owner@example.com",
      },
      drawInstallId: () => "abcd2345",
    },
  );
  expect(out.state, JSON.stringify(out)).toBe("done");
  // DescribeStacks includes parameter defaults that were omitted from CreateChangeSet.
  for (const name of ["wardensec-base", "wardensec-base-deploy"]) {
    const stack = e.stacks.get(name);
    if (stack === undefined) throw new Error(`no ${name}`);
    stack.parameters = Object.fromEntries(
      [...declaredParameters(stack.template ?? "")].map((key) => [key, stack.parameters[key] ?? ""]),
    );
  }
  return e;
}

const deps = (e: ReturnType<typeof bootstrapEstate>, confirm: () => boolean = () => true) => ({
  aws: e.aws,
  window: new WindowWorld().port(),
  region: "us-east-1",
  sleep: () => Promise.resolve(),
  now: () => ESTATE_NOW,
  confirm: async () => confirm(),
});
const writes = (e: ReturnType<typeof bootstrapEstate>) =>
  e.aws.calls.filter((c) => ["CreateChangeSet", "ExecuteChangeSet", "PutObject", "DeleteStack"].includes(c.action));
/** The base update's own executions, by its change set names. */
const executed = (e: ReturnType<typeof bootstrapEstate>) =>
  writes(e).filter((c) => c.action === "ExecuteChangeSet" && String(c.input.ChangeSetName).includes("wd-base-update-"));

/** The estate's door with one test's answer in front of it; `next` asks the estate. */
const around = (
  e: ReturnType<typeof bootstrapEstate>,
  f: (action: string, input: Readonly<Record<string, unknown>>, next: () => Promise<unknown>) => unknown,
): AwsCaller =>
  ({
    call: async (service: never, action: string, input: Readonly<Record<string, unknown>>, output: never) =>
      f(action, input, () => e.aws.call(service, action, input, output)),
  }) as unknown as AwsCaller;

describe("warden base-update", () => {
  it.each(["upgrade", "retry", "wrong network", "lost approval"])(
    "binds Defend return routes on typed Watch endpoint subnets (%s)",
    async (mode) => {
      const e = await installedByN();
      const base = e.stacks.get("wardensec-base");
      const deploy = e.stacks.get("wardensec-base-deploy");
      const boundaries = e.stacks.get("wardensec-boundaries");
      if (!base || !deploy || !boundaries) throw new Error("missing administrator stacks");
      // Keep the separate key installation out of this route-only fixture.
      boundaries.parameters.DefendProduct = "defend";
      const slots = Array.from({ length: 6 }, (_, i) => "ApprovedEksNetwork" + (i + 1));
      const extend = (bytes: Uint8Array, names: string[], resources: string) =>
        Buffer.from(bytes)
          .toString()
          .replace(
            "Resources: {}",
            names.map((name) => "  " + name + ": {Type: String}").join("\n") + "\nResources:\n" + resources,
          );
      base.template = extend(
        BROKEN,
        ["InstallerClusterName", "ApprovedEksNetwork", "DefendProduct"],
        "  DeployRole: {Type: AWS::IAM::Role}\n",
      );
      deploy.template = extend(
        DEPLOY_N,
        ["ApprovedEksVpcId", "ApprovedEksSecurityGroupId", ...slots],
        slots
          .map(
            (_, i) =>
              `  DeployPolicy${i + 1}: {Type: AWS::IAM::ManagedPolicy, Metadata: {ApprovedNetworkCapacity: 1000}}`,
          )
          .join("\n"),
      );
      const watch = {
        vpcId: "vpc-01234567",
        securityGroupId: "sg-01234567",
        subnets: ["subnet-01234567"],
        routes: ["rtb-01234567"],
      };
      const control = "subnet-aaaaaaaa",
        table = "rtb-aaaaaaaa";
      Object.assign(base.parameters, {
        InstallerClusterName: "demo",
        ApprovedEksNetwork: JSON.stringify(mode === "retry" ? { ...watch, routes: [...watch.routes, table] } : watch),
        DefendProduct: mode === "retry" ? "defend" : "watch",
      });
      Object.assign(deploy.parameters, {
        ApprovedEksVpcId: watch.vpcId,
        ApprovedEksSecurityGroupId: watch.securityGroupId,
        ...Object.fromEntries(slots.map((k) => [k, ""])),
      });
      const networkReader = recordingAws({
        "eks:DescribeCluster": () => ({
          cluster: {
            name: "demo",
            resourcesVpcConfig: {
              vpcId: watch.vpcId,
              clusterSecurityGroupId: mode === "wrong network" ? "sg-11111111" : watch.securityGroupId,
              subnetIds: [control],
            },
          },
        }),
        "ec2:DescribeRouteTables": () => ({
          RouteTables: [
            { RouteTableId: table, VpcId: watch.vpcId, Associations: [{ Main: true }] },
            { RouteTableId: watch.routes[0], VpcId: watch.vpcId, Associations: [{ SubnetId: watch.subnets[0] }] },
          ],
        }),
        "ec2:DescribeSubnets": () => ({ Subnets: [{ SubnetId: control, VpcId: watch.vpcId }] }),
      });
      const aws = around(e, async (action, input, next) => {
        const answer = await next();
        const change = e.changeSets.get(String(input.ChangeSetName));
        if (action !== "DescribeChangeSet" || !change) return answer;
        return {
          ...(answer as object),
          Parameters: Object.entries(change.parameters).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue: mode === "lost approval" && slots.includes(ParameterKey) ? "" : ParameterValue,
          })),
          Changes: [
            {
              ResourceChange: {
                Action: "Modify",
                LogicalResourceId: change.stack === "wardensec-base" ? "DeployRole" : "DeployPolicy1",
                ResourceType: change.stack === "wardensec-base" ? "AWS::IAM::Role" : "AWS::IAM::ManagedPolicy",
                Replacement: "False",
              },
            },
          ],
        };
      });
      const target = releaseOf(enc(base.template), enc(deploy.template));
      const result = await runBaseUpdate(
        { ...deps(e), networkReader, aws },
        { ...target, addDefend: true, apply: true },
      );
      if (mode === "wrong network" || mode === "lost approval") {
        expect(result).toMatchObject({
          state: "refused",
          code: mode === "wrong network" ? "BASE_UPDATE_PARAMETERS_CHANGED" : "BASE_UPDATE_PLAN_CHANGED",
        });
        expect(executed(e).filter((c) => String(c.input.StackName).includes("base-deploy"))).toHaveLength(0);
        return;
      }
      expect(result, JSON.stringify(result)).toMatchObject({ state: "done" });
      const saved = e.stacks.get("wardensec-base")?.parameters.ApprovedEksNetwork;
      expect(JSON.parse(saved ?? "")).toEqual({ ...watch, routes: [...watch.routes, table] });
      const after = e.stacks.get("wardensec-base-deploy")?.parameters;
      const arns = slots.flatMap((slot) => after?.[slot]?.split(",") ?? []).filter(Boolean);
      expect(arns.sort()).toEqual(
        ["route-table/rtb-01234567", "route-table/" + table, "subnet/subnet-01234567"].map(
          (id) => `arn:aws:ec2:us-east-1:${ESTATE_ACCOUNT}:${id}`,
        ),
      );
    },
  );

  it.each(["iam-user-mfa", "identity-center"] as const)(
    "re-syncs %s auditor trust even when the installed sign-in template is current",
    async (mode) => {
      const e = await installedByN();
      const stackName = "wardensec-base-sign-in";
      const admin = e.stacks.get("wardensec-base");
      const signIn = e.stacks.get(stackName);
      if (!admin || !signIn) throw new Error("missing administrator stack fixture");
      const [one, two] = ["lead", "ops/auditor"].map((name) => `arn:aws:iam::${ESTATE_ACCOUNT}:user/${name}`);
      const iam = mode === "iam-user-mfa";
      const baseTemplate = enc(
        Buffer.from(BROKEN).toString().replace("Resources:", "  OperatorPermissionSets: {Type: String}\nResources:"),
      );
      const signInTemplate = `${declares("AuditorIamUser", "OperatorPermissionSets")}Resources:\n  AuditorRole: {Type: AWS::IAM::Role}\n`;
      const templates = {
        "wardensec-base.yaml": { bytes: baseTemplate, delivery: ["inline" as const] },
        "wardensec-base-sign-in.yaml": { bytes: enc(signInTemplate), delivery: ["inline" as const] },
        "wardensec-boundaries.yaml": {
          bytes: N.read("wardensec-boundaries.yaml") as Uint8Array,
          delivery: ["inline" as const],
        },
        "wardensec-base-deploy.yaml": { bytes: DEPLOY_N, delivery: ["inline" as const] },
        "wardensec-base-deploy-ecs.yaml": { bytes: DEPLOY_N, delivery: ["inline" as const] },
        "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket" as const] },
        "wardensec-gate.zip": { bytes: ZIP },
      };
      admin.template = Buffer.from(baseTemplate).toString();
      Object.assign(admin.parameters, {
        InstallerTrust: mode,
        InstallerPrincipals: iam ? one : "",
        OperatorPermissionSets: iam ? "" : "Audit",
      });
      signIn.template = signInTemplate;
      signIn.parameters = { AuditorIamUser: iam ? `${one},${two}` : "", OperatorPermissionSets: iam ? "" : "*" };
      const aws = around(e, async (action, input, next) => {
        const answer = await next();
        const change = e.changeSets.get(String(input.ChangeSetName));
        if (action !== "DescribeChangeSet" || change?.stack !== stackName) return answer;
        return {
          ...(answer as object),
          Parameters: Object.entries(change.parameters).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
          Changes: [
            {
              ResourceChange: {
                Action: "Modify",
                LogicalResourceId: "AuditorRole",
                ResourceType: "AWS::IAM::Role",
                Replacement: "False",
              },
            },
          ],
        };
      });
      const out = await runBaseUpdate(
        { ...deps(e), aws },
        {
          apply: true,
          release: verifiedWith(templates),
          read: (name) => templates[name as keyof typeof templates]?.bytes ?? null,
        },
      );
      expect(out, JSON.stringify(out)).toMatchObject({ state: "done" });
      expect(e.stacks.get(stackName)?.parameters).toEqual({
        AuditorIamUser: iam ? one : "",
        OperatorPermissionSets: iam ? "" : "Audit",
      });
      expect(executed(e).filter((call) => String(call.input.StackName).includes(stackName))).toHaveLength(1);
    },
  );

  const withHistory = it.skipIf(process.env.WD_NO_GIT_HISTORY === "1");
  withHistory("reviews and applies the log key to the previous split installation", async () => {
    const e = await installedByN(true);
    const signIn = "wardensec-base-sign-in";
    const boundaries = "wardensec-boundaries";
    const key = `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/00000000-0000-4000-8000-000000000006`;
    const ledger = e.stacks.get("wardensec-base")?.outputs.LedgerKeyArn;
    const old = e.stacks.get(signIn);
    const dns = e.stacks.get(boundaries);
    const gate = e.stacks.get("wardensec-gate");
    const base = e.stacks.get("wardensec-base");
    if (!base || !old || !dns || !gate || !ledger) throw new Error("missing live stack fixture");
    // Replay the last main templates before the log key was moved into the sign-in stack.
    const previous = "fe67fbb5f6ee72fdf801d3307dc6a1f235f1680f";
    for (const name of ["wardensec-base", signIn, boundaries, "wardensec-gate"]) {
      const stack = e.stacks.get(name);
      if (!stack) throw new Error(`missing ${name}`);
      const body = historicalTemplate(previous, `${name}.yaml`);
      stack.template = shippedTemplate(body).toString();
      stack.parameters = Object.fromEntries(
        Object.entries(parseTemplate(body.toString()).Parameters as CfnObject).map(([key, spec]) => [
          key,
          stack.parameters[key] ?? String((spec as CfnObject).Default ?? ""),
        ]),
      );
    }
    base.parameters.Hosting = "ecs";
    base.parameters.OperatorRoles = "create";
    base.parameters.InstallerTrust = "identity-center";
    base.parameters.OperatorPermissionSets = "";
    dns.parameters.Hosting = "ecs";
    delete old.outputs.LogsKeyArn;
    gate.parameters.GenesisHash = "a".repeat(64);
    const shipped = (name: string) => shippedTemplate(readFileSync(`infra/cloudformation/${name}.yaml`));
    const files: Parameters<typeof verifiedWith>[0] = {
      "wardensec-base.yaml": { bytes: shipped("wardensec-base"), delivery: ["inline"] },
      "wardensec-base-deploy-ecs.yaml": { bytes: DEPLOY_N, delivery: ["inline"] },
      [`${signIn}.yaml`]: { bytes: shipped(signIn), delivery: ["inline"] },
      [`${boundaries}.yaml`]: { bytes: shipped(boundaries), delivery: ["inline"] },
      "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
      "wardensec-gate.zip": { bytes: ZIP, delivery: ["bucket"] },
    };
    const release = verifiedWith(files);
    const row = (id: string, type: string, action: "Add" | "Modify", names: string[] = []) => ({
      Type: "Resource",
      ResourceChange: {
        Action: action,
        LogicalResourceId: id,
        ResourceType: type,
        ...(action === "Modify" ? { Replacement: "False" } : {}),
        Details: names.map((Name) => ({
          Target:
            Name === "AdminCreateUserConfig"
              ? {
                  Name,
                  Attribute: "Properties",
                  RequiresRecreation: "Never",
                  Path: "/Properties/AdminCreateUserConfig/InviteMessageTemplate/EmailMessage",
                }
              : { Name, Path: `/Properties/${Name}` },
        })),
      },
    });
    let extra = false;
    const aws = around(e, async (action, input, next) => {
      const held = e.changeSets.get(String(input.ChangeSetName));
      if (action === "CreateChangeSet" && String(input.StackName).includes(`stack/${boundaries}/`))
        expect(e.stacks.get(signIn)?.outputs.LogsKeyArn).toBe(key);
      if (action === "DescribeChangeSet" && held && ["wardensec-base", signIn, boundaries].includes(held.stack)) {
        const previousTemplate = e.stacks.get(held.stack)?.template;
        if (previousTemplate === undefined) throw new Error(`missing template for ${held.stack}`);
        const changes = templateResourceChanges(
          legacyUpgradeTemplate(enc(previousTemplate)),
          legacyUpgradeTemplate(enc(held.template)),
        ).map((change) => {
          if (change.action === "Remove") throw new Error(`unexpected removal of ${change.id}`);
          if (change.action === "Modify") {
            expect(change.replacesIdentity).toBe(false);
            expect(change.properties.every(({ update }) => update === "Mutable")).toBe(true);
          }
          return row(
            change.id,
            change.type,
            change.action,
            change.properties.map(({ name }) => name),
          );
        });
        if (extra && held.stack === boundaries)
          changes.push(row("DnsQueryLogGroup", "AWS::Logs::LogGroup", "Modify", ["RetentionInDays"]));
        return {
          ...((await next()) as object),
          Parameters: Object.entries(held.parameters).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
          Changes: changes,
        };
      }
      const result = await next();
      if (action === "ExecuteChangeSet" && held?.stack === signIn) {
        const updated = e.stacks.get(signIn);
        if (updated) {
          updated.outputs.LogsKeyArn = key;
          updated.outputs.AuditorRoleArn = `arn:aws:iam::${ESTATE_ACCOUNT}:role/wardensec-auditor`;
        }
      }
      return result;
    });
    const update = (apply: boolean, offset = 0, planSha256?: string) =>
      runBaseUpdate(
        { ...deps(e), aws, now: () => ESTATE_NOW + offset },
        { apply, planSha256, release, read: (name) => files[name]?.bytes ?? null },
      );
    const source = () => readInstallLogSettings(aws, ESTATE_ACCOUNT, "us-east-1", "abcd2345");
    expect(await source()).toBeUndefined();
    e.aws.calls.length = 0;
    const withoutConsent = await update(true);
    expect(withoutConsent, JSON.stringify(withoutConsent)).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_PARAMETERS_CHANGED",
    });
    expect(writes(e)).toEqual([]);
    const plan = await update(false, 1000);
    expect(plan).toMatchObject({ state: "planned", logKeyStage: true, accountWideConsent: true });
    if (plan.state !== "planned") throw new Error(JSON.stringify(plan));
    expect(baseUpdateLines(plan).join("\n")).toContain(`--plan-sha ${plan.planSha256}`);
    expect(await update(true, 2000)).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_PARAMETERS_CHANGED",
    });
    expect(executed(e)).toEqual([]);
    expect(await update(true, 3000, "0".repeat(64))).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_PLAN_CHANGED",
    });
    expect(executed(e)).toEqual([]);
    const first = await update(true, 4000, plan.planSha256);
    expect(first, JSON.stringify(first)).toMatchObject({
      state: "done",
      logKeyStage: true,
      steps: [{ stack: signIn, rows: [{ logicalId: "AuditorRole" }, { logicalId: "LogsKey" }] }],
    });
    expect(e.stacks.get(signIn)?.parameters).toMatchObject({
      LedgerKeyArn: ledger,
      OperatorRoles: "create",
      OperatorPermissionSets: "*",
    });
    expect(e.stacks.get(boundaries)?.parameters.LogsKeyArn).toBeUndefined();
    extra = true;
    const refused = await update(false, 5000);
    expect(refused, JSON.stringify(refused)).toMatchObject({ state: "refused", code: "BASE_UPDATE_CHANGE_REFUSED" });
    extra = false;
    const nextPlan = await update(false, 6000);
    if (nextPlan.state !== "planned") throw new Error(JSON.stringify(nextPlan));
    const second = await update(true, 7000, nextPlan.planSha256);
    expect(second, JSON.stringify(second)).toMatchObject({ state: "done" });
    expect(second.steps.find((step) => step.stack === "wardensec-base")).toMatchObject({
      state: "updated",
      rows: expect.arrayContaining([
        expect.objectContaining({ logicalId: "SecretsKey", action: "Modify", replacement: "False" }),
      ]),
    });
    expect(second.steps.find((step) => step.stack === boundaries)).toMatchObject({
      state: "updated",
      rows: expect.arrayContaining(
        [
          { logicalId: "DnsQueryLogGroup", action: "Modify", replacement: "False" },
          { logicalId: "WafLogGroup", action: "Modify", replacement: "False" },
          { logicalId: "TrailBus", action: "Modify", replacement: "False" },
        ].map((row) => expect.objectContaining(row)),
      ),
    });
    expect(e.stacks.get("wardensec-base")?.parameters.OperatorPermissionSets).toBe("*");
    expect(e.stacks.get(boundaries)?.parameters.LogsKeyArn).toBe(key);
    expect(await source()).toMatchObject({ key });
    const review = await reviewUpgradeDeployments({
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
      installId: "abcd2345",
      release: {
        ...release,
        text: { ...release.text, files: release.text.files.filter(({ name }) => Object.hasOwn(files, name)) },
      },
      template: (name) => files[name as keyof typeof files]?.bytes ?? null,
      signing: {},
      logSettings: source,
      current: (scope) => readUpgradeStartingState(aws, scope),
      codeVersion: async () => "archived",
    });
    expect(review?.intents.map((intent) => [intent.target.name, intent.parameters.LogsKeyArn])).toEqual([
      ["wardensec-gate", key],
    ]);
  });

  it.each(["unchanged", "code", "policy", "legacy ecs", "serial pin drift"] as const)(
    "updates the administrator applier for a changed signed template or archive (%s)",
    async (change) => {
      const serialPins = change === "serial pin drift";
      const changed = change === "code" || change === "legacy ecs" || serialPins;
      const legacyEcs = change === "legacy ecs";
      const base =
        legacyEcs || serialPins
          ? enc(
              Buffer.from(BROKEN)
                .toString()
                .replace(
                  "Parameters:\n",
                  `Parameters:\n  ${serialPins ? "DeployJournalVersion" : "Hosting"}: {Type: String}\n`,
                ),
            )
          : BROKEN;
      const fixture = legacyEcs || serialPins ? releaseOf(base, DEPLOY_N) : N;
      const e = await installedByN(legacyEcs, fixture, "", serialPins);
      const template = shippedTemplate(readFileSync("infra/cloudformation/wardensec-applier.yaml"));
      const zip = enc("verified applier");
      const sha = createHash("sha256").update(zip);
      const checksum = sha.copy().digest("base64");
      const hash = sha.digest("hex");
      const installedTemplate = template.toString("utf8");
      const previousTemplate =
        change === "policy"
          ? installedTemplate
              .replace(/^ +?- cloudformation:DescribeEvents\n/gm, "")
              .replace(/^ +?- !Sub "[^"\n]+:changeSet\/wd-applier-\*\/\*"\n/gm, "")
          : installedTemplate;
      e.stacks.set("wardensec-applier", {
        status: "CREATE_COMPLETE",
        parameters: {
          InstallId: "abcd2345",
          DeploymentCustodianArn: ADMIN,
          OrgId: "",
          ...(change === "unchanged" ? { Hosting: "eks" } : {}),
          ApplierZipSha256: changed ? "1".repeat(64) : hash,
          ApplierZipVersion: "old",
          ApplierReserveConcurrency: "no",
        },
        outputs: { DeploymentArtifactBucketName: `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345` },
        template: previousTemplate,
      });
      if (changed) e.deploymentArtifacts.set(`code/${hash}`, { bytes: zip, checksum, version: "new", sse: "AES256" });
      const release = verifiedWith({
        "wardensec-base.yaml": { bytes: base, delivery: ["inline"] },
        "wardensec-base-deploy.yaml": { bytes: DEPLOY_N, delivery: ["inline"] },
        "wardensec-base-deploy-ecs.yaml": { bytes: DEPLOY_N, delivery: ["inline"] },
        "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
        "wardensec-gate.zip": { bytes: ZIP },
        "wardensec-applier.yaml": { bytes: template, delivery: ["inline"] },
        "wardensec-applier.zip": { bytes: zip },
      });
      const inputs = deps(e);
      let serial: Awaited<ReturnType<typeof serialEstateFixture>> | undefined;
      if (serialPins) {
        serial = await serialEstateFixture(SERIAL_SCOPE);
        const installed = e.stacks.get("wardensec-base");
        if (!installed) throw new Error("base missing");
        installed.parameters.DeployJournalVersion = serial.initial.version;
        installed.outputs.DeployRoleArn = serial.state.baseRoleArn;
        Object.assign(inputs, {
          window: {
            ...inputs.window,
            roleGeneration: "2",
            policyScope: "eks",
            roleTags: () => Promise.resolve({ "wardensec:hosting": "eks" }),
          },
        });
      }
      let sendToken: unknown;
      const confirm = vi.fn(inputs.confirm);
      const aws = around(e, async (action, input, next) => {
        if (serial && action === "DescribeStackEvents") {
          return {
            StackEvents: [
              {
                StackId: input.StackName,
                PhysicalResourceId: input.StackName,
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: "UPDATE_COMPLETE",
                ClientRequestToken: sendToken,
              },
            ],
          };
        }
        const answer = await next();
        if (serial && action === "ExecuteChangeSet") {
          expect((await serial.journal.read())?.state.baseUpdate).toBeDefined();
          sendToken = input.ClientRequestToken;
          const app = e.stacks.get("wardensec-applier");
          if (app) app.parameters.ApplierZipVersion = "changed-after-execute";
        }
        if (change !== "policy" || action !== "DescribeChangeSet") return answer;
        const details = answer as { StackId?: string };
        if (details.StackId?.includes(":stack/wardensec-applier/"))
          return {
            ...(answer as object),
            Changes: [
              {
                ResourceChange: {
                  Action: "Modify",
                  Scope: ["Properties"],
                  Details: [],
                  LogicalResourceId: "ApplierBoundary",
                  ResourceType: "AWS::IAM::ManagedPolicy",
                  Replacement: "False",
                },
              },
            ],
          };
        return answer;
      });
      const out = await runBaseUpdate(
        { ...inputs, aws: serial ? serial.door(aws) : aws, confirm, sessionExpires: ESTATE_NOW + 3600000 },
        {
          release,
          read: (name) => (name === "wardensec-applier.yaml" ? template : fixture.read(name)),
          apply: true,
        },
      );
      if (serial) {
        expect(out, JSON.stringify(out)).toMatchObject({
          state: "refused",
          code: "BASE_UPDATE_FAILED",
          detail: expect.stringContaining("did not read back the approved archive"),
        });
        expect(typeof sendToken).toBe("string");
        expect((await serial.journal.read())?.state.baseUpdate).toBeUndefined();
        return;
      }
      expect(out.state, JSON.stringify(out)).toBe("done");
      expect(out.steps.some(({ stack }) => stack === "wardensec-applier")).toBe(change !== "unchanged");
      expect(e.stacks.get("wardensec-applier")?.template).toBe(installedTemplate);
      expect(e.stacks.get("wardensec-applier")?.parameters.Hosting).toBe(legacyEcs ? "ecs" : "eks");
      if (change === "policy") {
        const updatedTemplate = e.stacks.get("wardensec-applier")?.template;
        expect(previousTemplate).not.toContain("cloudformation:DescribeEvents");
        expect(previousTemplate).not.toContain(":changeSet/wd-applier-*/*");
        expect(updatedTemplate).toContain("cloudformation:DescribeEvents");
        expect(updatedTemplate).toContain(":changeSet/wd-applier-*/*");
        expect(confirm).toHaveBeenCalledWith(
          expect.objectContaining({
            stack: "wardensec-applier",
            planSha256: expect.stringMatching(/^[a-f0-9]{64}$/),
            rows: expect.arrayContaining([expect.objectContaining({ logicalId: "ApplierBoundary", action: "Modify" })]),
          }),
        );
      }
      expect(e.stacks.get("wardensec-applier")?.parameters.ApplierZipVersion).toBe(changed ? "new" : "old");
    },
  );

  describe("the applier archive this release brings", () => {
    const template = shippedTemplate(readFileSync("infra/cloudformation/wardensec-applier.yaml"));
    const zip = enc("verified applier of the next release");
    const hash = createHash("sha256").update(zip).digest("hex");
    const key = `code/${hash}`;

    /** An install on an earlier archive, with its base and applier already on one hosting. */
    async function earlierApplier(hosting: "ecs" | "eks" = "eks") {
      const ecs = hosting === "ecs";
      const base = ecs
        ? enc(Buffer.from(BROKEN).toString().replace("Parameters:\n", "Parameters:\n  Hosting: {Type: String}\n"))
        : BROKEN;
      const fixture = ecs ? releaseOf(base, DEPLOY_N) : N;
      const e = await installedByN(ecs, fixture);
      if (ecs) expect(e.stacks.get("wardensec-base")?.parameters.Hosting).toBe("ecs");
      e.stacks.set("wardensec-applier", {
        status: "CREATE_COMPLETE",
        parameters: {
          InstallId: "abcd2345",
          DeploymentCustodianArn: ADMIN,
          OrgId: "",
          Hosting: hosting,
          ApplierZipSha256: "1".repeat(64),
          ApplierZipVersion: "old",
          ApplierReserveConcurrency: "no",
        },
        outputs: { DeploymentArtifactBucketName: `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345` },
        template: template.toString("utf8"),
      });
      const release = verifiedWith({
        "wardensec-base.yaml": { bytes: base, delivery: ["inline"] },
        "wardensec-base-deploy.yaml": { bytes: DEPLOY_N, delivery: ["inline"] },
        "wardensec-base-deploy-ecs.yaml": { bytes: DEPLOY_N, delivery: ["inline"] },
        "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
        "wardensec-gate.zip": { bytes: ZIP },
        "wardensec-applier.yaml": { bytes: template, delivery: ["inline"] },
        "wardensec-applier.zip": { bytes: zip },
      });
      const shown: string[] = [];
      let second = 0;
      const run = (
        input: { apply: boolean; planSha256?: string },
        o: { aws?: AwsCaller; archive?: Uint8Array | null } = {},
      ) =>
        runBaseUpdate(
          {
            ...deps(e),
            aws: o.aws ?? e.aws,
            now: () => ESTATE_NOW + 1000 * second++,
            showTarget: (line) => void shown.push(line),
          },
          {
            release,
            read: (name) =>
              name === "wardensec-applier.yaml"
                ? template
                : name === "wardensec-applier.zip"
                  ? o.archive === undefined
                    ? zip
                    : o.archive
                  : fixture.read(name),
            ...input,
          },
        );
      const since = e.aws.calls.length;
      const sent = (action: string) => e.aws.calls.slice(since).filter((c) => c.action === action);
      return { e, run, shown, sent, applier: () => e.stacks.get("wardensec-applier")?.parameters };
    }
    const stored = `Stored the verified applier archive ${hash}. No stack has changed.`;

    it.each(["eks", "ecs"] as const)("uploads a missing archive once and applies it (%s)", async (hosting) => {
      const { e, run, shown, sent, applier } = await earlierApplier(hosting);
      const out = await run({ apply: true });
      expect(out, JSON.stringify(out)).toMatchObject({ state: "done" });
      expect(sent("PutObject").map((c) => c.input)).toEqual([
        expect.objectContaining({
          Bucket: `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345`,
          Key: key,
          IfNoneMatch: "*",
          ExpectedBucketOwner: ESTATE_ACCOUNT,
          ChecksumSHA256: Buffer.from(hash, "hex").toString("base64"),
        }),
      ]);
      const version = e.deploymentArtifacts.get(key)?.version;
      expect(version).toMatch(/^v/);
      expect(applier()).toMatchObject({ Hosting: hosting, ApplierZipSha256: hash, ApplierZipVersion: version });
      expect(shown.filter((line) => line === stored)).toHaveLength(1);
    });

    it("uploads for --plan, so --plan-sha applies that same plan", async () => {
      const { e, run, shown, sent, applier } = await earlierApplier();
      const plan = await run({ apply: false });
      if (plan.state !== "planned") throw new Error(JSON.stringify(plan));
      expect(plan.steps).toContainEqual(expect.objectContaining({ stack: "wardensec-applier", state: "planned" }));
      expect(sent("PutObject")).toHaveLength(1);
      expect(sent("ExecuteChangeSet")).toEqual([]);
      expect(applier()?.ApplierZipVersion).toBe("old");
      const out = await run({ apply: true, planSha256: plan.planSha256 });
      expect(out, JSON.stringify(out)).toMatchObject({ state: "done" });
      expect(sent("PutObject")).toHaveLength(1);
      expect(shown.filter((line) => line === stored)).toHaveLength(1);
      expect(applier()).toMatchObject({
        ApplierZipSha256: hash,
        ApplierZipVersion: e.deploymentArtifacts.get(key)?.version,
      });
    });

    it.each([
      ["--plan", false, enc("other bytes")],
      ["apply", true, enc("other bytes")],
      ["apply without the file", true, null],
    ] as const)("uploads nothing when the archive is not the release's (%s)", async (_mode, apply, archive) => {
      const { run, sent } = await earlierApplier();
      expect(await run({ apply }, { archive })).toMatchObject({
        state: "refused",
        code: "BASE_UPDATE_TEMPLATE_REFUSED",
        detail: "The deployment applier archive differs from the verified release.",
      });
      expect(sent("PutObject")).toEqual([]);
      expect(sent("CreateChangeSet")).toEqual([]);
    });

    it.each([false, true])("uploads nothing when the archive read is denied (apply: %s)", async (apply) => {
      const { e, run, sent } = await earlierApplier();
      const aws = around(e, (action, _input, next) => {
        if (action === "HeadObject") throw new AwsCallError("s3", "HeadObject", "Forbidden", 403);
        return next();
      });
      expect(await run({ apply }, { aws })).toMatchObject({ state: "refused", code: "BASE_UPDATE_TEMPLATE_REFUSED" });
      expect(sent("PutObject")).toEqual([]);
      expect(sent("CreateChangeSet")).toEqual([]);
    });

    it.each([false, true])("names a refused upload's cause and the custodian (apply: %s)", async (apply) => {
      const { e, run, shown, sent, applier } = await earlierApplier();
      const aws = around(e, (action, _input, next) => {
        if (action === "PutObject") throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
        return next();
      });
      const out = await run({ apply }, { aws });
      expect(out, JSON.stringify(out)).toMatchObject({ state: "refused", code: "BASE_UPDATE_FAILED" });
      const said = baseUpdateLines(out).join("\n");
      expect(said).toContain("(AccessDenied)");
      expect(said).toContain(`deployment custodian ${ADMIN}`);
      expect(said).toContain("No stack has changed.");
      expect(shown).not.toContain(stored);
      expect(sent("CreateChangeSet")).toEqual([]);
      expect(applier()?.ApplierZipVersion).toBe("old");
    });

    it("refuses an archive that appears during the upload with other bytes", async () => {
      const { e, run, sent } = await earlierApplier();
      const aws = around(e, (action, _input, next) => {
        if (action === "PutObject")
          e.deploymentArtifacts.set(key, { bytes: enc("other"), checksum: "other", version: "v9", sse: "AES256" });
        return next();
      });
      const out = await run({ apply: true }, { aws });
      expect(out, JSON.stringify(out)).toMatchObject({
        state: "refused",
        code: "BASE_UPDATE_FAILED",
        detail: expect.stringContaining("(RELEASE_OBJECT_TAMPERED)"),
      });
      expect(sent("CreateChangeSet")).toEqual([]);
    });

    it("uploads nothing when upgrade already stored the archive", async () => {
      const { e, run, shown, sent, applier } = await earlierApplier();
      const checksum = Buffer.from(hash, "hex").toString("base64");
      e.deploymentArtifacts.set(key, { bytes: zip, checksum, version: "from-upgrade", sse: "AES256" });
      const out = await run({ apply: true });
      expect(out, JSON.stringify(out)).toMatchObject({ state: "done" });
      expect(sent("PutObject")).toEqual([]);
      expect(shown).not.toContain(stored);
      expect(applier()).toMatchObject({ ApplierZipSha256: hash, ApplierZipVersion: "from-upgrade" });
    });
  });

  // An install made before the applier's grants were split from its boundary: the administrator update adds the two
  // grant policies and modifies the boundary and role in place, and nothing else may ride along.
  it.each(["layout", "foreign add", "reader", "rename", "replace", "unreadable"] as const)(
    "updates an earlier applier to the split grant layout in place (%s)",
    async (variant) => {
      const fixture = N;
      const e = await installedByN(false, fixture);
      const template = shippedTemplate(readFileSync("infra/cloudformation/wardensec-applier.yaml"));
      const zip = enc("verified applier");
      const hash = createHash("sha256").update(zip).digest("hex");
      const installedTemplate = template.toString("utf8");
      const previousTemplate =
        variant === "reader"
          ? installedTemplate
              .replace(
                /\n {2}ApplierBoundary:[\s\S]*?\n {2}ApplierFunction:/,
                "\n" +
                  readFileSync("tools/__fixtures__/applier-before-reader.yaml", "utf8").slice("Resources:\n".length) +
                  "  ApplierFunction:",
              )
              .replace(/\n {2}FuseClockLogGroup:[\s\S]*?\n {2}FuseClockFunction:/, "\n  FuseClockFunction:")
              .replace(/ {4}DependsOn: (Applier|FuseClock)LogGroup\n/g, "")
          : installedTemplate
              .replace(/\n {2}ApplierGrants:[\s\S]*?\n {2}ApplierArtifactPins:/, "\n  ApplierArtifactPins:")
              .replace(
                "ManagedPolicyArns: [!Ref ApplierGrants, !Ref ApplierReadGrants, !Ref ApplierArtifactPins]",
                "ManagedPolicyArns: [!Ref ApplierBoundary, !Ref ApplierArtifactPins]",
              );
      expect(previousTemplate).not.toContain(variant === "reader" ? "ApplierReadRole" : "ApplierGrants");
      expect(previousTemplate).not.toBe(installedTemplate);
      e.stacks.set("wardensec-applier", {
        status: "CREATE_COMPLETE",
        parameters: {
          InstallId: "abcd2345",
          DeploymentCustodianArn: ADMIN,
          OrgId: "",
          ApplierZipSha256: hash,
          ApplierZipVersion: "old",
          ApplierReserveConcurrency: "no",
        },
        outputs: { DeploymentArtifactBucketName: `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345` },
        template: previousTemplate,
      });
      const release = verifiedWith({
        "wardensec-base.yaml": { bytes: BROKEN, delivery: ["inline"] },
        "wardensec-base-deploy.yaml": { bytes: DEPLOY_N, delivery: ["inline"] },
        "wardensec-base-deploy-ecs.yaml": { bytes: DEPLOY_N, delivery: ["inline"] },
        "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
        "wardensec-gate.zip": { bytes: ZIP },
        "wardensec-applier.yaml": { bytes: template, delivery: ["inline"] },
        "wardensec-applier.zip": { bytes: zip },
      });
      const inputs = deps(e);
      const confirm = vi.fn(inputs.confirm);
      const row = (Action: string, LogicalResourceId: string, ResourceType = "AWS::IAM::ManagedPolicy") => ({
        ResourceChange: {
          Action,
          Scope: Action === "Add" ? [] : ["Properties"],
          Details: [],
          LogicalResourceId,
          ResourceType,
          ...(Action === "Modify" ? { Replacement: "False" } : {}),
        },
      });
      const journal = {
        ResourceChange: {
          ...row("Modify", "ApplierJournal", "AWS::S3::Bucket").ResourceChange,
          Replacement: variant === "replace" ? "True" : "False",
          Details:
            variant === "unreadable"
              ? []
              : [
                  {
                    Target: {
                      Attribute: "Properties",
                      Name: "BucketEncryption",
                      Path: "/Properties/BucketEncryption",
                      RequiresRecreation: "Never",
                    },
                  },
                  ...(variant === "rename"
                    ? [
                        {
                          Target: {
                            Attribute: "Properties",
                            Name: "BucketName",
                            Path: "/Properties/BucketName",
                            RequiresRecreation: "Always",
                          },
                        },
                      ]
                    : []),
                ],
        },
      };
      const aws = around(e, async (action, _input, next) => {
        const answer = await next();
        if (action !== "DescribeChangeSet") return answer;
        const details = answer as { StackId?: string };
        if (!details.StackId?.includes(":stack/wardensec-applier/")) return answer;
        return {
          ...(answer as object),
          Changes: [
            journal,
            row("Modify", "ApplierJournalCustody", "AWS::S3::BucketPolicy"),
            row("Modify", "ApplierBoundary"),
            row(variant === "reader" ? "Modify" : "Add", "ApplierGrants"),
            row(variant === "reader" ? "Modify" : "Add", "ApplierReadGrants"),
            row("Add", "ApplierReadBoundary"),
            row("Add", "ApplierReadRole", "AWS::IAM::Role"),
            row("Modify", "FuseClockBoundary"),
            row("Add", "ApplierLogGroup", "AWS::Logs::LogGroup"),
            row("Add", "FuseClockLogGroup", "AWS::Logs::LogGroup"),
            ...(variant === "reader" ? [] : [row("Modify", "ApplierRole", "AWS::IAM::Role")]),
            ...(variant === "foreign add" ? [row("Add", "ApplierOther")] : []),
          ],
        };
      });
      const out = await runBaseUpdate(
        { ...inputs, aws, confirm },
        {
          release,
          read: (name) => (name === "wardensec-applier.yaml" ? template : fixture.read(name)),
          apply: true,
        },
      );
      if (["rename", "replace", "unreadable"].includes(variant)) {
        expect(out).toMatchObject({ state: "refused", detail: expect.stringContaining("in-place encryption update") });
        expect(confirm).not.toHaveBeenCalled();
        return;
      }
      if (variant === "foreign add") {
        expect(out.state, JSON.stringify(out)).not.toBe("done");
        expect(JSON.stringify(out)).toContain("outside the applier function and its policies");
        return;
      }
      expect(out.state, JSON.stringify(out)).toBe("done");
      expect(confirm).toHaveBeenCalledWith(
        expect.objectContaining({
          stack: "wardensec-applier",
          rows: expect.arrayContaining([
            expect.objectContaining({ logicalId: "ApplierBoundary", action: "Modify" }),
            expect.objectContaining({ logicalId: "ApplierGrants", action: variant === "reader" ? "Modify" : "Add" }),
            expect.objectContaining({
              logicalId: "ApplierReadGrants",
              action: variant === "reader" ? "Modify" : "Add",
            }),
            expect.objectContaining({ logicalId: "ApplierReadBoundary", action: "Add" }),
            expect.objectContaining({ logicalId: "ApplierReadRole", action: "Add" }),
            expect.objectContaining({ logicalId: "ApplierLogGroup", action: "Add" }),
            expect.objectContaining({ logicalId: "FuseClockLogGroup", action: "Add" }),
          ]),
        }),
      );
      expect(e.stacks.get("wardensec-applier")?.template).toBe(installedTemplate);
      expect(e.stacks.get("wardensec-applier")?.template).toContain("Wardensec-Applier-Grants");
      // Policy-only: the existing immutable applier archive version is kept.
      expect(e.stacks.get("wardensec-applier")?.parameters.ApplierZipVersion).toBe("old");
    },
  );

  it.each([false, true])(
    "updates an earlier alpha.4 ECS template with the same parameter shape (deploy also changed: %s)",
    async (deployChanged) => {
      const base = readFileSync("infra/cloudformation/wardensec-base.yaml", "utf8");
      const deploy = readFileSync("infra/cloudformation/wardensec-base-deploy-ecs.yaml");
      // Restore the alpha.3 installer alias statement within the released base template.
      const oldBase = earlierAliasReads(base);
      const oldDeploy = deployChanged
        ? enc(deploy.toString().replace("Warden base deploy", "Earlier Warden base deploy"))
        : deploy;
      const e = await installedByN(true, releaseOf(shippedTemplate(enc(oldBase)), oldDeploy));
      const oldGate = e.stacks.get("wardensec-gate");
      if (oldGate === undefined) throw new Error("no gate");
      expect(oldGate.parameters.Hosting).toBe("ecs");
      e.stacks.set("wardensec-ecs", {
        status: "CREATE_COMPLETE",
        parameters: { InstallId: "abcd2345", Workload: "on" },
        outputs: {},
      });
      const journal = makeTempDir("wd-base-update-ecs-");
      writeFileSync(
        answersPath(journal),
        JSON.stringify({
          v: 3,
          hosting: "ecs",
          region: "us-east-1",
          zone: "wardensec.example.com",
          firstOperatorEmail: "owner@example.com",
          stateRetentionDays: "30",
          watchScope: "this-account",
        }),
      );
      const target = releaseOf(shippedTemplate(enc(base)), deploy, GATE, enc("new gate ZIP"));
      const window = new WindowWorld();
      const out: string[] = [];
      const err: string[] = [];
      const ask = vi.fn((question: string) => {
        expect(out.join("")).toContain(`Install abcd2345 in AWS account ${ESTATE_ACCOUNT}, Region us-east-1.`);
        expect(out.join("")).toContain("AWS's change list for wardensec-base");
        return Promise.resolve(/^Approve: type ([0-9a-f]{8}) $/.exec(question)?.[1] ?? "");
      });
      const bootstrap = vi.fn(({ region }: { region: string }) => ({
        aws: e.aws,
        window: window.port(),
        region,
        release: { verified: target.release, read: target.read },
      }));
      const gateInvoke = vi.fn(async () => ({
        ok: true,
        op: "status",
        mode: "post_genesis",
        genesis_hash: "a".repeat(64),
        install_id: "abcd2345",
        adopted: null,
        previous_adopted: null,
      }));
      const wired: SetupDeps = {
        env: { AWS_REGION: "eu-central-1" },
        stdout: (t) => void out.push(t),
        stderr: (t) => void err.push(t),
        exists: () => false,
        isTTY: true,
        now: () => ESTATE_NOW,
        loader: baseUpdateLoader,
        bootstrap,
        gateInvoke: () => gateInvoke,
        prompt: () => ({ ask, close: () => undefined }),
      };
      const args = ["setup", "base-update", "--journal", journal];
      expect(await setupDispatch([...args, "--launcher-local-only"], wired)).toBe(79);
      expect(bootstrap).not.toHaveBeenCalled();
      expect(await setupDispatch([...args, "--region", "eu-central-1"], wired)).toBe(65);
      expect(err.join("")).toContain("Nothing was changed. Rerun without --region.");
      expect(bootstrap).not.toHaveBeenCalled();
      oldGate.parameters.Hosting = "eks";
      const remote = [
        "setup",
        "base-update",
        "--journal",
        makeTempDir("wd-base-update-remote-"),
        "--region",
        "us-east-1",
        "--plan",
      ];
      expect(await releaseSetupCommand(remote, wired)).toBe(1);
      expect(err.join("")).toContain("The selected Region does not hold the expected ECS install.");
      err.length = 0;
      expect(await setupDispatch([...args, "--plan"], wired)).toBe(1);
      expect(err.join("")).toContain("The selected Region does not hold the expected ECS install.");
      expect(executed(e)).toEqual([]);
      oldGate.parameters.Hosting = "ecs";
      expect(await releaseSetupCommand(remote, wired), err.join("")).toBe(0);
      expect(executed(e)).toEqual([]);
      expect(await setupDispatch([...args, "--plan"], wired), err.join("")).toBe(0);
      expect(bootstrap).toHaveBeenLastCalledWith(expect.objectContaining({ region: "us-east-1" }));
      expect(out.join("")).toContain("after the first signature");
      expect(ask).not.toHaveBeenCalled();
      expect(executed(e)).toEqual([]);

      const id = /--plan-sha ([0-9a-f]{8})[0-9a-f]{56}/.exec(out.join(""))?.[1];
      expect(id).toBeDefined();
      ask.mockResolvedValueOnce("base-update");
      expect(await setupDispatch(args, wired)).toBe(1);
      expect(executed(e)).toEqual([]);
      ask.mockClear();
      expect(await setupDispatch(args, wired), err.join("")).toBe(0);
      expect(ask.mock.calls.map(([q]) => q)).toEqual(Array(deployChanged ? 2 : 1).fill(`Approve: type ${id} `));
      if (deployChanged) expect(out.join("")).toContain("AWS's change list for wardensec-base-deploy");
      expect(executed(e)).toHaveLength(deployChanged ? 2 : 1);
      expect(e.stacks.get("wardensec-base")?.template).toBe(shippedTemplate(enc(base)).toString());
      expect(e.stacks.get("wardensec-base-deploy")?.template).toBe(deploy.toString());
      expect(e.stacks.get("wardensec-gate")).toBe(oldGate);
      expect(gateInvoke).toHaveBeenCalledWith({ op: "status" });
      expect(window.calls.filter((c) => !c.startsWith("GetPolicyVersion "))).toEqual(
        deployChanged ? ["ListRoleTags", "ListAttachedRolePolicies"] : [],
      );
      expect(out.join("")).toMatch(new RegExp(`Rerun ${PINNED("upgrade")} with the same release options\\.`));
    },
  );

  it.each([
    { mode: "plan", flags: ["--plan"] },
    { mode: "plan hash", flags: ["--plan-sha", "a".repeat(64)] },
    { mode: "interactive", flags: [] },
  ])("refuses an organization-scoped base before planning or executing ($mode)", async ({ flags }) => {
    const estate = await installedByN(false, N, "o-abcdefghij");
    const readStart = estate.aws.calls.length;
    const ask = vi.fn(async () => "base-update");
    const window = new WindowWorld();
    const stderr = vi.fn();
    const journal = makeTempDir("wd-base-update-org-");
    const wired: SetupDeps = {
      env: { AWS_REGION: "us-east-1", WARDEN_JOURNAL_DIR: journal },
      stdout: vi.fn(),
      stderr,
      exists: () => false,
      isTTY: true,
      loader: baseUpdateLoader,
      bootstrap: () => ({
        aws: estate.aws,
        window: window.port(),
        region: "us-east-1",
        release: { verified: N1.release, read: N1.read },
      }),
      prompt: () => ({ ask, close: () => undefined }),
    };
    expect(await setupDispatch(["setup", "base-update", ...flags], wired)).toBe(1);
    expect(estate.aws.calls.slice(readStart).map(({ action, input }) => [action, input.StackName])).toEqual([
      ["DescribeStacks", "wardensec-base"],
    ]);
    expect(stderr.mock.calls).toEqual([
      [
        "BASE_UPDATE_ORG_SCOPE: In-place upgrades are unavailable for organization-scoped installs. Keep the current installation running and plan the migration with your AWS Organizations administrator.\n",
      ],
    ]);
    expect(wired.stdout).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
    expect(window.calls).toEqual([]);
  });

  it.each(["missing", "denied"])("refuses a base update when the live scope is %s", async (reason) => {
    const e = await installedByN(false, N, "o-abcdefghij");
    const base = e.stacks.get("wardensec-base");
    if (base === undefined) throw new Error("no base");
    delete base.parameters.OrgId;
    const aws: AwsCaller = {
      call: (...args) => {
        if (reason === "denied")
          return Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403));
        return e.aws.call(...args);
      },
    };
    const start = e.aws.calls.length;
    expect(await runBaseUpdate({ ...deps(e), aws }, { ...N1, apply: false })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_SCOPE_UNREAD",
    });
    expect(e.aws.calls.slice(start).map(({ action }) => action)).toEqual(
      reason === "missing" ? ["DescribeStacks"] : [],
    );
  });

  it.each(["ecs", "eks"] as const)(
    "brings a base made by an older release to the stored release's templates on %s, every value kept",
    async (hosting) => {
      const e = await installedByN(hosting === "ecs");
      const params = { ...e.stacks.get("wardensec-base")?.parameters };
      const before = writes(e).length;
      const recorded: Readonly<Record<string, unknown>>[] = [];
      const recordedCreates: Readonly<Record<string, unknown>>[] = [];
      const out = await runBaseUpdate(
        {
          ...deps(e),
          recordIntent(request) {
            // Every send records its exact request first: creates carry their type, executes do not.
            if (request.ChangeSetType === undefined) {
              expect(
                writes(e)
                  .slice(before)
                  .filter((call) => call.action === "ExecuteChangeSet"),
              ).toHaveLength(recorded.length);
              recorded.push(request);
            } else {
              expect(
                writes(e)
                  .slice(before)
                  .filter((call) => call.action === "CreateChangeSet"),
              ).toHaveLength(recordedCreates.length);
              recordedCreates.push(request);
            }
          },
        },
        { ...N1, apply: true },
      );
      expect(out.state, baseUpdateLines(out).join("\n")).toBe("done");
      expect(out.steps.map((s) => [s.stack, s.state])).toEqual([
        ["wardensec-base", "updated"],
        ["wardensec-base-sign-in", "current"],
        ["wardensec-boundaries", "current"],
        ["wardensec-base-deploy", "updated"],
        ["wardensec-gate", "current"],
      ]);
      expect(e.stacks.get("wardensec-base")?.template).toBe(new TextDecoder().decode(FIXED));
      expect(e.stacks.get("wardensec-base-deploy")?.template).toBe(new TextDecoder().decode(DEPLOY_N1));
      expect(e.stacks.get("wardensec-base")?.parameters).toEqual(params);
      // Only the two base stacks, under the administrator's own session, every parameter its live value.
      const made = writes(e).slice(before);
      expect(
        made.map(
          (c) =>
            `${c.action} ${
              String(c.input.StackName ?? "")
                .split("/")
                .at(1) ?? ""
            }`,
        ),
      ).toEqual([
        "CreateChangeSet wardensec-base",
        "CreateChangeSet wardensec-base-deploy",
        "ExecuteChangeSet wardensec-base",
        "ExecuteChangeSet wardensec-base-deploy",
      ]);
      expect(recorded).toEqual(made.filter((c) => c.action === "ExecuteChangeSet").map((call) => call.input));
      expect(recordedCreates).toEqual(made.filter((c) => c.action === "CreateChangeSet").map((call) => call.input));
      for (const c of made.filter((c) => c.action === "CreateChangeSet")) {
        observeUpdate("Administrator base repair", hosting, c.input);
        expect(c.input).not.toHaveProperty("RoleARN");
        expect(c.input.ChangeSetType).toBe("UPDATE");
        for (const p of c.input.Parameters as { UsePreviousValue?: boolean }[]) expect(p.UsePreviousValue).toBe(true);
      }
      // A02 then finds the base it can continue from: nothing more to do.
      const again = await runBaseUpdate(deps(e), { ...N1, apply: true });
      expect(again.steps.map((s) => s.state)).toEqual(["current", "current", "current", "current", "current"]);
    },
  );

  it("plans without executing, and applies without a terminal only the plan it was given", async () => {
    const e = await installedByN();
    const plan = await runBaseUpdate(deps(e), { ...N1, apply: false });
    expect(plan.state).toBe("planned");
    expect(executed(e)).toEqual([]);
    if (plan.state !== "planned") throw new Error("not planned");
    expect(baseUpdateLines(plan).join("\n")).toContain(`--plan-sha ${plan.planSha256}`);
    const wrong = await runBaseUpdate(
      deps(e, () => false),
      { ...N1, apply: true, planSha256: "0".repeat(64) },
    );
    expect(wrong).toMatchObject({ state: "refused", code: "BASE_UPDATE_PLAN_CHANGED" });
    expect(executed(e)).toEqual([]);
    const right = await runBaseUpdate(
      deps(e, () => false),
      { ...N1, apply: true, planSha256: plan.planSha256 },
    );
    expect(right.state).toBe("done");
  });

  it("rereads the approved base change set and names a newly changed resource", async () => {
    const e = await installedByN();
    let approved = false;
    const aws = around(e, async (action, input, next) => {
      const raw = await next();
      if (!approved || action !== "DescribeChangeSet" || input.IncludePropertyValues !== true) return raw;
      return {
        ...(raw as object),
        Changes: [
          {
            ResourceChange: {
              Action: "Modify",
              Scope: ["Properties"],
              Details: [],
              LogicalResourceId: "UnexpectedRole",
              ResourceType: "AWS::IAM::Role",
              Replacement: "False",
            },
          },
        ],
      };
    });
    const out = await runBaseUpdate(
      {
        ...deps(e, () => {
          approved = true;
          return true;
        }),
        aws,
      },
      { ...N1, apply: true },
    );
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_PLAN_CHANGED" });
    expect(out.state === "refused" && out.detail).toContain("UnexpectedRole");
    expect(executed(e)).toEqual([]);
  });

  it("permits only an in-place policy update on the base secrets key", () => {
    const target = {
      Name: "KeyPolicy",
      Path: "/Properties/KeyPolicy/Statement/0",
      Attribute: "Properties",
      RequiresRecreation: "Never",
    };
    const policy = {
      logicalId: "SecretsKey",
      resourceType: "AWS::KMS::Key",
      action: "Modify",
      replacement: "False",
      targets: [target],
    } as const;
    expect(baseRowRefusal([policy], "wardensec-base")).toBeNull();
    expect(baseRowRefusal([policy], "wardensec-boundaries")).toContain("SecretsKey");
    for (const change of [
      { logicalId: "LedgerKey" },
      { resourceType: "AWS::KMS::Alias" },
      { action: "Add" },
      { replacement: "True" },
      { replacement: "Conditional" },
      { targets: [] },
      { targets: [target, { Name: "Enabled" }] },
      { targets: [{ ...target, Path: "/Properties/KeyPolicyOther" }] },
      { targets: [{ ...target, RequiresRecreation: "Always" }] },
      { scope: ["Properties", "Tags"] },
    ] as const)
      expect(baseRowRefusal([{ ...policy, ...change }], "wardensec-base")).not.toBeNull();
  });

  it("holds the pool and OAuth client fixed across administrator updates after a keeper toggle", () => {
    const other = {
      action: "Modify",
      resourceType: "AWS::IAM::Role",
      logicalId: "AnalystRole",
      replacement: "False",
    } as const;
    expect(baseRowRefusal([other], "wardensec-base")).toBeNull();
    for (const [resourceType, logicalId] of [
      ["AWS::Cognito::UserPool", "UserPool"],
      ["AWS::Cognito::UserPoolClient", "UserPoolClient"],
    ] as const) {
      expect(
        baseRowRefusal([other, { action: "Modify", resourceType, logicalId, replacement: "False" }], "wardensec-base"),
      ).toContain(logicalId);
    }
  });

  it.each(["preserved", "inactive", "password-only", "before unread", "after unread", "MFA off", "foreign pool"])(
    "verifies protected sign-in during an invitation update (%s)",
    async (mode) => {
      const baseText = readFileSync("infra/cloudformation/wardensec-base.yaml", "utf8");
      const deploy = readFileSync("infra/cloudformation/wardensec-base-deploy-ecs.yaml");
      const oldText = earlierAliasReads(baseText);
      const oldParsed = parseTemplate(oldText);
      const oldResources = oldParsed.Resources as Record<string, Record<string, unknown>>;
      oldResources.UserPool = {
        ...oldResources.UserPool,
        Properties: {
          ...(oldResources.UserPool?.Properties as Record<string, unknown>),
          WebAuthnUserVerification: "preferred",
          WebAuthnFactorConfiguration: "SINGLE_FACTOR",
          Policies: {
            ...((oldResources.UserPool?.Properties as Record<string, unknown>)?.Policies as Record<string, unknown>),
            SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] },
          },
          AdminCreateUserConfig: {
            AllowAdminCreateUserOnly: true,
            InviteMessageTemplate: {
              EmailSubject: "Warden console: your first sign-in",
              EmailMessage: {
                "Fn::Sub": [
                  "Amazon Cognito sent this invitation for your Warden console: https://${ConsoleHostname}/",
                  "Sign-in host: wardensec-edge-${InstallId}.auth.${AWS::Region}.amazoncognito.com",
                  "",
                  "Sign in with your e-mail address and this temporary password (expires in 7 days): {####}",
                  "The account's internal name, shown for support, is {username}; sign in with your e-mail address, not this name.",
                  "",
                  "Sign in at the console address above once setup prints that the console is ready to open.",
                  "Have ready:",
                  "- The 7-day temporary password above",
                  "- A new password: at least 16 characters (uppercase, lowercase, number, symbol)",
                  "- An authenticator app",
                  "- The 13 setup words and a passkey",
                  "",
                  "Locked out? Run: warden door reissue (your e-mail), adding --reset-used if signed in before.",
                  "Help: https://${ConsoleHostname}/sign-in-help",
                  "Nobody from Warden will ever ask you for this password.",
                ].join("\n"),
              },
            },
          },
        },
      };
      oldResources.UserPoolClient = {
        ...oldResources.UserPoolClient,
        Properties: {
          ...(oldResources.UserPoolClient?.Properties as Record<string, unknown>),
          CallbackURLs: [
            { "Fn::Sub": "https://${ConsoleHostname}/oauth2/idpresponse" },
            { "Fn::Sub": "https://${SigningHostname}/oauth2/idpresponse" },
          ],
          ExplicitAuthFlows: ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"],
        },
      };
      const newResources = parseTemplate(baseText).Resources as Record<string, Record<string, unknown>>;
      const derivedChanges = [...new Set([...Object.keys(oldResources), ...Object.keys(newResources)])].flatMap(
        (id) => {
          const before = oldResources[id];
          const after = newResources[id];
          if (!before && after) {
            return [
              {
                Type: "Resource",
                ResourceChange: {
                  Action: "Add",
                  LogicalResourceId: id,
                  ResourceType: String(after.Type),
                  Scope: [] as string[],
                  Details: [] as unknown[],
                },
              },
            ];
          }
          if (before && !after) {
            return [
              {
                Type: "Resource",
                ResourceChange: {
                  Action: "Remove",
                  LogicalResourceId: id,
                  ResourceType: String(before.Type),
                  Scope: [] as string[],
                  Details: [] as unknown[],
                },
              },
            ];
          }
          if (before && after && canonicalJson(before as never) !== canonicalJson(after as never)) {
            return [
              {
                Type: "Resource",
                ResourceChange: {
                  Action: "Modify",
                  Scope: ["Properties"],
                  Details:
                    id === "UserPool"
                      ? [
                          {
                            Target: {
                              Attribute: "Properties",
                              Name: "AdminCreateUserConfig",
                              RequiresRecreation: "Never",
                              Path: "/Properties/AdminCreateUserConfig/InviteMessageTemplate/EmailMessage",
                            },
                          },
                        ]
                      : [],
                  LogicalResourceId: id,
                  ResourceType: String(after.Type),
                  Replacement: "False",
                },
              },
            ];
          }
          return [];
        },
      );
      const e = await installedByN(true, releaseOf(shippedTemplate(enc(oldText)), deploy));
      const target = releaseOf(shippedTemplate(enc(baseText)), deploy);
      let reads = 0;
      const aws = around(e, async (action, input, next) => {
        const answer = await next();
        if (action === "DescribeUserPool") {
          reads++;
          if ((mode === "before unread" && reads === 1) || (mode === "after unread" && reads === 2))
            throw Error("denied");
          const pool = (answer as { UserPool: Record<string, unknown> }).UserPool;
          pool.Policies = {
            PasswordPolicy: { MinimumLength: 16 },
            SignInPolicy: {
              AllowedFirstAuthFactors:
                reads === 2 && mode === "password-only" ? ["PASSWORD"] : ["PASSWORD", "WEB_AUTHN"],
            },
          };
          if (reads === 2 && mode === "inactive") pool.DeletionProtection = "INACTIVE";
          if (reads === 2 && mode === "MFA off") pool.MfaConfiguration = "OFF";
          if (reads === 2 && mode === "foreign pool") pool.UserPoolTags = {};
        }
        const change = e.changeSets.get(String(input.ChangeSetName));
        if (action === "DescribeChangeSet" && change?.stack === "wardensec-base")
          return { ...(answer as object), Changes: derivedChanges };
        return answer;
      });
      const out = await runBaseUpdate({ ...deps(e), aws }, { ...target, apply: true });
      if (mode === "preserved") expect(out.state, JSON.stringify(out)).toBe("done");
      else {
        expect(out).toMatchObject({
          state: "refused",
          code: mode === "before unread" ? "BASE_UPDATE_CHANGE_REFUSED" : "BASE_UPDATE_FAILED",
        });
        expect(JSON.stringify(out)).toContain("UserPool");
        if (mode === "before unread") expect(executed(e)).toEqual([]);
      }
      expect(reads).toBe(mode === "before unread" ? 1 : 2);
      const modifiedIds = derivedChanges.map((c) => c.ResourceChange.LogicalResourceId);
      expect(modifiedIds).toContain("UserPool");
      const pool = structuredClone(newResources.UserPool);
      if (!pool) throw new Error("Missing user pool in base template");
      const { EmailMessage } = (
        pool.Properties as {
          AdminCreateUserConfig: { InviteMessageTemplate: { EmailMessage: { "Fn::Sub": string } } };
        }
      ).AdminCreateUserConfig.InviteMessageTemplate;
      const html = EmailMessage["Fn::Sub"];
      expect(html).toContain("<p>- The 27 setup words and a passkey</p>");
      EmailMessage["Fn::Sub"] = html
        .replaceAll("<p>", "")
        .replaceAll("</p>", "")
        .replace("&#39;", "'")
        .replace("27 setup words", "13 setup words")
        .replace("Have ready:", "Have ready:\n- The 7-day temporary password above")
        .replace(/^(Sign in with|Sign in at|Locked out)/gm, "\n$1");
      expect(pool).toEqual(oldResources.UserPool);
      expect(modifiedIds).not.toContain("UserPoolClient");
      expect(modifiedIds.length).toBeGreaterThan(0);
    },
  );

  it("mentions saved queries once and only for an in-place administrator query change", () => {
    const stack = "wardensec-boundaries";
    const change = {
      action: "Modify",
      resourceType: "AWS::Logs::QueryDefinition",
      logicalId: "NoticesQuery",
      replacement: "False",
    } as const;
    const note = "This release changes saved queries through the administrator update.";
    expect(baseRowRefusal([change], stack)).toBeNull();
    expect(baseRowRefusal([change], "wardensec-base")).not.toBeNull();
    expect(baseRowRefusal([{ ...change, logicalId: "UnapprovedQuery" }], stack)).not.toBeNull();
    expect(baseRowRefusal([{ ...change, replacement: "True" }], stack)).not.toBeNull();
    expect(
      baseChangeLines([change, { ...change, logicalId: "CoverageByRunQuery" }], stack).filter((line) => line === note),
    ).toHaveLength(1);
    expect(baseChangeLines([], stack)).not.toContain(note);
  });

  it("refuses the released alpha.3 base layout before a state read or change set", async () => {
    const e = await installedByN(true);
    const prior = e.stacks.get("wardensec-base");
    if (!prior) throw new Error("missing base fixture");
    // Parameter keys in the released alpha.3 administrator base.
    const keys = [
      "InstallId",
      "InstallerTrust",
      "InstallerPrincipals",
      "PermissionSetName",
      "OrgId",
      "NodeRoleArn",
      "OperatorRoles",
      "OperatorPermissionSets",
      "PolicyCheckSubjects",
      "GitHubOidcProviderArn",
    ];
    prior.parameters = Object.fromEntries(keys.map((k) => [k, prior.parameters[k] ?? ""]));
    const first = e.aws.calls.length;
    const before = writes(e).length;
    const target = releaseOf(
      shippedTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml")),
      readFileSync("infra/cloudformation/wardensec-base-deploy.yaml"),
    );
    expect(await runBaseUpdate(deps(e), { ...target, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_PARAMETERS_CHANGED",
      detail: expect.stringMatching(new RegExp(`run \`warden uninstall\`, then run \`${PINNED("setup go")}\``)),
    });
    expect(writes(e)).toHaveLength(before);
    expect(e.aws.calls.slice(first).filter((c) => c.action === "GetObject")).toEqual([]);
  });

  it("gives an older deploy stack the installer cluster already recorded on its base", async () => {
    const base = enc(
      Buffer.from(BROKEN).toString("utf8").replace("Resources:", "  InstallerClusterName: {Type: String}\nResources:"),
    );
    const e = await installedByN();
    const installed = e.stacks.get("wardensec-base");
    if (installed === undefined) throw new Error("Missing base");
    installed.template = Buffer.from(base).toString("utf8");
    installed.parameters.InstallerClusterName = "approved-cluster";
    const deploy = enc(
      Buffer.from(DEPLOY_N1)
        .toString("utf8")
        .replace("Resources:", "  InstallerClusterName: {Type: String}\nResources:"),
    );
    const out = await runBaseUpdate(deps(e), { ...releaseOf(base, deploy), apply: false });
    expect(out.state, JSON.stringify(out)).toBe("planned");
    const change = e.aws.calls.find(
      (c) =>
        c.action === "CreateChangeSet" &&
        c.input.ChangeSetType === "UPDATE" &&
        String(c.input.StackName).includes("stack/wardensec-base-deploy/"),
    );
    expect(change?.input.Parameters).toContainEqual({
      ParameterKey: "InstallerClusterName",
      ParameterValue: "approved-cluster",
    });
  });

  it("refuses new parameter defaults before making a change set", async () => {
    const e = await installedByN();
    const target = releaseOf(
      enc(FIXED.toString().replace("Resources:", '  NewTrust: {Type: String, Default: "yes"}\nResources:')),
      DEPLOY_N1,
    );
    const before = writes(e).length;
    expect(await runBaseUpdate(deps(e), { ...target, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_PARAMETERS_CHANGED",
    });
    expect(writes(e)).toHaveLength(before);
  });

  it("refuses a release that moves the VPC to the base before creating any change set", async () => {
    const e = await installedByN(true);
    const prior = e.stacks.get("wardensec-base-deploy");
    if (prior === undefined) throw new Error("missing installed deploy stack");
    const { OwnVpcId: _old, ...parameters } = prior.parameters;
    e.stacks.set("wardensec-base-deploy", { ...prior, parameters });
    const deploy = enc(
      new TextDecoder().decode(DEPLOY_N1).replace("Resources:", "  OwnVpcId: {Type: String}\nResources:"),
    );
    const before = writes(e).length;
    const result = await runBaseUpdate(deps(e), { ...releaseOf(FIXED, deploy), apply: true });
    expect(result).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_PARAMETERS_CHANGED",
      detail: expect.stringMatching(
        new RegExp(
          `^This installation uses an older parameter layout, so run \`warden uninstall\`, then run \`${PINNED("setup go")}\` with the new release\\.$`,
        ),
      ),
    });
    expect(writes(e)).toHaveLength(before);
  });

  it("does not update deploy policies while they are attached for an operation", async () => {
    const e = await installedByN();
    const world = new WindowWorld();
    const result = await runBaseUpdate(
      {
        ...deps(e),
        window: world.port(),
        confirm: ({ stack }) => {
          if (stack === "wardensec-base-deploy") world.attached.add(world.policyArns[0] ?? "");
          return Promise.resolve(true);
        },
      },
      { ...N1, apply: true },
    );
    expect(result).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_DEPLOY_BUSY",
      steps: [
        { stack: "wardensec-base", state: "updated" },
        { stack: "wardensec-base-sign-in", state: "current" },
        { stack: "wardensec-boundaries", state: "current" },
      ],
    });
    expect(executed(e)).toHaveLength(1);
  });

  it("refuses a base stack returned from another Region", async () => {
    const e = await installedByN(true);
    expect(await runBaseUpdate({ ...deps(e), region: "eu-central-1" }, { ...N1, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_INSTALL_ID",
    });
    expect(executed(e)).toEqual([]);
  });

  it("executes nothing when the administrator says no", async () => {
    const e = await installedByN();
    const out = await runBaseUpdate(
      deps(e, () => false),
      { ...N1, apply: true },
    );
    expect(out).toMatchObject({ state: "not_executed", stack: "wardensec-base" });
    expect(executed(e)).toEqual([]);
    expect(e.stacks.get("wardensec-base")?.template).toBe(new TextDecoder().decode(BROKEN));
  });

  it("refuses with no base, a base under a service role, or a file that is not the release's", async () => {
    const empty = bootstrapEstate();
    expect(await runBaseUpdate(deps(empty), { ...N1, apply: true })).toMatchObject({ code: "BASE_UPDATE_NO_STACK" });
    const e = await installedByN();
    const base = e.stacks.get("wardensec-base");
    if (base !== undefined) base.role = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`;
    expect(await runBaseUpdate(deps(e), { ...N1, apply: true })).toMatchObject({
      code: "BASE_UPDATE_NOT_ADMIN_STACK",
    });
    const tampered = { ...N1, read: (name: string) => (name === "wardensec-base.yaml" ? BROKEN : N1.read(name)) };
    expect(await runBaseUpdate(deps(e), { ...tampered, apply: true })).toMatchObject({
      code: "BASE_UPDATE_TEMPLATE_REFUSED",
    });
    expect(executed(e)).toEqual([]);
  });

  it("runs on the base's install id, and refuses before any change set when another stack carries a different one", async () => {
    const e = await installedByN();
    expect(await readInstallId(carrierReader(e.aws))).toMatchObject({ ok: true, installId: "abcd2345" });
    const deploy = e.stacks.get("wardensec-base-deploy");
    if (deploy === undefined) throw new Error("A02 made no wardensec-base-deploy");
    e.stacks.set("wardensec-base-deploy", { ...deploy, parameters: { ...deploy.parameters, InstallId: "zzzz2345" } });
    const before = writes(e).length;
    const out = await runBaseUpdate(deps(e), { ...N1, apply: true });
    expect(out).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_INSTALL_ID",
      detail:
        "stack wardensec-base carries install abcd2345, but wardensec-base-deploy carries zzzz2345: one install's stacks must carry one id, so nothing runs until the stack carrying another id is removed; nothing was changed",
    });
    expect(writes(e).length).toBe(before);
  });

  it("holds AWS's change list to IAM resources added or modified in place", () => {
    const row = (action: string, type: string, replacement: ChangeRow["replacement"] = ""): ChangeRow => ({
      action,
      logicalId: "X",
      resourceType: type,
      replacement,
    });
    expect(
      baseRowRefusal([row("Modify", "AWS::IAM::Role", "False"), row("Add", "AWS::IAM::ManagedPolicy")]),
    ).toBeNull();
    expect(baseRowRefusal([row("Import", "AWS::IAM::Role")])).toContain("import X");
    expect(baseRowRefusal([row("Modify", "AWS::IAM::Role")])).toContain("modify X");
    expect(baseRowRefusal([row("Add", "AWS::IAM::User")])).toContain("AWS::IAM::User");
    expect(
      baseRowRefusal([
        {
          ...row("Modify", "AWS::IAM::Role", "False"),
          targets: [{ Path: "/Properties/PermissionsBoundary", BeforeValue: "existing boundary" }],
        },
      ]),
    ).toContain("permissions boundary assigned to X");
    expect(baseRowRefusal([row("Remove", "AWS::IAM::Role")])).toContain("remove X");
    expect(baseRowRefusal([row("Modify", "AWS::IAM::Role", "True")])).toContain("replaced");
    expect(baseRowRefusal([row("Add", "AWS::S3::Bucket")])).toContain("AWS::S3::Bucket");
    const role = (replacement: ChangeRow["replacement"]): ChangeRow => ({
      ...row("Modify", "AWS::IAM::Role", replacement),
      logicalId: "R",
    });
    const policy: ChangeRow = {
      ...row("Modify", "AWS::IAM::Policy", "Conditional"),
      causes: [{ source: "ResourceAttribute", entity: "R.Arn" }],
    };
    expect(baseRowRefusal([role("False"), policy])).toBeNull();
    expect(baseRowRefusal([role("True"), policy])).toContain("modify X (AWS::IAM::Policy, may be replaced)");
  });

  it("admits removal of the two legacy organization grants only for a single-account base", () => {
    const rows: ChangeRow[] = [
      { action: "Remove", logicalId: "MemberStackSetAdministrator", resourceType: "AWS::IAM::Role", replacement: "" },
      { action: "Remove", logicalId: "MemberAdminBoundary", resourceType: "AWS::IAM::ManagedPolicy", replacement: "" },
    ];
    expect(baseRowRefusal(rows, "wardensec-base", false, true)).toBeNull();
    expect(baseRowRefusal(rows, "wardensec-base", false, false)).toContain("remove MemberAdminBoundary");
    expect(baseRowRefusal(rows, "wardensec-applier", false, true)).toContain("remove MemberAdminBoundary");
    expect(
      baseRowRefusal(
        [...rows, { action: "Remove", logicalId: "DeployRole", resourceType: "AWS::IAM::Role", replacement: "" }],
        "wardensec-base",
        false,
        true,
      ),
    ).toContain("remove DeployRole");
  });
});

describe("base-update keeps every value the new template still takes", () => {
  it("reads the declared parameters: each two-space key under the top-level Parameters, and nothing else", () => {
    const t = [
      "AWSTemplateFormatVersion: '2010-09-09'",
      "Parameters:",
      "  InstallId: {Type: String}",
      "  OrgId:",
      "    Type: String",
      '    Default: ""',
      "Conditions:",
      '  HasOrg: !Not [!Equals [!Ref OrgId, ""]]',
      "Resources:",
      "  Role:",
      "    Type: AWS::IAM::Role",
    ].join("\n");
    expect([...declaredParameters(t)].sort()).toEqual(["InstallId", "OrgId"]);
  });

  it("takes the shipped base's own parameter list, with no parameter of an earlier template", async () => {
    const { readFileSync } = await import("node:fs");
    const base = readFileSync(new URL("../../../infra/cloudformation/wardensec-base.yaml", import.meta.url), "utf8");
    const declared = declaredParameters(base);
    expect(declared.has("InstallId")).toBe(true);
    expect(declared.has("NodeRoleArn")).toBe(true);
    expect(declared.has("WitnessAccountId")).toBe(false);
  });
});

// The gate A02 made runs that release's zip for good: A03 stocks every later release, the gate's own pre-genesis plans
// keep its code, and A02 never updates it. Before genesis base-update moves it, on the same card; after, only a signed
// release.adopt does.
describe("warden base-update moves the install service's code before the first signature", () => {
  const GATE_N2 = enc(GATE.toString("utf8").replace(/^Description:.*$/m, "Description: gate, one alarm more"));
  const ZIP_N2 = enc("PK gate zip bytes, the head reads its own environment");
  const N2 = releaseOf(BROKEN, DEPLOY_N, GATE_N2, ZIP_N2, { chart: "1.5.0", seq: 16, release: "v1.5.0-rc.7" });
  const hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
  type Estate = ReturnType<typeof bootstrapEstate>;
  const put = (e: Estate, key: string, b: Uint8Array, version: string) =>
    e.objects.set(key, { bytes: b, checksum: createHash("sha256").update(b).digest("base64"), version, sse: "AES256" });
  /** A03's stock of a release: its release.txt at its content address, and its stock manifest. */
  const stockText = (e: Estate, r: VerifiedRelease) => {
    const text = enc(releaseText(r.text));
    put(e, `sha256/${hex(text)}`, text, `r${hex(text).slice(0, 6)}`);
    put(e, `stock/${hex(text)}.txt`, enc(`json sha256:${"0".repeat(64)}\n`), "s1");
  };
  /** N2's gate zip and template, and the stocked releases: N, which the gate runs, and N2. */
  const stock = (e: Estate, running: VerifiedRelease | null = N.release) => {
    put(e, `sha256/${hex(ZIP_N2)}`, ZIP_N2, "z2");
    put(e, `sha256/${hex(GATE_N2)}`, GATE_N2, "t2");
    if (running !== null) stockText(e, running);
    stockText(e, N2.release);
  };
  const setGate = (e: Estate, params: Record<string, string>) => {
    const gate = e.stacks.get("wardensec-gate");
    if (gate === undefined) throw new Error("A02 made no install service");
    e.stacks.set("wardensec-gate", { ...gate, parameters: { ...gate.parameters, ...params } });
  };
  const gateMade = (e: Estate) =>
    writes(e).filter(
      (c) =>
        (c.input.StackName === "wardensec-gate" || String(c.input.StackName).includes("/wardensec-gate/")) &&
        c.action === "CreateChangeSet",
    ).length;
  it.each(["", "V2"])("gate code pins proposal and execution to the installed role %s", async (suffix) => {
    const e = await installedByN();
    stock(e);
    const gate = e.stacks.get("wardensec-gate");
    const base = e.stacks.get("wardensec-base");
    if (!gate || !base) throw new Error("missing gate or base");
    const legacy = "arn:aws:iam::" + ESTATE_ACCOUNT + ":role/Wardensec-Deploy";
    const installed = legacy + suffix;
    base.outputs.DeployRoleArn = installed;
    gate.parameters.DeployRoleSuffix = suffix;
    const input = deps(e);
    const world = new WindowWorld(ESTATE_ACCOUNT);
    world.tags.set("wardensec:hosting", "eks");
    const noop = () => Promise.resolve();
    const window = suffix
      ? {
          ...world.port(),
          roleGeneration: "2" as const,
          serialWindow: {
            now: () => Promise.resolve(world.nowMs),
            begin: noop,
            activate: noop,
            claim: noop,
            dispatch: noop,
            terminal: noop,
            park: noop,
            reopen: noop,
            finish: noop,
            reconcile: noop,
          },
        }
      : input.window;
    if (suffix) world.attached.add(fusePolicyArn(window.policyArns, "eks"));
    const d = { ...input, window };
    const plan = () => planGateCode(d, N2.release, GATE_N2, "wd-base-update-1234567890");
    const other = legacy + (suffix ? "" : "V2");
    gate.role = other;
    const before = gateMade(e);
    expect(await plan()).toMatchObject({
      state: "refused",
      detail: expect.stringContaining(`Wardensec-Deploy${suffix}`),
    });
    expect(gateMade(e)).toBe(before);
    gate.role = installed;
    base.outputs.DeployRoleArn = other;
    expect(await plan()).toMatchObject({ state: "refused" });
    expect(gateMade(e)).toBe(before);
    base.outputs.DeployRoleArn = installed;
    const installId = base.parameters.InstallId;
    if (!installId) throw new Error("missing base InstallId");
    base.parameters.InstallId = "zzzz2345";
    expect(await plan()).toMatchObject({ state: "refused" });
    base.parameters.InstallId = installId;
    gate.parameters.DeployRoleSuffix = suffix ? "" : "V2";
    expect(await plan()).toMatchObject({ state: "refused" });
    gate.parameters.DeployRoleSuffix = suffix;
    expect(gateMade(e)).toBe(before);
    const p = await plan();
    expect(p, JSON.stringify(p)).toMatchObject({ state: "planned" });
    expect(writes(e).at(-1)?.input.RoleARN).toBe(installed);
    if (p.state !== "planned") return;
    gate.role = other;
    expect(await applyGateCode(d, p)).toMatchObject({
      ok: false,
      detail: expect.stringContaining(`Wardensec-Deploy${suffix}`),
    });
    gate.role = installed;
    expect(await applyGateCode(d, p)).toEqual({ ok: true });
  });
  it.each(["valid", "missing", "expired", "changed caller", "expired during approval"] as const)(
    "opens the V2 gate window only for a verified administrator session (%s)",
    async (condition) => {
      const f = await serialEstateFixture(SERIAL_SCOPE);
      const base = enc(
        Buffer.from(BROKEN)
          .toString()
          .replace("Parameters:\n", "Parameters:\n  DeployJournalVersion: {Type: String}\n"),
      );
      const old = releaseOf(base, DEPLOY_N);
      const next = releaseOf(
        base,
        condition === "missing" || condition === "expired" ? DEPLOY_N1 : DEPLOY_N,
        GATE_N2,
        ZIP_N2,
        { chart: "1.5.0", seq: 16, release: N2.release.text.release },
      );
      const e = await installedByN(false, old, "", true);
      stock(e, old.release);
      stockText(e, next.release);
      const gate = e.stacks.get("wardensec-gate");
      const deployed = e.stacks.get("wardensec-base");
      if (!gate || !deployed) throw new Error("missing stacks");
      deployed.parameters.DeployJournalVersion = f.initial.version;
      deployed.outputs.DeployRoleArn = f.state.baseRoleArn;
      gate.parameters.DeployRoleSuffix = "V2";
      gate.role = f.state.baseRoleArn;
      const aws = f.door(
        around(e, async (action, input, send) => {
          const result = await send();
          if (action !== "DescribeStacks" || input.StackName !== "wardensec-base") return result;
          const response = result as { Stacks: Record<string, unknown>[] };
          return { Stacks: response.Stacks.map((stack) => ({ ...stack, StackId: f.state.baseId })) };
        }),
      );
      const estate = await readSerialWindowEstate(aws, SERIAL_SCOPE);
      if (!estate) throw new Error("missing serial estate");
      const close = callerCloseWindowJournal(aws, ESTATE_ACCOUNT, SERIAL_SCOPE.install, SERIAL_SCOPE.region);
      await closeWriter.enterCloseProtocol(close, f.bound, f.initial.version, estate.verify);
      const world = new WindowWorld(ESTATE_ACCOUNT);
      world.tags.set("wardensec:hosting", "eks");
      world.attached.add(fusePolicyArn(world.policyArns, "eks"));
      const approvals: string[] = [];
      const noop = () => Promise.resolve();
      // Keep setup's journal admission and approval checks. Substitute the physical IAM writer at the last boundary.
      const writer = vi.spyOn(closeWriter, "closeWindowWriter").mockImplementation(async (port, raw, options) => {
        const current = await port.journal.read();
        if (!current || !options.nextRun || raw.roleGeneration !== "2") throw new Error("missing serial binding");
        const binding = { ...current.state, ...options.nextRun, owner: options.execution };
        await port.journal.replace(current, binding);
        const checked = await options.verify(binding);
        approvals.push(checked.id);
        return {
          ...world.port(),
          roleGeneration: "2" as const,
          serialWindow: {
            now: () => Promise.resolve(world.nowMs),
            begin: noop,
            activate: noop,
            claim: noop,
            dispatch: noop,
            terminal: noop,
            park: noop,
            reopen: noop,
            finish: noop,
            reconcile: noop,
          },
        };
      });
      let now = ESTATE_NOW;
      let confirmed = false;
      const expires = condition === "expired" ? now : now + 3600000;
      const before = writes(e).length;
      const inputs = {
        ...deps(e),
        aws,
        now: () => now,
        ...(condition === "missing" ? {} : { sessionExpires: expires }),
        verifySession: () => Promise.resolve(!(confirmed && condition === "changed caller")),
        confirm: () => {
          confirmed = true;
          if (condition === "expired during approval") now = expires;
          return Promise.resolve(true);
        },
      };
      try {
        const result = await runBaseUpdate(inputs, { ...next, apply: true });
        const changes = writes(e).slice(before);
        if (condition === "valid") {
          expect(result.state, JSON.stringify(result)).toBe("done");
          expect(approvals).toHaveLength(2);
          expect(new Set(approvals).size).toBe(2);
          expect(changes.map((c) => c.action)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
          expect(changes[0]?.input.RoleARN).toBe(f.state.baseRoleArn);
          expect(e.stacks.get("wardensec-gate")?.parameters.GateZipSha256).toBe(hex(ZIP_N2));
        } else {
          expect(result.state, JSON.stringify(result)).toBe("refused");
          expect(changes.map((c) => c.action)).toEqual(
            condition === "missing" || condition === "expired" ? [] : ["CreateChangeSet"],
          );
          if (condition === "missing" || condition === "expired") {
            expect(result.state === "refused" && result.detail).toContain("session expiry");
            expect(writer).not.toHaveBeenCalled();
          }
        }
      } finally {
        writer.mockRestore();
      }
    },
  );

  const AUTHORITY = `wardensec-authority-${ESTATE_ACCOUNT}-abcd2345-g01`;

  it.each(["ecs", "eks"] as const)(
    "brings the install service to the stored release's zip and template on %s as Wardensec-Deploy, every other value kept",
    async (hosting) => {
      const e = await installedByN(hosting === "ecs");
      stock(e);
      const before = { ...e.stacks.get("wardensec-gate")?.parameters };
      const row = await readBootstrapRow(e.aws, new Date(0), N2.release);
      if (hosting === "eks") {
        expect(row.summary).toContain(`the stored release ships ${hex(ZIP_N2).slice(0, 12)}.`);
        expect(row.summary).toMatch(new RegExp(`${PINNED("base-update")} --plan, then ${PINNED("base-update")}\\.`));
      }
      const out = await runBaseUpdate(deps(e), { ...N2, apply: true });
      expect(out.state, baseUpdateLines(out).join("\n")).toBe("done");
      expect(out.steps.map((s) => [s.stack, s.state])).toEqual([
        ["wardensec-base", "current"],
        ["wardensec-base-sign-in", "current"],
        ["wardensec-boundaries", "current"],
        ["wardensec-base-deploy", "current"],
        ["wardensec-gate", "updated"],
      ]);
      const gate = e.stacks.get("wardensec-gate");
      expect(gate?.template).toBe(new TextDecoder().decode(GATE_N2));
      expect(gate?.parameters).toEqual({
        ...before,
        GateZipKey: "stock",
        GateZipSha256: hex(ZIP_N2),
        GateZipVersion: "z2",
      });
      const made = writes(e).filter(
        (c) =>
          c.action === "CreateChangeSet" &&
          (c.input.StackName === "wardensec-gate" || String(c.input.StackName).includes("/wardensec-gate/")),
      );
      observeUpdate("Administrator installation service update", hosting, made.at(-1)?.input);
      expect(made.at(-1)?.input).toMatchObject({
        ChangeSetType: "UPDATE",
        RoleARN: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`,
        TemplateURL: expect.stringContaining(`/sha256/${hex(GATE_N2)}?versionId=t2`),
      });
      expect((await readBootstrapRow(e.aws, new Date(0), N2.release)).summary).not.toContain("base-update");
      const again = await runBaseUpdate(deps(e), { ...N2, apply: true });
      expect(again.steps.map((s) => s.state)).toEqual(["current", "current", "current", "current", "current"]);
    },
  );

  it("refuses before any change set when the release's gate zip is not loaded", async () => {
    const e = await installedByN();
    const before = writes(e).length;
    expect(await runBaseUpdate(deps(e), { ...N2, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_GATE_NOT_STOCKED",
    });
    expect(writes(e).length).toBe(before);
  });

  it("uses the protected Gate ZIP version and refuses to borrow the release-bucket version", async () => {
    const e = await installedByN();
    const digest = hex(ZIP_N2);
    const template = pinGateTemplate(GATE_N2, digest);
    const target = releaseOf(BROKEN, DEPLOY_N, template, ZIP_N2, { chart: "1.5.0", seq: 16, release: "v1.5.0-rc.7" });
    put(e, `sha256/${digest}`, ZIP_N2, "stocked-code");
    put(e, `sha256/${hex(template)}`, template, "protected-template");
    stockText(e, N.release);
    stockText(e, target.release);
    e.stacks.set("wardensec-applier", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: "abcd2345" },
      outputs: { DeploymentArtifactBucketName: `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345` },
    });
    const before = gateMade(e);
    expect(await runBaseUpdate(deps(e), { ...target, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_GATE_NOT_STOCKED",
    });
    expect(gateMade(e)).toBe(before);
    e.deploymentArtifacts.set(`code/${digest}`, {
      bytes: ZIP_N2,
      checksum: createHash("sha256").update(ZIP_N2).digest("base64"),
      version: "protected-code",
    });
    const result = await runBaseUpdate(deps(e), { ...target, apply: true });
    expect(result.state, baseUpdateLines(result).join("\n")).toBe("done");
    expect(e.stacks.get("wardensec-gate")?.parameters.GateZipVersion).toBe("protected-code");
  });

  it("leaves an install service past first signature to a signed release.adopt", async () => {
    const e = await installedByN();
    stock(e);
    setGate(e, { GenesisHash: "a".repeat(64) });
    const out = await runBaseUpdate(deps(e), { ...N2, apply: true });
    expect(out.steps.at(-1)).toEqual({ stack: "wardensec-gate", state: "after_genesis" });
    expect(
      writes(e).filter(
        (c) =>
          (c.input.StackName === "wardensec-gate" || String(c.input.StackName).includes("/wardensec-gate/")) &&
          c.action === "CreateChangeSet",
      ),
    ).toHaveLength(1);
    expect((await readBootstrapRow(e.aws, new Date(0), N2.release)).summary).toContain("signed release.adopt");
  });

  // Genesis is written between A06 and A13, and the gate's GenesisHash is filled in only at A13: the ledger itself says
  // whether the gate's code is still the administrator's to move.
  it("reads first signature from the ledger, so an install service whose GenesisHash is still empty is not moved after the first signature", async () => {
    const named = await installedByN();
    stock(named);
    setGate(named, { GenesisHash: "", AuthorityBucket: AUTHORITY });
    named.authority.set(AUTHORITY, "present");
    const out = await runBaseUpdate(deps(named), { ...N2, apply: true });
    expect(out.steps.at(-1)).toEqual({ stack: "wardensec-gate", state: "after_genesis" });
    expect(gateMade(named)).toBe(1);

    const hub = await installedByN();
    stock(hub);
    hub.stacks.set("wardensec-hub", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: "abcd2345", AuthorityGeneration: "01" },
      outputs: {},
    });
    hub.authority.set(AUTHORITY, "present");
    const viaHub = await runBaseUpdate(deps(hub), { ...N2, apply: true });
    expect(viaHub.steps.at(-1)).toEqual({ stack: "wardensec-gate", state: "after_genesis" });
    expect(gateMade(hub)).toBe(1);
  });

  it("refuses when position 0 cannot be read, never taking it for no first signature", async () => {
    const e = await installedByN();
    stock(e);
    setGate(e, { GenesisHash: "", AuthorityBucket: AUTHORITY });
    e.authority.set(AUTHORITY, "denied");
    expect(await runBaseUpdate(deps(e), { ...N2, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_GENESIS_UNREAD",
    });
    expect(gateMade(e)).toBe(1);
  });

  // The authority bucket admits only the gate and reader roles, so the administrator can never read position 0.
  // The gate is the authority on whether genesis is written; the session reads the gate stack's own bootstrap window to
  // check a "not written" it is told.
  describe("asks the install service whether first signature is written", () => {
    type Said = { mode: "pre_genesis" | "post_genesis" | "degraded"; genesis_hash: string | null };
    const PRE: Said = { mode: "pre_genesis", genesis_hash: null };
    const asking = (e: Estate, said: Said | null | (() => Promise<Said | null>)) => ({
      ...deps(e),
      gateStatus: typeof said === "function" ? said : async () => said,
    });
    /** A pre-genesis install whose authority bucket refuses this session, as the gate's resource policy does. */
    const denied = async () => {
      const e = await installedByN();
      stock(e);
      setGate(e, { GenesisHash: "", AuthorityBucket: AUTHORITY });
      e.authority.set(AUTHORITY, "denied");
      return e;
    };
    const reads = (e: Estate) => e.aws.calls.filter((c) => c.action === "GetObject" && c.input.Bucket === AUTHORITY);

    it("plans the install service move on a pre-genesis install whose ledger bucket denies the session", async () => {
      const e = await denied();
      expect(e.stacks.get("wardensec-gate")?.parameters.GateBootstrap).toBe("yes");
      const out = await runBaseUpdate(asking(e, PRE), { ...N2, apply: false });
      expect(out.state, baseUpdateLines(out).join("\n")).toBe("planned");
      expect(out.steps.at(-1)).toMatchObject({ stack: "wardensec-gate", state: "planned" });
      expect(gateMade(e)).toBe(2);
      expect(reads(e)).toEqual([]);
      const done = await runBaseUpdate(asking(e, PRE), { ...N2, apply: true });
      expect(done.state, baseUpdateLines(done).join("\n")).toBe("done");
      expect(e.stacks.get("wardensec-gate")?.parameters.GateZipSha256).toBe(hex(ZIP_N2));
    });

    it("leaves the install service to a signed release.adopt when it names a first signature, whatever the bucket answers", async () => {
      for (const said of [
        { mode: "post_genesis", genesis_hash: "b".repeat(64) },
        { mode: "post_genesis", genesis_hash: null },
        { mode: "degraded", genesis_hash: "c".repeat(64) },
      ] as const) {
        const e = await denied();
        const out = await runBaseUpdate(asking(e, said), { ...N2, apply: true });
        expect(out.steps.at(-1)).toEqual({ stack: "wardensec-gate", state: "after_genesis" });
        expect(gateMade(e)).toBe(1);
        expect(reads(e)).toEqual([]);
      }
      // A gate that says written is believed even where the bucket would read as absent: it only narrows the move.
      const absent = await installedByN();
      stock(absent);
      setGate(absent, { GenesisHash: "", AuthorityBucket: AUTHORITY });
      const out = await runBaseUpdate(asking(absent, { mode: "post_genesis", genesis_hash: "b".repeat(64) }), {
        ...N2,
        apply: true,
      });
      expect(out.steps.at(-1)).toEqual({ stack: "wardensec-gate", state: "after_genesis" });
      expect(gateMade(absent)).toBe(1);
    });

    it("falls back to reading position 0 when the install service cannot be asked, and a refused read still refuses", async () => {
      for (const said of [null, async () => Promise.reject(new Error("no install service"))]) {
        const e = await denied();
        const out = await runBaseUpdate(asking(e, said), { ...N2, apply: true });
        expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_GENESIS_UNREAD" });
        expect(out.state === "refused" && out.detail).toContain("was refused");
        expect(gateMade(e)).toBe(1);
        expect(reads(e).length).toBeGreaterThan(0);
      }
      // Readable and absent, the fallback is what it was: the gate move is planned.
      const open = await installedByN();
      stock(open);
      setGate(open, { GenesisHash: "", AuthorityBucket: AUTHORITY });
      const planned = await runBaseUpdate(asking(open, null), { ...N2, apply: false });
      expect(planned.steps.at(-1)).toMatchObject({ stack: "wardensec-gate", state: "planned" });
      // A gate that cannot say (degraded, no genesis hash) is no answer either.
      const e = await denied();
      expect(
        await runBaseUpdate(asking(e, { mode: "degraded", genesis_hash: null }), { ...N2, apply: true }),
      ).toMatchObject({ state: "refused", code: "BASE_UPDATE_GENESIS_UNREAD" });
    });

    it("does not take pre_genesis from an install service whose own stack says the bootstrap window is closed", async () => {
      // GateBootstrap no: a replaced gate cannot widen what the stack's own parameter has closed.
      const closed = await denied();
      setGate(closed, { GateBootstrap: "no" });
      expect(await runBaseUpdate(asking(closed, PRE), { ...N2, apply: true })).toMatchObject({
        state: "refused",
        code: "BASE_UPDATE_GENESIS_UNREAD",
      });
      expect(gateMade(closed)).toBe(1);
      // Seventy-two hours since CloudFormation created the stack.
      const lapsed = await denied();
      const gate = lapsed.stacks.get("wardensec-gate");
      if (gate === undefined) throw new Error("A02 made no install service");
      lapsed.stacks.set("wardensec-gate", { ...gate, created: new Date(ESTATE_NOW - 73 * 60 * 60 * 1000) });
      const out = await runBaseUpdate(asking(lapsed, PRE), { ...N2, apply: true });
      expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_GENESIS_UNREAD" });
      expect(out.state === "refused" && out.detail).toContain("bootstrap window");
      // The refusal names the way out, which `warden uninstall` of a stopped install now takes without the ledger.
      expect(out.state === "refused" && out.detail).toContain("warden uninstall");
      expect(out.state === "refused" && out.detail).toContain("from A02");
      expect(gateMade(lapsed)).toBe(1);
      // A stack whose creation time was not read has no window to check.
      const unread = await denied();
      const aws = around(unread, async (action, input, next) => {
        const out = (await next()) as { Stacks?: Record<string, unknown>[] };
        if (action !== "DescribeStacks" || input.StackName !== "wardensec-gate") return out;
        return {
          ...out,
          Stacks: (out.Stacks ?? []).map(({ CreationTime: _read, ...rest }) => rest),
        };
      });
      expect(await runBaseUpdate({ ...asking(unread, PRE), aws }, { ...N2, apply: true })).toMatchObject({
        code: "BASE_UPDATE_GENESIS_UNREAD",
      });
    });

    it("is what `warden base-update --plan` asks, through the dispatch, with the session's own invoke", async () => {
      const run = async (invoke: ((r: Readonly<Record<string, unknown>>) => Promise<unknown>) | null) => {
        const e = await denied();
        const asked: Record<string, unknown>[] = [];
        const out: string[] = [];
        const err: string[] = [];
        const wired: SetupDeps = {
          env: { AWS_REGION: "us-east-1" },
          stdout: (t) => void out.push(t),
          stderr: (t) => void err.push(t),
          exists: () => false,
          isTTY: false,
          now: () => ESTATE_NOW,
          loader: baseUpdateLoader,
          bootstrap: () => ({
            aws: e.aws,
            window: new WindowWorld().port(),
            region: "us-east-1",
            release: { verified: N2.release, read: N2.read },
          }),
          ...(invoke === null
            ? {}
            : {
                gateInvoke: () => (request: Readonly<Record<string, unknown>>) => {
                  asked.push({ ...request });
                  return invoke(request);
                },
              }),
        };
        const code = await setupDispatch(["setup", "base-update", "--plan"], wired);
        return { code, asked, out: out.join(""), err: err.join(""), e };
      };
      const said = async () => ({
        ok: true,
        op: "status",
        mode: "pre_genesis",
        genesis_hash: null,
        install_id: "abcd2345",
        adopted: null,
        previous_adopted: null,
      });
      const planned = await run(said);
      expect(planned.err).toBe("");
      expect(planned.code).toBe(0);
      expect(planned.asked).toEqual([{ op: "status" }]);
      expect(planned.out).toContain("wardensec-gate");
      expect(gateMade(planned.e)).toBe(2);
      // No invoke wired, or the gate down: the read, which the bucket refuses.
      for (const invoke of [null, () => Promise.reject(new Error("no install service"))]) {
        const refused = await run(invoke);
        expect(refused.code).toBe(1);
        expect(refused.err).toContain("BASE_UPDATE_GENESIS_UNREAD");
      }
    });

    it("reads position 0 when the window check fails, so a readable first signature still wins", async () => {
      const e = await installedByN();
      stock(e);
      setGate(e, { GenesisHash: "", AuthorityBucket: AUTHORITY, GateBootstrap: "no" });
      e.authority.set(AUTHORITY, "present");
      const out = await runBaseUpdate(asking(e, PRE), { ...N2, apply: true });
      expect(out.steps.at(-1)).toEqual({ stack: "wardensec-gate", state: "after_genesis" });
      expect(gateMade(e)).toBe(1);
    });
  });

  it("never moves the install service back to an older release, nor when the release it runs is not loaded", async () => {
    const GATE_N3 = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: gate, newer\nResources: {}\n");
    const ZIP_N3 = enc("PK gate zip bytes, newer");
    const newer = releaseOf(BROKEN, DEPLOY_N, GATE_N3, ZIP_N3, { chart: "1.5.0", seq: 17, release: "v1.5.0-rc.10" });
    expect(newer.release.text.chart.version).toBe(N2.release.text.chart.version);
    const e = await installedByN();
    stock(e, newer.release);
    setGate(e, { GateZipSha256: hex(ZIP_N3) });
    const out = await runBaseUpdate(deps(e), { ...N2, apply: true });
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_DOWNGRADE" });
    expect(out.state === "refused" && out.detail).toContain(
      "the install service runs v1.5.0-rc.10 (seq 17), not older than v1.5.0-rc.7 (seq 16)",
    );
    expect(gateMade(e)).toBe(1);

    const unstocked = await installedByN();
    stock(unstocked, null);
    const blind = await runBaseUpdate(deps(unstocked), { ...N2, apply: true });
    expect(blind).toMatchObject({ state: "refused", code: "BASE_UPDATE_DOWNGRADE" });
    expect(blind.state === "refused" && blind.detail).toContain("not loaded");
    expect(gateMade(unstocked)).toBe(1);
  });

  it("finds the running release in a loaded release.txt of an earlier or a later file set, and moves the install service", async () => {
    const line = (name: string) => ({ name, sha256: "1".repeat(64), bytes: 10 });
    const t = N.release.text;
    const byName = (a: { name: string }, b: { name: string }) => (a.name < b.name ? -1 : 1);
    const earlier = {
      ...t,
      files: [...t.files.filter((f) => f.name !== "warden-install.md"), line("wardensec-selftest.yaml")].sort(byName),
      canon: [...t.canon, { name: "wardensec-selftest.yaml", sha256: "2".repeat(64) }].sort(byName),
    };
    const later = { ...t, files: [...t.files, line("zz-later.json")] };
    for (const text of [earlier, later]) {
      const e = await installedByN();
      stock(e, { ...N.release, text });
      const out = await runBaseUpdate(deps(e), { ...N2, apply: true });
      expect(out.state, baseUpdateLines(out).join("\n")).toBe("done");
      expect(e.stacks.get("wardensec-gate")?.parameters.GateZipSha256).toBe(hex(ZIP_N2));
    }
  });

  it("refuses, naming the loaded release.txt and why, when one does not hash to its name or is not a release text", async () => {
    const forged = "f".repeat(64);
    const junk = enc("not a release\n");
    for (const [sha, bytes, why] of [
      [forged, enc(releaseText(N.release.text)), "does not hash to its name"],
      [hex(junk), junk, "is not a wardensec-release 2 text"],
    ] as const) {
      const e = await installedByN();
      stock(e);
      put(e, `sha256/${sha}`, bytes, "x1");
      put(e, `stock/${sha}.txt`, enc(`json sha256:${"0".repeat(64)}\n`), "x2");
      const out = await runBaseUpdate(deps(e), { ...N2, apply: true });
      expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_DOWNGRADE" });
      expect(out.state === "refused" && out.detail).toBe(
        `loaded release ${sha.slice(0, 12)}: its release.txt ${why}, so the install service's running release cannot be ordered; nothing was changed. As the AWS administrator, remove ${e.stacks.get("wardensec-gate")?.parameters.ReleaseBucket}/stock/${sha}.txt, which names no release warden setup loaded, then run ${releaseCommand("base-update", undefined, ["--plan"], "v1.5.0-rc.7")} again`,
      );
      expect(gateMade(e)).toBe(1);
    }
  });

  it("refuses a release that lists no install service zip", async () => {
    const e = await installedByN();
    stock(e);
    const text = { ...N2.release.text, files: N2.release.text.files.filter((f) => f.name !== "wardensec-gate.zip") };
    const out = await runBaseUpdate(deps(e), { ...N2, release: { ...N2.release, text }, apply: true });
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_TEMPLATE_REFUSED" });
    expect(gateMade(e)).toBe(1);
  });

  it("executes nothing when CloudFormation read another template than the verified one", async () => {
    const e = await installedByN();
    stock(e);
    const aws = around(e, async (action, input, next) =>
      action === "GetTemplate" && input.ChangeSetName !== undefined ? { TemplateBody: "Resources: {}\n" } : next(),
    );
    expect(await runBaseUpdate({ ...deps(e), aws }, { ...N2, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_TEMPLATE_REFUSED",
    });
    expect(executed(e)).toEqual([]);
  });

  it("makes no change set when the deploy window does not open", async () => {
    const e = await installedByN();
    stock(e);
    const world = new WindowWorld();
    world.failing.set("AttachRolePolicy", "AccessDenied");
    const out = await runBaseUpdate({ ...deps(e), window: world.port() }, { ...N2, apply: true });
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_CHANGE_SET_FAILED" });
    expect(out.state === "refused" && out.detail).toContain("did not open");
    expect(gateMade(e)).toBe(1);
  });

  it("is current when AWS's change list is empty, and executes nothing", async () => {
    const e = await installedByN();
    stock(e);
    const aws = around(e, async (action, _input, next) =>
      action === "DescribeChangeSet" ? { ...((await next()) as object), Changes: [] } : next(),
    );
    const out = await runBaseUpdate({ ...deps(e), aws }, { ...N2, apply: true });
    expect(out.state, baseUpdateLines(out).join("\n")).toBe("done");
    expect(out.steps.at(-1)).toEqual({ stack: "wardensec-gate", state: "current" });
    expect(executed(e)).toEqual([]);
  });

  it("stops a gate move when genesis is written during confirmation", async () => {
    const e = await installedByN();
    stock(e);
    const out = await runBaseUpdate(
      deps(e, () => {
        setGate(e, { GenesisHash: "a".repeat(64) });
        return true;
      }),
      { ...N2, apply: true },
    );
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_GENESIS_UNREAD" });
    expect(executed(e)).toEqual([]);
  });

  it("shows AWS's property-level IAM changes before approval and refuses an unreadable page", async () => {
    const target = {
      Path: "/Properties/PolicyDocument",
      BeforeValue: "old policy",
      AfterValue: "new policy",
    };
    for (const badPage of [true, false]) {
      const e = await installedByN();
      const confirm = vi.fn(({ rows }: { rows: readonly ChangeRow[] }) => {
        expect(rows[0]?.targets).toEqual([target]);
        return Promise.resolve(false);
      });
      const aws = around(e, async (action, input, next) => {
        const raw = await next();
        if (action !== "DescribeChangeSet") return raw;
        expect(input.IncludePropertyValues).toBe(true);
        if (input.NextToken !== undefined) return { Changes: [{ Type: "Resource" }] };
        return {
          ...(raw as object),
          Changes: [
            {
              ResourceChange: {
                Action: "Modify",
                Scope: ["Properties"],
                LogicalResourceId: "InstallerBoundary",
                ResourceType: "AWS::IAM::ManagedPolicy",
                Replacement: "False",
                Details: [{ Target: target }],
              },
            },
          ],
          ...(badPage ? { NextToken: "another page" } : {}),
        };
      });
      const result = await runBaseUpdate({ ...deps(e), aws, confirm }, { ...N1, apply: true });
      expect(result.state).toBe(badPage ? "refused" : "not_executed");
      expect(confirm).toHaveBeenCalledTimes(badPage ? 0 : 1);
      expect(executed(e)).toEqual([]);
    }
  });

  it("reads back a create whose reply was lost after acceptance, and sends it once", async () => {
    const e = await installedByN();
    let creates = 0;
    const aws = around(e, async (action, input, next) => {
      const raw = await next();
      if (action === "CreateChangeSet" && String(input.ChangeSetName).startsWith("wd-base-update-")) {
        creates++;
        throw new AwsCallError("cloudformation", action, "ServiceUnavailable", 503);
      }
      return raw;
    });
    const out = await runBaseUpdate({ ...deps(e), aws }, { ...N1, apply: true });
    expect(out.state).toBe("done");
    const baseCreates = writes(e).filter(
      (c) => c.action === "CreateChangeSet" && String(c.input.ChangeSetName).startsWith("wd-base-update-"),
    );
    expect(creates).toBeGreaterThan(0);
    expect(creates).toBe(baseCreates.length);
    expect(new Set(baseCreates.map((c) => c.input.ChangeSetName)).size).toBe(creates);
  });

  it("retries a transient readback failure after a lost create reply, within the bound, and sends it once", async () => {
    const e = await installedByN();
    let creates = 0;
    let reads = 0;
    const aws = around(e, async (action, input, next) => {
      if (
        action === "DescribeChangeSet" &&
        input.StackName !== undefined &&
        String(input.ChangeSetName).startsWith("wd-base-update-")
      ) {
        reads++;
        if (reads === 1) throw new AwsCallError("cloudformation", action, "ServiceUnavailable", 503);
      }
      const raw = await next();
      if (action === "CreateChangeSet" && String(input.ChangeSetName).startsWith("wd-base-update-")) {
        creates++;
        throw new AwsCallError("cloudformation", action, "ServiceUnavailable", 503);
      }
      return raw;
    });
    const out = await runBaseUpdate({ ...deps(e), aws }, { ...N1, apply: true });
    expect(out.state).toBe("done");
    expect(reads).toBeGreaterThan(1);
    expect(creates).toBe(
      writes(e).filter(
        (c) => c.action === "CreateChangeSet" && String(c.input.ChangeSetName).startsWith("wd-base-update-"),
      ).length,
    );
  });

  it("reads back an execute whose reply was lost after acceptance, and sends it once", async () => {
    const e = await installedByN();
    let executes = 0;
    const aws = around(e, async (action, input, next) => {
      const raw = await next();
      if (action === "ExecuteChangeSet" && String(input.ClientRequestToken).startsWith("wd-base-update-")) {
        executes++;
        throw new AwsCallError("cloudformation", action, "ServiceUnavailable", 503);
      }
      return raw;
    });
    const out = await runBaseUpdate({ ...deps(e), aws }, { ...N1, apply: true });
    expect(out.state).toBe("done");
    expect(executes).toBeGreaterThan(0);
    expect(executes).toBe(
      executed(e).filter((c) => String(c.input.ClientRequestToken).startsWith("wd-base-update-")).length,
    );
  });

  it("stops after an update rolls back without executing the second base change", async () => {
    const e = await installedByN();
    const aws = around(e, async (action, _input, next) => {
      const raw = await next();
      if (action === "ExecuteChangeSet") {
        const base = e.stacks.get("wardensec-base");
        if (base === undefined) throw new Error("no base");
        base.status = "UPDATE_ROLLBACK_COMPLETE";
        base.template = BROKEN.toString();
      }
      return raw;
    });
    const out = await runBaseUpdate({ ...deps(e), aws }, { ...N1, apply: true });
    expect(out).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_FAILED",
      detail: expect.stringContaining("UPDATE_ROLLBACK_COMPLETE"),
    });
    expect(executed(e)).toHaveLength(1);
  });

  it("reports earlier completed stacks when CloudFormation refuses a base execution", async () => {
    const e = await installedByN();
    const aws = around(e, (action, _input, next) => {
      if (action === "ExecuteChangeSet" && executed(e).length > 0)
        throw new AwsCallError("cloudformation", action, "InvalidChangeSetStatus", 400);
      return next();
    });
    expect(await runBaseUpdate({ ...deps(e), aws }, { ...N1, apply: true })).toMatchObject({
      state: "refused",
      code: "BASE_UPDATE_FAILED",
      steps: [
        { stack: "wardensec-base", state: "updated" },
        { stack: "wardensec-base-sign-in", state: "current" },
        { stack: "wardensec-boundaries", state: "current" },
      ],
    });
  });

  it("fails when the execution is refused, or the update ends with the install service not on the release's zip", async () => {
    const refused = await installedByN();
    stock(refused);
    const aws = around(refused, (action, _input, next) => {
      if (action === "ExecuteChangeSet")
        throw new AwsCallError("cloudformation", action, "InvalidChangeSetStatus", 400);
      return next();
    });
    const out = await runBaseUpdate({ ...deps(refused), aws }, { ...N2, apply: true });
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_FAILED" });
    expect(out.state === "refused" && out.detail).toContain("InvalidChangeSetStatus");

    const behind = await installedByN();
    stock(behind);
    const old = behind.stacks.get("wardensec-gate")?.parameters.GateZipSha256 ?? "";
    const stale = around(behind, async (action, _input, next) => {
      const answer = await next();
      if (action === "ExecuteChangeSet") setGate(behind, { GateZipSha256: old });
      return answer;
    });
    const after = await runBaseUpdate({ ...deps(behind), aws: stale }, { ...N2, apply: true });
    expect(after).toMatchObject({ state: "refused", code: "BASE_UPDATE_FAILED" });
    expect(after.state === "refused" && after.detail).toContain("not on the release's gate zip");
  });

  it("says in R0b when the install service's code was not read", async () => {
    const e = await installedByN();
    let reads = 0;
    const counting = around(e, (action, input, next) => {
      if (action === "DescribeStacks" && input.StackName === "wardensec-gate") reads += 1;
      return next();
    });
    await readBootstrapRow(counting, new Date(0), N2.release);
    let n = 0;
    const last = around(e, (action, input, next) => {
      if (action === "DescribeStacks" && input.StackName === "wardensec-gate" && ++n === reads) {
        throw new AwsCallError("cloudformation", action, "AccessDenied", 403);
      }
      return next();
    });
    expect((await readBootstrapRow(last, new Date(0), N2.release)).summary).toContain(
      "The install service's code was not read (AccessDenied).",
    );
  });

  const shares = (e: Estate, r: VerifiedRelease) => {
    stock(e);
    stockText(e, r);
    return runBaseUpdate(deps(e), { ...N2, apply: true });
  };
  const next = `then run ${releaseCommand("base-update", undefined, ["--plan"], "v1.5.0-rc.7")} again`;

  it("refuses when more loaded releases exist than it reads, on more manifests or more pages", async () => {
    const many = await installedByN();
    stock(many);
    for (let i = 0; i < 32; i++) put(many, `stock/${hex(enc(`r${i}`))}.txt`, enc("json\n"), "m");
    const out = await runBaseUpdate(deps(many), { ...N2, apply: true });
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_DOWNGRADE" });
    expect(out.state === "refused" && out.detail).toContain("more loaded releases than read");
    expect(out.state === "refused" && out.detail).toContain(next);
    expect(gateMade(many)).toBe(1);

    const paged = await installedByN();
    stock(paged);
    const aws = around(paged, async (action, _input, onward) =>
      action === "ListObjectsV2"
        ? { ...((await onward()) as object), IsTruncated: true, NextContinuationToken: "t" }
        : onward(),
    );
    const pages = await runBaseUpdate({ ...deps(paged), aws }, { ...N2, apply: true });
    expect(pages.state === "refused" && pages.detail).toContain("more loaded releases than read");
  });

  it("refuses two loaded releases that share a seq under different names, saying what to do", async () => {
    const twin = releaseOf(BROKEN, DEPLOY_N, GATE_N2, ZIP_N2, { chart: "1.5.0", seq: 16, release: "v1.5.0-rc.8" });
    const e = await installedByN();
    const out = await shares(e, twin.release);
    expect(out).toMatchObject({ state: "refused", code: "BASE_UPDATE_DOWNGRADE" });
    expect(out.state === "refused" && out.detail).toMatch(
      /^loaded releases v1\.5\.0-rc\.[78] \([0-9a-f]{12}\) and v1\.5\.0-rc\.[78] \([0-9a-f]{12}\) are both seq 16, so the install service's running release cannot be ordered; nothing was changed\. As the AWS administrator, remove/,
    );
    expect(gateMade(e)).toBe(1);
  });

  it("refuses a loaded release.txt that is absent or too large", async () => {
    const big = new Uint8Array(1024 * 1024 + 1);
    for (const [why, sha, bytes] of [
      ["is absent", "a".repeat(64), null],
      ["is too large", hex(big), big],
    ] as const) {
      const e = await installedByN();
      stock(e);
      if (bytes !== null) put(e, `sha256/${sha}`, bytes, "b1");
      put(e, `stock/${sha}.txt`, enc(`json sha256:${"0".repeat(64)}\n`), "b2");
      const out = await runBaseUpdate(deps(e), { ...N2, apply: true });
      expect(out.state === "refused" && out.detail).toBe(
        `loaded release ${sha.slice(0, 12)}: its release.txt ${why}, so the install service's running release cannot be ordered; nothing was changed. As the AWS administrator, remove ${e.stacks.get("wardensec-gate")?.parameters.ReleaseBucket}/stock/${sha}.txt, which names no release warden setup loaded, ${next}`,
      );
      expect(gateMade(e)).toBe(1);
    }
  });

  it("orders every loaded release that lists the install service's zip: two older move it, one newer stops it", async () => {
    const older = releaseOf(BROKEN, DEPLOY_N, GATE, ZIP, { chart: "1.4.0", seq: 13, release: "v1.4.0" });
    const moved = await installedByN();
    const out = await shares(moved, older.release);
    expect(out.state, baseUpdateLines(out).join("\n")).toBe("done");

    const newer = releaseOf(BROKEN, DEPLOY_N, GATE, ZIP, { chart: "1.6.0", seq: 18, release: "v1.6.0" });
    const held = await installedByN();
    const stopped = await shares(held, newer.release);
    expect(stopped.state === "refused" && stopped.detail).toContain("the install service runs v1.6.0 (seq 18)");
    expect(gateMade(held)).toBe(1);
  });

  it("orders the running release by its signed seq when its signatures verify, not by an unsigned text", async () => {
    const signed = signedRelease({
      seq: 14,
      name: "v1.4.1",
      edit: (files) => {
        files["wardensec-gate.zip"] = { sha256: hex(ZIP), bytes: ZIP.length, delivery: ["bucket"] };
      },
    });
    const bucket = new Bucket();
    stockSigned(bucket, signed, []);
    const forged = releaseOf(BROKEN, DEPLOY_N, GATE, ZIP, { chart: "1.6.0", seq: 18, release: "v1.6.0" });
    const world = async () => {
      const e = await installedByN();
      stock(e, forged.release);
      for (const [key, bytes] of bucket.objects) put(e, key, bytes, "v1");
      return e;
    };
    const unsigned = await runBaseUpdate(deps(await world()), { ...N2, apply: true });
    expect(unsigned.state === "refused" && unsigned.detail).toContain("the install service runs v1.6.0 (seq 18)");
    const e = await world();
    const trust = { builtInRoot: BUILT_IN, allowTestRoots: true };
    const out = await runBaseUpdate({ ...deps(e), trust }, { ...N2, apply: true });
    expect(out.state, baseUpdateLines(out).join("\n")).toBe("done");
    expect(e.stacks.get("wardensec-gate")?.parameters.GateZipSha256).toBe(hex(ZIP_N2));
  });

  it("moves the install service when AWS marks a row Conditional only for the ARN of a role it modifies in place", () => {
    const row = (
      logicalId: string,
      resourceType: string,
      replacement: ChangeRow["replacement"],
      ...causes: string[]
    ): ChangeRow => ({
      action: "Modify",
      logicalId,
      resourceType,
      replacement,
      causes: causes.map((c) => {
        const [source = "", entity = ""] = c.split(" ");
        return { source, entity };
      }),
    });
    const live = (roles: ChangeRow["replacement"] = "False"): ChangeRow[] => [
      { action: "Add", logicalId: "GateFoldFailedAlarm", resourceType: "AWS::CloudWatch::Alarm", replacement: "" },
      ...["Gate", "Hands", "Retire", "RetireKube"].flatMap((n) => [
        row(`${n}Role`, "AWS::IAM::Role", roles, "DirectModification"),
        row(`${n}Function`, "AWS::Lambda::Function", "False", `ResourceAttribute ${n}Role.Arn`, "DirectModification"),
        row(`${n}Version`, "AWS::Lambda::Version", "True", "ParameterReference GateZipSha256", "DirectModification"),
        row(`${n}Alias`, "AWS::Lambda::Alias", "False", `ResourceAttribute ${n}Version.Version`),
      ]),
      row("HandsAccessEntry", "AWS::EKS::AccessEntry", "Conditional", "ResourceAttribute HandsRole.Arn"),
      row("HandsInvokedByHead", "AWS::Lambda::Permission", "Conditional", "ResourceAttribute GateRole.Arn"),
      row("RetireKubeAccessEntry", "AWS::EKS::AccessEntry", "Conditional", "ResourceAttribute RetireKubeRole.Arn"),
      row("RetireKubeInvokedByRetire", "AWS::Lambda::Permission", "Conditional", "ResourceAttribute RetireRole.Arn"),
    ];
    expect(gateRowRefusal(live())).toBeNull();
    expect(gateRowRefusal(live("True"))).toBe(
      "AWS would modify GateRole (AWS::IAM::Role, replaced), modify HandsRole (AWS::IAM::Role, replaced), modify RetireRole (AWS::IAM::Role, replaced), modify RetireKubeRole (AWS::IAM::Role, replaced), modify HandsAccessEntry (AWS::EKS::AccessEntry, may be replaced), modify HandsInvokedByHead (AWS::Lambda::Permission, may be replaced), modify RetireKubeAccessEntry (AWS::EKS::AccessEntry, may be replaced), modify RetireKubeInvokedByRetire (AWS::Lambda::Permission, may be replaced); moving the install service's code may only add or modify in place",
    );
    expect(gateRowRefusal(live("Conditional"))).toContain(
      "modify HandsAccessEntry (AWS::EKS::AccessEntry, may be replaced)",
    );
    for (const other of [
      ["ResourceAttribute HandsRole.Arn", "DirectModification"],
      ["ParameterReference HandsRole"],
      ["ResourceAttribute HandsRole.Name"],
      ["ResourceAttribute HandsFunction.Arn"],
      [],
    ]) {
      const rows = [...live().slice(0, -4), row("HandsAccessEntry", "AWS::EKS::AccessEntry", "Conditional", ...other)];
      expect(gateRowRefusal(rows)).toContain("modify HandsAccessEntry (AWS::EKS::AccessEntry, may be replaced)");
    }
    expect(
      gateRowRefusal([
        ...live(),
        row("HandsAccessEntry2", "AWS::EKS::AccessEntry", "True", "ResourceAttribute HandsRole.Arn"),
      ]),
    ).toContain("modify HandsAccessEntry2 (AWS::EKS::AccessEntry, replaced)");
  });

  it("holds AWS's change list to adds and in-place changes, a Lambda version aside", () => {
    const row = (action: string, type: string, replacement: ChangeRow["replacement"] = "False"): ChangeRow => ({
      action,
      logicalId: "X",
      resourceType: type,
      replacement,
    });
    expect(
      gateRowRefusal([row("Modify", "AWS::Lambda::Version", "True"), row("Add", "AWS::CloudWatch::Alarm")]),
    ).toBeNull();
    expect(gateRowRefusal([row("Remove", "AWS::EKS::AccessEntry")])).toContain("remove X");
    expect(gateRowRefusal([row("Modify", "AWS::Lambda::Function", "True")])).toContain("replaced");
  });

  // In-place upgrades of existing installs cannot change Cognito user-pool sign-in attributes (immutable after pool
  // creation) or replace the FirstOperator UserPoolUser (CloudFormation Username change forces Replacement, deleting
  // the owner's enrolled MFA device and locking them out). Keep these exact properties equal to the recorded shape.
  it("preserves immutable UserPool sign-in properties and FirstOperator Username for in-place upgrades", () => {
    const baseParsed = parseTemplate(
      readFileSync(resolve(process.cwd(), "infra/cloudformation/wardensec-base.yaml"), "utf8"),
    );
    const edgeParsed = parseTemplate(
      readFileSync(resolve(process.cwd(), "infra/cloudformation/wardensec-edge.yaml"), "utf8"),
    );
    const poolProps = (
      (baseParsed.Resources as Record<string, Record<string, unknown>>).UserPool as Record<string, unknown>
    ).Properties as Record<string, unknown>;
    const firstOperatorProps = (
      (edgeParsed.Resources as Record<string, Record<string, unknown>>).FirstOperator as Record<string, unknown>
    ).Properties as Record<string, unknown>;

    expect(poolProps.AliasAttributes).toEqual(["email"]);
    expect(poolProps.UsernameAttributes).toBeUndefined();
    expect(poolProps.UsernameConfiguration).toEqual({ CaseSensitive: false });
    expect(poolProps.Schema).toBeUndefined();
    expect(firstOperatorProps.Username).toBe("wd-owner");
  });

  it("H5 pre-genesis: stages and executes base stacks (creating the fuse) before planning and updating wardensec-gate", async () => {
    const e = await installedByN(false, N);
    const w = new WindowWorld();
    // Simulate alpha.4 pre-genesis install: DeployFusePolicy does not exist yet!
    w.fuseDocument(null, "eks");
    const targetZip = enc("new pre-genesis gate ZIP");
    const target = releaseOf(FIXED, DEPLOY_N1, GATE_N2, targetZip, { chart: "1.5.0", seq: 16, release: "v1.5.0" });
    put(e, `sha256/${hex(targetZip)}`, targetZip, "z-target");
    put(e, `sha256/${hex(GATE_N2)}`, GATE_N2, "t-target");
    stockText(e, N.release);
    stockText(e, target.release);
    const order: string[] = [];
    const aws = around(e, async (action, input, next) => {
      const answer = await next();
      // When wardensec-base-deploy finishes executing, AWS creates DeployFusePolicy with its template deadline.
      if (action === "ExecuteChangeSet" && String(input.ChangeSetName).includes("wd-base-update-")) {
        const stackName = String(input.StackName);
        if (stackName.includes("wardensec-base-deploy")) {
          order.push("execute:base-deploy");
          w.fuseDocument(fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S), "eks");
        } else if (stackName.includes("wardensec-base")) {
          order.push("execute:base");
        }
      }
      if (action === "CreateChangeSet" && String(input.StackName).includes("wardensec-gate")) {
        order.push("plan:gate");
      }
      return answer;
    });
    // --plan defers gate planning cleanly without failing on missing fuse.
    const planned = await runBaseUpdate(
      { ...deps(e), aws, window: w.port() },
      { release: target.release, read: target.read, apply: false },
    );
    expect(planned.state, JSON.stringify(planned)).toBe("planned");
    if (planned.state === "planned") {
      expect(planned.steps).toContainEqual({ stack: "wardensec-gate", state: "after_base" });
      expect(baseUpdateLines(planned).join("\n")).toContain("create the deploy-window fuse");
    }
    // Interactive apply executes base stacks first (creating the fuse), then plans & applies wardensec-gate!
    const applied = await runBaseUpdate(
      { ...deps(e), aws, window: w.port() },
      { release: target.release, read: target.read, apply: true },
    );
    expect(applied.state, JSON.stringify(applied)).toBe("done");
    expect(order.indexOf("execute:base-deploy")).toBeGreaterThanOrEqual(0);
    expect(order.indexOf("plan:gate")).toBeGreaterThan(order.indexOf("execute:base-deploy"));
    expect(applied.steps).toContainEqual(expect.objectContaining({ stack: "wardensec-base-deploy", state: "updated" }));
    expect(applied.steps).toContainEqual(expect.objectContaining({ stack: "wardensec-gate", state: "updated" }));
  });

  it("H5 post-genesis: updates base-deploy (Add DeployFusePolicy) and applier (Add FuseClock*) and leaves gate after_genesis", async () => {
    const e = await installedByN(false, N);
    const applierTpl = shippedTemplate(readFileSync("infra/cloudformation/wardensec-applier.yaml"));
    const zip = enc("verified applier r2");
    const sha = createHash("sha256").update(zip);
    const checksum = sha.copy().digest("base64");
    const hash = sha.digest("hex");
    e.stacks.set("wardensec-applier", {
      status: "CREATE_COMPLETE",
      parameters: {
        InstallId: "abcd2345",
        DeploymentCustodianArn: ADMIN,
        OrgId: "",
        Hosting: "eks",
        ApplierZipSha256: "1".repeat(64),
        ApplierZipVersion: "old",
        ApplierReserveConcurrency: "no",
      },
      outputs: { DeploymentArtifactBucketName: `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345` },
      template: "AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n",
    });
    e.deploymentArtifacts.set(`code/${hash}`, { bytes: zip, checksum, version: "v2", sse: "AES256" });
    const release = verifiedWith({
      "wardensec-base.yaml": { bytes: FIXED, delivery: ["inline"] },
      "wardensec-base-deploy.yaml": { bytes: DEPLOY_N1, delivery: ["inline"] },
      "wardensec-base-deploy-ecs.yaml": { bytes: DEPLOY_N1, delivery: ["inline"] },
      "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
      "wardensec-gate.zip": { bytes: enc("newer gate zip") },
      "wardensec-applier.yaml": { bytes: applierTpl, delivery: ["inline"] },
      "wardensec-applier.zip": { bytes: zip },
    });
    const w = new WindowWorld();
    w.fuseDocument(null, "eks");
    const row = (Action: string, LogicalResourceId: string, ResourceType: string, Replacement?: string) => ({
      ResourceChange: {
        Action,
        Scope: Action === "Add" ? [] : ["Properties"],
        Details: [],
        LogicalResourceId,
        ResourceType,
        ...(Replacement ? { Replacement } : {}),
      },
    });
    const aws = around(e, async (action, _input, next) => {
      const answer = await next();
      if (action !== "DescribeChangeSet") return answer;
      const details = answer as { StackId?: string };
      if (details.StackId?.includes(":stack/wardensec-base-deploy/")) {
        return { ...(answer as object), Changes: [row("Add", "DeployFusePolicy", "AWS::IAM::ManagedPolicy")] };
      }
      if (details.StackId?.includes(":stack/wardensec-applier/")) {
        return {
          ...(answer as object),
          Changes: [
            row("Modify", "ApplierBoundary", "AWS::IAM::ManagedPolicy", "False"),
            row("Modify", "ApplierGrants", "AWS::IAM::ManagedPolicy", "False"),
            row("Modify", "ApplierFunction", "AWS::Lambda::Function", "False"),
            row("Add", "FuseClockBoundary", "AWS::IAM::ManagedPolicy"),
            row("Add", "FuseClockRole", "AWS::IAM::Role"),
            row("Add", "FuseClockFunction", "AWS::Lambda::Function"),
          ],
        };
      }
      return answer;
    });
    const out = await runBaseUpdate(
      {
        ...deps(e),
        aws,
        window: w.port(),
        gateStatus: () => Promise.resolve({ mode: "post_genesis", genesis_hash: "a".repeat(64) }),
      },
      {
        release,
        read: (name) =>
          name === "wardensec-applier.yaml"
            ? applierTpl
            : name === "wardensec-base.yaml"
              ? FIXED
              : name === "wardensec-base-deploy.yaml" || name === "wardensec-base-deploy-ecs.yaml"
                ? DEPLOY_N1
                : N.read(name),
        apply: true,
      },
    );
    expect(out.state, JSON.stringify(out)).toBe("done");
    expect(out.steps).toContainEqual(expect.objectContaining({ stack: "wardensec-base-deploy", state: "updated" }));
    expect(out.steps).toContainEqual(expect.objectContaining({ stack: "wardensec-applier", state: "updated" }));
    expect(out.steps).toContainEqual({ stack: "wardensec-gate", state: "after_genesis" });
    expect(baseUpdateLines(out).join("\n")).toContain("release.adopt");
  });

  it.each(["AccessDeniedException", "ThrottlingException"])(
    "stops before a gate change when reading the fuse returns %s",
    async (code) => {
      for (const postGenesis of [true, false]) {
        const e = await installedByN(false, N);
        const window = new WindowWorld().port();
        const error = new AwsCallError("iam", "GetPolicyVersion", code, 400);
        window.fuse.document = () => Promise.reject(error);
        await expect(
          runBaseUpdate(
            {
              ...deps(e),
              window,
              ...(postGenesis
                ? { gateStatus: async () => ({ mode: "post_genesis" as const, genesis_hash: "a".repeat(64) }) }
                : {}),
            },
            { release: N.release, read: N.read, apply: true },
          ),
        ).rejects.toBe(error);
      }
    },
  );

  it("L1: repairs an idle damaged fuse default version even when wardensec-base-deploy template already matches", async () => {
    const e = await installedByN(false, N);
    const w = new WindowWorld();
    const fuseArn = fusePolicyArn(w.policyArns, "eks");
    w.fuseDocument(
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
    );
    // When the damaged fuse is still attached (not idle), base-update refuses.
    w.attached.add(fuseArn);
    const held = await runBaseUpdate(
      {
        ...deps(e),
        window: w.port(),
        gateStatus: () => Promise.resolve({ mode: "post_genesis", genesis_hash: "a".repeat(64) }),
      },
      { release: N.release, read: N.read, apply: true },
    );
    expect(held.state).toBe("refused");
    if (held.state === "refused") expect(held.code).toBe("BASE_UPDATE_DEPLOY_BUSY");

    // Once idle and detached, base-update repairs the damaged fuse default version and verifies readback.
    w.attached.clear();
    const repaired = await runBaseUpdate(
      {
        ...deps(e),
        window: w.port(),
        gateStatus: () => Promise.resolve({ mode: "post_genesis", genesis_hash: "a".repeat(64) }),
      },
      { release: N.release, read: N.read, apply: true },
    );
    expect(repaired.state, JSON.stringify(repaired)).toBe("done");
    expect(repaired.steps).toContainEqual(
      expect.objectContaining({
        stack: "wardensec-base-deploy",
        state: "updated",
        rows: expect.arrayContaining([expect.objectContaining({ logicalId: "DeployFusePolicy", action: "Modify" })]),
      }),
    );
    const latestDoc = w.fuseDocs.get(fuseArn)?.versions.at(-1)?.text ?? "";
    expect(parseFuseDocument(latestDoc)).toEqual({ deadlineS: FUSE_TEMPLATE_DEADLINE_S });
  });

  it("R2-M2: defers pre-genesis gate planning when an idle damaged fuse needs repair (both interactive and --plan-sha)", async () => {
    for (const useHash of [false, true]) {
      const e = await installedByN(false, N);
      const w = new WindowWorld();
      const fuseArn = fusePolicyArn(w.policyArns, "eks");
      w.fuseDocument(
        JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
      );
      const targetZip = enc("new pre-genesis gate ZIP R2-M2");
      const target = releaseOf(FIXED, DEPLOY_N1, GATE_N2, targetZip, { chart: "1.5.0", seq: 17, release: "v1.5.0" });
      put(e, `sha256/${hex(targetZip)}`, targetZip, "z-target-m2");
      put(e, `sha256/${hex(GATE_N2)}`, GATE_N2, "t-target-m2");
      stockText(e, N.release);
      stockText(e, target.release);

      const planned = await runBaseUpdate(
        { ...deps(e), window: w.port() },
        { release: target.release, read: target.read, apply: false },
      );
      expect(planned.state, JSON.stringify(planned)).toBe("planned");
      if (planned.state !== "planned") throw new Error("expected planned");
      expect(planned.steps).toContainEqual({ stack: "wardensec-gate", state: "after_base" });
      expect(baseUpdateLines(planned).join("\n")).toContain("deploy-window fuse");

      const applied = await runBaseUpdate(
        { ...deps(e, useHash ? () => false : () => true), window: w.port() },
        {
          release: target.release,
          read: target.read,
          apply: true,
          ...(useHash ? { planSha256: planned.planSha256 } : {}),
        },
      );
      expect(applied.state, JSON.stringify(applied)).toBe("done");
      expect(applied.steps).toContainEqual(
        expect.objectContaining({ stack: "wardensec-base-deploy", state: "updated" }),
      );
      expect(parseFuseDocument(w.fuseDocs.get(fuseArn)?.versions.at(-1)?.text ?? "")).not.toBeNull();
      if (!useHash) {
        expect(applied.steps).toContainEqual(expect.objectContaining({ stack: "wardensec-gate", state: "updated" }));
      } else {
        // Hashed apply never executes an unhashed gate change set: it repairs the fuse and leaves gate after_base,
        // after which a follow-up --plan / --plan-sha plans and updates wardensec-gate cleanly.
        expect(applied.steps).toContainEqual({ stack: "wardensec-gate", state: "after_base" });
        const gatePlanned = await runBaseUpdate(
          { ...deps(e), window: w.port() },
          { release: target.release, read: target.read, apply: false },
        );
        expect(gatePlanned.state, JSON.stringify(gatePlanned)).toBe("planned");
        if (gatePlanned.state !== "planned") throw new Error("expected gate planned");
        const gateApplied = await runBaseUpdate(
          { ...deps(e, () => false), window: w.port() },
          { release: target.release, read: target.read, apply: true, planSha256: gatePlanned.planSha256 },
        );
        expect(gateApplied.state, JSON.stringify(gateApplied)).toBe("done");
        expect(gateApplied.steps).toContainEqual(
          expect.objectContaining({ stack: "wardensec-gate", state: "updated" }),
        );
      }
    }
  });

  it("R2-H1: drops ApplierReserveConcurrency from yes to no on alpha.4->alpha.5 upgrade at 101 total / 100 unreserved, keeps yes at 102 / 101", async () => {
    const applierTpl = shippedTemplate(readFileSync("infra/cloudformation/wardensec-applier.yaml"));
    const zip = enc("verified applier r3 quota");
    const sha = createHash("sha256").update(zip);
    const checksum = sha.copy().digest("base64");
    const hash = sha.digest("hex");
    for (const [quota, expectedReserve] of [
      [101, "no"],
      [102, "yes"],
    ] as const) {
      const e = await installedByN(false, N);
      e.stacks.set("wardensec-applier", {
        status: "CREATE_COMPLETE",
        parameters: {
          InstallId: "abcd2345",
          DeploymentCustodianArn: ADMIN,
          OrgId: "",
          Hosting: "eks",
          ApplierZipSha256: "1".repeat(64),
          ApplierZipVersion: "old",
          ApplierReserveConcurrency: "yes",
        },
        outputs: { DeploymentArtifactBucketName: `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345` },
        template:
          "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  ApplierFunction:\n    Type: AWS::Lambda::Function\n",
      });
      e.deploymentArtifacts.set(`code/${hash}`, { bytes: zip, checksum, version: "v2", sse: "AES256" });
      const release = verifiedWith({
        "wardensec-base.yaml": { bytes: FIXED, delivery: ["inline"] },
        "wardensec-base-deploy.yaml": { bytes: DEPLOY_N1, delivery: ["inline"] },
        "wardensec-base-deploy-ecs.yaml": { bytes: DEPLOY_N1, delivery: ["inline"] },
        "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
        "wardensec-gate.zip": { bytes: enc("newer gate zip") },
        "wardensec-applier.yaml": { bytes: applierTpl, delivery: ["inline"] },
        "wardensec-applier.zip": { bytes: zip },
      });
      const w = new WindowWorld();
      const aws = around(e, (action, _input, next) => {
        if (action === "GetAccountSettings") {
          return Promise.resolve({
            AccountLimit: {
              ConcurrentExecutions: quota,
              UnreservedConcurrentExecutions: quota - 1,
            },
          });
        }
        return next();
      });
      const out = await runBaseUpdate(
        {
          ...deps(e),
          aws,
          window: w.port(),
          gateStatus: () => Promise.resolve({ mode: "post_genesis", genesis_hash: "a".repeat(64) }),
        },
        {
          release,
          read: (name) =>
            name === "wardensec-applier.yaml"
              ? applierTpl
              : name === "wardensec-base.yaml"
                ? FIXED
                : name === "wardensec-base-deploy.yaml" || name === "wardensec-base-deploy-ecs.yaml"
                  ? DEPLOY_N1
                  : N.read(name),
          apply: true,
        },
      );
      expect(out.state, `quota=${quota}: ${JSON.stringify(out)}`).toBe("done");
      expect(e.stacks.get("wardensec-applier")?.parameters.ApplierReserveConcurrency, `quota=${quota}`).toBe(
        expectedReserve,
      );
    }
  });
});

const SERIAL_SCOPE = { account: ESTATE_ACCOUNT, partition: "aws", region: "us-east-1", install: "abcd2345" };
const BASE_DEPLOY = "wardensec-base-deploy";

async function serialBaseUpdateFixture(update = true) {
  const f = await serialEstateFixture(SERIAL_SCOPE);
  const base = enc(
    Buffer.from(BROKEN).toString().replace("Parameters:\n", "Parameters:\n  DeployJournalVersion: {Type: String}\n"),
  );
  const e = await installedByN(false, releaseOf(base, DEPLOY_N), "", true);
  const deployed = e.stacks.get("wardensec-base");
  if (!deployed) throw new Error("fixture base missing");
  deployed.parameters.DeployJournalVersion = f.initial.version;
  deployed.outputs.DeployRoleArn = f.state.baseRoleArn;
  const world = new WindowWorld(SERIAL_SCOPE.account);
  world.tags.set("wardensec:hosting", "eks");
  const port = { ...world.port(), roleGeneration: "2" as const, policyScope: "eks" as const };
  const fuse = fusePolicyArn(port.policyArns, "eks");
  world.attached.add(fuse);
  const snapshots: string[] = [];
  const installedDeploy = await e.aws.call(
    "cloudformation",
    "DescribeStacks",
    { StackName: BASE_DEPLOY },
    z.object({ Stacks: z.tuple([z.object({ StackId: z.string() })]) }),
  );
  const target = installedDeploy.Stacks[0].StackId;
  const rootEvent = (status: string, token?: string) => ({
    StackId: target,
    PhysicalResourceId: target,
    LogicalResourceId: BASE_DEPLOY,
    ResourceType: "AWS::CloudFormation::Stack",
    ResourceStatus: status,
    ...(token ? { ClientRequestToken: token } : {}),
  });
  const cfn = {
    status: "CREATE_COMPLETE",
    execution: "AVAILABLE",
    events: [rootEvent("CREATE_COMPLETE"), rootEvent("CREATE_IN_PROGRESS")],
    template: Buffer.from(DEPLOY_N).toString(),
    notFound: false,
    reservedToken: "",
    reservedId: "",
    sends: 0,
    recordFirst: true,
    omitTemplate: false,
    onSend: async () => {
      await Promise.resolve();
    },
    onSleep: async () => {
      await Promise.resolve();
    },
    afterPlan: () => Promise.resolve(),
    missingAfterDelete: true,
    eventPageTwo: false,
    proposalContinuation: "none" as "none" | "conflict" | "missing",
  };
  const fallback = around(e, async (action, input, next) => {
    if (action === "DescribeStacks" && input.StackName === "wardensec-base") {
      const reply = (await next()) as { Stacks: Record<string, unknown>[] };
      return {
        ...reply,
        Stacks: reply.Stacks.map((stack) => ({
          ...stack,
          ...f.baseStack(),
          Parameters: Object.entries(deployed.parameters).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
        })),
      };
    }
    if (action === "DescribeStacks" && (input.StackName === BASE_DEPLOY || input.StackName === target)) {
      const reply = (await next()) as { Stacks: Record<string, unknown>[] };
      snapshots.push(`stack:${cfn.status}`);
      return {
        ...reply,
        Stacks: reply.Stacks.map((stack) => ({ ...stack, StackId: target, StackStatus: cfn.status })),
      };
    }
    if (action === "GetTemplate" && input.StackName === target) {
      snapshots.push("template");
      return cfn.omitTemplate ? {} : { TemplateBody: cfn.template };
    }
    if (action === "DescribeStackEvents" && input.StackName === target) {
      snapshots.push("events");
      return cfn.eventPageTwo && !input.NextToken
        ? { StackEvents: cfn.events.slice(0, 1), NextToken: "second-page" }
        : { StackEvents: cfn.eventPageTwo ? cfn.events.slice(1) : cfn.events };
    }
    if (action === "DeleteChangeSet") {
      expect(input).toEqual({ StackName: target, ChangeSetName: cfn.reservedId });
      snapshots.push("delete");
      cfn.notFound = cfn.missingAfterDelete;
      return {};
    }
    if (
      action === "DescribeChangeSet" &&
      typeof input.ChangeSetName === "string" &&
      input.ChangeSetName.includes("wd-base-update-")
    ) {
      if (input.ChangeSetName === cfn.reservedId && cfn.notFound) {
        snapshots.push("not-found");
        throw new AwsCallError("cloudformation", action, "ChangeSetNotFound", 404);
      }
      if (input.ChangeSetName === cfn.reservedId) {
        snapshots.push(`change:${cfn.execution}`);
        if (input.NextToken && cfn.proposalContinuation === "missing")
          throw new AwsCallError("cloudformation", action, "ChangeSetNotFound", 404);
        return {
          StackId: target,
          ChangeSetId: cfn.reservedId,
          ExecutionStatus:
            input.NextToken && cfn.proposalContinuation === "conflict" ? "EXECUTE_IN_PROGRESS" : cfn.execution,
          ...(cfn.proposalContinuation !== "none" && !input.NextToken ? { NextToken: "proposal-next" } : {}),
        };
      }
      const reply = (await next()) as Record<string, unknown>;
      if (reply.StackId === target) {
        return { ...reply, StackId: target, ExecutionStatus: "AVAILABLE" };
      }
      return reply;
    }
    if (action === "CreateChangeSet" && input.StackName === target) {
      const made = (await next()) as Record<string, unknown>;
      return { ...made, StackId: target };
    }
    if (action === "ExecuteChangeSet") {
      cfn.sends++;
      cfn.reservedId = String(input.ChangeSetName);
      cfn.reservedToken = String(input.ClientRequestToken);
      await cfn.onSend();
      return {};
    }
    return next();
  });
  const tested = releaseOf(base, update ? DEPLOY_N1 : DEPLOY_N);
  const run = () =>
    runBaseUpdate(
      {
        ...deps(e),
        aws: f.door(fallback),
        sessionExpires: ESTATE_NOW + 3600000,
        window: port,
        confirm: async () => {
          await cfn.afterPlan();
          return true;
        },
        gateStatus: () => Promise.resolve({ mode: "post_genesis", genesis_hash: "a".repeat(64) }),
        recordIntent: (request) => request.ClientRequestToken === undefined || cfn.recordFirst,
        sleep: cfn.onSleep,
      },
      { ...tested, apply: true },
    );
  const complete = (status = "UPDATE_COMPLETE") => {
    cfn.status = status;
    cfn.execution = "EXECUTE_COMPLETE";
    cfn.events.unshift(rootEvent(status, cfn.reservedToken));
    if (status === "UPDATE_COMPLETE") cfn.template = Buffer.from(DEPLOY_N1).toString();
  };
  const reserve = async () => {
    const prior = await f.journal.read();
    if (!prior) throw new Error("missing prior journal");
    cfn.reservedToken = "wd-base-update-original";
    cfn.reservedId = `arn:aws:cloudformation:${SERIAL_SCOPE.region}:${ESTATE_ACCOUNT}:changeSet/wd-base-update-original/abc`;
    return f.journal.replace(prior, {
      ...prior.state,
      baseUpdate: {
        id: prior.state.owner,
        stackId: target,
        changeSetId: cfn.reservedId,
        token: cfn.reservedToken,
      },
    });
  };
  return { ...f, port, fuse, world, target, snapshots, cfn, run, complete, reserve };
}

describe("serial base-update reservation at the command entry", () => {
  it("reserves before ExecuteChangeSet and holds an opener until terminal stack, template and token readback", async () => {
    const f = await serialBaseUpdateFixture();
    f.cfn.onSend = async () => {
      const held = await f.journal.read();
      expect(held?.state.baseUpdate).toMatchObject({
        stackId: f.target,
        changeSetId: f.cfn.reservedId,
        token: f.cfn.reservedToken,
      });
      if (!held) throw new Error("expected reservation");
      const opener = serialJournalWindowPort(f.port, f.journal, {
        head: held,
        execution: held.state.owner,
        blobs: { get: () => Promise.resolve(null), put: () => Promise.resolve() },
        verify: () => Promise.reject(new Error("must hold before requesting the lease")),
      });
      await expect(openWindow(opener, "admin")).resolves.toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY" });
      f.cfn.status = "UPDATE_IN_PROGRESS";
    };
    f.cfn.onSleep = async () => {
      expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
      f.complete();
    };
    const result = await f.run();
    expect(result, JSON.stringify(result)).toMatchObject({ state: "done" });
    expect(f.cfn.sends).toBe(1);
    expect(f.snapshots).toEqual(
      expect.arrayContaining(["stack:UPDATE_IN_PROGRESS", "stack:UPDATE_COMPLETE", "template", "events"]),
    );
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it.each(["missing", "mismatched"])("holds a successful update with a %s template readback", async (template) => {
    const f = await serialBaseUpdateFixture();
    f.cfn.onSend = () => {
      f.complete();
      if (template === "missing") f.cfn.omitTemplate = true;
      else f.cfn.template = "Resources: {}";
      return Promise.resolve();
    };
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_NOT_SETTLED" });
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
  });

  it("keeps the reservation when the terminal token is unread and reconciles a later apply", async () => {
    const f = await serialBaseUpdateFixture();
    f.cfn.onSend = () => {
      f.complete();
      f.cfn.events.shift();
      return Promise.resolve();
    };
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_NOT_SETTLED" });
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
    f.complete();
    expect(await f.run()).toMatchObject({ state: "done" });
    expect(f.cfn.sends).toBe(1);
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it.each(["initial inventory", "pre-send inventory"] as const)("refuses a grant in the %s", async (when) => {
    const f = await serialBaseUpdateFixture();
    const attachment = f.port.attachedPolicies;
    let reads = 0;
    f.port.attachedPolicies = () => {
      reads++;
      if (reads === (when === "initial inventory" ? 1 : 2)) f.world.attached.add(f.port.policyArns[0] as string);
      return attachment();
    };
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_DEPLOY_BUSY" });
    expect(f.cfn.sends).toBe(0);
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
    expect(f.published.some((record) => record.baseUpdate !== undefined)).toBe(when === "pre-send inventory");
  });

  it("holds an uncertain execute reply until the next apply reads the exact terminal event", async () => {
    const f = await serialBaseUpdateFixture();
    f.cfn.onSend = () =>
      Promise.reject(new AwsCallError("cloudformation", "ExecuteChangeSet", "ServiceUnavailable", 503));
    expect(await f.run()).toMatchObject({ state: "refused" });
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
    f.complete();
    expect(await f.run()).toMatchObject({ state: "done" });
    expect(f.cfn.sends).toBe(1);
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it("blocks a competing update that reserves the idle journal just before this update", async () => {
    const f = await serialBaseUpdateFixture();
    f.cfn.afterPlan = async () => {
      await f.reserve();
    };
    expect(await f.run()).toMatchObject({ state: "refused" });
    expect(f.cfn.sends).toBe(0);
    expect((await f.journal.read())?.state.baseUpdate).toMatchObject({ token: "wd-base-update-original" });
  });

  it.each([403, 429])("releases a new reservation on an authoritative %s execute refusal", async (status) => {
    const f = await serialBaseUpdateFixture();
    f.cfn.onSend = () =>
      Promise.reject(
        new AwsCallError("cloudformation", "ExecuteChangeSet", status === 403 ? "AccessDenied" : "Throttling", status),
      );
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_FAILED" });
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it("releases a reservation when the authorized resend was throttled before execution", async () => {
    const f = await serialBaseUpdateFixture();
    f.cfn.recordFirst = false;
    f.cfn.onSend = () => Promise.reject(new AwsCallError("cloudformation", "ExecuteChangeSet", "Throttling", 429));
    expect(await f.run()).toMatchObject({ state: "refused" });
    expect(f.cfn.sends).toBe(1);
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it("releases an update which rolled back and has a verified terminal event in the same apply", async () => {
    const f = await serialBaseUpdateFixture();
    f.cfn.onSend = () => {
      f.complete("UPDATE_ROLLBACK_COMPLETE");
      return Promise.resolve();
    };
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_FAILED" });
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it.each(["available", "already deleted", "delete unconfirmed", "in progress"] as const)(
    "reconciles a prior %s proposal only with exact absence and stack history",
    async (state) => {
      const f = await serialBaseUpdateFixture(false);
      const original = await f.reserve();
      f.cfn.notFound = state === "already deleted";
      f.cfn.missingAfterDelete = state !== "delete unconfirmed";
      if (state === "in progress") f.cfn.execution = "EXECUTE_IN_PROGRESS";
      const result = await f.run();
      if (state === "available" || state === "already deleted") {
        expect(result, JSON.stringify(result)).toMatchObject({ state: "done" });
        expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
        expect(f.snapshots).toContain("not-found");
        if (state === "available") {
          expect(f.snapshots.indexOf("delete")).toBeLessThan(f.snapshots.indexOf("not-found"));
          expect(f.published).toContainEqual(
            expect.objectContaining({ previous: original.state.revision, baseUpdate: original.state.baseUpdate }),
          );
        }
      } else {
        expect(result).toMatchObject({ state: "refused", code: "BASE_UPDATE_DEPLOY_BUSY" });
        expect((await f.journal.read())?.state.baseUpdate).toMatchObject({ token: "wd-base-update-original" });
        if (state === "in progress") expect(f.snapshots).not.toContain("events");
      }
    },
  );

  it("holds an available proposal whose continuation reports execution before deletion", async () => {
    const f = await serialBaseUpdateFixture(false);
    await f.reserve();
    f.cfn.proposalContinuation = "conflict";
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_DEPLOY_BUSY" });
    expect(f.snapshots).not.toContain("delete");
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
  });

  it("holds the reservation when a change-set continuation disappears after an available first page", async () => {
    const f = await serialBaseUpdateFixture(false);
    await f.reserve();
    f.cfn.proposalContinuation = "missing";
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_DEPLOY_BUSY" });
    expect(f.snapshots).not.toContain("delete");
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
  });

  it("holds a reserved proposal outside the verified installation without deleting it", async () => {
    const f = await serialBaseUpdateFixture(false);
    const held = await f.reserve();
    const update = held.state.baseUpdate;
    if (!update || !("stackId" in update)) throw new Error("fixture did not reserve a stack update");
    await f.journal.replace(held, {
      ...held.state,
      baseUpdate: {
        ...update,
        changeSetId: update.changeSetId.replace(ESTATE_ACCOUNT, "000000000007"),
      },
    });
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_DEPLOY_BUSY" });
    expect(f.snapshots).not.toContain("delete");
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
  });

  it("holds a deleted change set when history does not cover its reservation", async () => {
    const f = await serialBaseUpdateFixture(false);
    await f.reserve();
    f.cfn.notFound = true;
    f.cfn.events.pop();
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_DEPLOY_BUSY" });
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
  });

  it("holds a deleted change set when a nonterminal event carries its token", async () => {
    const f = await serialBaseUpdateFixture(false);
    await f.reserve();
    f.cfn.notFound = true;
    const root = f.cfn.events[0];
    if (!root) throw new Error("missing root stack event");
    f.cfn.events.unshift({ ...root, ResourceStatus: "UPDATE_IN_PROGRESS", ClientRequestToken: f.cfn.reservedToken });
    expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_DEPLOY_BUSY" });
    expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
  });

  it("reconciles an old terminal event behind ContinueUpdateRollback on a later event page", async () => {
    const f = await serialBaseUpdateFixture(false);
    await f.reserve();
    f.complete("UPDATE_ROLLBACK_FAILED");
    f.cfn.status = "UPDATE_ROLLBACK_COMPLETE";
    const previous = f.cfn.events[0];
    if (!previous) throw new Error("missing prior stack event");
    f.cfn.events.unshift({
      ...previous,
      ResourceStatus: "UPDATE_ROLLBACK_COMPLETE",
      ClientRequestToken: "continue-rollback",
    });
    f.cfn.eventPageTwo = true;
    expect(await f.run()).toMatchObject({ state: "done" });
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it("repairs and reads back the retained damaged fuse under the journal reservation", async () => {
    const f = await serialBaseUpdateFixture(false);
    f.world.fuseDocument("{invalid");
    const write = f.port.fuse.setDocument;
    if (!write) throw new Error("fixture missing fuse writer");
    f.port.fuse.setDocument = async (...args) => {
      expect((await f.journal.read())?.state.baseUpdate).toBeDefined();
      return write(...args);
    };
    expect(await f.run()).toMatchObject({ state: "done" });
    expect(parseFuseDocument(f.world.fuseDocs.get(f.fuse)?.versions.at(-1)?.text ?? "")).toEqual({
      deadlineS: FUSE_TEMPLATE_DEADLINE_S,
    });
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });

  it("releases the repair hold on definitive refusal from CreatePolicyVersion", async () => {
    const f = await serialBaseUpdateFixture(false);
    f.world.fuseDocument("{invalid");
    f.port.fuse.setDocument = () => Promise.reject(new AwsCallError("iam", "CreatePolicyVersion", "AccessDenied", 403));
    expect(await f.run()).toMatchObject({ state: "refused" });
    expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
  });
});

it("keeps the serial repair reservation when the final fuse read has a different version", async () => {
  const f = await serialBaseUpdateFixture(false);
  f.world.fuseDocument("{invalid");
  const { setDocument, document } = f.port.fuse;
  if (!setDocument) throw new Error("no fuse writer");
  let written = false;
  let reads = 0;
  f.port.fuse.setDocument = async (...args) => {
    const result = await setDocument(...args);
    written = true;
    return result;
  };
  f.port.fuse.document = async (arn) => {
    const result = await document(arn);
    if (written && ++reads >= 2 && typeof result !== "string") return { ...result, versionId: "v9" };
    return result;
  };
  expect(await f.run()).toMatchObject({ state: "refused", code: "BASE_UPDATE_FAILED" });
  expect((await f.journal.read())?.state.baseUpdate).toEqual(expect.objectContaining({ repairArn: f.fuse }));
  f.port.fuse.document = document;
  expect(await f.run()).toMatchObject({ state: "done" });
  expect((await f.journal.read())?.state.baseUpdate).toBeUndefined();
});
