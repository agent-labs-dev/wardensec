import { describe, expect, it, vi } from "vitest";
import { GENESIS_TAG } from "../src/authority/kernel/read.js";
import type { Transport } from "../src/awslite/http.js";
import { s3Client } from "../src/awslite/s3.js";
import { defendLedger } from "../src/cli/__fixtures__/defend-ledger.js";
import { renderUndo, undoPlan } from "../src/cli/defend-undo-print.js";
import { footprintText } from "../src/cli/footprint-view.js";
import { terminalWidth, wrapLines } from "../src/cli/terminal.js";
import { footprintSections } from "../src/console/pages/footprint.js";
import { uninstallSections } from "../src/console/pages/uninstall.js";
import { eksRemovalScan, HUB_STACKS, partialEksRemoval } from "../src/footprint/__fixtures__/uninstall.js";
import { expectedFromTemplate } from "../src/footprint/expected.js";
import { buildInventory, type InstallInventory } from "../src/footprint/inventory.js";
import { withChartInventory } from "../src/footprint/uninstall-kube.js";
import { uninstallPlan, uninstallPlanLines, uninstallPreview } from "../src/footprint/uninstall-plan.js";
import { uninstallOperations } from "../src/gate/retire/uninstall.js";
import {
  assumeUninstallInstaller,
  INSTALLER_KEY,
  uninstallBucketPolicies,
} from "../src/install/__fixtures__/uninstall-policy.js";
import { readOnlyAws } from "../src/install/checks/types.js";
import { RELEASE_FOUNDATION_STACK } from "../src/install/contract.js";
import { UNINSTALL_STACKS } from "../src/install/removal-target.js";
import { escHtml } from "../src/render/escape.js";
import { SDK_ACCOUNT, SdkError, type SdkHandler, sdkLoader } from "../src/setup/__fixtures__/sdk.js";
import { DELETED_ANSWER_KEYS, flagFor } from "../src/setup/answers.js";
import { setupAws } from "../src/setup/aws.js";
import { CREDENTIALS_PKG } from "../src/setup/credentials.js";
import { setupDefendUndo } from "../src/setup/defend.js";
import { SETUP_USAGE, type SetupDeps, setupDispatch } from "../src/setup/dispatch.js";
import { executeUninstall } from "../src/setup/uninstall/execute.js";
import { installedRecords } from "../src/setup/uninstall-entry.js";
import { Bucket } from "../src/testing/__fixtures__/awslite-bucket.js";
import { jsonAnswer } from "../src/testing/__fixtures__/awslite-fake.js";
import { keeperId, Ledger, newKey } from "../src/testing/authority-ledger.js";
import { defendTestLicense } from "../src/testing/license-keys.js";
import type { Roster } from "../src/verifier/judge/quorum.js";
import { LAUNCHER_SETUP_TABLE, LAUNCHER_SETUP_VERBS, launcherRunShell } from "./setup-cmd.js";

// (wiring audit 2, B7): the launcher's footprint and defend rows run in the real setup entry, through its own door,
// with only AWS replaced: the Footprint prints the newest stored inventory and the uninstall plan, and `defend undo
// --print` prints the act's undo from the Defend ledger in the hub's state bucket.

vi.mock("../src/authority/kernel/data/license-keys.json", async () =>
  (await import("../src/testing/license-keys.js")).testLicenseKeyModule(),
);
const STATE = `wardensec-state-${SDK_ACCOUNT}-q2r3s4t5`;
const AUTHORITY = `wardensec-authority-${SDK_ACCOUNT}-q2r3s4t5-g01`;
const HUB = { account: SDK_ACCOUNT, region: "eu-central-1" };

function inventory(): InstallInventory {
  const body = { Resources: { HubRole: { Type: "AWS::IAM::Role" }, StateBucket: { Type: "AWS::S3::Bucket" } } };
  return buildInventory({
    install_id: "q2r3s4t5",
    at: "2026-10-20T08:00:00.000Z",
    release: "v1.4.0",
    expected: expectedFromTemplate({ template: "hub", stack: "wardensec-hub", place: HUB, body }),
    live: {
      stacks: new Map([
        [
          "wardensec-hub",
          {
            place: HUB,
            resources: [
              {
                logical_id: "HubRole",
                physical_id: "Wardensec-Hub",
                type: "AWS::IAM::Role",
                status: "CREATE_COMPLETE",
              },
              { logical_id: "StateBucket", physical_id: STATE, type: "AWS::S3::Bucket", status: "CREATE_COMPLETE" },
            ],
          },
        ],
      ]),
      k8s: new Map(),
      tagged: [{ place: HUB, resources: [] }],
      gaps: [],
    },
  }).inventory;
}

const hubStack = {
  "cloudformation:DescribeStacks": () => ({
    Stacks: [
      {
        StackId: `arn:aws:cloudformation:eu-central-1:${SDK_ACCOUNT}:stack/wardensec-hub/0b1c2d3e-1111-4222-8333-444455556666`,
        StackName: "wardensec-hub",
        StackStatus: "UPDATE_COMPLETE",
        CreationTime: new Date("2026-09-01T00:00:00Z"),
        Parameters: [{ ParameterKey: "InstallId", ParameterValue: "q2r3s4t5" }],
        Outputs: [
          { OutputKey: "StateBucketName", OutputValue: STATE },
          { OutputKey: "AuthorityBucketName", OutputValue: AUTHORITY },
        ],
      },
    ],
  }),
};

const ADMIN = { Account: SDK_ACCOUNT, Arn: `arn:aws:sts::${SDK_ACCOUNT}:assumed-role/Admin/you` };
const credentials = { accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret", sessionToken: "t" };

function stored(bucket: Bucket, extra: Record<string, SdkHandler> = {}, caller = ADMIN) {
  const refused = (): Promise<never> => Promise.reject(new Error("unexpected call"));
  const policy = uninstallBucketPolicies(SDK_ACCOUNT, "q2r3s4t5", () => true);
  const client = s3Client({ region: bucket.region, credentials: () => credentials, transport: bucket.transport });
  const retire = uninstallOperations({
    install: "q2r3s4t5",
    account: SDK_ACCOUNT,
    releaseBucket: "unused",
    s3: { ...client, objectLockEnabled: refused, putUninstallProgress: refused },
    state: refused,
    authorityForStopped: refused,
    uninstallAlias: () => true,
    deleteReceipt: refused,
  });
  const transport: Transport = async (req) => {
    if (req.host.startsWith("sts."))
      return assumeUninstallInstaller(SDK_ACCOUNT, new URLSearchParams(req.body.toString()));
    if (
      req.host !== `lambda.${bucket.region}.amazonaws.com` ||
      !req.headers.authorization?.includes(`Credential=${INSTALLER_KEY}/`) ||
      !req.queryString.includes("Qualifier=uninstall")
    )
      return jsonAnswer({}, 403);
    return jsonAnswer(await retire(JSON.parse(req.body.toString())));
  };
  const sdk = sdkLoader(
    {
      "cloudformation:DescribeStacks": ({ StackName }) => {
        if (StackName === "wardensec-hub") return hubStack["cloudformation:DescribeStacks"]();
        const error = new SdkError("ValidationError", 400);
        error.message = `Stack with id ${String(StackName)} does not exist`;
        throw error;
      },
      ...extra,
    },
    caller,
  );
  const guarded = policy.sdk(sdk.loader);
  const loader = (pkg: string) =>
    pkg === CREDENTIALS_PKG ? Promise.resolve({ fromNodeProviderChain: () => async () => credentials }) : guarded(pkg);
  return { loader, transport, calls: sdk.calls };
}

async function dispatch(
  argv: readonly string[],
  loader: ReturnType<typeof sdkLoader>["loader"],
  transport?: Transport,
  region = HUB.region,
) {
  const out: string[] = [];
  const err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: region },
    stdout: (t) => void out.push(t),
    stderr: (t) => void err.push(t),
    exists: () => false,
    isTTY: false,
    now: () => Date.parse("2026-10-23T12:00:00Z"),
    loader,
    awsTransport: transport ?? (async () => jsonAnswer({}, 403)),
  };
  const code = await setupDispatch([...argv], deps);
  return { code, out: out.join(""), err: err.join("") };
}

describe("the launcher's footprint rows in the setup entry", () => {
  const inv = inventory();
  const older = { ...inv, at: "2026-10-01T08:00:00.000Z" };
  const objects = new Map<string, string>([
    ["wardensec/q2r3s4t5/footprint/01JA0000000000000000000000.json", JSON.stringify(older)],
    ["wardensec/q2r3s4t5/footprint/01JB0000000000000000000000.json", JSON.stringify(inv)],
  ]);
  const bucket = new Bucket(STATE, HUB.region);
  for (const [key, value] of objects) bucket.put(key, value);
  const sdk = stored(bucket);
  it("prints the observed stacks and cost, its JSON and the uninstall plan", async () => {
    const sdk = stored(bucket, {}, { ...ADMIN, Arn: `arn:aws:iam::${SDK_ACCOUNT}:user/you` });
    const sessions: unknown[] = [];
    const operations = new Set<string>();
    const trace: Transport = (req) => {
      if (req.host.startsWith("sts."))
        sessions.push(JSON.parse(new URLSearchParams(req.body.toString()).get("Policy") ?? "null"));
      if (req.host.startsWith("lambda.")) operations.add(JSON.parse(req.body.toString()).op);
      return sdk.transport(req);
    };
    const table = await dispatch(LAUNCHER_SETUP_TABLE.footprint.argv, sdk.loader, trace);
    expect(sessions).toEqual([
      {
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Action: "lambda:InvokeFunction",
            Resource: `arn:aws:lambda:${HUB.region}:${SDK_ACCOUNT}:function:wardensec-gate-retire:uninstall`,
          },
        ],
      },
    ]);
    expect(operations).toEqual(new Set(["uninstall.footprint.list", "uninstall.footprint.get"]));
    expect(table.code).toBe(0);
    // The newest of the two stored inventories, in the deployed CLI's own words.
    // Setup wraps the lines below the table to its own width; with no terminal that is the default width.
    expect(table.out).toBe(
      `${footprintText(inv, terminalWidth()).join("\n")}\nSetup does not read certificate details. See Install › Footprint in the console, or run warden\nfootprint in the deployed CLI.\n`,
    );
    expect(table.out).toMatch(
      /^Stack .*wardensec-hub.*: (no charge of its own|\$[0-9]+\.[0-9]{2} a month at list price)/m,
    );
    const json = await dispatch(LAUNCHER_SETUP_TABLE["footprint --json"].argv, sdk.loader, sdk.transport);
    expect(json.code).toBe(0);
    expect(JSON.parse(json.out)).toMatchObject({ at: inv.at });
    const plan = await dispatch(LAUNCHER_SETUP_TABLE["footprint --uninstall-plan"].argv, sdk.loader, sdk.transport);
    expect(plan.code).toBe(0);
    const hubId = hubStack["cloudformation:DescribeStacks"]().Stacks[0]?.StackId ?? null;
    const stackTargets = Object.fromEntries(
      UNINSTALL_STACKS.map((name) => [name, name === "wardensec-hub" ? hubId : null]),
    );
    const expected = uninstallPlanLines(inv, { defend: null, stackTargets });
    expect(plan.out).toBe(`${wrapLines(expected, terminalWidth()).join("\n")}\n`);
    expect(sdk.calls.every((c) => !["PutObject", "DeleteObject"].includes(c.action))).toBe(true);
  });

  it.each(["original", "none", "tag"] as const)(
    "uses the same verified stacks for the terminal and console plans with a %s inventory gap",
    async (gap) => {
      const place = { account: SDK_ACCOUNT, region: "us-east-1" };
      const inv = gap === "original" ? partialEksRemoval(place) : eksRemovalScan(place, gap);
      const bucket = new Bucket(STATE, place.region);
      bucket.put(`wardensec/${inv.install_id}/footprint/01JB0000000000000000000000.json`, JSON.stringify(inv));
      const names = HUB_STACKS.filter(([part]) => part !== "defend" && (gap !== "original" || part !== "address")).map(
        ([, name]) => name,
      );
      if (gap === "original") names.push("wardensec-applier");
      if (gap === "none") names.push(RELEASE_FOUNDATION_STACK);
      const stackIds = Object.fromEntries(
        names.map((name, i) => [
          name,
          `arn:aws:cloudformation:${place.region}:${SDK_ACCOUNT}:stack/${name}/00000000-0000-0000-0000-${String(i + 1).padStart(12, "0")}`,
        ]),
      );
      const L = new Ledger(SDK_ACCOUNT, inv.install_id);
      L.genesis([newKey(keeperId(1))], undefined, {
        license: defendTestLicense(SDK_ACCOUNT, L.t - 86_400_000),
        defend: {
          classes: ["identity", "contain"],
          scope: {
            accounts: [SDK_ACCOUNT],
            clusters: [`arn:aws:eks:${place.region}:${SDK_ACCOUNT}:cluster/prod-main`],
          },
          hold: [{ account_id: SDK_ACCOUNT, mode: "account" }],
          release_keyset_sha256: "9".repeat(64),
          settings: {
            breakglass: [{ arn: `arn:aws:iam::${SDK_ACCOUNT}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }],
          },
        },
      });
      const genesis = L.hub[0];
      if (!genesis?.bytes) throw new Error("missing genesis");
      const sdk = stored(bucket, {
        "cloudformation:DescribeStacks": ({ StackName }) => {
          const name = String(StackName);
          if (!Object.hasOwn(stackIds, name)) {
            const e = new SdkError("ValidationError", 400);
            e.message = `Stack with id ${name} does not exist`;
            throw e;
          }
          return {
            Stacks: [
              { ...hubStack["cloudformation:DescribeStacks"]().Stacks[0], StackName: name, StackId: stackIds[name] },
            ],
          };
        },
        "s3:ListObjectVersions": (i) => {
          expect(i.Bucket).toBe(AUTHORITY);
          return {
            IsTruncated: false,
            Versions: [
              {
                Key: genesis.key,
                VersionId: genesis.version_id,
                LastModified: new Date(genesis.lm),
                Size: genesis.size,
                ETag: genesis.etag,
                StorageClass: genesis.storage_class,
              },
            ],
          };
        },
        "s3:GetObject": (i) => {
          expect(i).toMatchObject({ Bucket: AUTHORITY, Key: genesis.key, VersionId: genesis.version_id });
          return { ContentLength: genesis.size, Body: { transformToByteArray: async () => genesis.bytes } };
        },
        "iam:ListRoleTags": () => ({ Tags: [{ Key: GENESIS_TAG, Value: L.genesisCommitment }] }),
      });
      const snap = await (
        await installedRecords("plan", {
          account: SDK_ACCOUNT,
          region: place.region,
          partition: "aws",
          caller: ADMIN.Arn,
          loader: sdk.loader,
          transport: sdk.transport,
          credentials,
          now: Date.now,
          aws: setupAws({ region: place.region, loader: sdk.loader }),
          readOnly: readOnlyAws({ region: place.region, loader: sdk.loader }),
        })
      ).snapshot();
      expect(snap).toMatchObject({
        state: { degraded: null, a17_readback: false, genesis_defend: { effective: false } },
      });
      const plan = await dispatch(
        LAUNCHER_SETUP_TABLE["footprint --uninstall-plan"].argv,
        sdk.loader,
        sdk.transport,
        place.region,
      );
      expect(plan.code).toBe(0);
      const stackTargets = Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, stackIds[name] ?? null]));
      const defend = { on: false, live_items: 0 };
      const expected = uninstallPlanLines(inv, { defend, stackTargets });
      expect(plan.out).toBe(`${wrapLines(expected, terminalWidth()).join("\n")}\n`);
      expect(plan.out).toContain("Delete stack wardensec-base-sign-in");
      expect(plan.out).toContain("Delete stack wardensec-boundaries");
      const deletes = [...plan.out.matchAll(/Delete stack (wardensec-[a-z-]+)/g)].map((match) => match[1]);
      expect(deletes).toHaveLength(gap === "none" ? 12 : 11);
      expect(new Set(deletes).size).toBe(deletes.length);
      if (gap === "original") {
        expect(deletes).toContain("wardensec-applier");
        expect(deletes).not.toContain("wardensec-address");
        expect(deletes.indexOf("wardensec-applier")).toBeLessThan(deletes.indexOf("wardensec-base"));
      }
      expect(plan.out.includes("Refused:")).toBe(gap !== "none");
      if (gap === "original") expect(plan.out).toContain("stack wardensec-address in account");
      if (gap === "tag") expect(plan.out).toContain("tagged resources in account");
      const page = uninstallSections({
        genesis: { kind: "read", value: "founded" },
        bootstrapClose: "pending",
        defendNeverEnabled: false,
        installId: inv.install_id,
        inventory: { kind: "read", value: inv },
        stackPreview: {
          region: place.region,
          targets: stackTargets,
          statuses: Object.fromEntries(Object.keys(stackIds).map((name) => [name, "CREATE_COMPLETE"])),
          singleAccount: false,
          issued_ms: L.t - 60_000,
          expires_ms: L.t + 540_000,
        },
        defend: { kind: "read", value: { on: false, live_items: 0 } },
        decommissions: { kind: "read", value: [] },
        release_sha256: "a".repeat(64),
        progress: { kind: "read", value: null },
        draft_intent: "fixture",
        now_ms: L.t,
      });
      expect(page.includes("Continue to sign with your passkey")).toBe(gap === "none");
      const section =
        page.split('id="uninstall-plan">')[1]?.split("Review the removal inventory in a terminal")[0] ?? "";
      // Put the copied command back into the sentence and compare every step with the verified removal plan.
      const planWords = section.replace(
        /the command below(.*?)<div class="command-snippet">([\s\S]*?)<code class="mono">(warden uninstall|warden footprint --after-uninstall)<\/code> <button type="button" data-copy>Copy<\/button><\/pre>(?:<\/details>)?<\/div>/g,
        (_, tail, caption, command) => {
          expect(caption).toContain("Runs on the setup machine with an AWS administrator session.");
          expect(caption).toContain("<!--warden:command-caption-->");
          expect(caption.includes("Danger. Removes this installation.")).toBe(command === "warden uninstall");
          return command + tail;
        },
      );
      const normalized = [...planWords.matchAll(/<(p|h4|li|div)(?: class="plan-line")?>([^<]*)<\/\1>/g)]
        .filter(([, tag, line]) => tag !== "h4" || line === "What stays")
        .map(([, tag, line]) => (tag === "h4" ? "What stays:" : line?.trim()));
      const placeholder =
        "NothingToCreate (AWS::CloudFormation::WaitConditionHandle): id withheld (a presigned address).";
      expect(expected.includes(placeholder)).toBe(gap !== "original");
      expect(section).not.toContain("NothingToCreate");
      const verified = uninstallPreview(inv, defend, { stackTargets });
      expect(normalized).toEqual(
        verified.lines
          .filter((line) => line !== placeholder)
          .map((line) => escHtml(line.trim().replace(/^\d+\. /, ""))),
      );
      const consoleDeletes = [...section.matchAll(/Delete stack (wardensec-[a-z-]+)/g)].map((match) => match[1]);
      expect(deletes).toEqual(consoleDeletes);
      if (gap === "none") {
        const executionInventory = withChartInventory(inv, "prod-main", [
          { apiVersion: "v1", kind: "Namespace", name: "wardensec", namespace: null, uid: "wardensec-namespace" },
        ]);
        const executed: string[] = [];
        const result = await executeUninstall(
          {
            run: (step) => {
              if (step.action === "delete_stack") executed.push(step.target);
              return Promise.resolve("removed");
            },
            writeProgress: () => Promise.resolve(),
            tagSearch: () => Promise.resolve([]),
            mail: () => Promise.resolve(true),
            now: () => L.t,
          },
          {
            plan: uninstallPlan({ inventory: executionInventory, defend, stack_targets: stackTargets }),
            inventory: executionInventory,
            uninstall_id: "01JB0000000000000000000000",
            decommission_in_force: true,
            approved: true,
          },
        );
        expect(result.ok, result.lines.join("\n")).toBe(true);
        expect(deletes).toEqual(executed);
        expect(executed.slice(-5)).toEqual([
          "wardensec-boundaries",
          "wardensec-base-sign-in",
          "wardensec-base",
          "wardensec-base-deploy",
          RELEASE_FOUNDATION_STACK,
        ]);
      }
      const rendered = {
        cli: plan.out,
        console: page,
        cliFootprint: footprintText(inv),
        json: JSON.stringify(inv),
        consoleFootprint: footprintSections({ kind: "inventory", inventory: inv }),
      };
      for (const [name, output] of Object.entries(rendered))
        expect(JSON.stringify(output), name).not.toMatch(/address-fixture\.invalid|X-Amz-/i);
      expect(sdk.calls.map((c) => c.action)).not.toContain("DescribeTrails");
      const observedStacks = sdk.calls.filter((c) => c.action === "DescribeStacks").map((c) => c.input.StackName);
      expect(new Set(observedStacks)).toEqual(new Set(UNINSTALL_STACKS));
    },
  );

  it("prints no deletion order when the live stacks cannot be verified", async () => {
    const sdk = stored(bucket, hubStack);
    const result = await dispatch(LAUNCHER_SETUP_TABLE["footprint --uninstall-plan"].argv, sdk.loader, sdk.transport);
    expect(result.code).toBe(1);
    expect(result.err).toContain("The stack identities for the removal plan could not be verified.");
    expect(result.out).toBe("");
    expect(result.err).not.toContain("Delete stack");
  });

  it("names the failed inventory read before exit 1", async () => {
    const plain = await dispatch(LAUNCHER_SETUP_TABLE["footprint --plain"].argv, sdk.loader, sdk.transport);
    expect(plain.out).toContain("WHERE IT LIVES");
    expect(plain.out).toContain("WHO CAN CHANGE WARDEN");
    expect(plain.out).not.toMatch(/wardensec-(ecs|org|flowlogs)/);
    expect(plain.code).toBe(0);
    const denied = sdkLoader(
      {
        "cloudformation:DescribeStacks": () => {
          throw new SdkError("AccessDenied", 403);
        },
      },
      ADMIN,
    );
    const failed = await dispatch(LAUNCHER_SETUP_TABLE["footprint --plain"].argv, denied.loader, sdk.transport);
    expect(failed.err).toContain("cloudformation:DescribeStacks for wardensec-hub failed (AccessDenied)");
    expect(failed.err).toContain(ADMIN.Arn);
    expect(failed.out).toBe("");
    expect(failed.code).toBe(1);
    const two = await dispatch(["setup", "footprint", "--plain", "--json"], sdk.loader, sdk.transport);
    expect(two.code).not.toBe(0);
    expect(two.out).not.toContain("WHERE IT LIVES");
  });

  it("distinguishes an absent hub from a denied read", async () => {
    const noHub = sdkLoader({
      "cloudformation:DescribeStacks": ({ StackName }) => {
        throw Object.assign(new SdkError("ValidationError", 400), {
          message: `Stack with id ${StackName} does not exist`,
        });
      },
    });
    const none = await dispatch(LAUNCHER_SETUP_TABLE.footprint.argv, noHub.loader);
    const deployArn = `arn:aws:sts::${SDK_ACCOUNT}:assumed-role/Wardensec-Deploy/you@example.com`;
    expect(none.code).toBe(1);
    expect(none.out).toBe("");
    expect(none.err).toBe(
      `warden footprint: stopped (FOOTPRINT_NO_HUB): No Warden hub stack in account ${SDK_ACCOUNT}, Region ${HUB.region}. To install here, follow the signed setup instructions at https://wardensec.ai/install, or run warden footprint --after-uninstall after a removal. AWS caller: ${deployArn}.\n`,
    );
    const unread = await dispatch(LAUNCHER_SETUP_TABLE.footprint.argv, sdk.loader, async (req) =>
      req.host.startsWith("sts.") ? jsonAnswer({}, 403) : sdk.transport(req),
    );
    expect(unread.code).toBe(1);
    expect(unread.out).toBe("");
    expect(unread.err).toMatch(
      /^warden footprint: stopped \(FOOTPRINT_UNREAD\): sts:AssumeRole for Wardensec-Installer failed/,
    );
  });

  it.each(["EKS", "ECS", "unverified", "denied"])(
    "reads the %s foundation before giving recovery without a hub",
    async (estate) => {
      const loader = sdkLoader({
        "cloudformation:DescribeStacks": ({ StackName }) => {
          if (StackName === "wardensec-hub")
            throw Object.assign(new SdkError("ValidationError", 400), {
              message: "Stack with id wardensec-hub does not exist",
            });
          expect(StackName).toBe("wardensec-base");
          if (estate === "denied") throw new SdkError("AccessDenied", 403);
          return {
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:${HUB.region}:${SDK_ACCOUNT}:stack/wardensec-base/0b1c2d3e-1111-4222-8333-444455556666`,
                StackName,
                StackStatus: "CREATE_COMPLETE",
                CreationTime: new Date(0),
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: estate === "unverified" ? "invalid" : "q2r3s4t5" },
                  { ParameterKey: "Hosting", ParameterValue: estate.toLowerCase() },
                ],
              },
            ],
          };
        },
      });
      const result = await dispatch(LAUNCHER_SETUP_TABLE["footprint --uninstall-plan"].argv, loader.loader);
      expect(result.code).toBe(1);
      expect(result.out).toBe("");
      expect(result.err).not.toMatch(/Run warden setup|warden footprint --after-uninstall/);
      if (estate === "EKS" || estate === "ECS") {
        expect(result.err).toContain("FOOTPRINT_NO_HUB");
        expect(result.err).toContain("Run warden uninstall from the machine used for setup.");
      } else {
        expect(result.err).toContain("FOOTPRINT_UNREAD");
        expect(result.err).not.toContain("Run warden uninstall");
      }
      expect(
        loader.calls
          .filter(({ service }) => service === "cloudformation")
          .map(({ action, input }) => ({
            action,
            name: input.StackName,
          })),
      ).toEqual([
        { action: "DescribeStacks", name: "wardensec-hub" },
        { action: "DescribeStacks", name: "wardensec-base" },
      ]);
    },
  );

  it("reads what stays after removal on a machine without the removal journal", async () => {
    const trail = `arn:aws:cloudtrail:${HUB.region}:${SDK_ACCOUNT}:trail/wardensec-trail`;
    const bucket = `arn:aws:s3:::wardensec-authority-${SDK_ACCOUNT}-q2r3s4t5-g01`;
    const tagged =
      (arns: string[]): Transport =>
      async (req) => {
        if (!req.host.startsWith("tagging.")) return await sdk.transport(req);
        const key = JSON.parse(req.body.toString()).TagFilters[0].Key;
        const list = key === "wardensec:install" ? arns.map((ResourceARN) => ({ ResourceARN, Tags: [] })) : [];
        return jsonAnswer({ ResourceTagMappingList: list });
      };
    const argv = LAUNCHER_SETUP_TABLE["footprint --after-uninstall"].argv;
    const left = await dispatch(argv, sdk.loader, tagged([trail, bucket]));
    expect(left.code).toBe(1);
    const lines = left.out.trim().split("\n");
    expect(left.err).toMatch(/^warden footprint: stopped \(AFTER_UNINSTALL_NO_JOURNAL\): No approved removal journal/);
    expect(lines[0]).toMatch(new RegExp(`^Searched account ${SDK_ACCOUNT}, Region ${HUB.region} at 20`));
    expect(left.out).toContain("Independent regional search: this machine holds no removal journal");
    expect(left.out).toContain("A tag without a direct read is an unverified result.");
    expect(left.out).toMatch(/^KEPT +.*wardensec-trail/m);
    expect(left.out).toMatch(/^UNCHECKED +.*wardensec-authority.*: its state could not be read/m);
    expect(lines.at(-1)).toBe(
      "After uninstall: 0 confirmed tagged resources left in this Region; 1 kept; 1 could not be checked; 0 are AWS's records of deleted resources.",
    );
    const kept = await dispatch(argv, sdk.loader, tagged([trail]));
    expect(kept.code).toBe(0);
    expect(kept.out + kept.err).not.toContain("stopped");
    const empty = await dispatch(argv, sdk.loader, tagged([]));
    expect(empty.out).toContain("Untagged resources are outside this search.");
    expect([empty.code, empty.out.trim().split("\n").at(-1)]).toEqual([
      0,
      `After uninstall: no resource tagged with a Warden install is left in account ${SDK_ACCOUNT}, Region ${HUB.region}.`,
    ]);
    const failed = await dispatch(argv, sdk.loader, async (req) =>
      req.host.startsWith("tagging.") ? jsonAnswer({ __type: "AccessDeniedException" }, 400) : sdk.transport(req),
    );
    expect(failed.code).toBe(1);
    expect(failed.err).toMatch(/^warden footprint: stopped \(AFTER_UNINSTALL_UNREAD\): tag:GetResources failed/);
    expect(failed.out).toBe("");
  });
});

it("reissues the first sign-in only after the restricted session reads an empty authority ledger", async () => {
  const sdk = stored(new Bucket(STATE, HUB.region), {
    "cloudformation:DescribeStacks": (i) =>
      i.StackName === "wardensec-hub"
        ? hubStack["cloudformation:DescribeStacks"]()
        : { Stacks: [{ Outputs: [{ OutputKey: "UserPoolId", OutputValue: "eu-central-1_Example" }] }] },
    "cognito-idp:AdminGetUser": () => ({ Username: "wd-owner", UserStatus: "FORCE_CHANGE_PASSWORD" }),
    "s3:ListObjectVersions": () => ({ IsTruncated: false, Versions: [] }),
    "iam:ListRoleTags": () => ({ Tags: [] }),
    "cognito-idp:AdminCreateUser": () => ({}),
  });
  const r = await dispatch(["setup", "door", "reissue", "first@example.com"], sdk.loader, sdk.transport);
  expect(r.code, r.err).toBe(0);
  const reads = sdk.calls.map((call) => call.action);
  expect(reads.indexOf("ListObjectVersions")).toBeGreaterThan(-1);
  expect(reads.indexOf("AdminCreateUser")).toBeGreaterThan(reads.indexOf("ListObjectVersions"));
});

describe("the launcher's defend undo row in the setup entry", () => {
  it("prints the act's undo from the hub's state bucket, read through setup's door", async () => {
    const w = await defendLedger({ instance: "q2r3s4t5" });
    const bucket = new Bucket(STATE, HUB.region);
    for (const obj of w.bucket.objects)
      bucket.put(obj.key, obj.body.toString(), { deleteMarker: obj.kind === "delete_marker" });
    const { loader, transport } = stored(bucket);
    const region = HUB.region;
    const out: string[] = [];
    const code = await setupDefendUndo({
      records: () =>
        installedRecords("undo", {
          account: SDK_ACCOUNT,
          region,
          partition: "aws",
          caller: ADMIN.Arn,
          loader,
          transport,
          credentials,
          now: Date.now,
          aws: setupAws({ region, loader }),
          readOnly: readOnlyAws({ region, loader }),
        }),
      act12: w.act12,
      stdout: (t) => void out.push(t),
      stderr: (t) => void out.push(t),
      anchors: () => Promise.resolve(() => ({ kind: "roster", roster: w.roster as Roster })),
    });
    expect(out.join("")).toBe(renderUndo(undoPlan(w.entries(), w.act12), w.act12));
    expect(code).toBe(0);
    expect(out.join("")).toContain("aws iam");
  });

  it("through the dispatch: an authority fold setup cannot read prints no undo and exits 1", async () => {
    const w = await defendLedger({ instance: "q2r3s4t5" });
    const r = await dispatch(
      LAUNCHER_SETUP_TABLE["defend undo --print"].argv.map((a) => (a === "<act12>" ? w.act12 : a)),
      sdkLoader({ ...hubStack, "s3:ListObjectVersions": () => ({ Versions: [], IsTruncated: false }) }).loader,
    );
    expect([r.code, r.out]).toEqual([1, ""]);
    expect(r.err).not.toContain("aws iam");
  });
});

// The launcher handles early-use selection itself. It also consumes the release pin for whoami before
// invoking an older setup image. Every forwarded option must be a word the setup entry parses.
const setupEntryOptions = (verb: string, options: readonly string[]) =>
  options.filter((option) => option !== "--now" && option !== "--bundle" && (verb !== "whoami" || option !== "--to"));
describe("the launcher's setup verbs in the setup entry", () => {
  const VALUE: Readonly<Record<string, string>> = {
    "--step": "A02",
    "--act": "A02",
    "--plan-sha": "a".repeat(64),
    "--parameter": "Name=value",
    "--set": "zone=wardensec.example.com",
    "--reason": "not this estate",
    "--region": "eu-central-1",
  };
  const FLAGS = new Set(["--yes", "--long", "--expert", "--organization", "--full", "--verbose"]);

  it("parses every option the launcher admits for each verb", async () => {
    let seen = 0;
    for (const [verb, opts] of Object.entries(LAUNCHER_SETUP_VERBS)) {
      for (const opt of setupEntryOptions(verb, opts)) {
        const argv = ["setup", verb, opt, ...(FLAGS.has(opt) ? [] : [VALUE[opt] ?? "x"])];
        const r = await dispatch(argv, sdkLoader({}).loader);
        expect(r.err, argv.join(" ")).not.toContain("unknown argument");
        expect(r.err, argv.join(" ")).not.toContain("needs a value");
        seen++;
      }
    }
    expect(seen).toBeGreaterThan(15);
  });
});

// The setup image's help describes the options that make it through the launcher to that image.
describe("the setup help", () => {
  const section = (title: string) => {
    const begin = SETUP_USAGE.indexOf(`\n${title}\n`);
    expect(begin, title).toBeGreaterThan(-1);
    const end = SETUP_USAGE.indexOf("\n\n", begin + 1);
    return SETUP_USAGE.slice(begin, end === -1 ? undefined : end);
  };
  const flags = (text: string) => [...text.matchAll(/(?<![\w-])--[a-z][a-z-]*/g)].map((m) => m[0]);

  it("lists exactly the options forwarded to the setup entry for each launcher verb", () => {
    const commands = section("commands").split("\n");
    for (const [verb, opts] of Object.entries(LAUNCHER_SETUP_VERBS)) {
      // A command's synopsis is its line up to the description column (two spaces or more).
      const line = commands.find((l) => new RegExp(`^ {2}${verb}(?: |$)`).test(l));
      expect(line, verb).toBeDefined();
      const synopsis = (line ?? "").trim().split(/ {2,}/)[0] as string;
      const named = verb === "answers" ? [...flags(synopsis), ...flags(section("answers options"))] : flags(synopsis);
      // `--act` is the hidden alias of `--step` for one release: admitted, parsed, and never offered by the help.
      expect(new Set(named), verb).toEqual(new Set(setupEntryOptions(verb, opts).filter((o) => o !== "--act")));
    }
  });

  it("names no answer this version deleted", () => {
    for (const key of DELETED_ANSWER_KEYS) expect(flags(SETUP_USAGE)).not.toContain(flagFor(key));
  });

  it("names only options the setup entry parses, after the command words the help names them with", async () => {
    const unknown: string[] = [];
    let seen = 0;
    for (const line of SETUP_USAGE.split("\n")) {
      // A command line's own words come before its first option: `footprint`, `defend undo`, `base-update`.
      const words = /^ {2}([a-z][a-z -]*?)(?= \[?--)/.exec(line)?.[1]?.split(" ") ?? [];
      if (line.startsWith("  door reissue <e-mail>")) words.push("door", "reissue", "keeper@example.test");
      for (const flag of flags(line)) {
        // An option stands alone or takes one value (a number, or a name and a value); an unknown one is refused.
        let parsed = false;
        for (const value of flag === "--to" ? [["v1.4.2"]] : [[], ["1"], ["x=1"]]) {
          const r = await dispatch(["setup", ...words, flag, ...value, "help"], sdkLoader({}).loader);
          parsed ||= r.code === 0;
        }
        if (!parsed) unknown.push([...words, flag].join(" "));
        seen++;
      }
    }
    expect(seen).toBeGreaterThan(30);
    expect(unknown).toEqual([]);
  });
});

it("spells license consistently in the generated deployment file refusal", () => {
  expect(launcherRunShell()).toContain(
    'wd_die DEPLOYMENT_FILES "The earlier launcher’s deployment license and receipt must be regular files."',
  );
});
