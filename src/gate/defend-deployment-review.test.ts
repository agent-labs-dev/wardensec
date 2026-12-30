import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { pinMemberDefendTemplate } from "../../tools/release/tree.js";
import { deploymentApproval } from "../applier/approval.js";
import { permitsDefendStackTransition, predictedDefendArns } from "../applier/defend-stage.js";
import { outcomeBytes, outcomeKey } from "../applier/outcome.js";
import { canon } from "../authority/kernel/canon.js";
import { describeWarrant } from "../authority/kernel/describe.js";
import { fold } from "../authority/kernel/fold.js";
import { channelFingerprint } from "../authority/kernel/genesis.js";
import { readDefendDeployment } from "../authority/kernel/kinds/defend-deployment.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { ALICE, consoleHarness } from "../console/__fixtures__/signing.js";
import { SignOutcomes } from "../console/authority/decide.js";
import { reviewDefendStandDown } from "../console/authority/deployment-setting.js";
import { draftAuthority } from "../console/authority/draft.js";
import { prepareMemberScopeReview } from "../console/authority/member-deployment.js";
import { omittedProtectionWords, retainedPlanAnchor, retainedPlanKey } from "../install/defend-plan-request.js";
import { type DeploymentIntent, deploymentIntentSha256, readDeploymentIntent } from "../install/deployment-intent.js";
import { buildDeploymentReview, memberReviewKey, readDeploymentReview } from "../install/deployment-review.js";
import { memberStartingState } from "../install/member-deployment-state.js";
import { validDeploymentParameters } from "../install/template-parameters.js";
import { WINDOW_CLOSE_GAP_MS } from "../install/window-close-wire.js";
import { doorKey } from "../notary/door-address.js";
import { openingBytes } from "../notary/opening.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { parseTemplateStrict } from "../release/canon.js";
import { escHtml } from "../render/html-escape.js";
import { retainedCli } from "../setup/__fixtures__/retained-cli.js";
import {
  checkOfflineWarrant,
  checkWarrant,
  fillDraftForm,
  placeDraftSubmission,
  registerDraftWalk,
  registerOfflineDraftWalk,
} from "../signer/__fixtures__/draft-roundtrip.js";
import { DAY, RP_ID } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import {
  ACCOUNT,
  CONTEXT,
  ENV,
  HeadWorld,
  headRelease,
  INSTALL,
  POOL,
  REGION,
  startingValues,
} from "./__fixtures__/head-world.js";
import { signAdoption } from "./__fixtures__/sign-adoption.js";
import type { GateResponse } from "./api.js";
import { invokeGate } from "./handler.js";
import { readJournalEntries } from "./journal.js";
import { verifyStocked } from "./release-load.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return { ...real, ownTrust: () => ({ ...real.ownTrust(), license_keys: TEST_LICENSE_KEY_FILE }) };
});

// The serial window's own files prove its signed journal. Here only what the bell asks of it is set.
const serial = vi.hoisted(() => ({ sealed: (): string | null => null }));
vi.mock("./window-maintenance.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./window-maintenance.js")>();
  return {
    ...real,
    gateWindowMaintenance: (...args: Parameters<typeof real.gateWindowMaintenance>) =>
      args[0].roleGeneration === "2"
        ? {
            ring: () => Promise.resolve(),
            sweepRing: () => Promise.resolve(),
            frozenWindow: () => Promise.resolve(null),
            sealedPlan: () => Promise.resolve(serial.sealed()),
          }
        : real.gateWindowMaintenance(...args),
  };
});
vi.mock("./window-close-authority.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./window-close-authority.js")>()),
  lambdaCloseWindow: () => Promise.resolve({ maintain: () => Promise.resolve() }),
}));
vi.mock("../install/window-close-writer.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../install/window-close-writer.js")>()),
  closeActiveJournal: () => undefined,
}));

const MINUTE = 60_000;
const BREAK_GLASS = `arn:aws:iam::${ACCOUNT}:role/BreakGlass`;
const BREAK_GLASS_ID = "AROAEXAMPLEEXAMPLE01";
const KEPT_SAFE_ID = "AROAEXAMPLEKEPTSAFE1";
/** Signed as protected, and held by no role or user of the hub account. */
const ELSEWHERE_ID = "AROAEXAMPLEELSEWHER1";
const LEFT_OUT = omittedProtectionWords([ELSEWHERE_ID]);
const MEMBER = "222233334444";
const MEMBER_STACKSET = "wardensec-member-defend:01234567-0000-0000-0000-000000000001";
const CONFIRM_ADDRESS = "keeper@example.com";
const CHANNEL_ID = "C-0000000c";
const NONCE = "cd".repeat(16);
const encode = (value: unknown) => ({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(value)) });

// The retained CLI's first catalogue build pays seconds of deploy-policy generation; pay it at import so it never
// lands inside the first case that reaches the CLI (tools/acts/index.ts builds once per process).
buildCatalogue({ release: "v0.4.1" });

const MEMBER_TEMPLATE = "wardensec-member-defend.yaml";
const MEMBER_SOURCE = readFileSync(`infra/cloudformation/${MEMBER_TEMPLATE}`);
const SHIPPED_MEMBER = pinMemberDefendTemplate(MEMBER_SOURCE);
const MEMBER_DECLARATION = parseTemplateStrict(MEMBER_SOURCE);
const REVIEW_RELEASE = headRelease({ files: { [MEMBER_TEMPLATE]: SHIPPED_MEMBER } });

function estate(
  hosting: "ecs" | "eks",
  signedSettings: Readonly<Record<string, Json>> = {},
  policy: readonly Json[] = [],
) {
  const w = new HeadWorld(REVIEW_RELEASE);
  w.roles.push({ name: "BreakGlass", id: BREAK_GLASS_ID });
  const confirmationKey = w.stageDefendFoundation();
  const at = { account: ACCOUNT, region: REGION, install_id: INSTALL };
  const allocated = {
    DefendVpcId: "vpc-00000000000000001",
    DefendEip: "203.0.113.1",
    DefendStsVpce: "vpce-00000000000000001",
    DefendS3Vpce: "vpce-00000000000000003",
    DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
    VerifierSecurityGroupId: "sg-00000000000000001",
  };
  const signingProfile = "WardenProfile";
  const relevantOutputs = {
    AuthorityBucketName: ENV.AUTHORITY_BUCKET,
    StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
    SignedCodeBucketName: `wardensec-signed-${ACCOUNT}-${INSTALL}`,
    CodeSigningProfileName: signingProfile,
    CodeSigningProfileVersionArn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/${signingProfile}/abcdefghij`,
    CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-00000000000000001`,
  };
  w.stack(
    "hub",
    startingValues("hub", { Hosting: hosting, DefendEnabled: "no", ConsoleEnabled: "true" }),
    relevantOutputs,
  );
  w.stack("gate", startingValues("gate", { Hosting: hosting, GateBootstrap: "no" }));
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL });
  if (hosting === "ecs") w.stack("runtime", startingValues("runtime"), { NatEgressCidrs: "203.0.113.11/32" });
  else
    w.stack(
      "cluster",
      startingValues("cluster", {
        DefendEnabled: "no",
        ClusterSecurityGroupId: "sg-00000000000000002",
      }),
    );
  for (const [name, live] of w.stacks) {
    if (name !== "wardensec-boundaries") live.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
    live.template = Buffer.from(w.rel.contents.get(`${name}.yaml`) ?? []).toString();
  }
  const channels: Json = [
    { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
    {
      channel_id: CHANNEL_ID,
      role: "notice",
      kind: "email",
      fp: channelFingerprint(CHANNEL_ID, NONCE, CONFIRM_ADDRESS),
      keeper_id: w.k.keeper,
    },
  ];
  w.genesis({
    defend: true,
    ...(policy.length === 0 ? {} : { policy }),
    over: {
      channels,
      defend: {
        classes: ["identity"],
        scope: { accounts: [ACCOUNT, MEMBER], clusters: hosting === "ecs" ? [] : [ENV.CLUSTER_ARN] },
        hold: [
          { account_id: ACCOUNT, mode: "account" },
          { account_id: MEMBER, mode: "account" },
        ],
        release_keyset_sha256: "b".repeat(64),
        settings: { breakglass: [{ arn: BREAK_GLASS, unique_id: BREAK_GLASS_ID }], ...signedSettings },
      },
    },
  });
  const sealed = w.L.put("witness.channels", w.k.keeper, { channels }, { key: w.k });
  w.putBytes(
    w.release,
    doorKey(sealed.body_sha256),
    Buffer.from(openingBytes({ v: 1, openings: [{ channel_id: CHANNEL_ID, nonce: NONCE, address: CONFIRM_ADDRESS }] })),
  );
  w.syncLedger();
  const input = () =>
    w.L.input({
      trust: {
        models: [],
        release: {
          release_sha256: w.rel.sha,
          kernel_sha256: "b".repeat(64),
          params_sha256: w.rel.m.params_sha256,
        },
      },
    });
  w.evidence.signedExpiry = (approval) => {
    const state = fold(input(), w.L.now());
    const env = w.L.hub
      .map((row) => row.bytes && JSON.parse(Buffer.from(row.bytes).toString()))
      .find(
        (r) => typeof r?.body_c14n === "string" && createHash("sha256").update(r.body_c14n).digest("hex") === approval,
      );
    const stage = env ? readDefendDeployment(JSON.parse(env.body_c14n).defend_deployment) : null;
    return Promise.resolve(
      stage?.stage === "activate" && state.defend.on?.by === approval && w.L.now().early >= stage.expires_ms
        ? { commitment: stage.deployment_intents_sha256, preparation: stage.preparation_sha256 }
        : null,
    );
  };
  const sent: DeploymentIntent[] = [];
  const invoked: string[] = [];
  const fulfilled = new Set<string>();
  let memberReadFails = false;
  let identityReadFails = false;
  let memberHolds: Readonly<Record<string, string>> = {};
  let memberHeldIn: readonly string[] = [REGION, "us-east-1"];
  let privateEndpoint = true;
  let hubReply: "busy" | "throttle" | "lost" | "applied" = "busy";
  const setHubReply = (mode: typeof hubReply) => {
    hubReply = mode;
  };
  let serialSleep: ((ms: number) => void) | null = null;
  const call = (event: unknown) =>
    invokeGate(
      event,
      CONTEXT,
      {
        ...ENV,
        HOSTING: hosting,
        ...(hosting === "ecs" ? { CLUSTER_ARN: "" } : {}),
        ...(serialSleep ? { DEPLOY_ROLE_SUFFIX: "V2" } : {}),
      },
      {
        async transport(request) {
          if (
            request.host.startsWith("wardensec-state-") &&
            request.method === "GET" &&
            request.path.includes("/console/member-plans/")
          ) {
            const key = decodeURIComponent(request.path.slice(1));
            const item = w.authority.latest(key);
            if (item) return { status: 200, headers: { "content-length": String(item.body.length) }, body: item.body };
          }
          if (request.host.startsWith("eks.") && request.path === "/clusters/prod-eks") {
            const answer = await w.transport(request);
            const value = JSON.parse(answer.body.toString());
            Object.assign(value.cluster.resourcesVpcConfig, {
              endpointPrivateAccess: privateEndpoint,
              clusterSecurityGroupId: "sg-00000000000000002",
            });
            return encode(value);
          }
          const form = new URLSearchParams(request.body.toString());
          if (identityReadFails && form.get("Action") === "ListRoles")
            return {
              status: 403,
              headers: {},
              body: Buffer.from("<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>"),
            };
          if (form.get("Action") === "ListStackInstances" && Object.keys(memberHolds).length > 0)
            return {
              status: 200,
              headers: {},
              body: Buffer.from(
                `<ListStackInstancesResponse><ListStackInstancesResult><Summaries>${memberHeldIn
                  .map(
                    (r) => `<member><Account>${MEMBER}</Account><Region>${r}</Region><Status>CURRENT</Status></member>`,
                  )
                  .join("")}</Summaries></ListStackInstancesResult></ListStackInstancesResponse>`,
              ),
            };
          if (form.get("Action") === "DescribeStackInstance") {
            if (memberReadFails)
              return {
                status: 503,
                headers: {},
                body: Buffer.from("<ErrorResponse><Error><Code>ServiceUnavailable</Code></Error></ErrorResponse>"),
              };
            const instance = form.get("StackInstanceRegion");
            const held = Object.entries(memberHolds)
              .map(
                ([k, v]) => `<member><ParameterKey>${k}</ParameterKey><ParameterValue>${v}</ParameterValue></member>`,
              )
              .join("");
            return {
              status: 200,
              headers: {},
              body: Buffer.from(`<DescribeStackInstanceResponse><DescribeStackInstanceResult><StackInstance>
                <Account>${MEMBER}</Account><Region>${instance}</Region><Status>CURRENT</Status>
                <ParameterOverrides>${held}</ParameterOverrides></StackInstance></DescribeStackInstanceResult></DescribeStackInstanceResponse>`),
            };
          }
          if (request.host.startsWith("lambda.") && request.path.endsWith("/configuration")) {
            return encode({
              FunctionName: "wardensec-gate",
              FunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate`,
              Role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Gate`,
              CodeSize: 1,
              CodeSha256: Buffer.alloc(32, 1).toString("base64"),
              Version: "$LATEST",
              LastModified: "2026-10-03T10:00:00Z",
              RuntimeVersionConfig: { RuntimeVersionArn: `arn:aws:lambda:${REGION}::runtime:${"a".repeat(64)}` },
            });
          }
          if (request.host.startsWith("lambda.") && request.path.endsWith("/wardensec-applier/invocations")) {
            const requestBody = JSON.parse(request.body.toString()) as {
              op: string;
              intent: string;
              approval_sha256: string;
              intent_hashes: string[];
              scope_openings?: string[][];
            };
            invoked.push(requestBody.approval_sha256);
            const intent = readDeploymentIntent(requestBody.intent);
            if (!intent) return encode({ ok: false });
            const allowed = deploymentApproval(
              input(),
              w.L.now(),
              requestBody.approval_sha256,
              requestBody.intent_hashes,
              intent,
            );
            if (allowed)
              w.evidence.index(requestBody.approval_sha256, requestBody.intent_hashes, requestBody.scope_openings);
            if (!allowed?.defendDeployment) {
              if (
                !allowed ||
                intent.parameters.DefendEnabled !== "no" ||
                !(allowed.policySettings?.DefendEnabled === "no" || allowed.memberScopeOnly)
              )
                return encode({ ok: false });
              if (intent.target.kind === "stack") {
                const live = w.stacks.get(intent.target.name);
                if (!live) return encode({ ok: false });
                Object.assign(live.params, intent.parameters);
              }
              w.recordDeployment(requestBody.approval_sha256, requestBody.intent);
              return encode({ ok: true });
            }
            if (intent.target.name === "wardensec-hub") {
              Object.assign(w.live("hub"), intent.parameters);
              if (hubReply === "throttle")
                return { status: 429, headers: {}, body: Buffer.from('{"Type":"TooManyRequestsException"}') };
              if (hubReply === "lost") throw new Error("response lost after AWS applied the activation");
              if (hubReply === "busy") return encode({ ok: false, code: "APPLIER_BUSY" });
            }
            if (fulfilled.has(requestBody.intent)) {
              w.recordDeployment(requestBody.approval_sha256, requestBody.intent);
              return encode({ ok: false, code: "APPLIER_ALREADY_APPLIED" });
            }
            fulfilled.add(requestBody.intent);
            sent.push(intent);
            const target = intent.target.name;
            if (target === "wardensec-defend") {
              const outputs =
                allowed.defendDeployment.stage === "prepare" ? allocated : { ...allocated, ...predictedDefendArns(at) };
              const old = w.stacks.get(target);
              if (!old) w.stack("defend", { ...intent.parameters }, outputs);
              else {
                Object.assign(old.params, intent.parameters);
                Object.assign(old.outputs, outputs);
              }
              const live = w.stacks.get(target);
              if (!live) throw new Error("missing submitted Defend stack");
              live.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
              live.template = Buffer.from(w.rel.contents.get("wardensec-defend.yaml") ?? []).toString();
              if (serialSleep || allowed.defendDeployment.stage === "activate")
                return encode({ ok: false, code: "APPLIER_BUSY" });
            } else if (target === "wardensec-hub") {
              Object.assign(w.live("hub"), intent.parameters);
            } else if (target === "wardensec-cluster") {
              Object.assign(w.live("cluster"), intent.parameters);
            } else if (target === "wardensec-member-defend" && intent.target.kind === "stack") {
              const previous = w.stacks.get(target);
              if (previous) Object.assign(previous.params, intent.parameters);
              else w.stack("memberDefend", { ...intent.parameters });
              const writer = w.stacks.get(target);
              if (!writer) throw Error("missing member stack");
              writer.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
              writer.template = Buffer.from(w.rel.contents.get(target + ".yaml") ?? []).toString();
            }
            w.recordDeployment(requestBody.approval_sha256, requestBody.intent);
            return encode({ ok: true });
          }
          return await w.transport(request);
        },
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
        now: () => w.L.t,
        sleep: (ms) => {
          serialSleep?.(ms);
          return Promise.resolve();
        },
      },
    ) as Promise<GateResponse>;
  return {
    w,
    call,
    input,
    allocated,
    sent,
    invoked,
    confirmationKey,
    setHubReply,
    setPrivateEndpoint: (enabled: boolean) => {
      privateEndpoint = enabled;
    },
    /** The serial deploy role: every Defend stack leaves its window sealed for a second read. */
    serialWindow: (onSleep: (ms: number) => void) => {
      serialSleep = onSleep;
    },
    failMemberRead: (fails: boolean) => {
      memberReadFails = fails;
    },
    failIdentityRead: (fails: boolean) => {
      identityReadFails = fails;
    },
    /** The parameters each member instance holds as its own, in both Regions unless named. */
    memberHolds: (parameters: Readonly<Record<string, string>>, regions = [REGION, "us-east-1"]) => {
      memberHolds = parameters;
      memberHeldIn = regions;
    },
  };
}

/** The member accounts' StackSet as the console reads it after Turn off: both Regions settled, with Defend off. */
function memberStackSet(release: HeadWorld["rel"], live: Readonly<Record<string, string>>) {
  const values = {
    ...startingValues("memberDefend"),
    DefendEnabled: "no",
    BlockSets: "no",
    InstallId: INSTALL,
    HubAccountId: ACCOUNT,
    HubRegion: REGION,
    MemberExecutionRoleName: "Wardensec-MemberExec",
    FencePolicyArn: `arn:aws:iam::${MEMBER}:policy/wardensec/Wardensec-Defend-Fence-${INSTALL}`,
    FenceWriterSignedKey: `member-code/${"c".repeat(64)}`,
    FenceWriterSignedVersion: "writer-version",
  };
  const parameters = Object.entries(values).map(([key, value]) => ({ key, value: live[key] ?? value }));
  return {
    describeStackSet: async () => ({
      id: MEMBER_STACKSET,
      arn: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stackset/${MEMBER_STACKSET}`,
      name: "wardensec-member-defend",
      status: "ACTIVE",
      template: Buffer.from(release.contents.get(MEMBER_TEMPLATE) ?? []).toString(),
      permissionModel: "SELF_MANAGED",
      administrationRole: `arn:aws:iam::${ACCOUNT}:role/Wardensec-MemberAdmin`,
      executionRole: "Wardensec-MemberExec",
      tags: [{ key: "wardensec:member-executor", value: INSTALL }],
      parameters,
    }),
    listStackInstances: async () => ({
      next: null,
      items: [REGION, "us-east-1"].map((region) => ({ account: MEMBER, region, status: "CURRENT" })),
    }),
    describeStackInstance: async () => ({ status: "CURRENT", overrides: {} }),
  } as unknown as Parameters<typeof prepareMemberScopeReview>[0];
}

async function activationCli(
  e: ReturnType<typeof estate>,
  hosting: "ecs" | "eks",
  release: HeadWorld["rel"],
  writer = { digest: "c".repeat(64), version: "writer-version" },
  heard: string[] = [],
) {
  const verified = await verifyStocked(
    { get: (key) => Promise.resolve(e.w.release.latest(key)?.body ?? null) },
    release.sha,
    FIXTURE_ROOT_1,
    true,
  );
  if (!verified.ok) throw Error("unread release");
  const input = verified.release.text.files.find((f) => f.name === "wardensec-fence-writer.zip");
  if (!input) throw Error("missing writer archive");
  const profile = `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/WardenProfile`;
  return ({ expired = false, missingVerifierRule = false, fresh = false, preparing = false } = {}) =>
    retainedCli({
      hosting,
      missingVerifierRule,
      ...(fresh || preparing
        ? {
            stock: (key: string) => e.w.release.latest(key)?.body ?? null,
            full: hosting === "eks" || release.sha !== e.w.rel.sha,
            preparing,
          }
        : {}),
      region: REGION,
      install: INSTALL,
      ledger: e.w.L,
      release: verified.release,
      read: (name) => release.contents.get(name) ?? null,
      gate: e.call,
      onOutput: (text) => {
        heard.push(text);
        if (expired) expect(text).toContain("The activation expired before anything was sent. Nothing changed.");
        if (fresh) {
          expect(text).toContain("Signing wardensec-verifier.zip");
          expect(text).toContain("Signing wardensec-fence-writer.zip");
        } else expect(text).not.toContain("warden uninstall");
      },
      member: {
        id: MEMBER_STACKSET,
        account: MEMBER,
        regions: [...new Set([REGION, "us-east-1"])],
        defaults: {
          ...startingValues("memberDefend"),
          FenceWriterSignedVersion: "writer-version",
          InstallId: INSTALL,
          HubAccountId: ACCOUNT,
          HubRegion: REGION,
          MemberExecutionRoleName: "Wardensec-MemberExec",
          FencePolicyArn: `arn:aws:iam::${MEMBER}:policy/wardensec/Wardensec-Defend-Fence-${INSTALL}`,
          SigningProfileVersionArn: profile + "/abcdefghij",
        },
        template: Buffer.from(release.contents.get("wardensec-member-defend.yaml") ?? []).toString(),
        evidence: {
          v: 1,
          input_sha256: input.sha256,
          profile_arn: profile,
          profile_version: "abcdefghij",
          job_id: "01234567-0000-0000-0000-000000000001",
          signer_output: {
            key: `signed/wardensec-fence-writer/${input.sha256}/writer.zip`,
            version: "output-version",
          },
          output: {
            key: `member-code/${writer.digest}`,
            version: writer.version,
            sha256: writer.digest,
          },
        },
      },
    });
}

it.each(["capacity", "unread"] as const)(
  "holds the EKS approval draft when network evidence fails: %s",
  async (failure) => {
    const e = estate("eks");
    if (failure === "capacity") {
      for (const suffix of [3, 4, 5]) e.w.vpc.subnets[`subnet-0aaaaaaaaaaaaaaa${suffix}`] = `10.0.${suffix}.0/24`;
    } else {
      delete e.w.vpc.subnets["subnet-0aaaaaaaaaaaaaaa1"];
      delete e.w.vpc.subnets["subnet-0aaaaaaaaaaaaaaa2"];
    }
    const result = await e.call({ op: "defend.plan", archives: {} });
    expect(result).toMatchObject({
      ok: false,
      refusals: [
        {
          code: "GATE_PARAM_NOT_READ",
          detail: expect.stringContaining(
            failure === "capacity" ? "more than 4 control-plane subnets" : "control-plane subnets",
          ),
        },
      ],
    });
    expect(e.sent).toEqual([]);
    expect(e.w.executed).toEqual([]);
  },
);

describe("Defend turned off and on again from the terminal", () => {
  const ids = Array.from({ length: 50 }, (_, n) => `AROAEXAMPLEMANY${String(n).padStart(5, "0")}`);
  const plan = (e: ReturnType<typeof estate>, archives = {}) => e.call({ op: "defend.plan", archives });
  const turnedOff = (settings: Readonly<Record<string, Json>> = {}, policy: readonly Json[] = []) => {
    const e = estate("ecs", settings, policy);
    const off = e.w.L.put("defend.disable", e.w.k.keeper, {}, { key: e.w.k });
    e.w.syncLedger();
    e.w.L.wait(4 * DAY);
    expect(fold(e.input(), e.w.L.now()).defend.off_by).toBe(off.body_sha256);
    return e;
  };

  it("says why the protected list cannot be deployed before anyone signs a preparation", async () => {
    const refusedWith = async (e: ReturnType<typeof estate>, detail: string) =>
      expect(await plan(e)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_PARAM_NOT_READ", detail: expect.stringContaining(detail) }],
      });
    const [first, second] = ids as [string, string];
    const e = turnedOff({ protected_add: [first, second] });
    // Nobody holds these two, and the preparation says so.
    await expect(plan(e)).resolves.toMatchObject({
      plan: { state: "draft", omitted_protections: [first, second] },
    });
    e.failIdentityRead(true);
    await refusedWith(e, `not read: the ARN of protected identity ${first}, ${second}`);
    e.failIdentityRead(false);
    e.w.roles.push({ name: "Odd", path: "/not~plain/", id: first });
    await refusedWith(e, `protected identity ${first} is in this account`);
    e.w.roles.splice(0);
    await refusedWith(e, `not read: the ARN of protected identity ${first}, ${second}`);

    const bare = turnedOff();
    bare.failIdentityRead(true);
    await refusedWith(bare, "IAM roles and users could not be read");

    const many = turnedOff({ protected_add: ids });
    for (const [n, id] of ids.entries()) many.w.roles.push({ name: `${"p".repeat(58)}${n}`, id });
    await refusedWith(many, "(limit 4,096). Shorten the list before enabling Defend. Take identities off the list");
  });

  it("activates when Watch leaves out every enrolled member, whose review turns none of them on", async () => {
    const e = turnedOff({}, [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT] } }]);
    const live = { ...startingValues("defend"), DeploymentStage: "prepare", InstallId: INSTALL };
    e.w.stack("defend", live, e.allocated);
    const stack = e.w.stacks.get("wardensec-defend");
    if (!stack) throw new Error("missing Defend stack");
    stack.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
    stack.template = Buffer.from(e.w.rel.contents.get("wardensec-defend.yaml") ?? []).toString();
    const drafted = await plan(e);
    if (!drafted.ok || drafted.op !== "defend.plan" || drafted.plan.state !== "draft")
      throw new Error(JSON.stringify(drafted));
    const fields = JSON.parse(drafted.plan.fields);
    const published = await verifyStocked(
      { get: (key) => Promise.resolve(e.w.release.latest(key)?.body ?? null) },
      e.w.rel.sha,
      FIXTURE_ROOT_1,
      true,
    );
    if (!published.ok) throw new Error("unread installed release");
    let enabling: unknown[] | null = null;
    const ref = await prepareMemberScopeReview(
      memberStackSet(e.w.rel, { ...e.allocated, ProtectedPrincipals: BREAK_GLASS }),
      { account: ACCOUNT, region: REGION, installId: INSTALL },
      published.release,
      fold(e.input(), e.w.L.now()),
      { kind: "defend.enable", fields, retainedDraft: { ...fields, principals: { [BREAK_GLASS_ID]: BREAK_GLASS } } },
      (review) => {
        enabling = review.intents.filter((i) => i.parameters.DefendEnabled === "yes");
        e.w.putBytes(e.w.authority, memberReviewKey(INSTALL, review.commitment), Buffer.from(canon(review.intents)));
        return Promise.resolve();
      },
    );
    expect(enabling).toEqual([]);
    if (!ref?.apply) throw new Error("missing member review");
    const deployment = { ...fields.defend_deployment, retained_member_review: ref.apply };
    e.w.L.put("defend.enable", e.w.k.keeper, { ...fields, defend_deployment: deployment }, { key: e.w.k });
    e.w.syncLedger();
    e.w.L.wait(3 * DAY + 10 * MINUTE);
    await e.call({ op: "reconcile" });
    const pins = {
      verifier: { digest: "b".repeat(64), version: "verifier-version" },
      writer: { digest: "c".repeat(64), version: "writer-version" },
    };
    const next = await plan(e, pins);
    if (!next.ok || next.op !== "defend.plan" || next.plan.state !== "draft") throw new Error(JSON.stringify(next));
    expect(JSON.parse(next.plan.fields).defend_deployment).toMatchObject({ stage: "activate" });
    const kinds = readDeploymentReview(Buffer.from(next.plan.review), e.w.rel.sha)?.intents.map((i) => i.target.kind);
    expect(kinds).toEqual(["stack", "stack", "stack"]);
  });
});

describe("first-time Defend on the deployed planning route", () => {
  it.each([
    { left: "sealed by this approval", closes: true, sleeps: 1 },
    { left: "sealed by another approval", closes: false, sleeps: 0 },
  ])("finishes a deploy window $left without waiting for the schedule: $closes", async ({ closes, sleeps }) => {
    const e = estate("ecs");
    const slept: number[] = [];
    e.serialWindow((ms) => slept.push(ms));
    const answer = await e.call({ op: "defend.plan", archives: {} });
    if (!answer.ok || answer.op !== "defend.plan" || answer.plan.state !== "draft")
      throw new Error(JSON.stringify(answer));
    const signed = e.w.L.put("defend.enable", e.w.k.keeper, JSON.parse(answer.plan.fields), { key: e.w.k });
    e.w.syncLedger();
    e.w.L.wait(3 * DAY + 10 * MINUTE);
    // Sealed by the first applier invocation, released by the one that takes the second read.
    serial.sealed = () => (e.invoked.length === 1 ? (closes ? signed.body_sha256 : "f".repeat(64)) : null);
    const result = await e.call({ op: "reconcile" });
    expect(slept).toEqual(Array(sleeps).fill(WINDOW_CLOSE_GAP_MS + 5_000));
    expect(e.invoked).toEqual(Array(sleeps + 1).fill(signed.body_sha256));
    expect(e.sent).toHaveLength(1);
    // The busy answer of the run that sealed the window is not the answer of the run that finished it.
    if (closes) expect(result).toMatchObject({ ok: true, op: "reconcile" });
    else expect(result).toMatchObject({ ok: false, refusals: [{ code: "GATE_EXECUTE_PENDING" }] });
  });

  it.each(["ecs", "eks"] as const)("floors the draft expiry on a millisecond clock on %s", async (hosting) => {
    const e = estate(hosting);
    const second = e.w.L.now().early;
    e.w.L.t = second + 947;
    const answer = await e.call({ op: "defend.plan", archives: {} });
    if (!answer.ok || answer.op !== "defend.plan" || answer.plan.state !== "draft")
      throw new Error(JSON.stringify(answer));
    const deployment = readDefendDeployment(JSON.parse(answer.plan.fields).defend_deployment);
    expect(deployment?.expires_ms).toBe(second + 7 * DAY - MINUTE);
  });

  it.each([
    ["ecs", "with a change set"],
    ["eks", "with a change set"],
    // The newer template changes only functions that the network does not have yet.
    ["ecs", "with nothing to change"],
  ] as const)(
    "requires a fresh, release-bound preparation after upgrading a prepared %s installation, %s",
    async (hosting, kept) => {
      const e = estate(hosting);
      const { w, call } = e;
      const plan = () => call({ op: "defend.plan", archives: {} });
      const first = await plan();
      if (!first.ok || first.op !== "defend.plan" || first.plan.state !== "draft") throw Error("missing preparation");
      w.L.put("defend.enable", w.k.keeper, JSON.parse(first.plan.fields), { key: w.k });
      w.syncLedger();
      w.L.wait(3 * DAY + 10 * MINUTE);
      await call({ op: "reconcile" });
      await expect(plan()).resolves.toMatchObject({ plan: { state: "archives" } });
      const next = w.addRelease({
        seq: 16,
        release: "v1.4.3",
        salt: "updated",
        files: { [MEMBER_TEMPLATE]: SHIPPED_MEMBER },
      });
      const network = w.stacks.get("wardensec-defend");
      if (!network) throw Error("missing prepared network");
      const before = {
        stack_id: network.id,
        template_sha256: w.rel.m.files["wardensec-defend.yaml"]?.canon_sha256 ?? "",
        parameters: { ...network.params },
      };
      signAdoption(w, next);
      const renewed = await plan();
      if (!renewed.ok || renewed.op !== "defend.plan" || renewed.plan.state !== "draft")
        throw Error(JSON.stringify(renewed));
      expect(JSON.parse(renewed.plan.fields).defend_deployment).toMatchObject({
        stage: "prepare",
        release_sha256: next.sha,
        retained_stack_id: w.stacks.get("wardensec-defend")?.id,
      });
      expect(JSON.parse(renewed.plan.review)).toEqual([
        expect.objectContaining({ parameters: expect.objectContaining({ DeploymentStage: "prepare" }), code: {} }),
      ]);
      w.live("defend").DeploymentStage = "active";
      await expect(plan()).resolves.toMatchObject({ plan: { state: "inconclusive" } });
      w.live("defend").DeploymentStage = "prepare";
      const cli = await activationCli(e, hosting, next);
      const prepareWarrant = await checkOfflineWarrant(
        "defend.enable",
        await cli({ preparing: true }),
        w.L.t,
        w.k,
        "console.wd.example.test",
      );
      const renewedApproval = placeDraftSubmission(w.L, prepareWarrant);
      expect(renewedApproval.body.defend_deployment).toMatchObject({
        stage: "prepare",
        release_sha256: next.sha,
        retained_stack_id: network.id,
      });
      w.syncLedger();
      w.L.wait(3 * DAY + 10 * MINUTE);
      await call({ op: "reconcile" });
      await expect(plan()).resolves.toMatchObject({ plan: { state: "archives" } });
      const renewedIntent = e.sent.at(-1);
      const stage = readDefendDeployment(renewedApproval.body.defend_deployment);
      if (!renewedIntent || !stage) throw Error("missing renewed deployment");
      if (kept === "with nothing to change") {
        const key = outcomeKey(renewedApproval.body_sha256, deploymentIntentSha256(renewedIntent));
        const unchanged = [1, network.id, null, before.template_sha256] as const;
        expect(w.evidence.objects.has(key)).toBe(true);
        w.evidence.objects.set(key, outcomeBytes(renewedApproval.body_sha256, renewedIntent, ...unchanged));
        await expect(plan()).resolves.toMatchObject({ plan: { state: "archives" } });
      }
      expect(permitsDefendStackTransition(before, renewedIntent, stage)).toBe(true);
      expect(network.params).toEqual(before.parameters);
      for (const file of ["wardensec-verifier.zip", "wardensec-fence-writer.zip"])
        w.putBytes(w.release, `releases/${next.m.release}/${file}`, Buffer.from("updated" + file));
      const warrant = await checkOfflineWarrant(
        "defend.enable",
        await cli({ fresh: true }),
        w.L.t,
        w.k,
        "console.wd.example.test",
      );
      const activation = placeDraftSubmission(w.L, warrant);
      expect(activation.body.defend_deployment).toMatchObject({
        stage: "activate",
        release_sha256: next.sha,
        retained_stack_id: network.id,
        preparation_sha256: renewedApproval.body_sha256,
      });
      w.syncLedger();
      w.L.wait(3 * DAY + 10 * MINUTE);
      e.setHubReply("applied");
      for (let i = 0; i < 4; i++) await call({ op: "reconcile" });
      const active = e.sent.find(
        (i) => i.target.name === "wardensec-defend" && i.parameters.DeploymentStage === "active",
      );
      const approved = readDefendDeployment(activation.body.defend_deployment);
      if (!active || !approved) throw Error("missing activation");
      expect(permitsDefendStackTransition(before, active, approved, next.m.release)).toBe(true);
      expect(active.parameters.Release).toBe(next.m.release);
      expect(active.release_sha256).toBe(next.sha);
      expect(active.code.VerifierFunction).toBe(next.m.guards.verifier);
      expect(network.params).toMatchObject({
        DeploymentStage: "active",
        VerifierSignedKey: expect.stringMatching(/^code\/[a-f0-9]{64}$/),
        VerifierSignedVersion: "protected-version",
      });
      expect(w.live("hub").DefendEnabled).toBe("yes");
      if (hosting === "eks") expect(w.live("cluster").DefendEnabled).toBe("yes");
      await expect(plan()).resolves.toMatchObject({ plan: { state: "complete" } });
    },
  );

  const cases = (["ecs", "eks"] as const).flatMap((hosting) => [
    // CLI and Settings exercise different renewal entry points after the same activation.
    ...(["cli", "unsent", "sns"] as const).map((route) => ({
      hosting,
      route,
      phase: "activation",
    })),
    ...(["cli", "settings"] as const).map((route) => ({
      hosting,
      route,
      phase: "stand-down and renewal",
    })),
  ]);
  it.each(cases)(
    "prepares an inert signed network and binds activation to AWS on $hosting, recovering via $route ($phase)",
    async ({ hosting, route, phase }) => {
      const e = estate(hosting);
      const draft = async (archives = {}) => {
        const answer = await e.call({ op: "defend.plan", archives });
        if (!answer.ok || answer.op !== "defend.plan" || answer.plan.state !== "draft")
          throw new Error(JSON.stringify(answer));
        const fields = JSON.parse(answer.plan.fields) as Record<string, Json>;
        const review = readDeploymentReview(Buffer.from(answer.plan.review), e.w.rel.sha);
        if (!review) throw new Error("missing deployment review");
        return { fields, review };
      };
      const foundation = e.w.stacks.get("wardensec-boundaries");
      if (!foundation) throw new Error("missing administrator foundation fixture");
      e.w.stacks.delete("wardensec-boundaries");
      await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
        ok: false,
        refusals: [expect.objectContaining({ code: "GATE_PARAM_NOT_READ" })],
      });
      e.w.stacks.set("wardensec-boundaries", foundation);
      const first = await draft();
      expect(first.review.intents).toHaveLength(1);
      expect(first.review.intents[0]).toMatchObject({
        target: { name: "wardensec-defend" },
        parameters: { DeploymentStage: "prepare", ConfirmKeyArn: e.confirmationKey },
        code: {},
      });
      expect(e.w.executed).toHaveLength(0);
      const warrant = draftAuthority(
        fold(e.input(), e.w.L.now()),
        {
          kind: "defend.enable",
          cls: "defend",
          fields: JSON.stringify(first.fields),
          note: "Prepare the network and leave Defend off.",
          actor: e.w.k.keeper,
        },
        new Date(e.w.L.t),
      );
      expect(warrant.ok).toBe(true);
      const signed = e.w.L.put("defend.enable", e.w.k.keeper, first.fields, { key: e.w.k });
      e.w.syncLedger();
      await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({ plan: { state: "waiting" } });
      e.w.L.wait(3 * DAY + 10 * MINUTE);
      e.w.evidence.unread = () => true;
      await e.call({ op: "reconcile" });
      expect(e.sent).toEqual([]);
      e.w.evidence.unread = () => false;
      await e.call({ op: "reconcile" });
      expect(e.sent).toEqual([first.review.intents[0]]);
      expect(e.w.live("hub").DefendEnabled).toBe("no");
      expect(fold(e.input(), e.w.L.now()).defend?.on ?? null).toBeNull();
      expect(e.w.subscriptions).toEqual([]);
      await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({ plan: { state: "archives" } });
      const pins = {
        verifier: { digest: "b".repeat(64), version: "verifier-version" },
        writer: { digest: "c".repeat(64), version: "writer-version" },
      };
      await expect(e.call({ op: "defend.plan", archives: pins })).resolves.toMatchObject({
        plan: { state: "members" },
      });
      const member = buildDeploymentReview(
        [REGION, "us-east-1"].map(
          (instance_region, index): DeploymentIntent => ({
            v: 2,
            account: ACCOUNT,
            region: REGION,
            install_id: INSTALL,
            target: {
              kind: "member-instances",
              name: "wardensec-member-defend",
              stackset_id: MEMBER_STACKSET,
              accounts: [MEMBER],
              instance_region,
            },
            parameters: {
              DefendEnabled: "yes",
              DefendEip: e.allocated.DefendEip,
              DefendStsVpce: e.allocated.DefendStsVpce,
              DefendS3Vpce: e.allocated.DefendS3Vpce,
              ProtectedPrincipals: BREAK_GLASS,
              BlockSets: "no",
            },
            code: {},
            release_sha256: e.w.rel.sha,
            template_sha256: "1".repeat(64),
            before_sha256: memberStartingState(
              MEMBER_STACKSET,
              instance_region,
              createHash("sha256").update("{}").digest("hex"),
              {
                DefendEnabled: "yes",
                DefendEip: e.allocated.DefendEip,
                DefendStsVpce: e.allocated.DefendStsVpce,
                DefendS3Vpce: e.allocated.DefendS3Vpce,
                ProtectedPrincipals: BREAK_GLASS,
                BlockSets: "no",
              },
              [
                {
                  account: MEMBER,
                  status: "CURRENT",
                  overrides: { DefendEnabled: "no" },
                  parameters: {
                    DefendEnabled: "no",
                    DefendEip: e.allocated.DefendEip,
                    DefendStsVpce: e.allocated.DefendStsVpce,
                    DefendS3Vpce: e.allocated.DefendS3Vpce,
                    ProtectedPrincipals: BREAK_GLASS,
                    BlockSets: "no",
                  },
                },
              ],
            ),
            nonce: String(index).repeat(64),
          }),
        ),
      );
      if (!member) throw new Error("could not prepare the enrolled member test review");
      if (hosting === "eks" && route === "cli" && phase === "activation") {
        const refuse = async () => {
          await expect(
            e.call({ op: "defend.plan", archives: { ...pins, members: canon(member.intents) } }),
          ).resolves.toMatchObject({
            ok: false,
            refusals: [{ code: "GATE_PARAM_NOT_READ", detail: expect.stringContaining("private EKS control plane") }],
          });
          expect(e.sent).toHaveLength(1);
        };
        e.setPrivateEndpoint(false);
        await refuse();
        e.setPrivateEndpoint(true);
        const resident = e.w.live("cluster");
        const before = resident.ClusterSecurityGroupId;
        resident.ClusterSecurityGroupId = "sg-00000000000000003";
        await refuse();
        resident.ClusterSecurityGroupId = before ?? "";
        const table = e.w.vpc.tables[0];
        if (!table) throw new Error("missing table");
        const prior = table.id;
        table.id = "rtb-aaaaaaaa";
        await refuse();
        table.id = prior;
      }
      const second = await draft({ ...pins, members: canon(member.intents) });
      if (hosting === "eks")
        expect(second.review.intents.find((i) => i.target.name === "wardensec-cluster")?.parameters).toMatchObject({
          DefendEnabled: "yes",
          VerifierSecurityGroupId: e.allocated.VerifierSecurityGroupId,
          ClusterSecurityGroupId: "sg-00000000000000002",
        });
      const activation = draftAuthority(
        fold(e.input(), e.w.L.now()),
        {
          kind: "defend.enable",
          cls: "defend",
          fields: JSON.stringify(second.fields),
          note: "Activate Defend using the AWS-assigned values.",
          actor: e.w.k.keeper,
        },
        new Date(e.w.L.t),
      );
      if (!activation.ok) throw new Error("could not draft the activation warrant");
      const card = describeWarrant(activation.draft.text, activation.draft.facts);
      expect(JSON.stringify(card)).toContain(e.allocated.DefendEip);
      expect(JSON.stringify(card)).toContain(e.allocated.DefendStsVpce);
      expect(JSON.stringify(card)).toContain(e.allocated.DefendS3Vpce);
      expect(JSON.stringify(card)).toContain(e.allocated.VerifierSecurityGroupId);
      expect(second.fields.defend_deployment).toMatchObject({
        stage: "activate",
        preparation_sha256: signed.body_sha256,
        outputs: e.allocated,
      });
      const writer = second.review.intents.find(
        ({ target }) => target.kind === "stack" && target.name === "wardensec-member-defend",
      );
      expect(SHIPPED_MEMBER.equals(MEMBER_SOURCE)).toBe(true);
      expect(writer && validDeploymentParameters(MEMBER_DECLARATION, writer.parameters)).toBe(true);
      expect(writer).toMatchObject({
        parameters: {
          DefendEip: e.allocated.DefendEip,
          DefendStsVpce: e.allocated.DefendStsVpce,
          DefendS3Vpce: e.allocated.DefendS3Vpce,
          BlockSets: "no",
          ProtectedPrincipals: BREAK_GLASS,
          FenceWriterSignedKey: `member-code/${"c".repeat(64)}`,
          FenceWriterSignedVersion: "writer-version",
        },
      });
      expect(
        second.review.intents
          .filter(({ target }) => target.kind === "stack")
          .map(({ target }) => target.name)
          .sort(),
      ).toEqual([
        ...(hosting === "eks" ? ["wardensec-cluster"] : []),
        "wardensec-defend",
        "wardensec-hub",
        "wardensec-member-defend",
      ]);
      const heard: string[] = [];
      const cli = await activationCli(e, hosting, e.w.rel, pins.writer, heard);
      if (phase === "activation" && route === "cli") {
        const signedDraft = await checkOfflineWarrant(
          "defend.enable",
          await cli({ fresh: true }),
          e.w.L.t,
          e.w.k,
          "console.wd.example.test",
        );
        expect(signedDraft.body.defend_deployment).toMatchObject({
          stage: "activate",
          preparation_sha256: signed.body_sha256,
        });
      }
      const enabled = e.w.L.put("defend.enable", e.w.k.keeper, second.fields, { key: e.w.k });
      e.w.syncLedger();
      e.w.L.wait(3 * DAY + 10 * MINUTE);
      async function finishRenewal(initial: Record<string, Json>) {
        const published = await installedRelease();
        const held = e.w.stacks.get("wardensec-defend")?.id;
        const posted = async () => {
          const state = fold(e.input(), e.w.L.now());
          const anchor = retainedPlanAnchor(state);
          if (!anchor) throw new Error("missing retained lifecycle");
          const at = e.w.L.t;
          const key = retainedPlanKey(anchor, e.w.rel.sha, at);
          const fields = e.w.release.latest(key)?.body.toString();
          if (!fields) throw new Error("no published retained review");
          const h = await consoleHarness(undefined, { hosts: { console: "console.wd.example.test", signer: RP_ID } });
          h.clock.now = new Date(at);
          h.deps.config.installedScanner = true;
          h.deps.authority = {
            fold: async () => state,
            body: async (sha) =>
              e.w.L.hub
                .map((row) => row.bytes && JSON.parse(Buffer.from(row.bytes).toString()))
                .find((row) => row && createHash("sha256").update(row.body_c14n).digest("hex") === sha)?.body_c14n ??
              null,
            invoke: () => Promise.reject(Error("unexpected notary submission")),
            keeperOf: () => e.w.k.keeper,
            outcomes: new SignOutcomes(),
            retainedDefendDraft: async () => fields,
            reviewMemberDeployment: (state, change) =>
              prepareMemberScopeReview(
                memberStackSet(e.w.rel, { ...e.allocated, ProtectedPrincipals: BREAK_GLASS }),
                { account: ACCOUNT, region: REGION, installId: INSTALL },
                published,
                state,
                change,
                (review) => {
                  e.w.putBytes(
                    e.w.authority,
                    memberReviewKey(INSTALL, review.commitment),
                    Buffer.from(canon(review.intents)),
                  );
                  return Promise.resolve();
                },
              ),
          };
          const page = await h.get(ALICE, "/settings?tab=defend");
          expect(page.body).toContain(escHtml(LEFT_OUT));
          const values = fillDraftForm(page.body, "defend.enable", {
            defend_class: "identity",
            note: "Restore Defend.",
          });
          const res = await h.post(ALICE, "/authority/defend.enable/draft", values);
          expect(res.body).toContain(escHtml(LEFT_OUT));
          const signed = await checkWarrant("defend.enable", res, at, e.w.k, "console.wd.example.test");
          const placed = placeDraftSubmission(e.w.L, signed);
          e.w.syncLedger();
          registerDraftWalk(signed, values, fold(e.input(), e.w.L.now()));
          return placed;
        };
        const signedCliDraft = async (expired = false) => {
          const signed = await checkOfflineWarrant(
            "defend.enable",
            await cli({ expired }),
            e.w.L.t,
            e.w.k,
            "console.wd.example.test",
          );
          const placed = placeDraftSubmission(e.w.L, signed);
          e.w.syncLedger();
          registerOfflineDraftWalk(signed, fold(e.input(), e.w.L.now()));
          return placed;
        };
        const signedPrep = route === "settings" ? await posted() : await signedCliDraft(route === "unsent");
        expect(signedPrep.body.defend_deployment).toMatchObject({
          stage: (initial.defend_deployment as { stage: string }).stage,
        });
        e.w.syncLedger();
        e.w.L.wait(3 * DAY + 10 * MINUTE);
        await e.call({ op: "reconcile" });
        if (hosting === "eks" && route === "cli") {
          await expect(cli({ missingVerifierRule: true })).rejects.toThrow(
            "TCP 443 from security group " + e.allocated.VerifierSecurityGroupId,
          );
          expect(fold(e.input(), e.w.L.now()).defend.on).toBeNull();
        }
        const signedActivation = route === "settings" ? await posted() : await signedCliDraft();
        expect(signedActivation.body.defend_deployment).toMatchObject({
          stage: "activate",
          preparation_sha256: signedPrep.body_sha256,
          retained_stack_id: held,
        });
        e.w.syncLedger();
        e.w.L.wait(3 * DAY + 10 * MINUTE);
        e.setHubReply("applied");
        for (let i = 0; i < 4; i++) await e.call({ op: "reconcile" });
        expect(fold(e.input(), e.w.L.now()).defend.on?.by).toBe(signedActivation.body_sha256);
        if (phase !== "activation") {
          expect(fold(e.input(), e.w.L.now()).defend.on?.protected).toEqual([KEPT_SAFE_ID, ELSEWHERE_ID]);
          if (route !== "settings") expect(heard.filter((text) => text.includes(LEFT_OUT))).toHaveLength(2);
          const members = e.sent.filter(
            ({ target, release_sha256 }) => target.kind === "member-instances" && release_sha256 === e.w.rel.sha,
          );
          // The member accounts spare the same identities the carried list does.
          expect(members.slice(-2).map(({ parameters }) => parameters.ProtectedPrincipals)).toEqual(
            Array(2).fill(`${BREAK_GLASS},arn:aws:iam::${ACCOUNT}:role/KeptSafe`),
          );
        }
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "complete" },
        });
        expect(e.w.stacks.get("wardensec-defend")?.id).toBe(held);
        expect(e.w.deletedStacks).toEqual([]);
      }
      async function installedRelease() {
        const read = await verifyStocked(
          { get: (key) => Promise.resolve(e.w.release.latest(key)?.body ?? null) },
          e.w.rel.sha,
          FIXTURE_ROOT_1,
          true,
        );
        if (!read.ok) throw Error("unread installed release");
        return read.release;
      }
      async function standDownAndRenew(presses: number) {
        const local = await reviewDefendStandDown(
          cloudFormationClient({
            region: REGION,
            credentials: () => ({ accessKeyId: ENV.AWS_ACCESS_KEY_ID, secretAccessKey: ENV.AWS_SECRET_ACCESS_KEY }),
            transport: e.w.transport,
          }),
          { account: ACCOUNT, region: REGION, installId: INSTALL },
          await installedRelease(),
          e.w.rel.contents,
        );
        if (!local?.length) throw Error("missing signed stand-down tuples");
        // Signed after the first signature, then Defend is turned off: turning it on again keeps it protected.
        e.w.roles.push({ name: "KeptSafe", id: KEPT_SAFE_ID });
        e.w.L.put("defend.settings", e.w.k.keeper, { protected_add: [KEPT_SAFE_ID, ELSEWHERE_ID] }, { key: e.w.k });
        e.w.syncLedger();
        e.w.L.wait(4 * DAY);
        const writer = { ...e.w.live("memberDefend") };
        const told = e.w.release.objects.length;
        const saidSince = (from: number) =>
          e.w.release.objects.slice(from).map((o) => Buffer.from(o.body ?? []).toString());
        const members = e.sent.filter(({ target }) => target.kind === "member-instances").at(-1)?.parameters;
        e.memberHolds(members ?? {});
        await e.call({ op: "reconcile" });
        // The member account took the values it was activated with, and nothing signed since.
        if (members !== undefined && route !== "sns")
          expect(saidSince(told)).toContainEqual(
            expect.stringContaining(`are not confirmed in member account ${MEMBER}, so`),
          );
        if (members !== undefined && route !== "sns") {
          // One Region that took the signed values does not answer for the Region that was not there to read.
          const spared = `${BREAK_GLASS},arn:aws:iam::${ACCOUNT}:role/KeptSafe`;
          for (const regions of [["us-east-1"], [REGION], [REGION, "us-east-1"]]) {
            e.memberHolds({ ...members, ProtectedPrincipals: spared }, regions);
            const from = e.w.release.objects.length;
            await e.call({ op: "reconcile" });
            const said = saidSince(from).filter((text) => text.includes(`not confirmed in member account ${MEMBER}`));
            expect(said.length > 0, regions.join()).toBe(regions.length === 1);
          }
        }
        e.memberHolds({});
        // The gate holds no write to CloudFormation: the stack keeps its values and the run says so. An activation AWS
        // declined stays refused, and nothing is driven under it.
        expect(e.w.live("memberDefend")).toEqual(writer);
        expect(saidSince(told)).toContainEqual(
          expect.stringMatching(
            route === "sns"
              ? /GATE_SNS_SUBSCRIPTION_DECLINED/
              : /block sets are not on the wardensec-member-defend stack yet \(GATE_[A-Z_]+\)/,
          ),
        );
        expect(fold(e.input(), e.w.L.now()).defend.on?.protected).toEqual([KEPT_SAFE_ID, ELSEWHERE_ID]);
        if (route !== "sns")
          await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
            plan: { state: "complete" },
          });
        const disabled = e.w.L.put(
          "defend.disable",
          e.w.k.keeper,
          { local_deployment: local as unknown as Json },
          { key: e.w.k },
        );
        e.w.syncLedger();
        e.w.L.wait(4 * DAY);
        expect(fold(e.input(), e.w.L.now()).defend.off_by).toBe(disabled.body_sha256);
        e.failIdentityRead(true);
        const before = e.w.release.objects.length;
        await e.call({ op: "reconcile" });
        expect(saidSince(before)).toContainEqual(expect.stringContaining("no new review for turning Defend on"));
        expect(e.w.release.objects.slice(before).map((o) => o.key)).not.toContainEqual(
          expect.stringMatching(/^gate\/derived\/defend-review\//),
        );
        e.failIdentityRead(false);
        await e.call({ op: "reconcile" });
        expect(e.w.live("memberDefend").DefendEnabled).toBe("no");
        if (hosting === "eks") expect(e.w.live("cluster").DefendEnabled).toBe("no");
        const kept = e.w.stacks.get("wardensec-defend")?.id;
        const next = await draft();
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "draft", omitted_protections: [ELSEWHERE_ID] },
        });
        expect(next.fields.defend_deployment).toMatchObject({ stage: "prepare", retained_stack_id: kept });
        expect(next.fields.settings).toEqual({
          breakglass: [{ arn: BREAK_GLASS, unique_id: BREAK_GLASS_ID }],
          protected_add: [KEPT_SAFE_ID, ELSEWHERE_ID],
        });
        expect(next.review.intents[0]?.parameters.DeploymentStage).toBe("active");
        expect(e.sent).toHaveLength(presses);
        await finishRenewal(next.fields);
      }
      async function probeDelayedActivation() {
        const hubIntent = second.review.intents.find(({ target }) => target.name === "wardensec-hub");
        if (!hubIntent) throw new Error("missing signed hub target");
        e.w.L.wait(30 * DAY);
        const presses = e.sent.length;
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "complete" },
        });
        expect(
          e.sent.flatMap(({ target }) => (target.kind === "member-instances" ? [target.instance_region] : [])),
        ).toEqual(["us-east-1", REGION]);
        e.failMemberRead(true);
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "inconclusive" },
        });
        e.failMemberRead(false);
        e.w.evidence.remove(enabled.body_sha256, hubIntent);
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "inconclusive" },
        });
        e.w.recordDeployment(enabled.body_sha256, canon(hubIntent));
        expect(e.sent).toHaveLength(presses);
        return presses;
      }
      if (phase === "stand-down and renewal") {
        e.setHubReply("applied");
        for (let i = 0; i < 4; i++) await e.call({ op: "reconcile" });
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "complete" },
        });
        await standDownAndRenew(await probeDelayedActivation());
        return;
      }
      if (route === "sns") {
        e.w.subscribeFails = true;
        e.setHubReply("applied");
        for (let i = 0; i < 4; i++) await e.call({ op: "reconcile" });
        const key = `gate/refusals/${enabled.body_sha256}.json`;
        expect(JSON.parse(String(e.w.release.latest(key)?.body))).toMatchObject({
          record_sha256: enabled.body_sha256,
          outcome: "refused",
          refusal: "GATE_SNS_SUBSCRIPTION_DECLINED",
          authority: "gate",
        });
        const calls = () => [...e.invoked, ...e.w.evidence.invoked].filter((sha) => sha === enabled.body_sha256).length;
        const before = calls(),
          subs = e.w.operations().filter((op) => op === "Subscribe").length;
        e.w.subscribeFails = false;
        e.w.evidence.unread = () => true;
        await e.call({ op: "reconcile" });
        const published = await readJournalEntries({
          get: (key) => Promise.resolve(e.w.release.latest(key)?.body ?? null),
          list: (prefix, max) =>
            Promise.resolve(
              [...new Set(e.w.release.objects.map((o) => o.key))]
                .filter((k) => k.startsWith(prefix))
                .sort()
                .slice(0, max),
            ),
        });
        expect(published).toContainEqual(
          expect.objectContaining({ record_sha256: enabled.body_sha256, refusal: "GATE_SNS_SUBSCRIPTION_DECLINED" }),
        );
        e.w.evidence.unread = () => false;
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          ok: false,
          refusals: [{ code: "GATE_SNS_SUBSCRIPTION_DECLINED" }],
        });
        const tuple = second.review.intents[0];
        if (!tuple) throw Error("missing signed activation intent");
        await expect(
          e.call({
            op: "deploy",
            request: {
              op: "apply",
              intent: canon(tuple),
              approval_sha256: enabled.body_sha256,
              intent_hashes: second.review.intents.map(deploymentIntentSha256),
            },
          }),
        ).resolves.toMatchObject({ ok: false, refusals: [{ code: "GATE_SNS_SUBSCRIPTION_DECLINED" }] });
        expect(calls()).toBe(before);
        expect(e.w.operations().filter((op) => op === "Subscribe")).toHaveLength(subs);
        await standDownAndRenew(e.sent.length);
        expect(calls()).toBe(before);
        expect(e.w.subscriptions.some((row) => row.endpoint === CONFIRM_ADDRESS)).toBe(true);
        return;
      }
      if (route === "unsent") {
        e.w.L.wait(30 * DAY);
        await e.call({ op: "reconcile" });
        const renewed = await e.call({ op: "defend.plan", archives: {} });
        if (!renewed.ok || renewed.op !== "defend.plan" || renewed.plan.state !== "draft")
          throw Error(JSON.stringify(renewed));
        expect(renewed.plan.unsent_expiry).toBe(true);
        expect(e.sent).toHaveLength(1);
        await finishRenewal(JSON.parse(renewed.plan.fields));
        return;
      }

      await e.call({ op: "reconcile" });
      expect(e.sent.slice(1).map(({ target }) => target.name)).toEqual(["wardensec-defend"]);
      expect(e.w.live("hub").DefendEnabled).toBe("no");
      const active = e.sent[1];
      if (!active) throw new Error("missing first activation operation");
      const time = e.w.L.t;
      e.w.recordDeployment(enabled.body_sha256, canon(active));
      e.w.L.wait(30 * DAY);
      await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({ plan: { state: "expired" } });
      // The expired rollback and the uninterrupted activation below branch from this same point in time.
      const journalBeforeRollback = new Map(e.w.evidence.objects);
      e.w.evidence.terminal.set(enabled.body_sha256, "UPDATE_ROLLBACK_COMPLETE");
      await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({ plan: { state: "expired" } });
      expect(e.sent).toHaveLength(2);
      e.w.evidence.objects.clear();
      for (const [key, bytes] of journalBeforeRollback) e.w.evidence.objects.set(key, bytes);
      e.w.L.t = time;
      e.w.evidence.remove(enabled.body_sha256, active);
      e.w.evidence.terminal.delete(enabled.body_sha256);
      const hub = e.w.stacks.get("wardensec-hub");
      if (!hub) throw new Error("missing hub fixture");
      hub.status = "UPDATE_IN_PROGRESS";
      const waitForHub = (reason: "receipt" | "in-progress") =>
        expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "waiting", stage: "activate", target: "wardensec-hub", reason },
        });
      await expect(e.call({ op: "reconcile" })).resolves.toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_EXECUTE_PENDING", detail: "The deployment applier is busy." }],
      });
      expect(e.w.live("hub").DefendEnabled).toBe("yes");
      await waitForHub("in-progress");
      e.setHubReply("throttle");
      await expect(e.call({ op: "reconcile" })).resolves.toMatchObject({
        ok: false,
        refusals: [
          expect.objectContaining({ code: "GATE_EXECUTE_PENDING", detail: expect.stringContaining("throttled") }),
        ],
      });
      await waitForHub("in-progress");
      hub.status = "UPDATE_COMPLETE";
      e.setHubReply("lost");
      // Live: this answered ok, so a pass that rolled nothing out read as done.
      await expect(e.call({ op: "reconcile" })).resolves.toMatchObject({
        ok: false,
        refusals: [
          {
            code: "GATE_EXECUTE_PENDING",
            detail:
              "The signed Defend change is not in place yet. The next scheduled check continues it under the same approval.",
          },
        ],
      });
      await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
        plan: { state: "inconclusive" },
      });
      e.setHubReply("applied");
      hub.status = "UPDATE_IN_PROGRESS";
      await e.call({ op: "reconcile" });
      await waitForHub("in-progress");
      expect(e.w.subscriptions).toEqual([]);
      hub.status = "UPDATE_COMPLETE";
      await e.call({ op: "reconcile" });
      expect(
        e.sent
          .slice(1)
          .filter(({ target }) => target.kind === "stack")
          .map(({ target }) => target.name),
      ).toEqual([
        "wardensec-defend",
        "wardensec-member-defend",
        ...(hosting === "eks" ? ["wardensec-cluster"] : []),
        "wardensec-hub",
      ]);
      expect(e.w.live("hub").DefendEnabled).toBe("yes");
      expect(e.w.subscriptions).toContainEqual({
        protocol: "email",
        endpoint: CONFIRM_ADDRESS,
        agent: `wardensec-gate/defend-apply/${enabled.body_sha256}`,
      });
      await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({ plan: { state: "complete" } });
      if (hosting === "eks") {
        const installed = e.w.live("cluster");
        installed.VerifierSecurityGroupId = "sg-ffffffff";
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "inconclusive" },
        });
        installed.VerifierSecurityGroupId = e.allocated.VerifierSecurityGroupId;
      }
      await probeDelayedActivation();
    },
    // Under load this took 36.1 s. Preparation, activation and recovery are one signed deployment sequence.
    110_000,
  );
});
