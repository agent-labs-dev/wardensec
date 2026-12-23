import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { pinMemberDefendTemplate } from "../../tools/release/tree.js";
import { deploymentApproval } from "../applier/approval.js";
import { permitsDefendStackTransition, predictedDefendArns } from "../applier/defend-stage.js";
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
import { retainedPlanAnchor, retainedPlanKey } from "../install/defend-plan-request.js";
import { type DeploymentIntent, deploymentIntentSha256, readDeploymentIntent } from "../install/deployment-intent.js";
import { buildDeploymentReview, memberReviewKey, readDeploymentReview } from "../install/deployment-review.js";
import { memberStartingState } from "../install/member-deployment-state.js";
import { validDeploymentParameters } from "../install/template-parameters.js";
import { doorKey } from "../notary/door-address.js";
import { openingBytes } from "../notary/opening.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { parseTemplateStrict } from "../release/canon.js";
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

const MINUTE = 60_000;
const BREAK_GLASS = `arn:aws:iam::${ACCOUNT}:role/BreakGlass`;
const BREAK_GLASS_ID = "AROAEXAMPLEEXAMPLE01";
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

function estate(hosting: "ecs" | "eks") {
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
        settings: { breakglass: [{ arn: BREAK_GLASS, unique_id: BREAK_GLASS_ID }] },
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
  let privateEndpoint = true;
  let hubReply: "busy" | "throttle" | "lost" | "applied" = "busy";
  const setHubReply = (mode: typeof hubReply) => {
    hubReply = mode;
  };
  const call = (event: unknown) =>
    invokeGate(
      event,
      CONTEXT,
      { ...ENV, HOSTING: hosting, ...(hosting === "ecs" ? { CLUSTER_ARN: "" } : {}) },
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
          if (form.get("Action") === "DescribeStackInstance") {
            if (memberReadFails)
              return {
                status: 503,
                headers: {},
                body: Buffer.from("<ErrorResponse><Error><Code>ServiceUnavailable</Code></Error></ErrorResponse>"),
              };
            const instance = form.get("StackInstanceRegion");
            return {
              status: 200,
              headers: {},
              body: Buffer.from(`<DescribeStackInstanceResponse><DescribeStackInstanceResult><StackInstance>
                <Account>${MEMBER}</Account><Region>${instance}</Region><Status>CURRENT</Status>
                </StackInstance></DescribeStackInstanceResult></DescribeStackInstanceResponse>`),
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
              if (allowed.defendDeployment.stage === "activate") return encode({ ok: false, code: "APPLIER_BUSY" });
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
        sleep: () => Promise.resolve(),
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
    failMemberRead: (fails: boolean) => {
      memberReadFails = fails;
    },
  };
}

async function activationCli(
  e: ReturnType<typeof estate>,
  hosting: "ecs" | "eks",
  release: HeadWorld["rel"],
  writer = { digest: "c".repeat(64), version: "writer-version" },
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

describe("first-time Defend on the deployed planning route", () => {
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

  it.each(["ecs", "eks"] as const)(
    "requires a fresh, release-bound preparation after upgrading a prepared %s installation",
    async (hosting) => {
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
      expect(permitsDefendStackTransition(before, active, approved)).toBe(true);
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
      const membership = member;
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
      const cli = await activationCli(e, hosting, e.w.rel, pins.writer);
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
            reviewMemberDeployment: () => {
              e.w.putBytes(
                e.w.authority,
                memberReviewKey(INSTALL, membership.commitment),
                Buffer.from(canon(membership.intents)),
              );
              return Promise.resolve({ release_sha256: e.w.rel.sha, apply: membership.commitment, expiry: null });
            },
          };
          const page = await h.get(ALICE, "/settings");
          const values = fillDraftForm(page.body, "defend.enable", {
            defend_class: "identity",
            note: "Restore Defend.",
          });
          const res = await h.post(ALICE, "/authority/defend.enable/draft", values);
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
        await expect(e.call({ op: "defend.plan", archives: {} })).resolves.toMatchObject({
          plan: { state: "complete" },
        });
        expect(e.w.stacks.get("wardensec-defend")?.id).toBe(held);
        expect(e.w.deletedStacks).toEqual([]);
      }
      async function standDownAndRenew(presses: number) {
        const installedRelease = await verifyStocked(
          { get: (key) => Promise.resolve(e.w.release.latest(key)?.body ?? null) },
          e.w.rel.sha,
          FIXTURE_ROOT_1,
          true,
        );
        if (!installedRelease.ok) throw Error("unread installed release");
        const local = await reviewDefendStandDown(
          cloudFormationClient({
            region: REGION,
            credentials: () => ({ accessKeyId: ENV.AWS_ACCESS_KEY_ID, secretAccessKey: ENV.AWS_SECRET_ACCESS_KEY }),
            transport: e.w.transport,
          }),
          { account: ACCOUNT, region: REGION, installId: INSTALL },
          installedRelease.release,
          e.w.rel.contents,
        );
        if (!local?.length) throw Error("missing signed stand-down tuples");
        const disabled = e.w.L.put(
          "defend.disable",
          e.w.k.keeper,
          { local_deployment: local as unknown as Json },
          { key: e.w.k },
        );
        e.w.syncLedger();
        e.w.L.wait(4 * DAY);
        expect(fold(e.input(), e.w.L.now()).defend.off_by).toBe(disabled.body_sha256);
        await e.call({ op: "reconcile" });
        expect(e.w.live("memberDefend").DefendEnabled).toBe("no");
        if (hosting === "eks") expect(e.w.live("cluster").DefendEnabled).toBe("no");
        const kept = e.w.stacks.get("wardensec-defend")?.id;
        const next = await draft();
        expect(next.fields.defend_deployment).toMatchObject({ stage: "prepare", retained_stack_id: kept });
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
      await e.call({ op: "reconcile" });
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
