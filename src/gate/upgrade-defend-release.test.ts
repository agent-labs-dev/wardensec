// Defend prepared on one release and turned on after an upgrade.
//
// Defend takes two approvals. The first one creates its network. The second one adds its functions. Each function gets
// the name of its release from the stack parameter Release. Defend acts only while that name is the adopted release.
// This test signs both approvals through the real install service on ECS. Then it asks Defend's own code whether it may
// act. The ledger, the plans and Defend's check are the real code. AWS and the applier's writes are replaced.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { deploymentApproval } from "../applier/approval.js";
import { permitsDefendStackTransition, predictedDefendArns } from "../applier/defend-stage.js";
import { outcomeKey } from "../applier/outcome.js";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { channelFingerprint } from "../authority/kernel/genesis.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { deploymentIntentSha256, readDeploymentIntent } from "../install/deployment-intent.js";
import { readDeploymentReview } from "../install/deployment-review.js";
import { type StartingState, startingStateSha256 } from "../install/deployment-state.js";
import { doorKey } from "../notary/door-address.js";
import { openingBytes } from "../notary/opening.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { DAY } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { defendAuthority } from "../verifier/authority.js";
import { runningKernel } from "../verifier/steps.js";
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
import { readJournal } from "./journal.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return { ...real, ownTrust: () => ({ ...real.ownTrust(), license_keys: TEST_LICENSE_KEY_FILE }) };
});

vi.setConfig({ testTimeout: 240_000 });
beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

const DEFEND = "wardensec-defend";
const DEPLOY_ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const MIN = 60_000;
const LOCK = 3 * DAY + 10 * MIN;
const CHANNEL = "C-0000000c";
const NONCE = "cd".repeat(16);
const ADDRESS = "keeper@example.com";
const RECOVERY = { arn: `arn:aws:iam::${ACCOUNT}:role/BreakGlass`, unique_id: "AROAEXAMPLEEXAMPLE01" };
const encode = (value: unknown) => ({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(value)) });
const NETWORK = {
  DefendVpcId: "vpc-00000000000000001",
  DefendEip: "203.0.113.1",
  DefendStsVpce: "vpce-00000000000000001",
  DefendS3Vpce: "vpce-00000000000000003",
  DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
  VerifierSecurityGroupId: "sg-00000000000000001",
};
const ARCHIVES = {
  verifier: { digest: "b".repeat(64), version: "verifier-version" },
  writer: { digest: "c".repeat(64), version: "writer-version" },
};

/** What the Defend stacks hold once both approvals are carried out. */
const INSTALLED: Readonly<Record<string, string>> = {
  VerifierRole: "Wardensec-Defend-Verifier",
  VerifierFunction: "wardensec-defend",
  IntakeFunction: "wardensec-defend-intake",
  PlanFunction: "wardensec-defend-plan",
  OrdersFunction: "wardensec-defend-orders",
  FenceWriterFunction: "wardensec-fence-writer",
  ActRole: "Wardensec-Defend-Act",
  FenceWriterRole: "Wardensec-Defend-FenceWriter",
};

/** An ECS install of one account that watches only. Its first signature allows Defend. */
function install() {
  const w = new HeadWorld(headRelease());
  let release = w.rel;
  w.roles.push({ name: "BreakGlass", id: RECOVERY.unique_id });
  w.stageDefendFoundation();
  w.stack("hub", startingValues("hub", { Hosting: "ecs", DefendEnabled: "no", ConsoleEnabled: "true" }), {
    AuthorityBucketName: ENV.AUTHORITY_BUCKET,
    StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
    SignedCodeBucketName: `wardensec-signed-${ACCOUNT}-${INSTALL}`,
    CodeSigningProfileName: "WardenProfile",
    CodeSigningProfileVersionArn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/WardenProfile/abcdefghij`,
    CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-00000000000000001`,
  });
  w.stack("gate", startingValues("gate", { Hosting: "ecs", GateBootstrap: "no" }));
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL });
  w.stack("runtime", startingValues("runtime"), { NatEgressCidrs: "203.0.113.11/32" });
  const settle = (name: string) => {
    const stack = w.stacks.get(name);
    if (!stack) throw new Error(`no stack ${name}`);
    stack.role = DEPLOY_ROLE;
    stack.template = Buffer.from(release.contents.get(`${name}.yaml`) ?? []).toString();
  };
  for (const name of w.stacks.keys()) if (name !== "wardensec-boundaries") settle(name);
  const channels: Json = [
    { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
    {
      channel_id: CHANNEL,
      role: "notice",
      kind: "email",
      fp: channelFingerprint(CHANNEL, NONCE, ADDRESS),
      keeper_id: w.k.keeper,
    },
  ];
  w.genesis({
    defend: true,
    over: {
      channels,
      defend: {
        classes: ["identity"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "b".repeat(64),
        settings: { breakglass: [RECOVERY] },
      },
    },
  });
  const sealed = w.L.put("witness.channels", w.k.keeper, { channels }, { key: w.k });
  w.putBytes(
    w.release,
    doorKey(sealed.body_sha256),
    Buffer.from(openingBytes({ v: 1, openings: [{ channel_id: CHANNEL, nonce: NONCE, address: ADDRESS }] })),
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

  /** The approvals the install service sent to the applier. */
  const sent: string[] = [];
  /** Runs when the install service reads the live verifier, after its first reading of the approvals. */
  let onVerifierRead: () => void = () => undefined;
  const verifier = () => ({
    FunctionName: "wardensec-defend",
    FunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-defend`,
    Role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Verifier`,
    CodeSize: 1,
    CodeSha256: Buffer.alloc(32, 1).toString("base64"),
    Version: "$LATEST",
    LastModified: "2026-10-03T10:00:00Z",
    State: "Active",
    LastUpdateStatus: "Successful",
    Environment: {
      Variables: {
        WD_INSTALL_ID: INSTALL,
        WD_GENESIS_SHA256: w.L.genesisHash,
        WD_STATE_BUCKET: `wardensec-state-${ACCOUNT}-${INSTALL}`,
        WD_AUTHORITY_BUCKET: ENV.AUTHORITY_BUCKET,
        WD_RELEASE: w.live("defend").Release,
        WD_HOSTING: "ecs",
      },
    },
  });
  /** The checks of the real applier that concern the Defend stack, then the write itself. */
  function applier(body: Buffer) {
    const request = JSON.parse(body.toString()) as {
      intent: string;
      approval_sha256: string;
      intent_hashes: string[];
      scope_openings?: string[][];
    };
    sent.push(request.approval_sha256);
    const intent = readDeploymentIntent(request.intent);
    const allowed =
      intent && deploymentApproval(input(), w.L.now(), request.approval_sha256, request.intent_hashes, intent);
    if (!intent || !allowed) return { ok: false, code: "APPLIER_APPROVAL_MISSING" };
    w.evidence.index(request.approval_sha256, request.intent_hashes, request.scope_openings);
    const name = intent.target.name;
    const held = w.stacks.get(name);
    if (name === DEFEND) {
      const before: StartingState = held
        ? { stack_id: held.id, template_sha256: "0".repeat(64), parameters: { ...held.params } }
        : { stack_id: null, name, account: ACCOUNT, region: REGION };
      if (!held) expect(startingStateSha256(before)).toBe(intent.before_sha256);
      // The applier passes the name of the verified release.
      const version = [release.m.release] as unknown as [];
      if (!permitsDefendStackTransition(before, intent, allowed.defendDeployment, ...version))
        return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
    }
    const active = intent.parameters.DeploymentStage === "active";
    const outputs = name === DEFEND ? { ...NETWORK, ...(active ? predictedDefendArns(intent) : {}) } : {};
    if (held) {
      Object.assign(held.params, intent.parameters);
      Object.assign(held.outputs, outputs);
    } else if (name === DEFEND) w.stack("defend", { ...intent.parameters }, outputs);
    else w.stack("memberDefend", { ...intent.parameters });
    settle(name);
    w.recordDeployment(request.approval_sha256, request.intent);
    return { ok: true };
  }

  const call = (event: unknown) =>
    invokeGate(
      event,
      CONTEXT,
      { ...ENV, HOSTING: "ecs", CLUSTER_ARN: "" },
      {
        async transport(request) {
          if (request.host.startsWith("lambda.") && request.path.endsWith("/wardensec-applier/invocations"))
            return encode(applier(request.body));
          if (request.host.startsWith("lambda.") && request.path.endsWith("/wardensec-defend/configuration")) {
            onVerifierRead();
            return encode(verifier());
          }
          const form = request.host.startsWith("cloudformation.") ? new URLSearchParams(request.body.toString()) : null;
          const logical = form?.get("LogicalResourceId") ?? "";
          if (form?.get("Action") === "DescribeStackResources" && INSTALLED[logical] !== undefined) {
            const type = logical.endsWith("Role") ? "AWS::IAM::Role" : "AWS::Lambda::Function";
            const row = `<StackName>x</StackName><StackId>${form.get("StackName")}</StackId><LogicalResourceId>${logical}</LogicalResourceId><PhysicalResourceId>${INSTALLED[logical]}</PhysicalResourceId><ResourceType>${type}</ResourceType><Timestamp>2026-09-01T10:00:00Z</Timestamp><ResourceStatus>CREATE_COMPLETE</ResourceStatus>`;
            return {
              status: 200,
              headers: {},
              body: Buffer.from(
                `<DescribeStackResourcesResponse><DescribeStackResourcesResult><StackResources><member>${row}</member></StackResources></DescribeStackResourcesResult></DescribeStackResourcesResponse>`,
              ),
            };
          }
          if (request.host.startsWith("lambda.") && request.path.endsWith("/configuration"))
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
          return await w.transport(request);
        },
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
        now: () => w.L.t,
        sleep: () => Promise.resolve(),
      },
    ) as Promise<GateResponse>;

  const plan = async (archives = {}) => {
    const answer = await call({ op: "defend.plan", archives });
    if (!answer.ok || answer.op !== "defend.plan") throw new Error(JSON.stringify(answer));
    return answer.plan;
  };
  /** What `warden defend on` does: take the plan of the install service, sign it, wait, and let the service work. */
  const approve = async (stage: "prepare" | "activate", lastDay: () => void = () => undefined) => {
    const drafted = await plan(stage === "activate" ? ARCHIVES : {});
    if (drafted.state !== "draft") throw new Error(`no ${stage} plan: ${drafted.state}`);
    const fields = JSON.parse(drafted.fields) as Record<string, Json>;
    expect(fields.defend_deployment).toMatchObject({ stage, release_sha256: release.sha });
    const review = readDeploymentReview(Buffer.from(drafted.review), release.sha);
    w.L.put("defend.enable", w.k.keeper, fields, { key: w.k });
    w.syncLedger();
    const end = w.L.t + LOCK;
    w.L.wait(LOCK - DAY + MIN);
    lastDay();
    w.L.wait(end - w.L.t);
    for (let ring = 0; ring < 4; ring++) await call({ op: "reconcile" });
    return review;
  };
  const moveTo = (next: typeof release) => {
    release = next;
    for (const name of w.stacks.keys()) if (name !== "wardensec-boundaries" && name !== DEFEND) settle(name);
  };
  /** An adopted release whose stacks have all moved. Such a plan leaves the prepared Defend network out. */
  const upgrade = () => {
    const next = w.addRelease({ seq: 16, release: "v1.4.3", salt: "updated" });
    signAdoption(w, next);
    moveTo(next);
  };
  /** The console's own adoption form. It waits one day. */
  const signRelease = (next: typeof release) => {
    w.L.put(
      "release.adopt",
      w.k.keeper,
      {
        version: next.m.release.slice(1),
        release_sha256: next.sha,
        kernel_sha256: next.m.files["authority-kernel.js"]?.sha256 as string,
        guards: next.m.guards as Json,
        trust: trustHashes(ownTrust()) as Json,
      },
      { key: w.k },
    );
    w.syncLedger();
  };
  const adopted = () => fold(input(), w.L.now()).trust.adopted?.release_sha256;
  /** Defend's own check of the ledger, with the release name that its functions got from the stack. */
  const defend = () => {
    const state = fold(input(), w.L.now());
    return defendAuthority({
      fold: state,
      lkg: null,
      anchor: null,
      kernel_sha256: runningKernel(state, w.live("defend").Release ?? ""),
      defend_marks: new Map(),
      now: w.L.now(),
    });
  };
  /** One run of the install service, and what it reports about Defend. */
  const reconciled = async () => {
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    const keys = w.release.objects.filter((o) => o.key.startsWith("gate/reconcile/")).map((o) => o.key);
    const bytes = w.release.latest(keys.sort()[0] ?? "")?.body;
    return readJournal(bytes === undefined ? null : new Uint8Array(bytes))?.defend_deployment;
  };
  return {
    w,
    plan,
    approve,
    upgrade,
    signRelease,
    moveTo,
    adopted,
    defend,
    sent,
    reconciled,
    onVerifierRead: (run: () => void) => {
      onVerifierRead = run;
    },
    version: () => release.m.release,
  };
}

it.each([
  { between: "control: nothing", upgraded: false },
  { between: "an upgrade", upgraded: true },
])("lets Defend act after both approvals ($between between them)", async ({ upgraded }) => {
  const f = install();
  await f.approve("prepare");
  if (upgraded) {
    f.upgrade();
    await f.approve("prepare");
  }
  await f.approve("activate");
  // The install service, the hub and the ledger all say that Defend is on.
  expect(await f.plan()).toEqual({ state: "complete" });
  expect(f.w.live("hub").DefendEnabled).toBe("yes");
  const view = f.defend();
  expect(view.enablement).toMatchObject({ state: "enabled", paused: false });
  // Defend starts no act while this check has a fault.
  expect({ release: f.w.live("defend").Release, health: view.health, fault: view.fault }).toEqual({
    release: f.version(),
    health: "healthy",
    fault: null,
  });
});

it("control: Defend starts no act in any upgrade until its own stack has moved", async () => {
  const f = install();
  await f.approve("prepare");
  await f.approve("activate");
  expect(f.defend()).toMatchObject({ health: "healthy", fault: null });
  // The adoption is in effect, and every stack except Defend's has moved.
  f.upgrade();
  expect(f.defend()).toMatchObject({ health: "ledger_broken", fault: "kernel_not_adopted" });
  // The plan of a release upgrade gives an active Defend stack the new release name.
  f.w.live("defend").Release = f.version();
  expect(f.defend()).toMatchObject({ health: "healthy", fault: null });
});

it("control: names the plan entry that carries the release name", async () => {
  const f = install();
  const review = await f.approve("prepare");
  expect(review?.intents.map((i) => canon(i.target as unknown as Json))).toEqual([
    canon({ kind: "stack", name: DEFEND }),
  ]);
  expect(review?.intents[0]?.parameters.Release).toBe(f.version());
});

describe("Defend turned on before an upgrade", () => {
  /** Both approvals are signed on the first release. Then the next one is adopted and moves Defend's stack too. */
  async function upgradedDefend() {
    const f = install();
    await f.approve("prepare");
    const review = await f.approve("activate");
    const before = await f.reconciled();
    const approval = before?.record;
    if (!review || !approval) throw new Error("no Defend activation");
    f.upgrade();
    f.w.live("defend").Release = f.version();
    f.sent.length = 0;
    return { ...f, before, approval, review };
  }

  it("stays confirmed on the new release, and its approval is not sent again", async () => {
    const f = await upgradedDefend();
    expect(f.before).toMatchObject({ stacks: "confirmed", release: "v1.4.2" });
    for (let run = 0; run < 3; run++)
      expect(await f.reconciled()).toMatchObject({ stacks: "confirmed", release: "v1.4.3", record: f.approval });
    expect(f.sent).toEqual([]);
  });

  it("is not confirmed when the applier holds no outcome of the approval", async () => {
    const f = await upgradedDefend();
    const [first] = f.review.intents;
    if (!first) throw new Error("no Defend operation");
    // The outcome goes between the stack reading and the last check of the approval.
    f.onVerifierRead(() => f.w.evidence.remove(f.approval, first));
    expect(await f.reconciled()).toMatchObject({ stacks: "unread", since_ms: null });
    // From then on the first reading of the approval finds it missing too.
    expect(await f.reconciled()).toMatchObject({ stacks: "partial", since_ms: null });
    expect(f.sent).toEqual([]);
  });

  it("is not confirmed while the signed plan of the activation cannot be read", async () => {
    const f = await upgradedDefend();
    const key = `gate/defend-deployment/${f.review.commitment}.json`;
    const held = f.w.release.objects.splice(0);
    f.w.release.objects.push(...held.filter((o) => o.key !== key));
    expect((await f.reconciled())?.stacks).toBe("partial");
    f.w.release.objects.push(...held.filter((o) => o.key === key));
    expect((await f.reconciled())?.stacks).toBe("confirmed");
    expect(f.sent).toEqual([]);
  });

  it("is not sent again after a return to the release that it was signed on", async () => {
    const f = install();
    const [first, next] = [f.w.rel, f.w.addRelease({ seq: 16, release: "v1.4.3", salt: "updated" })];
    const drafted = f.w.L.now().early;
    await f.approve("prepare");
    const review = await f.approve("activate", () => {
      f.signRelease(next);
      f.w.L.wait(10 * MIN);
      f.signRelease(first);
    });
    const approval = (await f.reconciled())?.record;
    expect(f.adopted()).toBe(first.sha);
    f.w.L.wait(10 * MIN);
    expect(f.adopted()).toBe(next.sha);
    f.moveTo(next);
    await f.reconciled();
    f.w.L.wait(10 * MIN);
    expect(f.adopted()).toBe(first.sha);
    f.moveTo(first);
    // By its own time, the activation could still be sent.
    expect(f.w.L.now().late).toBeLessThan(drafted + 7 * DAY);
    f.sent.length = 0;
    expect(await f.reconciled()).toMatchObject({ stacks: "confirmed", release: "v1.4.2", record: approval });
    const hub = review?.intents.find(({ target }) => target.name === "wardensec-hub");
    if (!hub || !approval) throw new Error("no hub operation");
    f.w.evidence.remove(approval, hub);
    f.w.evidence.claimed.delete(outcomeKey(approval, deploymentIntentSha256(hub)));
    for (let run = 0; run < 2; run++)
      expect(await f.reconciled()).toMatchObject({ stacks: "partial", since_ms: null, record: approval });
    expect(f.sent).toEqual([]);
  });

  it("is not confirmed when the approval was refused", async () => {
    const f = await upgradedDefend();
    const refused = {
      record_sha256: f.approval,
      outcome: "refused",
      refusal: "GATE_SNS_SUBSCRIPTION_DECLINED",
      authority: "gate",
    };
    f.w.putBytes(f.w.release, `gate/refusals/${f.approval}.json`, Buffer.from(JSON.stringify(refused)));
    expect(await f.reconciled()).toMatchObject({ stacks: "partial", since_ms: null });
    expect(f.sent).toEqual([]);
  });
});
