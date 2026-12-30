import { createHash } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { evaluateConditions, parseTemplate } from "../../tools/cfn.js";
import { UNREAD_RETURNS } from "../applier/__fixtures__/returns.js";
import { deploymentApproval } from "../applier/approval.js";
import { bootstrapCloseRecovery, readBootstrapCloseRefusal } from "../applier/bootstrap-close-refusal.js";
import { applierStackPort } from "../applier/cfn-writer.js";
import { deploymentClaim } from "../applier/claim.js";
import { type ClosingCode, type Denial, dispatchDenial, sealApproval } from "../applier/closure.js";
import { outcomeAttemptKey, outcomeBytes, outcomeKey } from "../applier/outcome.js";
import { applyDeploymentRequest } from "../applier/request.js";
import { deploymentAttempt, settledDeployment } from "../applier/settled.js";
import { applyVerifiedStack, executeApprovedChangeSet, StackSendDeclined } from "../applier/stack.js";
import {
  policySettingMatches,
  readStartingState,
  settingMatches,
  startingStateSha256,
} from "../applier/starting-state.js";
import { closureKey, recordedAttempt, submissionToken } from "../applier/submission.js";
import { HEADER_FIELDS } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { channelFingerprint, ownerCommitment, ownerFingerprint } from "../authority/kernel/genesis.js";
import { a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import {
  type StackKey as ParamStackKey,
  readInstallParams,
  readParamsManifest,
  STACK_TEMPLATES,
} from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { emailHmac } from "../authority/people-hmac.js";
import { AwsError } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { configSha16 } from "../chart/sha16.js";
import { parseArgv } from "../cli/args.js";
import { authorityCommandWith } from "../cli/authority.js";
import { ALICE, consoleHarness, VIEWER } from "../console/__fixtures__/signing.js";
import { reviewChannelDeployment } from "../console/authority/channel-deployment.js";
import { SignOutcomes } from "../console/authority/decide.js";
import {
  planGlobalRecon,
  reviewDefendStandDown,
  reviewFlowLogPolicy,
  reviewRegionPolicy,
  reviewStackSetting,
} from "../console/authority/deployment-setting.js";
import { AUTHORITY_DRAFT_FORM, authorityFormId, draftAuthority, signLink } from "../console/authority/draft.js";
import { computePolicyEffect } from "../console/authority/effect-draft.js";
import { PARAMS_DRAFT_ACTION, PARAMS_FORM_FIELD, paramAnchor, paramRows } from "../console/authority/params-form.js";
import { doorSealer } from "../console/door-seal.js";
import { sealWords } from "../console/pages/ledger.js";
import { offeredAdoptFields, returnOffer, stockedReader } from "../console/stocked-releases.js";
import { ALERTS_WORDS } from "../console/words/alerts.js";
import { LEDGER_WORDS } from "../console/words/ledger.js";
import { PARAMS_FORM_WORDS } from "../console/words/params.js";
import { EGRESS_CONFIG_KEY, formatEgressConfig, parseEgressConfig } from "../egress/config.js";
import { inventory } from "../footprint/__fixtures__/uninstall.js";
import { valuesForRender } from "../install/__fixtures__/value-env.js";
import { channelSlots, retainsChannelSlots } from "../install/channel-deployment.js";
import { DEPLOY_POLICY_NAMES, FUSE_POLICY_NAMES } from "../install/deploy-window.js";
import { WindowJournalHold } from "../install/deploy-window-fuse.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  deploymentTemplateLocation,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import { buildDeploymentReview, deploymentReviewKey, readDeploymentReview } from "../install/deployment-review.js";
import { parseRender } from "../install/kube/chart-records.js";
import { CLUSTER_KEY, parseClusterRecord } from "../install/kube/cluster-record.js";
import { esoNotReconcilingSentence, lbcNotReconcilingSentence, SETTLE_WAIT_MS } from "../install/kube/controllers.js";
import { pagerRemoval } from "../install/pager-removal.js";
import { listedParameter, parameterTargets, supportsParameterValue } from "../install/parameter-changes.js";
import { readParamsOf } from "../install/params-manifest.js";
import { Clock, notaryDeps, stage } from "../notary/__fixtures__/notary.js";
import { doorBytes, doorKey } from "../notary/door-address.js";
import { createNotary } from "../notary/handler.js";
import { genesisOpening, openingBytes, proveSeal } from "../notary/opening.js";
import { BANNED_PAGE_WORDS } from "../obs/alert-budget.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { canonicalJson } from "../release/canon.js";
import { escHtml } from "../render/escape.js";
import { openDraftWarrant } from "../signer/__fixtures__/browser.js";
import { fillDraftForm } from "../signer/__fixtures__/draft-roundtrip.js";
import { BootstrapEstate } from "../testing/__fixtures__/fake-estate.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { iso, keeperId, SETUP_CODE } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { signPolicy } from "../testing/policy-change.js";
import { applyMisfit, type RefAsk, unavailableAction } from "../verifier/plan-refs.js";
import { seedEmbeddedAccess } from "./__fixtures__/embedded-access.js";
import { foldWith } from "./__fixtures__/fold.js";
import {
  ACCOUNT,
  CONTEXT,
  ENV,
  HeadWorld,
  headRelease,
  INSTALL,
  PEOPLE_KEY,
  POOL,
  REGION,
  RUNTIME_ARN,
  startingValues,
} from "./__fixtures__/head-world.js";
import { FACT_PARAMETERS, GATE_STACK_NAMES, type GateResponse } from "./api.js";
import { bootstrapCloseObservationKey } from "./bootstrap-close-observation.js";
import { administratorSignInConfiguration, signedSignInConfiguration } from "./cognito-settings.js";
import {
  CLUSTER_RECORD_REFUSED,
  DEPLOY_WINDOW_STALE,
  GATE_BELL_REFUSED,
  GATE_BOOTSTRAP_CLOSE_FAILED,
  GATE_REFUSED,
  GATE_SWEEP_REFUSED,
  invokeGate,
} from "./handler.js";
import { applierBusy } from "./head-wiring.js";
import * as adoption from "./health-rollback.js";
import { readJournal, readJournalEntries, readJournalSignInCallbacks } from "./journal.js";
import { FakeCluster } from "./kube/__fixtures__/apiserver-defaults.js";
import { apiServerTransport } from "./kube/__fixtures__/apiserver-http.js";
import { rolloutController, rolloutListReply } from "./kube/__fixtures__/rollout-controller.js";
import { ownershipObjectName } from "./kube/ownership-notice.js";
import { sequenceKey } from "./lease.js";
import { cacheRepositoryOf } from "./pullthrough.js";
import { RUN_BUDGET_MS } from "./reconcile.js";
import { gateDecision, refuseRecord } from "./record-refusal.js";
import { releaseBundle, verifyStocked } from "./release-load.js";

// The head's production composition, src/gate/head-wiring.ts, reached
// through src/gate/handler.ts itself over a recorded-response awslite transport, never createGate with stub ports. The
// release is the repository's own templates and params.json, signed under the fixture root 1; the ledger is real
// signed records in a versioned fake bucket; CloudFormation runs the change sets the gate creates.
//
// - plan and apply answer ok for the adopted release, and refuse any other;
// - a signed scope.regions change is planned, applied and journalled by the bell;
// - after genesis every parameter no record changes is carried from genesis's signed snapshot, and a carried
//   value changed outside the gate is drift: reported, then set back;
// - a signed keeper invite creates the keeper's Cognito door user;
// - the hourly sweep plans back an expired time-boxed GateBootstrap (the break-glass window);
// - a bell or sweep that keeps refusing is counted under its own metric, which a presence alarm pages on.

// Exercise the shared planner and its recorded writer in this suite. The deployed head's unmocked transport is held
// to evidence reads in cloudformation-read-only.test.ts.
vi.mock("./cloudformation-read-only.js", () => ({
  readOnlyCloudFormation: (client: unknown) => client,
  stackEvidenceTransport: (send: unknown) => send,
}));

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");

let lines: string[] = [];
beforeEach(() => {
  lines = [];
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
    lines.push(String(chunk));
    return true;
  });
});
afterEach(() => vi.restoreAllMocks());

/** An install after genesis: hub, edge and gate stacks live, the snapshot signed, the index stored by a first plan. */
async function installed(
  o: {
    release?: ReturnType<typeof headRelease>;
    org?: boolean;
    ecs?: boolean;
    signInFoundation?: boolean;
    signHub?: boolean;
    policy?: readonly Json[];
    channels?: Json;
    hub?: Record<string, string>;
    edge?: Record<string, string>;
    cluster?: Record<string, string>;
    world?: (w: HeadWorld) => void;
    /** The snapshot as genesis signs it, from the one read off the live stacks. */
    snapshot?: (params: Json[]) => Json[];
    transport?: (transport: HeadWorld["transport"]) => HeadWorld["transport"];
  } = {},
) {
  const w = new HeadWorld(o.release);
  o.world?.(w);
  if (o.org === true) w.stack("org", startingValues("org"));
  if (o.cluster !== undefined) w.stack("cluster", startingValues("cluster", o.cluster));
  w.stack(
    "hub",
    startingValues("hub", {
      ProxiedRegions: "eu-west-1",
      ...(o.ecs ? { Hosting: "ecs", ClusterName: "", ClusterAuditLogGroup: "" } : {}),
      ...o.hub,
    }),
  );
  w.stack("edge", startingValues("edge", o.edge), { UserPoolId: POOL });
  // A06c has run: the gate stack names the hub's authority bucket.
  w.stack(
    "gate",
    startingValues("gate", {
      GateBootstrap: "no",
      AuthorityBucket: ENV.AUTHORITY_BUCKET,
      ...(o.ecs ? { Hosting: "ecs", ClusterName: "", ClusterArn: "" } : {}),
    }),
  );
  if (o.signInFoundation) w.stageSignInFoundation();
  w.genesis({
    ...(o.signHub ? { hub: true } : {}),
    ...(o.policy === undefined ? {} : { policy: o.policy }),
    ...(o.channels === undefined ? {} : { over: { channels: o.channels } }),
    ...(o.snapshot === undefined ? {} : { snapshot: o.snapshot }),
  });
  const transport: HeadWorld["transport"] = (request) => {
    if (
      request.path === "/2015-03-31/functions/wardensec-applier/invocations" &&
      request.body.toString("utf8") === '{"op":"close-bootstrap"}'
    ) {
      w.requests.push(request);
      w.live("gate").GateBootstrap = "no";
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.from('{"ok":true}') });
    }
    return w.transport(request);
  };
  const call = (event: unknown, start = w.L.t + MIN, onSleep?: (ms: number) => void) => {
    let at = start;
    w.release.clock = () => at;
    return invokeGate(event, CONTEXT, o.ecs ? { ...ENV, HOSTING: "ecs", CLUSTER_ARN: "" } : ENV, {
      transport: o.transport?.(transport) ?? transport,
      allowTestRoots: true,
      builtInRoot: FIXTURE_ROOT_1,
      now: () => at,
      random: (n) => {
        seed += 1;
        return new Uint8Array(n).fill(seed % 251);
      },
      sleep: (ms) => {
        if (onSleep) {
          at += ms;
          onSleep(ms);
        }
        return Promise.resolve();
      },
    }) as Promise<GateResponse>;
  };
  let seed = 0;
  // Setup's first plan through the gate hands it the index chain; the gate stores the index for every later plan.
  const first = await call({
    op: "plan",
    release_sha256: w.rel.sha,
    index_chain: w.indexChain,
    stack: "wardensec-hub",
    keeper_params: {},
  });
  return { w, call, first };
}

describe("applierBusy", () => {
  it("reads the applier's busy answer with or without its detail, and nothing else as busy", () => {
    const { message } = new WindowJournalHold("A possibly running operation retains the deploy window.");
    expect(applierBusy('{"ok":false,"code":"APPLIER_BUSY"}')).toBe(true);
    expect(applierBusy(JSON.stringify({ ok: false, code: "APPLIER_BUSY", detail: message }))).toBe(true);
    for (const other of [
      null,
      "",
      "null",
      "not json",
      '{"ok":true}',
      '{"ok":true,"code":"APPLIER_BUSY"}',
      '{"ok":false,"code":"APPLIER_REPLAY","detail":"APPLIER_BUSY"}',
    ])
      expect(applierBusy(other), String(other)).toBe(false);
  });
});

describe("Cognito settings through the installed gate", () => {
  it.each([
    ["AccessDeniedException", "COGNITO_SETTINGS_UNREAD (AccessDeniedException)"],
    ["UnexpectedProviderValue", "COGNITO_SETTINGS_UNREAD"],
  ])("reports only a recognized Cognito code on a refused update (%s)", async (code, reason) => {
    const { call } = await installed({
      signInFoundation: true,
      transport: (next) => (req) => {
        if (!req.headers["x-amz-target"]?.endsWith(".UpdateUserPool")) return next(req);
        return Promise.resolve({
          status: 400,
          headers: {},
          body: Buffer.from(JSON.stringify({ __type: code, message: "private provider detail" })),
        });
      },
    });
    expect(await call({ op: "reconcile" })).toMatchObject({
      ok: false,
      refusals: [
        {
          code: "GATE_DRIFT",
          detail: `${reason}: the configured sign-in pool and client did not match the authorized settings.`,
        },
      ],
    });
  });

  /** The keeper signs one PasskeySignIn change, and its wait passes. */
  const signSignIn = async (
    w: HeadWorld,
    review: Awaited<ReturnType<typeof wireIndependentSettings>>["reviewDeploymentSetting"],
    before: string,
    after: string,
  ) => {
    const fields = {
      release_sha256: w.rel.sha,
      changes: [
        {
          stack: "edge",
          name: "PasskeySignIn",
          before_sha256: sha(before),
          after_sha256: sha(after),
          shown: after,
          effect: "widens",
        },
      ],
      expires: null,
    };
    const proposal = readInstallParams(fields);
    if (!proposal) throw new Error("missing sign-in proposal");
    const intent = await review(proposal);
    if (intent === null || !("target" in intent)) throw new Error("missing sign-in deployment intent");
    const intent_hashes = [deploymentIntentSha256(intent)];
    const change = w.L.put(
      "install.params",
      w.k.keeper,
      {
        ...fields,
        deployment_intent: intent as unknown as Json,
        deployment_intents_sha256: deploymentIntentSetSha256(intent_hashes),
      },
      { key: w.k },
    );
    w.L.wait(4 * DAY);
    w.syncLedger();
    return { op: "apply", intent: canon(intent), approval_sha256: change.body_sha256, intent_hashes };
  };

  it("reports Cognito drift without writing and restores sign-in through signed changes", async () => {
    const { w, call } = await installed({ signInFoundation: true });
    const physical = w.signInSettings;
    if (!physical) throw new Error("missing sign-in fixture");
    const off = structuredClone(physical);
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.signInWrites.map((r) => r.operation)).toEqual([
      "SetUserPoolMfaConfig",
      "UpdateUserPool",
      "UpdateUserPoolClient",
    ]);
    w.signInWrites.length = 0;
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.signInWrites).toEqual([]);
    for (const [obj, name, value, reason] of [
      [physical.client, "AccessTokenValidity", 99, "COGNITO_SETTINGS_ADMIN_DRIFT"],
      [physical.mfa, "WebAuthnConfiguration", {}, "COGNITO_SETTINGS_SIGNED_DRIFT"],
      [physical.client, "CallbackURLs", ["https://other.example.test/callback"], "COGNITO_SETTINGS_SIGNED_DRIFT"],
    ] as const) {
      const before = structuredClone(obj[name]);
      obj[name] = value;
      const answer = await call({ op: "reconcile" });
      expect(answer).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DRIFT", detail: expect.stringContaining(reason) }],
      });
      expect(w.signInWrites).toEqual([]);
      expect(obj[name]).toEqual(value);
      obj[name] = before;
    }
    const on = structuredClone(physical);
    Object.assign(physical, off);
    expect(await call({ op: "reconcile" })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_DRIFT", detail: expect.stringContaining("COGNITO_SETTINGS_SIGNED_DRIFT") }],
    });
    expect(w.signInWrites).toEqual([]);
    const { reviewDeploymentSetting } = await wireIndependentSettings(w, () => w.L.t + MIN);
    w.changesOf.set(GATE_STACK_NAMES.edge, [
      { action: "Modify", id: "ConsoleRule", type: "AWS::ElasticLoadBalancingV2::ListenerRule", replacement: "False" },
    ]);
    for (const [before, after] of [
      ["on", "off"],
      ["off", "on"],
    ] as const) {
      const { approval_sha256 } = await signSignIn(w, reviewDeploymentSetting, before, after);
      expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
      expect(w.live("edge").PasskeySignIn).toBe(after);
      expect(journalOf(w)?.records).toContainEqual({ record_sha256: approval_sha256, outcome: "applied" });
    }
    expect(w.signInSettings).toEqual(on);
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.signInWrites.map((r) => r.operation)).toEqual([
      "SetUserPoolMfaConfig",
      "UpdateUserPool",
      "UpdateUserPoolClient",
    ]);
  });

  it("applies a signed sign-in change when the clock reads part of a second", async () => {
    const { w, call } = await installed({ signInFoundation: true });
    const at = () => w.L.t + MIN + 437;
    expect(await call({ op: "reconcile" }, at())).toMatchObject({ ok: true });
    const { reviewDeploymentSetting } = await wireIndependentSettings(w, () => w.L.t + MIN);
    const { approval_sha256 } = await signSignIn(w, reviewDeploymentSetting, "on", "off");
    expect(await call({ op: "reconcile" }, at())).toMatchObject({ ok: true });
    expect(w.live("edge").PasskeySignIn).toBe("off");
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: approval_sha256, outcome: "applied" });
  });

  it("holds a signed sign-in change and logs only closed facts when its starting values cannot be read", async () => {
    let refuse = false;
    const { w, call } = await installed({
      signInFoundation: true,
      transport: (next) => (req) => {
        const form = new URLSearchParams(req.body.toString());
        if (
          !refuse ||
          !req.host.startsWith("cloudformation.") ||
          form.get("Action") !== "GetTemplate" ||
          !form.get("StackName")?.includes("wardensec-edge")
        )
          return next(req);
        const detail = `private provider detail for ${form.get("StackName")} at https://private.example.test/`;
        return Promise.resolve({
          status: 403,
          headers: {},
          body: Buffer.from(
            `<ErrorResponse><Error><Code>AccessDenied</Code><Message>${detail}</Message></Error></ErrorResponse>`,
          ),
        });
      },
    });
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    const { reviewDeploymentSetting } = await wireIndependentSettings(w, () => w.L.t + MIN);
    const request = await signSignIn(w, reviewDeploymentSetting, "on", "off");
    const unread = () =>
      lines
        .flatMap((chunk) => chunk.split("\n"))
        .filter((line) => line.includes('"GATE_PARAM_NOT_READ"') && line.includes('"stage"'))
        .map((line) => JSON.parse(line));
    const line = (op: string) => ({
      level: "warn",
      time: expect.any(String),
      service: "wardensec",
      component: "gate",
      fn: "head",
      op,
      stack: "wardensec-edge",
      code: "GATE_PARAM_NOT_READ",
      stage: "operation",
      error_class: "AwsError",
      aws_service: "cloudformation",
      aws_code: "AccessDenied",
      http_status: 403,
      variable: null,
      msg: "install_gate.refused",
    });
    refuse = true;
    lines = [];
    await call({ op: "reconcile" });
    expect(unread()).toEqual([line("reconcile")]);
    expect(await call({ op: "deploy", request })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_PARAM_NOT_READ", detail: "The approved sign-in configuration could not be read." }],
    });
    expect(unread()).toEqual([line("reconcile"), line("deploy")]);
    expect(lines.join("")).not.toMatch(/private|arn:|https:/);
    expect(w.live("edge").PasskeySignIn).toBe("on");
    refuse = false;
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.live("edge").PasskeySignIn).toBe("off");
  });

  it.each([
    [
      "name",
      "other",
      null,
      () => ({
        get name(): string {
          throw new Error("unreadable");
        },
      }),
    ],
    [
      "message",
      "Error",
      null,
      () =>
        Object.defineProperty(new Error(), "message", {
          get: () => {
            throw new Error("unreadable");
          },
        }),
    ],
    [
      "code",
      "AwsError",
      "other",
      () =>
        Object.defineProperty(
          new AwsError("cloudformation", "GetTemplate", "denied", 403, "AccessDenied", null),
          "code",
          {
            get: () => {
              throw new Error("unreadable");
            },
          },
        ),
    ],
  ] as const)(
    "holds a signed sign-in change and logs it when the read fails with an unreadable %s",
    async (_field, error_class, aws_code, fault) => {
      let refuse = false;
      const { w, call } = await installed({
        signInFoundation: true,
        transport: (next) => (req) => {
          const form = new URLSearchParams(req.body.toString());
          return refuse &&
            req.host.startsWith("cloudformation.") &&
            form.get("Action") === "GetTemplate" &&
            form.get("StackName")?.includes("wardensec-edge")
            ? Promise.reject(fault())
            : next(req);
        },
      });
      expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
      const { reviewDeploymentSetting } = await wireIndependentSettings(w, () => w.L.t + MIN);
      const request = await signSignIn(w, reviewDeploymentSetting, "on", "off");
      refuse = true;
      lines = [];
      const reconciled = await call({ op: "reconcile" });
      const deployed = await call({ op: "deploy", request });
      expect(JSON.stringify([reconciled, deployed])).not.toContain("GATE_FOLD_DEGRADED");
      expect(deployed).toMatchObject({ ok: false, refusals: [{ code: "GATE_PARAM_NOT_READ" }] });
      const held = lines
        .flatMap((chunk) => chunk.split("\n"))
        .filter((line) => line.includes('"GATE_PARAM_NOT_READ"') && line.includes('"stage"'))
        .map((line) => JSON.parse(line));
      const facts = { stack: "wardensec-edge", stage: "operation", error_class, aws_code, variable: null };
      expect(held).toMatchObject([
        { op: "reconcile", ...facts },
        { op: "deploy", ...facts },
      ]);
      expect(lines.join("")).not.toContain("unreadable");
      expect(w.live("edge").PasskeySignIn).toBe("on");
    },
  );

  it("starts a new install with passkey sign-in active without an extra signed parameter change", async () => {
    const { w, call } = await installed({ signInFoundation: true });
    expect(w.live("edge").PasskeySignIn).toBe("on");
    expect(w.signInSettings?.pool).toMatchObject({
      Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } },
    });
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.signInWrites.map((r) => r.operation)).toEqual([
      "SetUserPoolMfaConfig",
      "UpdateUserPool",
      "UpdateUserPoolClient",
    ]);
    expect(w.signInSettings?.pool).toMatchObject({
      Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD", "WEB_AUTHN"] } },
    });
    expect(w.signInSettings?.client).toMatchObject({
      ExplicitAuthFlows: expect.arrayContaining(["ALLOW_USER_AUTH"]),
      CallbackURLs: expect.arrayContaining(["https://console.wd.example.test/sign-in/passkey/return"]),
    });
    const expectedOnCallbacks = [
      "https://console.wd.example.test/oauth2/idpresponse",
      "https://sign.wd.example.test/oauth2/idpresponse",
      "https://console.wd.example.test/sign-in/passkey/return",
    ];
    expect(journalOf(w)?.sign_in_callbacks).toEqual(expectedOnCallbacks);
    expect(
      await readJournalSignInCallbacks({
        get: async (key) => w.release.latest(key)?.body ?? null,
        list: async (prefix, max) =>
          w.release.objects
            .map((o) => o.key)
            .filter((k) => k.startsWith(prefix))
            .sort()
            .slice(0, max),
      }),
    ).toEqual(expectedOnCallbacks);
    w.signInWrites.length = 0;
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.signInWrites).toEqual([]);

    const offInstall = await installed({ signInFoundation: true, edge: { PasskeySignIn: "off" } });
    expect(offInstall.w.live("edge").PasskeySignIn).toBe("off");
    expect(await offInstall.call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(offInstall.w.signInWrites).toEqual([]);
    expect(offInstall.w.signInSettings?.pool).toMatchObject({
      Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } },
    });
    expect(journalOf(offInstall.w)?.sign_in_callbacks).toEqual([
      "https://console.wd.example.test/oauth2/idpresponse",
      "https://sign.wd.example.test/oauth2/idpresponse",
    ]);
  });

  it.each(["off", "on"] as const)(
    "plans and applies the edge stack before genesis when PasskeySignIn is %s without calling genesis",
    async (mode) => {
      const created = Date.parse("2026-10-05T10:00:00Z");
      const e = new BootstrapEstate(created);
      const w = e.world;
      const client = "1example23456789abcdefghij";
      const arn = `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${POOL}`;
      const pins = {
        EdgeUserPoolId: POOL,
        EdgeUserPoolArn: arn,
        EdgeClientId: client,
        EdgeDomain: `wardensec-edge-${INSTALL}`,
      };
      Object.assign(w.live("gate"), { ...pins, AuthorityBucket: ENV.AUTHORITY_BUCKET });
      w.stack(
        "base",
        { InstallId: INSTALL, ConsoleHostname: "console.wd.example.test", SigningHostname: "sign.wd.example.test" },
        pins,
      );
      w.stack("hub", startingValues("hub", { ProxiedRegions: REGION }));
      const offBase = signedSignInConfiguration(
        {
          arn,
          pool: POOL,
          client,
          host: "console.wd.example.test",
          signer: "sign.wd.example.test",
          domain: pins.EdgeDomain,
          region: REGION,
        },
        false,
      );
      const admin = administratorSignInConfiguration("console.wd.example.test");
      w.signInSettings = {
        pool: {
          Id: POOL,
          Name: `wardensec-edge-${INSTALL}`,
          Arn: arn,
          ...admin.pool,
          ...offBase.pool,
          Policies: { ...(admin.pool.Policies as object), ...(offBase.pool.Policies as object) },
          AdminCreateUserConfig: {
            AllowAdminCreateUserOnly: true,
            InviteMessageTemplate: {
              EmailSubject: "Warden console: your first sign-in",
              ...(offBase.pool.AdminCreateUserConfig as { InviteMessageTemplate: object }).InviteMessageTemplate,
            },
          },
        },
        client: { UserPoolId: POOL, ClientId: client, ...admin.client, ...offBase.client },
        mfa: { ...admin.mfa, ...offBase.mfa },
      };
      const edgeKeeper = Object.fromEntries(
        Object.entries(startingValues("edge", { ConsoleTargetNaming: "install", PasskeySignIn: mode })).filter(
          ([k]) => !FACT_PARAMETERS.includes(k),
        ),
      );
      const gate = e.invokeAt(() => created + HOUR);
      const planned = (await gate({
        op: "plan",
        release_sha256: e.releaseSha256,
        index_chain: [],
        stack: "wardensec-edge",
        keeper_params: edgeKeeper,
        preview: true,
      })) as {
        readonly ok: boolean;
        readonly op?: string;
        readonly plan?: { readonly refusals: readonly { readonly code: string }[] };
      };
      expect(planned).toMatchObject({
        ok: true,
        op: "plan",
        plan: {
          stack: "edge",
          params: expect.arrayContaining([
            expect.objectContaining({ name: "PasskeySignIn", source: "pre_genesis", shown: mode }),
          ]),
        },
      });
      expect(planned.plan?.refusals.map((r) => r.code)).not.toContain("GATE_DRIFT");
      expect(w.signInWrites).toEqual([]);

      w.stack("edge", startingValues("edge", { PasskeySignIn: mode }), { UserPoolId: POOL });
      expect(await gate({ op: "reconcile" })).toMatchObject({ ok: true });
      expect(w.signInWrites).toEqual([]);

      (w.signInSettings.client as Record<string, unknown>).AccessTokenValidity = 99;
      const drifted = await gate({
        op: "plan",
        release_sha256: e.releaseSha256,
        index_chain: [],
        stack: "wardensec-edge",
        keeper_params: edgeKeeper,
        preview: true,
      });
      expect(drifted).toMatchObject({
        ok: false,
        op: "plan",
        refusals: [{ code: "GATE_DRIFT", detail: expect.stringContaining("COGNITO_SETTINGS_ADMIN_DRIFT") }],
      });
    },
  );
});

describe("reserved SBOM key through the installed gate", () => {
  it.each([false, true])(
    "requires an effective person-signed export setting before enabling the key (signed %s)",
    async (signed) => {
      const id = "00000000-0000-4000-8000-000000000003";
      const arn = `arn:aws:kms:${REGION}:${ACCOUNT}:key/${id}`;
      let enabled = false;
      const writes: string[] = [];
      const { w, call } = await installed({
        hub: { SbomExport: "yes", SbomAdminAccount: ACCOUNT },
        ...(signed ? { policy: [{ key: "intel.advisories.sbom_export", op: "set", value: true }] } : {}),
        transport: (next) => (req) => {
          if (req.host !== `kms.${REGION}.amazonaws.com`) return next(req);
          const action = req.headers["x-amz-target"];
          expect(JSON.parse(req.body.toString()).KeyId).toBe(arn);
          if (action === "TrentService.EnableKey") {
            enabled = true;
            writes.push(action);
          } else expect(action).toBe("TrentService.DescribeKey");
          const result =
            action === "TrentService.DescribeKey"
              ? {
                  KeyMetadata: {
                    KeyId: id,
                    Arn: arn,
                    Enabled: enabled,
                    KeyState: enabled ? "Enabled" : "Disabled",
                    KeyUsage: "ENCRYPT_DECRYPT",
                  },
                }
              : {};
          return Promise.resolve({
            status: 200,
            headers: { "content-type": "application/x-amz-json-1.1" },
            body: Buffer.from(JSON.stringify(result)),
          });
        },
      });
      w.stack("base", { InstallId: INSTALL }, { SbomKeyArn: arn, SbomSourceAccount: ACCOUNT });
      w.live("gate").SbomKeyArn = arn;
      const hub = w.stacks.get("wardensec-hub");
      if (!hub) throw new Error("missing hub");
      hub.outputs.SbomKeyArn = arn;
      const answer = await call({ op: "reconcile" });
      expect(answer, JSON.stringify(answer)).toMatchObject({ ok: true });
      expect(writes).toEqual(signed ? ["TrentService.EnableKey"] : []);
      expect(enabled).toBe(signed);
    },
  );
});

const journalOf = (w: HeadWorld) => {
  const keys = w.release.objects.filter((o) => o.key.startsWith("gate/reconcile/")).map((o) => o.key);
  const newest = [...keys].sort()[0] as string;
  return readJournal(new Uint8Array(w.release.latest(newest)?.body as Buffer));
};
const metric = (name: string) =>
  lines.map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => typeof l[name] === "number").length;

describe("the head's plan and apply, after genesis", () => {
  // The hub's RouteTableIds is the one parameter a hub plan never carries: the S3 path judge decides it on the gate's
  // own reads of the VPC each plan, so a path whose proof fails is never signed again.
  describe("the hub's RouteTableIds, judged on the gate's own reads", () => {
    const NODE_SUBNET = "subnet-0aaaaaaaaaaaaaaa3";
    const NODE_TABLE = "rtb-0aaaaaaaaaaaaaaa3";
    const routeTables = (r: GateResponse) =>
      r.ok && r.op === "plan" ? r.plan.params.find((p) => p.name === "RouteTableIds") : undefined;

    it("keeps the hub's table while the proof holds for it: its subnet holds no interface but Warden's", async () => {
      const { first } = await installed({
        hub: { RouteTableIds: NODE_TABLE },
        cluster: { NodeSubnetIds: NODE_SUBNET, NodeGroupName: "wardensec" },
        world: (w) => {
          w.vpc.subnets[NODE_SUBNET] = "10.0.3.0/24";
          w.vpc.tables.push({ id: NODE_TABLE, subnets: [NODE_SUBNET], main: false });
        },
      });
      expect(first).toMatchObject({ ok: true, op: "plan" });
      expect(routeTables(first)).toMatchObject({ class: "derived", value_sha256: sha(NODE_TABLE) });
    });

    it("plans the endpoint away when an interface that is not Warden's sits in a node subnet", async () => {
      // subnet-0aaaaaaaaaaaaaaa1 carries the control plane's interface, which is EKS's, not Warden's.
      const { first } = await installed({
        hub: { RouteTableIds: "rtb-0aaaaaaaaaaaaaaa1" },
        cluster: { NodeSubnetIds: "subnet-0aaaaaaaaaaaaaaa1", NodeGroupName: "wardensec" },
      });
      expect(first).toMatchObject({ ok: true, op: "plan" });
      expect(routeTables(first)).toMatchObject({ class: "derived", value_sha256: sha("") });
    });

    it("refuses the route proof when STS denies the gate reader, without retrying EC2 as the head", async () => {
      const { first, w } = await installed({
        hub: { RouteTableIds: NODE_TABLE },
        cluster: { NodeSubnetIds: NODE_SUBNET, NodeGroupName: "wardensec" },
        world: (w) => {
          w.refusedCalls.add("AssumeRole");
        },
      });
      expect(JSON.stringify(first)).toContain("GATE_PARAM_NOT_READ");
      expect(routeTables(first)).toBeUndefined();
      expect(w.operations()).toContain("AssumeRole");
      expect(w.requests.some((r) => r.host.startsWith("ec2."))).toBe(false);
    });

    it("refuses the plan GATE_PARAM_NOT_READ when the proof cannot be read, and never carries the value", async () => {
      // No cluster stack: the node subnets are not known.
      const { first } = await installed({ hub: { RouteTableIds: "rtb-0aaaaaaaaaaaaaaa1" } });
      expect(JSON.stringify(first)).toContain("GATE_PARAM_NOT_READ");
      expect(JSON.stringify(first)).toContain("RouteTableIds: not read: stack wardensec-cluster");
      expect(routeTables(first)).toBeUndefined();
    });
  });

  it.each(["eks", "ecs"] as const)("derives new hub network settings for an older %s snapshot", async (hosting) => {
    const subnet = "subnet-0123456789abcdef2";
    const group = "sg-0123456789abcdef3";
    const ecs = hosting === "ecs";
    const { first } = await installed({
      ecs,
      snapshot: (params) =>
        params.filter(
          (p) => !["EcsChecksSubnetId", "EcsEndpointSecurityGroupId"].includes((p as { name: string }).name),
        ),
      world: (w) => {
        if (!ecs) return;
        w.stack("runtime", startingValues("runtime"), { ProxySubnetId: subnet });
        w.stackResources.set("wardensec-ecs/EndpointsGroup", group);
      },
    });
    if (!first.ok || first.op !== "plan") throw new Error(JSON.stringify(first));
    expect(first.plan.params.find((p) => p.name === "EcsChecksSubnetId")?.value_sha256).toBe(sha(ecs ? subnet : ""));
    expect(first.plan.params.find((p) => p.name === "EcsEndpointSecurityGroupId")?.value_sha256).toBe(
      sha(ecs ? group : ""),
    );
  });

  it("refuses to guess an endpoint group for an older ECS stack", async () => {
    const { first } = await installed({
      ecs: true,
      snapshot: (params) => params.filter((p) => (p as { name: string }).name !== "EcsEndpointSecurityGroupId"),
      world: (w) => w.stack("runtime", startingValues("runtime"), { ProxySubnetId: "subnet-0123456789abcdef2" }),
    });
    expect(JSON.stringify(first)).toContain("GATE_PARAM_NOT_READ");
    expect(JSON.stringify(first)).toContain("EndpointSecurityGroupId");
  });

  it("previews the adopted release's signed hub parameters and refuses an unsigned apply", async () => {
    const { w, call } = await installed();
    const live = w.stacks.get("wardensec-hub");
    const template = w.rel.contents.get("wardensec-hub.yaml");
    if (!live || !template) throw new Error("missing hub fixture");
    live.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
    live.template = Buffer.from(template).toString("utf8");
    const preview = {
      op: "plan",
      stack: "wardensec-hub",
      release_sha256: w.rel.sha,
      index_chain: [],
      keeper_params: {},
      preview: true,
    };
    const first = await call(preview);
    if (!first.ok || first.op !== "plan") throw new Error(JSON.stringify(first));
    const plan = first.plan;
    expect(plan.refusals).toEqual([]);
    expect(plan.stack).toBe("hub");
    expect(plan.template.matched).toBe("canon");
    expect(plan.needs).toEqual(["nothing"]);
    expect(plan.params.find((p) => p.name === "EndpointSubnetIds")).toMatchObject({
      class: "derived",
      source: "read",
      value_sha256: sha(w.live("hub").EndpointSubnetIds as string),
    });
    expect(plan.params.find((p) => p.name === "ProxiedRegions")).toMatchObject({ class: "keeper", source: "signed" });
    expect(w.release.objects.some((o) => o.key === "index/00000001.txt")).toBe(true);
    expect(w.release.objects.some((o) => o.key === `gate/plans/${plan.plan_sha256}.json`)).toBe(false);

    live.processedTemplate = live.template.replace("Description:", "Description: foreign ");
    await expect(call(preview)).resolves.toMatchObject({
      ok: true,
      plan: { refusals: [{ code: "GATE_EXECUTE_PENDING", detail: expect.stringContaining("live template") }] },
    });
    await expect(call({ op: "apply", plan_sha256: plan.plan_sha256 })).resolves.toMatchObject({ ok: false });
    expect(w.executed).toEqual([]);
    expect(w.operations()).not.toContain("TagRole");
    expect(w.operations()).not.toContain("AttachRolePolicy");
    expect(w.operations()).not.toContain("CreateChangeSet");
  });

  function approvedSetting(w: HeadWorld) {
    const edge = w.stacks.get("wardensec-edge");
    const params = w.rel.contents.get("params.json");
    const template = w.rel.m.files["wardensec-edge.yaml"];
    if (!edge || !params || !template) throw new Error("missing approved setting fixture");
    const manifest = readParamsManifest(manifestJson(params));
    const effect = manifest?.templates.get("wardensec-edge.yaml")?.get("SessionHours")?.effect;
    if (!effect) throw new Error("missing setting class");
    const intent: DeploymentIntent = {
      v: 2,
      account: ACCOUNT,
      region: REGION,
      install_id: INSTALL,
      target: { kind: "stack", name: "wardensec-edge" },
      release_sha256: w.rel.sha,
      template_sha256: template.sha256,
      before_sha256: sha(edge.id),
      parameters: { ...edge.params, SessionHours: "6" },
      code: {},
      nonce: sha("setting consent"),
    };
    const intent_hashes = [deploymentIntentSha256(intent)];
    const record = w.L.put(
      "install.params",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        changes: [
          {
            stack: "edge",
            name: "SessionHours",
            before_sha256: sha(edge.params.SessionHours ?? ""),
            after_sha256: sha("6"),
            shown: "6",
            effect,
          },
        ],
        expires: null,
        deployment_intent: JSON.parse(canon(intent)) as Json,
        deployment_intents_sha256: deploymentIntentSetSha256(intent_hashes),
      },
      { key: w.k },
    );
    w.L.wait(4 * DAY);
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
          manifests: new Map([[w.rel.m.params_sha256, params]]),
        },
      });
    expect(deploymentApproval(input(), w.L.now(), record.body_sha256, intent_hashes, intent)).toMatchObject({
      releaseSha256: w.rel.sha,
    });
    return {
      edge,
      record,
      intent,
      input,
      request: {
        op: "deploy",
        request: { op: "apply", intent: canon(intent), intent_hashes, approval_sha256: record.body_sha256 },
      },
    };
  }

  it("hands repair of a founded rolled-back stack only to the applier with an effective signed tuple", async () => {
    const { w, call } = await installed();
    const { edge, record, intent, input, request } = approvedSetting(w);
    edge.status = "UPDATE_ROLLBACK_COMPLETE";
    const received: string[] = [];
    w.functions.set("wardensec-applier", (payload) => {
      const candidate = payload as typeof request.request;
      const held = deploymentApproval(input(), w.L.now(), candidate.approval_sha256, candidate.intent_hashes, intent);
      if (held === null || candidate.intent !== canon(intent))
        return Promise.resolve({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
      received.push(candidate.approval_sha256);
      edge.params.SessionHours = intent.parameters.SessionHours as string;
      edge.status = "UPDATE_IN_PROGRESS";
      return Promise.resolve({ ok: true });
    });
    w.putBytes(
      w.release,
      `gate/applier/receipts/${record.body_sha256}/${deploymentIntentSha256(intent)}.json`,
      Buffer.from('{"ok":true}'),
    );
    await call({ op: "apply", plan_sha256: sha("no authority to repair") }, w.L.t + DAY);
    expect(edge.status).toBe("UPDATE_ROLLBACK_COMPLETE");
    await call(
      { ...request, request: { ...request.request, approval_sha256: sha("different approval") } },
      w.L.t + DAY,
    );
    expect(edge.status).toBe("UPDATE_ROLLBACK_COMPLETE");
    expect(received).toEqual([]);
    await expect(call(request, w.L.t + DAY)).resolves.toMatchObject({
      ok: false,
      op: "deploy",
      refusals: [expect.objectContaining({ code: "GATE_EXECUTE_PENDING" })],
    });
    expect(received).toEqual([record.body_sha256]);
    expect(edge.status).toBe("UPDATE_IN_PROGRESS");
    edge.status = "UPDATE_COMPLETE";
    await expect(call(request, w.L.t + DAY)).resolves.toMatchObject({ ok: true, op: "deploy" });
    edge.status = "UPDATE_ROLLBACK_COMPLETE";
    await expect(call(request, w.L.t + DAY)).resolves.toMatchObject({
      ok: false,
      op: "deploy",
      refusals: [expect.objectContaining({ detail: expect.stringContaining("rolled back") })],
    });
    expect(edge.params.SessionHours).toBe("6");
    expect(w.executed).toEqual([]);
    expect(w.deletedStacks).toEqual([]);
  });

  it("offers a new member signature only when the applier verifies the current tuple did not apply", async () => {
    const sent: string[] = [];
    const { w, call } = await installed({
      transport: (next) => (request) => {
        if (!request.path.endsWith("/wardensec-applier/invocations")) return next(request);
        const body = JSON.parse(request.body.toString());
        sent.push(body.op);
        const answer = { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
        return Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(answer)) });
      },
    });
    const { request, intent } = approvedSetting(w);
    const member: DeploymentIntent = {
      ...intent,
      target: {
        kind: "member-instances",
        name: "wardensec-member-defend",
        stackset_id: "wardensec-member-defend:01234567-0000-0000-0000-000000000001",
        accounts: ["222233334444"],
      },
    };
    const signedMember = w.L.put(
      "defend.disable",
      w.k.keeper,
      {
        member_deployment: {
          release_sha256: member.release_sha256,
          apply: deploymentIntentSetSha256([deploymentIntentSha256(member)]),
          expiry: null,
        },
      },
      { key: w.k },
    );
    w.syncLedger();
    w.L.wait(4 * DAY);
    const command = {
      ...request,
      request: {
        ...request.request,
        approval_sha256: signedMember.body_sha256,
        intent: canon(member),
        intent_hashes: [deploymentIntentSha256(member)],
      },
    };
    w.evidence.unread = () => true;
    const unread = await call(command, w.L.t + DAY);
    expect(unread).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_EXECUTE_PENDING", detail: expect.stringContaining("same deployment command") }],
    });
    expect(JSON.stringify(unread)).not.toContain("sign a new");
    expect(sent).toEqual([]);
    w.evidence.unread = () => false;
    w.evidence.failedMember(command.request.approval_sha256, member);
    sent.length = 0;
    await expect(call(command, w.L.t + DAY)).resolves.toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_CHANGE_SET_FAILED", detail: expect.stringContaining("sign a new deployment review") }],
    });
    expect(sent).toEqual([]);
  });

  it.each([
    [
      "The publication hold ends at 2026-10-15T10:11:12.000Z.",
      "The publication hold ends at 2026-10-15T10:11:12.000Z.",
    ],
    ["The release's publication record could not be read.", "The release's publication record could not be read."],
    ["unexpected provider detail", "APPLIER_RELEASE_UNVERIFIED"],
  ])("returns only known publication diagnostics from the deployment applier (%s)", async (detail, expected) => {
    const { w, call } = await installed();
    const { edge, request } = approvedSetting(w);
    const before = edge.params.SessionHours;
    w.functions.set("wardensec-applier", async () => ({ ok: false, code: "APPLIER_RELEASE_UNVERIFIED", detail }));
    await expect(call(request, w.L.t + DAY)).resolves.toMatchObject({
      ok: false,
      op: "deploy",
      refusals: [{ code: "GATE_OP_UNAVAILABLE", detail: expected }],
    });
    expect(edge.params.SessionHours).toBe(before);
    expect(w.executed).toEqual([]);
  });

  it("reports a Lambda throttle as pending and does not report the approved deployment applied", async () => {
    let throttled = true;
    const { w, call } = await installed({
      transport: (next) => (request) =>
        throttled && request.path === "/2015-03-31/functions/wardensec-applier/invocations"
          ? Promise.resolve({ status: 429, headers: {}, body: Buffer.from('{"Type":"TooManyRequestsException"}') })
          : next(request),
    });
    const { edge, request } = approvedSetting(w);
    const before = edge.params.SessionHours;
    await expect(call(request, w.L.t + DAY)).resolves.toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_EXECUTE_PENDING", detail: expect.stringContaining("Concurrent executions quota") }],
    });
    expect(edge.params.SessionHours).toBe(before);
    expect(w.executed).toEqual([]);
    throttled = false;
    await expect(call({ op: "reconcile" }, w.L.t + DAY)).resolves.toMatchObject({ ok: true });
  });

  it.each([false, true])(
    "preserves pending parameter decisions during signed decommission (restore prerequisite %s)",
    async (restore) => {
      const { w, call } = await installed();
      const { edge, record: param, request: deployment } = approvedSetting(w);
      const retirement = w.L.put(
        "install.decommission",
        w.k.keeper,
        {
          release_sha256: w.rel.sha,
          reason: "retire",
          not_before: iso(w.L.t),
          expires: iso(w.L.t + 5 * DAY),
        },
        { key: w.k },
      );
      w.syncLedger();
      w.stacks.delete("wardensec-edge");
      const at = retirement.lm + 4 * DAY;
      const permanent = () => w.release.latest(`gate/refusals/${param.body_sha256}.json`) ?? null;
      for (const request of [
        { op: "reconcile" },
        { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-hub", keeper_params: {} },
        deployment,
        { op: "readback", install_id: INSTALL, genesis_hash: w.L.genesisHash, answer_sha256: "a".repeat(64) },
      ]) {
        expect(await call(request, at)).toMatchObject({
          ok: false,
          refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
        });
        expect(permanent()).toBeNull();
        expect(w.executed).toHaveLength(0);
      }
      w.live("gate").GateBootstrap = "yes";
      expect(await call({ op: "sweep" }, at)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
      });
      expect(w.live("gate").GateBootstrap).toBe("yes");
      expect(permanent()).toBeNull();
      if (restore) w.stacks.set("wardensec-edge", edge);
      expect(await call({ op: "reconcile" }, retirement.lm + 5 * DAY + MIN)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
      });
      expect(permanent()).toBeNull();
      expect(w.executed).toHaveLength(0);
      if (restore) expect(w.live("edge").SessionHours).toBe(edge.params.SessionHours);
    },
  );

  it("refuses a previously authorized signed tuple throughout signed decommission without changing its record", async () => {
    const { w, call } = await installed();
    const { record, intent, input, request } = approvedSetting(w);
    const retirement = w.L.put(
      "install.decommission",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        reason: "retire",
        not_before: iso(w.L.t),
        expires: iso(w.L.t + 5 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    for (const time of [retirement.lm + 4 * DAY, retirement.lm + 5 * DAY + MIN]) {
      expect(await call(request, time)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
      });
      expect(
        deploymentApproval(
          input(),
          { early: time, late: time },
          record.body_sha256,
          request.request.intent_hashes,
          intent,
        ),
      ).toBeNull();
      expect(w.executed).toHaveLength(0);
      expect(w.requests.filter(({ path }) => path.includes("/wardensec-applier/invocations"))).toEqual([]);
    }
    expect(w.L.hub.some(({ bytes }) => bytes !== null && Buffer.from(bytes).equals(record.raw))).toBe(true);
  });

  // setup records the estate binding from this answer, and refresh rolls back to its previous adoption.
  it("answers status with the install's id and the adopted release, by name and floor", async () => {
    const { w, call } = await installed();
    expect(await call({ op: "status" })).toEqual({
      ok: true,
      op: "status",
      mode: "post_genesis",
      genesis_hash: w.L.genesisHash,
      install_id: "abcd2345",
      adopted: {
        release_sha256: w.rel.sha,
        version: w.rel.m.release,
        seq: w.rel.m.seq,
        rollback_floor: w.rel.m.rollback_floor,
      },
      previous_adopted: null,
    });
  });

  it("plans with the index chain setup stocked when it has stored none", async () => {
    const w = new HeadWorld();
    w.stack("hub", startingValues("hub", { ProxiedRegions: "eu-west-1" }));
    w.genesis();
    const r = (await invokeGate(
      { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-hub", keeper_params: {} },
      CONTEXT,
      ENV,
      { transport: w.transport, allowTestRoots: true, builtInRoot: FIXTURE_ROOT_1, now: () => w.L.t + MIN },
    )) as GateResponse;
    expect(r).toMatchObject({ ok: true, op: "plan", plan: { change_set_arn: null } });
    expect(w.release.objects.some((o) => o.key === "index/00000001.txt")).toBe(true);
    expect(w.operations()).not.toContain("CreateChangeSet");
  });

  it("refuses a plan of another release before it reads a template or makes a change set", async () => {
    const { w, call } = await installed();
    const before = w.changeSets.size;
    const r = await call({
      op: "plan",
      release_sha256: "9".repeat(64),
      index_chain: [],
      stack: "wardensec-hub",
      keeper_params: {},
    });
    expect(r).toMatchObject({ ok: false, op: "plan", refusals: [{ code: "GATE_OP_UNAVAILABLE" }] });
    expect(w.changeSets.size).toBe(before);
  });

  // This test's subject changed: before genesis the head plans inside its bootstrap window only
  // (src/setup/walk.bootstrap.test.ts); an estate with no gate stack to read has no open window.
  it("before genesis with no bootstrap window open plans and applies nothing", async () => {
    const w = new HeadWorld();
    w.stack("hub", startingValues("hub"));
    const r = (await invokeGate(
      { op: "plan", release_sha256: w.rel.sha, index_chain: w.indexChain, stack: "wardensec-hub", keeper_params: {} },
      CONTEXT,
      ENV,
      { transport: w.transport, allowTestRoots: true, builtInRoot: FIXTURE_ROOT_1 },
    )) as GateResponse;
    expect(r).toMatchObject({ ok: false, op: "plan", refusals: [{ code: "GATE_BOOTSTRAP_CLOSED" }] });
    expect(w.operations().filter((o) => o === "CreateChangeSet")).toEqual([]);
  });
});

const globalStackName = "wardensec-hub-global";
const stageGlobal = (w: HeadWorld, value: string) => {
  w.stack("hubGlobal", startingValues("hubGlobal", { HubRegion: REGION, ReconHubRegion: value }));
  const global = w.stacks.get(globalStackName);
  const bytes = w.rel.contents.get(`${globalStackName}.yaml`);
  if (global === undefined || bytes === undefined) throw new Error("missing signed A07 fixture");
  global.region = "us-east-1";
  global.id = global.id.replace(`:${REGION}:`, ":us-east-1:");
  global.tags = { "wardensec:install": INSTALL };
  global.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
  global.template = Buffer.from(bytes).toString("utf8");
  return global;
};

async function wireIndependentSettings(
  w: HeadWorld,
  now: () => number,
  hooks?: {
    readonly transport?: HeadWorld["transport"];
    readonly claim?: (phase: "before" | "after") => void;
    readonly preserveGateZip?: boolean;
    readonly startRead?: () => void;
  },
) {
  const get = (key: string) => Promise.resolve(w.release.latest(key)?.body ?? null);
  const paramsSha = w.rel.m.params_sha256;
  const bytes = w.rel.contents.get("params.json");
  if (!bytes) throw new Error("missing parameter manifest");
  const ledgerInput = () =>
    w.L.input({
      trust: {
        models: [],
        release: { release_sha256: w.rel.sha, kernel_sha256: "b".repeat(64), params_sha256: paramsSha },
        manifests: new Map([[paramsSha, bytes]]),
      },
    });
  const ledgerTime = () => w.L.now(now() - w.L.t);
  const run = () => fold(ledgerInput(), ledgerTime());
  const checked = await verifyStocked({ get }, w.rel.sha, FIXTURE_ROOT_1, true);
  if (!checked.ok) throw new Error(checked.detail);
  const published = checked.release;
  const scope = { account: ACCOUNT, region: REGION, installId: INSTALL };
  const cfnIn = (region: string) =>
    cloudFormationClient({
      region,
      transport: hooks?.transport ?? w.transport,
      credentials: () => ({ accessKeyId: "ApplierFixture", secretAccessKey: "fixture-key" }),
    });
  for (const stack of ["gate", "hub", "edge"] as const) {
    const name = GATE_STACK_NAMES[stack];
    const live = w.stacks.get(name);
    const source = w.rel.contents.get(`${name}.yaml`);
    if (!live || !source) continue;
    live.template = Buffer.from(source).toString("utf8");
    live.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
    if (stack === "gate") {
      if (!hooks?.preserveGateZip) live.params.GateZipSha256 = w.rel.m.files["wardensec-gate.zip"]?.sha256 ?? "";
    } else {
      live.params.Release = published.text.release;
      if (stack === "edge") {
        live.params.SignerSignedKey = `code/${sha("signed archive fixture")}`;
        live.params.SignerCodeVersion = "protected-fixture-version";
      }
    }
  }
  const pinned = (name: string, digest: string) => {
    const source = w.rel.contents.get(name);
    if (!source) return null;
    const held = deploymentTemplateLocation({
      account: ACCOUNT,
      installId: INSTALL,
      storeRegion: REGION,
      stack: name.slice(0, -5),
      sha256: digest,
      version: "",
    });
    const saved = w.release.latest(held.key);
    if (!saved) w.putBytes(w.release, held.key, Buffer.from(source));
    return w.release.latest(held.key) ?? null;
  };
  const claimed = new Set<string>();
  const claimObjects = new Map<string, Buffer>();
  let approvalForRequest: string | undefined;
  const attempts = new Map<string, Uint8Array>();
  let fresh: string | undefined;
  let hashes: readonly string[] = [];
  let lastDispatch: { resource: string; token: string } | undefined;
  let denied: Denial | undefined;
  async function close(intent: DeploymentIntent, code: ClosingCode): Promise<never> {
    if (!approvalForRequest) throw Error("missing approval");
    await sealApproval(
      approvalForRequest,
      deploymentIntentSha256(intent),
      code,
      hashes,
      fresh,
      now(),
      (key) => Promise.resolve(w.evidence.objects.get(key) ?? claimObjects.get(key) ?? null),
      (key, body) => {
        if (!w.evidence.objects.has(key)) w.evidence.objects.set(key, body);
        return Promise.resolve();
      },
      denied,
    );
    throw new Error(code);
  }
  const claim = deploymentClaim({
    fresh: (hash) => {
      fresh = hash;
    },
    journalBucket: "fixture-journal",
    approvalFor: () => approvalForRequest,
    ...(hooks?.startRead
      ? {
          recovery: {
            read: (key: string) => Promise.resolve(claimObjects.get(key) ?? null),
            legacyBlocks: () => Promise.resolve(false),
          },
        }
      : {}),
    async startingStateSha256(intent) {
      hooks?.startRead?.();
      const before = await readStartingState(cfnIn(intent.region), intent);
      return before ? startingStateSha256(before) : null;
    },
    s3: {
      putObjectIfAbsent(_bucket, key, body) {
        if (claimed.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
        hooks?.claim?.("before");
        claimed.add(key);
        claimObjects.set(key, Buffer.from(body));
        hooks?.claim?.("after");
        return Promise.resolve({ ok: true, versionId: "fixture-attempt", etag: null, date: null });
      },
    },
  });
  w.functions.set("wardensec-applier", (request) => {
    fresh = undefined;
    lastDispatch = undefined;
    denied = undefined;
    hashes = (request as { intent_hashes?: string[] }).intent_hashes ?? [];
    approvalForRequest = (request as { approval_sha256?: string }).approval_sha256;
    if (approvalForRequest && w.evidence.objects.has(closureKey(approvalForRequest))) {
      const held = JSON.parse(String(w.evidence.objects.get(closureKey(approvalForRequest))));
      return Promise.resolve({ ok: false, code: held.code });
    }
    return applyDeploymentRequest(
      {
        account: ACCOUNT,
        installId: INSTALL,
        accountRole: async () => "standalone",
        closeApproval: close,
        bindScope: (approval, decision) => {
          if (!decision.scopes) throw Error("missing signed scope");
          w.evidence.index(approval, hashes, decision.scopes);
          return Promise.resolve(true);
        },
        readLedger: async () => ({ input: ledgerInput(), now: ledgerTime() }),
        returns: UNREAD_RETURNS,
        verifiedRelease: async (digest) => (digest === w.rel.sha ? published : null),
        template(name, digest) {
          const held = pinned(name, digest);
          return Promise.resolve(held === null ? null : { bytes: held.body, version: held.versionId });
        },
        verifiedCode(intent) {
          // The focused archive tests supply the store and signing job. This estate uses the signed release's file lines.
          const result: Record<string, string> = {};
          for (const id of Object.keys(intent.code)) {
            const name =
              id === "FenceWriterFunction"
                ? "wardensec-fence-writer.zip"
                : intent.target.name === GATE_STACK_NAMES.gate
                  ? "wardensec-gate.zip"
                  : intent.target.name === GATE_STACK_NAMES.edge
                    ? "wardensec-signer.zip"
                    : id === "NotaryFunction"
                      ? "wardensec-notary.zip"
                      : id === "ChecksFunction"
                        ? "wardensec-checks.zip"
                        : "wardensec-advisories.zip";
            const file = published.text.files.find((entry) => entry.name === name);
            if (!file) return Promise.resolve(null);
            result[id] = file.sha256;
          }
          return Promise.resolve(result);
        },
        async settingsMatch(intent, template, changes) {
          const before = await readStartingState(cfnIn(intent.region), intent);
          return before !== null && settingMatches(before, intent, sha(canonicalJson(template)), changes);
        },
        async policySettingsMatch(intent, template, changes) {
          const before = await readStartingState(cfnIn(intent.region), intent);
          return before !== null && policySettingMatches(before, intent, sha(canonicalJson(template)), changes);
        },
        async channelSettingsMatch(intent, template, settings) {
          const before = await readStartingState(cfnIn(intent.region), intent);
          if (!before || before.stack_id === null) return false;
          const draft = channelSlots(settings.channels, before.parameters, settings.addresses, settings.webhookHosts);
          return (
            draft !== null &&
            (settings.mayRemove || retainsChannelSlots(before.parameters, draft.values)) &&
            canon(draft.placements) === canon(settings.placements) &&
            policySettingMatches(before, intent, sha(canonicalJson(template)), draft.values)
          );
        },
        async pagerRefusal(intent) {
          const before = w.live("hub");
          const reason = await pagerRemoval(before, intent.parameters, () =>
            Promise.resolve(
              new Set(
                w.pagerSubscriptions
                  .filter((subscription) => subscription.confirmed)
                  .map(({ protocol, endpoint }) => `${protocol}:${endpoint}`),
              ),
            ),
          );
          return reason === "last"
            ? "APPLIER_PAGER_ROUTE_REQUIRED"
            : reason === "unread"
              ? "APPLIER_PAGER_ROUTE_UNREAD"
              : null;
        },
        claim,
        readSettled(intent, hash, verified) {
          const receipt = attempts.get(hash);
          const file = verified.text.canon.find(({ name }) => name === `${intent.target.name}.yaml`);
          if (!receipt || !file) return Promise.resolve(null);
          return settledDeployment(cfnIn(intent.region), intent, receipt, file.sha256).catch(
            () => "unsettled" as const,
          );
        },
        apply(intent, template, stillApproved, approval) {
          const file = published.text.files.find(({ name }) => name === template.file);
          const digest = published.text.canon.find(({ name }) => name === template.file);
          const held = pinned(template.file, intent.template_sha256);
          if (!file || !digest || !held) return Promise.resolve("refused");
          if (approval.channelSettings !== undefined) {
            const changes = (
              [
                ["AlertTopicSubscriptions", "AlertChannelSubscription", 4],
                ["NoticeTopicSubscriptions", "NoticeChannelSubscription", 8],
              ] as const
            ).flatMap(([name, logical, count]) => {
              const before = (w.live("hub")[name] ?? "").split(",");
              const after = (intent.parameters[name] ?? "").split(",");
              return Array.from({ length: count }, (_, i) => i).flatMap((i) => {
                const old = before[i] ?? "";
                const next = after[i] ?? "";
                return old === next
                  ? []
                  : [
                      {
                        action: old === "" ? "Add" : next === "" ? "Remove" : "Modify",
                        id: `${logical}${i + 1}`,
                        type: "AWS::SNS::Subscription",
                        replacement: old && next ? "True" : "",
                      },
                    ];
              });
            });
            w.changesOf.set("wardensec-hub", changes);
          }
          const cfn = cfnIn(intent.region);
          return applyVerifiedStack(
            {
              reviewedWebhookHosts: approval.channelSettings?.webhookHosts,
              cfn: applierStackPort(cfn),
              clock: { now: Date.now, sleep: () => Promise.resolve() },
              artifactRegion: REGION,
              stillApproved,
              async execute(arn) {
                const described = await cfn.describeChangeSet(arn, null);
                if (!approvalForRequest) throw Error("missing signed request");
                const token = submissionToken(approvalForRequest, intent);
                lastDispatch = { token, resource: described.stackId };
                const hash = deploymentIntentSha256(intent);
                const after = startingStateSha256({
                  stack_id: described.stackId,
                  template_sha256: digest.sha256,
                  parameters: intent.parameters,
                });
                attempts.set(hash, deploymentAttempt(described.stackId, token, after));
                claimObjects.set(
                  outcomeAttemptKey(approvalForRequest, hash),
                  recordedAttempt(
                    outcomeBytes(approvalForRequest, intent, 1, described.stackId, token, digest.sha256),
                    { operation: "ExecuteChangeSet", stack: described.stackId, token, changeSet: arn },
                  ),
                );
                w.evidence.index(approvalForRequest, hashes);
                await executeApprovedChangeSet(
                  () => cfn.executeChangeSet(arn, token, described.stackId),
                  stillApproved,
                );
              },
            },
            intent,
            { file, canon: digest, bytes: held.body, version: held.versionId },
            (JSON.parse(Buffer.from(bytes).toString()).never_replace[template.file] ?? []) as string[],
          ).then((done) => (done === "undeclared" ? close(intent, "APPLIER_CHANGE_SET_REFUSED") : done));
        },
      },
      request,
    ).catch(async (error: unknown) => {
      if (error instanceof StackSendDeclined && approvalForRequest) {
        const tuple = readDeploymentIntent((request as { intent: string }).intent);
        if (tuple && lastDispatch && fresh === deploymentIntentSha256(tuple))
          denied =
            dispatchDenial(error.rejection, "ExecuteChangeSet", lastDispatch.resource, lastDispatch.token) ?? undefined;
        if (!denied) return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
        if (tuple) await close(tuple, "APPLIER_CHANGE_SET_FAILED").catch(() => undefined);
      }
      return {
        ok: false,
        code:
          error instanceof StackSendDeclined
            ? "APPLIER_CHANGE_SET_FAILED"
            : error instanceof Error && error.message.startsWith("APPLIER_")
              ? error.message
              : "APPLIER_EVIDENCE_UNREAD",
      };
    });
  });
  async function reviewDeploymentSetting(setting: NonNullable<ReturnType<typeof readInstallParams>>) {
    const stack = setting.changes[0]?.stack;
    const source = stack === undefined ? undefined : w.rel.contents.get(STACK_TEMPLATES[stack]);
    if (!source) return null;
    const held = await reviewStackSetting(cfnIn(REGION), scope, published, setting, source);
    if (held === null || !setting.changes.some(({ name }) => name === "ReconEnabled")) return held;
    const staged = w.stacks.get(GATE_STACK_NAMES.hubGlobal);
    const bytes = w.rel.contents.get(STACK_TEMPLATES.hubGlobal);
    if (!staged?.role || !bytes) return null;
    const pair = planGlobalRecon(
      scope,
      published,
      bytes,
      {
        id: staged.id,
        status: staged.status,
        role: staged.role,
        install: staged.tags?.["wardensec:install"] ?? "",
        params: staged.params,
      },
      held.parameters.ReconEnabled === "yes" ? REGION : "",
    );
    return pair === null ? null : [held, pair];
  }
  return { run, reviewDeploymentSetting, published, cfn: cfnIn(REGION), scope, claimed, attempts };
}

async function seeDraft(
  w: HeadWorld,
  state: ReturnType<typeof fold>,
  kind: string,
  cls: string,
  fields: Record<string, Json>,
  label: string,
): Promise<void> {
  const draft = draftAuthority(
    state,
    { kind, cls, fields: canon(fields), note: "Review deployment", actor: w.k.keeper },
    new Date(w.L.t),
  );
  if (!draft.ok) throw new Error(`${kind} draft: ${draft.refusal}`);
  const link = new URL(signLink("sign.wardensec.example.com", draft.draft, null));
  const tab = await openDraftWarrant(link.hash.slice(1), w.L.instance);
  expect(
    tab.sections()[0]?.rows.some(([shown]) => shown === label),
    tab.lede.textContent,
  ).toBe(true);
  expect(tab.button("Sign with your passkey"), kind).toBeDefined();
}

async function signReviewedRegions(
  w: HeadWorld,
  settings: Awaited<ReturnType<typeof wireIndependentSettings>>,
  regions: readonly string[],
) {
  const verdict = computePolicyEffect(
    settings.run(),
    {
      change: { key: "scope.regions", op: "set", value: { mode: "only", regions: [...regions] } },
      expires: null,
      ceiling: null,
      basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 },
    },
    new Date(w.L.t),
  );
  if (!verdict.ok) throw new Error(verdict.refusal);
  const template = w.rel.contents.get(STACK_TEMPLATES.hub);
  if (!template) throw new Error("missing Hub template");
  const global = w.stacks.get(globalStackName);
  const globalBytes = w.rel.contents.get(STACK_TEMPLATES.hubGlobal);
  const review = await reviewRegionPolicy(
    settings.cfn,
    settings.scope,
    settings.published,
    template,
    verdict.effect,
    ["us-east-1", "eu-central-1", REGION],
    global?.role && globalBytes
      ? {
          template: globalBytes,
          stack: {
            id: global.id,
            status: global.status,
            role: global.role,
            install: global.tags?.["wardensec:install"] ?? "",
            params: global.params,
          },
        }
      : undefined,
  );
  if (review === null) throw new Error("missing signed Region review");
  const fields = {
    ...verdict.effect.fields,
    reason: "Test Region scope.",
    stack_deployment: review,
  };
  await seeDraft(w, settings.run(), "policy.change", verdict.effect.class, fields, "Stack changes on approval");
  const change = w.L.put("policy.change", w.k.keeper, fields, { key: w.k });
  w.syncLedger();
  return change;
}

async function signReviewedRecon(
  w: HeadWorld,
  settings: Awaited<ReturnType<typeof wireIndependentSettings>>,
  before: string,
  after: string,
  nonce?: string,
) {
  const fields = {
    release_sha256: w.rel.sha,
    changes: [
      {
        stack: "hub",
        name: "ReconEnabled",
        before_sha256: sha(before),
        after_sha256: sha(after),
        shown: after,
        effect: "widens",
      },
    ],
    expires: null,
  };
  const proposal = readInstallParams(fields);
  if (!proposal) throw new Error("missing management-read proposal");
  const planned = await settings.reviewDeploymentSetting(proposal);
  if (!planned || "target" in planned) throw new Error("missing exact paired plan");
  const record = w.L.put(
    "install.params",
    w.k.keeper,
    {
      ...fields,
      deployment_intents: planned as unknown as Json,
      deployment_intents_sha256: deploymentIntentSetSha256(planned.map(deploymentIntentSha256)),
    },
    { key: w.k, ...(nonce ? { header: { nonce } } : {}) },
  );
  const draftFields = Object.fromEntries(
    Object.entries(record.body).filter(([field]) => !(HEADER_FIELDS as readonly string[]).includes(field)),
  );
  await seeDraft(w, settings.run(), "install.params", "root", draftFields, "Exact deployment plans");
  w.changesOf.set(GATE_STACK_NAMES.hub, [
    { action: after === "yes" ? "Add" : "Remove", id: "HubTrailRecon", type: "AWS::Events::Rule", replacement: "" },
  ]);
  w.syncLedger();
  return record;
}

describe("the signed A07 management-read route", () => {
  const name = globalStackName;
  const stage = stageGlobal;
  const changed = (w: HeadWorld, action: string) =>
    w.changesOf.set(name, [{ action, id: "HubTrailGlobalRecon", type: "AWS::Events::Rule", replacement: "" }]);

  it("reconciles effective signed hub opt-in and opt-out on the staged global stack UUID", async () => {
    const { w, call } = await installed({ world: (world) => stage(world, "") });
    const global = w.stacks.get(name);
    if (global === undefined) throw new Error("missing test stack");
    const id = global.id;
    let at = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => at);
    const enabled = await signReviewedRecon(w, settings, "no", "yes");
    at = enabled.lm + 4 * DAY;
    changed(w, "Add");
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    expect(w.live("hub").ReconEnabled).toBe("yes");
    expect(global.params.ReconHubRegion).toBe(REGION);
    expect(w.executed.filter((row) => row.stack === name).map(({ stackId }) => stackId)).toEqual([id]);

    w.L.t = at + HOUR;
    const disabled = await signReviewedRecon(w, settings, "yes", "no");
    at = disabled.lm + 4 * DAY;
    changed(w, "Remove");
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    expect(w.live("hub").ReconEnabled).toBe("no");
    expect(global.params.ReconHubRegion).toBe("");
    expect(w.executed.filter((row) => row.stack === name).map(({ stackId }) => stackId)).toEqual([id, id]);
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: disabled.body_sha256, outcome: "applied" });
    global.tags = {};
    await call({ op: "reconcile" }, at + HOUR);
    expect(journalOf(w)?.records).not.toContainEqual({ record_sha256: disabled.body_sha256, outcome: "applied" });
    w.stacks.delete(name);
    await call({ op: "reconcile" }, at + 2 * HOUR);
    expect(journalOf(w)?.records).not.toContainEqual({ record_sha256: disabled.body_sha256, outcome: "applied" });
  }, 120_000);

  it.each([false, true])(
    "seals a terminal hub failure before publishing or admitting its paired global change (ECS %s)",
    async (ecs) => {
      const { w, call } = await installed({ ecs, world: (world) => stage(world, "") });
      let at = w.L.t + MIN,
        drop = true,
        token = "";
      const settings = await wireIndependentSettings(w, () => at, {
        transport: (req) => {
          const form = new URLSearchParams(req.body.toString());
          if (drop && form.get("Action") === "ExecuteChangeSet") {
            token = form.get("ClientRequestToken") ?? "";
            return Promise.reject(Error("lost response"));
          }
          return w.transport(req);
        },
      });
      const approval = await signReviewedRecon(w, settings, "no", "yes");
      const hash = approval.body_sha256;
      const intents = JSON.parse(approval.body_c14n).deployment_intents as DeploymentIntent[];
      const first = intents.find((i) => i.target.name === GATE_STACK_NAMES.hub);
      const sibling = intents.find((i) => i.target.name === name);
      if (!first || !sibling) throw Error("missing signed pair");
      const submit = w.functions.get("wardensec-applier");
      if (!submit) throw Error("missing installed writer");
      at = approval.lm + 4 * DAY;
      const req = (intent: DeploymentIntent) => ({
        op: "apply",
        approval_sha256: hash,
        intent: canon(intent),
        intent_hashes: intents.map(deploymentIntentSha256),
      });
      expect(await submit(req(first))).toMatchObject({ ok: false });
      expect(token).toBe(submissionToken(hash, first));
      const stackId = w.stacks.get(first.target.name)?.id;
      if (!stackId) throw Error("missing physical hub");
      w.evidence.record(hash, canon(first), { stackId, token });
      w.evidence.terminal.set(hash, "UPDATE_FAILED");
      drop = false;
      changed(w, "Add");
      const row = () => journalOf(w)?.records.find((r) => r.record_sha256 === hash);
      const ring = () => call({ op: "reconcile" }, at);
      w.evidence.writerBusy = true;
      await ring();
      expect(row()).toBeUndefined();
      expect(w.evidence.objects.has(closureKey(hash))).toBe(false);
      w.evidence.writerBusy = false;
      w.evidence.closureWriteFails = true;
      await ring();
      expect(row()).toBeUndefined();
      expect(w.evidence.objects.has(closureKey(hash))).toBe(false);
      expect(w.executed).toHaveLength(0);
      w.evidence.closureWriteFails = false;
      await ring();
      expect(row()).toMatchObject({ outcome: "refused", refusal: "GATE_CHANGE_SET_FAILED" });
      expect(JSON.parse(String(w.evidence.objects.get(closureKey(hash))))).toMatchObject({
        approval: hash,
        refusing: deploymentIntentSha256(first),
        intents: {
          [deploymentIntentSha256(first)]: { state: "attempted", token },
          [deploymentIntentSha256(sibling)]: { state: "unsent" },
        },
      });
      expect(await submit(req(sibling))).toMatchObject({ ok: false });
      expect(await call({ op: "deploy", request: req(sibling) }, at)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_PLAN_STALE" }],
      });
      expect(w.executed).toHaveLength(0);
      const nonce = row()?.retry_nonce;
      if (!nonce) throw Error("missing refusal nonce");
      w.evidence.unread = (i) => deploymentIntentSha256(i) === deploymentIntentSha256(first);
      await ring();
      expect(row()).toBeUndefined(); // An unsent sibling cannot republish the hub's failure.
      w.evidence.unread = () => false;
      await ring();
      expect(row()).toMatchObject({ refusal: "GATE_CHANGE_SET_FAILED", retry_nonce: nonce });
      w.L.t = at + HOUR;
      const next = await signReviewedRecon(w, settings, "no", "yes", nonce);
      at = next.lm + 4 * DAY;
      await ring();
      expect(journalOf(w)?.records).toContainEqual({ record_sha256: next.body_sha256, outcome: "applied" });
      expect(w.live("hubGlobal").ReconHubRegion).toBe(REGION);
    },
  );

  it("reports unsigned management-read settings without applying an unsigned restoration", async () => {
    const { w, call } = await installed({
      hub: { ReconEnabled: "yes" },
      snapshot: (params) => params.filter((p) => (p as { name?: string }).name !== "ReconEnabled"),
      world: (world) => stage(world, REGION),
    });
    changed(w, "Remove");
    expect((await call({ op: "reconcile" })).ok).toBe(true);
    expect(w.live("hub").ReconEnabled).toBe("yes");
    expect(w.live("hubGlobal").ReconHubRegion).toBe(REGION);
    expect(w.executed).toEqual([]);
  });

  it("does not re-enable the route while an authorized retirement is in force", async () => {
    const { w, call } = await installed({ hub: { ReconEnabled: "yes" }, world: (world) => stage(world, REGION) });
    const retirement = w.L.put(
      "install.decommission",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        reason: "retire",
        not_before: iso(w.L.t),
        expires: iso(w.L.t + 5 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    const at = retirement.lm + 4 * DAY;
    changed(w, "Remove");
    const before = w.executed.length;
    for (const time of [at, at + 20 * MIN]) {
      expect(await call({ op: "reconcile" }, time)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
      });
      expect(w.executed).toHaveLength(before);
    }
  });

  it("removes the staged global route only after the Region scope signs its exact tuple", async () => {
    const { w, call } = await installed({
      signHub: true,
      hub: { ReconEnabled: "yes" },
      world: (world) => stage(world, REGION),
    });
    let at = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => at);
    changed(w, "Remove");
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    expect(w.live("hubGlobal").ReconHubRegion).toBe(REGION);
    const scope = await signReviewedRegions(w, settings, [REGION]);
    at = scope.lm + 4 * DAY;
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    expect(w.live("hubGlobal").ReconHubRegion).toBe("");
    expect(w.executed.some((change) => change.stack === name)).toBe(true);
  });

  it("holds a foreign template, and never creates A07 if the stack is missing", async () => {
    const { w, call } = await installed({
      hub: { ReconEnabled: "yes" },
      world: (world) => {
        const global = stage(world, "");
        global.processedTemplate = global.template?.replace("Warden global watchers", "foreign watchers");
      },
    });
    changed(w, "Add");
    expect((await call({ op: "reconcile" })).ok).toBe(true);
    expect(w.executed.filter((row) => row.stack === name)).toEqual([]);
    w.stacks.delete(name);
    expect((await call({ op: "reconcile" }, w.L.t + HOUR)).ok).toBe(true);
    expect(w.stacks.has(name)).toBe(false);
  });
});

describe("the bell, wired", () => {
  it("applies signed alert slots with proved openings and keeps addresses out of the keeper record", async () => {
    const { w, call } = await installed();
    let at = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => at);
    const addresses = ["new-alert@example.test", "new-notice@example.test"];
    const openings = addresses.map((address, index) => ({
      address,
      channel_id: `C-0000000${index + 1}`,
      nonce: "c".repeat(32),
    }));
    const channels = openings.map(({ channel_id, nonce, address }, index) => ({
      channel_id,
      kind: "email",
      role: index === 0 ? "alarm" : "notice",
      fp: channelFingerprint(channel_id, nonce, address),
      ...(index === 1 ? { keeper_id: w.k.keeper } : {}),
    }));
    const template = w.rel.contents.get("wardensec-hub.yaml");
    if (!template) throw new Error("missing Hub template");
    const deployment = await reviewChannelDeployment(
      settings.cfn,
      settings.scope,
      settings.run(),
      settings.published,
      template,
      canon({ channels }),
      openings,
      null,
    );
    if (!deployment) throw new Error("missing alert review");
    const record = w.L.put(
      "witness.channels",
      w.k.keeper,
      { channels, channel_deployment: deployment as unknown as Json },
      { key: w.k },
    );
    for (const address of addresses) expect(record.body_c14n).not.toContain(address);
    w.syncLedger();
    at = record.lm + 4 * DAY;
    await call({ op: "reconcile" }, at);
    expect(w.executed).toEqual([]);
    w.putBytes(w.release, doorKey(record.body_sha256), Buffer.from(openingBytes({ v: 1, openings })));
    w.changesOf.set("wardensec-hub", [
      { action: "Add", id: "AlertChannelSubscription1", type: "AWS::SNS::Subscription", replacement: "" },
      { action: "Add", id: "NoticeChannelSubscription1", type: "AWS::SNS::Subscription", replacement: "" },
    ]);
    at += MIN;
    expect(await call({ op: "reconcile" }, at)).toMatchObject({ ok: true });
    expect(w.live("hub")).toMatchObject({
      AlertTopicSubscriptions: addresses[0],
      NoticeTopicSubscriptions: addresses[1],
    });
    expect(w.executed.map(({ name }) => name)).toEqual([expect.stringMatching(/^wd-applier-/)]);
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: record.body_sha256, outcome: "applied" });
    const sent = w.requests.find(
      ({ path, body }) => path.includes("wardensec-applier/invocations") && JSON.parse(body.toString()).op === "apply",
    );
    if (!sent) throw new Error("the applier received no signed alert request");
    const request = JSON.parse(sent.body.toString());
    await expect(
      w.functions.get("wardensec-applier")?.({
        ...request,
        channel_openings: [{ ...openings[0], address: "different@example.test" }, openings[1]],
      }),
    ).resolves.toEqual({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    expect(w.executed).toHaveLength(1);
  });

  it.each([false, true])("keeps a signed model grant inert (ECS %s)", async (ecs) => {
    const hub = { AgentModelArns: "", AgentRoutedModelArns: "" };
    const { w, call } = await installed({ ecs, hub });
    expect((await call({ op: "reconcile" })).ok).toBe(true);
    const record = signPolicy(w.L, w.k, {
      key: "agents.models",
      op: "set",
      subject: "lead",
      value: "eu.anthropic.claude-opus-5-5",
    });
    w.syncLedger();
    const at = record.lm + 4 * DAY;
    expect(fold(w.L.input(), { early: at, late: at }).policy["agents.models"]).toMatchObject({
      lead: "eu.anthropic.claude-opus-5-5",
    });
    const from = w.requests.length;
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    for (const req of w.requests.slice(from)) {
      const action = new URLSearchParams(req.body.toString("utf8")).get("Action") ?? "";
      expect(action).not.toMatch(/^(Create|Execute)ChangeSet$/);
      if (/^(iam|ec2)[.]/.test(req.host)) expect(action).toMatch(/^(Get|List|Describe)/);
    }
    expect(w.live("hub")).toMatchObject(hub);
  });

  it("previews the old model parameters and holds their removal for a signed deployment", async () => {
    const { w, call } = await installed({
      hub: { AgentModelArns: "arn:aws:bedrock:eu-west-1::foundation-model/m", AgentRoutedModelArns: "" },
    });
    const removals = [
      { action: "Remove", id: "AgentInvokeRole", type: "AWS::IAM::Role", replacement: "False" },
      { action: "Remove", id: "AgentInvokeBoundary", type: "AWS::IAM::ManagedPolicy", replacement: "False" },
      { action: "Remove", id: "BedrockRuntimeEndpoint", type: "AWS::EC2::VPCEndpoint", replacement: "False" },
    ];
    w.changesOf.set("wardensec-hub", removals);
    const preview = await call({
      op: "plan",
      stack: "wardensec-hub",
      release_sha256: w.rel.sha,
      index_chain: [],
      keeper_params: {},
      preview: true,
    });
    if (!preview.ok || preview.op !== "plan") throw new Error(JSON.stringify(preview));
    expect(preview.plan.change_set_arn).toBeNull();
    expect(preview.plan.refusals).toContainEqual(expect.objectContaining({ code: "GATE_EXECUTE_PENDING" }));
    expect(w.live("hub").AgentModelArns).not.toBe("");
    expect((await call({ op: "reconcile" })).ok).toBe(true);
    expect(w.live("hub").AgentModelArns).not.toBe("");
    expect(w.operations()).not.toContain("CreateChangeSet");
    const executed = w.executed.length;
    expect((await call({ op: "reconcile" }, w.L.t + HOUR)).ok).toBe(true);
    expect(w.executed.length).toBe(executed);
  });

  it("plans, applies and journals a signed scope.regions change", async () => {
    const { w, call } = await installed({ signHub: true });
    let at = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => at);
    const change = await signReviewedRegions(w, settings, ["eu-central-1", REGION]);
    at = change.lm + 13 * HOUR;
    const r = await call({ op: "reconcile" }, at);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    const hub = w.executed.filter((c) => c.stack === "wardensec-hub").pop();
    expect(hub?.params.ProxiedRegions).toBe("eu-central-1,eu-west-1");
    expect(w.live("hub").ProxiedRegions).toBe("eu-central-1,eu-west-1");
    const journal = journalOf(w);
    expect(journal?.seq).toBe(r.seq);
    expect(journal?.records).toContainEqual({ record_sha256: change.body_sha256, outcome: "applied" });
    expect(hub?.name).toMatch(/^wd-applier-/);
  });

  it.each([
    ["no", "yes"],
    ["yes", "no"],
  ])(
    "reconciles signed management-read consent %s to %s and holds drift for a fresh signed review",
    async (before, after) => {
      const { w, call } = await installed({
        hub: { ReconEnabled: before },
        world: (world) => {
          stageGlobal(world, before === "yes" ? REGION : "");
          world.changesOf.set(globalStackName, [
            {
              action: after === "yes" ? "Add" : "Remove",
              id: "HubTrailGlobalRecon",
              type: "AWS::Events::Rule",
              replacement: "",
            },
          ]);
        },
      });
      let at = w.L.t + MIN;
      const settings = await wireIndependentSettings(w, () => at);
      const record = await signReviewedRecon(w, settings, before, after);
      at = record.lm + MIN;
      expect((await call({ op: "reconcile" }, record.lm + MIN)).ok).toBe(true);
      expect(w.live("hub").ReconEnabled).toBe(before);
      at = record.lm + 4 * DAY;
      expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
      expect(w.live("hub").ReconEnabled).toBe(after);
      const writes = w.executed.length;
      w.live("hub").ReconEnabled = before;
      at += MIN;
      expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
      expect(w.live("hub").ReconEnabled).toBe(before);
      expect(w.executed).toHaveLength(writes);
    },
  );

  it("reports drift and leaves a restoration for a signed deployment", async () => {
    const { w, call } = await installed();
    await call({ op: "reconcile" });
    w.live("hub").EndpointSubnetIds = "subnet-0fffffffffffffff0";
    const before = w.executed.length;
    const r = await call({ op: "reconcile" }, w.L.t + 20 * MIN);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(r.notices).toContainEqual({ code: "GATE_DRIFT", detail: expect.stringContaining("hub.EndpointSubnetIds") });
    expect(w.live("hub").EndpointSubnetIds).toBe("subnet-0fffffffffffffff0");
    expect(w.executed).toHaveLength(before);
    // The count the drift alarm pages on, beside a line that names the parameter by the closed list only.
    expect(metric("ReconcileDrift")).toBeGreaterThan(0);
  });

  // The front door switch is the administrator's emergency stop: genesis's snapshot signed "yes", and the bell must
  // neither report the administrator's "no" as drift nor set "yes" back.
  it("leaves the administrator's front door switch where the administrator set it", async () => {
    const { w, call } = await installed();
    await call({ op: "reconcile" });
    expect(w.live("edge").EdgeEnabled).toBe("yes");
    w.live("edge").EdgeEnabled = "no";
    const r = await call({ op: "reconcile" }, w.L.t + 20 * MIN);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(JSON.stringify(r.notices)).not.toContain("EdgeEnabled");
    expect(w.live("edge").EdgeEnabled).toBe("no");
    expect(w.executed.filter((c) => c.stack === "wardensec-edge" && c.params.EdgeEnabled === "yes")).toEqual([]);
  });

  it("creates a signed invite's Cognito door user from the address the notary stored", async () => {
    const { w, call } = await installed();
    const address = "bo@example.com";
    const hmac = emailHmac(new Uint8Array(Buffer.from(PEOPLE_KEY, "hex")), address);
    const invite = w.L.put(
      "keeper.invite",
      w.k.keeper,
      { person: { keeper_id: keeperId(2), email_hmac: hmac, display: "Bo" }, expires: iso(w.L.t + 6 * DAY) },
      { key: w.k },
    );
    w.syncLedger();
    w.putBytes(w.release, doorKey(invite.body_sha256), Buffer.from(doorBytes(address)));
    // An invite is an access change: it takes effect after its lock.
    const r = await call({ op: "reconcile" }, invite.lm + 3 * DAY);
    expect(r.ok).toBe(true);
    expect(w.users.get(`wd-${keeperId(2).toLowerCase()}`)).toMatchObject({ address, status: "FORCE_CHANGE_PASSWORD" });
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: invite.body_sha256, outcome: "recorded" });
  });

  it("reports founding from the ledger and leaves the Gate stack untouched", async () => {
    const { w, call } = await installed();
    expect(w.live("gate").GenesisHash).toBe("");
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(await call({ op: "status" })).toMatchObject({ mode: "post_genesis", genesis_hash: w.L.genesisHash });
    const preview = await call({
      op: "plan",
      release_sha256: w.rel.sha,
      stack: "wardensec-gate",
      index_chain: [],
      keeper_params: {},
      preview: true,
    });
    expect(preview).toMatchObject({
      ok: true,
      plan: {
        change_set_arn: null,
        params: expect.arrayContaining([
          expect.objectContaining({
            name: "GenesisHash",
            value_sha256: sha(""),
          }),
        ]),
      },
    });
    expect(w.live("gate").GenesisHash).toBe("");
    expect(w.live("gate").AuthorityBucket).toBe(ENV.AUTHORITY_BUCKET);
    expect(w.executed.filter((change) => change.stack === "wardensec-gate")).toEqual([]);
  });

  // open item (runner/CARRY.md): on a real install the bell is passed pushStaged, so a signed channel's staged URL
  // reaches the one secret the scanner mounts.
  it("writes a signed Slack channel's staged URL to the push step's secret", async () => {
    const { w, call } = await installed();
    const slack = "https://hooks.slack.com/services/T000/B000/XXXX";
    const stage = w.L.put(
      "secret.stage",
      w.k.keeper,
      { secret: "notify_address", value_id: "v_0", fingerprint: sha(slack) },
      { key: w.k },
    );
    w.syncLedger();
    w.putBytes(w.release, doorKey(stage.body_sha256), Buffer.from(openingBytes({ v: 1, value: slack })));
    const r = await call({ op: "reconcile" }, stage.lm + 25 * HOUR);
    expect(r.ok).toBe(true);
    const held = JSON.parse(w.secrets.get("wardensec/abcd2345/push-staged") ?? "{}") as Record<string, string>;
    expect(held).toEqual({ notify_address: slack, webhook_signing_key: "" });
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: stage.body_sha256, outcome: "recorded" });
    expect(JSON.stringify(journalOf(w))).not.toContain(slack);
  });

  it("counts a bell that refuses under its own metric, for the presence alarm", async () => {
    const { w } = await installed();
    // The hub role's commitment tags cannot be read: the fold degrades and the bell applies nothing.
    w.requests.length = 0;
    const iamAnswer = w.transport;
    const failing = (req: Parameters<typeof iamAnswer>[0]) =>
      req.host === "iam.amazonaws.com" ? Promise.reject(new Error("network")) : iamAnswer(req);
    const r = (await invokeGate({ op: "reconcile" }, CONTEXT, ENV, {
      transport: failing,
      allowTestRoots: true,
      builtInRoot: FIXTURE_ROOT_1,
      now: () => w.L.t + MIN,
    })) as GateResponse;
    expect(r).toMatchObject({ ok: false, op: "reconcile", refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    expect(metric(GATE_BELL_REFUSED)).toBe(1);
  });
});

// A parameter a deriver owns is signed by its derivation, not by genesis's snapshot. A plan
// that is not the bell's (the sweep, setup's refresh, an Invoke of the gate) carries the derived value the bell
// applied; it never restores the snapshot's clear form over it.
// The member StackSet's targets are wardensec-org's MemberAccounts,
// and in an organisation that stack lives in the management account, which the hub's gate never reaches. There is no
// gate member StackSet port: widening is the administrator re-applying wardensec-org, the watcher's COVERAGE_GAP
// names an account it cannot read, and the bell never journals a scope.accounts change as applied when the stack its
// parameters land on is not here.
describe("a signed scope.accounts change and the org stack", () => {
  const MEMBER = "444455556666";
  // Widening is an access change: one keeper's record takes effect after its 24-hour lock.
  // A first generation enrols the hub alone (genesis carries the narrowed scope); the keepers then widen it.
  const HUB_ONLY = { mode: "only", accounts: [ACCOUNT] };
  const FIRST = [{ key: "scope.accounts", op: "set", value: HUB_ONLY }];
  const widen = (w: HeadWorld) => {
    const change = signPolicy(
      w.L,
      w.k,
      { key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT, MEMBER] } },
      {
        before: HUB_ONLY,
        scope: { hub_account_id: ACCOUNT, own_cluster_arn: null, held_accounts: [], held_clusters: [] },
      },
    );
    w.syncLedger();
    return change;
  };

  it("is refused GATE_ORG_ADMIN_ACT, never applied, where the org stack is the organization admin's", async () => {
    const { w, call } = await installed({ policy: FIRST });
    const change = widen(w);
    const r = await call({ op: "reconcile" }, change.lm + 25 * HOUR);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(journalOf(w)?.records).toContainEqual({
      record_sha256: change.body_sha256,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_ORG_ADMIN_ACT",
    });
    // Nothing was made for it: no org stack, and no change set anywhere names one.
    expect(w.executed.filter((c) => c.stack === "wardensec-org")).toEqual([]);
    expect(w.stacks.has("wardensec-org")).toBe(false);
  });

  // Where the org stack is in this account (one account, no organisation) the record goes to that stack's own plan, as
  // every other derived value does, and its outcome is that plan's. Today that plan refuses the org template's shape
  // (GATE_TEMPLATE_SHAPE: its SCP, RCP and StackSet resources), which the log carries as an open item.
  it("goes to the org stack's own plan where that stack is in this account, never to the admin's act", async () => {
    const { w, call } = await installed({ org: true, policy: FIRST });
    const change = widen(w);
    const r = await call({ op: "reconcile" }, change.lm + 25 * HOUR);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    const journal = journalOf(w);
    expect(journal?.plans.map((p) => p.stack)).toContain("org");
    const record = journal?.records.find((x) => x.record_sha256 === change.body_sha256);
    expect(record?.outcome === "refused" ? record.refusal : null).not.toBe("GATE_ORG_ADMIN_ACT");
  });
});

describe("a derived value the bell applied, under every other plan", () => {
  it("closes a lapsed GateBootstrap through the applier and preserves the live genesis hash", async () => {
    const { w, call } = await installed();
    w.live("gate").GenesisHash = w.L.genesisHash ?? "";
    expect((await call({ op: "reconcile" })).ok).toBe(true);
    const record = w.L.put(
      "install.params",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        changes: [
          {
            stack: "gate",
            name: "GateBootstrap",
            before_sha256: sha("no"),
            after_sha256: sha("yes"),
            shown: "yes",
            effect: "widens",
          },
        ],
        expires: iso(w.L.t + 30 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    w.live("gate").GateBootstrap = "yes";
    const after = await call({ op: "sweep" }, record.lm + 5 * DAY);
    if (!after.ok || after.op !== "sweep") throw new Error(JSON.stringify(after));
    expect(after.reverts).toEqual([{ stack: "gate", params: ["GateBootstrap"], plan_sha256: null, applied: true }]);
    expect(w.live("gate").GateBootstrap).toBe("no");
    expect(w.live("gate").GenesisHash).toBe(w.L.genesisHash);
    expect(w.executed.filter((c) => c.stack === "wardensec-gate")).toEqual([]);
    expect(w.requests.filter((req) => req.body.toString() === '{"op":"close-bootstrap"}')).toHaveLength(1);
  });

  it("keeps a signed Region scope when an operator asks Gate to plan and apply", async () => {
    const { w, call } = await installed({ signHub: true });
    let at = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => at);
    const change = await signReviewedRegions(w, settings, ["eu-central-1", REGION]);
    at = change.lm + 13 * HOUR;
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    expect(w.live("hub").ProxiedRegions).toBe("eu-central-1,eu-west-1");
    const planned = await call(
      { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-hub", keeper_params: {} },
      at + MIN,
    );
    if (!planned.ok || planned.op !== "plan") throw new Error(JSON.stringify(planned));
    expect(planned.plan.params.find((p) => p.name === "ProxiedRegions")).toMatchObject({
      source: "signed",
      value_sha256: sha("eu-central-1,eu-west-1"),
    });
    const applied = await call({ op: "apply", plan_sha256: planned.plan.plan_sha256 }, at + 2 * MIN);
    expect(applied).toMatchObject({ ok: false, op: "apply" });
    expect(w.live("hub").ProxiedRegions).toBe("eu-central-1,eu-west-1");
    // Asking for the snapshot's value back is not signed: the plan is blocked, never applied as signed.
    const back = await call(
      {
        op: "plan",
        release_sha256: w.rel.sha,
        index_chain: [],
        stack: "wardensec-hub",
        keeper_params: { ProxiedRegions: "eu-west-1" },
      },
      at + 3 * MIN,
    );
    if (!back.ok || back.op !== "plan") throw new Error(JSON.stringify(back));
    expect(back.plan.refusals).toContainEqual({
      code: "GATE_PARAM_UNSIGNED",
      detail: expect.stringContaining("ProxiedRegions"),
    });
    expect(await call({ op: "apply", plan_sha256: back.plan.plan_sha256 }, at + 4 * MIN)).toMatchObject({ ok: false });
    expect(w.live("hub").ProxiedRegions).toBe("eu-central-1,eu-west-1");
  });
});

describe("the hourly sweep, wired", () => {
  async function busyWriter() {
    const { w, call } = await installed();
    // The first plan released writer 1. Reconcile takes writer 2 just before the hourly sweep.
    const at = w.L.t + HOUR;
    w.release.clock = () => at - 2_000;
    w.release.put(sequenceKey("gate/writer/lease/", 2), JSON.stringify({ v: 1, k: 2, taken_ms: at - 2_000 }));
    const release = () => w.release.put(sequenceKey("gate/writer/released/", 2), JSON.stringify({ v: 1, k: 2 }));
    w.live("gate").GateBootstrap = "yes";
    lines.length = 0;
    return { w, call, at, release };
  }

  it("waits for the concurrent writer, then runs the hourly sweep exactly once without a refusal", async () => {
    const { w, call, at, release } = await busyWriter();
    let elapsed = 0;
    const result = await call({ op: "sweep" }, at, (ms) => {
      elapsed += ms;
      if (elapsed >= 31_000 && elapsed - ms < 31_000) release();
    });
    expect(elapsed).toBeGreaterThanOrEqual(31_000);
    expect(elapsed).toBeLessThan(40_000);
    expect(result).toMatchObject({ ok: true, reverts: [{ stack: "gate", applied: true }], issues: [] });
    expect(w.live("gate").GateBootstrap).toBe("no");
    expect(w.requests.filter((req) => req.body.toString() === '{"op":"close-bootstrap"}')).toHaveLength(1);
    expect(w.release.latest(sequenceKey("gate/writer/released/", 3))).toBeDefined();
    expect(metric(GATE_SWEEP_REFUSED)).toBe(0);
  });

  it("counts a stuck writer once after a bounded wait", async () => {
    const { w, call, at } = await busyWriter();
    let elapsed = 0;
    const sleep = (ms: number) => {
      elapsed += ms;
    };
    expect(await call({ op: "sweep" }, at, sleep)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_DEPLOY_WINDOW_BUSY" }],
    });
    expect(elapsed).toBeGreaterThan(90_000);
    expect(elapsed).toBeLessThanOrEqual(100_000);
    expect(w.live("gate").GateBootstrap).toBe("yes");
    expect(metric(GATE_SWEEP_REFUSED)).toBe(1);
  });

  it("refuses a busy writer without sleeping when the invocation has little time left", async () => {
    const { call, at } = await busyWriter();
    vi.spyOn(CONTEXT, "getRemainingTimeInMillis").mockReturnValue(5_000);
    const sleep = vi.fn();
    expect(await call({ op: "sweep" }, at, sleep)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_DEPLOY_WINDOW_BUSY" }],
    });
    expect(sleep).not.toHaveBeenCalled();
    expect(metric(GATE_SWEEP_REFUSED)).toBe(1);
  });

  it("checks expired lease intents again before retrying the writer", async () => {
    const { w, call, at, release } = await busyWriter();
    const sleep = vi.fn(() => {
      w.deployTags.set("wardensec:window:gate:00000000000000aa", `${Math.floor(at / 1000)}:${at}:attach:intent`);
      release();
    });
    expect(await call({ op: "sweep" }, at, sleep)).toMatchObject({
      ok: true,
      issues: [{ code: "GATE_DEPLOY_WINDOW_BUSY", detail: expect.stringContaining("Reconcile") }],
    });
    expect(sleep).toHaveBeenCalledTimes(1);
    expect(w.release.latest(sequenceKey("gate/writer/lease/", 3))).toBeUndefined();
    expect(metric(GATE_SWEEP_REFUSED)).toBe(1);
  });

  it.each(["frozen", "ambiguous"])("stops waiting when the deployment journal becomes %s", async (held) => {
    const { w, call, at, release } = await busyWriter();
    const sleep = vi.fn(() => {
      w.release.put(
        "deploy-window.json",
        JSON.stringify({
          protocol: 1,
          revision: "f40a582c-2967-4dc7-9c8b-61a024bb71c2",
          frozen: held === "frozen" ? "8826eef6-864f-4c0f-9f1e-bf8a8a0c0888" : null,
          pending: held === "ambiguous" ? { actor: "gate", action: "attach", at, target: "policy" } : null,
          emptyAt: null,
          lastWrite: at,
        }),
      );
      release();
    });
    const expected = {
      ok: true,
      issues: [{ code: "GATE_DEPLOY_WINDOW_BUSY", detail: expect.stringMatching(/Resume|Reconcile/) }],
    };
    expect(await call({ op: "sweep" }, at, sleep)).toMatchObject(expected);
    expect(sleep).toHaveBeenCalledTimes(1);
    expect(await call({ op: "sweep" }, at + HOUR, sleep)).toMatchObject(expected);
    expect(sleep).toHaveBeenCalledTimes(1);
    expect(w.live("gate").GateBootstrap).toBe("yes");
    expect(metric(GATE_SWEEP_REFUSED)).toBe(2);
  });

  const queuedBehind = (k: number) => sequenceKey("gate/writer/queued/", k);
  const QUEUED = { ok: true, op: "reconcile", seq: null, notices: [{ code: "GATE_BELL_QUEUED" }] };

  it("runs a ring that met a busy writer within seconds of its release, once for every ring behind it", async () => {
    const { w, call, at, release } = await busyWriter();
    const runs = () => w.release.objects.map((o) => o.key).filter((key) => key.startsWith("gate/reconcile/")).length;
    const before = runs();
    let elapsed = 0;
    let second: Promise<GateResponse> | undefined;
    const secondSleep = vi.fn();
    const result = await call({ op: "reconcile" }, at, (ms) => {
      elapsed += ms;
      second ??= call({ op: "reconcile" }, at, secondSleep);
      if (elapsed >= 31_000 && elapsed - ms < 31_000) release();
    });
    expect(result).toMatchObject({ ok: true, op: "reconcile", seq: expect.any(Number) });
    expect(elapsed).toBeGreaterThanOrEqual(31_000);
    expect(elapsed).toBeLessThan(40_000);
    expect(await second).toMatchObject(QUEUED);
    expect(secondSleep).not.toHaveBeenCalled();
    expect(runs()).toBe(before + 1);
    expect(w.release.latest(queuedBehind(2))).toBeDefined();
    expect(w.release.latest(sequenceKey("gate/writer/released/", 3))).toBeDefined();
  });

  it("leaves a ring behind a stuck writer to the schedule after a bounded wait", async () => {
    const { w, call, at } = await busyWriter();
    let elapsed = 0;
    vi.spyOn(CONTEXT, "getRemainingTimeInMillis").mockImplementation(() => 890_000 - elapsed);
    expect(
      await call({ op: "reconcile" }, at, (ms) => {
        elapsed += ms;
      }),
    ).toMatchObject(QUEUED);
    expect(elapsed).toBeGreaterThan(500_000);
    // A run started at the last moment still has its whole budget.
    expect(890_000 - elapsed).toBeGreaterThanOrEqual(RUN_BUDGET_MS);
    expect(w.release.latest(sequenceKey("gate/writer/lease/", 3))).toBeUndefined();
  });

  it("does not wait for the writer without the time for a run", async () => {
    const { call, at } = await busyWriter();
    vi.spyOn(CONTEXT, "getRemainingTimeInMillis").mockReturnValue(RUN_BUDGET_MS);
    const sleep = vi.fn();
    expect(await call({ op: "reconcile" }, at, sleep)).toMatchObject(QUEUED);
    expect(sleep).not.toHaveBeenCalled();
  });

  it.each(["frozen", "ambiguous"])("refuses a waiting ring when the deployment journal is left %s", async (held) => {
    const { w, call, at, release } = await busyWriter();
    const journals = () => w.release.objects.map((o) => o.key).filter((key) => key.startsWith("gate/reconcile/"));
    const before = journals();
    expect(
      await call({ op: "reconcile" }, at, () => {
        w.release.put(
          "deploy-window.json",
          JSON.stringify({
            protocol: 1,
            revision: "f40a582c-2967-4dc7-9c8b-61a024bb71c2",
            frozen: held === "frozen" ? "8826eef6-864f-4c0f-9f1e-bf8a8a0c0888" : null,
            pending: held === "ambiguous" ? { actor: "gate", action: "attach", at, target: "policy" } : null,
            emptyAt: null,
            lastWrite: at,
          }),
        );
        release();
      }),
    ).toMatchObject({ ok: false, op: "reconcile", refusals: [{ code: "GATE_DEPLOY_WINDOW_BUSY" }] });
    expect(journals()).toEqual(before);
    // The lease it took is given back, so the next caller is not held by a run that never started.
    expect(w.release.latest(sequenceKey("gate/writer/released/", 3))).toBeDefined();
  });

  it("does not run an old gate after the writer it waited for moved the live alias", async () => {
    const { w, call, at, release } = await busyWriter();
    // This invocation started as version 1.
    const context = CONTEXT as typeof CONTEXT & { functionVersion?: string };
    context.functionVersion = "1";
    const journals = () => w.release.objects.map((o) => o.key).filter((key) => key.startsWith("gate/reconcile/"));
    const before = journals();
    const digest = Buffer.alloc(32, 1).toString("base64");
    w.liveGate = { template: "", digest, version: "1" };
    try {
      const result = await call({ op: "reconcile" }, at, () => {
        w.liveGate = { template: "", digest, version: "2" };
        release();
      });
      expect(result).toMatchObject(QUEUED);
    } finally {
      delete context.functionVersion;
    }
    expect(journals()).toEqual(before);
    expect(w.release.latest(sequenceKey("gate/writer/released/", 3))).toBeDefined();
  });

  function bootstrapSweepFixture(initialFault?: "read claim" | "read route" | "write claim" | "publish") {
    let fault = initialFault;
    const w = new HeadWorld();
    const address = "alerts@example.test";
    w.stack("gate", startingValues("gate", { GateBootstrap: "yes", PagerEmail: address }));
    w.pagerSubscriptions.push({ protocol: "email", endpoint: address, confirmed: true });
    const gate = w.stacks.get("wardensec-gate");
    if (gate?.created === undefined) throw new Error("missing gate stack creation time");
    const created = Date.parse(gate.created);
    const transport: HeadWorld["transport"] = (request) => {
      const claim = request.path.endsWith("/gate/bootstrap-expiry-notice.json");
      const action = new URLSearchParams(request.body.toString()).get("Action");
      if (
        (fault === "read claim" && claim && request.method === "GET") ||
        (fault === "write claim" && claim && request.method === "PUT") ||
        (fault === "read route" && action === "ListSubscriptionsByTopic") ||
        (fault === "publish" && action === "Publish")
      ) {
        w.requests.push(request);
        return Promise.resolve({
          status: 403,
          headers: {},
          body: Buffer.from("<Error><Code>AccessDenied</Code></Error>"),
        });
      }
      return w.transport(request);
    };
    const call = (hour: number) =>
      invokeGate(
        { op: "sweep" },
        CONTEXT,
        { ...ENV, AUTHORITY_BUCKET: "" },
        {
          transport,
          now: () => created + hour * HOUR,
          sleep: () => Promise.resolve(),
        },
      );
    const mail = () =>
      w.requests.map((r) => new URLSearchParams(r.body.toString())).filter((r) => r.get("Action") === "Publish");
    return {
      w,
      address,
      call,
      mail,
      recover: () => {
        fault = undefined;
      },
    };
  }

  it("sends one plain notice for expected expiry and records no refusal or alarm", async () => {
    const { w, address, call, mail } = bootstrapSweepFixture();
    await call(71);
    w.pagerSubscriptions.splice(0, 1, { protocol: "email", endpoint: address, confirmed: false });
    await call(72);
    expect(mail()).toHaveLength(0);
    w.pagerSubscriptions.splice(0, 1, { protocol: "email", endpoint: address, confirmed: true });
    w.pagerSubscriptions.push({ protocol: "https", endpoint: "https://pager.example.test", confirmed: true });
    await call(73);
    expect(mail()).toHaveLength(0);
    w.pagerSubscriptions.shift();
    await call(74);
    expect(mail()).toHaveLength(0);
    w.pagerSubscriptions.splice(0, 1, { protocol: "email", endpoint: "other@example.test", confirmed: true });
    await call(75);
    expect(mail()).toHaveLength(0);
    w.pagerSubscriptions.splice(0, 1, { protocol: "email", endpoint: address, confirmed: true });
    for (const hour of [76, 77, 78]) {
      expect(await call(hour)).toEqual({ ok: true, op: "sweep", reverts: [], issues: [] });
      expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(0);
    }
    expect(mail()).toHaveLength(1);
    expect(mail()[0]?.get("Message")).toContain("Setup access has closed as planned");
    expect(mail()[0]?.get("Message")).toContain("This install is unfinished.");
    expect(mail()[0]?.get("Message")).not.toMatch(BANNED_PAGE_WORDS);
    expect(mail()[0]?.get("Message")).toContain("Run warden setup go");
    expect(mail()[0]?.get("Message")).toContain("warden uninstall");
    expect(mail()[0]?.get("Message")).not.toContain("No action is needed");
    const skipped = lines
      .map((l) => JSON.parse(l))
      .filter((l) => l.msg === "install_gate.bootstrap_expiry_notice_skipped");
    expect(skipped).toHaveLength(1);
    expect(skipped[0]).toMatchObject({ cause: "confirmed_email_route_mismatch" });
    expect(JSON.stringify(skipped)).not.toContain(address);
    expect(w.executed).toHaveLength(0);
    expect(w.live("gate").GateBootstrap).toBe("yes");
    expect(metric(GATE_REFUSED)).toBe(0);
    expect(metric(GATE_SWEEP_REFUSED)).toBe(0);
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(0);
  });

  it.each(["read claim", "read route", "write claim", "publish"] as const)(
    "reports an expiry notice failure at %s without refusing the sweep",
    async (fault) => {
      const { call, mail, recover } = bootstrapSweepFixture(fault);
      expect(await call(73)).toEqual({ ok: true, op: "sweep", reverts: [], issues: [] });
      expect(lines.join("")).toContain("install_gate.bootstrap_expiry_notice_failed");
      expect(mail()).toHaveLength(fault === "publish" ? 1 : 0);
      recover();
      await call(74);
      await call(75);
      // An ambiguous publish is never attempted twice. The read and claim failures can retry.
      expect(mail()).toHaveLength(1);
      expect(metric(GATE_REFUSED)).toBe(0);
      expect(metric(GATE_SWEEP_REFUSED)).toBe(0);
      expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(0);
    },
  );

  it("closes live bootstrap drift during a refused window and leaves it closed after expiry", async () => {
    const { w, call } = await installed();
    const yes = "yes";
    const record = w.L.put(
      "install.params",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        changes: [
          {
            stack: "gate",
            name: "GateBootstrap",
            before_sha256: sha("no"),
            after_sha256: sha(yes),
            shown: yes,
            effect: "widens",
          },
        ],
        expires: iso(w.L.t + 30 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    // Widening a principal waits 72 hours; the window is at most 24 hours after it takes effect.
    w.live("gate").GateBootstrap = yes;
    const during = await call({ op: "sweep" }, record.lm + 3 * DAY + HOUR);
    expect(during).toMatchObject({
      ok: true,
      op: "sweep",
      reverts: [{ stack: "gate", params: ["GateBootstrap"], plan_sha256: null, applied: true }],
      issues: [],
    });
    const after = await call({ op: "sweep" }, record.lm + 5 * DAY);
    expect(after).toMatchObject({ ok: true, op: "sweep", reverts: [], issues: [] });
    expect(w.live("gate").GateBootstrap).toBe("no");
    expect(metric(GATE_SWEEP_REFUSED)).toBe(0);
    // A confirmed close emits zero bootstrap close failures.
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(0);
  });

  // A fresh install: genesis signs the snapshot setup rendered at A11, while the bootstrap window was still open
  // (GateBootstrap=yes); A11's close set it to no before the first signature. Nothing is live past a window.
  const signedOpen = (params: Json[]) =>
    params.map((p) => {
      const x = p as { stack: string; name: string };
      return x.stack === "gate" && x.name === "GateBootstrap" ? { ...x, value_sha256: sha("yes"), shown: "yes" } : p;
    });
  const logged = () => lines.map((l) => JSON.parse(l) as Record<string, unknown>);

  it("answers ok every hour on a fresh install whose bootstrap window was signed open and closed before genesis", async () => {
    const { w, call } = await installed({ snapshot: signedOpen });
    expect(w.live("gate").GateBootstrap).toBe("no");
    expect(w.live("gate").BreakglassPrincipals ?? "").toBe("");
    lines.length = 0;
    for (const hour of [1, 2, 3]) {
      expect(await call({ op: "sweep" }, w.L.t + hour * HOUR)).toEqual({
        ok: true,
        op: "sweep",
        reverts: [],
        issues: [],
      });
    }
    expect(metric(GATE_SWEEP_REFUSED)).toBe(0);
    expect(logged().filter((l) => l.msg === "install_gate.refused")).toEqual([]);
    expect(w.live("gate").GateBootstrap).toBe("no");
  });

  it("narrows a bootstrap window left open at genesis, which the snapshot signs closed, within the hour", async () => {
    // The snapshot signs GateBootstrap at its closed form (planned-params.ts TIME_BOXED_CLOSED); a stack still at yes
    // when the first signature lands is live past its window, and the sweep sets it back through plan and apply.
    const { w, call } = await installed();
    w.live("gate").GateBootstrap = "yes";
    const out = await call({ op: "sweep" });
    expect(out).toMatchObject({
      ok: true,
      op: "sweep",
      reverts: [{ stack: "gate", params: ["GateBootstrap"], applied: true }],
      issues: [],
    });
    expect(w.live("gate").GateBootstrap).toBe("no");
    expect(metric(GATE_SWEEP_REFUSED)).toBe(0);
    // A signed install whose marker closed emits zero bootstrap close failures.
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(0);
    expect(logged().filter((l) => l.msg === "install_gate.bootstrap_close_failed")).toEqual([]);
  });

  it("uses the bootstrap alarm when an accepted close settles with the expired marker still at yes", async () => {
    let closeCalls = 0;
    const { w, call } = await installed({
      transport: (next) => (request) => {
        if (
          request.path !== "/2015-03-31/functions/wardensec-applier/invocations" ||
          request.body.toString() !== '{"op":"close-bootstrap"}'
        )
          return next(request);
        closeCalls++;
        return Promise.resolve({ status: 200, headers: {}, body: Buffer.from('{"ok":true}') });
      },
    });
    const gate = w.stacks.get("wardensec-gate");
    if (gate === undefined) throw new Error("missing gate stack");
    gate.created = new Date(w.L.t - 73 * HOUR).toISOString();
    gate.status = "UPDATE_ROLLBACK_COMPLETE";
    w.live("gate").GateBootstrap = "yes";
    expect(await call({ op: "sweep" })).toMatchObject({
      ok: true,
      reverts: [{ stack: "gate", params: ["GateBootstrap"], applied: false }],
      issues: [],
    });
    expect(closeCalls).toBe(1);
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(1);
    expect(metric(GATE_REFUSED)).toBe(0);
    expect(metric(GATE_SWEEP_REFUSED)).toBe(0);
    expect(logged()).toContainEqual(
      expect.objectContaining({ msg: "install_gate.bootstrap_close_failed", cause: "settled_yes" }),
    );
  });

  it("publishes the applier's bootstrap refusal for Install and clears it after confirmed closure", async () => {
    const refusal = {
      ok: false,
      code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
      inputs: "1".repeat(64),
      since: Date.parse("2026-12-01T12:00:00Z"),
      unchanged: false,
    };
    let response: { ok: boolean; code: string; since?: number; unchanged?: boolean; inputs?: string } | null = refusal;
    let closeCalls = 0;
    let deniedObservation: "GET" | "PUT" | undefined;
    const { w, call } = await installed({
      transport: (next) => (request) => {
        if (request.path.endsWith(bootstrapCloseObservationKey) && request.method === deniedObservation)
          return Promise.resolve({
            status: 403,
            headers: {},
            body: Buffer.from("<Error><Code>AccessDenied</Code></Error>"),
          });
        if (request.path !== "/2015-03-31/functions/wardensec-applier/invocations") return next(request);
        const { op } = JSON.parse(request.body.toString("utf8"));
        if (op === "close-bootstrap") closeCalls++;
        if (op !== "bootstrap-close-status" && (op !== "close-bootstrap" || response === null)) return next(request);
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from(
            JSON.stringify(
              response === null
                ? { ok: true }
                : {
                    ok: false,
                    code: response.code,
                    ...(response.inputs === undefined ? {} : { data: response }),
                  },
            ),
          ),
        });
      },
    });
    w.live("gate").GateBootstrap = "yes";
    const gate = w.stacks.get("wardensec-gate");
    if (gate === undefined) throw new Error("missing gate stack");
    gate.created = new Date(w.L.t - 73 * HOUR).toISOString();
    const observed = () => readBootstrapCloseRefusal(w.release.latest(bootstrapCloseObservationKey)?.body ?? null);
    response = { ok: false, code: "APPLIER_HOSTING_UNREAD" };
    await call({ op: "sweep" });
    expect(observed()).toBeNull();
    expect(w.release.latest(bootstrapCloseObservationKey)).toBeUndefined();
    closeCalls = 0;
    response = refusal;
    await expect(call({ op: "sweep" })).resolves.toMatchObject({
      issues: [{ detail: expect.stringContaining("APPLIER_BOOTSTRAP_CLOSE_HOSTING") }],
    });
    expect(observed()).toMatchObject({ code: refusal.code, unchanged: false });
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBeGreaterThan(0);
    const first = observed()?.since;
    const failuresBeforeStatus = metric(GATE_BOOTSTRAP_CLOSE_FAILED);
    response = { ...refusal, unchanged: true };
    await call({ op: "sweep" }, w.L.t + HOUR);
    expect(observed()).toMatchObject({ code: refusal.code, unchanged: true, since: first });
    expect(closeCalls).toBe(1);
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(failuresBeforeStatus + 1);
    const prior = observed();
    for (const { code, ...rest } of [
      { code: "APPLIER_BUSY" },
      { code: "APPLIER_BUSY", detail: "wardensec-hub is still settling." },
      { code: "APPLIER_HOSTING_UNREAD" },
      { code: "APPLIER_EVIDENCE_UNREAD" },
    ]) {
      response = { ok: false, code, ...rest };
      await expect(call({ op: "sweep" }, w.L.t + HOUR + MIN)).resolves.toMatchObject({
        issues: [{ detail: expect.stringContaining("APPLIER_BOOTSTRAP_CLOSE_HOSTING") }],
      });
      expect(observed(), code).toEqual(prior);
      expect(closeCalls, code).toBe(1);
    }
    response = { ...refusal, unchanged: true };
    const failuresBeforeNextHour = metric(GATE_BOOTSTRAP_CLOSE_FAILED);
    await call({ op: "sweep" }, w.L.t + 2 * HOUR);
    expect(observed()).toEqual(prior);
    expect(closeCalls).toBe(1);
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(failuresBeforeNextHour + 1);
    deniedObservation = "GET";
    response = null;
    const failuresBeforeReadDenial = metric(GATE_BOOTSTRAP_CLOSE_FAILED);
    expect(await call({ op: "sweep" }, w.L.t + 2 * HOUR + MIN)).toMatchObject({
      issues: [{ detail: "The install service could not read the last bootstrap close check." }],
    });
    expect(closeCalls).toBe(1);
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(failuresBeforeReadDenial + 1);
    expect(observed()).toEqual(prior);
    deniedObservation = "PUT";
    response = { ...refusal, code: "APPLIER_BOOTSTRAP_CLOSE_INPUTS", inputs: "2".repeat(64) };
    expect(await call({ op: "sweep" }, w.L.t + 2 * HOUR + 2 * MIN)).toMatchObject({
      issues: [{ code: response.code, detail: expect.stringContaining(response.code) }],
    });
    expect(closeCalls).toBe(1);
    expect(observed()).toEqual(prior);
    deniedObservation = undefined;
    response = null;
    const failuresBeforeRecovery = metric(GATE_BOOTSTRAP_CLOSE_FAILED);
    await call({ op: "sweep" }, w.L.t + 3 * HOUR);
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(failuresBeforeRecovery);
    expect(w.live("gate").GateBootstrap).toBe("no");
    expect(observed()).toBeNull();
    expect(closeCalls).toBe(2);
    await call({ op: "sweep" }, w.L.t + 4 * HOUR);
    expect(metric(GATE_BOOTSTRAP_CLOSE_FAILED)).toBe(failuresBeforeRecovery);
    expect(closeCalls).toBe(2);
  });

  it.each(Object.keys(bootstrapCloseRecovery))("keeps %s in three sweep answers and their warnings", async (code) => {
    const { w, call } = await installed({
      ecs: true,
      transport: (next) => (request) => {
        if (request.path !== "/2015-03-31/functions/wardensec-applier/invocations") return next(request);
        const { op } = JSON.parse(request.body.toString("utf8"));
        if (op !== "close-bootstrap" && op !== "bootstrap-close-status") return next(request);
        const data = {
          ok: false,
          code,
          inputs: "1".repeat(64),
          since: 1000,
          unchanged: op === "bootstrap-close-status",
        };
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from(JSON.stringify({ ok: false, code, data })),
        });
      },
    });
    w.live("gate").GateBootstrap = "yes";
    for (let i = 0; i < 3; i++) {
      expect(await call({ op: "sweep" }, w.L.t + i * HOUR)).toMatchObject({
        issues: [{ code, detail: expect.stringContaining(code) }],
      });
      expect(
        logged()
          .filter((line) => line.msg === "install_gate.sweep_refused")
          .at(-1),
      ).toMatchObject({ code });
    }
  });

  it.each(Object.keys(bootstrapCloseRecovery))(
    "keeps bare %s answers without data in three sweep answers and their warnings",
    async (code) => {
      const { w, call } = await installed({
        ecs: true,
        transport: (next) => (request) => {
          if (request.path !== "/2015-03-31/functions/wardensec-applier/invocations") return next(request);
          const { op } = JSON.parse(request.body.toString("utf8"));
          if (op !== "close-bootstrap" && op !== "bootstrap-close-status") return next(request);
          return Promise.resolve({
            status: 200,
            headers: {},
            body: Buffer.from(JSON.stringify({ ok: false, code })),
          });
        },
      });
      w.live("gate").GateBootstrap = "yes";
      for (let i = 0; i < 3; i++) {
        expect(await call({ op: "sweep" }, w.L.t + i * HOUR)).toMatchObject({
          issues: [{ code, detail: expect.stringContaining(code) }],
        });
        expect(
          logged()
            .filter((line) => line.msg === "install_gate.sweep_refused")
            .at(-1),
        ).toMatchObject({ code });
      }
    },
  );

  it("does not mix a prior classified detail into a later bare refusal", async () => {
    let bare = false;
    const { w, call } = await installed({
      ecs: true,
      transport: (next) => (request) => {
        if (request.path !== "/2015-03-31/functions/wardensec-applier/invocations") return next(request);
        const { op } = JSON.parse(request.body.toString("utf8"));
        if (op !== "close-bootstrap" && op !== "bootstrap-close-status") return next(request);
        if (bare) {
          return Promise.resolve({
            status: 200,
            headers: {},
            body: Buffer.from('{"ok":false,"code":"APPLIER_BOOTSTRAP_CLOSE_REFUSED"}'),
          });
        }
        const code = "APPLIER_BOOTSTRAP_CLOSE_INPUTS";
        const data = {
          ok: false,
          code,
          inputs: "1".repeat(64),
          since: 1000,
          unchanged: op === "bootstrap-close-status",
        };
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from(JSON.stringify({ ok: false, code, data })),
        });
      },
    });
    w.live("gate").GateBootstrap = "yes";
    expect(await call({ op: "sweep" }, w.L.t)).toMatchObject({
      issues: [
        { code: "APPLIER_BOOTSTRAP_CLOSE_INPUTS", detail: expect.stringContaining("APPLIER_BOOTSTRAP_CLOSE_INPUTS") },
      ],
    });
    bare = true;
    const second = await call({ op: "sweep" }, w.L.t + HOUR);
    expect(second).toMatchObject({
      issues: [
        {
          code: "APPLIER_BOOTSTRAP_CLOSE_REFUSED",
          detail:
            "APPLIER_BOOTSTRAP_CLOSE_REFUSED: Bootstrap remains open. Check the gate stack change in the applier log.",
        },
      ],
    });
    expect(JSON.stringify(second)).not.toContain("APPLIER_BOOTSTRAP_CLOSE_INPUTS");
  });

  it("preserves the independent close refusal on three successive sweeps", async () => {
    const { w, call } = await installed({
      ecs: true,
      transport: (next) => (request) => {
        if (request.path !== "/2015-03-31/functions/wardensec-applier/invocations") return next(request);
        const { op } = JSON.parse(request.body.toString("utf8"));
        if (op !== "close-bootstrap" && op !== "bootstrap-close-status") return next(request);
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from('{"ok":false,"code":"APPLIER_BOOTSTRAP_CLOSE_REFUSED"}'),
        });
      },
    });
    w.live("gate").GateBootstrap = "yes";
    for (let i = 0; i < 3; i++) {
      expect(await call({ op: "sweep" }, w.L.t + i * HOUR)).toMatchObject({
        issues: [expect.objectContaining({ code: "APPLIER_BOOTSTRAP_CLOSE_REFUSED" })],
      });
    }
  });

  it("stops after one close with the alpha.4 applier and directs the administrator to migration", async () => {
    let closeCalls = 0;
    const { w, call } = await installed({
      ecs: true,
      transport: (next) => (request) => {
        if (request.path !== "/2015-03-31/functions/wardensec-applier/invocations") return next(request);
        const { op } = JSON.parse(request.body.toString("utf8"));
        if (op !== "bootstrap-close-status" && op !== "close-bootstrap") return next(request);
        if (op === "close-bootstrap") closeCalls++;
        const code = op === "close-bootstrap" ? "APPLIER_BOOTSTRAP_CLOSE_REFUSED" : "APPLIER_REQUEST_INVALID";
        return Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify({ ok: false, code })) });
      },
    });
    w.live("gate").GateBootstrap = "yes";
    const first = await call({ op: "sweep" });
    expect(first).toMatchObject({
      issues: [
        {
          code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
          detail: expect.stringMatching(/older.*warden --root-sha256=[0-9a-f]{64} base-update/),
        },
      ],
    });
    const observed = readBootstrapCloseRefusal(w.release.latest(bootstrapCloseObservationKey)?.body ?? null);
    expect(observed).toMatchObject({ code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING", legacy: true });
    const second = await call({ op: "sweep" }, w.L.t + HOUR);
    expect(second).toMatchObject({
      issues: [
        {
          code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
          detail: expect.stringMatching(/older.*warden --root-sha256=[0-9a-f]{64} base-update/),
        },
      ],
    });
    expect(closeCalls).toBe(1);
  });

  it("refuses, counts and names a break-glass value whose signed clear form it cannot read, never the value", async () => {
    const A = `arn:aws:iam::${ACCOUNT}:role/BreakA`;
    const B = `arn:aws:iam::${ACCOUNT}:role/BreakB`;
    const { w, call } = await installed({
      snapshot: (params) =>
        [
          ...params.filter((p) => (p as { name: string }).name !== "BreakglassPrincipals"),
          { stack: "gate", name: "BreakglassPrincipals", value_sha256: sha(A), shown: "" },
        ].sort((a, b) => {
          const x = `${(a as { stack: string }).stack}\n${(a as { name: string }).name}`;
          const y = `${(b as { stack: string }).stack}\n${(b as { name: string }).name}`;
          return x < y ? -1 : x > y ? 1 : 0;
        }),
    });
    w.live("gate").BreakglassPrincipals = `${A},${B}`;
    lines.length = 0;
    const out = await call({ op: "sweep" });
    expect(out).toEqual({
      ok: true,
      op: "sweep",
      reverts: [],
      issues: [
        {
          code: "GATE_PARAM_NOT_READ",
          detail:
            "BreakglassPrincipals on gate: not read: the clear form of its signed value (not the template default)",
        },
      ],
    });
    expect(metric(GATE_SWEEP_REFUSED)).toBe(1);
    expect(logged().filter((l) => l.msg === "install_gate.sweep_refused")).toEqual([
      expect.objectContaining({
        level: "warn",
        code: "GATE_PARAM_NOT_READ",
        stack: "gate",
        params: ["BreakglassPrincipals"],
        why: "not_read",
      }),
    ]);
    expect(lines.join("")).not.toContain("BreakA");
  });
});

// Gate observes deployed stacks and closes stale leases. Only the signed applier or setup session opens a window.
describe("the deploy window, wired", () => {
  const LEASE = /^wardensec:window:gate:[0-9a-f]{16}$/;
  // Every policy a window attaches: the fuse first, then the six grants.
  const open = (w: HeadWorld) => {
    for (const n of [FUSE_POLICY_NAMES.eks, ...DEPLOY_POLICY_NAMES])
      w.deployAttached.add(`arn:aws:iam::${ACCOUNT}:policy/${n}`);
  };
  const settledApplyLeftMarker = (w: HeadWorld) => {
    open(w);
    const token = "wardensec-0123456789abcdef";
    const hub = w.stacks.get("wardensec-hub");
    if (!hub) throw new Error("missing hub fixture");
    hub.token = token;
    w.setStatus("wardensec-hub", "UPDATE_IN_PROGRESS");
    w.deployTags.set(
      `wardensec:window:stack:${sha(`${REGION} wardensec-hub`).slice(0, 16)}`,
      `${REGION} wardensec-hub ${token}`,
    );
  };

  it("opens no lease while planning, waiting for a signature or refusing an unsigned apply", async () => {
    const { w, call } = await installed();
    expect(w.deployAttached.size).toBe(0);
    expect(w.deployTags.size).toBe(0);
    const plan = await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: [],
      stack: "wardensec-edge",
      keeper_params: {},
    });
    if (!plan.ok || plan.op !== "plan") throw new Error(JSON.stringify(plan));
    expect(plan.plan.change_set_arn).toBeNull();
    await call({ op: "sweep" });
    await expect(call({ op: "apply", plan_sha256: plan.plan.plan_sha256 })).resolves.toMatchObject({ ok: false });
    expect(
      w.operations().filter((op) => /^(TagRole|AttachRolePolicy|CreateChangeSet|ExecuteChangeSet)$/.test(op)),
    ).toEqual([]);
    expect(w.deployAttached.size).toBe(0);
    expect(w.deployTags.size).toBe(0);
  });

  it("keeps the applier's running operation marker and closes the window when it completes", async () => {
    const { w, call } = await installed();
    settledApplyLeftMarker(w);
    expect(w.deployWindowOpen()).toBe(true);
    expect([...w.deployTags.keys()].filter((k) => LEASE.test(k))).toEqual([]);
    await call({ op: "reconcile" });
    expect(w.deployWindowOpen()).toBe(true);
    expect([...w.deployTags.values()]).toContain(`${REGION} wardensec-hub wardensec-0123456789abcdef`);
    w.settleStack("wardensec-hub");
    await call({ op: "reconcile" });
    expect(w.deployAttached.size).toBe(0);
    expect([...w.deployTags.keys()].some((key) => key.startsWith("wardensec:window:stack:"))).toBe(true);
    await call({ op: "reconcile" }, w.L.t + 16 * MIN);
    expect(w.deployTags.size).toBe(0);
  });

  it("holds a plan for a failed rollback without continuing it through Gate", async () => {
    const { w, call } = await installed();
    w.setStatus("wardensec-hub", "UPDATE_ROLLBACK_FAILED");
    w.requests.length = 0;
    const plan = await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: [],
      stack: "wardensec-hub",
      keeper_params: {},
    });
    expect(plan).toMatchObject({
      ok: true,
      op: "plan",
      plan: { change_set_arn: null, refusals: [{ code: "GATE_EXECUTE_PENDING" }] },
    });
    expect(w.continued).toEqual([]);
    expect(
      w.operations().filter((op) => /^(TagRole|AttachRolePolicy|ContinueUpdateRollback|CreateChangeSet)$/.test(op)),
    ).toEqual([]);
  });

  it("reads a plan without taking an eleventh deployment lease", async () => {
    const { w, call } = await installed();
    for (let i = 0; i < 10; i++) {
      w.deployTags.set(
        `wardensec:window:admin:${String(i).padStart(16, "0")}`,
        String(Math.floor((w.L.t + MIN) / 1000) + 600),
      );
    }
    const leases = new Map(w.deployTags);
    w.requests.length = 0;
    const plan = await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: [],
      stack: "wardensec-edge",
      keeper_params: {},
    });
    expect(plan).toMatchObject({ ok: true, op: "plan", plan: { change_set_arn: null } });
    expect(w.deployTags).toEqual(leases);
    expect(w.operations().filter((op) => /^(TagRole|AttachRolePolicy|CreateChangeSet)$/.test(op))).toEqual([]);
  });

  it("leaves stack policies alone on its bell whether the stack is complete or still running", async () => {
    const { w, call } = await installed();
    w.stackPolicies.set("wardensec-edge", '{"Statement":[]}');
    w.setStatus("wardensec-gate", "UPDATE_IN_PROGRESS");
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.stackPolicies.has("wardensec-hub")).toBe(false);
    expect(w.stackPolicies.get("wardensec-edge")).toBe('{"Statement":[]}');
    expect(w.stackPolicies.has("wardensec-gate")).toBe(false);
    expect(w.operations()).not.toContain("SetStackPolicy");
  });

  it("does not touch an unreadable stack policy during a bell", async () => {
    const { w, call } = await installed();
    const oversized = "x".repeat(20_000);
    w.stackPolicies.set("wardensec-edge", oversized);
    lines.length = 0;
    expect(await call({ op: "reconcile" })).toMatchObject({ ok: true });
    expect(w.stackPolicies.get("wardensec-edge")).toBe(oversized);
    expect(w.operations()).not.toContain("SetStackPolicy");
    expect(w.operations()).not.toContain("GetStackPolicy");
  });

  it("holds another hosting's attached policy until a later sweep sees it absent", async () => {
    const { w, call } = await installed();
    const lease = "wardensec:window:admin:00000000000000aa";
    const targets = lease.replace(":admin:", ":targets:admin:");
    const policies = DEPLOY_POLICY_NAMES.map((p) => p.replace("Deploy-", "Deploy-Ecs-"));
    w.deployTags.set(lease, "1");
    w.deployTags.set(
      targets,
      [`arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, ...policies, FUSE_POLICY_NAMES.ecs].join(" "),
    );
    w.deployAttached.add(`arn:aws:iam::${ACCOUNT}:policy/${policies[0]}`);
    for (let run = 0; run < 2; run++) {
      w.requests.length = 0;
      lines.length = 0;
      expect(await call({ op: "sweep" })).toMatchObject({ ok: false });
      expect(w.operations()).not.toContain("DetachRolePolicy");
      expect(w.deployTags.has(lease)).toBe(true);
      expect(metric(DEPLOY_WINDOW_STALE)).toBe(1);
      expect(lines.join("")).toContain("other_hosting_requires_administrator");
    }
    w.deployAttached.clear();
    lines.length = 0;
    expect(await call({ op: "sweep" })).toMatchObject({ ok: true });
    expect(w.operations()).not.toContain("DetachRolePolicy");
    expect(w.deployTags.has(lease)).toBe(true);
    await call({ op: "sweep" }, w.L.t + 16 * MIN);
    expect(w.deployTags.has(lease)).toBe(false);
    expect(w.deployTags.has(targets)).toBe(false);
    expect(lines.join("")).toContain("settled_other_hosting");
    expect(metric(DEPLOY_WINDOW_STALE)).toBe(0);
  });

  it("pages and refuses three consecutive sweeps while a lost attach remains visible past lease expiry", async () => {
    const { w, call } = await installed();
    const arn = `arn:aws:iam::${ACCOUNT}:policy/${DEPLOY_POLICY_NAMES[0]}`;
    const lease = "wardensec:window:gate:00000000000000aa";
    const at = w.L.t + MIN;
    w.deployTags.set(lease, String(Math.floor(at / 1000) + 60));
    w.deployTags.set(
      lease.replace(":gate:", ":targets:gate:"),
      [`arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, ...DEPLOY_POLICY_NAMES, FUSE_POLICY_NAMES.eks].join(" "),
    );
    w.deployAttached.add(arn);
    w.release.put(
      "deploy-window.json",
      JSON.stringify({
        protocol: 1,
        revision: "f40a582c-2967-4dc7-9c8b-61a024bb71c2",
        frozen: null,
        emptyAt: null,
        lastWrite: at,
        pending: { actor: "gate", action: "attach", at, target: arn },
      }),
    );
    await call({ op: "sweep" }, at);
    expect(w.deployAttached.has(arn)).toBe(true);
    const detach = vi.spyOn(w.deployAttached, "delete").mockReturnValue(true);
    for (let hour = 1; hour <= 3; hour++) {
      w.requests.length = 0;
      lines.length = 0;
      expect(await call({ op: "sweep" }, at + hour * HOUR)).toMatchObject({ ok: false });
      expect(w.operations()).toContain("DetachRolePolicy");
      expect(w.operations()).toContain("Publish");
      expect(metric(GATE_SWEEP_REFUSED)).toBe(1);
    }
    detach.mockRestore();
    w.deployAttached.delete(arn);
    expect(await call({ op: "sweep" }, at + 4 * HOUR)).toMatchObject({ ok: true });
    expect(w.deployTags.has(lease)).toBe(true);
  });

  it("detaches and pages for each unowned grant while the frozen gate can still run", async () => {
    const { w, call } = await installed();
    w.release.put(
      "deploy-window.json",
      JSON.stringify({
        protocol: 1,
        revision: "f40a582c-2967-4dc7-9c8b-61a024bb71c2",
        frozen: "8826eef6-864f-4c0f-9f1e-bf8a8a0c0888",
        pending: null,
        emptyAt: null,
        lastWrite: 1,
      }),
    );
    for (const name of DEPLOY_POLICY_NAMES.slice(0, 2)) w.deployAttached.add(`arn:aws:iam::${ACCOUNT}:policy/${name}`);
    w.requests.length = 0;
    await call({ op: "sweep" });
    await call({ op: "sweep" });
    expect(w.deployAttached.size).toBe(0);
    expect(
      w.requests.filter(
        (req) => req.host.startsWith("sns.") && new URLSearchParams(req.body.toString()).get("Action") === "Publish",
      ),
    ).toHaveLength(2);
    expect(w.operations()).not.toContain("AttachRolePolicy");
    expect(w.requests.some((req) => req.method === "PUT" && req.host.includes(".s3."))).toBe(false);
  });

  it("reports an unleased deploy attachment on the first reconcile and closes it", async () => {
    const { w, call } = await installed();
    w.deployAttached.add(`arn:aws:iam::${ACCOUNT}:policy/${DEPLOY_POLICY_NAMES[0]}`);
    lines.length = 0;
    await call({ op: "reconcile" });
    expect(w.deployAttached.size).toBe(0);
    expect(metric(DEPLOY_WINDOW_STALE)).toBe(1);
    expect(lines.map((line) => JSON.parse(line))).toContainEqual(
      expect.objectContaining({
        msg: "install_gate.deploy_window_stale",
        unleased_attachment: true,
        detached: true,
      }),
    );
  });

  it("counts DeployWindowStale on a ring that finds the window attached with no live lease past an hour", async () => {
    const { w, call } = await installed();
    open(w);
    const now = w.L.t + MIN;
    w.deployTags.set(
      `wardensec:window:stack:${sha(`${REGION} wardensec-edge`).slice(0, 16)}`,
      `${REGION} wardensec-edge`,
    );
    w.setStatus("wardensec-edge", "UPDATE_IN_PROGRESS");
    w.deployTags.set("wardensec:window:idle", String(Math.floor(now / 1000) - 3601));
    lines.length = 0;
    await call({ op: "reconcile" }, now);
    expect(metric(DEPLOY_WINDOW_STALE)).toBe(1);
    const warned = lines
      .map((l) => JSON.parse(l) as Record<string, unknown>)
      .find((l) => l.msg === "install_gate.deploy_window_stale");
    expect(warned).toMatchObject({
      in_progress: [{ stack: "wardensec-edge", region: REGION }],
      detach_failing: false,
    });
    // a window that just went idle is not counted
    w.deployTags.set("wardensec:window:idle", String(Math.floor(now / 1000) - 60));
    lines.length = 0;
    await call({ op: "reconcile" }, now);
    expect(metric(DEPLOY_WINDOW_STALE)).toBe(0);
  });

  it("keeps a crashed opener's window while its lease is live, and the first ring after it expires closes it", async () => {
    const { w, call } = await installed();
    const now = w.L.t + MIN;
    // An opener that attached and died: its lease is never removed, and it marked no stack.
    open(w);
    w.deployTags.set("wardensec:window:gate:00000000000000aa", String(Math.floor(now / 1000) + 20 * 60));
    w.deployTags.set(
      "wardensec:window:targets:gate:00000000000000aa",
      [`arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, ...DEPLOY_POLICY_NAMES, FUSE_POLICY_NAMES.eks].join(" "),
    );
    await call({ op: "reconcile" }, now);
    expect(w.deployWindowOpen()).toBe(true);
    expect(w.deployTags.has("wardensec:window:idle")).toBe(false);
    await call({ op: "reconcile" }, now + 19 * MIN);
    expect(w.deployWindowOpen()).toBe(true);
    // 15 minutes on, the lease has expired: nothing holds the window, and the bell detaches every policy.
    await call({ op: "reconcile" }, now + 34 * MIN);
    expect(w.deployAttached.size).toBe(0);
    expect(w.deployTags.has("wardensec:window:idle")).toBe(false);
  });

  it("keeps a token-bound running gate operation on the hourly sweep and detaches once it settles", async () => {
    const { w, call } = await installed();
    settledApplyLeftMarker(w);
    expect(w.deployWindowOpen()).toBe(true);
    expect(await call({ op: "sweep" })).toMatchObject({ ok: true, op: "sweep" });
    expect(w.deployWindowOpen()).toBe(true);
    // The marker names the stack and the token its ExecuteChangeSet carried, which its events carry.
    const executed = w.stacks.get("wardensec-hub")?.token ?? "";
    expect(executed).toMatch(/^wardensec-[0-9a-f]{16}$/);
    expect([...w.deployTags.values()]).toContain(`${REGION} wardensec-hub ${executed}`);
    w.settleStack("wardensec-hub");
    w.requests.length = 0;
    expect(await call({ op: "sweep" })).toMatchObject({ ok: false, op: "sweep" });
    expect(w.deployAttached.size).toBe(0);
    expect(w.operations()).toContain("Publish");
    const swept = await call({ op: "sweep" });
    expect(swept).toMatchObject({ ok: true, op: "sweep" });
    expect(w.deployAttached.size).toBe(0);
    expect([...w.deployTags.keys()].some((key) => key.startsWith("wardensec:window:stack:"))).toBe(true);
    await call({ op: "sweep" }, w.L.t + 61 * MIN);
    expect([...w.deployTags.keys()].some((k) => k.startsWith("wardensec:window:stack:"))).toBe(false);
    // The sweep closes the window and sets no stack policy: that is the bell's.
    expect(w.operations()).not.toContain("SetStackPolicy");
    expect(w.operations()).not.toContain("GetStackPolicy");
  });

  it("counts DeployWindowStale on a sweep too, and names a marked stack it could not read with its Region", async () => {
    const { w, call } = await installed();
    open(w);
    const now = w.L.t + MIN;
    // The unread stack retains its marker and keeps the window attached until a readable state settles it.
    w.deployTags.set(
      `wardensec:window:stack:${sha("ap-southeast-2 wardensec-defend-cluster-far").slice(0, 16)}`,
      "ap-southeast-2 wardensec-defend-cluster-far",
    );
    w.deployTags.set("wardensec:window:idle", String(Math.floor(now / 1000) - 3601));
    lines.length = 0;
    expect(await call({ op: "sweep" }, now)).toMatchObject({ ok: true, op: "sweep" });
    expect(metric(DEPLOY_WINDOW_STALE)).toBe(1);
    const warned = lines
      .map((l) => JSON.parse(l) as Record<string, unknown>)
      .find((l) => l.msg === "install_gate.deploy_window_stale");
    expect(warned).toMatchObject({
      in_progress: [],
      not_read: [{ stack: "wardensec-defend-cluster", region: "ap-southeast-2" }],
      detach_failing: false,
    });
    expect(lines.join("")).not.toContain("cluster-far");
    expect(w.deployWindowOpen()).toBe(true);
    expect([...w.deployTags.values()]).toContain("ap-southeast-2 wardensec-defend-cluster-far");
  });
});

// The gate turns Defend on and off on a real install. A licensed
// defend.enable, once its wait has passed, deploys the Defend stack, the hub account's member-defend stack and the
// cluster stack's DefendEnabled through the gate's own plan and apply, every parameter read by the gate itself (never
// carried, never typed), and subscribes each keeper's proved confirmation address; a defend.disable turns the member
// and cluster stacks off and deletes nothing; an unlicensed record deploys nothing.
describe("Defend through the bell, wired", () => {
  const K1 = keeperId(1);
  const NONCE = "cd".repeat(16);
  const ADDRESS = "keeper@example.com";
  const OWNER = "owner@example.com";
  const ROLE = `arn:aws:iam::${ACCOUNT}:role/BreakGlass`;
  const ROLE_ID = "AROAEXAMPLEEXAMPLE01";
  // A cluster of the hub account in another Region: its Defend cluster stack is created there.
  const edgeArn = (cluster = "edge-eks") => `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/${cluster}`;
  const EDGE = edgeArn();
  const DEFEND_OUT = {
    DefendEip: "198.51.100.7",
    DefendStsVpce: "vpce-0123456789abcdef0",
    DefendS3Vpce: "vpce-00000000000000003",
    VerifierSecurityGroupId: "sg-0fedcba9876543210",
  };
  const choice = (edge = EDGE): Record<string, Json> => ({
    classes: ["identity", "contain"],
    scope: { accounts: [ACCOUNT], clusters: [ENV.CLUSTER_ARN, edge] },
    hold: [{ account_id: ACCOUNT, mode: "account" }],
    release_keyset_sha256: "9".repeat(64),
    settings: { breakglass: [{ arn: ROLE, unique_id: ROLE_ID }] },
  });

  function defendInstall(
    o: {
      license?: "defend" | "watch";
      hosting?: "ecs";
      signed?: boolean;
      console?: boolean;
      genesisChoice?: boolean;
      /** The second cluster's name; edge-eks unless given. */
      edge?: string;
      hub?: boolean;
      /**
       * a browser genesis that binds the owner address and carries no channels; "opened" stores the opening the
       * console's genesis decide hands the notary, "unopened" is the pre-genesis state.
       */
      owner?: "opened" | "unopened";
      /** the alarm channel's address; its fingerprint is then real, and opened only by `proveAlarm`. */
      alarm?: string;
    } = {},
  ) {
    const w = new HeadWorld();
    w.roles.push({ name: "BreakGlass", id: ROLE_ID });
    w.roles.push({ name: "Wardensec-Installer", id: "AROAEXAMPLEEXAMPLE02" });
    if (o.license !== "watch") w.stageDefendFoundation();
    if (o.license !== "watch") {
      w.stacks.set("wardensec-boundaries", {
        id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-boundaries/00000000-0000-4000-8000-000000000002`,
        status: "CREATE_COMPLETE",
        region: REGION,
        created: "2026-09-01T10:00:00Z",
        params: { InstallId: INSTALL, DefendProduct: "defend" },
        outputs: { ConfirmKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000005` },
      });
    }
    const signedBucket = `wardensec-signed-${ACCOUNT}-${INSTALL}`;
    const ConsoleEnabled = o.console === false ? "false" : "true";
    const ownerFp = ownerFingerprint(SETUP_CODE, OWNER) as string;
    const commitment: Readonly<Record<string, string>> =
      o.owner === undefined ? {} : { GenesisCommitment: ownerCommitment(SETUP_CODE, ownerFp) as string };
    if (commitment.GenesisCommitment !== undefined) {
      w.commitmentTag = commitment.GenesisCommitment;
      w.L.genesisCommitment = commitment.GenesisCommitment;
    }
    w.stack(
      "hub",
      startingValues("hub", {
        Hosting: o.hosting ?? "eks",
        ProxiedRegions: "eu-west-1",
        ConsoleEnabled,
        ...commitment,
      }),
      {
        StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
        StateRetentionDays: "400",
        AuthorityBucketName: ENV.AUTHORITY_BUCKET,
        CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`,
        SignedCodeBucketName: signedBucket,
        CodeSigningProfileVersionArn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/wardensec_abcd2345/AbCdEf1234`,
      },
    );
    w.stack("edge", startingValues("edge"), { UserPoolId: POOL });
    w.stack(
      "gate",
      startingValues("gate", {
        Hosting: o.hosting ?? "eks",
        GateBootstrap: "no",
        AuthorityBucket: ENV.AUTHORITY_BUCKET,
      }),
    );
    if (o.hosting === "ecs") {
      w.stack("runtime", { InstallId: INSTALL }, { NatEgressCidrs: "203.0.113.20/32" });
    } else {
      w.stack("cluster", startingValues("cluster"));
    }
    w.outputsOnCreate.set("wardensec-defend", DEFEND_OUT);
    const fp = channelFingerprint("C-0000000c", NONCE, ADDRESS);
    const alarmFp = o.alarm === undefined ? "1".repeat(64) : channelFingerprint("C-0000000a", NONCE, o.alarm);
    const scopeChoice =
      o.hosting === "ecs" ? { ...choice(), scope: { accounts: [ACCOUNT], clusters: [] } } : choice(edgeArn(o.edge));
    const g = w.genesis({
      defend: o.license !== "watch",
      ...(o.hub === false || o.hosting === "ecs" ? { hub: false } : {}),
      over: {
        ...(o.owner === undefined
          ? {
              channels: [
                { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: alarmFp },
                { channel_id: "C-0000000c", role: "notice", kind: "email", fp, keeper_id: K1 },
              ],
            }
          : { setup: { code: SETUP_CODE, owner_fp: ownerFp } }),
        // Defend chosen at genesis, effective once A17's readback is recorded.
        ...(o.genesisChoice === true ? { defend: scopeChoice } : {}),
      },
    });
    if (o.owner === "opened") {
      // What the notary stores beside position 0 when the console's genesis decide hands it the owner opening.
      const opening = genesisOpening(g.body_c14n, OWNER);
      if (opening === null) throw new Error("the owner opening does not prove");
      w.putBytes(w.release, doorKey(g.body_sha256), Buffer.from(opening, "utf8"));
    }
    // A17's signing jobs wrote the verifier and fence-writer zips signed for the adopted release.
    const zipOf = (name: string) => (w.rel.m.files[name] as { sha256: string }).sha256;
    const verifierZip = Buffer.from("signed verifier zip");
    const fenceZip = Buffer.from("signed fence writer zip");
    const verifierKey = `signed/wardensec-verifier/${zipOf("wardensec-verifier.zip")}/job-0001`;
    const fenceKey = `signed/wardensec-fence-writer/${zipOf("wardensec-fence-writer.zip")}/job-0002`;
    if (o.signed !== false) {
      w.putBytes(w.signed, verifierKey, verifierZip);
      w.putBytes(w.signed, fenceKey, fenceZip);
    }
    const call = (event: unknown, at = w.L.t + MIN) =>
      invokeGate(event, CONTEXT, o.hosting === "ecs" ? { ...ENV, CLUSTER_ARN: "", HOSTING: "ecs" } : ENV, {
        transport: w.transport,
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
        now: () => at,
        random: (n) => {
          seed += 1;
          return new Uint8Array(n).fill(seed % 251);
        },
        sleep: () => Promise.resolve(),
      }) as Promise<GateResponse>;
    let seed = 0;
    w.storedIndex();
    // The keeper's confirmation address, stored by the notary for the applied witness.channels record.
    const channels =
      o.owner !== undefined
        ? null
        : w.L.put(
            "witness.channels",
            K1,
            {
              channels: [
                { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: alarmFp },
                { channel_id: "C-0000000c", role: "notice", kind: "email", fp, keeper_id: K1 },
              ],
            },
            { key: w.k },
          );
    if (channels !== null)
      w.putBytes(
        w.release,
        doorKey(channels.body_sha256),
        Buffer.from(openingBytes({ v: 1, openings: [{ channel_id: "C-0000000c", nonce: NONCE, address: ADDRESS }] })),
      );
    const enable =
      o.genesisChoice === true
        ? { body_sha256: w.L.genesisHash, lm: w.L.t }
        : w.L.put("defend.enable", K1, scopeChoice, { key: w.k });
    w.syncLedger();
    const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("base64");
    // the notary stores the alarm channel's opening too, as a later witness.channels record's would.
    const proveAlarm = () => {
      if (channels === null || o.alarm === undefined) throw new Error("no alarm channel to prove");
      w.putBytes(
        w.release,
        doorKey(channels.body_sha256),
        Buffer.from(
          openingBytes({
            v: 1,
            openings: [
              { channel_id: "C-0000000a", nonce: NONCE, address: o.alarm },
              { channel_id: "C-0000000c", nonce: NONCE, address: ADDRESS },
            ],
          }),
        ),
      );
    };
    return { w, call, enable, verifierKey, fenceKey, verifierCode: sha256(verifierZip), proveAlarm };
  }

  const executedOf = (w: HeadWorld, stack: string) => w.executed.filter((c) => c.stack === stack);
  async function reviewPrepare(w: HeadWorld, call: ReturnType<typeof defendInstall>["call"], at: number) {
    const reply = await call({ op: "defend.plan", archives: {} }, at);
    if (!reply.ok || reply.op !== "defend.plan" || reply.plan.state !== "draft") throw new Error(JSON.stringify(reply));
    await seeDraft(
      w,
      fold(w.L.input(), w.L.now()),
      "defend.enable",
      "defend",
      JSON.parse(reply.plan.fields),
      "Exact deployment digest",
    );
    const review = readDeploymentReview(Buffer.from(reply.plan.review), w.rel.sha);
    if (!review || review.intents.length !== 1 || review.intents[0]?.target.name !== "wardensec-defend")
      throw new Error("missing exact preparation tuple");
    return review.intents[0];
  }

  async function seedActiveDefend(w: HeadWorld, call: ReturnType<typeof defendInstall>["call"]) {
    const proposed = await call({ op: "defend.plan", archives: {} }, w.L.t + MIN);
    if (!proposed.ok || proposed.op !== "defend.plan" || proposed.plan.state !== "draft")
      throw new Error(JSON.stringify(proposed));
    const first = JSON.parse(proposed.plan.fields) as Record<string, Json>;
    const loaded = readDeploymentReview(Buffer.from(proposed.plan.review), w.rel.sha);
    const preparedIntent = loaded?.intents[0];
    if (!preparedIntent) throw new Error("missing preparation intent");
    const prepared = w.L.put("defend.enable", K1, first, { key: w.k });
    w.syncLedger();
    w.L.wait(3 * DAY + 10 * MIN);
    const activeStack = { ...preparedIntent.parameters, DeploymentStage: "active" };
    const hub = { ...w.live("hub"), DefendEnabled: "yes" };
    const hubFile = w.rel.m.files["wardensec-hub.yaml"];
    if (!hubFile) throw new Error("missing Hub fixture");
    const review = buildDeploymentReview([
      { ...preparedIntent, parameters: activeStack, nonce: sha("activated Defend") },
      {
        ...preparedIntent,
        target: { kind: "stack", name: "wardensec-hub" },
        parameters: hub,
        template_sha256: hubFile.sha256,
        nonce: sha("active Hub"),
      },
    ]);
    if (!review) throw new Error("missing activation review");
    const activation = w.L.put(
      "defend.enable",
      K1,
      {
        ...first,
        defend_deployment: {
          ...(first.defend_deployment as Record<string, Json>),
          stage: "activate",
          preparation_sha256: prepared.body_sha256,
          deployment_intents_sha256: review.commitment,
          outputs: {
            ...DEFEND_OUT,
            DefendVpcId: "vpc-00000000000000001",
            DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
          },
        },
      },
      { key: w.k },
    );
    w.syncLedger();
    // These notification tests start after a completed signed activation. The staged deployment suite exercises its writes.
    w.recordDeployment(prepared.body_sha256, canon(preparedIntent));
    w.putBytes(w.release, `gate/defend-deployment/${review.commitment}.json`, Buffer.from(canon(review.intents)));
    for (const row of review.intents) w.recordDeployment(activation.body_sha256, canon(row));
    w.stack("defend", activeStack, DEFEND_OUT);
    Object.assign(w.live("hub"), hub);
    return { approval: activation.body_sha256, at: activation.lm + 3 * DAY + 10 * MIN };
  }

  function stageDefendCluster(w: HeadWorld, cluster: string, status = "UPDATE_COMPLETE") {
    const name = `wardensec-defend-cluster-${cluster}`;
    w.stacks.set(name, {
      id: `arn:aws:cloudformation:us-east-1:${ACCOUNT}:stack/${name}/00000000-0000-4000-8000-000000000001`,
      region: "us-east-1",
      status,
      role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
      tags: { "wardensec:install": INSTALL },
      params: { InstallId: INSTALL, ClusterName: cluster, ClusterSecurityGroupId: "", VerifierSecurityGroupId: "" },
      outputs: {},
    });
    return name;
  }

  it("holds a fresh same-name Defend preview during signed decommission and after expiry", async () => {
    const { w, call } = defendInstall({ hosting: "ecs", genesisChoice: true });
    w.a17Readback = a17ReadbackRecord(w.L.genesisHash as string) as string;
    // The previous deployment finished and removal has deleted its Defend stack.
    w.stacks.delete("wardensec-defend");
    w.live("hub").DefendEnabled = "no";
    const retirement = w.L.put(
      "install.decommission",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        reason: "retire",
        not_before: iso(w.L.t),
        expires: iso(w.L.t + 5 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    const at = retirement.lm + 4 * DAY;
    const before = w.changeSets.size;
    const executed = w.executed.length;
    for (const time of [at, at + MIN]) {
      const answer = await call({ op: "reconcile" }, time);
      expect(w.stacks.has("wardensec-defend")).toBe(false);
      expect(answer).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
      });
      expect(w.changeSets.size).toBe(before);
      expect(w.executed).toHaveLength(executed);
    }
    for (const request of [
      { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-defend", keeper_params: {} },
      { op: "apply", plan_sha256: "e".repeat(64) },
    ])
      expect(await call(request, at)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
      });
    // A sweep can update stack templates and thereby restore writer defaults.
    w.live("gate").GateBootstrap = "yes";
    for (const time of [at, retirement.lm + 5 * DAY + MIN]) {
      for (const op of ["sweep", "reconcile", "apply"]) {
        expect(await call({ op, ...(op === "apply" ? { plan_sha256: "e".repeat(64) } : {}) }, time)).toMatchObject({
          ok: false,
          refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
        });
      }
    }
    expect(w.live("gate").GateBootstrap).toBe("yes");
    expect(w.stacks.has("wardensec-defend")).toBe(false);
    expect(w.executed).toHaveLength(executed);
  });

  it("reviews ECS preparation without applying or reaching EKS, then refuses a requested cluster action by name", async () => {
    const { w, call } = defendInstall({ hosting: "ecs", genesisChoice: true });
    expect(w.requests).toHaveLength(0);
    w.a17Readback = a17ReadbackRecord(w.L.genesisHash as string) as string;
    for (let bell = 1; bell <= 2; bell++) {
      const r = await call({ op: "reconcile" }, w.L.t + bell * MIN);
      if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    }
    const prepared = await reviewPrepare(w, call, w.L.t + 3 * MIN);
    expect(prepared.parameters).toMatchObject({
      Hosting: "ecs",
      DeploymentStage: "prepare",
      EnclaveCidr: "10.255.0.0/24",
    });
    expect(
      Object.entries(prepared.parameters).filter(([key, val]) => /^(?:HubVpcId|Cluster)/.test(key) && val !== ""),
    ).toEqual([]);
    expect(prepared.code).toEqual({});
    expect(w.executed).toEqual([]);
    expect(w.requests.filter((req) => req.host.includes(".eks.") || req.host.startsWith("eks."))).toEqual([]);
    expect(w.live("hub").DefendEnabled).toBe("no");

    const ask: RefAsk = {
      kind: "ref",
      id: "0".repeat(64),
      request_sha256: "1".repeat(64),
      intent: "apply",
      act_ref: null,
      items: [
        {
          action: "k8s.pod.isolate",
          target: {
            cloud: "k8s",
            cluster_arn: EDGE,
            kind: "Pod",
            namespace: "default",
            name: "app",
            uid: "01234567-89ab-cdef-0123-456789abcdef",
          },
          time_box_s: 600,
        },
      ],
    };
    expect(applyMisfit(ask)).toBeNull();
    expect(unavailableAction(ask, "eks")).toBeUndefined();
    expect(unavailableAction(ask, String(prepared.parameters.Hosting))?.id).toBe("k8s.pod.isolate");
  });

  it("a genesis with no hub facts reviews the control plane read from Gate's own cluster", async () => {
    const { w, call, enable } = defendInstall({ hub: false });
    const prepared = await reviewPrepare(w, call, enable.lm + 73 * HOUR);
    expect(prepared.parameters).toMatchObject({
      HubVpcId: "vpc-0123456789abcdef0",
      ClusterSubnetCidr1: "10.0.1.0/24",
      ClusterRouteTable1: "rtb-0aaaaaaaaaaaaaaa1",
    });
    expect(w.executed).toEqual([]);
  });

  it("reviews every derived network value while legacy Defend enable leaves Gate unable to deploy", async () => {
    const { w, call, enable } = defendInstall();
    expect((await call({ op: "reconcile" }, enable.lm + 71 * HOUR)).ok).toBe(true);
    expect((await call({ op: "reconcile" }, enable.lm + 73 * HOUR)).ok).toBe(true);
    expect(w.stacks.has("wardensec-defend")).toBe(false);
    expect(w.subscriptions).toEqual([]);
    const prepared = await reviewPrepare(w, call, enable.lm + 74 * HOUR);
    expect(prepared.parameters).toMatchObject({
      HubVpcId: "vpc-0123456789abcdef0",
      ClusterSubnetCidr1: "10.0.1.0/24",
      ClusterSubnetCidr2: "10.0.2.0/24",
      ClusterSubnetCidr3: "",
      ClusterRouteTable1: "rtb-0aaaaaaaaaaaaaaa1",
      ClusterRouteTable2: "rtb-0aaaaaaaaaaaaaaa9",
      ClusterRouteTable3: "",
      StateBucket: `wardensec-state-${ACCOUNT}-${INSTALL}`,
      AuthorityBucket: ENV.AUTHORITY_BUCKET,
      VerifierSignedKey: "",
      VerifierCodeSha256: "",
      VerifierRuntimeVersionArn: RUNTIME_ARN,
      GenesisSha256: w.L.genesisHash,
      SigningHost: "sign.wd.example.test",
      ReserveConcurrency: "no",
      OrgId: "",
      Release: w.rel.m.release,
      EnclaveCidr: "10.255.0.0/24",
      DeploymentStage: "prepare",
    });
    expect(prepared.parameters).not.toHaveProperty("TrailBus");
    expect(prepared.code).toEqual({});
    expect(w.live("hub").DefendEnabled).toBe("no");
    expect(w.executed).toEqual([]);
  });

  it("keeps the genesis readback from authorizing a Defend deployment or subscription", async () => {
    const { w, call } = defendInstall({ genesisChoice: true });
    const at = w.L.t + MIN;
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    w.a17Readback = a17ReadbackRecord(w.L.genesisHash as string) as string;
    expect((await call({ op: "reconcile" }, at + MIN)).ok).toBe(true);
    expect(w.executed).toEqual([]);
    expect(w.subscriptions).toEqual([]);
    expect((await reviewPrepare(w, call, at + 2 * MIN)).parameters.DeploymentStage).toBe("prepare");
  });

  // a browser genesis binds the owner address by its fingerprint and carries no channel set. Its owner channel is
  // the first keeper's confirmation address; the notary stored its opening beside position 0, so the bell proves it
  // and subscribes the owner to the confirm topic once A17's readback is recorded.
  it("subscribes the owner address genesis bound, opened beside position 0, after signed activation", async () => {
    const { w, call } = defendInstall({ genesisChoice: true, owner: "opened" });
    const { at, approval } = await seedActiveDefend(w, call);
    const r = await call({ op: "reconcile" }, at);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(executedOf(w, "wardensec-defend")).toEqual([]);
    expect(w.subscriptions).toEqual([
      { protocol: "email", endpoint: OWNER, agent: `wardensec-gate/defend-apply/${approval}` },
    ]);
    const journal = journalOf(w);
    // The world's cluster listing is not served here; no refusal names the owner's channel.
    expect((journal?.refusals ?? []).filter((x) => x.detail.includes("channel"))).toEqual([]);
    expect(JSON.stringify(journal)).not.toContain(OWNER);
    // AWS has mailed the owner a subscription confirmation: the journal says so, and says confirmed once followed.
    expect(journal?.confirm).toEqual([{ keeper_id: K1, state: "pending" }]);
    for (const x of w.subscriptions) x.confirmed = true;
    expect((await call({ op: "reconcile" }, at + MIN)).ok).toBe(true);
    expect(journalOf(w)?.confirm).toEqual([{ keeper_id: K1, state: "confirmed" }]);
    expect(w.subscriptions).toHaveLength(1);
  });

  // the verifier's DRILL, HOLD and ACTED mails and the hub's alarms go to the pager topic, which a one-approval
  // install leaves without a subscriber. While no alarm channel is proved, the same run subscribes the first keeper's
  // proved confirmation address there too, and journals its state beside the confirm row, never the address.
  it("leaves subscriptions alone when the reader cannot check either topic", async () => {
    const { w, call } = defendInstall({ genesisChoice: true, owner: "opened" });
    w.a17Readback = a17ReadbackRecord(w.L.genesisHash as string) as string;
    w.refusedCalls.add("AssumeRole");
    await call({ op: "reconcile" }, w.L.t + MIN);
    expect(w.operations()).toContain("AssumeRole");
    expect(w.operations()).not.toContain("Subscribe");
    expect([...w.subscriptions, ...w.pagerSubscriptions]).toEqual([]);
  });

  it("subscribes the owner to both topics while no alarm channel is proved, pending then confirmed", async () => {
    const { w, call } = defendInstall({ genesisChoice: true, owner: "opened" });
    const { at, approval } = await seedActiveDefend(w, call);
    const r = await call({ op: "reconcile" }, at);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    const agent = `wardensec-gate/defend-apply/${approval}`;
    expect(w.subscriptions).toEqual([{ protocol: "email", endpoint: OWNER, agent }]);
    expect(w.pagerSubscriptions).toEqual([{ protocol: "email", endpoint: OWNER, agent }]);
    const journal = journalOf(w);
    expect(journal?.confirm).toEqual([{ keeper_id: K1, state: "pending" }]);
    expect(journal?.pager).toEqual([{ keeper_id: K1, state: "pending" }]);
    expect(journal?.plans).toContainEqual(
      expect.objectContaining({ stack: "defend-pager", executed: true, refusals: [] }),
    );
    expect(JSON.stringify(journal)).not.toContain(OWNER);
    // The owner confirms each AWS mail with `warden defend confirm <token>`; the next run reads both confirmed.
    for (const x of [...w.subscriptions, ...w.pagerSubscriptions]) x.confirmed = true;
    expect((await call({ op: "reconcile" }, at + MIN)).ok).toBe(true);
    expect(journalOf(w)?.confirm).toEqual([{ keeper_id: K1, state: "confirmed" }]);
    expect(journalOf(w)?.pager).toEqual([{ keeper_id: K1, state: "confirmed" }]);
    expect(w.subscriptions).toHaveLength(1);
    expect(w.pagerSubscriptions).toHaveLength(1);
  });

  it("once an alarm channel is proved the pager gets it from the hub, and the owner's subscription stays", async () => {
    const ALARM = "oncall@example.com";
    const { w, call } = defendInstall({ alarm: ALARM });
    const { at } = await seedActiveDefend(w, call);
    w.L.t = at;
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    // The alarm channel is not proved yet: the first keeper is paged.
    expect(w.pagerSubscriptions.map((x) => x.endpoint)).toEqual([ADDRESS]);
    expect(journalOf(w)?.pager).toEqual([{ keeper_id: K1, state: "pending" }]);
    expect(w.live("hub").AlertTopicSubscriptions ?? "").toBe("");
    w.pagerSubscriptions[0] = { ...(w.pagerSubscriptions[0] as (typeof w.pagerSubscriptions)[0]), confirmed: true };

    const settings = await wireIndependentSettings(w, () => w.L.t);
    const record = await signAlertRoutes(
      w,
      settings,
      [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: channelFingerprint("C-0000000a", NONCE, ALARM) },
        {
          channel_id: "C-0000000c",
          role: "notice",
          kind: "email",
          keeper_id: K1,
          fp: channelFingerprint("C-0000000c", NONCE, ADDRESS),
        },
      ],
      new Map([
        ["C-0000000a", ALARM],
        ["C-0000000c", ADDRESS],
      ]),
    );
    w.L.t = record.lm + 4 * DAY;
    expect((await call({ op: "reconcile" }, w.L.t)).ok).toBe(true);
    // The alarm address reaches the pager through the hub's own subscription slots.
    expect(w.live("hub").AlertTopicSubscriptions).toBe(ALARM);
    // Nobody new is subscribed by the gate, nothing is removed, and the owner's row still says confirmed.
    expect(w.pagerSubscriptions).toEqual([expect.objectContaining({ endpoint: ADDRESS, confirmed: true })]);
    expect(journalOf(w)?.pager).toEqual([{ keeper_id: K1, state: "confirmed" }]);
    expect(journalOf(w)?.plans ?? []).not.toContainEqual(expect.objectContaining({ stack: "defend-pager" }));
  });

  it("sends one labelled Pager test through the existing gate publisher", async () => {
    const { w, call } = defendInstall({ genesisChoice: true, owner: "opened" });
    w.pagerSubscriptions.push({ protocol: "email", endpoint: ADDRESS, confirmed: true });
    const p = w.L.put("witness.test", K1, { route: "pager" }, { key: w.k });
    w.syncLedger();
    const at = p.lm + MIN;
    expect(
      fold(w.L.input(), { early: at, late: at }).decisions.find((d) => d.body_sha256 === p.body_sha256),
    ).toMatchObject({ alert_test: "pager", status: "applied" });
    const result = await call({ op: "reconcile" }, at);
    expect(result.ok).toBe(true);
    await call({ op: "reconcile" }, at + MIN);
    const publishes = w.requests
      .filter((r) => r.host.startsWith("sns."))
      .map((r) => new URLSearchParams(r.body.toString()))
      .filter((form) => form.get("Action") === "Publish");
    expect(
      publishes,
      JSON.stringify(
        w.requests
          .filter((r) => r.host.startsWith("sns.") || r.path.includes("alert-tests"))
          .map((r) => [r.method, r.path, new URLSearchParams(r.body.toString()).get("Action")]),
      ),
    ).toHaveLength(1);
    expect(publishes[0]?.get("TopicArn")).toBe(`arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`);
    expect(publishes[0]?.get("Message")).toBe("TEST RUN: this is a test notice from Warden");
    expect(journalOf(w)?.records).toContainEqual({
      record_sha256: p.body_sha256,
      outcome: "recorded",
      published_at_ms: at,
    });
  });

  async function signAlertRoutes(
    w: HeadWorld,
    settings: Awaited<ReturnType<typeof wireIndependentSettings>>,
    channels: Json[],
    addresses: ReadonlyMap<string, string>,
    sealer?: ReturnType<typeof doorSealer>,
  ) {
    const openings = channels.flatMap((row) => {
      const channel = row as { channel_id?: string; kind?: string; role?: string };
      const address = addresses.get(channel.channel_id ?? "");
      return channel.kind === "email" &&
        channel.role !== "report" &&
        address !== undefined &&
        channel.channel_id !== undefined
        ? [{ channel_id: channel.channel_id, nonce: NONCE, address }]
        : [];
    });
    const template = w.rel.contents.get(STACK_TEMPLATES.hub);
    if (!template) throw new Error("missing Hub template");
    const deployment = await reviewChannelDeployment(
      settings.cfn,
      settings.scope,
      settings.run(),
      settings.published,
      template,
      canon({ channels }),
      openings,
      null,
      sealer,
      (key) => Promise.resolve(w.release.latest(key)?.body ?? null),
    );
    if (!deployment) throw new Error("missing exact alert route review");
    const record = w.L.put(
      "witness.channels",
      K1,
      { channels, channel_deployment: deployment as unknown as Json },
      { key: w.k },
    );
    if (openings.length > 0)
      w.putBytes(w.release, doorKey(record.body_sha256), Buffer.from(openingBytes({ v: 1, openings })));
    w.syncLedger();
    return record;
  }

  it("notices the existing Pager topic once before applying a signed recipient addition", async () => {
    const { w, call, proveAlarm } = defendInstall({ alarm: "oncall@example.com" });
    proveAlarm();
    const added = "backup@example.com";
    const id = "C-0000000d";
    let now = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => now);
    const record = await signAlertRoutes(
      w,
      settings,
      [
        {
          channel_id: "C-0000000a",
          role: "alarm",
          kind: "email",
          fp: channelFingerprint("C-0000000a", NONCE, "oncall@example.com"),
        },
        {
          channel_id: "C-0000000c",
          role: "notice",
          kind: "email",
          keeper_id: K1,
          fp: channelFingerprint("C-0000000c", NONCE, ADDRESS),
        },
        { channel_id: id, role: "alarm", kind: "email", fp: channelFingerprint(id, NONCE, added) },
      ],
      new Map([
        ["C-0000000a", "oncall@example.com"],
        ["C-0000000c", ADDRESS],
        [id, added],
      ]),
    );
    const ring = (at: number) => {
      now = at;
      return call({ op: "reconcile" }, at);
    };
    await ring(record.lm + MIN);
    await ring(record.lm + 2 * MIN);
    const published = w.requests.filter(
      (r) => r.host.startsWith("sns.") && new URLSearchParams(r.body.toString()).get("Action") === "Publish",
    );
    expect(published).toHaveLength(1);
    const [publish] = published;
    if (publish === undefined) throw new Error("missing Pager notice");
    const request = new URLSearchParams(publish.body.toString());
    expect(request.get("TopicArn")).toBe(`arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`);
    expect(request.get("Message")).not.toContain(added);
    const receipt = w.requests.findIndex(
      (r) => r.method === "PUT" && r.path.includes(`gate/alert-addition-accepted/${record.body_sha256}.json`),
    );
    expect(receipt).toBeGreaterThan(w.requests.indexOf(publish));
    const change = w.requests.findIndex(
      (r) =>
        new URLSearchParams(r.body.toString()).get("Action") === "CreateChangeSet" &&
        decodeURIComponent(r.body.toString()).includes(added),
    );
    expect(change).toBeGreaterThan(receipt);
  });

  it("holds a signed recipient addition until the existing Pager topic accepts its notice", async () => {
    const { w, call, proveAlarm } = defendInstall({ alarm: "oncall@example.com" });
    proveAlarm();
    const added = "backup@example.com";
    const id = "C-0000000d";
    let now = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => now);
    const record = await signAlertRoutes(
      w,
      settings,
      [
        {
          channel_id: "C-0000000a",
          role: "alarm",
          kind: "email",
          fp: channelFingerprint("C-0000000a", NONCE, "oncall@example.com"),
        },
        {
          channel_id: "C-0000000c",
          role: "notice",
          kind: "email",
          keeper_id: K1,
          fp: channelFingerprint("C-0000000c", NONCE, ADDRESS),
        },
        { channel_id: id, role: "alarm", kind: "email", fp: channelFingerprint(id, NONCE, added) },
      ],
      new Map([
        ["C-0000000a", "oncall@example.com"],
        ["C-0000000c", ADDRESS],
        [id, added],
      ]),
    );
    const ring = (at: number) => {
      now = at;
      return call({ op: "reconcile" }, at);
    };
    const action = (r: (typeof w.requests)[number]) => new URLSearchParams(r.body.toString()).get("Action");
    const publishes = () => w.requests.filter((r) => r.host.startsWith("sns.") && action(r) === "Publish");
    w.pagerPublishRefused = true;
    await ring(record.lm + MIN);
    expect(publishes()).toHaveLength(1);
    const carries = (r: (typeof w.requests)[number]) =>
      action(r) === "CreateChangeSet" && decodeURIComponent(r.body.toString()).includes(added);
    expect(w.requests.some(carries)).toBe(false);
    expect(JSON.stringify(journalOf(w))).toContain("The alert addition notice could not be verified.");
    w.pagerPublishRefused = false;
    const before = w.requests.length;
    await ring(record.lm + 2 * MIN);
    await ring(record.lm + 3 * MIN);
    expect(publishes()).toHaveLength(2);
    const retried = w.requests.findIndex((r, i) => i >= before && r.host.startsWith("sns.") && action(r) === "Publish");
    const change = w.requests.findIndex(carries);
    expect(change).toBeGreaterThan(retried);
  });

  it("keeps a refused alarm slot until the new webhook and recipient set finishes its widening lock", async () => {
    const { w, sign, bell, slots, reduced, backup, other } = await refusedAlarmRemoval("eks", true);
    const retained = slots();
    backup.confirmed = true;
    await bell(w.L.t + HOUR);
    expect(slots()).toBe(retained);
    const address = "https://example.invalid/report";
    const staged = w.L.put(
      "secret.stage",
      K1,
      { secret: "notify_address", value_id: "v_report", fingerprint: sha(address) },
      { key: w.k },
    );
    w.putBytes(w.release, doorKey(staged.body_sha256), Buffer.from(openingBytes({ v: 1, value: address })));
    w.syncLedger();
    await bell(staged.lm + 25 * HOUR);
    const projection = w.release.latest(`gate/derived/webhook-host/${staged.body_sha256}.json`);
    expect(projection?.body.toString()).toBe(JSON.stringify("example.invalid"));
    expect(w.live("hub").WebhookHosts).toBe("");
    const addition = await sign([
      ...reduced,
      { channel_id: "C-0000000d", role: "report", kind: "webhook", fp: sha(address) },
    ]);
    await bell(addition.lm + DAY);
    expect(slots()).toBe(retained);
    expect(w.live("hub").WebhookHosts).toBe("");
    await bell(addition.lm + DAY + 10 * MIN);
    expect(fold(w.L.input(), w.L.now()).decisions.find((d) => d.body_sha256 === addition.body_sha256)).toMatchObject({
      cls: "root",
      status: "applied",
    });
    expect(journalOf(w)?.records).toContainEqual(
      expect.objectContaining({ record_sha256: addition.body_sha256, outcome: "applied" }),
    );
    expect(slots()).toBe(`,${other}`);
    expect(w.live("hub").WebhookHosts).toBe("example.invalid");
    const removal = await sign(reduced);
    await bell(removal.lm + DAY);
    expect(w.live("hub").WebhookHosts).toBe("example.invalid");
    await bell(removal.lm + DAY + 10 * MIN);
    const decision = fold(w.L.input(), w.L.now()).decisions.find((d) => d.body_sha256 === removal.body_sha256);
    expect(decision).toMatchObject({ cls: "root", status: "applied" });
    expect(w.live("hub").WebhookHosts).toBe("");
    expect(slots()).toBe(`,${other}`);
  });

  async function refusedAlarmRemoval(hosting: "ecs" | "eks", installAddition: boolean) {
    const alarm = "oncall@example.com";
    const other = "second@example.com";
    const { w, call, enable, proveAlarm } = defendInstall({ alarm, ...(hosting === "ecs" ? { hosting } : {}) });
    proveAlarm();
    const email = (channel_id: string, address: string, role: "alarm" | "notice") => ({
      channel_id,
      role,
      kind: "email",
      fp: channelFingerprint(channel_id, NONCE, address),
      ...(role === "notice" ? { keeper_id: K1 } : {}),
    });
    const first = email("C-0000000a", alarm, "alarm");
    const second = email("C-0000000b", other, "alarm");
    const notice = email("C-0000000c", ADDRESS, "notice");
    const previous = [first, notice, second];
    const reduced = [notice, second];
    const settings = await wireIndependentSettings(w, () => w.L.t);
    const addresses = new Map([
      [first.channel_id, alarm],
      [second.channel_id, other],
      [notice.channel_id, ADDRESS],
    ]);
    const sign = (channels: Json[]) => signAlertRoutes(w, settings, channels, addresses);
    const bell = async (at: number) => {
      w.L.t = at;
      expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    };
    const state = () => fold(w.L.input(), w.L.now());
    const decision = (sha: string) => state().decisions.find((d) => d.body_sha256 === sha);
    await bell(enable.lm + 73 * HOUR);
    const initial = await sign([first, notice]);
    await bell(initial.lm + 4 * DAY);
    expect(w.live("hub").AlertTopicSubscriptions).toBe(alarm);
    w.pagerSubscriptions.push({ protocol: "email", endpoint: alarm, confirmed: true });
    const add = await sign(previous);
    expect(decision(add.body_sha256)).toMatchObject({ cls: "loud", status: "applied" });
    const backup = { protocol: "email", endpoint: other, confirmed: false };
    if (installAddition) {
      await bell(add.lm + MIN);
      w.pagerSubscriptions.push(backup);
    }
    const slots = () => w.live("hub").AlertTopicSubscriptions;
    const refused = await sign(reduced);
    expect(decision(refused.body_sha256)).toMatchObject({ cls: "root", lock_s: 86400 });
    await bell(refused.lm + 73 * HOUR);
    expect(journalOf(w)?.records).toContainEqual(
      expect.objectContaining({
        record_sha256: refused.body_sha256,
        refusal: "GATE_PAGER_RECIPIENT_REQUIRED",
      }),
    );
    expect(slots()).toBe(installAddition ? [alarm, other].join(",") : alarm);
    return { w, sign, bell, state, decision, slots, refused, previous, reduced, first, notice, backup, other };
  }

  describe.each(["ecs", "eks"] as const)("re-signing alarm recipients on %s", (hosting) => {
    it("refuses an identical signed list that would remove a retained recipient without the wait", async () => {
      const { w, sign, decision, bell, slots, reduced, backup } = await refusedAlarmRemoval(hosting, true);
      backup.confirmed = true;
      const before = slots();
      const repeated = await sign(reduced);
      expect(decision(repeated.body_sha256)).toMatchObject({ cls: "loud", lock_s: 0 });
      await bell(repeated.lm + MIN);
      expect(journalOf(w)?.records).toContainEqual(
        expect.objectContaining({ record_sha256: repeated.body_sha256, refusal: "GATE_PARAM_TRANSITION" }),
      );
      expect(slots()).toBe(before);
    });

    it("restores the retained list then waits for a fresh removal", async () => {
      const { w, sign, bell, state, decision, slots, refused, previous, reduced, backup, other } =
        await refusedAlarmRemoval(hosting, true);
      const executions = w.executed.length;
      const before = slots();
      const restored = await sign(previous);
      expect(decision(restored.body_sha256)).toMatchObject({ cls: "loud", lock_s: 0, status: "applied" });
      await bell(restored.lm + MIN);
      expect(w.executed).toHaveLength(executions);
      expect(slots()).toBe(before);
      const fresh = await sign(reduced);
      await bell(fresh.lm + 23 * HOUR);
      expect(decision(fresh.body_sha256)).toMatchObject({ cls: "root", lock_s: 86400, status: "locked" });
      expect(slots()).toBe(before);
      backup.confirmed = true;
      await bell(fresh.lm + 72 * HOUR + 5 * MIN);
      expect(decision(fresh.body_sha256)?.status).toBe("applied");
      expect(slots()).toBe(`,${other}`);
      const h = await consoleHarness([], { empty: true });
      h.clock.now = new Date(w.L.t);
      if (hosting === "ecs") h.deps.config.hosting = hosting;
      h.deps.authority = {
        fold: async () => state(),
        body: async () => null,
        keeperOf: () => null,
        invoke: () => Promise.reject(new Error("unexpected invocation")),
        outcomes: new SignOutcomes(),
      };
      h.deps.gateJournal = async () => journalOf(w)?.records ?? null;
      const ledger = await h.get(VIEWER, "/ledger");
      expect(ledger.status).toBe(200);
      const [records, refusals] = ledger.body.split("<h2>Refused</h2>");
      expect(refusals).toContain(sealWords(refused.body_sha256));
      expect(refusals).toContain("sign a fresh change");
      for (const r of [restored, fresh]) expect(records).toContain(sealWords(r.body_sha256));
      // Under load this took 16.1 s. Restoring the signed list and completing a fresh removal are one sequence.
    }, 50_000);

    async function refusedFullHub(drifted?: readonly string[]) {
      const alarm = "oncall@example.com";
      const { w, call, enable, proveAlarm } = defendInstall({ alarm, ...(hosting === "ecs" ? { hosting } : {}) });
      proveAlarm();
      const bell = async (at: number) => {
        w.L.t = at;
        expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
      };
      await bell(enable.lm + 73 * HOUR);
      await bell(w.L.t + MIN);
      w.pagerSubscriptions.push({ protocol: "email", endpoint: alarm, confirmed: true });
      const email = (id: string, address: string) => ({
        channel_id: id,
        role: "alarm",
        kind: "email",
        fp: channelFingerprint(id, NONCE, address),
      });
      const first = email("C-0000000a", alarm);
      const notice = {
        ...email("C-0000000c", ADDRESS),
        role: "notice",
        keeper_id: K1,
      };
      const signed = [first, notice];
      const settings = await wireIndependentSettings(w, () => w.L.t);
      const addresses = new Map([
        [first.channel_id, alarm],
        [notice.channel_id, ADDRESS],
      ]);
      const bodies = new Map<string, string>();
      const reviewSealer = doorSealer(new Uint8Array(32).fill(7), "alert-review");
      const sign = async (channels: Json[]) => {
        const record = await signAlertRoutes(w, settings, channels, addresses, reviewSealer);
        bodies.set(record.body_sha256, record.body_c14n);
        return record;
      };
      const live = () => w.live("hub").AlertTopicSubscriptions;
      const initial = await sign(signed);
      await bell(initial.lm + 4 * DAY);
      for (const suffix of ["d", "e", "f"]) {
        const address = `slot-${suffix}@example.com`;
        const channel_id = `C-0000000${suffix}`;
        addresses.set(channel_id, address);
        signed.push(email(channel_id, address));
        const addition = await sign([...signed]);
        await bell(addition.lm + MIN);
        w.pagerSubscriptions.push({ protocol: "email", endpoint: address, confirmed: false });
      }
      expect(live()).toBe([alarm, "slot-d@example.com", "slot-e@example.com", "slot-f@example.com"].join(","));
      const address = "second@example.com";
      const replacement = email("C-0000000b", address);
      addresses.set(replacement.channel_id, address);
      const next = [replacement, ...signed.slice(1, drifted ? -1 : undefined)];
      const refused = await sign(next);
      if (drifted) w.live("hub").AlertTopicSubscriptions = [alarm, ...drifted].join(",");
      const before = live();
      await bell(refused.lm + 73 * HOUR);
      expect(journalOf(w)?.records).toContainEqual(
        expect.objectContaining({
          record_sha256: refused.body_sha256,
          refusal: drifted ? "GATE_PARAM_TRANSITION" : "GATE_PAGER_RECIPIENT_REQUIRED",
        }),
      );
      expect(live()).toBe(before);
      return { w, refused, alarm, address, first, next, before, bell, sign, live, settings, bodies, reviewSealer };
    }

    it("refuses to draft a fifth alarm slot when all four installed slots are needed", async () => {
      const { w, next, first, sign, bell, before, live } = await refusedFullHub();
      const executions = w.executed.length;
      const decisions = w.L.mailbox.length;
      await expect(sign([...next, first])).rejects.toThrow("missing exact alert route review");
      await bell(w.L.t + MIN);
      expect(w.L.mailbox).toHaveLength(decisions);
      expect(w.executed).toHaveLength(executions);
      expect(live()).toBe(before);
      // Under load this took 16.3 s. The refusal requires a full hub with four signed alarm slots.
    }, 50_000);

    const slotD = "slot-d@example.com";
    const slotE = "slot-e@example.com";
    const slotF = "slot-f@example.com";
    it.each([
      { retained: [slotE, slotD], count: 2 },
      { retained: [slotE, slotD, slotF], count: 3 },
    ])("the refusal journal retains the prior slot hash after $count live recipients drift", async ({ retained }) => {
      // Outside changes during the wait: A remains confirmed. Both requests sign B,D,E.
      const { w, alarm, next, live, refused } = await refusedFullHub(retained);
      expect(next.map((c) => c.channel_id)).toEqual(["C-0000000b", "C-0000000c", "C-0000000d", "C-0000000e"]);
      expect(live()).toBe([alarm, ...retained].join(","));
      const run = journalOf(w);
      expect(run?.drift).toContain("hub.AlertTopicSubscriptions");
      expect(run?.written.hub?.AlertTopicSubscriptions).toBe(
        createHash("sha256").update([alarm, slotD, slotE, slotF].join(",")).digest("hex"),
      );
      const rows = await readJournalEntries({
        get: async (key) => w.release.latest(key)?.body ?? null,
        list: async (prefix, max) =>
          w.release.objects
            .map((o) => o.key)
            .filter((k) => k.startsWith(prefix))
            .sort()
            .slice(0, max),
      });
      expect(rows?.find((r) => r.record_sha256 === refused.body_sha256)).toEqual({
        observed_at_ms: run?.at_ms,
        record_sha256: refused.body_sha256,
        outcome: "refused",
        refusal: "GATE_PARAM_TRANSITION",
        retry_nonce: expect.any(String),
      });
    });

    it("recovers a full hub with two ordinary address replacements and records both waits in the Ledger", async () => {
      const { w, refused, alarm, address, before, bell, live, settings, bodies, reviewSealer } = await refusedFullHub();
      const h = await consoleHarness([], { empty: true });
      if (hosting === "ecs") h.deps.config.hosting = hosting;
      const state = () => fold(w.L.input(), w.L.now());
      const sealer = doorSealer(new Uint8Array(32).fill(7));
      let activeReviewSealer = sealer;
      h.deps.authority = {
        fold: async () => state(),
        keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
        outcomes: new SignOutcomes(),
        invoke: () => Promise.reject(new Error("unexpected invocation")),
        sealDoor: sealer.seal,
        body: async (hash) => bodies.get(hash) ?? null,
        reviewChannelDeployment: (state, fields, openings, previous) => {
          const template = w.rel.contents.get(STACK_TEMPLATES.hub);
          if (!template) throw new Error("missing Hub template");
          return reviewChannelDeployment(
            settings.cfn,
            settings.scope,
            state,
            settings.published,
            template,
            fields,
            openings,
            previous,
            activeReviewSealer,
          );
        },
      };
      h.deps.gateJournal = async () => journalOf(w)?.records ?? null;
      async function draftReplacement(old: string, value: string) {
        h.clock.now = new Date(w.L.t + MIN);
        const page = (await h.get(ALICE, "/settings?tab=alerts")).body;
        const row = page.split(`id="s-ch-${old}"`)[1]?.split("</form>")[0];
        expect(row).toContain('value="restage"');
        const review = await h.post(
          ALICE,
          "/authority/witness.channels/draft",
          {
            channel_form: "1",
            op: "restage",
            channel_id: old,
            address: value,
            note: "Update the alarm rotation.",
          },
          AUTHORITY_DRAFT_FORM,
        );
        return review;
      }
      async function replace(old: string, value: string) {
        const review = await draftReplacement(old, value);
        expect(review.status).toBe(200);
        expect(review.body).toContain("Waits 1 hour with two approvers, 24 hours with one approver");
        const encoded = /\/warrant#([A-Za-z0-9_-]+)/.exec(review.body)?.[1];
        if (!encoded) throw new Error("missing signer link");
        const link = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
        expect(link.body).not.toContain(address);
        expect(link.body).not.toContain(value);
        const signer = await openDraftWarrant(encoded, w.L.instance);
        expect(signer.sections()[0]?.rows, signer.lede.textContent).toContainEqual([
          "Alert deployment plan (hash)",
          JSON.parse(link.body).channel_deployment.intent_sha256,
        ]);
        expect(signer.button("Sign with your passkey"), "witness.channels draft").toBeDefined();
        const record = w.L.put(
          "witness.channels",
          K1,
          {},
          {
            key: w.k,
            header: JSON.parse(link.body),
            lm: h.clock.now.getTime() + MIN,
          },
        );
        expect(record.body_c14n).toBe(link.body);
        bodies.set(record.body_sha256, record.body_c14n);
        const seal = proveSeal("witness.channels", link.body, sealer.open(link.door, record.body_sha256) ?? "");
        if (!seal || !("openings" in seal) || !seal.openings[0]) throw new Error("missing signed opening");
        w.putBytes(w.release, doorKey(record.body_sha256), Buffer.from(openingBytes(seal)));
        w.syncLedger();
        const previous = live();
        await bell(record.lm + 23 * HOUR);
        expect(state().decisions.find((d) => d.body_sha256 === record.body_sha256)).toMatchObject({
          cls: "root",
          lock_s: 86400,
          status: "locked",
        });
        expect(live()).toBe(previous);
        await bell(record.lm + 72 * HOUR + 5 * MIN);
        expect(state().decisions.find((d) => d.body_sha256 === record.body_sha256)?.status).toBe("applied");
        return { record, added: seal.openings[0].channel_id };
      }
      h.clock.now = new Date(w.L.t);
      const alertPanel = (await h.get(VIEWER, "/settings?tab=alerts")).body
        .split('id="alert-recipient-refusal"')[1]
        ?.split("</div>")[0];
      expect(alertPanel).toContain(escHtml(LEDGER_WORDS.parameter_refusal("GATE_PAGER_RECIPIENT_REQUIRED")));
      expect(alertPanel).toContain(ALERTS_WORDS.after_refusal);
      expect(alertPanel?.match(/href="#s-ch-row-C-[0-9a-f]+"/g)).toEqual(
        ["b", "d", "e", "f"].map((suffix) => `href="#s-ch-row-C-0000000${suffix}"`),
      );
      expect(alertPanel).not.toContain("C-0000000a");
      expect(alertPanel).not.toContain("<form");
      expect(live()).toBe(before);
      const unread = await draftReplacement("C-0000000d", alarm);
      expect(unread.status).toBe(409);
      expect(unread.body).not.toContain("/warrant#");
      expect(live()).toBe(before);
      activeReviewSealer = reviewSealer;
      const keep = await replace("C-0000000d", alarm);
      expect(live()).toBe([alarm, address, "slot-e@example.com", "slot-f@example.com"].join(","));
      w.pagerSubscriptions.push({ protocol: "email", endpoint: address, confirmed: true });
      const finish = await replace(keep.added, "slot-d@example.com");
      expect(live()).toBe(["slot-d@example.com", address, "slot-e@example.com", "slot-f@example.com"].join(","));
      h.clock.now = new Date(w.L.t);
      expect((await h.get(ALICE, "/settings?tab=alerts")).body).not.toContain('id="alert-recipient-refusal"');
      const ledger = await h.get(VIEWER, "/ledger");
      expect(ledger.status).toBe(200);
      const [records, refusals] = ledger.body.split("<h2>Refused</h2>");
      expect(refusals).toContain(sealWords(refused.body_sha256));
      for (const step of [keep, finish]) expect(records).toContain(sealWords(step.record.body_sha256));
      // Under load this took 23.8 s. Both replacements must follow the same wait and Ledger history.
    }, 75_000);

    it("restoring the live list takes root when the bell missed an addition", async () => {
      const { sign, decision, first, notice } = await refusedAlarmRemoval(hosting, false);
      const restore = await sign([first, notice]);
      expect(decision(restore.body_sha256)).toMatchObject({ cls: "root", lock_s: 86400, status: "locked" });
    });

    it("restoring the previous signed list installs the missed addition", async () => {
      const { w, sign, decision, bell, slots, previous, other } = await refusedAlarmRemoval(hosting, false);
      const before = slots();
      const executions = w.executed.length;
      const restore = await sign(previous);
      expect(decision(restore.body_sha256)).toMatchObject({ cls: "loud", lock_s: 0, status: "applied" });
      await bell(restore.lm + MIN);
      expect(w.executed.slice(executions).map((c) => c.stack)).toEqual(["wardensec-hub"]);
      expect(slots()).toBe(`${before},${other}`);
    });
  });

  it("with an alarm channel proved from the start the owner is not added to the pager", async () => {
    const ALARM = "oncall@example.com";
    const { w, call, proveAlarm } = defendInstall({ alarm: ALARM, genesisChoice: true });
    const { at } = await seedActiveDefend(w, call);
    proveAlarm();
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    expect(w.subscriptions.map((x) => x.endpoint)).toEqual([ADDRESS]);
    expect(w.pagerSubscriptions).toEqual([]);
    expect(journalOf(w)?.pager).toBeUndefined();
  });

  it("a Subscribe AWS refused leaves the owner's row not known, never pending", async () => {
    const { w, call } = defendInstall({ genesisChoice: true, owner: "opened" });
    const { at } = await seedActiveDefend(w, call);
    w.subscribeFails = true;
    const r = await call({ op: "reconcile" }, at);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(w.subscriptions).toEqual([]);
    expect(journalOf(w)?.plans).toContainEqual(
      expect.objectContaining({
        stack: "defend-confirm",
        executed: false,
        refusals: ["GATE_SNS_SUBSCRIPTION_DECLINED"],
      }),
    );
    expect(journalOf(w)?.confirm).toEqual([{ keeper_id: K1, state: "unread" }]);
  });

  it("without the genesis opening the owner is not subscribed and the bell waits", async () => {
    const { w, call } = defendInstall({ genesisChoice: true, owner: "unopened" });
    w.a17Readback = a17ReadbackRecord(w.L.genesisHash as string) as string;
    const r = await call({ op: "reconcile" }, w.L.t + MIN);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(w.subscriptions).toEqual([]);
    expect(journalOf(w)?.refusals).toContainEqual(
      expect.objectContaining({ code: "GATE_EXECUTE_PENDING", detail: expect.stringContaining("channel") }),
    );
    expect(journalOf(w)?.confirm).toEqual([{ keeper_id: K1, state: "unproved" }]);
  });

  it.each(["eks", "ecs"] as const)(
    "reads %s Defend inputs without recording A17 or writing a change set",
    async (hosting) => {
      const { w, call } = defendInstall({
        ...(hosting === "ecs" ? { hosting } : {}),
        genesisChoice: true,
        signed: false,
      });
      const ask = {
        op: "readback",
        install_id: INSTALL,
        genesis_hash: w.L.genesisHash,
        check: true,
        release_sha256: w.rel.sha,
      };
      const count = w.executed.length;
      const calls = w.operations().length;
      const answer = await call(ask);
      expect(answer).toMatchObject({
        ok: false,
        op: "readback",
        refusals: [
          expect.objectContaining({
            code: "GATE_PARAM_NOT_READ",
            detail: expect.stringContaining("VerifierSignedVersion"),
          }),
        ],
      });
      const preparation = await reviewPrepare(w, call, w.L.t + MIN);
      expect(preparation.parameters).toMatchObject({ DeploymentStage: "prepare", VerifierSignedVersion: "" });
      expect(preparation.code).toEqual({});
      expect(w.executed).toHaveLength(count);
      expect(w.a17Readback).toBeNull();
      expect(
        w
          .operations()
          .slice(calls)
          .filter((op) => /^(Create|Execute|PUT |Delete|Subscribe)/.test(op)),
      ).toEqual([expect.stringMatching(/^PUT .*\/gate\/defend-deployment\/[0-9a-f]{64}\.json$/)]);
      expect(await call({ ...ask, release_sha256: "0".repeat(64) })).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_PLAN_STALE" }],
      });
      if (hosting === "eks") {
        for (let n = 3; n <= 6; n++) w.vpc.subnets[`subnet-0aaaaaaaaaaaaaaa${n}`] = `10.0.${n}.0/24`;
        const refused = await call(ask);
        expect(JSON.stringify(refused)).toContain("more than 4 control-plane subnets");
      } else {
        w.stack("runtime", { InstallId: INSTALL }, {});
        const refused = await call(ask);
        expect(JSON.stringify(refused)).toContain("NatEgressCidrs");
      }
      expect(w.executed).toHaveLength(count);
    },
  );

  it("reads the fence writer version with its signed bytes and refuses a null version", async () => {
    const { w, call, fenceKey } = defendInstall({ genesisChoice: true });
    const ask = {
      op: "readback",
      install_id: INSTALL,
      genesis_hash: w.L.genesisHash,
      check: true,
      release_sha256: w.rel.sha,
    };
    const index = w.signed.objects.findIndex((row) => row.key === fenceKey);
    const signed = w.signed.objects[index];
    if (!signed) throw new Error("missing signed writer");
    const read = async () => {
      const result = await call(ask);
      if (result.ok) throw new Error("the verifier still needs its activation version");
      return result.refusals.filter((r) => r.detail.startsWith("FenceWriterSignedVersion:"));
    };
    expect(await read()).toEqual([]);
    w.signed.objects[index] = { ...signed, versionId: "null" };
    expect(await read()).toEqual([
      expect.objectContaining({
        code: "GATE_PARAM_NOT_READ",
        detail: expect.stringContaining("signed fence writer archive version"),
      }),
    ]);
    expect(w.executed).toHaveLength(0);
  });

  it("refuses the legacy A17 write and leaves the Hub and Defend stacks unchanged", async () => {
    const { w, call } = defendInstall({ genesisChoice: true });
    const ask = {
      op: "readback",
      install_id: INSTALL,
      genesis_hash: w.L.genesisHash as string,
      answer_sha256: sha("yes"),
    };
    await expect(call(ask, w.L.t + MIN)).resolves.toMatchObject({ ok: false });
    expect(w.a17Readback).toBeNull();
    expect(w.executed).toEqual([]);
    expect(w.stacks.has("wardensec-defend")).toBe(false);
  });

  it("does not assign a stack policy to a regional Defend cluster from a Gate ring", async () => {
    const { w, call, enable } = defendInstall();
    const name = stageDefendCluster(w, "edge-eks");
    expect((await call({ op: "reconcile" }, enable.lm + 73 * HOUR)).ok).toBe(true);
    expect(w.stackPolicies.has(name)).toBe(false);
    expect(w.operations()).not.toContain("SetStackPolicy");
    expect(w.requests.some((request) => request.host === "cloudformation.us-east-1.amazonaws.com")).toBe(true);
  });

  it("leaves a case-sensitive Defend cluster rollback for the applier's recorded operation check", async () => {
    const { w, call, enable } = defendInstall({ edge: "Prod-Main" });
    const stack = stageDefendCluster(w, "Prod-Main", "UPDATE_ROLLBACK_FAILED");
    expect((await call({ op: "reconcile" }, enable.lm + 73 * HOUR)).ok).toBe(true);
    expect(w.stackPolicies.has(stack)).toBe(false);
    expect(w.continued).toEqual([]);
    expect(w.stacks.get(stack)?.status).toBe("UPDATE_ROLLBACK_FAILED");
    expect(w.operations()).not.toContain("ContinueUpdateRollback");
  });

  it("keeps the Hub's DefendEnabled at no before the hold and without a console", async () => {
    const early = defendInstall();
    await early.call({ op: "reconcile" }, early.enable.lm + 71 * HOUR);
    expect(early.w.live("hub").DefendEnabled).toBe("no");
    const { w, call, enable } = defendInstall({ console: false });
    for (const h of [73, 74]) expect((await call({ op: "reconcile" }, enable.lm + h * HOUR)).ok).toBe(true);
    expect(w.stacks.has("wardensec-defend")).toBe(false);
    expect(w.live("hub").DefendEnabled).toBe("no");
    expect(w.executed).toEqual([]);
  });

  it("keeps the Hub off when a Defend stack has rolled back without its activation", async () => {
    const { w, call, enable } = defendInstall();
    w.stack("defend", startingValues("defend", { DeploymentStage: "prepare" }));
    for (const status of ["ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]) {
      w.setStatus("wardensec-defend", status);
      expect((await call({ op: "reconcile" }, enable.lm + 73 * HOUR)).ok).toBe(true);
      expect(w.live("hub").DefendEnabled).toBe("no");
    }
    expect(w.executed).toEqual([]);
  });

  it("turns the local member and cluster stacks off with an exact signed stand-down and deletes nothing", async () => {
    const { w, call, enable } = defendInstall();
    let now = enable.lm + 73 * HOUR;
    const settings = await wireIndependentSettings(w, () => now);
    w.L.wait(73 * HOUR);
    w.stack("defend", startingValues("defend", { DeploymentStage: "active" }));
    w.stack(
      "memberDefend",
      startingValues("memberDefend", {
        DefendEnabled: "yes",
        HubAccountId: ACCOUNT,
        HubRegion: REGION,
        GlobalRegion: REGION,
        ProtectedPrincipals: ROLE,
        FenceWriterSignedKey: `member-code/${sha("protected member archive")}`,
        FenceWriterSignedVersion: "writer-version",
        FenceWriterCodeSha256: Buffer.from(sha("protected member archive"), "hex").toString("base64"),
        SigningProfileVersionArn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/wardensec_abcd2345/AbCdEf1234`,
        Release: "v1.4.2",
        ...DEFEND_OUT,
      }),
    );
    w.live("cluster").NodeGroupName = "wardensec";
    w.live("cluster").DefendEnabled = "yes";
    w.live("hub").DefendEnabled = "yes";
    for (const name of ["wardensec-cluster", "wardensec-member-defend"]) {
      const live = w.stacks.get(name);
      const template = w.rel.contents.get(`${name}.yaml`);
      if (!live || !template) throw new Error("no running stack fixture");
      live.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
      live.template = Buffer.from(template).toString("utf8");
    }
    w.changesOf.set("wardensec-member-defend", [
      { action: "Remove", id: "FenceWriterFunction", type: "AWS::Lambda::Function", replacement: "" },
    ]);
    const local = await reviewDefendStandDown(settings.cfn, settings.scope, settings.published, w.rel.contents);
    if (!local || local.length !== 2) throw new Error("no local stand-down review");
    const fields = { local_deployment: local as unknown as Json };
    await seeDraft(w, settings.run(), "defend.disable", "defend", fields, "Reviewed local stacks to turn off");
    const disable = w.L.put("defend.disable", K1, fields, { key: w.k });
    w.syncLedger();
    now = disable.lm + 25 * HOUR;
    const sent = local[0] as DeploymentIntent;
    const altered = { ...sent, parameters: { ...sent.parameters, DefendEnabled: "yes" } };
    await expect(
      w.functions.get("wardensec-applier")?.({
        op: "apply",
        intent: canon(altered),
        approval_sha256: disable.body_sha256,
        intent_hashes: local.map((intent) => deploymentIntentSha256(intent === sent ? altered : intent)),
      }),
    ).resolves.toEqual({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    expect(w.executed).toEqual([]);
    const r = await call({ op: "reconcile" }, now);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(w.stacks.get("wardensec-member-defend")?.params.DefendEnabled).toBe("no");
    expect(w.live("cluster").DefendEnabled).toBe("no");
    expect(w.stacks.get("wardensec-defend")?.status).toBe("UPDATE_COMPLETE");
    expect(w.stacks.get("wardensec-member-defend")?.params.ProtectedPrincipals).toBe(ROLE);
    expect(w.live("hub").DefendEnabled).toBe("yes");
    expect(w.deletedStacks).toEqual([]);
    expect(w.executed.map(({ name }) => name)).toEqual([
      expect.stringMatching(/^wd-applier-/),
      expect.stringMatching(/^wd-applier-/),
    ]);
  });

  it("reviews an enclave /24 outside the hub VPC ranges before any deployment", async () => {
    const { w, call, enable } = defendInstall();
    w.vpc.routes.push({ destination: "10.255.0.0/23", local: true }, { destination: "10.0.0.0/8", local: false });
    const prepared = await reviewPrepare(w, call, enable.lm + 73 * HOUR);
    expect(prepared.parameters.EnclaveCidr).toBe("10.255.2.0/24");
    expect(w.executed).toEqual([]);
  });

  it.each(["eks", "ecs"] as const)(
    "keeps a failed Defend create terminal when its target later looks ready (%s)",
    async (hosting) => {
      const { w, call, enable } = defendInstall(hosting === "ecs" ? { hosting } : {});
      w.stack("memberDefend", startingValues("memberDefend", { DefendEnabled: "no" }));
      w.setStatus("wardensec-member-defend", "ROLLBACK_COMPLETE");
      expect((await call({ op: "reconcile" }, enable.lm + 73 * HOUR)).ok).toBe(true);
      expect(w.stacks.get("wardensec-member-defend")?.status).toBe("ROLLBACK_COMPLETE");
      w.failCreate.clear();
      expect((await call({ op: "reconcile" }, enable.lm + 74 * HOUR)).ok).toBe(true);
      expect(w.stacks.get("wardensec-member-defend")?.status).toBe("ROLLBACK_COMPLETE");
      expect(w.executed).toEqual([]);
      expect(w.deletedStacks).toEqual([]);
    },
  );

  it("deploys nothing without a signed verifier zip for the adopted release, and says what it could not read", async () => {
    const { w, call, enable } = defendInstall({ signed: false });
    const r = await call({ op: "reconcile" }, enable.lm + 73 * HOUR);
    expect(r.ok).toBe(true);
    expect(w.stacks.get("wardensec-defend")?.status ?? "absent").not.toMatch(/COMPLETE/);
    expect(executedOf(w, "wardensec-member-defend")).toHaveLength(0);
    const journal = journalOf(w);
    expect(journal?.records).not.toContainEqual(expect.objectContaining({ record_sha256: enable.body_sha256 }));
    expect(journal?.plans).toContainEqual(
      expect.objectContaining({ stack: "defend", refusals: expect.arrayContaining(["GATE_PARAM_NOT_READ"]) }),
    );
    expect(w.subscriptions).toEqual([]);
  });

  it("refuses Defend without a Defend licence: the record is not admitted and a plan of the Defend stack is refused", async () => {
    const { w, call, enable } = defendInstall({ license: "watch" });
    const r = await call({ op: "reconcile" }, enable.lm + 73 * HOUR);
    expect(r.ok).toBe(true);
    expect(w.stacks.has("wardensec-defend")).toBe(false);
    expect(w.subscriptions).toEqual([]);
    const plan = await call(
      { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-defend", keeper_params: {} },
      enable.lm + 73 * HOUR,
    );
    expect(plan.ok).toBe(false);
    expect(JSON.stringify(plan)).toContain("GATE_NEEDS_DEFEND_LICENSE");
  });
});

describe("release adoption on a real install", () => {
  const lambdaCalls = (w: HeadWorld) => w.requests.filter((r) => r.host.startsWith("lambda.")).length;

  it.each([true, false])("retains the first adoption pager result when publish acceptance is %s", async (accepted) => {
    const { w, call } = await installed();
    const step = vi.spyOn(adoption, "adoptionStep");
    const at = w.L.t + MIN;
    expect((await call({ op: "reconcile" }, at)).ok).toBe(true);
    const deps = step.mock.calls[0]?.[0];
    if (!deps) throw new Error("Missing adoption dependencies");
    const code = "GATE_ADOPT_HEALTH_UNPROVEN";
    const detail = "Workload health could not be verified.";
    const key = `gate/adoption-notices/${at}-${code}.json`;
    const start = w.requests.length;
    w.pagerPublishRefused = !accepted;
    expect(await deps.tellOwner(code, detail)).toBe(accepted);
    const publishes = w.requests
      .slice(start)
      .filter((r) => r.host.startsWith("sns."))
      .map((r) => new URLSearchParams(r.body.toString()));
    expect(publishes).toHaveLength(1);
    expect(Object.fromEntries(publishes[0] ?? [])).toMatchObject({
      Action: "Publish",
      TopicArn: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
      Subject: "Warden release health",
      Message: `${code}\n\n${detail}`,
    });
    const first = w.release.latest(key);
    expect(JSON.parse(first?.body.toString() ?? "null")).toEqual({
      at,
      code,
      accepted,
      messageId: accepted ? "00000000-0000-4000-8000-000000000001" : null,
    });
    w.pagerPublishRefused = accepted;
    expect(await deps.tellOwner(code, detail)).toBe(!accepted);
    const puts = w.requests.slice(start).filter((r) => r.method === "PUT" && r.path.endsWith(key));
    expect(puts).toHaveLength(2);
    for (const put of puts) {
      expect(put.headers["if-none-match"]).toBe("*");
      expect(put.headers["if-match"]).toBeUndefined();
      expect(put.headers["x-amz-checksum-sha256"]).toBe(createHash("sha256").update(put.body).digest("base64"));
    }
    expect(w.release.latest(key)).toEqual(first);
  });

  it("accepts the Console's return to the founding release and requests its reviewed deployment", async () => {
    const { w, call } = await installed();
    // Both signed indexes are out: the second is issued a day after the first, and each lasts 30 days.
    w.L.wait(Date.parse("2027-04-06T00:00:00Z") - w.L.t);
    const next = w.addRelease({ seq: 16, release: "v1.4.3", salt: "next" });
    const kernel = (r: typeof next) => r.m.files["authority-kernel.js"]?.sha256 ?? "";
    const state = () =>
      fold(
        w.L.input({
          trust: {
            models: [],
            release: { release_sha256: next.sha, kernel_sha256: kernel(next), guards: next.m.guards },
          },
        }),
        w.L.now(),
      );
    const sign = (fields: Record<string, Json>) => {
      const record = w.L.put("release.adopt", w.k.keeper, fields, { key: w.k });
      w.L.wait(3 * DAY + 10 * MIN);
      w.syncLedger();
      return record;
    };
    sign({
      version: "1.4.3",
      release_sha256: next.sha,
      kernel_sha256: kernel(next),
      guards: { ...next.m.guards } as Json,
      trust: { ...state().trust.own } as Json,
    });
    const back = { op: "rollback", release_sha256: w.rel.sha, phase: "plan" };
    expect(await call(back)).toMatchObject({ ok: false, refusals: [{ code: "GATE_NEEDS_ADOPTION" }] });

    // The Console judges the same bucket and ledger the install service reads.
    const stocked = await stockedReader({
      objects: () => ({
        get: (key) => Promise.resolve(w.release.latest(key)?.body ?? null),
        list: (prefix) =>
          Promise.resolve(
            [...new Set(w.release.objects.map(({ key }) => key))]
              .filter((key) => key.startsWith(prefix))
              .map((key) => ({ key, lm: 0 })),
          ),
      }),
      builtInRoot: FIXTURE_ROOT_1,
      allowTestRoots: true,
      nowMs: () => w.L.t,
      ttlMs: 1,
    })(next.sha);
    if (stocked === null) throw new Error("unread release bucket");
    const offer = returnOffer(state(), stocked, "usable");
    if (typeof offer?.fields !== "string") throw new Error(`no return: ${offer?.blocked}`);
    expect(offeredAdoptFields(state(), null, stocked, "usable")).toContain(offer.fields);

    const review = buildDeploymentReview([
      {
        v: 2,
        account: ACCOUNT,
        region: REGION,
        install_id: INSTALL,
        release_sha256: w.rel.sha,
        target: { kind: "stack", name: "wardensec-hub" },
        template_sha256: sha("founding hub"),
        before_sha256: sha("upgraded hub"),
        code: {},
        nonce: sha("return"),
        parameters: { ...w.live("hub"), Release: w.rel.m.release },
      },
    ]);
    if (review === null) throw new Error("missing return review");
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    const signed = sign({ ...JSON.parse(offer.fields), deployment_intents_sha256: review.commitment });
    expect(await call(back)).toMatchObject({
      ok: true,
      op: "rollback",
      release: { release_sha256: w.rel.sha, version: w.rel.m.release, seq: 15 },
    });
    const sent: unknown[] = [];
    w.functions.set("wardensec-applier", (request) => {
      sent.push(request);
      return Promise.resolve({ ok: true });
    });
    await call({ op: "reconcile" }, w.L.t + 2 * MIN);
    expect(sent).toEqual([
      expect.objectContaining({
        op: "apply",
        approval_sha256: signed.body_sha256,
        intent: canon(review.intents[0]),
        intent_hashes: review.intents.map(deploymentIntentSha256),
      }),
    ]);
    // Signed again, it is still the return from the newer release, and still not a return to that one.
    sign({ ...JSON.parse(offer.fields), deployment_intents_sha256: review.commitment });
    expect(await call(back)).toMatchObject({ ok: true, release: { release_sha256: w.rel.sha, seq: 15 } });
    expect(await call({ ...back, release_sha256: next.sha })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_NEEDS_ADOPTION" }],
    });
  });

  it("writes the cluster record and leaves a release without digest evidence unproven", async () => {
    const { w, call } = await installed();
    const r = await call({ op: "reconcile" });
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(w.release.latest("gate/cluster.json")).toBeDefined();
    const journal = journalOf(w);
    expect(journal?.adoption).toBeUndefined();
    expect(journal?.adoption_progress).toMatchObject({
      release_sha256: w.rel.sha,
      phase: "delivered",
      code: "GATE_ADOPT_DIGEST_EVIDENCE_MISSING",
    });
    expect(lambdaCalls(w)).toBe(0);
  });

  // Setup's private-path proof before A05 reads the images policy through the hands, which reach the cluster only by
  // gate/cluster.json; on a fresh install no bell or kube.plan has written it yet.
  it("writes the cluster record before the hands read the images policy, and never on ECS", async () => {
    const { w, call } = await installed();
    expect(w.release.latest("gate/cluster.json")).toBeUndefined();
    await call({ op: "kube.admission", release_sha256: w.rel.sha });
    expect(w.release.latest("gate/cluster.json")).toBeDefined();
    const ecs = await installed({ ecs: true });
    await ecs.call({ op: "kube.admission", release_sha256: ecs.w.rel.sha });
    expect(ecs.w.release.latest("gate/cluster.json")).toBeUndefined();
  });

  // Principle 6: the bell's callers discard its answer, so a cluster record the bucket refuses is counted by the head
  // (wardensec-gate-cluster-record-refused pages on it); a written or unchanged record counts nothing.
  it("counts a refused cluster-record write, and nothing once the record is written", async () => {
    const { w, call } = await installed();
    w.refusedPuts.add("gate/cluster.json");
    const r = await call({ op: "reconcile" });
    expect(r.ok).toBe(true);
    expect(w.release.latest("gate/cluster.json")).toBeUndefined();
    expect(metric(CLUSTER_RECORD_REFUSED)).toBe(1);
    lines = [];
    w.refusedPuts.clear();
    await call({ op: "reconcile" }, w.L.t + 20 * MIN);
    expect(w.release.latest("gate/cluster.json")).toBeDefined();
    expect(metric(CLUSTER_RECORD_REFUSED)).toBe(0);
  });
});

// The chart's plan and apply in a first install's bootstrap window, through the head's handler and its hands over an
// API server: a refusal by the load balancer controller's own webhook names that webhook, ahead of the generic
// refusal; a union no controller acts on is refused with each controller's code; and what the controllers answered is
// kept in gate/cluster.json beside the cluster's endpoint.
describe("the chart's plan and apply: what the cluster controllers answered", () => {
  const CREATED = new Date("2026-10-05T10:00:00Z").getTime();
  const EDGE_LINE = JSON.stringify(valuesForRender)
    .replaceAll("eu-central-1", REGION)
    .replaceAll("111111111111", ACCOUNT)
    .replaceAll("abcdefgh", INSTALL)
    .replace("targetgroup/wardensec-edge-con/", `targetgroup/wardensec-edge-con-${INSTALL}/`);
  const LBC_WEBHOOKS = [
    ["Service", "wardensec-console", "mservice.elbv2.k8s.aws"],
    ["TargetGroupBinding", "wardensec-console", "mtargetgroupbinding.elbv2.k8s.aws"],
    ["TargetGroupBinding", "wardensec-console", "vtargetgroupbinding.elbv2.k8s.aws"],
  ] as const;
  const unanswered = (webhook: string) =>
    ({
      ok: false,
      why: "webhook_unreachable",
      status: 500,
      reason: "InternalError",
      webhook,
      fenced: `Internal error occurred: failed calling webhook "${webhook}": failed to call webhook: Post "https://aws-load-balancer-webhook-service.kube-system.svc:443/mutate?timeout=10s": no endpoints available for service "aws-load-balancer-webhook-service"`,
    }) as const;

  /** A first install after A10, before genesis: every stack applied, the window open, both controllers or none. */
  function bootstrapWindow(
    controllers: "running" | "none" = "running",
    hubOn: Record<string, string> = {},
    networkGroups?: readonly [string, string],
  ) {
    const e = new BootstrapEstate(CREATED);
    const w = e.world;
    w.live("gate").AuthorityBucket = ENV.AUTHORITY_BUCKET;
    (w.stacks.get("wardensec-base") as { outputs: Record<string, string> }).outputs = { InstallId: INSTALL };
    (w.stacks.get("wardensec-gate") as { outputs: Record<string, string> }).outputs = {
      ImageCacheRepositoryUri: cacheRepositoryOf(ENV.CLUSTER_ARN) as string,
    };
    w.stack("cluster", startingValues("cluster"), { NodeGroupName: "wardensec" });
    w.stack(
      "hub",
      { ...startingValues("hub", { ProxiedRegions: REGION }), ...hubOn },
      {
        SecretsReaderRoleArn: `arn:aws:iam::${ACCOUNT}:role/wardensec-secrets-reader`,
        StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
        StateRetentionDays: "400",
        LedgerLogGroupArn: `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL}:*`,
        AuthorityBucketName: ENV.AUTHORITY_BUCKET,
        PagerTopicArn: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
        ProxiedRegions: REGION,
        WorkloadEgressHosts: "",
        VpceIds: "vpce-0123456789abcdef1",
      },
    );
    w.stack("edge", startingValues("edge"), { ValuesForRender: EDGE_LINE });
    w.stack("address", startingValues("address"));
    const cluster = new FakeCluster();
    seedEmbeddedAccess(w, cluster, networkGroups);
    cluster.controllers = controllers;
    let acknowledged = 0;
    cluster.live.set("Service/default/kubernetes", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: "kubernetes", namespace: "default" },
      spec: { clusterIP: "172.20.0.1" },
    });
    cluster.slice = {
      apiVersion: "discovery.k8s.io/v1",
      kind: "EndpointSlice",
      metadata: { name: "kubernetes", namespace: "default", labels: { "kubernetes.io/service-name": "kubernetes" } },
      addressType: "IPv4",
      endpoints: [{ addresses: ["10.0.1.10"] }, { addresses: ["10.0.2.10"] }],
    };
    let now = CREATED + 2 * HOUR;
    let seed = 0;
    // The hands' settle wait spends this clock; nothing waits on the wall clock.
    const sleep = (ms: number) => {
      now += ms;
      return Promise.resolve();
    };
    let includePods = false;
    const rollout = rolloutController(cluster);
    const kube = apiServerTransport(cluster, (o) => {
      acknowledged++;
      if (controllers === "running") rollout.observe(o);
    });
    w.functions.set("wardensec-gate-kube", (payload) =>
      invokeGate(
        payload,
        {
          ...CONTEXT,
          functionName: "wardensec-gate-kube",
          invokedFunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-kube:live`,
        },
        ENV,
        {
          transport: w.transport,
          kubeTransport: () => async (req) =>
            rolloutListReply(req.path.split("/").at(-1) ?? "", rollout, includePods) ?? (await kube(req)),
          allowTestRoots: true,
          builtInRoot: FIXTURE_ROOT_1,
          now: () => now,
          sleep,
        },
      ),
    );
    const call = (event: unknown) =>
      invokeGate(event, CONTEXT, ENV, {
        transport: w.transport,
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
        now: () => now,
        random: (n) => {
          seed += 1;
          return new Uint8Array(n).fill(seed % 251);
        },
        sleep,
      }) as Promise<GateResponse>;
    const plan = (release_sha256 = w.rel.sha) => call({ op: "kube.plan", release_sha256, index_chain: [] });
    const apply = (plan_sha256: string, phase: "union" | "narrow") => call({ op: "kube.apply", plan_sha256, phase });
    const record = () => {
      const held = w.release.latest(CLUSTER_KEY);
      return held === undefined || held.kind === "delete_marker" ? null : parseClusterRecord(new Uint8Array(held.body));
    };
    return {
      w,
      cluster,
      plan,
      apply,
      record,
      at: () => now,
      expire: () => {
        now = CREATED + 3 * DAY + 1;
      },
      acknowledged: () => acknowledged,
      readPods: () => {
        includePods = true;
      },
    };
  }
  const refusalsOf = (r: GateResponse) =>
    r.ok ? [] : (r as { refusals: { code: string; detail: string }[] }).refusals;
  const planned = async (b: ReturnType<typeof bootstrapWindow>) => {
    const p = await b.plan();
    if (!p.ok || p.op !== "kube.plan") throw new Error(JSON.stringify(p));
    return p.kube_plan_sha256;
  };

  it.each(["InstallId", "tag", "missing tag", "status", "account", "Region", "stack_id", "setup_secret_name"] as const)(
    "refuses an unbound edge %s before the hands receive a render",
    async (field) => {
      const b = bootstrapWindow();
      const edge = b.w.stacks.get("wardensec-edge");
      if (!edge?.outputs.ValuesForRender) throw new Error("missing edge fixture");
      if (field === "InstallId") delete edge.params.InstallId;
      if (field === "missing tag") delete edge.tags;
      if (field === "tag") edge.tags = { "wardensec:install": "bcdefghi" };
      if (field === "status") edge.status = "UPDATE_IN_PROGRESS";
      if (field === "account") edge.id = edge.id.replace(ACCOUNT, "000000000000");
      if (field === "Region") edge.id = edge.id.replace(REGION, "us-west-2");
      const values = JSON.parse(edge.outputs.ValuesForRender);
      if (field === "stack_id") values.stack_id = values.stack_id.replace("444455556666", "111122223333");
      if (field === "setup_secret_name") values.setup_secret_name = "wardensec/bcdefghi/bootstrap-operator";
      edge.outputs.ValuesForRender = JSON.stringify(values);
      const answer = await b.plan();
      expect(refusalsOf(answer)).toContainEqual({
        code: "GATE_PARAM_NOT_READ",
        detail: expect.stringContaining("wardensec-edge"),
      });
      expect(b.w.release.objects.filter((o) => o.key.startsWith("gate/renders/"))).toEqual([]);
    },
  );

  it.each([
    ["base", "ImageRepositoryUri", `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/wardensec/bcdefghi/wardensec`],
    ["hub", "AuthorityBucketName", `wardensec-authority-${ACCOUNT}-bcdefghi-g01`],
    ["hub", "StateBucketName", `wardensec-state-${ACCOUNT}-bcdefghi`],
  ])("refuses %s.%s for a different install before storing a render", async (name, key, value) => {
    const b = bootstrapWindow();
    const stack = b.w.stacks.get(`wardensec-${name}`);
    if (!stack) throw new Error("missing stack fixture");
    stack.outputs[key] = value;
    const result = await b.plan();
    expect(refusalsOf(result)).toContainEqual({
      code: "GATE_PARAM_NOT_READ",
      detail: expect.stringContaining(`wardensec-${name}: ${key}: expected`),
    });
    expect(b.w.release.objects.filter((o) => o.key.startsWith("gate/renders/"))).toEqual([]);
  });

  it("preserves all installed EKS planned changes and reports the reviewed live identities", async () => {
    const { plan, w, cluster } = bootstrapWindow();
    const answer = await plan();
    if (!answer.ok || answer.op !== "kube.plan") throw new Error(JSON.stringify(answer));
    const bundle = await releaseBundle(
      { get: async (key) => w.release.latest(key)?.body ?? null },
      w.rel.sha,
      FIXTURE_ROOT_1,
      true,
    );
    if (!bundle) throw new Error("missing verified fixture release bundle");
    const releaseName = `wardensec-release-${configSha16(bundle)}`;
    // Verify the new hosts and the exact ConfigMap name before comparing the prior ordered inventory.
    const render = w.release.objects.find((o) => o.key.startsWith("gate/renders/"))?.body;
    if (!render) throw new Error("missing gate render");
    const maps = parseRender(render)?.objects.filter(
      (o) => o.kind === "ConfigMap" && (o.data as Record<string, string>)?.[EGRESS_CONFIG_KEY],
    );
    expect(maps).toHaveLength(1);
    const data = maps?.[0]?.data as Record<string, string>;
    const egress = parseEgressConfig(data[EGRESS_CONFIG_KEY] ?? "");
    if (!egress.ok) throw new Error("invalid egress document");
    const hosts = new Map(egress.config.hosts);
    const document = () => formatEgressConfig([...hosts].map(([host, cls]) => ({ host, class: cls })));
    expect(data).toEqual({ [EGRESS_CONFIG_KEY]: document() });
    const added = ["cloudfront.amazonaws.com", `oam.${REGION}.amazonaws.com`, `securityhub.${REGION}.amazonaws.com`];
    expect(added.map((host) => hosts.get(host))).toEqual(["global_api", "regional_api", "regional_api"]);
    for (const host of added) hosts.delete(host);
    const egressName = `wardensec-egress-config-${configSha16(data)}`;
    expect(maps?.[0]?.metadata).toMatchObject({ name: egressName });
    expect(answer.objects.filter((o) => o.kind === "ConfigMap" && o.name === egressName)).toHaveLength(1);
    const priorName = `wardensec-egress-config-${configSha16({ [EGRESS_CONFIG_KEY]: document() })}`;
    const objects = answer.objects.map(({ kind, namespace, name, action }) => {
      if (kind === "ConfigMap" && name === releaseName) name = "wardensec-release-{content-address}";
      if (kind === "ConfigMap" && name === egressName) name = priorName;
      return { kind, namespace, name, action };
    });
    expect(sha(JSON.stringify(objects))).toBe("654b7eab3e9d57125486448a6591a9855969133d92760a0b2147fe4ecea242af");

    const edge = JSON.parse(EDGE_LINE) as { tg_console_arn: string };
    const reviewedAnnotations = sha(
      canonicalJson({
        "wardensec.ai/console-target-arn": edge.tg_console_arn,
        "wardensec.ai/current-generation": w.rel.sha,
        "wardensec.ai/scanner-generation": w.rel.sha,
        "wardensec.ai/leaving-generation": "",
      }),
    );
    expect(answer.objects.filter(({ live_uid }) => live_uid !== undefined)).toHaveLength(30);
    for (const row of answer.objects) {
      const held = cluster.live.get(`${row.kind}/${row.namespace ?? ""}/${row.name}`);
      const observed = (held?.metadata as { uid?: string } | undefined)?.uid;
      expect(row.live_uid).toBe(observed);
      expect(row.changed_paths).toEqual(
        observed === undefined ? undefined : row.kind === "Namespace" ? ["metadata.annotations"] : [],
      );
      expect(row.annotations_sha256).toBe(row.kind === "Namespace" ? reviewedAnnotations : undefined);
      expect(row.fields_sha256).toBeUndefined();
    }
  });

  it.each(["deadline", "mode"] as const)(
    "rechecks bootstrap %s after chart replanning and before invoking the hands",
    async (change) => {
      const b = bootstrapWindow();
      const plan = await planned(b);
      const hands = b.w.functions.get("wardensec-gate-kube");
      if (!hands) throw new Error("missing hands");
      b.w.functions.set("wardensec-gate-kube", async (payload) => {
        const answer = await hands(payload);
        if ((payload as { op: string }).op === "dryrun") {
          if (change === "deadline") b.expire();
          else b.w.genesis();
        }
        return answer;
      });
      const response = await b.apply(plan, "union");
      expect(b.acknowledged()).toBe(0);
      expect(refusalsOf(response)).toContainEqual(expect.objectContaining({ code: "GATE_BOOTSTRAP_CLOSED" }));
    },
  );

  it("refuses a signed install-image release before handing its chart to Kubernetes when the registry cannot verify it", async () => {
    const b = bootstrapWindow();
    const target = b.w.addRelease({ seq: 16, release: "v1.4.3", salt: "install image", minLauncher: 3 });
    b.w.live("gate").GateZipSha256 = target.m.files["wardensec-gate.zip"]?.sha256 ?? "";
    expect(await b.plan(target.sha)).toMatchObject({
      ok: false,
      op: "kube.plan",
      refusals: [{ code: "RELEASE_IMAGE_MISSING" }],
    });
    expect(b.w.requests.some((r) => r.host.startsWith("api.ecr."))).toBe(true);
    expect(b.cluster.calls).toEqual([]);
  });

  // A refusal of a new object names the object by kind, namespace, name and fingerprint, with a fixed reason: the
  // webhook selects the diagnosis, and neither its name nor the server's text reaches the person.
  const newObject = (kind: string, name: string) => ownershipObjectName({ kind, namespace: "wardensec", name });
  const lbcUnanswered = (kind: string, name: string) =>
    `The admission request was refused (500 InternalError) because the AWS Load Balancer Controller did not answer. Object ${newObject(kind, name)}.`;

  // One estate per case: each builds a release's render and its plan, which is the time a case takes.
  it.each(LBC_WEBHOOKS)(
    "answers kube.plan with GATE_KUBE_LBC_WEBHOOK_UNREACHABLE: %s %s refused by %s",
    async (kind, name, webhook) => {
      const b = bootstrapWindow();
      // Once the namespace exists, the plan's dry run reaches the controller's webhooks.

      b.cluster.refusals.set(`${kind}/wardensec/${name}`, unanswered(webhook));
      const r = await b.plan();
      expect(r).toMatchObject({ ok: false, op: "kube.plan" });
      expect(refusalsOf(r)).toContainEqual({
        code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
        detail: lbcUnanswered(kind, name),
      });
      expect(JSON.stringify(refusalsOf(r))).not.toContain(webhook);
      expect(refusalsOf(r).map((x) => x.code)).not.toContain("GATE_KUBE_REFUSED");
      expect(b.cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
    },
  );

  // The administrator's manifest for an install with console security groups carries the pod group's own grant. The
  // chart's roles stay exactly as the gate renders them, so the plan finds no difference to refuse.
  it("plans over an access manifest built with console security groups", async () => {
    const b = bootstrapWindow("running", {}, ["sg-00000000000000001", "sg-00000000000000002"]);
    const r = await b.plan();
    expect(refusalsOf(r)).toEqual([]);
    expect(r).toMatchObject({ ok: true, op: "kube.plan" });
  });

  // The hub is still on the previous release's template, which had a FeedBucket parameter (empty) this release lacks.
  it("plans with a hub still on the previous template: its extra FeedBucket parameter is left out", async () => {
    const b = bootstrapWindow("running", { FeedBucket: "" });
    expect(b.w.stacks.get("wardensec-hub")?.params).toHaveProperty("FeedBucket");
    const r = await b.plan();
    expect(refusalsOf(r)).toEqual([]);
    expect(r).toMatchObject({ ok: true, op: "kube.plan" });
  });

  // The controller stopped after the plan: the union's dry run of a deferred object, or its write, meets the webhook.
  it.each(
    (["refusals", "applyRefusals"] as const).flatMap((at) =>
      LBC_WEBHOOKS.map(([kind, name, webhook]) => [at, kind, name, webhook] as const),
    ),
  )("answers kube.apply with GATE_KUBE_LBC_WEBHOOK_UNREACHABLE: %s on %s %s by %s", async (at, kind, name, webhook) => {
    const b = bootstrapWindow();
    const kube_plan_sha256 = await planned(b);
    b.cluster[at].set(`${kind}/wardensec/${name}`, unanswered(webhook));
    const r = await b.apply(kube_plan_sha256, "union");
    expect(r).toMatchObject({ ok: false, op: "kube.apply" });
    expect(refusalsOf(r)).toContainEqual({
      code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
      detail: lbcUnanswered(kind, name),
    });
    expect(JSON.stringify(refusalsOf(r))).not.toContain(webhook);
    expect(refusalsOf(r).map((x) => x.code)).not.toContain("GATE_KUBE_REFUSED");
    expect(b.record()?.controllers).toBeUndefined();
  });

  const OTHER_WEBHOOKS = ["validate.kyverno.svc-fail", "vtargetgroupbinding.elbv2.k8s.aws.example.com"];

  it.each(OTHER_WEBHOOKS)("keeps a plan refused by any other webhook GATE_KUBE_REFUSED: %s", async (webhook) => {
    const b = bootstrapWindow();

    b.cluster.refusals.set("Service/wardensec/wardensec-console", unanswered(webhook));
    const p = await b.plan();
    expect(refusalsOf(p)).toContainEqual({
      code: "GATE_KUBE_REFUSED",
      detail: `the dry run of ${newObject("Service", "wardensec-console")}: refused (500 InternalError)`,
    });
    expect(JSON.stringify(refusalsOf(p))).not.toContain(webhook);
    expect(refusalsOf(p).map((x) => x.code)).not.toContain("GATE_KUBE_LBC_WEBHOOK_UNREACHABLE");
  });

  it.each(
    OTHER_WEBHOOKS.flatMap((webhook) =>
      [
        ["refusals", "dry run"],
        ["applyRefusals", "apply"],
      ].map(([at, step]) => [webhook, at as "refusals" | "applyRefusals", step as string] as const),
    ),
  )("keeps a union refused by any other webhook GATE_KUBE_REFUSED: %s at the %s", async (webhook, at, step) => {
    const b = bootstrapWindow();
    const kube_plan_sha256 = await planned(b);
    b.cluster[at].set("Service/wardensec/wardensec-console", unanswered(webhook));
    const a = await b.apply(kube_plan_sha256, "union");
    expect(refusalsOf(a)).toContainEqual({
      code: "GATE_KUBE_REFUSED",
      detail: `the ${step} of ${newObject("Service", "wardensec-console")}: refused (500 InternalError)`,
    });
    expect(JSON.stringify(refusalsOf(a))).not.toContain(webhook);
    expect(refusalsOf(a).map((x) => x.code)).not.toContain("GATE_KUBE_LBC_WEBHOOK_UNREACHABLE");
  });

  it("answers a union both controllers acted on with controllers settled, and keeps it in gate/cluster.json", async () => {
    const b = bootstrapWindow("running");
    const kube_plan_sha256 = await planned(b);
    const endpoint = b.record();
    expect(endpoint?.controllers).toBeUndefined();
    const at = b.at();
    const union = await b.apply(kube_plan_sha256, "union");
    expect(union).toMatchObject({ ok: true, op: "kube.apply", phase: "union", controllers: "settled" });
    expect(b.record()).toEqual({
      ...endpoint,
      controllers: {
        kube_plan_sha256,
        measured_at: new Date(at).toISOString(),
        waited_s: 0,
        eso: { state: "settled", object: null, reason: null },
        lbc: { state: "settled", object: null, reason: null },
      },
    });
    // Controller acknowledgements and replica counters do not establish a running image.
    const kept = b.record();
    expect(await b.apply(kube_plan_sha256, "narrow")).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_KUBE_ROLLOUT_PENDING" }],
    });
    expect(b.record()).toEqual(kept);
    b.readPods();
    expect(await b.apply(kube_plan_sha256, "narrow")).toMatchObject({ ok: true, phase: "narrow", controllers: null });
    expect(b.record()).toEqual(kept);
  });

  it("refuses a union no controller acts on with each controller's code, keeps that measurement, and narrows nothing", async () => {
    const b = bootstrapWindow("none");
    const kube_plan_sha256 = await planned(b);
    const at = b.at();
    const union = await b.apply(kube_plan_sha256, "union");
    const waited = SETTLE_WAIT_MS / 1000;
    expect(union).toEqual({
      ok: false,
      op: "kube.apply",
      progress: { acknowledged: b.acknowledged() },
      refusals: [
        {
          code: "GATE_KUBE_ESO_NOT_RECONCILING",
          detail: esoNotReconcilingSentence("SecretStore wardensec-sm", waited),
        },
        {
          code: "GATE_KUBE_LBC_NOT_RECONCILING",
          detail: lbcNotReconcilingSentence("TargetGroupBinding wardensec-console", waited),
        },
      ],
    });
    // The objects were applied; the wait spent the injected clock, not the wall's.
    expect(b.cluster.calls).toContain("APPLY TargetGroupBinding/wardensec/wardensec-console");
    expect(b.at() - at).toBe(SETTLE_WAIT_MS);
    expect(b.record()?.controllers).toEqual({
      kube_plan_sha256,
      measured_at: new Date(at + SETTLE_WAIT_MS).toISOString(),
      waited_s: waited,
      eso: { state: "not_reconciling", object: "SecretStore wardensec-sm", reason: null },
      lbc: { state: "not_reconciling", object: "TargetGroupBinding wardensec-console", reason: null },
    });
    // The union was not recorded, so its narrow cannot follow (the Deployments having rolled out, which a narrow waits on).
    for (const name of ["console", "egress"]) {
      const d = b.cluster.live.get(`Deployment/wardensec/wardensec-${name}`) as Record<string, unknown>;
      d.status = {
        observedGeneration: 1,
        replicas: 2,
        updatedReplicas: 2,
        availableReplicas: 2,
        conditions: [{ type: "Available", status: "True", reason: "MinimumReplicasAvailable" }],
      };
    }
    expect(await b.apply(kube_plan_sha256, "narrow")).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN" }],
    });
  });

  // Setup renders the snapshot genesis signs at A11, while the bootstrap window is still open. Genesis gives a
  // time-boxed value no window, so the console's rendered snapshot must carry each one at its closed form.
  it("renders the snapshot genesis signs with every time-boxed value closed while the bootstrap window is open", async () => {
    const b = bootstrapWindow("running");
    b.w.live("gate").BreakglassPrincipals = `arn:aws:iam::${ACCOUNT}:role/BreakA`;
    expect(b.w.live("gate").GateBootstrap).toBe("yes");
    const kube_plan_sha256 = await planned(b);
    expect(await b.apply(kube_plan_sha256, "union")).toMatchObject({ ok: true, op: "kube.apply", phase: "union" });
    const console = b.cluster.live.get("Deployment/wardensec/wardensec-console") as {
      spec: { template: { spec: { containers: { env?: { name: string; value?: string }[] }[] } } };
    };
    const env = console.spec.template.spec.containers.flatMap((c) => c.env ?? []);
    const rendered = JSON.parse(env.find((e) => e.name === "WARDEN_INSTALL_PARAMS")?.value ?? "[]") as {
      stack: string;
      name: string;
      value_sha256: string;
      shown: string;
    }[];
    const timeBoxed = rendered.filter((p) => p.name === "GateBootstrap" || p.name === "BreakglassPrincipals");
    expect(timeBoxed).toEqual([
      { stack: "gate", name: "BreakglassPrincipals", value_sha256: sha(""), shown: "" },
      { stack: "gate", name: "GateBootstrap", value_sha256: sha("no"), shown: "no" },
    ]);
    // The live stack is left as it is: the window closes through A11 or the sweep, never through the render.
    expect(b.w.live("gate").GateBootstrap).toBe("yes");
  });

  it("counts a measurement the release bucket refuses to keep under the cluster record's metric", async () => {
    const b = bootstrapWindow("running");
    const kube_plan_sha256 = await planned(b);
    const endpoint = b.record();
    lines = [];
    b.w.refusedPuts.add(CLUSTER_KEY);
    expect(await b.apply(kube_plan_sha256, "union")).toMatchObject({ ok: true, controllers: "settled" });
    expect(b.record()).toEqual(endpoint);
    expect(metric(CLUSTER_RECORD_REFUSED)).toBe(1);
  });
});

describe("Parameters changes through the installed writer", () => {
  function sessionPlan(w: HeadWorld, keeper_params = { SessionHours: "6" }) {
    return { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-edge", keeper_params };
  }

  async function sessionChange(
    ecs: boolean,
    transport?: NonNullable<Parameters<typeof installed>[0]>["transport"],
    signInFoundation = false,
  ) {
    const h = await installed({
      ecs,
      signInFoundation,
      edge: { SessionHours: "8" },
      ...(transport ? { transport } : {}),
    });
    const { w } = h;
    const record = w.L.put(
      "install.params",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        changes: [
          {
            stack: "edge",
            name: "SessionHours",
            before_sha256: sha("8"),
            after_sha256: sha("6"),
            shown: "6",
            effect: JSON.parse(Buffer.from(w.rel.contents.get("params.json") as Uint8Array).toString()).templates[
              "wardensec-edge.yaml"
            ].SessionHours.effect,
          },
        ],
        expires: null,
      },
      { key: w.k },
    );
    w.syncLedger();
    w.changesOf.set("wardensec-edge", [
      {
        action: "Modify",
        id: "ConsoleRule",
        type: "AWS::ElasticLoadBalancingV2::ListenerRule",
        replacement: "False",
      },
    ]);
    return { ...h, record, at: record.lm + 4 * DAY };
  }

  async function signedSession(
    ecs: boolean,
    repair?: (w: HeadWorld) => Parameters<typeof wireIndependentSettings>[2],
    signInFoundation = false,
  ) {
    const h = await installed({ ecs, signInFoundation, edge: { SessionHours: "8" } });
    const { w } = h;
    let now = w.L.t + MIN;
    const settings = await wireIndependentSettings(w, () => now, repair?.(w));
    const sign = async (name: string, value: string, nonce?: string) => {
      const before = w.live("edge")[name] ?? "";
      const fields = {
        release_sha256: w.rel.sha,
        changes: [
          {
            stack: "edge",
            name,
            before_sha256: sha(before),
            after_sha256: sha(value),
            shown: value,
            effect: JSON.parse(Buffer.from(w.rel.contents.get("params.json") as Uint8Array).toString()).templates[
              "wardensec-edge.yaml"
            ][name].effect,
          },
        ],
        expires: null,
      };
      const parsed = readInstallParams(fields);
      if (!parsed) throw new Error("invalid signed parameter proposal");
      const intent = await settings.reviewDeploymentSetting(parsed);
      if (!intent || !("target" in intent)) throw new Error("no signed parameter review");
      const intent_hashes = [deploymentIntentSha256(intent)];
      const record = w.L.put(
        "install.params",
        w.k.keeper,
        {
          ...fields,
          deployment_intent: intent as unknown as Json,
          deployment_intents_sha256: deploymentIntentSetSha256(intent_hashes),
        },
        { key: w.k, ...(nonce ? { header: { nonce } } : {}) },
      );
      w.syncLedger();
      return {
        record,
        at: record.lm + 4 * DAY,
        intent: { op: "apply", intent: canon(intent), approval_sha256: record.body_sha256, intent_hashes },
      };
    };
    const signed = await sign("SessionHours", "6");
    w.changesOf.set("wardensec-edge", [
      { action: "Modify", id: "ConsoleRule", type: "AWS::ElasticLoadBalancingV2::ListenerRule", replacement: "False" },
    ]);
    return {
      ...h,
      ...signed,
      sign,
      ring(at = signed.at) {
        now = at;
        return h.call({ op: "reconcile" }, now);
      },
      apply(at = signed.at) {
        now = at;
        const applier = w.functions.get("wardensec-applier");
        if (!applier) throw new Error("missing fake applier");
        return applier(signed.intent);
      },
    };
  }

  describe.each([false, true])("direct verified refusal mapping (ECS %s)", (ecs) => {
    it.each([
      ["APPLIER_PAGER_ROUTE_REQUIRED", "GATE_PAGER_RECIPIENT_REQUIRED"],
      ["APPLIER_STATE_CHANGED", "GATE_PLAN_STALE"],
      ["APPLIER_SETTING_SCOPE_MISMATCH", "GATE_PLAN_STALE"],
      ["APPLIER_CHANGE_SET_REFUSED", "GATE_CHANGE_UNDECLARED"],
      ["APPLIER_CHANGE_SET_FAILED", "GATE_CHANGE_SET_FAILED"],
      ["legacy", "GATE_PLAN_STALE"],
    ] as const)("returns the verified reason %s", async (reason, expected) => {
      const { w, call, record, at, intent: request } = await signedSession(ecs);
      const intent = readDeploymentIntent(request.intent);
      if (!intent) throw Error("unread signed tuple");
      const hash = deploymentIntentSha256(intent),
        approval = record.body_sha256;
      w.evidence.index(approval, [hash]);
      if (reason === "legacy") w.evidence.legacyClaims.add(outcomeKey(approval, hash));
      else if (reason === "APPLIER_CHANGE_SET_FAILED") {
        w.recordDeployment(approval, request.intent);
        w.evidence.terminal.set(approval, "UPDATE_FAILED");
      } else
        await sealApproval(
          approval,
          hash,
          reason,
          [hash],
          undefined,
          at,
          (key) => Promise.resolve(w.evidence.objects.get(key) ?? null),
          (key, bytes) => {
            w.evidence.objects.set(key, bytes);
            return Promise.resolve();
          },
        );
      const result = await call({ op: "deploy", request }, at);
      expect(result).toMatchObject({ ok: false, op: "deploy", refusals: [{ code: expected }] });
      expect(w.executed).toEqual([]);
    });
  });
  describe.each([false, true])("refusal authority across journal publications (ECS %s)", (ecs) => {
    it.each(["APPLIER_STATE_CHANGED", "APPLIER_PAGER_ROUTE_REQUIRED"] as const)(
      "requires fresh evidence for %s on journal, deploy and Console",
      async (reason) => {
        const { w, call, record, at, intent: request } = await signedSession(ecs);
        const intent = readDeploymentIntent(request.intent);
        if (!intent) throw Error("missing tuple");
        const approval = record.body_sha256,
          hash = deploymentIntentSha256(intent);
        const code = reason === "APPLIER_STATE_CHANGED" ? "GATE_PLAN_STALE" : "GATE_PAGER_RECIPIENT_REQUIRED";
        w.evidence.index(approval, [hash]);
        await sealApproval(
          approval,
          hash,
          reason,
          [hash],
          undefined,
          at,
          async (key) => w.evidence.objects.get(key) ?? null,
          (key, bytes) => {
            w.evidence.objects.set(key, bytes);
            return Promise.resolve();
          },
        );
        const reconcile = () => call({ op: "reconcile" }, at);
        const row = () => journalOf(w)?.records.find((r) => r.record_sha256 === approval);
        const consoleRow = async () =>
          (
            await readJournalEntries({
              get: async (key) => w.release.latest(key)?.body ?? null,
              list: async (prefix, limit) =>
                [...new Set(w.release.objects.map((o) => o.key))]
                  .filter((k) => k.startsWith(prefix))
                  .sort()
                  .slice(0, limit),
            })
          )?.find((r) => r.record_sha256 === approval);
        await reconcile();
        expect(row()).toMatchObject({
          authority: "applier",
          proving_intent: hash,
          refusal: code,
          retry_nonce: expect.any(String),
        });
        const first = row();
        w.evidence.unread = () => true;
        expect(await call({ op: "deploy", request }, at)).toMatchObject({
          refusals: [{ code: "GATE_EXECUTE_PENDING" }],
        });
        const seq = journalOf(w)?.seq;
        await reconcile();
        expect(journalOf(w)?.seq).not.toBe(seq);
        expect(row()).toBeUndefined();
        expect((await consoleRow())?.refusal).toBeUndefined();
        w.evidence.unread = () => false;
        await reconcile();
        expect(row()).toEqual(first);
        expect(await consoleRow()).toMatchObject({ refusal: code, retry_nonce: first?.retry_nonce });
      },
    );
    it.each([undefined, "gate"] as const)(
      "retains the accepted historical publication limit and Gate preflight decision (%s)",
      async (authority) => {
        const { w, call, record, at, intent: request } = await signedSession(ecs);
        const key = `gate/refusals/${record.body_sha256}.json`;
        const legacy = {
          record_sha256: record.body_sha256,
          outcome: "refused",
          refusal: "GATE_PLAN_STALE",
          retry_nonce: "a".repeat(22),
        };
        const row =
          authority === "gate"
            ? await refuseRecord(
                {
                  get: (k) => Promise.resolve(w.release.latest(k)?.body ?? null),
                  putIfAbsent: (k, bytes) => {
                    if (w.release.latest(k)) return Promise.resolve("exists");
                    w.putBytes(w.release, k, Buffer.from(bytes));
                    return Promise.resolve("put");
                  },
                },
                record.body_sha256,
                "GATE_PLAN_STALE",
                true,
                gateDecision,
              )
            : legacy;
        if (!authority) w.putBytes(w.release, key, Buffer.from(JSON.stringify(legacy)));
        expect(row).toMatchObject(authority ? { authority: "gate", retry_nonce: expect.any(String) } : legacy);
        for (const unread of [true, false]) {
          w.evidence.unread = () => unread;
          await call({ op: "reconcile" }, at);
          expect(journalOf(w)?.records).toContainEqual(row);
          expect(await call({ op: "deploy", request }, at)).toMatchObject({ refusals: [{ code: row.refusal }] });
        }
      },
    );
  });
  it.each([false, true])("resumes the same signed request after a lost starting-state read (ECS %s)", async (ecs) => {
    let unavailable = true;
    const { w, apply, at } = await signedSession(ecs, () => ({
      startRead() {
        if (unavailable) {
          unavailable = false;
          throw Error("starting state unread");
        }
      },
    }));
    expect(await apply()).toMatchObject({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
    expect(w.executed).toHaveLength(0);
    expect(await apply(at + 16 * MIN)).toMatchObject({ ok: true });
    expect(w.executed).toHaveLength(1);
    await apply(at + 17 * MIN);
    expect(w.executed).toHaveLength(1);
  });

  it.each([false, true])("records a definite applier execute refusal before returning (ECS %s)", async (ecs) => {
    let declines = 0;
    let reject = true;
    const { w, call, record, at, ring, sign } = await signedSession(ecs, (estate) => ({
      transport(req) {
        if (new URLSearchParams(req.body.toString()).get("Action") !== "ExecuteChangeSet") return estate.transport(req);
        if (!reject) return estate.transport(req);
        declines++;
        return Promise.resolve({
          status: 403,
          headers: { "x-amzn-requestid": "f23b85eb-8f01-4bff-81e0-c66f150f2f46" },
          body: Buffer.from(
            "<ErrorResponse><Error><Code>AccessDenied</Code><Message>Fixture refused execution</Message></Error></ErrorResponse>",
          ),
        });
      },
    }));
    const plan = await call(sessionPlan(w), at);
    const hash = plan.ok && plan.op === "plan" ? plan.plan.plan_sha256 : sha("Gate cannot execute");
    expect(await call({ op: "apply", plan_sha256: hash }, at)).toMatchObject({ ok: false });
    expect(declines).toBe(0);
    expect(await ring()).toMatchObject({ ok: true });
    expect(declines).toBe(1);
    expect(journalOf(w)?.records).toContainEqual(
      expect.objectContaining({
        record_sha256: record.body_sha256,
        outcome: "refused",
        refusal: "GATE_CHANGE_SET_FAILED",
      }),
    );
    await ring(at + MIN);
    expect(declines).toBe(1);
    expect(w.live("edge").SessionHours).toBe("8");
    expect(journalOf(w)?.records).toContainEqual(
      expect.objectContaining({
        record_sha256: record.body_sha256,
        outcome: "refused",
        refusal: "GATE_CHANGE_SET_FAILED",
      }),
    );
    reject = false;
    const nonce = journalOf(w)?.records.find((r) => r.record_sha256 === record.body_sha256)?.retry_nonce;
    if (!nonce) throw Error("missing retry nonce");
    w.L.wait(4 * DAY);
    const next = await sign("SessionHours", "6", nonce);
    expect(next.record.body_sha256).not.toBe(record.body_sha256);
    await ring(next.at);
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: next.record.body_sha256, outcome: "applied" });
    expect(w.live("edge").SessionHours).toBe("6");
    expect(declines).toBe(1);
  });

  it.each([false, true])("resolves a lost applier reply by the original AWS operation token (ECS %s)", async (ecs) => {
    let lost = false;
    const { w, record, at, ring } = await signedSession(ecs, (estate) => ({
      async transport(req) {
        const response = await estate.transport(req);
        if (!lost && new URLSearchParams(req.body.toString()).get("Action") === "ExecuteChangeSet") {
          lost = true;
          throw new Error("Fixture lost the execution reply");
        }
        return response;
      },
    }));
    expect(await ring()).toMatchObject({ ok: true });
    expect(lost).toBe(true);
    expect(w.release.latest(`gate/refusals/${record.body_sha256}.json`)).toBeUndefined();
    expect(journalOf(w)?.records).not.toContainEqual(expect.objectContaining({ record_sha256: record.body_sha256 }));
    await ring(at + MIN);
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: record.body_sha256, outcome: "applied" });
    expect(w.executed.filter(({ stack }) => stack === "wardensec-edge")).toHaveLength(1);
  });

  describe.each([false, true])("attempt recovery on the independent applier (ECS %s)", (ecs) => {
    it.each([
      "decline with evidence",
      "decline without evidence",
      "lost request",
      "expired history",
      "interrupted claim",
      "failed claim",
    ] as const)("resolves %s without sending the signed change twice", async (mode) => {
      let armed = true;
      let sends = 0;
      let token = "";
      const { w, apply, at } = await signedSession(ecs, (estate) => ({
        claim(phase) {
          if (
            armed &&
            ((phase === "before" && mode === "failed claim") || (phase === "after" && mode === "interrupted claim"))
          )
            throw new Error("Fixture claim interruption");
        },
        async transport(req) {
          const form = new URLSearchParams(req.body.toString());
          if (form.get("Action") === "ExecuteChangeSet") {
            sends++;
            token = form.get("ClientRequestToken") ?? "";
            if (armed && (mode === "lost request" || mode === "expired history"))
              throw new Error("Fixture lost the request");
            if (armed && mode.startsWith("decline"))
              return {
                status: 403,
                headers: {},
                body: Buffer.from("<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>"),
              };
          }
          return await estate.transport(req);
        },
      }));
      expect(await apply()).toEqual({
        ok: false,
        code: mode.startsWith("decline") ? "APPLIER_ATTEMPT_UNSETTLED" : "APPLIER_EVIDENCE_UNREAD",
      });
      expect(sends).toBe(mode.endsWith("claim") ? 0 : 1);
      armed = false;
      const edge = w.stacks.get("wardensec-edge");
      if (!edge) throw new Error("missing Edge fixture");
      if (mode === "expired history") w.stacks.delete("wardensec-edge");
      if (mode === "decline with evidence") edge.events = [{ status: "UPDATE_FAILED", token }];
      if (mode === "failed claim") {
        expect(await apply(at + MIN)).toEqual({ ok: true });
        expect(sends).toBe(1);
        expect(edge.params.SessionHours).toBe("6");
        return;
      }
      const code =
        mode === "decline with evidence"
          ? "APPLIER_CHANGE_SET_FAILED"
          : mode === "interrupted claim"
            ? "APPLIER_REPLAY"
            : "APPLIER_ATTEMPT_UNSETTLED";
      for (let i = 1; i <= 3; i++) expect(await apply(at + i * MIN)).toEqual({ ok: false, code });
      expect(sends).toBe(mode === "interrupted claim" ? 0 : 1);
      expect(edge.params.SessionHours).toBe("8");
      expect(w.executed).toEqual([]);
    });
  });

  it.each([false, true])(
    "refuses a signed transition if its starting value moved before execute (ECS %s)",
    async (ecs) => {
      const { w, record, ring } = await signedSession(ecs, (estate) => ({
        async transport(req) {
          const answer = await estate.transport(req);
          if (new URLSearchParams(req.body.toString()).get("Action") === "CreateChangeSet")
            estate.live("edge").SessionHours = "7";
          return answer;
        },
      }));
      await ring();
      expect(journalOf(w)?.records).toContainEqual(
        expect.objectContaining({
          record_sha256: record.body_sha256,
          outcome: "refused",
          refusal: "GATE_PLAN_STALE",
        }),
      );
      expect(w.live("edge").SessionHours).toBe("7");
      expect(w.executed).toHaveLength(0);
    },
  );

  it.each([false, true])("checks the first signed starting value before planning (ECS %s)", async (ecs) => {
    const { w, call, record, at } = await sessionChange(ecs);
    w.live("edge").SessionHours = "7";
    await call(sessionPlan(w), at);
    expect(w.release.latest(`gate/refusals/${record.body_sha256}.json`)).toBeDefined();
    w.live("edge").SessionHours = "8";
    await call({ op: "reconcile" }, at + MIN);
    expect(w.live("edge").SessionHours).toBe("8");
  });

  it.each([true, false])("holds the stale observation across receipt loss and a fresh bell (ECS %s)", async (ecs) => {
    const { w, call, record, at } = await sessionChange(ecs);
    const receipt = `gate/refusals/${record.body_sha256}.json`;
    w.live("edge").SessionHours = "7";
    w.refusedPuts.add(receipt);
    await call(sessionPlan(w), at);
    w.refusedPuts.delete(receipt);
    w.live("edge").SessionHours = "8";
    await call({ op: "reconcile" }, at + MIN);
    expect(w.live("edge").SessionHours).toBe("8");
    expect(w.release.latest(receipt)).toBeUndefined();
    expect(
      w.release.objects.some((o) => o.key.startsWith(`gate/refusals/${record.body_sha256}.execution.observe`)),
    ).toBe(true);
  });

  it("holds a second planner while the first owns the starting observation", async () => {
    let overlap: (() => Promise<void>) | undefined;
    const { w, call, at, record } = await sessionChange(false, (next) => async (req) => {
      const response = await next(req);
      if (overlap && req.method === "PUT" && req.path.includes(".execution.observe.json/")) {
        const run = overlap;
        overlap = undefined;
        await run();
      }
      return response;
    });
    let second: GateResponse | undefined;
    let resumed: GateResponse | undefined;
    overlap = async () => {
      second = await call(sessionPlan(w), at);
      resumed = await call(sessionPlan(w), at + HOUR);
    };
    w.live("edge").SessionHours = "7";
    await call(sessionPlan(w), at);
    expect(JSON.stringify(second)).toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(JSON.stringify(resumed)).toContain("GATE_ATTEMPT_UNKNOWN");
    expect(
      JSON.parse(w.release.latest(`gate/refusals/${record.body_sha256}.json`)?.body.toString() ?? "null"),
    ).toMatchObject({ outcome: "refused", refusal: "GATE_PLAN_STALE" });
    expect(w.executed).toHaveLength(0);
  });

  it("refuses only the stale signature when a second keeper review includes the actual starting settings", async () => {
    const { w, record, sign, ring } = await signedSession(false, undefined, true);
    w.live("edge").SessionHours = "7";
    const name = "PasskeySignIn";
    const before = w.live("edge")[name];
    const after = before === "off" ? "on" : "off";
    const other = await sign(name, after);
    w.changesOf.set("wardensec-edge", [
      { action: "Modify", id: "ConsoleRule", type: "AWS::ElasticLoadBalancingV2::ListenerRule", replacement: "False" },
    ]);
    await ring(other.at);
    expect(w.release.latest(`gate/refusals/${record.body_sha256}.json`)).toBeDefined();
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: other.record.body_sha256, outcome: "applied" });
    expect(w.live("edge").SessionHours).toBe("7");
    expect(w.live("edge")[name]).toBe(after);
    expect(w.executed.filter(({ stack }) => stack === "wardensec-edge")).toHaveLength(1);
  });

  it.each([false, true])("waits for an enabled sign-in before recording an invitation (ECS %s)", async (ecs) => {
    const person = keeperId(2);
    let enabled: boolean | undefined;
    const { w, call } = await installed({
      ecs,
      transport: (next) => async (req) => {
        const reply = await next(req);
        if (
          req.headers["x-amz-target"]?.endsWith(".AdminGetUser") &&
          JSON.parse(req.body.toString()).Username === `wd-${person.toLowerCase()}`
        )
          return {
            ...reply,
            body: Buffer.from(JSON.stringify({ ...JSON.parse(reply.body.toString()), Enabled: enabled })),
          };
        return reply;
      },
    });
    const address = "bo@example.com";
    const invite = w.L.put(
      "keeper.invite",
      w.k.keeper,
      {
        person: {
          keeper_id: person,
          email_hmac: emailHmac(new Uint8Array(Buffer.from(PEOPLE_KEY, "hex")), address),
          display: "Bo",
        },
        expires: iso(w.L.t + 6 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    w.putBytes(w.release, doorKey(invite.body_sha256), Buffer.from(doorBytes(address)));
    const at = invite.lm + 3 * DAY;
    const receipt = `gate/refusals/${invite.body_sha256}.json`;
    w.users.set(`wd-${person.toLowerCase()}`, { address, status: "CONFIRMED" });
    await call({ op: "reconcile" }, at);
    expect(w.release.latest(receipt)).toBeUndefined();
    expect(journalOf(w)?.refusals).toContainEqual({
      code: "GATE_EXECUTE_PENDING",
      detail: "The sign-in pool did not report whether the user is enabled.",
    });
    enabled = false;
    await call({ op: "reconcile" }, at + MIN);
    expect(w.release.latest(receipt)).toBeUndefined();
    expect(journalOf(w)?.refusals).toContainEqual({
      code: "GATE_EXECUTE_PENDING",
      detail: "The sign-in pool reports that the user is disabled.",
    });
    enabled = true;
    await call({ op: "reconcile" }, at + 2 * MIN);
    expect(JSON.parse(w.release.latest(receipt)?.body.toString() ?? "null")).toEqual({
      record_sha256: invite.body_sha256,
      outcome: "applied",
    });
  });

  it.each([false, true])("retains a door conflict after the pool recovers (ECS %s)", async (ecs) => {
    let conflict = true;
    const person = keeperId(2);
    const { w, call } = await installed({
      ecs,
      transport: (next) => (req) => {
        if (
          conflict &&
          req.headers["x-amz-target"]?.endsWith(".AdminCreateUser") &&
          JSON.parse(req.body.toString()).Username === `wd-${person.toLowerCase()}`
        )
          return Promise.resolve({
            status: 400,
            headers: {},
            body: Buffer.from(JSON.stringify({ __type: "AliasExistsException" })),
          });
        return next(req);
      },
    });
    const address = "bo@example.com";
    const invite = w.L.put(
      "keeper.invite",
      w.k.keeper,
      {
        person: {
          keeper_id: person,
          email_hmac: emailHmac(new Uint8Array(Buffer.from(PEOPLE_KEY, "hex")), address),
          display: "Bo",
        },
        expires: iso(w.L.t + 6 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    w.putBytes(w.release, doorKey(invite.body_sha256), Buffer.from(doorBytes(address)));
    const at = invite.lm + 3 * DAY;
    await call({ op: "reconcile" }, at);
    expect(journalOf(w)?.records).toContainEqual(
      expect.objectContaining({
        record_sha256: invite.body_sha256,
        refusal: "GATE_DOOR_ADDRESS_TAKEN",
      }),
    );
    conflict = false;
    await call({ op: "reconcile" }, at + MIN);
    expect(w.users.has(`wd-${person.toLowerCase()}`)).toBe(false);
    w.L.t = invite.lm + 7 * DAY;
    const nextInvite = w.L.put(
      "keeper.invite",
      w.k.keeper,
      {
        person: {
          keeper_id: keeperId(3),
          email_hmac: emailHmac(new Uint8Array(Buffer.from(PEOPLE_KEY, "hex")), address),
          display: "Bo",
        },
        expires: iso(w.L.t + 6 * DAY),
      },
      { key: w.k },
    );
    w.syncLedger();
    w.putBytes(w.release, doorKey(nextInvite.body_sha256), Buffer.from(doorBytes(address)));
    await call({ op: "reconcile" }, nextInvite.lm + 3 * DAY);
    expect(w.users.has(`wd-${keeperId(3).toLowerCase()}`)).toBe(true);
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: nextInvite.body_sha256, outcome: "recorded" });
  });

  it.each([false, true])("retains an invalid staged-value refusal when the opening changes (ECS %s)", async (ecs) => {
    const { w, call } = await installed({ ecs });
    const value = "https://hooks.slack.com/services/T000/B000/XXXX";
    const stage = w.L.put(
      "secret.stage",
      w.k.keeper,
      {
        secret: "notify_address",
        value_id: "v_1",
        fingerprint: sha(value),
      },
      { key: w.k },
    );
    w.syncLedger();
    const at = stage.lm + 25 * HOUR;
    w.putBytes(w.release, doorKey(stage.body_sha256), Buffer.from(openingBytes({ v: 1, value: "wrong" })));
    await call({ op: "reconcile" }, at);
    expect(journalOf(w)?.records).toContainEqual(
      expect.objectContaining({ record_sha256: stage.body_sha256, outcome: "refused" }),
    );
    w.putBytes(w.release, doorKey(stage.body_sha256), Buffer.from(openingBytes({ v: 1, value })));
    await call({ op: "reconcile" }, at + MIN);
    expect(w.secrets.get("wardensec/abcd2345/push-staged")).toBeUndefined();
  });

  it.each([false, true])(
    "waits for an absent recipient opening and refuses an invalid one by signed hash (ECS %s)",
    async (ecs) => {
      const channel_id = "C-0000000f";
      const notice = "C-0000000c";
      const address = "oncall@example.com";
      const nonce = "a".repeat(32);
      const channels: Json[] = [
        { channel_id: "C-0000000a", role: "alarm", kind: "webhook", fp: "2".repeat(64) },
        {
          channel_id: notice,
          role: "notice",
          kind: "email",
          fp: channelFingerprint(notice, nonce, ALICE),
          keeper_id: keeperId(1),
        },
        { channel_id, role: "alarm", kind: "email", fp: channelFingerprint(channel_id, nonce, address) },
      ];
      const { w, call } = await installed({ ecs, channels: channels.slice(0, 2) });
      const change = w.L.put("witness.channels", w.k.keeper, { channels }, { key: w.k });
      w.syncLedger();
      const at = change.lm + 4 * DAY;
      const opening = (address: string) =>
        w.putBytes(
          w.release,
          doorKey(change.body_sha256),
          Buffer.from(
            openingBytes({
              v: 1,
              openings: [
                { channel_id: notice, nonce, address: ALICE },
                { channel_id, nonce, address },
              ],
            }),
          ),
        );
      await call({ op: "reconcile" }, at);
      const receipt = `gate/refusals/${change.body_sha256}.json`;
      expect(w.release.latest(receipt)).toBeUndefined();
      expect(journalOf(w)?.refusals).toContainEqual(
        expect.objectContaining({
          code: "GATE_EXECUTE_PENDING",
          detail: expect.stringContaining(change.body_sha256),
        }),
      );
      opening("invalid@example.net");
      await call({ op: "reconcile" }, at + MIN);
      expect(journalOf(w)?.records).toContainEqual(
        expect.objectContaining({
          record_sha256: change.body_sha256,
          outcome: "refused",
          refusal: "GATE_PARAM_NOT_READ",
        }),
      );
      opening(address);
      await call({ op: "reconcile" }, at + 2 * MIN);
      expect(w.live("hub").AlertTopicSubscriptions).not.toContain(address);
    },
  );

  it.each([false, true])(
    "keeps expiry narrowing and the derived auditor out of the signed settings catalogue (ECS %s)",
    async (ecs) => {
      const { call } = await installed({ ecs });
      expect((await call({ op: "status" })).ok).toBe(true);
      expect(parameterTargets("gate", "GateBootstrap")).toBeNull();
      if (manifest === null) throw new Error("invalid released params.json");
      const listed = Object.entries(STACK_TEMPLATES).flatMap(([stack, file]) =>
        [...(manifest.templates.get(file)?.keys() ?? [])].filter((name) =>
          listedParameter(manifest, stack as ParamStackKey, name),
        ),
      );
      expect(listed).toContain("SignerIngressCidrs");
      expect(listed).not.toContain("AuditorRoleName");
      expect(supportsParameterValue("hub", "AuditorRoleName", "Wardensec-TestAuditor")).toBe(false);
      expect(listed).toContain("DnsAlarmsPage");
      expect(listed).toContain("ExportEventBridge");
      expect(listed).toContain("ExportSecurityHub");
      expect(listed).toHaveLength(27);
    },
  );

  it("leaves failed-create recovery and the retained pool to the approved setup session", async () => {
    const created = Date.UTC(2026, 10, 1, 10);
    const e = new BootstrapEstate(created);
    const w = e.world;
    w.stack("edge", {}, {}, new Date(created).toISOString());
    const stack = w.stacks.get("wardensec-edge");
    if (!stack) throw new Error("missing edge stack");
    Object.assign(stack, {
      status: "ROLLBACK_COMPLETE",
      tags: { "wardensec:install": INSTALL, "wardensec:release": w.rel.sha },
      role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
      events: [{ status: "CREATE_IN_PROGRESS", reason: "User Initiated", token: "wardensec-0123456789abcdef" }],
      resources: [{ id: "UserPool", type: "AWS::Cognito::UserPool", physical: POOL, status: "DELETE_SKIPPED" }],
    });
    w.keptPools.set(POOL, {
      tags: { "wardensec:install": INSTALL, "aws:cloudformation:stack-id": stack.id },
      protection: "ACTIVE",
      users: [],
      created,
    });
    const call = e.invokeAt(() => created + (w.keptPools.get(POOL)?.protection === "ACTIVE" ? 2 : 73) * HOUR);
    const plan = (await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: [],
      stack: "wardensec-edge",
      keeper_params: {},
    })) as GateResponse;
    expect(plan).toMatchObject({
      ok: false,
      op: "plan",
      refusals: expect.arrayContaining([expect.objectContaining({ code: "GATE_PARAM_NOT_READ" })]),
    });
    expect(await call({ op: "apply", plan_sha256: sha("unapproved cleanup") })).toMatchObject({ ok: false });
    expect(w.poolCalls).not.toContain(`UpdateUserPool ${POOL}`);
    expect(w.poolCalls).not.toContain(`DeleteUserPool ${POOL}`);
    expect(w.deletedStacks).toEqual([]);
  });

  it.each([false, true])("does not execute a bootstrap stack plan across expiry (ECS %s)", async (ecs) => {
    const created = Date.UTC(2026, 9, 5, 10);
    const deadline = created + 3 * DAY;
    const w = new BootstrapEstate(created).world;
    w.stack("edge", startingValues("edge", { SessionHours: "8" }));
    if (ecs) Object.assign(w.live("gate"), { Hosting: "ecs", ClusterName: "", ClusterArn: "" });
    let at = deadline - MIN;
    let seed = 0;
    const call = (event: unknown) =>
      invokeGate(
        event,
        CONTEXT,
        {
          ...ENV,
          AUTHORITY_BUCKET: "",
          ...(ecs ? { HOSTING: "ecs", CLUSTER_ARN: "" } : {}),
        },
        {
          transport: w.transport,
          allowTestRoots: true,
          builtInRoot: FIXTURE_ROOT_1,
          now: () => at,
          random: (n) => new Uint8Array(n).fill(++seed % 251),
          sleep: () => Promise.resolve(),
        },
      ) as Promise<GateResponse>;
    const plan = await call({
      op: "plan",
      release_sha256: w.rel.sha,
      index_chain: w.indexChain,
      stack: "wardensec-edge",
      keeper_params: { SessionHours: "6" },
    });
    if (!plan.ok || plan.op !== "plan") throw new Error(JSON.stringify(plan));
    expect(plan.plan.change_set_arn).toBeNull();
    expect(plan.plan.refusals).toContainEqual(expect.objectContaining({ code: "GATE_EXECUTE_PENDING" }));
    expect(await call({ op: "apply", plan_sha256: plan.plan.plan_sha256 })).toMatchObject({ ok: false });
    at = deadline + 1;
    expect(await call({ op: "apply", plan_sha256: plan.plan.plan_sha256 })).toMatchObject({
      ok: false,
      refusals: [expect.objectContaining({ code: "GATE_BOOTSTRAP_CLOSED" })],
    });
    expect(w.executed).toHaveLength(0);
    expect(w.operations()).not.toContain("CreateChangeSet");
  });

  const eksInventory = inventory({ members: false });
  const ecsInventory = inventory({ ecs: true, members: false });
  const release = headRelease();
  const bytes = release.contents.get("params.json") ?? new Uint8Array();
  const manifest = readParamsManifest(manifestJson(bytes));
  if (manifest === null) throw new Error("invalid released params.json");
  const paramsSha = createHash("sha256").update(bytes).digest("hex");
  const rows = paramRows(manifest, foldWith());
  const fixtures: Readonly<Record<string, readonly [string, string, string, string?, string?]>> = {
    "gate.PagerEmail": ["new-pager@example.com", "PagerSubscription", "AWS::SNS::Subscription", "Modify", "True"],
    "gate.OwnerEmail": ["new-owner@example.com", "GateFunction", "AWS::Lambda::Function"],
    "hub.AccessLogBucket": ["fixture-access-logs", "StateBucket", "AWS::S3::Bucket"],
    "hub.AnalystRoleName": ["Wardensec-TestAnalyst", "StateBucketPolicy", "AWS::S3::BucketPolicy"],
    "hub.ClusterAuditLogGroup": ["/aws/eks/prod-eks/cluster", "AuditHeartbeatFilter", "AWS::Logs::MetricFilter", "Add"],
    "hub.CreateDashboard": ["false", "HealthDashboard", "AWS::CloudWatch::Dashboard", "Remove"],
    "hub.CreateUnusedAccessAnalyzer": ["true", "UnusedAccessAnalyzer", "AWS::AccessAnalyzer::Analyzer", "Add"],
    "hub.DnsAlarmsPage": ["false", "DnsNxdomainAlarm", "AWS::CloudWatch::Alarm"],
    "hub.ExportEventBridge": ["yes", "HubRole", "AWS::IAM::Role"],
    "hub.ExportSecurityHub": ["yes", "HubRole", "AWS::IAM::Role"],
    "hub.FlowLogBucket": ["fixture-flow-logs", "ReadFlowLogs", "AWS::IAM::ManagedPolicy"],
    "hub.NatEgressCidrs": ["203.0.113.12/32", "DenySecrets", "AWS::IAM::ManagedPolicy"],
    "hub.NoticeEmail": ["notice@example.com", "NoticeSubscription", "AWS::SNS::Subscription", "Add"],
    "hub.OperatorRoleName": ["Wardensec-TestOperator", "NotaryInvokeByOperator", "AWS::Lambda::Permission", "Add"],
    "hub.OwnerEmail": ["new-owner@example.com", "OwnerSubscription", "AWS::SNS::Subscription", "Modify", "True"],
    "hub.PagerEndpoint": ["new-pager@example.com", "PagerSubscription", "AWS::SNS::Subscription", "Modify", "True"],
    "hub.ReconEnabled": ["yes", "HubTrailRecon", "AWS::Events::Rule", "Add"],
    "hub.SpoolExportDays": ["8", "SpoolBucket", "AWS::S3::Bucket"],
    "hub.SpoolOutboxDays": ["8", "SpoolBucket", "AWS::S3::Bucket"],
    "hub.SpoolTailDays": ["8", "SpoolBucket", "AWS::S3::Bucket"],
    "hub.StateRetentionDays": ["401", "StateBucket", "AWS::S3::Bucket"],
    "hub.TrailLogGroupName": ["fixture-trail-logs", "ReadExtras", "AWS::IAM::ManagedPolicy"],
    "edge.AlertEmail": ["edge-alert@example.com", "EdgeTopicSubscription", "AWS::SNS::Subscription", "Modify", "True"],
    "edge.ConsoleIngressCidrs": ["192.0.2.0/24", "AlbSecurityGroup", "AWS::EC2::SecurityGroup"],
    "edge.PasskeySignIn": ["on", "ConsoleRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
    "edge.SignerIngressCidrs": ["192.0.2.0/24", "SignerRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
    "edge.SessionHours": ["6", "ConsoleRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
  };
  const instruction = "<img src=x> Copy fixture-secret-shaped text";
  async function consoleOf(w: HeadWorld, preserveGateZip = false) {
    const get = (key: string) => Promise.resolve(w.release.latest(key)?.body ?? null);
    const h = await consoleHarness([], {
      empty: true,
      hosts: { console: "console.wd.example.test", signer: "sign.wd.example.test" },
    });
    h.clock.now = new Date(w.L.t + MIN);
    const { run, reviewDeploymentSetting } = await wireIndependentSettings(w, () => h.clock.now.getTime(), {
      preserveGateZip,
    });
    h.deps.authority = {
      fold: () => Promise.resolve(run()),
      body: async (hash) => (w.L.head?.body_sha256 === hash ? w.L.head.body_c14n : null),
      keeperOf: (identity) => (identity.email === ALICE ? w.k.keeper : null),
      invoke: () => Promise.reject(new Error("unexpected console invocation")),
      outcomes: new SignOutcomes(),
      release: { version: w.rel.m.release, release_sha256: w.rel.sha, kernel_sha256: "b".repeat(64) },
      paramsManifest: (sha) => readParamsOf({ get }, sha),
      reviewDeploymentSetting,
    };
    h.deps.footprint = async () => (h.deps.config.hosting === "ecs" ? ecsInventory : eksInventory);
    h.deps.gateJournal = () =>
      readJournalEntries({
        get,
        list: (prefix, max) =>
          Promise.resolve(
            [...new Set(w.release.objects.map((o) => o.key))]
              .filter((key) => key.startsWith(prefix))
              .sort()
              .slice(0, max),
          ),
      });
    return { h, run };
  }

  function post(
    h: Awaited<ReturnType<typeof consoleOf>>["h"],
    stack: string,
    name: string,
    before: string,
    value: string,
    refusedRecord?: string,
  ) {
    return h.post(
      ALICE,
      PARAMS_DRAFT_ACTION,
      {
        [PARAMS_FORM_FIELD]: "1",
        ...(refusedRecord ? { refused_record: refusedRecord } : {}),
        stack,
        name,
        before,
        value,
        note: instruction,
      },
      AUTHORITY_DRAFT_FORM,
    );
  }

  const changes = rows.filter((r) => r.control === "change");
  const sensor = { on: true, regions: ["eu-west-1"], max_gb_per_run: 20 };
  const enabled = foldWith([{ key: "sensors.flowlogs", value: sensor, by: "1".repeat(64) }]);
  const cases = ([undefined, "ecs"] as const).flatMap((hosting) =>
    paramRows(manifest, enabled, hosting)
      .filter((r) => r.control === "change")
      .map((r) => ({ ...r, ecs: hosting === "ecs", key: `${r.stack}.${r.name}` })),
  );
  const checkReviewedValue = async ({ stack, name, ecs, key }: (typeof cases)[number]) => {
    const fixture = fixtures[key];
    if (fixture === undefined) throw new Error(`add a valid change fixture for ${key}`);
    const [value, id, type, action = "Modify", replacement = "False"] = fixture;
    const isPager = key === "hub.PagerEndpoint";
    const { w, call, first } = await installed({
      release,
      ecs,
      signInFoundation: stack === "gate" || name === "PasskeySignIn",
      ...(name === "FlowLogBucket" ? { policy: [{ key: "sensors.flowlogs", op: "set", value: sensor }] } : {}),
      edge:
        name === "AlertEmail"
          ? { AlertEmail: "old-edge@example.com" }
          : name === "PasskeySignIn"
            ? {
                PasskeySignIn: "off",
                PagerTopicArn: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
              }
            : {
                PagerTopicArn: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
              },
      hub: {
        SilenceCountsFrom: "1795082400",
        ...(name === "ClusterAuditLogGroup" ? { ClusterAuditLogGroup: "" } : {}),
        ...(name === "CreateUnusedAccessAnalyzer" ? { CreateUnusedAccessAnalyzer: "false" } : {}),
        ...(name === "FlowLogBucket" ? { FlowLogsSensor: "on", FlowLogBucket: "existing-fixture-flow-logs" } : {}),
        ...(isPager && !ecs ? { PagerEndpoint: "old-pager@example.com" } : {}),
      },
      world: (world) => {
        if (name === "ReconEnabled") {
          stageGlobal(world, "");
          world.changesOf.set(globalStackName, [
            { action: "Add", id: "HubTrailGlobalRecon", type: "AWS::Events::Rule", replacement: "" },
          ]);
        }
      },
    });
    expect(first).toMatchObject({ ok: true, op: "plan" });
    w.changesOf.set(GATE_STACK_NAMES[stack], [{ action, id, type, replacement }]);
    const { h, run } = await consoleOf(w);
    if (ecs) h.deps.config.hosting = "ecs";
    const old = w.live(stack)[name] as string;
    expect(old).not.toBe(value);
    const page = (await h.get(ALICE, "/install/reference/parameters")).body;
    if (ecs && isPager) {
      expect(page).not.toContain('name="name" value="ClusterAuditLogGroup"');
      expect((await post(h, "hub", "ClusterAuditLogGroup", sha(""), "/aws/eks/prod-eks/cluster")).status).toBe(422);
    }
    expect(page.split(`id="${paramAnchor(stack, name)}"`)[1]?.split("</tr>")[0]).toContain(
      `name="before" value="${sha(old)}"`,
    );
    const review = await post(h, stack, name, sha(old), value);
    expect(review.status, review.body.match(/class="flash error"[^>]*>([^<]*)</)?.[1]).toBe(200);
    expect(review.body).not.toContain(instruction);
    const link = /\/warrant#([A-Za-z0-9_-]+)/.exec(review.body)?.[1];
    if (link === undefined) throw new Error("no warrant");
    const warrant = JSON.parse(Buffer.from(link, "base64url").toString("utf8")).body as string;
    const body = JSON.parse(warrant) as Record<string, Json>;
    expect(body).toMatchObject({
      release_sha256: w.rel.sha,
      changes: [{ stack, name, before_sha256: sha(old), after_sha256: sha(value), shown: value }],
    });
    const targetChanges = () =>
      w.executed.filter((c) => c.stack === GATE_STACK_NAMES[stack] && c.params[name] === value);
    expect(await call({ op: "reconcile" }, h.clock.now.getTime())).toMatchObject({ ok: true });
    expect(targetChanges()).toHaveLength(0);
    let record = w.L.put("install.params", w.k.keeper, {}, { header: body, key: w.k, lm: h.clock.now.getTime() + MIN });
    expect(record.body_c14n).toBe(warrant);
    w.syncLedger();
    h.clock.now = new Date(record.lm + MIN);
    const decision = run().decisions.find((d) => d.body_sha256 === record.body_sha256);
    expect(decision).toBeDefined();
    if (decision?.lock_s !== 0) {
      expect(decision?.status).toBe("locked");
      expect(await call({ op: "reconcile" }, h.clock.now.getTime())).toMatchObject({ ok: true });
      expect(targetChanges()).toHaveLength(0);
      expect(journalOf(w)?.records).not.toContainEqual(expect.objectContaining({ record_sha256: record.body_sha256 }));
    }
    h.clock.now = new Date(record.lm + 4 * DAY);
    expect(run().install_records.params).toContainEqual(
      expect.objectContaining({ stack, name, by: record.body_sha256 }),
    );
    const reconcile = () => call({ op: "reconcile" }, h.clock.now.getTime());
    const firstSignature = record.body_sha256;
    async function signAgain(reason: string) {
      const row = (await h.get(ALICE, "/install/reference/parameters")).body
        .split(`id="${paramAnchor(stack, name)}"`)[1]
        ?.split("</tr>")[0];
      expect(row).toContain(escHtml(LEDGER_WORDS.parameter_refusal(reason)));
      const previous = /name="refused_record" value="([a-f0-9]{64})"/.exec(row ?? "")?.[1];
      expect(previous).toBe(record.body_sha256);
      expect((await post(h, stack, name, sha(value), value, "0".repeat(64))).status).toBe(422);
      const review = await post(h, stack, name, sha(value), value, previous);
      expect(review.status).toBe(200);
      const link = /\/warrant#([A-Za-z0-9_-]+)/.exec(review.body)?.[1];
      if (!link) throw new Error("missing fresh warrant");
      const header = JSON.parse(JSON.parse(Buffer.from(link, "base64url").toString()).body);
      expect(header.changes).toEqual(body.changes);
      expect(header.nonce).toBe(journalOf(w)?.records.find((r) => r.record_sha256 === previous)?.retry_nonce);
      record = w.L.put("install.params", w.k.keeper, {}, { header, key: w.k, lm: h.clock.now.getTime() + MIN });
      w.syncLedger();
      h.clock.now = new Date(record.lm + 4 * DAY);
    }
    const recovery = { protocol: "email", endpoint: "backup-pager@example.invalid", confirmed: false };
    if (isPager && !ecs) {
      w.pagerSubscriptions.push({ protocol: "email", endpoint: old, confirmed: true }, recovery);
      // An older install may already have a success at the immutable decision key.
      w.release.put(
        `gate/refusals/${record.body_sha256}.json`,
        JSON.stringify({ record_sha256: record.body_sha256, outcome: "applied" }),
      );
      const created = vi.spyOn(w.changeSets, "set");
      const standalone = await call(
        {
          op: "plan",
          stack: GATE_STACK_NAMES.hub,
          release_sha256: w.rel.sha,
          index_chain: [],
          keeper_params: { PagerEndpoint: value },
        },
        h.clock.now.getTime(),
      );
      expect(standalone).toMatchObject({ ok: false, op: "plan" });
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(targetChanges()).toHaveLength(0);
      expect(w.live(stack)[name]).toBe(old);
      expect(created).not.toHaveBeenCalled();
      expect(journalOf(w)?.records).toContainEqual({
        record_sha256: record.body_sha256,
        authority: "applier",
        proving_intent: expect.stringMatching(/^[0-9a-f]{64}$/),
        outcome: "refused",
        retry_nonce: expect.any(String),
        refusal: "GATE_PAGER_RECIPIENT_REQUIRED",
      });
      expect((await h.get(VIEWER, "/ledger")).body).toContain("sign a fresh change");
      recovery.confirmed = true;
      created.mockRestore();
      h.clock.now = new Date(h.clock.now.getTime() + HOUR);
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(targetChanges()).toHaveLength(0);
      expect(w.live(stack)[name]).toBe(old);
      await signAgain("GATE_PAGER_RECIPIENT_REQUIRED");
    }
    if (isPager) {
      w.changesOf.set(GATE_STACK_NAMES.hub, [
        { action: "Modify", id: "StateBucket", type: "AWS::S3::Bucket", replacement: "True" },
      ]);
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(w.live(stack)[name]).toBe(old);
      expect(targetChanges()).toHaveLength(0);
      expect(journalOf(w)?.records).toContainEqual({
        record_sha256: record.body_sha256,
        authority: "applier",
        proving_intent: expect.stringMatching(/^[0-9a-f]{64}$/),
        outcome: "refused",
        retry_nonce: expect.any(String),
        refusal: "GATE_CHANGE_UNDECLARED",
      });
      const refused = (await h.get(VIEWER, "/ledger")).body;
      expect(refused.split("<h2>Refused</h2>")[1]).toContain(LEDGER_WORDS.parameter_refusal("GATE_CHANGE_UNDECLARED"));
      expect(refused).not.toContain(LEDGER_WORDS.parameter_applied);
      w.changesOf.set(GATE_STACK_NAMES.hub, [
        {
          action: ecs ? "Add" : "Modify",
          id: "PagerSubscription",
          type: "AWS::SNS::Subscription",
          replacement: ecs ? "" : "True",
        },
      ]);
      w.inProgressOnExecute = true;
      h.clock.now = new Date(h.clock.now.getTime() + HOUR);
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(targetChanges()).toHaveLength(0);
      await signAgain("GATE_CHANGE_UNDECLARED");
      if (ecs) {
        const changed = "changed-before-apply@example.invalid";
        const create = w.changeSets.set.bind(w.changeSets);
        const duringPlan = vi.spyOn(w.changeSets, "set").mockImplementation((key, set) => {
          if (set.stack === GATE_STACK_NAMES.hub) w.live(stack)[name] = changed;
          return create(key, set);
        });
        expect(await reconcile()).toMatchObject({ ok: true });
        expect(duringPlan).toHaveBeenCalled();
        duringPlan.mockRestore();
        expect(w.live(stack)[name]).toBe(changed);
        expect(targetChanges()).toHaveLength(0);
        w.live(stack)[name] = old;
        expect(await reconcile()).toMatchObject({ ok: true });
        expect(targetChanges()).toHaveLength(0);
        await signAgain("GATE_PLAN_STALE");
      }
    }
    if (isPager && !ecs) {
      const set = w.changeSets.set.bind(w.changeSets);
      const duringPlan = vi.spyOn(w.changeSets, "set").mockImplementation((key, change) => {
        if (change.stack === GATE_STACK_NAMES.hub) recovery.confirmed = false;
        return set(key, change);
      });
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(duringPlan).toHaveBeenCalled();
      expect(targetChanges()).toHaveLength(0);
      expect(w.live(stack)[name]).toBe(old);
      duringPlan.mockRestore();
      recovery.confirmed = true;
      await signAgain("GATE_PAGER_RECIPIENT_REQUIRED");
      h.clock.now = new Date(h.clock.now.getTime() + HOUR);
    }
    expect(await reconcile()).toMatchObject({ ok: true });
    expect(targetChanges()).toHaveLength(1);
    expect(w.live(stack)[name]).toBe(value);
    if (name === "PasskeySignIn") {
      expect(w.signInWrites.map((row) => row.operation)).toEqual([
        "SetUserPoolMfaConfig",
        "UpdateUserPool",
        "UpdateUserPoolClient",
      ]);
      const [mfa, pool, client] = w.signInWrites.map((row) => row.input);
      expect(pool).toMatchObject({
        UserPoolId: POOL,
        DeletionProtection: "ACTIVE",
        Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD", "WEB_AUTHN"] } },
        AdminCreateUserConfig: {
          InviteMessageTemplate: {
            EmailMessage: expect.stringContaining("https://console.wd.example.test/sign-in/passkey"),
          },
        },
      });
      expect(mfa).toEqual({
        SoftwareTokenMfaConfiguration: { Enabled: true },
        UserPoolId: POOL,
        MfaConfiguration: "ON",
        WebAuthnConfiguration: {
          UserVerification: "required",
          FactorConfiguration: "MULTI_FACTOR_WITH_USER_VERIFICATION",
        },
      });
      expect(client).toEqual({
        ...administratorSignInConfiguration("console.wd.example.test").client,
        UserPoolId: POOL,
        ClientId: "1example23456789abcdefghij",
        AccessTokenValidity: 5,
        CallbackURLs: [
          "https://console.wd.example.test/oauth2/idpresponse",
          "https://sign.wd.example.test/oauth2/idpresponse",
          "https://console.wd.example.test/sign-in/passkey/return",
        ],
        ExplicitAuthFlows: ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH", "ALLOW_USER_AUTH"],
      });
      expect(w.signInSettings?.pool).toMatchObject({
        DeletionProtection: "ACTIVE",
        Policies: { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD", "WEB_AUTHN"] } },
      });
      expect(w.signInSettings?.mfa).toMatchObject({ WebAuthnConfiguration: { UserVerification: "required" } });
      expect(w.signInSettings?.client).toMatchObject({
        AccessTokenValidity: 5,
        ExplicitAuthFlows: expect.arrayContaining(["ALLOW_USER_AUTH"]),
      });
      const liveClient = w.signInSettings?.client;
      if (!liveClient) throw new Error("missing installed sign-in client");
      const approvedCallbacks = liveClient.CallbackURLs;
      const count = w.signInWrites.length;
      liveClient.CallbackURLs = ["https://other.example.test/callback"];
      expect(await reconcile()).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_DRIFT", detail: expect.stringContaining("COGNITO_SETTINGS_SIGNED_DRIFT") }],
      });
      expect(w.signInWrites).toHaveLength(count);
      expect(liveClient.CallbackURLs).toEqual(["https://other.example.test/callback"]);
      liveClient.CallbackURLs = approvedCallbacks;
    }
    if (isPager) {
      expect(journalOf(w)?.records).not.toContainEqual(expect.objectContaining({ record_sha256: record.body_sha256 }));
      expect((await h.get(ALICE, "/ledger")).body).toContain(LEDGER_WORDS.parameter_waiting);
      w.settleStack(GATE_STACK_NAMES.hub);
      h.clock.now = new Date(h.clock.now.getTime() + HOUR);
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(targetChanges()).toHaveLength(1);
      const write = targetChanges()[0];
      const template = parseTemplate(write?.template ?? "");
      const condition = (template.Conditions as typeof template).CreatePagerSubscription;
      if (condition === undefined) throw new Error("missing pager subscription condition");
      const conditions = { CreatePagerSubscription: condition };
      expect(
        evaluateConditions({ Conditions: conditions }, { pseudo: {}, refs: write?.params ?? {}, getAtts: {} })
          .CreatePagerSubscription,
      ).toBe(true);
      expect(template.Resources).toMatchObject({
        PagerSubscription: {
          Type: "AWS::SNS::Subscription",
          Condition: "CreatePagerSubscription",
          Properties: { Endpoint: { Ref: "PagerEndpoint" }, Protocol: { Ref: "PagerProtocol" } },
        },
      });
    }
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: record.body_sha256, outcome: "applied" });
    expect(w.live("hub").SilenceCountsFrom).toBe("1795082400");
    const refreshed = (await h.get(ALICE, "/ledger")).body;
    expect(refreshed).toContain(LEDGER_WORDS.parameter_applied);
    if (isPager) {
      expect(refreshed).toContain(LEDGER_WORDS.parameter_refused);
      expect(journalOf(w)?.records).toContainEqual(
        expect.objectContaining({ record_sha256: firstSignature, outcome: "refused" }),
      );
      expect((await post(h, stack, name, sha(value), value)).status).toBe(422);
    } else expect(refreshed).not.toContain(LEDGER_WORDS.parameter_refused);
    expect(JSON.stringify(journalOf(w))).not.toContain(instruction);
    expect(lines.join("")).not.toContain(instruction);
    if (name === "ReconEnabled") {
      const global = w.stacks.get(globalStackName);
      if (global === undefined) throw new Error("missing global stack");
      global.tags = {};
      h.clock.now = new Date(h.clock.now.getTime() + HOUR);
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(journalOf(w)?.records).not.toContainEqual({
        record_sha256: record.body_sha256,
        outcome: "applied",
      });
    }
    const stale = await post(h, stack, name, sha(old), value);
    expect(stale.status).toBe(422);
    if (isPager) {
      const repeated = w.L.put(
        "install.params",
        w.k.keeper,
        { release_sha256: w.rel.sha, changes: body.changes as Json, expires: null },
        { key: w.k, lm: h.clock.now.getTime() + MIN },
      );
      w.syncLedger();
      h.clock.now = new Date(repeated.lm + 4 * DAY);
      expect(await reconcile()).toMatchObject({ ok: true });
      expect(journalOf(w)?.records).toContainEqual(
        expect.objectContaining({ record_sha256: repeated.body_sha256, refusal: "GATE_PARAM_REAPPROVAL_INVALID" }),
      );
      expect(targetChanges()).toHaveLength(1);
      h.deps.gateJournal = () => Promise.reject(new Error(instruction));
      expect((await post(h, stack, name, sha(value), value, repeated.body_sha256)).status).toBe(422);
      const unread = (await h.get(VIEWER, "/ledger")).body;
      expect(unread).toContain(escHtml(LEDGER_WORDS.parameter_unread));
      expect(unread).toContain(escHtml(LEDGER_WORDS.refusals_unread));
      expect(unread).not.toContain(instruction);
    }
  };

  for (const test of cases) {
    // Under load the full Pager review took 16.7 s, including signing, reconciliation and readback.
    const timeout = test.key === "hub.PagerEndpoint" ? 55_000 : undefined;
    it(`'${test.key}' applies its reviewed value (ECS ${test.ecs})`, () => checkReviewedValue(test), timeout);
  }

  it.each([false, true])("applies both trail locations only via the signed group form (ECS %s)", async (ecs) => {
    const name = "TrailLogGroupName";
    const flag = "TrailLogGroupInAccount";
    const { w, call } = await installed({ release, ecs, hub: { [name]: "aws/wardensec-no-trail", [flag]: "false" } });
    const { h } = await consoleOf(w);
    if (ecs) h.deps.config.hosting = "ecs";
    if (!manifest) throw new Error("missing manifest");
    expect(manifest.templates.get(STACK_TEMPLATES.hub)?.get(flag)).toMatchObject({
      class: "keeper",
      public: true,
      effect: "quiets",
    });
    expect(listedParameter(manifest, "hub", flag)).toBe(false);
    expect((await post(h, "hub", flag, sha("false"), "true")).status).toBe(422);
    for (const location of ["local", "other"] as const) {
      const local = location === "local";
      const value = local ? "/cloudtrail/hub" : "/cloudtrail/archive";
      const page = (await h.get(ALICE, "/install/reference/parameters")).body;
      const row = page.split(`id="${paramAnchor("hub", name)}"`)[1]?.split("</tr>")[0] ?? "";
      const fields = fillDraftForm(row, "install.params", {
        value,
        trail_location: location,
        note: "Use the new trail destination.",
      });
      const review = await h.post(ALICE, PARAMS_DRAFT_ACTION, fields);
      expect(review.status).toBe(200);
      const link = /\/warrant#([A-Za-z0-9_-]+)/.exec(review.body)?.[1];
      if (!link) throw new Error("no warrant");
      const header = JSON.parse(JSON.parse(Buffer.from(link, "base64url").toString()).body);
      expect(header.changes).toMatchObject([
        {
          stack: "hub",
          name,
          shown: value,
          before_sha256: sha(w.live("hub")[name] as string),
          after_sha256: sha(value),
        },
        {
          stack: "hub",
          name: flag,
          shown: String(local),
          before_sha256: sha(String(!local)),
          after_sha256: sha(String(local)),
        },
      ]);
      const record = w.L.put("install.params", w.k.keeper, {}, { header, key: w.k, lm: h.clock.now.getTime() + MIN });
      w.syncLedger();
      w.changesOf.set(GATE_STACK_NAMES.hub, [
        { id: "ReadExtras", type: "AWS::IAM::ManagedPolicy", action: "Modify", replacement: "False" },
        ...[
          "TrailUnexpectedWriteFilter",
          "TrailUnexpectedWriteAlarm",
          "TrailErrorBurstFilter",
          "TrailErrorBurstAlarm",
        ].map((id) => ({
          id,
          type: id.endsWith("Filter") ? "AWS::Logs::MetricFilter" : "AWS::CloudWatch::Alarm",
          action: local ? "Add" : "Remove",
          replacement: "",
        })),
      ]);
      h.clock.now = new Date(record.lm + 4 * DAY);
      expect(await call({ op: "reconcile" }, h.clock.now.getTime())).toMatchObject({ ok: true });
      expect(w.live("hub")).toMatchObject({ [name]: value, [flag]: String(local) });
      expect(journalOf(w)?.records).toContainEqual({ record_sha256: record.body_sha256, outcome: "applied" });
    }
  });

  it("keeps a refused bucket request refused after a later sensor approval", async () => {
    const { w, call } = await installed({ release });
    const before = w.live("hub").FlowLogBucket as string;
    const next = "new-fixture-flow-logs";
    const record = w.L.put(
      "install.params",
      w.k.keeper,
      {
        release_sha256: w.rel.sha,
        changes: [
          {
            stack: "hub",
            name: "FlowLogBucket",
            before_sha256: sha(before),
            after_sha256: sha(next),
            shown: next,
            effect: manifest.templates.get("wardensec-hub.yaml")?.get("FlowLogBucket")?.effect ?? "",
          },
        ],
        expires: null,
      },
      { key: w.k },
    );
    w.syncLedger();
    w.L.t = record.lm + 4 * DAY;
    expect(await call({ op: "reconcile" }, w.L.t)).toMatchObject({ ok: true });
    const refused = {
      record_sha256: record.body_sha256,
      authority: "gate",
      outcome: "refused",
      retry_nonce: expect.any(String),
      refusal: "GATE_PARAM_PREREQUISITE",
    };
    expect(journalOf(w)?.records).toContainEqual(refused);
    expect(w.live("hub").FlowLogBucket).toBe(before);
    const on = signPolicy(w.L, w.k, { key: "sensors.flowlogs", op: "set", value: sensor });
    w.syncLedger();
    expect(await call({ op: "reconcile" }, on.lm + 4 * DAY)).toMatchObject({ ok: true });
    expect(w.live("hub").FlowLogBucket).toBe(before);
    expect(journalOf(w)?.records).toContainEqual(refused);
  });

  it("retains a settled bucket when a later sensor change stops new bucket writes", async () => {
    const before = "old-fixture-flow-logs";
    const next = "new-fixture-flow-logs";
    const { w, call } = await installed({
      release,
      policy: [{ key: "sensors.flowlogs", op: "set", value: sensor }],
      hub: { FlowLogsSensor: "on", FlowLogBucket: before },
    });
    const settings = await wireIndependentSettings(w, () => w.L.t);
    const fields = {
      release_sha256: w.rel.sha,
      changes: [
        {
          stack: "hub",
          name: "FlowLogBucket",
          before_sha256: sha(before),
          after_sha256: sha(next),
          shown: next,
          effect: manifest.templates.get("wardensec-hub.yaml")?.get("FlowLogBucket")?.effect ?? "",
        },
      ],
      expires: null,
    };
    const proposal = readInstallParams(fields);
    if (!proposal) throw new Error("missing Flow Log bucket proposal");
    const intent = await settings.reviewDeploymentSetting(proposal);
    if (intent === null || !("target" in intent)) throw new Error("missing signed Flow Log bucket deployment");
    const record = w.L.put(
      "install.params",
      w.k.keeper,
      {
        ...fields,
        deployment_intent: intent as unknown as Json,
        deployment_intents_sha256: deploymentIntentSetSha256([deploymentIntentSha256(intent)]),
      },
      { key: w.k },
    );
    w.syncLedger();
    w.L.t = record.lm + 4 * DAY;
    expect(await call({ op: "reconcile" }, w.L.t)).toMatchObject({ ok: true });
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: record.body_sha256, outcome: "applied" });
    expect(w.live("hub").FlowLogBucket).toBe(next);
    const effect = computePolicyEffect(
      settings.run(),
      {
        change: { key: "sensors.flowlogs", op: "set", value: { ...sensor, on: false } },
        expires: null,
        ceiling: null,
        basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 },
      },
      new Date(w.L.t),
    );
    if (!effect.ok) throw new Error(effect.refusal);
    const template = w.rel.contents.get(STACK_TEMPLATES.hub);
    if (!template) throw new Error("missing Hub template");
    const offIntent = await reviewFlowLogPolicy(
      settings.cfn,
      settings.scope,
      settings.published,
      template,
      effect.effect,
    );
    if (offIntent === null) throw new Error("missing signed sensor deployment");
    const off = w.L.put(
      "policy.change",
      w.k.keeper,
      { ...effect.effect.fields, reason: "Stop collecting new Flow Logs.", stack_deployment: offIntent },
      { key: w.k },
    );
    w.syncLedger();
    w.L.t = off.lm + 4 * DAY;
    expect(await call({ op: "reconcile" }, w.L.t)).toMatchObject({ ok: true });
    expect(w.live("hub").FlowLogsSensor).toBe("off");
    expect(w.live("hub").FlowLogBucket).toBe(next);
  });

  const unsupported = [
    { stack: "gate", name: "GateZipSha256", value: "f".repeat(64), reason: "GATE_PARAM_UNSUPPORTED" },
    { stack: "gate", name: "GateZipVersion", value: "v0002", reason: "GATE_PARAM_UNSUPPORTED" },
    { stack: "gate", name: "GateBootstrap", value: "yes", reason: "GATE_PARAM_UNSUPPORTED" },
    { stack: "hub", name: "PagerProtocol", value: "https", reason: "GATE_PARAM_UNSUPPORTED" },
    { stack: "hub", name: "ReconEnabled", value: "sometimes", reason: "GATE_PARAM_TRANSITION" },
  ] as const;
  for (const route of ["console", "cli", "mailbox"] as const) {
    it.each(unsupported)(
      `${route} refuses $stack.$name without creating or executing a change set`,
      async ({ stack, name, value, reason }) => {
        const { w, call } = await installed({ release });
        const { h, run } = await consoleOf(w, true);
        const old = w.live(stack)[name] as string;
        expect((await post(h, stack, name, sha(old), value)).status).toBe(422);
        await call({ op: "reconcile" });
        const created = vi.spyOn(w.changeSets, "set");
        const executed = w.executed.length;
        const record = w.L.put(
          "install.params",
          w.k.keeper,
          {
            release_sha256: w.rel.sha,
            changes: [
              {
                stack,
                name,
                before_sha256: sha(old),
                after_sha256: sha(value),
                shown: value,
                effect: manifest.templates.get(`${GATE_STACK_NAMES[stack]}.yaml`)?.get(name)?.effect ?? "",
              },
              {
                stack: "hub",
                name: "PagerEndpoint",
                before_sha256: sha(w.live("hub").PagerEndpoint ?? ""),
                after_sha256: sha("pair@example.com"),
                shown: "pair@example.com",
                effect: manifest.templates.get("wardensec-hub.yaml")?.get("PagerEndpoint")?.effect ?? "",
              },
            ],
            expires: name === "GateBootstrap" ? iso(w.L.t + 30 * DAY) : null,
          },
          { key: w.k, mailbox: route === "mailbox", link: "prev" },
        );
        const clock = new Clock(record.lm);
        const invoke = createNotary(
          notaryDeps(w.L, clock, {
            bucket: w.L.bucket,
            instance_id: INSTALL,
            trust: {
              models: [],
              release: { release_sha256: w.rel.sha, kernel_sha256: "b".repeat(64), params_sha256: paramsSha },
              manifests: new Map([[paramsSha, bytes]]),
            },
          }).deps,
        );
        if (route === "mailbox") {
          expect(await invoke({ op: "drain" })).toMatchObject({ outcome: "drained", landed: 0 });
          expect(run().refused).toContainEqual(
            expect.objectContaining({
              source: "mailbox",
              body_sha256: record.body_sha256,
              reason: "link_kind_mismatch",
            }),
          );
        } else {
          const envelope = stage(w.L, record, clock);
          if (route === "console") {
            if (!h.deps.authority) throw new Error("missing authority");
            h.deps.authority = { ...h.deps.authority, invoke };
            const answer = await h.post(
              ALICE,
              "/authority/install.params/decide",
              { record: envelope },
              authorityFormId(record.body_sha256),
            );
            expect(answer.status, `${stack}.${name}`).toBe(200);
          } else {
            const dir = makeTempDir("wd-param-");
            try {
              const path = join(dir, "request.json");
              writeFileSync(path, envelope);
              expect(
                await authorityCommandWith({ invoke: async () => invoke })({
                  command: parseArgv(["authority", "submit", path]),
                  config: h.deps.config,
                  log: h.deps.log,
                  stdout: () => undefined,
                  env: {},
                }),
                `${stack}.${name}`,
              ).toMatchObject({ kind: "exit", code: 0 });
            } finally {
              rmSync(dir, { recursive: true, force: true });
            }
          }
        }
        w.syncLedger();
        h.clock.now = new Date(record.lm + 73 * HOUR);
        expect(await call({ op: "reconcile" }, h.clock.now.getTime())).toMatchObject({ ok: true });
        if (route === "mailbox") {
          expect((await h.get(VIEWER, "/ledger")).body.split("<h2>Refused</h2>")[1]).toContain("link_kind_mismatch");
        } else {
          expect(run().decisions).toContainEqual(
            expect.objectContaining({ body_sha256: record.body_sha256, status: "applied" }),
          );
          expect(journalOf(w)?.records).toContainEqual({
            record_sha256: record.body_sha256,
            authority: "gate",
            outcome: "refused",
            retry_nonce: expect.any(String),
            refusal: reason,
          });
          expect((await h.get(VIEWER, "/ledger")).body.split("<h2>Refused</h2>")[1]).toContain(
            LEDGER_WORDS.parameter_refusal(reason),
          );
          expect(
            await call(
              {
                op: "plan",
                release_sha256: w.rel.sha,
                index_chain: [],
                stack: GATE_STACK_NAMES[stack],
                keeper_params: { [name]: value },
              },
              h.clock.now.getTime(),
            ),
          ).toMatchObject({ ok: false, refusals: [{ code: reason }] });
        }
        if (name === "GateBootstrap" && route !== "mailbox") {
          h.clock.now = new Date(record.lm + 6 * DAY);
          expect(await call({ op: "reconcile" }, h.clock.now.getTime())).toMatchObject({ ok: true });
          expect((await h.get(VIEWER, "/ledger")).body.split("<h2>Refused</h2>")[1]).toContain(
            LEDGER_WORDS.parameter_refusal(reason),
          );
        }
        expect(created).not.toHaveBeenCalled();
        expect(w.executed.length).toBe(executed);
        expect(w.live(stack)[name]).toBe(old);
      },
    );
  }

  it("offers no form for fixed or unavailable values, including the hub's setup timestamp", async () => {
    expect(cases.filter((r) => r.key === "hub.PagerEndpoint").map((r) => r.ecs)).toEqual([false, true]);
    const { w } = await installed({ release });
    const { h } = await consoleOf(w);
    const page = (await h.get(ALICE, "/install/reference/parameters")).body;
    expect(
      [...page.matchAll(/data-param="([^"]+)" data-control="change"[^>]*>(?:(?!<\/tr>)[\s\S])*?<form/g)]
        .map((m) => m[1])
        .sort(),
    ).toEqual(changes.map((r) => `${r.stack}.${r.name}`).sort());
    expect(manifest.templates.get("wardensec-hub.yaml")?.get("SilenceCountsFrom")?.class).toBe("derived");
    expect(page).not.toContain('name="name" value="SilenceCountsFrom"');
    expect(page).not.toContain('name="name" value="FlowLogBucket"');
    const reasons = {
      fixed: "param_fixed",
      setting: "param_setting",
      admin: "param_admin_switch",
      unavailable: "param_unavailable",
      not_public: "param_not_public",
    } as const;
    for (const r of rows) {
      if (r.control === "change") continue;
      expect(page.split(`id="${paramAnchor(r.stack, r.name)}"`)[1]?.split("</tr>")[0]).not.toContain("<form");
      const refused = await post(h, r.stack, r.name, sha(""), "fixture");
      expect(refused.status).toBe(422);
      expect(refused.body).toContain(escHtml(PARAMS_FORM_WORDS[reasons[r.control]]));
    }
    const silence = await post(h, "hub", "SilenceCountsFrom", sha("0"), "1795082400");
    expect(silence.status).toBe(422);
    expect(silence.body).toContain(PARAMS_FORM_WORDS.param_unknown);
  });
});
