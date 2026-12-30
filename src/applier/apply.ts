import { readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import type { Now } from "../authority/kernel/clock.js";
import { type FoldInput, fold } from "../authority/kernel/fold.js";
import { readGenesis } from "../authority/kernel/genesis.js";
import type { ParamChange } from "../authority/kernel/kinds/install-params.js";
import { isSha256 } from "../authority/kernel/kinds/read.js";
import { walkObjects } from "../authority/kernel/walk.js";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import {
  type AccountRole,
  type DeploymentIntent,
  deploymentIntentSha256,
  deploymentTemplateFile,
  intentAccountRole,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import { type StartingState, startingStateSha256 } from "../install/deployment-state.js";
import { deploymentRulesHold, validDeploymentParameters } from "../install/template-parameters.js";
import { type Json, parseTemplateStrict } from "../release/canon.js";
import { fileMatches } from "../release/files.js";
import type { VerifiedRelease } from "../release/verify.js";
import type { ApprovedChannelSettings, DeploymentApproval } from "./approval.js";
import type { ClosingCode } from "./closure.js";
import { defendStageTarget } from "./defend-stage.js";
import type { ApplierReleaseCheck } from "./release.js";
import type { StackResult } from "./stack.js";

type PagerRefusal = "APPLIER_PAGER_ROUTE_REQUIRED" | "APPLIER_PAGER_ROUTE_UNREAD";

export type Refusal =
  | "APPLIER_INTENT_INVALID"
  | "APPLIER_APPROVAL_CAPACITY"
  | "APPLIER_APPROVAL_MISSING"
  | "APPLIER_INTENT_MISMATCH"
  | "APPLIER_SETTING_SCOPE_MISMATCH"
  | PagerRefusal
  | "APPLIER_BOOTSTRAP_CLOSED"
  | "APPLIER_GENERATION_UNAVAILABLE"
  | "APPLIER_DEFEND_STAGE_INVALID"
  | "APPLIER_RELEASE_UNVERIFIED"
  | "APPLIER_TEMPLATE_MISMATCH"
  | "APPLIER_PARAMETERS_INCOMPLETE"
  | "APPLIER_CODE_MISMATCH"
  | "APPLIER_CHANGE_SET_REFUSED"
  | "APPLIER_STATE_CHANGED"
  | "APPLIER_BUSY"
  | "APPLIER_REPLAY"
  | "APPLIER_ALREADY_APPLIED"
  | "APPLIER_ATTEMPT_UNSETTLED"
  | "APPLIER_CHANGE_SET_FAILED";

export type ApplyResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: Refusal; readonly detail?: string };

interface TemplateObject {
  readonly bytes: Uint8Array;
  readonly version: string;
}

/** Hub generations are written as g01 through g99. A release keeps the installed ledger. */
function validAuthorityGeneration(value: unknown): value is string {
  return typeof value === "string" && /^[0-9]{2}$/.test(value) && value !== "00";
}

/** Keep every approval and dispatch read on one generation for the life of a request. */
export function authorityReader(load: (generation: string) => Promise<FoldInput>) {
  let pinned: string | undefined;
  const invalid = () => new Error("authority generation is not verified");

  async function readGeneration(generation: string): Promise<FoldInput> {
    const input = await load(generation);
    if (input.bucket.generation !== Number(generation)) throw invalid();
    if (input.bucket.generation === 1) return input;
    const first = walkObjects(input.hub, input.mailbox, input.capped).hub[0];
    const genesis = first?.seq === 0 ? readGenesis(first.record.body_c14n) : null;
    if (!genesis?.ok || genesis.header.generation !== input.bucket.generation) throw invalid();
    // Only the immediately preceding generation can supply a carry. The fold checks the exact signed head.
    const prior = genesis.facts.carry?.generation;
    return prior === undefined ? input : { ...input, previous: await readGeneration(String(prior).padStart(2, "0")) };
  }

  return {
    read(parameters: readonly { key: string; value?: unknown }[] | undefined) {
      const values = parameters?.filter(({ key }) => key === "AuthorityGeneration");
      const generation = values?.length === 1 ? values[0]?.value : undefined;
      if (!validAuthorityGeneration(generation) || (pinned !== undefined && pinned !== generation)) throw invalid();
      pinned ??= generation;
      return readGeneration(generation);
    },
    verified(input: FoldInput, now: Now) {
      if (input.bucket.generation !== Number(pinned)) throw invalid();
      if (input.bucket.generation > 1) {
        // The kernel verifies genesis and consumes recovery commitments. The optional role tag can outlive a claim.
        const state = fold(input, now);
        if (
          state.status !== "folded" ||
          state.degraded !== null ||
          state.install?.generation !== input.bucket.generation
        )
          throw invalid();
      }
      return { input, now };
    },
  };
}

/** A carry folds its predecessors with the current generation's manifest map. Bound the whole walk together. */
export async function authorityManifests(input: FoldInput, foundingParams: (hash: string) => Promise<string>) {
  const hashes = new Set<string>();
  const verified = new Map<string, string>();
  let release = input.trust.release;
  for (let generation: FoldInput | null | undefined = input; generation; generation = generation.previous) {
    const chain = walkObjects(generation.hub, generation.mailbox, generation.capped).hub;
    const genesis = chain[0]?.seq === 0 ? readGenesis(chain[0].record.body_c14n) : null;
    if (genesis?.ok) {
      const original = genesis.facts.release;
      const hash = original.release_sha256;
      const params = verified.get(hash) ?? (await foundingParams(hash));
      verified.set(hash, params);
      hashes.add(params);
      if (generation === input) release = { ...original, params_sha256: params };
    }
    for (const entry of chain) {
      const parsed = readBody(entry.record.body_c14n);
      if (!parsed.ok || parsed.header.kind !== "release.adopt") continue;
      for (const digest of [parsed.body.params_sha256, parsed.body.derived_sha256])
        if (isSha256(digest)) hashes.add(digest);
    }
    if (hashes.size > 256) throw new Error("authority manifest limit");
  }
  return { release, hashes };
}

/**
 * What a change asks of the release index. A move to a release asks everything, and that the index has not ended. A
 * change on the running release asks that the index lists it, does not withdraw it and does not put it below the
 * minimum. Closing the console asks only the signatures: it must work on every release, first of all a withdrawn one.
 */
export type ReleaseUse = "move" | "change" | "close";

/** `settingsMatch` proves later that a "close" changes this one parameter and nothing else on the live stack. */
function releaseUse(approved: DeploymentApproval, intent: DeploymentIntent): ReleaseUse {
  if (approved.releaseDeployment === true) return "move";
  const only = approved.settings?.length === 1 ? approved.settings[0] : undefined;
  return only?.stack === "edge" &&
    only.name === "EdgeEnabled" &&
    intent.target.name === STACK_NAMES.edge &&
    intent.parameters.EdgeEnabled === "no"
    ? "close"
    : "change";
}

export interface ApplierPorts {
  readonly accountRole?: () => Promise<AccountRole>;
  readonly installId: string;
  readonly account: string;
  /** Refolds the protected ledger and returns the intent bound by a currently authorized keeper decision. */
  readonly approvedIntents: (
    planSha256: string,
  ) => Promise<(DeploymentApproval & { readonly authorityGeneration: number }) | null>;
  /** Accepts only signed releases that meet the index requirements of this use. */
  readonly verifiedRelease: (releaseSha256: string, use: ReleaseUse) => Promise<ApplierReleaseCheck>;
  /** Only for unprotecting and detaching on the existing signed Edge template. */
  readonly installedEdge?: (
    intent: DeploymentIntent,
  ) => Promise<{ live: StartingState; release: VerifiedRelease } | null>;
  /** Reads from the administrator's artifact store. The URL will be built by the writer for this version. */
  readonly template: (file: string, sha256: string) => Promise<TemplateObject | null>;
  /** Resolve the template's actual code selections from protected stores, checking them against the release. */
  readonly verifiedCode: (
    intent: DeploymentIntent,
    template: Json,
    release: VerifiedRelease,
  ) => Promise<Readonly<Record<string, string>> | null>;
  /** A settings approval can change only the parameters it declares, on the currently deployed template. */
  readonly settingsMatch?: (
    intent: DeploymentIntent,
    template: Json,
    changes: readonly ParamChange[],
  ) => Promise<boolean>;
  readonly policySettingsMatch?: (
    intent: DeploymentIntent,
    template: Json,
    changes: Readonly<Record<string, string>>,
  ) => Promise<boolean>;
  readonly channelSettingsMatch?: (
    intent: DeploymentIntent,
    template: Json,
    settings: ApprovedChannelSettings,
  ) => Promise<boolean>;
  readonly closeApproval?: (intent: DeploymentIntent, code: import("./closure.js").ClosingCode) => Promise<ApplyResult>;
  readonly bindScope?: (approval: string, decision: DeploymentApproval, intent: DeploymentIntent) => Promise<boolean>;
  readonly pagerRefusal: (intent: DeploymentIntent) => Promise<PagerRefusal | null>;
  /** Claims this intent once, serializes writes to its target, and checks the starting-state digest while held. */
  readonly claim: (
    intent: DeploymentIntent,
    intentSha256: string,
    apply: () => Promise<void>,
  ) => Promise<"applied" | "replay" | "state_changed" | "busy">;
  /** A settled AWS operation can answer a lost acknowledgement without sending the signed intent twice. */
  readonly readSettled?: (
    intent: DeploymentIntent,
    intentSha256: string,
    release: VerifiedRelease,
  ) => Promise<"applied" | "failed" | "unsettled" | null>;
  /** A lost acknowledgement may be reconciled by reading the exact prepared deployment, without a second send. */
  readonly readPrepared?: (intent: DeploymentIntent, approval: DeploymentApproval) => Promise<boolean>;
  /** A prerequisite can still be settling. Leave this intent unclaimed until it is ready. */
  readonly redeliver?: (
    intent: DeploymentIntent,
    approval: string,
    stillApproved: () => Promise<boolean>,
    authorized?: DeploymentApproval,
  ) => Promise<ApplyResult | null>;
  readonly activationReady?: (intent: DeploymentIntent, approval: DeploymentApproval) => Promise<boolean>;
  /** A previously sent activation can be confirmed without sending it again. */
  readonly readActivated?: (intent: DeploymentIntent, approval: DeploymentApproval) => Promise<boolean>;
  readonly apply: (
    intent: DeploymentIntent,
    template: TemplateObject & { readonly file: string; readonly installedEdge?: VerifiedRelease },
    stillApproved: () => Promise<boolean>,
    approval: DeploymentApproval,
  ) => Promise<StackResult>;
}

/** Before replacing the load balancer, keep the installed code, template and every unrelated value.
 * The claim rechecks this same starting-state digest under the writer lock. */
async function edgeSource(ports: ApplierPorts, intent: DeploymentIntent) {
  if (
    intent.target.kind !== "stack" ||
    intent.target.name !== STACK_NAMES.edge ||
    intent.parameters.EdgeDeletionProtection !== "off"
  )
    return null;
  const held = await ports.installedEdge?.(intent);
  if (
    !held ||
    held.live.stack_id === null ||
    startingStateSha256(held.live) !== intent.before_sha256 ||
    held.release.text.release !== held.live.parameters.Release ||
    held.release.text.canon.find((f) => f.name === "wardensec-edge.yaml")?.sha256 !== held.live.template_sha256
  )
    return null;
  const before = held.live.parameters;
  if (before.EdgeTraffic !== "active" || before.InstallId !== intent.install_id) return null;
  const change: Record<string, string> | null =
    before.EdgeDeletionProtection === "on"
      ? { EdgeDeletionProtection: "off" }
      : before.EdgeDeletionProtection === "off"
        ? { EdgeTraffic: "pending" }
        : null;
  return change && canon({ ...before, ...change }) === canon(intent.parameters) ? held.release : null;
}

function refused(code: Refusal): ApplyResult {
  return { ok: false, code };
}

function object(value: Json | undefined): value is { [key: string]: Json } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The signed deployment path. The writer receives only the values whose complete intent passed all checks. */
export async function applySignedDeployment(
  ports: ApplierPorts,
  intentText: string,
  approvalSha256: string,
): Promise<ApplyResult> {
  const intent = readDeploymentIntent(intentText);
  if (intent === null || intent.install_id !== ports.installId || intent.account !== ports.account) {
    return refused("APPLIER_INTENT_INVALID");
  }
  if (!isSha256(approvalSha256)) return refused("APPLIER_APPROVAL_MISSING");
  const checked = await ports.approvedIntents(approvalSha256);
  if (checked === null) return refused("APPLIER_APPROVAL_MISSING");
  const { authorityGeneration, ...approved } = checked;
  const intentSha256 = deploymentIntentSha256(intent);
  if (approved.releaseSha256 !== intent.release_sha256 || !approved.intents.has(intentSha256)) {
    return refused("APPLIER_INTENT_MISMATCH");
  }
  if (ports.bindScope && !(await ports.bindScope(approvalSha256, approved, intent)))
    return refused("APPLIER_APPROVAL_CAPACITY");
  if (approved.defendDeployment !== undefined && !defendStageTarget(intent, approved.defendDeployment))
    return refused("APPLIER_DEFEND_STAGE_INVALID");
  if (intent.target.name === STACK_NAMES.gate && intent.parameters.GateBootstrap === "yes") {
    return refused("APPLIER_BOOTSTRAP_CLOSED");
  }

  const generationMatches = (approvedGeneration: number) => {
    if (
      intent.target.kind !== "stack" ||
      intent.target.name !== STACK_NAMES.hub ||
      !Object.hasOwn(intent.parameters, "AuthorityGeneration")
    )
      return true;
    const generation = intent.parameters.AuthorityGeneration;
    return validAuthorityGeneration(generation) && Number(generation) === approvedGeneration;
  };
  if (!generationMatches(authorityGeneration)) return refused("APPLIER_GENERATION_UNAVAILABLE");

  const use = releaseUse(approved, intent);
  const checkedRelease = await ports.verifiedRelease(intent.release_sha256, use);
  if (checkedRelease !== null && "state" in checkedRelease)
    return {
      ok: false,
      code: "APPLIER_RELEASE_UNVERIFIED",
      detail: "The release's publication record could not be read.",
    };
  if (checkedRelease?.release_sha256 !== intent.release_sha256) return refused("APPLIER_RELEASE_UNVERIFIED");
  const release = checkedRelease;
  const file = deploymentTemplateFile(intent.target, intent.region);
  const active = release.text.files.find((entry) => entry.name === file);
  if (file === null || !active) return refused("APPLIER_TEMPLATE_MISMATCH");
  const source =
    active.sha256 === intent.template_sha256
      ? release
      : approved.releaseDeployment
        ? await edgeSource(ports, intent)
        : null;
  const signed = source?.text.files.find((entry) => entry.name === file);
  if (!source || signed?.sha256 !== intent.template_sha256) return refused("APPLIER_TEMPLATE_MISMATCH");
  const stored = await ports.template(file, signed.sha256);
  if (stored === null || !isPinnedS3Version(stored.version) || !fileMatches(file, stored.bytes, signed)) {
    return refused("APPLIER_TEMPLATE_MISMATCH");
  }
  let template: Json;
  try {
    template = parseTemplateStrict(stored.bytes);
  } catch {
    return refused("APPLIER_TEMPLATE_MISMATCH");
  }
  if (
    !validDeploymentParameters(template, intent.parameters) ||
    (intent.target.name === STACK_NAMES.runtime && !deploymentRulesHold(template, intent.parameters))
  )
    return refused("APPLIER_PARAMETERS_INCOMPLETE");
  const close = (code: ClosingCode) =>
    ports.closeApproval?.(intent, code) ?? Promise.resolve(refused("APPLIER_ATTEMPT_UNSETTLED"));
  if (intent.target.kind === "stack" && approved.defendDeployment === undefined) {
    const known = await ports.readSettled?.(intent, intentSha256, source);
    if (known === "applied") return refused("APPLIER_ALREADY_APPLIED");
    if (known === "failed") return close("APPLIER_CHANGE_SET_FAILED");
    if (known === "unsettled") return refused("APPLIER_ATTEMPT_UNSETTLED");
  }
  const hubTemplate = "wardensec-hub.yaml";
  const role = intentAccountRole(intent);
  if (approved.releaseDeployment && !role) {
    const entry = release.text.files.find((item) => item.name === hubTemplate);
    if (entry) {
      const hub = file === hubTemplate ? stored : await ports.template(hubTemplate, entry.sha256);
      if (!hub || !fileMatches(hubTemplate, hub.bytes, entry)) return refused("APPLIER_TEMPLATE_MISMATCH");
      const definition = parseTemplateStrict(hub.bytes);
      if (
        object(definition) &&
        object(definition.Parameters) &&
        Object.hasOwn(definition.Parameters, "ManagementAccount")
      )
        return close("APPLIER_STATE_CHANGED");
    }
  }
  const checkRole = async () => {
    if (!role && !(intent.target.name === STACK_NAMES.hub && intent.parameters.ManagementAccount !== undefined))
      return null;
    const current = await ports.accountRole?.().catch(() => null);
    if (!current) return "APPLIER_ATTEMPT_UNSETTLED";
    if (role && current !== role) return "APPLIER_STATE_CHANGED";
    if (
      intent.target.name === STACK_NAMES.hub &&
      intent.parameters.ManagementAccount !== undefined &&
      intent.parameters.ManagementAccount !== String(current === "management")
    )
      return "APPLIER_STATE_CHANGED";
    return null;
  };
  const roleRefusal = await checkRole();
  if (roleRefusal) return roleRefusal === "APPLIER_STATE_CHANGED" ? close(roleRefusal) : refused(roleRefusal);
  const settingsMatch = async (decision: DeploymentApproval) =>
    (decision.settings === undefined || (await ports.settingsMatch?.(intent, template, decision.settings)) === true) &&
    (decision.policySettings === undefined ||
      (await ports.policySettingsMatch?.(intent, template, decision.policySettings)) === true) &&
    (decision.channelSettings === undefined ||
      (await ports.channelSettingsMatch?.(intent, template, decision.channelSettings)) === true);
  if (!(await settingsMatch(approved))) {
    return close("APPLIER_SETTING_SCOPE_MISMATCH");
  }
  const code = await ports.verifiedCode(intent, template, source);
  if (code === null || canon(code) !== canon(intent.code)) return refused("APPLIER_CODE_MISMATCH");

  const activation = approved.defendDeployment?.stage === "activate";
  if (activation && !(await ports.activationReady?.(intent, approved))) return refused("APPLIER_DEFEND_STAGE_INVALID");

  const checkPager = () =>
    intent.target.kind === "stack" &&
    (intent.target.name === STACK_NAMES.hub ||
      (intent.target.name === STACK_NAMES.gate && Object.hasOwn(intent.parameters, "PagerEmail")))
      ? ports.pagerRefusal(intent)
      : Promise.resolve(null);
  const initialPagerRefusal = await checkPager();
  if (initialPagerRefusal !== null) {
    if (initialPagerRefusal === "APPLIER_PAGER_ROUTE_REQUIRED") {
      // A completed read that finds the last route consumes this exact approval. A new review can name the change
      // once another recipient confirms. An unread page is still eligible for a fresh read of the same approval.
      return close(initialPagerRefusal);
    }
    return refused(initialPagerRefusal);
  }
  let latePagerRefusal: PagerRefusal | null = null;
  let changedSettings = false;
  let wrote = false;
  const stillApproved = async () => {
    const role = await checkRole();
    if (role) {
      if (role === "APPLIER_STATE_CHANGED") await close(role);
      return false;
    }
    latePagerRefusal = await checkPager();
    if (latePagerRefusal !== null) {
      if (latePagerRefusal === "APPLIER_PAGER_ROUTE_REQUIRED" && ports.closeApproval)
        await ports.closeApproval(intent, latePagerRefusal);
      return false;
    }
    const eligible = await ports.verifiedRelease(intent.release_sha256, use);
    if (eligible === null || "state" in eligible || eligible.release_sha256 !== intent.release_sha256) return false;
    const current = await ports.approvedIntents(approvalSha256);
    if (
      current?.releaseSha256 !== intent.release_sha256 ||
      !current.intents.has(intentSha256) ||
      !generationMatches(current.authorityGeneration)
    )
      return false;
    changedSettings = !(await settingsMatch(current));
    if (changedSettings && ports.closeApproval) await ports.closeApproval(intent, "APPLIER_SETTING_SCOPE_MISMATCH");
    return !changedSettings;
  };
  const recovered = await ports.redeliver?.(intent, approvalSha256, stillApproved, approved);
  if (recovered)
    return !recovered.ok && recovered.code === "APPLIER_CHANGE_SET_FAILED" ? close(recovered.code) : recovered;
  const claimed = await ports.claim(intent, intentSha256, async () => {
    const outcome = await ports.apply(
      intent,
      { file, ...stored, ...(source === release ? {} : { installedEdge: source }) },
      stillApproved,
      approved,
    );
    wrote = outcome === "applied" || outcome === "unchanged";
  });
  if (claimed === "replay") {
    if (approved.defendDeployment?.stage === "prepare" && (await ports.readPrepared?.(intent, approved)))
      return { ok: true };
    if (activation && (await ports.readActivated?.(intent, approved))) return refused("APPLIER_ALREADY_APPLIED");
    return refused("APPLIER_REPLAY");
  }
  if (claimed === "state_changed") return close("APPLIER_STATE_CHANGED");
  if (claimed === "busy") return refused("APPLIER_BUSY");
  if (!wrote && (changedSettings || latePagerRefusal === "APPLIER_PAGER_ROUTE_REQUIRED")) {
    return close(changedSettings ? "APPLIER_SETTING_SCOPE_MISMATCH" : "APPLIER_PAGER_ROUTE_REQUIRED");
  }
  if (!wrote) return refused(latePagerRefusal ?? "APPLIER_ATTEMPT_UNSETTLED");
  if (activation && !(await ports.readActivated?.(intent, approved))) return refused("APPLIER_BUSY");
  return { ok: true };
}
