import { createHash, randomBytes } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import type { InstallParams } from "../../authority/kernel/kinds/install-params.js";
import type { Json as KernelJson } from "../../authority/kernel/strictjson.js";
import { StackDoesNotExist } from "../../awslite/query.js";
import { isPinnedS3Version, STACK_NAMES } from "../../install/contract.js";
import {
  type DeploymentIntent,
  HUB_DEPLOYMENT_ARCHIVES,
  readDeploymentIntent,
} from "../../install/deployment-intent.js";
import { type GlobalStackObservation, startingStateSha256 } from "../../install/deployment-state.js";
import { validTrailChange } from "../../install/parameter-changes.js";
import {
  flowLogSensor,
  globalReconTarget,
  proxyRegions,
  WATCH_GLOBAL_REGION,
} from "../../install/stack-policy-deployment.js";
import { upgradedParameters } from "../../install/upgraded-stack.js";
import { type Json, parseTemplateStrict } from "../../release/canon.js";
import { type CfnObject, evaluateConditions } from "../../release/cfn-values.js";
import { fileMatches } from "../../release/files.js";
import type { VerifiedRelease } from "../../release/verify.js";

function object(raw: Json | undefined): CfnObject {
  return raw !== null && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
}

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
type SettingScope = {
  readonly account: string;
  readonly region: string;
  readonly installId: string;
  /**
   * The console runs the adopted release. It is in the last stack of an upgrade, so the upgrade has finished every other
   * stack, also one that CloudFormation left on its earlier template because nothing in it changed.
   */
  readonly upgraded?: boolean;
};

function isDeployServiceRole(account: string, arn: string | null | undefined): boolean {
  const legacy = `arn:aws:iam::${account}:role/Wardensec-Deploy`;
  return arn === legacy || arn === `${legacy}V2`;
}
interface SettingStack {
  readonly stackId: string;
  readonly stackStatus: string;
  readonly roleArn?: string | null;
  readonly tags?: readonly { readonly key: string; readonly value: string }[];
  readonly parameters: readonly { readonly key: string; readonly value: string | null }[];
}

/** A settings warrant can be prepared from reads of the deployed release and stack. No change set exists yet. */
interface SettingRead {
  describeStacks(
    name: string,
    token: null,
  ): Promise<{ readonly items: readonly SettingStack[]; readonly next: string | null }>;
}

export async function reviewStackSetting(
  cfn: SettingRead,
  scope: SettingScope,
  release: VerifiedRelease,
  setting: InstallParams,
  templateBytes: Uint8Array,
): Promise<DeploymentIntent | null> {
  const stackKey = setting.changes[0]?.stack;
  if (stackKey !== "hub" && stackKey !== "edge" && stackKey !== "gate") return null;
  const held = await cfn.describeStacks(STACK_NAMES[stackKey], null);
  if (held.next !== null || held.items.length !== 1 || !held.items[0]) return null;
  return planStackSetting(held.items[0], scope, release, setting, templateBytes);
}

export function planStackSetting(
  stack: SettingStack,
  scope: SettingScope,
  release: VerifiedRelease,
  setting: InstallParams,
  templateBytes: Uint8Array,
): DeploymentIntent | null {
  const stackKey = setting.changes[0]?.stack;
  if (
    (stackKey !== "hub" && stackKey !== "edge" && stackKey !== "gate") ||
    setting.release_sha256 !== release.release_sha256 ||
    setting.changes.some((change) => change.stack !== stackKey)
  )
    return null;
  return planLiveDeployment(stack, scope, release, stackKey, templateBytes, (parameters) => {
    if (!validTrailChange(setting.changes, parameters.TrailLogGroupInAccount)) return false;
    for (const { name: key, before_sha256, after_sha256, shown } of setting.changes) {
      const current = parameters[key];
      const value = shown ?? "";
      if (current === undefined || sha256(current) !== before_sha256 || sha256(value) !== after_sha256) return false;
      parameters[key] = value;
    }
    return true;
  });
}

/** Project a change on a complete, live parameter set under its existing release. */
export function planLiveDeployment(
  stack: SettingStack,
  scope: SettingScope,
  release: VerifiedRelease,
  stackKey: "hub" | "edge" | "gate" | "hubGlobal" | "cluster" | "memberDefend",
  templateBytes: Uint8Array,
  edit: (parameters: Record<string, string>) => boolean,
  nonce = randomBytes(32).toString("hex"),
): DeploymentIntent | null {
  const target = { kind: "stack", name: STACK_NAMES[stackKey] } as const;
  const name = `${target.name}.yaml`;
  const file = release.text.files.find((row) => row.name === name);
  const expected = release.text.canon.find((row) => row.name === name);
  if (!file || !expected || !fileMatches(name, templateBytes, file)) return null;
  const template = object(parseTemplateStrict(templateBytes));
  if (
    !stack.stackId.startsWith(`arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${target.name}/`) ||
    !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(stack.stackStatus)
  )
    return null;
  const live = new Map<string, string>();
  for (const { key, value } of stack.parameters) {
    if (value === null || value === "****" || live.has(key)) return null;
    live.set(key, value);
  }
  if (stackKey === "hubGlobal") {
    if (
      scope.region !== WATCH_GLOBAL_REGION ||
      live.get("GlobalRegion") !== WATCH_GLOBAL_REGION ||
      !isDeployServiceRole(scope.account, stack.roleArn) ||
      stack.tags?.filter(({ key }) => key === "wardensec:install").length !== 1 ||
      !stack.tags.some(({ key, value }) => key === "wardensec:install" && value === scope.installId)
    )
      return null;
  } else if (live.get("InstallId") !== scope.installId) return null;
  if (stackKey === "gate") {
    const zip = release.text.files.find(({ name }) => name === "wardensec-gate.zip");
    if (
      !zip ||
      live.get("GateBootstrap") !== "no" ||
      live.get("GateZipSha256") !== zip.sha256 ||
      live.get("GateZipKey") !== "stock" ||
      !isPinnedS3Version(live.get("GateZipVersion"))
    )
      return null;
  } else if (
    (stackKey === "hub" || (stackKey === "edge" && scope.upgraded !== true)) &&
    live.get("Release") !== release.text.release
  )
    return null;
  // The applier independently verifies that the stack holds this exact release template, or that its own upgrade found
  // no difference between this state and the earlier template that the stack kept.
  const held = Object.fromEntries(live);
  const signed = scope.upgraded === true ? upgradedParameters(template, held, release.text.release) : held;
  if (signed === null) return null;
  const before = { stack_id: stack.stackId, template_sha256: expected.sha256, parameters: signed };
  const parameters = { ...before.parameters };
  if (!edit(parameters)) return null;
  const code: Record<string, string> = {};
  if (
    stackKey === "edge" &&
    (!/^code\/[0-9a-f]{64}$/.test(live.get("SignerSignedKey") ?? "") ||
      !isPinnedS3Version(live.get("SignerCodeVersion")))
  )
    return null;
  const archives: Readonly<Record<string, string>> =
    stackKey === "edge" ? { SignerFunction: "wardensec-signer.zip" } : HUB_DEPLOYMENT_ARCHIVES;
  const specs = object(template.Parameters);
  const keys = Object.keys(specs);
  if (keys.length !== Object.keys(parameters).length || keys.some((key) => !Object.hasOwn(parameters, key)))
    return null;
  const refs = Object.fromEntries(
    Object.entries(parameters).map(([key, value]) => [
      key,
      object(specs[key]).Type === "CommaDelimitedList" ? value.split(",") : value,
    ]),
  );
  const conditions = evaluateConditions(template, {
    refs,
    getAtts: {},
    pseudo: {
      "AWS::AccountId": scope.account,
      "AWS::Region": scope.region,
      "AWS::Partition": "aws",
      "AWS::URLSuffix": "amazonaws.com",
    },
  });
  for (const [id, raw] of Object.entries(object(template.Resources))) {
    const resource = object(raw);
    if (
      resource.Type !== "AWS::Lambda::Function" ||
      (typeof resource.Condition === "string" && conditions[resource.Condition] === false)
    )
      continue;
    const entry = release.text.files.find(
      (row) => row.name === (stackKey === "gate" ? "wardensec-gate.zip" : archives[id]),
    );
    if (!entry) return null;
    code[id] = entry.sha256;
  }
  if (stackKey === "memberDefend") {
    const fence = release.text.files.find(({ name }) => name === "wardensec-fence-writer.zip");
    if (fence === undefined) return null;
    code.FenceWriterFunction = fence.sha256;
  }
  return readDeploymentIntent(
    canon({
      v: 2,
      install_id: scope.installId,
      account: scope.account,
      region: scope.region,
      target,
      release_sha256: release.release_sha256,
      template_sha256: file.sha256,
      before_sha256: startingStateSha256(before),
      parameters,
      code,
      nonce,
    }),
  );
}

type PolicyReview = { readonly before: KernelJson; readonly after: KernelJson; readonly expires: string | null };

/** The signing page can review both the network sensor change and its exact scheduled return. */
export function reviewFlowLogPolicy(
  cfn: SettingRead,
  scope: SettingScope,
  release: VerifiedRelease,
  templateBytes: Uint8Array,
  effect: PolicyReview,
): Promise<KernelJson | null> {
  return reviewPolicyParameter(cfn, scope, release, templateBytes, "FlowLogsSensor", {
    before: flowLogSensor(effect.before),
    after: flowLogSensor(effect.after),
    expires: effect.expires,
  }).then(encodePolicyReview);
}

export async function reviewRegionPolicy(
  cfn: SettingRead,
  scope: SettingScope,
  release: VerifiedRelease,
  templateBytes: Uint8Array,
  effect: PolicyReview,
  observed: readonly string[],
  global?: { readonly stack: GlobalStackObservation; readonly template: Uint8Array },
): Promise<KernelJson | null> {
  const local = await reviewPolicyParameter(cfn, scope, release, templateBytes, "ProxiedRegions", {
    before: proxyRegions(effect.before, observed, scope.region),
    after: proxyRegions(effect.after, observed, scope.region),
    expires: effect.expires,
  });
  if (local === null) return null;
  const recon = local.apply[0]?.parameters.ReconEnabled === "yes";
  const start = globalReconTarget(effect.before, scope.region, recon);
  const end = globalReconTarget(effect.after, scope.region, recon);
  if (start === end) return encodePolicyReview(local);
  if (!global) return null;
  const apply = planGlobalRecon(scope, release, global.template, global.stack, end);
  if (apply === null) return null;
  local.apply.push(apply);
  if (local.expiry !== null) {
    const expiry = planGlobalRecon(
      scope,
      release,
      global.template,
      { ...global.stack, params: apply.parameters },
      start,
    );
    if (expiry === null) return null;
    local.expiry.push(expiry);
  }
  return encodePolicyReview(local);
}

export function planGlobalRecon(
  home: SettingScope,
  release: VerifiedRelease,
  template: Uint8Array,
  global: GlobalStackObservation,
  target: string,
): DeploymentIntent | null {
  if (global.params.HubRegion !== home.region || (target !== "" && target !== home.region)) return null;
  return planLiveDeployment(
    {
      stackId: global.id,
      stackStatus: global.status,
      parameters: Object.entries(global.params).map(([key, value]) => ({ key, value })),
      roleArn: global.role,
      tags: [{ key: "wardensec:install", value: global.install }],
    },
    { ...home, region: WATCH_GLOBAL_REGION },
    release,
    "hubGlobal",
    template,
    (parameters) => {
      if (parameters.ReconHubRegion !== "" && parameters.ReconHubRegion !== home.region) return false;
      parameters.ReconHubRegion = target;
      return true;
    },
  );
}

interface PolicyIntents {
  readonly apply: DeploymentIntent[];
  readonly expiry: DeploymentIntent[] | null;
}

const encodePolicyReview = (intents: PolicyIntents | null): KernelJson | null =>
  intents === null ? null : (JSON.parse(canon({ v: 1, ...intents })) as KernelJson);

async function reviewPolicyParameter(
  cfn: SettingRead,
  scope: SettingScope,
  release: VerifiedRelease,
  templateBytes: Uint8Array,
  name: "FlowLogsSensor" | "ProxiedRegions",
  effect: { readonly before: string | null; readonly after: string | null; readonly expires: string | null },
): Promise<PolicyIntents | null> {
  const { before, after } = effect;
  if (before === null || after === null) return null;
  const held = await cfn.describeStacks(STACK_NAMES.hub, null);
  const stack = held.items[0];
  if (held.next !== null || held.items.length !== 1 || !stack) return null;
  const apply = planLiveDeployment(stack, scope, release, "hub", templateBytes, (parameters) => {
    if (!Object.hasOwn(parameters, name)) return false;
    if (name !== "ProxiedRegions" && parameters[name] !== before && parameters[name] !== after) return false;
    parameters[name] = after;
    return true;
  });
  if (apply === null) return null;
  let expiry: DeploymentIntent | null = null;
  if (effect.expires !== null) {
    const applied = { ...stack, parameters: Object.entries(apply.parameters).map(([key, value]) => ({ key, value })) };
    expiry = planLiveDeployment(applied, scope, release, "hub", templateBytes, (parameters) => {
      parameters[name] = before;
      return true;
    });
    if (expiry === null) return null;
  }
  return { apply: [apply], expiry: expiry === null ? null : [expiry] };
}

/** Prepare only the containing role and access-entry reductions. The verifier retains its evidence access. */
export async function reviewDefendStandDown(
  cfn: SettingRead,
  scope: SettingScope,
  release: VerifiedRelease,
  templates: ReadonlyMap<string, Uint8Array>,
): Promise<readonly DeploymentIntent[] | null> {
  const intents: DeploymentIntent[] = [];
  for (const key of ["memberDefend", "cluster"] as const) {
    const name = STACK_NAMES[key];
    const held = await cfn.describeStacks(name, null).catch((error: unknown) => {
      if (error instanceof StackDoesNotExist) return { items: [], next: null };
      throw error;
    });
    if (held.next !== null || held.items.length > 1) return null;
    const stack = held.items[0];
    if (!stack) continue;
    const target = stack.parameters.find(({ key }) => key === "DefendEnabled")?.value;
    if (target === "no") continue;
    const template = templates.get(`${name}.yaml`);
    if (
      target !== "yes" ||
      !template ||
      !isDeployServiceRole(scope.account, stack.roleArn) ||
      stack.tags?.filter(({ key }) => key === "wardensec:install").length !== 1 ||
      !stack.tags.some(({ key, value }) => key === "wardensec:install" && value === scope.installId)
    )
      return null;
    const intent = planLiveDeployment(stack, scope, release, key, template, (parameters) => {
      parameters.DefendEnabled = "no";
      return true;
    });
    if (intent === null) return null;
    intents.push(intent);
  }
  return intents;
}
