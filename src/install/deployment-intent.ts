import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { sha256, utf8 } from "../authority/kernel/intrinsics.js";
import { ACCOUNT, exactly, isObject, isSha256, REGION } from "../authority/kernel/kinds/read.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { STACK_NAMES } from "./contract.js";
import { memberAuditName, memberAuditRegion, REGIONAL_AUDIT_TEMPLATE } from "./regional-audit.js";

type DeploymentTarget =
  | { readonly kind: "stack"; readonly name: string }
  | {
      readonly kind: "member-instances";
      readonly name: typeof STACK_NAMES.memberDefend;
      readonly stackset_id: string;
      readonly accounts: readonly string[];
      readonly instance_region?: string;
    };

export type AccountRole = "management" | "member" | "standalone";

export interface DeploymentIntent {
  readonly account_role?: AccountRole;
  readonly v: 2;
  readonly install_id: string;
  readonly account: string;
  readonly region: string;
  readonly target: DeploymentTarget;
  readonly release_sha256: string;
  readonly template_sha256: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly code: Readonly<Record<string, string>>;
  readonly before_sha256: string;
  readonly nonce: string;
}

// Keep the historical 32-byte nonce wire format. Half is random, half commits to
// its domain and role. A historical random nonce has no recorded role.
function roleNonce(nonce: string, role: AccountRole): string {
  const salt = nonce.slice(0, 32);
  const tag = sha256(utf8(`wardensec.deployment.role.v1/${role}/${salt}`));
  return salt + Buffer.from(tag.subarray(0, 16)).toString("hex");
}

export function bindAccountRole(intent: DeploymentIntent, role: AccountRole): DeploymentIntent {
  return { ...intent, nonce: roleNonce(intent.nonce, role) };
}

export function intentAccountRole(intent: DeploymentIntent | undefined): AccountRole | undefined {
  if (!intent || intent.account_role) return intent?.account_role;
  return (["management", "member", "standalone"] as const).find(
    (role) => roleNonce(intent.nonce, role) === intent.nonce,
  );
}

const INTENT_FIELDS = [
  "v",
  "install_id",
  "account",
  "region",
  "target",
  "release_sha256",
  "template_sha256",
  "parameters",
  "code",
  "before_sha256",
  "nonce",
] as const;

const MUTABLE_STACKS: ReadonlySet<string> = new Set(
  Object.entries(STACK_NAMES)
    .filter(([key]) => key !== "base")
    .map(([, name]) => name),
);

export const DEPLOYMENT_TEMPLATE_FILES = Object.freeze([
  ...Array.from(MUTABLE_STACKS, (name) => `${name}.yaml`),
  REGIONAL_AUDIT_TEMPLATE,
  "wardensec-defend-cluster.yaml",
]);

export const HUB_DEPLOYMENT_ARCHIVES = Object.freeze({
  NotaryFunction: "wardensec-notary.zip",
  ChecksFunction: "wardensec-checks.zip",
  AdvisoriesFunction: "wardensec-advisories.zip",
  SbomFunction: "wardensec-advisories.zip",
});

export const APPLIER_MANAGED_STACKS: ReadonlySet<string> = new Set([
  STACK_NAMES.gate,
  STACK_NAMES.hub,
  STACK_NAMES.cluster,
  STACK_NAMES.runtime,
  STACK_NAMES.edge,
  STACK_NAMES.defend,
  STACK_NAMES.memberDefend,
  STACK_NAMES.address,
  STACK_NAMES.hubGlobal,
  STACK_NAMES.org,
]);

export const APPLIER_STACK_TEMPLATES = new Set([
  ...Array.from(APPLIER_MANAGED_STACKS, (name) => `${name}.yaml`),
  REGIONAL_AUDIT_TEMPLATE,
  "wardensec-defend-cluster.yaml",
  "wardensec-member-defend.yaml",
]);

export function applierStackScope(target: DeploymentTarget, region: string, homeRegion: string): boolean {
  if (target.kind !== "stack") return false;
  if (target.name === STACK_NAMES.hubGlobal) return region === "us-east-1";
  if (APPLIER_MANAGED_STACKS.has(target.name)) return region === homeRegion;
  return (
    target.name === memberAuditName(region) ||
    /^wardensec-defend-cluster-[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(target.name)
  );
}

export function deploymentTemplateFile(target: DeploymentTarget, region: string): string | null {
  if (target.kind === "member-instances") return "wardensec-member-defend.yaml";
  if (MUTABLE_STACKS.has(target.name)) return `${target.name}.yaml`;
  if (target.name === memberAuditName(region)) return REGIONAL_AUDIT_TEMPLATE;
  if (/^wardensec-defend-cluster-[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(target.name)) {
    return "wardensec-defend-cluster.yaml";
  }
  return null;
}

export function deploymentTemplateLocation(scope: {
  readonly account: string;
  readonly installId: string;
  readonly storeRegion: string;
  readonly stack: string;
  readonly sha256: string;
  readonly version: string;
}): { readonly bucket: string; readonly key: string; readonly url: string } {
  const { bucket } = deploymentCodeLocation(scope);
  const template = deploymentTemplateFile(
    { kind: "stack", name: scope.stack },
    memberAuditRegion(scope.stack) ?? scope.storeRegion,
  );
  const key = `templates/${template?.slice(0, -5) ?? scope.stack}/${scope.sha256}.yaml`;
  const url = `https://${bucket}.s3.${scope.storeRegion}.amazonaws.com/${key}?versionId=${encodeURIComponent(scope.version)}`;
  return { bucket, key, url };
}

export function deploymentCodeLocation(scope: {
  readonly account: string;
  readonly storeRegion: string;
  readonly installId: string;
  readonly sha256: string;
}): { readonly bucket: string; readonly key: string } {
  return {
    bucket: `wardensec-templates-${scope.account}-${scope.storeRegion}-${scope.installId}`,
    key: `code/${scope.sha256}`,
  };
}

function readTarget(value: Json | undefined): DeploymentTarget | null {
  if (!isObject(value) || typeof value.name !== "string") return null;
  if (value.kind === "stack" && exactly(value, ["kind", "name"])) return { kind: value.kind, name: value.name };
  if (
    value.kind !== "member-instances" ||
    value.name !== STACK_NAMES.memberDefend ||
    !exactly(value, [
      "kind",
      "name",
      "stackset_id",
      "accounts",
      ...(value.instance_region === undefined ? [] : ["instance_region"]),
    ]) ||
    (value.instance_region !== undefined &&
      (typeof value.instance_region !== "string" || !REGION.test(value.instance_region))) ||
    typeof value.stackset_id !== "string" ||
    !/^wardensec-member-defend:[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$/.test(value.stackset_id) ||
    !Array.isArray(value.accounts) ||
    value.accounts.length === 0
  ) {
    return null;
  }
  const accounts: string[] = [];
  for (const account of value.accounts) {
    if (typeof account !== "string" || !ACCOUNT.test(account) || (accounts.at(-1) ?? "") >= account) return null;
    accounts.push(account);
  }
  return {
    kind: value.kind,
    name: value.name,
    stackset_id: value.stackset_id,
    accounts,
    ...(typeof value.instance_region === "string" ? { instance_region: value.instance_region } : {}),
  };
}

function readValues(value: Json | undefined, key: RegExp, validate: (text: string) => boolean) {
  if (!isObject(value)) return null;
  const entries: [string, string][] = [];
  for (const [name, text] of Object.entries(value)) {
    if (!key.test(name) || typeof text !== "string" || !validate(text)) return null;
    entries.push([name, text]);
  }
  return Object.fromEntries(entries);
}

/** Canonical input is required before committing to its bytes. */
export function readDeploymentIntent(text: string): DeploymentIntent | null {
  const parsed = parseCanonical(text);
  if (!parsed.ok || !isObject(parsed.value) || !exactly(parsed.value, INTENT_FIELDS, ["account_role"])) return null;
  const value = parsed.value;
  if (
    (value.account_role !== undefined &&
      value.account_role !== "member" &&
      value.account_role !== "standalone" &&
      value.account_role !== "management") ||
    value.v !== 2 ||
    typeof value.install_id !== "string" ||
    !/^[a-z2-7]{8}$/.test(value.install_id) ||
    typeof value.account !== "string" ||
    !ACCOUNT.test(value.account) ||
    typeof value.region !== "string" ||
    !REGION.test(value.region) ||
    !isSha256(value.release_sha256) ||
    !isSha256(value.template_sha256) ||
    !isSha256(value.before_sha256) ||
    !isSha256(value.nonce)
  ) {
    return null;
  }
  const target = readTarget(value.target);
  const parameters = readValues(value.parameters, /^[A-Za-z][A-Za-z0-9]*$/, () => true);
  const code = readValues(value.code, /^[A-Za-z][A-Za-z0-9]*$/, isSha256);
  if (
    target === null ||
    deploymentTemplateFile(target, value.region) === null ||
    parameters === null ||
    code === null
  ) {
    return null;
  }
  return {
    v: value.v,
    ...(value.account_role === undefined ? {} : { account_role: value.account_role }),
    install_id: value.install_id,
    account: value.account,
    region: value.region,
    target,
    release_sha256: value.release_sha256,
    template_sha256: value.template_sha256,
    parameters,
    code,
    before_sha256: value.before_sha256,
    nonce: value.nonce,
  };
}

/** The commitment the keeper signs. Parameter and code maps use canonical key order. */
export function deploymentIntentSha256(intent: DeploymentIntent): string {
  return Buffer.from(sha256(utf8(canon(intent)))).toString("hex");
}

/** A keeper decision can approve more than one exact deployment without signing each stack independently. */
export function deploymentIntentSetSha256(intents: readonly string[]): string | null {
  const distinct = new Set(intents);
  if (distinct.size === 0 || distinct.size !== intents.length || !intents.every(isSha256)) return null;
  return Buffer.from(sha256(utf8(canon([...distinct].sort())))).toString("hex");
}
