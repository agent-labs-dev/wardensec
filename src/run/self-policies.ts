import { entitlementsOf } from "../authority/kernel/licstate.js";
import documents from "../footprint/install-policy-docs.generated.json" with { type: "json" };
import type { LoadedConfig } from "../model/config.js";
import { type KeyedHash, sha256Hex } from "../model/index.js";
import type { KeyedHasher } from "../normalise/handles.js";
import { policyDocumentKey } from "../normalise/policy-json.js";
import { CfnError, type CfnValue, type NormaliseMap, normalise } from "../release/cfn-values.js";
import type { AuthorityRun } from "./authority.js";
import { installHostingOf } from "./self.js";

type TemplatePolicy = { document: CfnValue; condition?: string; hosting?: string };
const policies: Readonly<Record<string, TemplatePolicy>> = documents.policies as unknown as Record<
  string,
  TemplatePolicy
>;

// Ref, GetAtt and If throw for an unresolved input. A missing value never selects a
// default or makes some other install's document acceptable.
export function renderPolicy(name: string, hosting: string, map: NormaliseMap): CfnValue | undefined {
  const p = policies[name];
  if (
    !Object.hasOwn(policies, name) ||
    !p ||
    (p.hosting && p.hosting !== hosting) ||
    (p.condition && map.conditions[p.condition] !== true)
  )
    return undefined;
  try {
    return normalise(p.document, map);
  } catch (err) {
    if (err instanceof CfnError) return undefined;
    throw err;
  }
}

/**
 * The ARN of a Defend confirmation key exactly as the release makes it. No signed record names that key: the
 * administrator's update creates it with the verifier boundary that allows its one use. A key with the released policy
 * can compute a MAC for the verifier role and nobody else, so whoever made it holds nothing by it. Key material from
 * outside KMS, another policy or an ended key is not one.
 */
export function releasedConfirmKey(
  raw: Readonly<Record<string, unknown>>,
  hub: string,
  region: string,
  keyed: KeyedHasher,
): string | undefined {
  const { KeyPolicy, KeySpec, KeyUsage } = documents.confirmKey;
  const arn = raw.Arn;
  if (
    typeof arn !== "string" ||
    !arn.startsWith(`arn:aws:kms:${region}:${hub}:key/`) ||
    !/:key\/[0-9a-f-]{36}$/.test(arn) ||
    raw.KeySpec !== KeySpec ||
    raw.KeyUsage !== KeyUsage ||
    raw.KeyState !== "Enabled" ||
    raw.KeyManager !== "CUSTOMER" ||
    raw.Origin !== "AWS_KMS" ||
    raw.MultiRegion === true
  )
    return undefined;
  const released = normalise(KeyPolicy as unknown as CfnValue, {
    refs: {},
    getAtts: {},
    conditions: {},
    pseudo: { "AWS::Partition": "aws", "AWS::Region": region, "AWS::AccountId": hub },
  });
  const expected = policyDocumentKey(released, keyed);
  return expected !== undefined && policyDocumentKey(raw.Policy, keyed) === expected ? arn : undefined;
}

/** Each install policy's released documents, by keyed ARN: one, or one a product where the product is not known. */
export function signedPolicies(
  config: Pick<LoadedConfig, "config" | "installedScanner" | "hosting">,
  authority: Pick<AuthorityRun, "state" | "input" | "watch"> | null,
  hub: string,
  region: string,
  keyed: KeyedHasher,
  trailGroups: readonly string[],
  // Every key of the hub's home Region that `releasedConfirmKey` accepted.
  confirmKeys: readonly string[] = [],
): Record<KeyedHash, KeyedHash[]> {
  const state = authority?.state;
  const install = state?.install;
  const hosting = installHostingOf(config);
  // An installed scanner is not told its release (only the console's pod is), so the fold cannot call its trust current.
  // Its image is the one the adopted release pins, so its documents are that release's, as the fold takes its guarded
  // code to be. A folder that does know its release must be running the adopted one.
  const running = authority?.input?.trust.release;
  const adopted = state?.trust.adopted;
  if (
    !install ||
    !hosting ||
    !config.installedScanner ||
    !adopted ||
    authority?.watch ||
    state?.status !== "folded" ||
    state.degraded !== null ||
    (running && (!state.trust.current || adopted.release_sha256 !== running.release_sha256)) ||
    install.hub_account_id !== hub ||
    install.instance_id !== config.config.instance_id ||
    !/^[a-z2-7]{8}$/.test(install.instance_id)
  )
    return {};
  const id = install.instance_id;
  const bucket = `wardensec-state-${hub}-${id}`;
  if (bucket !== config.config.state.bucket) return {};
  const signed = (stack: string, name: string, candidates: readonly string[] = []) => {
    const rows = state.install_records.params.filter((p) => p.stack === stack && p.name === name);
    const p = rows[0];
    if (rows.length !== 1 || !p) return undefined;
    return (p.shown === null ? candidates : [p.shown]).find((v) => sha256Hex(v) === p.value_sha256);
  };
  const refs: Record<string, string> = {
    InstallId: id,
    StateBucket: bucket,
    LedgerLogGroup: `/wardensec/ledger/${id}`,
    AuthorityBucket: `wardensec-authority-${hub}-${id}-g${String(install.generation).padStart(2, "0")}`,
    ReleaseBucket: `wardensec-release-${hub}-${id}`,
  };
  const conditions: Record<string, boolean> = {
    IsEks: hosting === "eks",
    IsEcs: hosting === "ecs",
  };
  const getAtts: Record<string, string> = {};
  // The deployment inputs must be committed by the installation, and the confirmation key by it or by its own released
  // policy. Stack parameters, aliases and live outputs have no authority here. Two such keys prove neither.
  const confirm = signed("defend", "ConfirmKeyArn") ?? (confirmKeys.length === 1 ? confirmKeys[0] : undefined);
  if (confirm?.startsWith(`arn:aws:kms:${region}:${hub}:key/`) && /:key\/[0-9a-f-]{36}$/.test(confirm))
    getAtts["ConfirmKey.Arn"] = confirm;
  for (const name of [
    "ApprovedTrailLogGroupArn",
    "EdgeWebAclArn",
    "OwnVpcId",
    "ApprovedEksVpcId",
    "ApprovedEksSecurityGroupId",
    "ApprovedEksAuditLogGroupArn",
    "ApprovedPublicZoneId",
    "EdgeUserPoolArn",
    "InstallerClusterName",
    "NodeRoleArn",
  ]) {
    const value = signed("base", name, [""]);
    if (value !== undefined) refs[name] = value;
  }
  for (const [name, cond] of Object.entries({
    ApprovedTrailLogGroupArn: "HasTrailGroup",
    ApprovedEksAuditLogGroupArn: "HasAuditGroup",
    ApprovedPublicZoneId: "HasPublicZone",
    InstallerClusterName: "InstallerClusterNamed",
    NodeRoleArn: "HasNodeRole",
  }))
    if (refs[name] !== undefined) conditions[cond] = refs[name] !== "";
  const spoke = signed("hub", "SpokeRoleName", [config.config.spoke_role_name]);
  if (spoke === config.config.spoke_role_name) refs.SpokeRoleName = spoke;
  const group = signed("hub", "TrailLogGroupName", ["aws/wardensec-no-trail", ...trailGroups]);
  if (group !== undefined) refs.TrailLogGroupName = group;
  const flow = signed("hub", "FlowLogBucket", ["", ...config.config.flowlogs.buckets]);
  const sensor = signed("hub", "FlowLogsSensor", ["on", "off"]);
  if (flow !== undefined) refs.FlowLogBucket = flow;
  if (flow === "" || sensor === "off") conditions.HasFlowLogBucket = false;
  else if (flow && sensor === "on") conditions.HasFlowLogBucket = true;
  // Watch runs, and is updated, in every license state. A license in force says which product the release installs, and
  // only that product's documents are its own. With none in force, the confirmation key says Defend is installed: the
  // same stack makes it for Defend alone. With neither, the product is not known and both released documents are.
  const license = entitlementsOf(state.license);
  const products = license.policy_writes ? [license.defend] : confirmKeys.length > 0 ? [true] : [false, true];
  const out: Record<KeyedHash, KeyedHash[]> = {};
  for (const name of Object.keys(policies)) {
    const hashes = new Set<KeyedHash>();
    for (const IncludesDefend of products) {
      const doc = renderPolicy(name, hosting, {
        refs,
        getAtts,
        conditions: { ...conditions, IncludesDefend },
        pseudo: { "AWS::Partition": "aws", "AWS::Region": region, "AWS::AccountId": hub },
      });
      const hash = doc === undefined ? undefined : policyDocumentKey(doc, keyed);
      if (hash) hashes.add(hash);
    }
    if (hashes.size > 0) out[keyed(`arn:aws:iam::${hub}:policy/${name}`)] = [...hashes];
  }
  return out;
}
