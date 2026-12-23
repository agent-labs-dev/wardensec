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

export function signedPolicies(
  config: Pick<LoadedConfig, "config" | "installedScanner" | "hosting">,
  authority: Pick<AuthorityRun, "state" | "input" | "watch"> | null,
  hub: string,
  region: string,
  keyed: KeyedHasher,
  trailGroups: readonly string[],
): Record<KeyedHash, KeyedHash> {
  const state = authority?.state;
  const install = state?.install;
  const hosting = installHostingOf(config);
  const release = authority?.input?.trust.release?.release_sha256;
  if (
    !install ||
    !hosting ||
    !config.installedScanner ||
    !release ||
    authority?.watch ||
    state?.status !== "folded" ||
    state.degraded !== null ||
    !state.trust.current ||
    state.trust.adopted?.release_sha256 !== release ||
    install.hub_account_id !== hub ||
    install.instance_id !== config.config.instance_id ||
    !/^[a-z2-7]{8}$/.test(install.instance_id) ||
    (state.license.state !== "valid" && state.license.state !== "expiring")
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
    IncludesDefend: entitlementsOf(state.license).defend,
  };
  const getAtts: Record<string, string> = {};
  // The raw confirmation key and the deployment inputs must be committed by the
  // installation. Stack parameters, aliases and live outputs have no authority here.
  const confirm = signed("defend", "ConfirmKeyArn");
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
  const map = {
    refs,
    getAtts,
    conditions,
    pseudo: { "AWS::Partition": "aws", "AWS::Region": region, "AWS::AccountId": hub },
  };
  const out: Record<KeyedHash, KeyedHash> = {};
  for (const name of Object.keys(policies)) {
    const doc = renderPolicy(name, hosting, map);
    const hash = doc === undefined ? undefined : policyDocumentKey(doc, keyed);
    if (hash) out[keyed(`arn:aws:iam::${hub}:policy/${name}`)] = hash;
  }
  return out;
}
