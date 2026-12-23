import { randomBytes } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { fromLastModified, parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { readDefendChoice } from "../../authority/kernel/genesiscarry.js";
import type { MemberDeploymentRef } from "../../authority/kernel/kinds/member-deployment.js";
import type { JsonObject } from "../../authority/kernel/kinds/read.js";
import { POLICY_DEFAULTS, replayKey } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError } from "../../awslite/http.js";
import { collectPages } from "../../awslite/protocol.js";
import type { CloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { isPinnedS3Version, STACK_NAMES } from "../../install/contract.js";
import { type DeploymentIntent, readDeploymentIntent } from "../../install/deployment-intent.js";
import { buildDeploymentReview, type DeploymentReview, MEMBER_REVIEW_BYTES } from "../../install/deployment-review.js";
import { memberRegionRank, memberScope } from "../../install/member-deployment-scope.js";
import { memberStartingState, readMemberState } from "../../install/member-deployment-state.js";
import type { VerifiedRelease } from "../../release/verify.js";

const NAME = STACK_NAMES.memberDefend;
const FILE = "wardensec-member-defend.yaml";
const WATCH = "scope.accounts";

export interface MemberScopeChange {
  readonly kind: "defend.enable" | "defend.disable" | "policy.change";
  readonly fields: JsonObject;
  /** The policy classifier's projected value, when the record changes Watch scope. */
  readonly afterWatch?: Json;
}

type MemberReads = Pick<CloudFormationClient, "describeStackSet" | "listStackInstances" | "describeStackInstance">;

type MemberScopeState = Pick<FoldState, "policy" | "policy_changes"> & {
  readonly defend: { readonly on: { readonly signed_scope: { readonly accounts: readonly string[] } } | null };
};

function desiredScopes(state: MemberScopeState, change: MemberScopeChange) {
  const watch = state.policy[WATCH] ?? POLICY_DEFAULTS[WATCH];
  const signed = state.defend.on?.signed_scope.accounts ?? [];
  if (change.kind === "defend.enable") {
    const choice = readDefendChoice(change.fields);
    if (choice === null) throw new Error("The submitted fields do not define a valid Defend scope.");
    return { apply: memberScope(choice.scope.accounts, watch), expiry: null };
  }
  if (change.kind === "defend.disable") return { apply: new Set<string>(), expiry: null };
  const expiry = typeof change.fields.expires === "string" ? parseUtcSeconds(change.fields.expires) : null;
  return {
    apply: memberScope(signed, change.afterWatch),
    expiry:
      expiry === null
        ? null
        : memberScope(signed, replayKey(WATCH, state.policy_changes[WATCH] ?? [], fromLastModified(expiry)).value),
  };
}

/** Review only a DefendEnabled change. All other values, including code pins and member execution identity, are held. */
export async function prepareMemberScopeReview(
  cfn: MemberReads,
  estate: { account: string; region: string; installId: string },
  release: VerifiedRelease,
  state: MemberScopeState,
  change: MemberScopeChange,
  stage: (review: DeploymentReview) => Promise<void>,
): Promise<MemberDeploymentRef | null> {
  const held = await cfn.describeStackSet(NAME).catch((error: unknown) => {
    if (error instanceof AwsError && error.code === "StackSetNotFoundException") return null;
    throw error;
  });
  if (held === null) return null;
  const scopes = desiredScopes(state, change);
  const { account, region, installId } = estate;
  const all = await collectPages((token) => cfn.listStackInstances(held.id, token), { maxPages: 10, maxItems: 256 });
  const file = release.text.files.find(({ name }) => name === FILE);
  const template = release.text.canon.find(({ name }) => name === FILE);
  const archive = release.text.files.find(({ name }) => name === "wardensec-fence-writer.zip");
  if (!file || !template || !archive) throw new Error("The adopted release does not carry member Defend");
  const parameters = Object.fromEntries(held.parameters.map(({ key, value }) => [key, value]));
  if (Object.keys(parameters).length !== held.parameters.length || Object.values(parameters).some((v) => v === null))
    throw new Error("Member defaults are incomplete");
  const read = {
    describeStackSet: () => Promise.resolve(held),
    describeStackInstance: cfn.describeStackInstance.bind(cfn),
  };
  const apply: DeploymentIntent[] = [];
  const expiry: DeploymentIntent[] = [];
  const rank = (member: (typeof all)[number]) => memberRegionRank(member.region, scopes.apply.has(member.account));
  for (const member of [...all].sort(
    (a, b) => a.account.localeCompare(b.account) || rank(a) - rank(b) || a.region.localeCompare(b.region),
  )) {
    if (member.account === account || ![region, "us-east-1"].includes(member.region))
      throw new Error("Member instance is outside this install");
    const after = scopes.apply.has(member.account) ? "yes" : "no";
    const reverting = scopes.expiry === null ? after : scopes.expiry.has(member.account) ? "yes" : "no";
    const instance = await read.describeStackInstance(held.id, member.account, member.region);
    const current = { ...parameters, ...instance.overrides };
    if (
      instance.status !== "CURRENT" ||
      !["yes", "no"].includes(String(current.DefendEnabled)) ||
      current.MemberExecutionRoleName !== "Wardensec-MemberExec" ||
      current.FencePolicyArn !==
        `arn:aws:iam::${member.account}:policy/wardensec/Wardensec-Defend-Fence-${installId}` ||
      current.InstallId !== installId ||
      current.HubAccountId !== account ||
      current.HubRegion !== region ||
      !/^member-code\/[0-9a-f]{64}$/.test(String(current.FenceWriterSignedKey)) ||
      !isPinnedS3Version(current.FenceWriterSignedVersion)
    )
      throw new Error("Member instance is unsettled or lacks its approved archive and deployment role");
    const intent = (to: "yes" | "no", before_sha256: string): DeploymentIntent => {
      const value = readDeploymentIntent(
        canon({
          v: 2,
          account,
          region,
          install_id: installId,
          target: {
            kind: "member-instances",
            name: NAME,
            stackset_id: held.id,
            accounts: [member.account],
            instance_region: member.region,
          },
          release_sha256: release.release_sha256,
          template_sha256: file.sha256,
          before_sha256,
          parameters: { ...current, DefendEnabled: to },
          code: { FenceWriterFunction: archive.sha256 },
          nonce: randomBytes(32).toString("hex"),
        }),
      );
      if (!value) throw new Error("Member deployment intent is incomplete");
      return value;
    };
    const heldIntent = intent(after, "0".repeat(64));
    const before = await readMemberState(
      {
        ...read,
        describeStackInstance: () => Promise.resolve(instance),
      },
      heldIntent,
      template.sha256,
      true,
    );
    if (!before) throw new Error("Member instance starting state could not be verified");
    const changes = current.DefendEnabled !== after;
    apply.push({ ...heldIntent, before_sha256: before.before });
    if (scopes.expiry !== null) {
      const afterParameters = heldIntent.parameters;
      expiry.push(
        intent(
          reverting,
          changes
            ? memberStartingState(held.id, member.region, template.sha256, parameters as Record<string, string>, [
                {
                  account: member.account,
                  status: "CURRENT",
                  overrides: afterParameters,
                  parameters: afterParameters,
                },
              ])
            : before.before,
        ),
      );
    }
  }
  async function store(intents: DeploymentIntent[]): Promise<string | null> {
    if (intents.length === 0) return null;
    const review = buildDeploymentReview(intents);
    if (!review || Buffer.byteLength(canon(review.intents)) > MEMBER_REVIEW_BYTES)
      throw new Error("The reviewed member deployment is too large");
    await stage(review);
    return review.commitment;
  }
  const applyCommitment = await store(apply);
  const expiryCommitment = await store(expiry);
  return applyCommitment === null && expiryCommitment === null
    ? null
    : {
        release_sha256: release.release_sha256,
        apply: applyCommitment,
        expiry: expiryCommitment,
      };
}
