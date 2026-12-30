import { randomBytes } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { fromLastModified, parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { DEFEND_ENABLE_FIELDS, readDefendChoice } from "../../authority/kernel/genesiscarry.js";
import { initialDefendProtected } from "../../authority/kernel/kinds/defend.js";
import type { MemberDeploymentRef } from "../../authority/kernel/kinds/member-deployment.js";
import type { JsonObject } from "../../authority/kernel/kinds/read.js";
import { POLICY_DEFAULTS, replayKey } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError } from "../../awslite/http.js";
import { collectPages } from "../../awslite/protocol.js";
import type { CloudFormationClient } from "../../awslite/svc/cloudformation.js";
import {
  defendWriterProtection,
  type ProtectionRefusal,
  protectionForReenable,
  type ReenableProtection,
} from "../../gate/derived/defend.js";
import { isPinnedS3Version, STACK_NAMES } from "../../install/contract.js";
import { readRetainedPrincipals } from "../../install/defend-plan-request.js";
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
  /**
   * For a reviewed Turn on over a retained deployment: the draft the install service published, with its own reading of
   * the signed identities. The members then get the protections being signed. Absent, theirs are held as they are.
   */
  readonly retainedDraft?: Readonly<Record<string, Json>> | null;
}

type MemberReads = Pick<CloudFormationClient, "describeStackSet" | "listStackInstances" | "describeStackInstance">;

type MemberScopeState = Pick<FoldState, "policy" | "policy_changes"> & {
  readonly defend: {
    readonly off_by?: string | null;
    readonly on: { readonly signed_scope: { readonly accounts: readonly string[] } } | null;
  };
};

/** A `defend.enable` body's choice, without the deployment metadata beside it. */
const choiceOf = (fields: JsonObject) =>
  readDefendChoice(
    Object.fromEntries(DEFEND_ENABLE_FIELDS.flatMap((k) => (fields[k] === undefined ? [] : [[k, fields[k]]]))) as Json,
  );

function desiredScopes(state: MemberScopeState, change: MemberScopeChange) {
  const watch = state.policy[WATCH] ?? POLICY_DEFAULTS[WATCH];
  const signed = state.defend.on?.signed_scope.accounts ?? [];
  if (change.kind === "defend.enable") {
    const choice = choiceOf(change.fields);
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

/**
 * A reviewed Turn on's protections, derived as the install service derives its own from the reading it published. Only
 * that reading says who the account holds: a signed or typed identity it lacks is not taken at its word.
 */
function reviewedProtection(
  state: Pick<MemberScopeState, "defend">,
  fields: JsonObject,
  draft: Readonly<Record<string, Json>> | null,
  hub: string,
  hasMembers: boolean,
): ReenableProtection | ProtectionRefusal {
  const settings = choiceOf(fields)?.settings;
  if (settings === undefined) throw new Error("The submitted fields do not define the protected identities.");
  const config = {
    breakglass: settings.breakglass,
    protected: initialDefendProtected(settings.other),
    settings: settings.other,
  };
  return protectionForReenable(
    defendWriterProtection(
      config,
      new Map(Object.entries(readRetainedPrincipals(draft))),
      `arn:aws:iam::${hub}:role/Wardensec-Installer`,
      hasMembers,
    ),
    typeof state.defend.off_by === "string",
  );
}

/**
 * What this Turn on protects and the signed identities no session cutoff will name after it, or why the install service
 * would refuse to activate it. The published draft must hold a reading.
 */
export function draftedProtection(
  state: Pick<FoldState, "defend" | "install">,
  fields: JsonObject,
  draft: Readonly<Record<string, Json>>,
): ReenableProtection | ProtectionRefusal {
  const hub = state.install?.hub_account_id ?? "";
  const members = choiceOf(fields)?.scope.accounts.some((account) => account !== hub) ?? false;
  return reviewedProtection(state, fields, draft, hub, members);
}

/** Why a Turn on is not drafted, naming every identity the account does not hold. */
export function protectionRefusalWords(refusal: ProtectionRefusal): string {
  const missing = (refusal.unresolved ?? []).filter((id) => !refusal.detail.includes(id));
  const names = missing.length === 0 ? "" : ` Not found in this install's AWS account: ${missing.join(", ")}.`;
  return `Defend cannot be turned on with this protected list, so nothing was drafted. Reason: ${refusal.detail.replace(/\.$/, "")}.${names}`;
}

/**
 * The identities left out of the choice in the published draft itself, before a form is posted; none when it cannot be
 * read. A list that would be refused still names what the account does not hold, so it can be put right first.
 */
export function omittedInDraft(state: Pick<FoldState, "defend" | "install">, draft: string | null): readonly string[] {
  if (draft === null) return [];
  try {
    const planned = JSON.parse(draft) as JsonObject;
    const protection = draftedProtection(state, planned, planned);
    return "refusal" in protection ? (protection.unresolved ?? []) : protection.omitted;
  } catch {
    return [];
  }
}

/**
 * The protections the members get with this Turn on, or null when theirs are held. The install service checks them
 * against IAM before activation.
 */
function signedProtection(
  state: MemberScopeState,
  change: MemberScopeChange,
  hub: string,
  accounts: ReadonlySet<string>,
) {
  if (change.kind !== "defend.enable" || change.retainedDraft === undefined) return null;
  const members = [...accounts].some((account) => account !== hub);
  const protection = reviewedProtection(state, change.fields, change.retainedDraft, hub, members);
  if ("refusal" in protection) throw new Error(protection.detail);
  return protection.values;
}

/**
 * Review a DefendEnabled change and, for a reviewed Turn on, the protections signed with it. All other values,
 * including code pins and member execution identity, are held.
 */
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
  const protection = signedProtection(state, change, account, scopes.apply);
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
    apply.push({
      ...heldIntent,
      ...(protection === null || after === "no" ? {} : { parameters: { ...heldIntent.parameters, ...protection } }),
      before_sha256: before.before,
    });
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
