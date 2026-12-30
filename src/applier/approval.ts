import { effectiveFloor, floorRowFor } from "../authority/kernel/assurance.js";
import { readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import { fromLastModified, type Now } from "../authority/kernel/clock.js";
import { type FoldInput, fold } from "../authority/kernel/fold.js";
import { sha256 } from "../authority/kernel/intrinsics.js";
import { keeperViews } from "../authority/kernel/keepers.js";
import { type DefendDeploymentApproval, readDefendDeployment } from "../authority/kernel/kinds/defend-deployment.js";
import { type ParamChange, readInstallParams } from "../authority/kernel/kinds/install-params.js";
import { memberScopeRecord, readMemberDeploymentRef } from "../authority/kernel/kinds/member-deployment.js";
import { isObject } from "../authority/kernel/kinds/read.js";
import {
  type Channel,
  type ChannelDeployment,
  readChannelDeployment,
  readWitnessChannels,
} from "../authority/kernel/kinds/witness-channels.js";
import { replayKey } from "../authority/kernel/policykeys.js";
import { countQuorum, type Signer } from "../authority/kernel/quorum.js";
import { type Candidate, walkObjects } from "../authority/kernel/walk.js";
import { keeperReleaseApprovals } from "../gate/keeper-deployments.js";
import { channelHostList, needsWebhookStage } from "../gate/webhook-hosts.js";
import { approvedScopeLists, memberScopeCommitments, type ScopeOpenings } from "../install/approval-scopes.js";
import {
  currentChannelDecision,
  type DeploymentChannelOpening,
  provedChannelOpenings,
} from "../install/channel-deployment.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
} from "../install/deployment-intent.js";
import { readDeploymentReview } from "../install/deployment-review.js";
import {
  approvedMemberScope,
  latestMemberScopeDecision,
  precedesMemberScope,
} from "../install/member-deployment-scope.js";
import { changedTrailFlag, installedParameterControl, supportsParameterValue } from "../install/parameter-changes.js";
import {
  FLOW_LOG_POLICY,
  flowLogSensor,
  globalReconTarget,
  signedHubRecon,
  stackPolicyDeployment,
  stackPolicyEdits,
  WATCH_GLOBAL_REGION,
} from "../install/stack-policy-deployment.js";
import { removalStarted } from "../verifier/removal.js";

export interface ApprovedChannelSettings {
  readonly channels: readonly Channel[];
  readonly mayRemove: boolean;
  readonly webhookHosts?: string;
  readonly placements: ChannelDeployment["placements"];
  readonly addresses: ReadonlyMap<string, string>;
}

export interface DeploymentApproval {
  readonly releaseDeployment?: true;
  readonly scopes?: ScopeOpenings;
  readonly releaseSha256: string;
  readonly intents: ReadonlySet<string>;
  readonly memberScopeOnly?: true;
  readonly settings?: readonly ParamChange[];
  readonly policySettings?: Readonly<Record<string, string>>;
  readonly channelSettings?: ApprovedChannelSettings;
  readonly defendDeployment?: DefendDeploymentApproval;
}

/**
 * Refold the independently read ledger. Recount the approvals from the exact accepted envelopes against the current
 * keeper set, so a credential that was live at approval and has since been removed cannot authorize a new write.
 */
export function deploymentApproval(
  input: FoldInput,
  now: Now,
  approvalSha256: string,
  intentSha256s: readonly string[],
  intent?: DeploymentIntent,
  channelOpenings?: readonly DeploymentChannelOpening[],
  openings?: ScopeOpenings,
): DeploymentApproval | null {
  const commitment = deploymentIntentSetSha256(intentSha256s);
  if (commitment === null) return null;
  const state = fold(input, now);
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null || removalStarted(state))
    return null;
  if (intent?.target.kind === "member-instances") {
    const members = approvedMemberScope(state);
    const desired = intent.parameters.DefendEnabled;
    if (
      (desired !== "yes" && desired !== "no") ||
      intent.target.accounts.some((account) => members.has(account) !== (desired === "yes"))
    )
      return null;
  }
  const decision = state.decisions.find((entry) => entry.body_sha256 === approvalSha256);
  const standalone =
    decision?.kind === "defend.enable" || decision?.kind === "defend.disable" || decision?.kind === "policy.change";
  const latestScope = intent?.target.kind === "member-instances" ? latestMemberScopeDecision(state) : undefined;
  if (
    (decision?.status !== "applied" && !(standalone && decision?.status === "lapsed")) ||
    decision.notice_held === true ||
    decision.source !== "hub" ||
    decision.seq === null ||
    decision.cls === "special" ||
    (decision.kind !== "release.adopt" &&
      decision.kind !== "install.params" &&
      decision.kind !== "witness.channels" &&
      !standalone)
  ) {
    return null;
  }
  const chain = walkObjects(input.hub, input.mailbox, input.capped).hub;
  const accepted = (entry: Candidate) =>
    entry.seq !== null && state.chain.get(entry.seq) === Buffer.from(sha256(entry.raw)).toString("hex");
  const author = chain.find((entry) => entry.seq === decision.seq);
  if (author === undefined || author.record.sig === undefined || !accepted(author)) return null;
  const draft = readBody(author.record.body_c14n);
  if (!draft.ok || draft.header.actor !== decision.author) return null;
  const defendDeployment =
    decision.kind === "defend.enable" ? readDefendDeployment(draft.body.defend_deployment) : null;
  let releaseSha256: string;
  let channelSettings: ApprovedChannelSettings | undefined;
  let policySettings: Readonly<Record<string, string>> | undefined;
  const stackPolicy =
    decision.kind === "policy.change" && draft.body.stack_deployment !== undefined && intent?.target.kind === "stack";

  if (defendDeployment !== null) {
    if (
      intent === undefined ||
      now.late >= defendDeployment.expires_ms ||
      intent.release_sha256 !== defendDeployment.release_sha256 ||
      commitment !== defendDeployment.deployment_intents_sha256 ||
      !intentSha256s.includes(deploymentIntentSha256(intent))
    )
      return null;
    if (
      defendDeployment.stage === "prepare" &&
      state.decisions.some(
        (row) =>
          row.seq !== null &&
          row.seq > (decision.seq ?? 0) &&
          row.status === "applied" &&
          (row.kind === "defend.enable" || row.kind === "defend.disable"),
      )
    )
      return null;
    if (defendDeployment.stage === "activate") {
      if (state.defend?.on?.by !== approvalSha256) return null;
      const preparation = state.decisions.find(
        ({ body_sha256 }) => body_sha256 === defendDeployment.preparation_sha256,
      );
      const entry =
        preparation?.status === "applied" && preparation.seq !== null
          ? chain.find((candidate) => candidate.seq === preparation.seq && accepted(candidate))
          : undefined;
      const record = entry === undefined ? null : readBody(entry.record.body_c14n);
      const staged =
        record?.ok && record.header.kind === "defend.enable"
          ? readDefendDeployment(record.body.defend_deployment)
          : null;
      if (
        !record?.ok ||
        staged?.stage !== "prepare" ||
        record.header.instance_id !== draft.header.instance_id ||
        record.header.hub_account_id !== draft.header.hub_account_id ||
        record.header.generation !== draft.header.generation ||
        staged.retained_stack_id !== defendDeployment.retained_stack_id ||
        staged.plan_id !== defendDeployment.plan_id ||
        staged.release_sha256 !== defendDeployment.release_sha256 ||
        staged.expires !== defendDeployment.expires
      )
        return null;
    }
    releaseSha256 = defendDeployment.release_sha256;
  } else if (decision.kind === "witness.channels") {
    const current = currentChannelDecision(state);
    const channels = readWitnessChannels(draft.body);
    const deployment = channels === null ? null : readChannelDeployment(draft.body.channel_deployment, channels);
    if (
      current?.body_sha256 !== approvalSha256 ||
      channels === null ||
      deployment === null ||
      intent?.target.kind !== "stack" ||
      intent.target.name !== STACK_NAMES.hub ||
      intent.release_sha256 !== deployment.release_sha256 ||
      intent.nonce !== deployment.nonce ||
      intent.before_sha256 !== deployment.before_sha256 ||
      intentSha256s.length !== 1 ||
      intentSha256s[0] !== deployment.intent_sha256 ||
      deploymentIntentSha256(intent) !== deployment.intent_sha256 ||
      channelOpenings === undefined
    )
      return null;
    const addresses = provedChannelOpenings(channels, channelOpenings);
    if (addresses === null) return null;
    // Only a root approval of this exact intent can move the proxy list. A Pager addition preserves it verbatim.
    const hosts = intent.parameters.WebhookHosts;
    const mayRemove = decision.cls === "root";
    if (mayRemove && hosts !== undefined) {
      const opened = hosts ? hosts.split(",") : [];
      const fixed = channelHostList(state, channels, []);
      const staged = new Set(
        state.secret_records.stages.filter((s) => s.secret === "notify_address").map((s) => s.fingerprint),
      );
      if (
        fixed === null ||
        channelHostList(state, channels, opened) !== hosts ||
        opened.length >
          (fixed ? fixed.split(",").length : 0) +
            channels.filter((c) => needsWebhookStage(state, c) && staged.has(c.fp)).length
      )
        return null;
    }
    channelSettings = {
      channels,
      placements: deployment.placements,
      addresses,
      mayRemove,
      ...(mayRemove && hosts !== undefined ? { webhookHosts: hosts } : {}),
    };
    releaseSha256 = deployment.release_sha256;
  } else if (stackPolicy) {
    const review = stackPolicyDeployment(state, decision, draft.body, now);
    if (!review || review.commitment !== commitment) return null;
    const edits = stackPolicyEdits(state, draft.body, intent);
    if (edits === null) return null;
    policySettings = edits;
    releaseSha256 = intent.release_sha256;
  } else if (decision.kind === "defend.disable" && intent?.target.kind === "stack") {
    const review = Array.isArray(draft.body.local_deployment)
      ? readDeploymentReview(Buffer.from(canon(draft.body.local_deployment)), intent.release_sha256)
      : null;
    if (
      state.defend?.off_by !== approvalSha256 ||
      review === null ||
      review.commitment !== commitment ||
      !intentSha256s.includes(deploymentIntentSha256(intent)) ||
      (intent.target.name !== STACK_NAMES.cluster && intent.target.name !== STACK_NAMES.memberDefend) ||
      intent.parameters.DefendEnabled !== "no"
    )
      return null;
    policySettings = { DefendEnabled: "no" };
    releaseSha256 = intent.release_sha256;
  } else if (standalone) {
    if (
      intent?.target.kind !== "member-instances" ||
      latestScope?.body_sha256 !== approvalSha256 ||
      !memberScopeRecord(decision.kind, draft.body) ||
      !intentSha256s.includes(deploymentIntentSha256(intent))
    )
      return null;
    const ref = readMemberDeploymentRef(draft.body.member_deployment);
    const end = decision.expires_ms;
    if (ref === null || (end !== undefined && now.early < end && now.late >= end)) return null;
    const selected = end !== undefined && now.early >= end ? ref.expiry : ref.apply;
    if (selected !== commitment || intent.release_sha256 !== ref.release_sha256) return null;
    releaseSha256 = ref.release_sha256;
  } else {
    if (draft.body.deployment_intents_sha256 !== commitment || typeof draft.body.release_sha256 !== "string")
      return null;
    if (latestScope !== undefined && precedesMemberScope(decision, latestScope)) return null;
    releaseSha256 = draft.body.release_sha256;
  }
  if (state.trust.adopted?.release_sha256 !== releaseSha256) return null;
  if (decision.kind === "release.adopt") {
    // The newest adoption with a plan. A later one without a plan moves no stack, so it does not end unfinished work.
    if (keeperReleaseApprovals(state, input)[0]?.approvalSha256 !== approvalSha256) return null;
  }
  let settingChanges: readonly ParamChange[] | undefined;
  if (decision.kind === "install.params") {
    const settings = readInstallParams(draft.body);
    if (
      settings === null ||
      !settings.changes.every((change) =>
        state.install_records.params.some(
          (row) => row.stack === change.stack && row.name === change.name && row.by === approvalSha256,
        ),
      )
    ) {
      return null;
    }
    if (
      !settings.edge_switch &&
      settings.changes.some(
        ({ stack, name, shown }) =>
          !installedParameterControl(stack, name, settings.changes) ||
          shown === null ||
          !supportsParameterValue(stack, name, shown),
      )
    )
      return null;
    if (settings.changes.some((c) => c.stack === "hub" && c.name === "TrailLogGroupName")) {
      const flag = changedTrailFlag(state.install_records.params);
      if (flag == null || intent?.parameters.TrailLogGroupInAccount !== flag) return null;
    }
    if (settings.changes.some(({ name }) => name === "FlowLogBucket")) {
      const at = decision.effective_at ?? decision.lm;
      const sources = state.policy_by[FLOW_LOG_POLICY] ?? [];
      const earlier = (state.policy_changes[FLOW_LOG_POLICY] ?? []).filter((_, index) => {
        const source = sources[index];
        if (source === null) return true;
        const applied = state.decisions.find((row) => row.body_sha256 === source);
        return applied !== undefined && (applied.effective_at ?? applied.lm) <= at;
      });
      const first = replayKey(FLOW_LOG_POLICY, earlier, fromLastModified(at)).value;
      if (flowLogSensor(first) !== "on" || flowLogSensor(state.policy[FLOW_LOG_POLICY]) !== "on") return null;
    }
    if (intent?.target.name === STACK_NAMES.hubGlobal) {
      const home = intent.parameters.HubRegion;
      if (
        draft.body.deployment_intents === undefined ||
        intent.target.kind !== "stack" ||
        intent.region !== WATCH_GLOBAL_REGION ||
        home === undefined ||
        home === "" ||
        home === WATCH_GLOBAL_REGION
      )
        return null;
      const target = globalReconTarget(state.policy["scope.regions"], home, signedHubRecon(state) === "yes");
      if (intent.parameters.ReconHubRegion !== target) return null;
      policySettings = { ReconHubRegion: target };
    } else {
      if (
        intent?.target.name === STACK_NAMES.hub &&
        settings.changes.some(({ name }) => name === "ReconEnabled") &&
        globalReconTarget(state.policy["scope.regions"], intent.region, true) !== "" &&
        draft.body.deployment_intents === undefined
      )
        return null;
      settingChanges = settings.changes;
    }
  }

  const signers: Signer[] = [{ keeper_id: decision.author, credential_id: author.record.sig.credential_id }];
  for (const entry of chain) {
    if (entry.seq === null || entry.seq <= decision.seq || entry.record.sig === undefined) continue;
    const read = readBody(entry.record.body_c14n);
    if (
      !read.ok ||
      read.header.kind !== "approve" ||
      !decision.counted.includes(read.header.actor) ||
      !isObject(read.body.ref) ||
      read.body.ref.seq !== decision.seq ||
      read.body.ref.body_sha256 !== approvalSha256 ||
      !accepted(entry)
    ) {
      continue;
    }
    signers.push({ keeper_id: read.header.actor, credential_id: entry.record.sig.credential_id });
  }
  const frozen = new Set(state.freezes.filter((entry) => entry.in_force).map((entry) => entry.credential_id));
  const counted = countQuorum({
    kind: decision.kind,
    cls: decision.cls,
    author: decision.author,
    subject: null,
    signers,
    keepers: keeperViews(state.roster, frozen),
    frozen_may_sign: false,
    configured: state.quorums,
    floor: effectiveFloor(floorRowFor(decision.kind, decision.cls), (key) => state.policy[key] ?? null),
  });
  if (
    !counted.met ||
    counted.refused.some((refusal) => refusal.index === 0) ||
    counted.counted.length < decision.need
  ) {
    return null;
  }
  if (openings?.length) {
    const peers = new Set(memberScopeCommitments(draft.body));
    peers.delete(commitment);
    for (const hashes of openings) {
      const ref = deploymentIntentSetSha256(hashes);
      if (!ref || !peers.delete(ref)) throw Error("unexpected peer opening");
    }
  }
  return {
    releaseSha256,
    ...(decision.kind === "release.adopt" ? { releaseDeployment: true as const } : {}),
    ...(openings === undefined ? {} : { scopes: approvedScopeLists(draft.body, [intentSha256s, ...openings]) }),
    ...(standalone && defendDeployment === null && !stackPolicy && intent?.target.kind !== "stack"
      ? { memberScopeOnly: true as const }
      : {}),
    ...(channelSettings === undefined ? {} : { channelSettings }),
    ...(policySettings === undefined ? {} : { policySettings }),
    ...(defendDeployment === null ? {} : { defendDeployment }),
    intents: new Set(intentSha256s),
    ...(settingChanges === undefined ? {} : { settings: settingChanges }),
  };
}

export function deploymentRetired(input: FoldInput, now: Now, approval: string, intent: DeploymentIntent) {
  const state = fold(input, now);
  if (state.status !== "folded" || state.degraded !== null) throw new Error("unread current approval");
  const decision = state.decisions.find((d) => d.body_sha256 === approval);
  const expires = decision?.defend_activation_expires_ms ?? decision?.defend_preparation_expires_ms;
  if (!state.trust.adopted) throw new Error("unread current release");
  return (
    !decision ||
    (decision.status !== "applied" && !(decision.kind === "policy.change" && decision.status === "lapsed")) ||
    (expires !== undefined && now.early >= expires) ||
    state.trust.adopted?.release_sha256 !== intent.release_sha256
  );
}
