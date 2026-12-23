import { readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import type { FoldInput, FoldState } from "../authority/kernel/fold.js";
import { sha256 } from "../authority/kernel/intrinsics.js";
import { type DefendDeploymentApproval, readDefendDeployment } from "../authority/kernel/kinds/defend-deployment.js";
import { memberScopeRecord, readMemberDeploymentRef } from "../authority/kernel/kinds/member-deployment.js";
import { readChannelDeployment, readWitnessChannels } from "../authority/kernel/kinds/witness-channels.js";
import { walkObjects } from "../authority/kernel/walk.js";
import { currentChannelDecision } from "../install/channel-deployment.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import type { DeploymentRequest } from "../install/deployment-request.js";
import { type DeploymentReview, readDeploymentReview } from "../install/deployment-review.js";
import { latestMemberScopeDecision } from "../install/member-deployment-scope.js";
import { stackPolicyDeployment } from "../install/stack-policy-deployment.js";

/** Allow only the applier's fixed recovery copy and its UTC publication deadline through the deployment reply. */
export function applierDeploymentDetail(code: string | null, detail: unknown): string | null {
  if (typeof detail !== "string") return null;
  if (code === "APPLIER_RELEASE_UNVERIFIED") {
    if (
      detail === "The release's publication record could not be read." ||
      /^The publication hold ends at \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\.$/.test(detail)
    )
      return detail;
  }
  if (
    code === "APPLIER_SIGNING_EVIDENCE_MISSING" &&
    /^Run (?:A10 to record the AWS Signer output for wardensec-signer|A17 to record the AWS Signer output for wardensec-defend(?:-intake|-plan|-orders)?|A17b to record the AWS Signer output for wardensec-fence-writer)\.$/.test(
      detail,
    )
  )
    return detail;
  return null;
}

export const deploymentRecordKey = (approval: string, intent: DeploymentIntent) =>
  `${approval}/${intent.target.name}/${deploymentIntentSha256(intent)}`;

/** All sibling operations must finish, even when they update the same StackSet in different Regions. */
export function deploymentStatusFor(
  progress: ReadonlyMap<string, "pending" | "applied">,
  approval: string,
  name: string,
) {
  let found = false;
  let pending = false;
  for (const [key, value] of progress) {
    if (!key.startsWith(`${approval}/`)) continue;
    if (key.startsWith(`${approval}/${name}/`)) found = true;
    if (value === "pending") pending = true;
  }
  return found ? (pending ? "pending" : "applied") : undefined;
}

function reviewedRequests(review: DeploymentReview, approval: string): DeploymentRequest[] {
  const intent_hashes = review.intents.map(deploymentIntentSha256);
  const order = ({ target, parameters }: DeploymentReview["intents"][number]) =>
    target.name === "wardensec-hub-global" ? (parameters.ReconHubRegion === "" ? 0 : 2) : 1;
  return [...review.intents]
    .sort((a, b) => order(a) - order(b))
    .map((tuple) => ({
      op: "apply",
      intent: canon(tuple),
      approval_sha256: approval,
      intent_hashes,
    }));
}

/** Obtain each current console plan from the envelope the kernel accepted. The applier checks it again independently. */
export function keeperDeploymentRequests(state: FoldState, input: FoldInput, now?: number): DeploymentRequest[] {
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null) return [];
  const retained = new Set(state.install_records.params.map((row) => row.by));
  const records = new Map(walkObjects(input.hub, input.mailbox, input.capped).hub.map((item) => [item.seq, item]));
  const out: DeploymentRequest[] = [];
  for (const decision of state.decisions) {
    if (
      (decision.kind !== "install.params" && decision.kind !== "policy.change" && decision.kind !== "defend.disable") ||
      (decision.status !== "applied" && !(decision.kind === "policy.change" && decision.status === "lapsed")) ||
      decision.notice_held === true ||
      decision.source !== "hub" ||
      decision.seq === null ||
      (decision.kind === "install.params" && !retained.has(decision.body_sha256))
    )
      continue;
    const record = records.get(decision.seq);
    if (!record || state.chain.get(decision.seq) !== Buffer.from(sha256(record.raw)).toString("hex")) continue;
    const body = readBody(record.record.body_c14n);
    if (!body.ok) continue;
    if (decision.kind === "defend.disable") {
      const release = state.trust.adopted?.release_sha256;
      if (
        state.defend?.off_by !== decision.body_sha256 ||
        release === undefined ||
        !Array.isArray(body.body.local_deployment)
      )
        continue;
      const review = readDeploymentReview(Buffer.from(canon(body.body.local_deployment)), release);
      if (review !== null) out.push(...reviewedRequests(review, decision.body_sha256));
      continue;
    }
    if (decision.kind === "policy.change") {
      if (now === undefined) continue;
      const review = stackPolicyDeployment(state, decision, body.body, { early: now, late: now });
      if (review === null) continue;
      out.push(...reviewedRequests(review, decision.body_sha256));
      continue;
    }
    out.push(...parameterRequests(body.body, decision.body_sha256));
  }
  return out;
}

function parameterRequests(
  body: Record<string, import("../authority/kernel/strictjson.js").Json>,
  approval: string,
): DeploymentRequest[] {
  if (body.deployment_intents !== undefined && typeof body.release_sha256 === "string") {
    const review = readDeploymentReview(Buffer.from(canon(body.deployment_intents)), body.release_sha256);
    return review && review.commitment === body.deployment_intents_sha256 ? reviewedRequests(review, approval) : [];
  }
  if (body.deployment_intent === undefined) return [];
  const intent = canon(body.deployment_intent),
    tuple = readDeploymentIntent(intent);
  if (!tuple) return [];
  const intent_hashes = [deploymentIntentSha256(tuple)];
  return deploymentIntentSetSha256(intent_hashes) === body.deployment_intents_sha256
    ? [{ op: "apply", intent, approval_sha256: approval, intent_hashes }]
    : [];
}

/** Refused settings leave the desired-state projection; their signed tuples remain available for read-only verification. */
export function refusedParameterIntents(state: FoldState, input: FoldInput, approval: string) {
  const d = state.decisions.find((row) => row.kind === "install.params" && row.body_sha256 === approval);
  if (!d || d.seq === null) return [];
  const entry = walkObjects(input.hub, input.mailbox, input.capped).hub.find((row) => row.seq === d.seq);
  if (!entry || state.chain.get(d.seq) !== Buffer.from(sha256(entry.raw)).toString("hex")) return [];
  const body = readBody(entry.record.body_c14n);
  return body.ok ? parameterRequests(body.body, approval).flatMap((r) => readDeploymentIntent(r.intent) ?? []) : [];
}

export function keeperChannelDeployment(state: FoldState, input: FoldInput) {
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null) return null;
  const decision = currentChannelDecision(state);
  if (!decision || decision.seq === null) return null;
  const entry = walkObjects(input.hub, input.mailbox, input.capped).hub.find((item) => item.seq === decision.seq);
  if (!entry || state.chain.get(decision.seq) !== Buffer.from(sha256(entry.raw)).toString("hex")) return null;
  const body = readBody(entry.record.body_c14n);
  const channels = body.ok ? readWitnessChannels(body.body) : null;
  const deployment =
    body.ok && channels !== null ? readChannelDeployment(body.body.channel_deployment, channels) : null;
  return channels === null || deployment === null || deployment.release_sha256 !== state.trust.adopted?.release_sha256
    ? null
    : { channels, deployment, approval: decision.body_sha256 };
}

export function keeperReleaseDeployment(
  state: FoldState,
  input: FoldInput,
): {
  readonly releaseSha256: string;
  readonly approvalSha256: string;
  readonly commitment: string;
} | null {
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null) return null;
  const releaseSha256 = state.trust.adopted?.release_sha256;
  if (releaseSha256 === undefined) return null;
  const latest = state.install_records.adoptions
    .filter((item) => item.lane === "effective" && item.release_sha256 === releaseSha256)
    .at(-1);
  if (!latest || latest.body_sha256 === null) return null;
  const decision = state.decisions.find(
    (item) => item.kind === "release.adopt" && item.body_sha256 === latest.body_sha256,
  );
  if (decision?.status !== "applied" || decision.seq === null || decision.notice_held === true) return null;
  const record = walkObjects(input.hub, input.mailbox, input.capped).hub.find((item) => item.seq === decision.seq);
  if (!record || state.chain.get(decision.seq) !== Buffer.from(sha256(record.raw)).toString("hex")) return null;
  const body = readBody(record.record.body_c14n);
  const commitment = body.ok ? body.body.deployment_intents_sha256 : null;
  return typeof commitment === "string" && /^[0-9a-f]{64}$/.test(commitment)
    ? { releaseSha256, approvalSha256: latest.body_sha256, commitment }
    : null;
}

/** Load only the latest effective member scope's signed plan. The store is a transport. */
export async function keeperMemberDeployment(
  state: FoldState,
  input: FoldInput,
  now: number,
  get: (commitment: string) => Promise<Uint8Array | null>,
  onApproval?: (approval: string) => void,
): Promise<{ review: DeploymentReview; approvalSha256: string } | null> {
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null) return null;
  const decision = latestMemberScopeDecision(state);
  if (!decision || decision.seq === null) return null;
  const record = walkObjects(input.hub, input.mailbox, input.capped).hub.find((item) => item.seq === decision.seq);
  if (!record || state.chain.get(decision.seq) !== Buffer.from(sha256(record.raw)).toString("hex")) return null;
  const body = readBody(record.record.body_c14n);
  if (!body.ok || !memberScopeRecord(body.header.kind, body.body)) return null;
  const ref = readMemberDeploymentRef(body.body.member_deployment);
  if (ref === null || ref.release_sha256 !== state.trust.adopted?.release_sha256) return null;
  const commitment = decision.expires_ms !== undefined && now >= decision.expires_ms ? ref.expiry : ref.apply;
  if (commitment === null) return null;
  onApproval?.(decision.body_sha256);
  const bytes = await get(commitment);
  const review = bytes === null ? null : readDeploymentReview(bytes, ref.release_sha256);
  if (
    review === null ||
    review.commitment !== commitment ||
    review.intents.some((row) => row.target.kind !== "member-instances")
  )
    return null;
  return { review, approvalSha256: decision.body_sha256 };
}

export interface SignedDefendStage {
  readonly approvalSha256: string;
  readonly fields: Readonly<Record<string, import("../authority/kernel/strictjson.js").Json>>;
  readonly deployment: DefendDeploymentApproval;
  readonly status: "pending" | "locked" | "applied";
}

/** Only a keeper's accepted ledger record supplies either Defend deployment phase. */
export function keeperDefendStages(
  state: FoldState,
  input: FoldInput,
  readHistorical = false,
): readonly SignedDefendStage[] {
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null) return [];
  const chain = new Map(walkObjects(input.hub, input.mailbox, input.capped).hub.map((record) => [record.seq, record]));
  const stages: SignedDefendStage[] = [];
  const disabled = state.decisions.filter((d) => d.kind === "defend.disable" && d.status === "applied").at(-1);
  for (const decision of state.decisions) {
    if (
      decision.kind !== "defend.enable" ||
      decision.seq === null ||
      decision.seq <= (disabled?.seq ?? 0) ||
      decision.notice_held === true ||
      (decision.status !== "pending" && decision.status !== "locked" && decision.status !== "applied")
    )
      continue;
    const record = chain.get(decision.seq);
    if (!record || state.chain.get(decision.seq) !== Buffer.from(sha256(record.raw)).toString("hex")) continue;
    const read = readBody(record.record.body_c14n);
    const deployment = read.ok ? readDefendDeployment(read.body.defend_deployment) : null;
    if (
      !read.ok ||
      !deployment ||
      (!readHistorical && deployment.release_sha256 !== state.trust.adopted?.release_sha256)
    )
      continue;
    stages.push({
      approvalSha256: decision.body_sha256,
      fields: read.body,
      status: decision.status,
      deployment,
    });
  }
  return stages;
}
