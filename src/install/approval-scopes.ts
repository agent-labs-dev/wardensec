import { MAX_REVIEW_INTENTS, MEMBER_REVIEW_PHASES } from "../authority/deployment-limits.js";
import { readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import { sha256 } from "../authority/kernel/intrinsics.js";
import { isObject, isSha256, type JsonObject } from "../authority/kernel/kinds/read.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { walkObjects } from "../authority/kernel/walk.js";
import { deploymentIntentSetSha256, deploymentIntentSha256, readDeploymentIntent } from "./deployment-intent.js";
import { readDeploymentReview } from "./deployment-review.js";

export type ScopeOpenings = readonly (readonly string[])[];

/** Every executable scope in the signed body, including a timed policy's later effects. */
export function approvedScopeLists(body: JsonObject, openings: ScopeOpenings, phase?: "apply" | "expiry") {
  const offered = new Map<string, readonly string[]>();
  for (const hashes of openings) {
    const commitment = deploymentIntentSetSha256(hashes);
    if (!commitment || hashes.length > MAX_REVIEW_INTENTS) throw Error("invalid review opening");
    offered.set(commitment, hashes);
  }
  const scopes = new Map<string, string[]>();
  function add(hashes: readonly string[]) {
    const commitment = deploymentIntentSetSha256(hashes);
    if (!commitment || hashes.length > MAX_REVIEW_INTENTS) throw Error("invalid signed review");
    scopes.set(commitment, [...hashes].sort());
  }
  function open(value: Json | undefined) {
    if (!isSha256(value)) throw Error("invalid signed commitment");
    const hashes = offered.get(value);
    if (!hashes) throw Error("signed review has no opening");
    add(hashes);
  }
  function inline(rows: Json | undefined) {
    if (!Array.isArray(rows) || !rows.length || !isObject(rows[0]) || !isSha256(rows[0].release_sha256))
      throw Error("invalid inline review");
    const review = readDeploymentReview(Buffer.from(canon(rows)), rows[0].release_sha256);
    if (!review) throw Error("unread signed review");
    add(review.intents.map(deploymentIntentSha256));
  }
  if (body.local_deployment !== undefined) inline(body.local_deployment);
  if (isObject(body.stack_deployment)) {
    for (const key of phase ? [phase] : MEMBER_REVIEW_PHASES) {
      const rows = body.stack_deployment[key];
      if (rows != null) inline(rows);
    }
  }
  if (isObject(body.member_deployment) && (!phase || !isObject(body.defend_deployment))) {
    for (const key of phase ? [phase] : MEMBER_REVIEW_PHASES) {
      const ref = body.member_deployment[key];
      if (ref != null) open(ref);
    }
  }
  if (isObject(body.defend_deployment)) {
    open(body.defend_deployment.deployment_intents_sha256);
    if (!phase && body.defend_deployment.retained_member_review !== undefined)
      open(body.defend_deployment.retained_member_review);
  }
  if (isObject(body.channel_deployment)) {
    const hash = body.channel_deployment.intent_sha256;
    if (!isSha256(hash)) throw Error("invalid channel scope");
    add([hash]);
  }
  if (body.deployment_intents_sha256 !== undefined) {
    if (body.deployment_intents !== undefined) inline(body.deployment_intents);
    else if (body.deployment_intent !== undefined) {
      const tuple = readDeploymentIntent(canon(body.deployment_intent));
      if (!tuple) throw Error("invalid signed tuple");
      add([deploymentIntentSha256(tuple)]);
    }
    if (body.deployment_intents !== undefined || body.deployment_intent !== undefined) {
      if (!isSha256(body.deployment_intents_sha256) || !scopes.has(body.deployment_intents_sha256))
        throw Error("inline review commitment mismatch");
    } else open(body.deployment_intents_sha256);
  }
  if (!scopes.size || (!phase && [...offered.keys()].some((key) => !scopes.has(key))))
    throw Error("opening is outside the signed approval");
  return [...scopes.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, hashes]) => hashes);
}
export const scopeUnion = (scopes: ScopeOpenings) => [...new Set(scopes.flat())].sort();

export function signedScopeBody(
  state: import("../authority/kernel/fold.js").FoldState,
  input: import("../authority/kernel/fold.js").FoldInput,
  approval: string,
) {
  if (state.status !== "folded" || state.degraded !== null) throw Error("unread signed approval");
  const decision = state.decisions.find(
    (row) => row.body_sha256 === approval && row.source === "hub" && row.seq !== null,
  );
  const entry = decision && walkObjects(input.hub, input.mailbox, input.capped).hub.find((c) => c.seq === decision.seq);
  if (
    !entry ||
    entry.seq === null ||
    !entry.record.sig ||
    state.chain.get(entry.seq) !== Buffer.from(sha256(entry.raw)).toString("hex") ||
    Buffer.from(sha256(Buffer.from(entry.record.body_c14n))).toString("hex") !== approval
  )
    throw Error("unverified approval bytes");
  const parsed = readBody(entry.record.body_c14n);
  if (!parsed.ok) throw Error("invalid approval body");
  return parsed.body;
}

export function memberScopeCommitments(body: JsonObject) {
  const member = body.member_deployment,
    stage = body.defend_deployment;
  const refs = isObject(member) ? MEMBER_REVIEW_PHASES.map((phase) => member[phase]) : [];
  if (isObject(stage) && stage.retained_member_review !== undefined) refs.push(stage.retained_member_review);
  return refs.filter(isSha256);
}

export async function peerScopeOpenings(
  body: JsonObject,
  current: readonly string[],
  release: string,
  read: (commitment: string) => Promise<Uint8Array>,
) {
  const selected = deploymentIntentSetSha256(current);
  const openings: string[][] = [];
  for (const ref of new Set(memberScopeCommitments(body))) {
    if (ref === selected) continue;
    const review = readDeploymentReview(await read(ref), release);
    if (!review || review.commitment !== ref) throw Error("member review does not open the signed commitment");
    openings.push(review.intents.map(deploymentIntentSha256));
  }
  return openings;
}
