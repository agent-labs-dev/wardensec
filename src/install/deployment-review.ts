import { MAX_REVIEW_INTENTS } from "../authority/deployment-limits.js";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { isSha256 } from "../authority/kernel/kinds/read.js";
import { STACK_NAMES } from "./contract.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  readDeploymentIntent,
} from "./deployment-intent.js";

export interface DeploymentReview {
  readonly commitment: string;
  readonly intents: readonly DeploymentIntent[];
  readonly repair?: true;
}

export function deploymentReviewPrefix(releaseSha256: string): string {
  if (!isSha256(releaseSha256)) throw new Error("invalid deployment review release digest");
  return `stock/deployment-review/${releaseSha256}/`;
}

export function deploymentReviewKey(review: DeploymentReview, timeMs: number, repair = false): string {
  const release = review.intents[0]?.release_sha256 ?? "";
  if (!Number.isSafeInteger(timeMs) || timeMs < 0) throw new Error("invalid deployment review time");
  return `${deploymentReviewPrefix(release)}${String(timeMs).padStart(16, "0")}-${review.commitment}${repair ? "-repair" : ""}.json`;
}

export const EDGE_PHASES = ["unprotect", "release", "replace", "reattach", "protect"] as const;

export function changedEdgeParams(phase: (typeof EDGE_PHASES)[number], from: number, to: number) {
  return {
    EdgeGeneration: String(phase === "unprotect" || phase === "release" ? from : to),
    EdgeDeletionProtection: phase === "protect" ? "on" : "off",
    EdgeTraffic: phase === "release" || phase === "replace" ? "pending" : "active",
  };
}

/** The only repeated stack scope allowed in a review. Each generation keeps its own exact template,
 * code and other parameters. The first two operations still use the installed template. */
export function edgeCutover(intents: readonly DeploymentIntent[]): readonly DeploymentIntent[] | null {
  const edges = intents.filter((i) => i.target.kind === "stack" && i.target.name === STACK_NAMES.edge);
  if (edges.length !== EDGE_PHASES.length) return null;
  const from = Math.min(...edges.map((i) => Number(i.parameters.EdgeGeneration)));
  if (!Number.isSafeInteger(from) || from < 1 || from >= 999_999_999_999) return null;
  const ordered: DeploymentIntent[] = [];
  for (const phase of EDGE_PHASES) {
    const params = changedEdgeParams(phase, from, from + 1);
    const intent = edges.find((i) => Object.entries(params).every(([k, v]) => i.parameters[k] === v));
    if (!intent || intent.region !== edges[0]?.region || intent.parameters.InstallId !== intent.install_id) return null;
    const held = ordered.find((i) => i.parameters.EdgeGeneration === params.EdgeGeneration);
    if (
      held &&
      (intent.template_sha256 !== held.template_sha256 ||
        canon(intent.code) !== canon(held.code) ||
        canon(intent.parameters) !== canon({ ...held.parameters, ...params }))
    )
      return null;
    ordered.push(intent);
  }
  return ordered;
}

/** These bytes may be transported through the ordinary release store. The keeper signs their exact commitment. */
export function buildDeploymentReview(intents: readonly DeploymentIntent[]): DeploymentReview | null {
  const first = intents[0];
  if (
    !first ||
    intents.length > MAX_REVIEW_INTENTS ||
    intents.some((intent) => intent.release_sha256 !== first.release_sha256)
  )
    return null;
  const transfer = edgeCutover(intents);
  const scopes = new Set<string>();
  for (const intent of intents) {
    if (intent.account !== first.account || intent.install_id !== first.install_id) return null;
    const target = intent.target;
    const keys =
      target.kind === "stack"
        ? [`${intent.region}/${target.name}`]
        : target.accounts.map(
            (account) => `${target.instance_region ?? intent.region}/${target.stackset_id}/${account}`,
          );
    for (const key of keys) {
      if (scopes.has(key) && !transfer?.includes(intent)) return null;
      scopes.add(key);
    }
  }
  const rows = intents
    .map((intent) => ({ intent, hash: deploymentIntentSha256(intent) }))
    .sort((a, b) => a.hash.localeCompare(b.hash));
  const commitment = deploymentIntentSetSha256(rows.map(({ hash }) => hash));
  if (commitment === null) return null;
  return { commitment, intents: rows.map(({ intent }) => intent) };
}

export function readDeploymentReview(bytes: Uint8Array, releaseSha256: string): DeploymentReview | null {
  if (!isSha256(releaseSha256) || bytes.length > MEMBER_REVIEW_BYTES) return null;
  const parsed = parseCanonical(Buffer.from(bytes).toString("utf8"));
  if (!parsed.ok || !Array.isArray(parsed.value)) return null;
  const intents = [];
  for (const row of parsed.value) {
    const intent = readDeploymentIntent(canon(row));
    if (intent === null || intent.release_sha256 !== releaseSha256) return null;
    intents.push(intent);
  }
  return buildDeploymentReview(intents);
}

export async function loadDeploymentReview(
  source: { get(key: string): Promise<Uint8Array | null>; list(prefix: string): Promise<readonly string[]> },
  releaseSha256: string,
  commitment?: string,
): Promise<DeploymentReview | null> {
  const prefix = deploymentReviewPrefix(releaseSha256);
  const keys = (await source.list(prefix))
    .flatMap((key) => {
      if (!key.startsWith(prefix)) return [];
      const match = /^\d{16}-([0-9a-f]{64})(-repair)?\.json$/.exec(key.slice(prefix.length));
      if (!match?.[1] || (commitment !== undefined && commitment !== match[1])) return [];
      return [{ key, digest: match[1], repair: match[2] === "-repair" }];
    })
    .sort((a, b) => a.key.localeCompare(b.key));
  const latest = keys.at(-1);
  if (latest === undefined) return null;
  const bytes = await source.get(latest.key);
  if (bytes === null) return null;
  const review = readDeploymentReview(bytes, releaseSha256);
  if (review === null || latest.digest !== review.commitment) return null;
  return latest.repair ? { ...review, repair: true } : review;
}

export const MEMBER_REVIEW_BYTES = 256 * 1024;

/** Untrusted transport for the exact review committed to in the keeper ledger. */
export function memberReviewKey(installId: string, commitment: string): string {
  if (!/^[a-z2-7]{8}$/.test(installId) || !isSha256(commitment)) throw new Error("invalid member review location");
  return `wardensec/${installId}/console/member-plans/${commitment}.json`;
}
