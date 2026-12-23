import { parseStrict } from "../../authority/kernel/strictjson.js";
import { isImageDigest } from "../../vulns/inventory.js";

// ECR push events for the tick. A repository name must fit ECR's own grammar by a loop over code units; an event's tag
// is never kept (it is a third party's text and nothing downstream needs it).

export const ECR_DETAIL_TYPE = "ECR Image Action";

export const ECR_PUSH_LIMITS = Object.freeze({
  messageBytes: 100 * 1024,
  // Per account and region between two ticks.
  repositories: 200,
  digestsPerRepository: 100,
});

export type EcrEventReject =
  | "too_large"
  | "malformed"
  | "source"
  | "detail_type"
  | "account"
  | "region"
  | "result"
  | "action"
  | "repository"
  | "digest";

export interface EcrImageEvent {
  account: string;
  region: string;
  repository: string;
  digest: string;
  action: "PUSH" | "DELETE";
}

export type EcrEventResult = { ok: true; event: EcrImageEvent } | { ok: false; reason: EcrEventReject };

export interface EcrEventScope {
  accounts: ReadonlySet<string>;
  regions: ReadonlySet<string>;
}

const isLower = (c: number): boolean => c >= 0x61 && c <= 0x7a;
const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;

// ECR repository names: 2 to 256 characters, lower-case alphanumerics with "." "_" "-" inside a segment and "/" between
// segments; a segment starts and ends alphanumeric.
export function isEcrRepositoryName(s: unknown): s is string {
  if (typeof s !== "string" || s.length < 2 || s.length > 256) return false;
  for (const seg of s.split("/")) {
    if (seg.length === 0) return false;
    for (let i = 0; i < seg.length; i++) {
      const c = seg.charCodeAt(i);
      if (isLower(c) || isDigit(c)) continue;
      if ((c === 0x2e || c === 0x5f || c === 0x2d) && i > 0 && i < seg.length - 1) continue;
      return false;
    }
  }
  return true;
}

function obj(v: unknown): Record<string, unknown> | null {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

const reject = (reason: EcrEventReject): EcrEventResult => ({ ok: false, reason });

export function parseEcrImageAction(text: string, scope: EcrEventScope): EcrEventResult {
  if (text.length > ECR_PUSH_LIMITS.messageBytes) return reject("too_large");
  const parsed = parseStrict(text);
  if (!parsed.ok) return reject("malformed");
  const env = obj(parsed.value);
  if (env === null) return reject("malformed");
  const detail = obj(env.detail);
  if (detail === null) return reject("malformed");
  if (env.source !== "aws.ecr") return reject("source");
  if (env["detail-type"] !== ECR_DETAIL_TYPE) return reject("detail_type");
  const account = env.account;
  if (typeof account !== "string" || !scope.accounts.has(account)) return reject("account");
  const region = env.region;
  if (typeof region !== "string" || !scope.regions.has(region)) return reject("region");
  if (detail.result !== "SUCCESS") return reject("result");
  const action = detail["action-type"];
  if (action !== "PUSH" && action !== "DELETE") return reject("action");
  const repository = detail["repository-name"];
  if (!isEcrRepositoryName(repository)) return reject("repository");
  const digest = detail["image-digest"];
  if (!isImageDigest(digest)) return reject("digest");
  return { ok: true, event: { account, region, repository, digest, action } };
}

export interface PushPlan {
  // Repository name to the digests pushed since the last drain.
  repositories: Map<string, Set<string>>;
  // Digests deleted since the last drain (a deleted image is not read).
  deleted: Map<string, Set<string>>;
  // True when a bound cut the plan: the daily sweep reconciles what it left out.
  overflow: boolean;
}

interface Pending {
  pushed: Map<string, Set<string>>;
  deleted: Map<string, Set<string>>;
  overflow: boolean;
}

// Pushes gathered between two ticks, per account and region. Single-threaded by construction (the tick drains it).
export class EcrPushLedger {
  readonly #pending = new Map<string, Pending>();

  add(e: EcrImageEvent): void {
    const key = `${e.account}\u0000${e.region}`;
    const p = this.#pending.get(key) ?? { pushed: new Map(), deleted: new Map(), overflow: false };
    this.#pending.set(key, p);
    if (e.action === "DELETE") {
      p.pushed.get(e.repository)?.delete(e.digest);
      const set = p.deleted.get(e.repository) ?? new Set<string>();
      if (set.size < ECR_PUSH_LIMITS.digestsPerRepository) set.add(e.digest);
      p.deleted.set(e.repository, set);
      return;
    }
    p.deleted.get(e.repository)?.delete(e.digest);
    let set = p.pushed.get(e.repository);
    if (set === undefined) {
      if (p.pushed.size >= ECR_PUSH_LIMITS.repositories) {
        p.overflow = true;
        return;
      }
      set = new Set();
      p.pushed.set(e.repository, set);
    }
    if (set.has(e.digest)) return;
    if (set.size >= ECR_PUSH_LIMITS.digestsPerRepository) {
      p.overflow = true;
      return;
    }
    set.add(e.digest);
  }

  drain(account: string, region: string): PushPlan {
    const key = `${account}\u0000${region}`;
    const p = this.#pending.get(key);
    this.#pending.delete(key);
    if (p === undefined) return { repositories: new Map(), deleted: new Map(), overflow: false };
    return { repositories: p.pushed, deleted: p.deleted, overflow: p.overflow };
  }
}
