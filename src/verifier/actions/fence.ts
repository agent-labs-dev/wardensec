import { createHash } from "node:crypto";
import { parseUnknown } from "../../json/parse.js";

/** The hold tag a fence's first step sets, valued with the act's `act12`. */
export const FENCE_TAG = "wardensec-fenced";
export const FENCE_POLICY_LOGICAL_ID = "FenceDenyPolicy";
export const FENCE_POLICY_KIND = "AWS::IAM::ManagedPolicy";
export const FENCE_POLICY_NAME = "Wardensec-Defend-Fence";
export const FENCE_POLICY_PATH = `wardensec/${FENCE_POLICY_NAME}`;
/** The per-account fence writer's function name (wardensec-member-defend.yaml). */
export const FENCE_WRITER_FUNCTION = "wardensec-fence-writer";
/** The alias the act role invokes: the version AWS published only for the release's code hash. */
export const FENCE_WRITER_ALIAS = "live";
export const FENCE_RECOVERY_ALIAS = "recovery";
export const FENCE_READY_ALIAS = "ready";
export const FENCE_RECOVERY_TAG = "wardensec-fence-removing";
export const FENCE_PROTOCOL = "managed-fence-v1";

/** The single account-local policy created by the administrator template. */
export function fencePolicyArn(principal: string, install: string): string {
  return `${principal.split(":", 5).join(":")}:policy/${FENCE_POLICY_PATH}-${install}`;
}

function v4(text: string): string | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  for (const p of parts) if (!/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255) return null;
  return text;
}

/** Eight 16-bit groups of a plain IPv6 address (no embedded IPv4, no zone), or null. */
function groups6(text: string): number[] | null {
  if (!/^[0-9a-f:]{2,39}$/.test(text)) return null;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const side = (s: string): number[] | null => {
    if (s === "") return [];
    const out: number[] = [];
    for (const g of s.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };
  const head = side(halves[0] ?? "");
  const tail = halves.length === 2 ? side(halves[1] ?? "") : [];
  if (head === null || tail === null) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const fill = 8 - head.length - tail.length;
  return fill >= 1 ? [...head, ...new Array<number>(fill).fill(0), ...tail] : null;
}

/** RFC 5952: lowercase, no leading zeros, the first longest run of two or more zero groups as `::`. */
function render6(g: readonly number[]): string {
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (xs: readonly number[]) => xs.map((x) => x.toString(16)).join(":");
  if (best < 0) return hex(g);
  return `${hex(g.slice(0, best))}::${hex(g.slice(best + bestLen))}`;
}

/** Compare WAF's expanded IPv6 spelling without relaxing the signed single-host grammar. */
export function canonicalCidr(value: string): string {
  const match = /^([0-9a-fA-F:]{2,39})\/(0|[1-9][0-9]{0,2})$/.exec(value);
  if (!match || Number(match[2]) > 128) return value;
  const groups = groups6(String(match[1]).toLowerCase());
  return groups ? `${render6(groups)}/${match[2]}` : value;
}

/** The address as the fence writes it (`/32` or `/128`, canonical), or null when it is not one host. */
export function canonicalHost(v: unknown): string | null {
  if (typeof v !== "string" || v.length > 43) return null;
  const slash = v.lastIndexOf("/");
  if (slash < 0) return null;
  const addr = v.slice(0, slash);
  const len = v.slice(slash + 1);
  if (len === "32") return v4(addr) === null ? null : v;
  if (len !== "128") return null;
  const g = groups6(addr);
  if (g === null) return null;
  const c = `${render6(g)}/128`;
  return c === v ? c : null;
}

/** The fence's default box: the role's longest session plus five minutes, at least an hour, at most 72. */
export function fenceBoxSeconds(max_session_s: number | null): number {
  const base = Number.isSafeInteger(max_session_s) && (max_session_s as number) > 0 ? (max_session_s as number) : 0;
  return Math.min(72 * 3600, Math.max(3600, base + 300));
}

/** Read the complete attachment list before deciding that a policy is absent. */
export async function hasFenceAttachment(
  list: (token: string | null) => Promise<{
    readonly items: readonly { readonly policyArn: string }[];
    readonly next: string | null;
  }>,
  policyArn: string,
): Promise<boolean> {
  let marker: string | null = null;
  for (let page = 0; page < 50; page++) {
    const result = await list(marker);
    if (result.items.some((policy) => policy.policyArn === policyArn)) return true;
    if (result.next === null) return false;
    marker = result.next;
  }
  throw new Error("principal policy listing incomplete");
}

export const FENCE_DOCUMENT = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Deny", Action: "*", Resource: "*" }],
} as const;

const digest = (document: unknown) => createHash("sha256").update(JSON.stringify(document)).digest("hex");
export const FENCE_DOCUMENT_SHA256 = digest(FENCE_DOCUMENT);

export interface FencePolicyReader {
  getPolicy(policyArn: string): Promise<{ readonly defaultVersionId: string }>;
  getPolicyVersion(policyArn: string, versionId: string): Promise<{ readonly document: string }>;
}

/** Validate the default policy version rather than trusting the attachment name alone. */
export async function readsAsFencePolicy(iam: FencePolicyReader, policyArn: string): Promise<boolean> {
  const { defaultVersionId } = await iam.getPolicy(policyArn);
  const { document } = await iam.getPolicyVersion(policyArn, defaultVersionId);
  let parsed: typeof FENCE_DOCUMENT | null;
  try {
    parsed = parseUnknown(document) as typeof FENCE_DOCUMENT | null;
  } catch {
    return false;
  }
  const statement = parsed?.Statement;
  const deny = Array.isArray(statement) && statement.length === 1 ? statement[0] : null;
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    !Object.hasOwn(parsed, "Version") ||
    Object.keys(parsed).length !== 2 ||
    typeof deny !== "object" ||
    deny === null ||
    !Object.hasOwn(deny, "Effect") ||
    !Object.hasOwn(deny, "Action") ||
    !Object.hasOwn(deny, "Resource") ||
    Object.keys(deny).length !== 3
  )
    return false;
  const observed = {
    Version: parsed.Version,
    Statement: [{ Effect: deny.Effect, Action: deny.Action, Resource: deny.Resource }],
  };
  return digest(observed) === FENCE_DOCUMENT_SHA256;
}
