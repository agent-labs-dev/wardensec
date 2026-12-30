import { z } from "zod";
import type { FieldPolicy } from "../../fieldpolicy/index.js";
import { AbortedError } from "../../model/aborted.js";
import {
  AccountId,
  ApiName,
  AssetClass,
  addIssue,
  ClusterName,
  type EvidenceKind,
  EvidenceKind as EvidenceKindSchema,
  EvidenceSource,
  FieldPath,
  Fingerprint,
  IsoDateTime,
  JsonValue,
  PosInt,
  Region,
  Sha256Hex,
  Token,
} from "../../model/index.js";
import type { Clock } from "../aws/clock.js";
import type { K8sTransport, SharedBytes } from "./client.js";

// What the resident collector hands to the normaliser (stage 2 → 3): one item per observed object with the field policy
// already applied.

export const MAX_UNTRUSTED_CHARS = 1024;

export const K8S_KINDS = EvidenceKindSchema.options.filter((k) => k.startsWith("k8s."));
export type K8sKind = Extract<EvidenceKind, `k8s.${string}`>;
const K8sKindSchema = EvidenceKindSchema.refine((k) => k.startsWith("k8s."), "expected a k8s.* evidence kind");

// Untrusted paths that could only be a content-bearing value are refused: `.value` outside labels/selectors/taints,
// anything under data/binary_data/string_data.
const LABEL_LIKE = /(labels|selector|match_labels|match_expressions|taints|tolerations|annotations\[[0-9]+\]\.key)/;
const CONTENT_PATH = /(^|\.)(data|binary_data|string_data)(\[|\.|$)/;
export function isContentBearingPath(path: string): boolean {
  if (CONTENT_PATH.test(path)) return true;
  if (/\.value$/.test(path) && !LABEL_LIKE.test(path)) return true;
  return /annotations\[[0-9]+\]\.value$/.test(path);
}

function tokensOnly(v: unknown, path: string[], issues: string[]): void {
  if (typeof v === "string") {
    if (!Token.safeParse(v).success) issues.push(path.join("."));
  } else if (Array.isArray(v)) {
    v.forEach((x, i) => {
      tokensOnly(x, [...path, `[${i}]`], issues);
    });
  } else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) tokensOnly(x, [...path, k], issues);
  }
}

export const K8sItem = z
  .strictObject({
    kind: K8sKindSchema,
    api: ApiName,
    page: PosInt,
    response_sha256: Sha256Hex,
    request: EvidenceSource.shape.request,
    resource_type: Token,
    // "<cluster>/<Kind>/<namespace>/<name>" (cluster-scoped: no namespace segment); keyed-hashed by the normaliser.
    stable_id: z.string().min(1).max(512),
    observed_at: IsoDateTime,
    material: z.record(z.string(), JsonValue),
    volatile: z.record(z.string(), JsonValue),
    untrusted: z.record(FieldPath, z.string().max(MAX_UNTRUSTED_CHARS)),
    fingerprints: z.record(FieldPath, Fingerprint),
    asset_class: AssetClass,
  })
  .check((ctx) => {
    const item = ctx.value;
    for (const p of Object.keys(item.untrusted)) {
      if (isContentBearingPath(p))
        addIssue(ctx, ["untrusted", p], "a content-bearing path may only carry a fingerprint");
    }
    const bad: string[] = [];
    tokensOnly(item.material, ["material"], bad);
    tokensOnly(item.volatile, ["volatile"], bad);
    for (const p of bad) addIssue(ctx, p.split("."), "material/volatile strings must be enum-like tokens");
  });
export type K8sItem = z.infer<typeof K8sItem>;

export interface K8sScope {
  account: AccountId;
  region: Region;
  cluster: ClusterName;
}
export const K8sScope = z.strictObject({ account: AccountId, region: Region, cluster: ClusterName });

// Warden's own objects: what self-check fingerprints and what the binding enumeration keys on.
export interface K8sSelf {
  namespace: string;
  service_account: string;
  cluster_role: string;
  cluster_role_binding: string;
  vap: string;
}
export const DEFAULT_SELF: Readonly<K8sSelf> = {
  namespace: "wardensec",
  service_account: "wardensec",
  cluster_role: "wardensec-reader",
  cluster_role_binding: "wardensec-reader",
  vap: "wardensec-guard",
};

export interface K8sBudget {
  // budget.bytes_per_collector: response bytes across every list of this run but the ConfigMaps', which have the same
  // amount again to themselves.
  bytes: number;
  // wall budget for the whole k8s stage.
  wall_ms: number;
  // limit=500 per page.
  page_limit: number;
}
export const DEFAULT_BUDGET: Readonly<K8sBudget> = { bytes: 200 * 1024 * 1024, wall_ms: 45_000, page_limit: 500 };

// The console's two target groups (install), when console.edge names them.
export interface EdgeBindingPins {
  console_arn: string | null;
  signer_arn: string | null;
  // The console's namespace, wardensec (the instance id, a constant): the one place the two pinned bindings may live.
  namespace: string;
}

export interface K8sCollectorOptions {
  transport: K8sTransport;
  policy: FieldPolicy;
  scope: K8sScope;
  // Lists elbv2.k8s.aws TargetGroupBindings against these pins; absent, nothing is listed.
  edge_bindings?: EdgeBindingPins;
  // Overrides the transport's own mounted CA; only an offline replay of a captured cluster needs it.
  cluster_ca?: string;
  self?: Partial<K8sSelf>;
  crd_groups?: readonly string[];
  security_relevant_crd_groups?: readonly string[];
  budget?: Partial<K8sBudget>;
  now?: () => Date;
  clock?: Pick<Clock, "sleep">;
  emit: (item: K8sItem) => void;
  signal?: AbortSignal;
}

// Counted, never quoted (receipt errors).
export interface K8sError {
  api: ApiName;
  code: string;
  count: number;
}

export interface ListStats {
  api: ApiName;
  pages: number;
  items: number;
  bytes: number;
  api_calls: number;
  exhausted: boolean;
  // Records dropped by the field policy (stage 3): each one is PARTIAL(FieldPolicy) on the receipt.
  dropped: number;
  // The stable ids of the first records whose item was refused, for the run to log as hashes: estate names, so never on
  // the receipt.
  dropped_ids: string[];
  // Records dropped because the API served a shape this build does not accept — counted apart because the two are
  // different facts about the run and the receipt must not report one as the other.
  malformed: number;
  errors: K8sError[];
  // Why the list stopped short of exhaustion, when it did.
  capped?: "ByteBudget" | "PaginationIncomplete" | "Timeout" | "AccessDenied" | "NotFound" | "ApiError";
  // An optional API group that the cluster does not serve (404).
  absent?: boolean;
}

export const DROPPED_IDS_MAX = 20;

export function emptyStats(api: ApiName): ListStats {
  return {
    api,
    pages: 0,
    items: 0,
    bytes: 0,
    api_calls: 0,
    exhausted: true,
    dropped: 0,
    dropped_ids: [],
    malformed: 0,
    errors: [],
  };
}

export function countError(errors: K8sError[], api: ApiName, code: string): void {
  const existing = errors.find((e) => e.api === api && e.code === code);
  if (existing !== undefined) existing.count += 1;
  else errors.push({ api, code, count: 1 });
}

// Shared per-run byte budget. Each request holds the bytes it may take before it leaves and settles what it took, so
// requests side by side never take more than the limit together.
export class ByteBudget implements SharedBytes {
  used = 0;
  #held = 0;
  readonly #waiting = new Set<() => void>();
  constructor(readonly limit: number) {}

  async reserve(most: number, signal?: AbortSignal): Promise<number> {
    // What a request ahead leaves unused comes back, so a short allowance is given only when none is out.
    while (this.#held > 0 && !this.spent && this.limit - this.used - this.#held < most) {
      if (signal?.aborted) throw new AbortedError();
      await this.#settled(signal);
    }
    const held = Math.max(0, Math.min(most, this.limit - this.used - this.#held));
    this.#held += held;
    return held;
  }

  settle(held: number, used: number): void {
    this.#held -= held;
    this.used += used;
    for (const wake of [...this.#waiting]) wake();
  }

  /** Resolves at the next settlement, or at the abort. */
  #settled(signal: AbortSignal | undefined): Promise<void> {
    return new Promise((resolve) => {
      const wake = (): void => {
        this.#waiting.delete(wake);
        signal?.removeEventListener("abort", wake);
        resolve();
      };
      this.#waiting.add(wake);
      signal?.addEventListener("abort", wake, { once: true });
    });
  }

  get exhausted(): boolean {
    return this.used > this.limit;
  }
  get spent(): boolean {
    return this.used >= this.limit;
  }
}
