import type { z } from "zod";
import { type FieldPolicy, FieldPolicyError } from "../../fieldpolicy/index.js";
import type { ApiName, AssetClass, IsoDateTime, Sha256Hex } from "../../model/index.js";
import type { Clock } from "../aws/clock.js";
import { K8sByteBudgetError, type K8sTransport, listAll, type RetryOptions } from "./client.js";
import type { Reduction } from "./meta.js";
import {
  type ByteBudget,
  countError,
  DROPPED_IDS_MAX,
  emptyStats,
  K8sItem,
  type K8sKind,
  type K8sScope,
  type K8sSelf,
  type ListStats,
} from "./types.js";

// One list → parse → reduce → validate → emit pipeline for every kind.

export interface RunCtx {
  transport: K8sTransport;
  policy: FieldPolicy;
  scope: K8sScope;
  self: K8sSelf;
  // The kubelet-mounted cluster CA, or nothing when this run has no mount.
  cluster_ca: string | undefined;
  budget: ByteBudget;
  page_limit: number;
  // The waits between retried requests; the system clock when absent.
  clock?: Pick<Clock, "sleep">;
  // What the stage's own wall has left.
  remaining_ms?: () => number;
  signal: AbortSignal;
  now: () => Date;
  emit: (item: K8sItem) => void;
}

export interface PageCtx {
  page: number;
  limit?: number;
  sha256: Sha256Hex;
  observed_at: IsoDateTime;
}

export interface KindSpec<T> {
  kind: K8sKind;
  api: ApiName;
  path: string;
  schema: z.ZodType<T>;
  // Optional groups (CRDs): a 404 to the first page is absence, not an error.
  optional?: boolean;
  // Items to emit for one object; nothing to skip it. A reducer may also keep state and flush in `finish`.
  reduce(obj: T, page: PageCtx, ctx: RunCtx): ItemDraft | ItemDraft[] | undefined;
  finish?(ctx: RunCtx, page: PageCtx | undefined): ItemDraft[];
}

export interface ItemDraft extends Reduction {
  kind: K8sKind;
  resource_type: string;
  stable_id: string;
  asset_class?: AssetClass;
}

export function buildItem(spec: Pick<KindSpec<unknown>, "api">, page: PageCtx, ctx: RunCtx, d: ItemDraft): K8sItem {
  return K8sItem.parse({
    kind: d.kind,
    api: spec.api,
    page: page.page,
    response_sha256: page.sha256,
    request: { limit: page.limit ?? ctx.page_limit },
    resource_type: d.resource_type,
    stable_id: d.stable_id,
    observed_at: page.observed_at,
    material: d.material,
    volatile: d.volatile,
    untrusted: d.untrusted,
    fingerprints: d.fingerprints,
    asset_class: d.asset_class ?? "none",
  });
}

function emitDrafts(spec: KindSpec<unknown>, page: PageCtx, ctx: RunCtx, drafts: ItemDraft[], stats: ListStats): void {
  for (const d of drafts) {
    try {
      ctx.emit(buildItem(spec, page, ctx, d));
    } catch {
      stats.dropped += 1;
      countError(stats.errors, spec.api, "InvalidItem");
      if (stats.dropped_ids.length < DROPPED_IDS_MAX) stats.dropped_ids.push(d.stable_id);
    }
  }
}

function isAbort(e: unknown): boolean {
  return e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError");
}

/** How a list or a single read of this run is asked again, each request and its bytes counted on `stats` as they come. */
export function retryOf(ctx: RunCtx, stats: ListStats): RetryOptions {
  return {
    clock: ctx.clock,
    remainingMs: ctx.remaining_ms,
    onRequest: () => {
      stats.api_calls += 1;
    },
    budget: ctx.budget,
    onBytes: (bytes) => {
      stats.bytes += bytes;
      if (ctx.budget.exhausted) stats.capped = "ByteBudget";
    },
  };
}

export async function collectKind<T>(spec: KindSpec<T>, ctx: RunCtx): Promise<ListStats> {
  const stats = emptyStats(spec.api);
  const generic: KindSpec<unknown> = spec;
  let last: PageCtx | undefined;
  try {
    const outcome = await listAll(ctx.transport, spec.path, {
      limit: ctx.page_limit,
      signal: ctx.signal,
      ...retryOf(ctx, stats),
      onPage: (p) => {
        const page: PageCtx = {
          page: p.page,
          limit: p.limit,
          sha256: p.sha256,
          observed_at: ctx.now().toISOString(),
        };
        last = page;
        // Counted as they arrive, so a later page that fails takes nothing back.
        stats.pages += 1;
        stats.items += p.items.length;
        if (stats.capped !== undefined) return false;
        for (const raw of p.items) {
          const parsed = spec.schema.safeParse(raw);
          if (!parsed.success) {
            stats.malformed += 1;
            countError(stats.errors, spec.api, "MalformedItem");
            continue;
          }
          let drafts: ItemDraft | ItemDraft[] | undefined;
          try {
            drafts = spec.reduce(parsed.data, page, ctx);
          } catch (e) {
            stats.dropped += 1;
            countError(stats.errors, spec.api, e instanceof FieldPolicyError ? "FieldPolicy" : "ReduceError");
            continue;
          }
          if (drafts === undefined) continue;
          emitDrafts(generic, page, ctx, Array.isArray(drafts) ? drafts : [drafts], stats);
        }
        return true;
      },
    });
    stats.exhausted = outcome.exhausted;
    const e = outcome.error;
    if (e !== undefined) {
      if (e.status === 404 && spec.optional === true && outcome.pages === 0) {
        stats.exhausted = true;
        stats.absent = true;
      } else {
        countError(stats.errors, spec.api, e.status === 401 || e.status === 403 ? "Forbidden" : e.reason);
        if (e.status === 401 || e.status === 403) stats.capped = "AccessDenied";
        else if (e.status === 404) stats.capped = "NotFound";
        else stats.capped = "ApiError";
      }
    } else if (!outcome.exhausted && stats.capped === undefined) stats.capped = "PaginationIncomplete";
  } catch (e) {
    stats.exhausted = false;
    if (e instanceof K8sByteBudgetError) {
      stats.capped = "ByteBudget";
      countError(stats.errors, spec.api, "ByteBudget");
    } else if (isAbort(e)) {
      stats.capped = "Timeout";
      countError(stats.errors, spec.api, "Timeout");
    } else {
      stats.capped = "ApiError";
      countError(stats.errors, spec.api, e instanceof Error ? e.name : "Error");
    }
  }
  if (spec.finish !== undefined && stats.capped !== "AccessDenied") {
    try {
      const page = last ?? { page: 1, sha256: "0".repeat(64), observed_at: ctx.now().toISOString() };
      emitDrafts(generic, page, ctx, spec.finish(ctx, last), stats);
    } catch (e) {
      stats.dropped += 1;
      countError(stats.errors, spec.api, e instanceof FieldPolicyError ? "FieldPolicy" : "ReduceError");
    }
  }
  return stats;
}
