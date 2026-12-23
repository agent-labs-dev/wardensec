import { defendConfig } from "../../authority/kernel/defend-on.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { StandingOrder } from "../../authority/kernel/kinds/order.js";
import { type CreatorHistoryStatus, readCreatorHistoryStatus } from "../../defend/creation-history-status.js";
import { statePrefix } from "../../model/manifest.js";
import {
  BASELINE_DAYS,
  DAY_MS,
  dayName,
  dayStart,
  HISTORY_MAX_BYTES,
  HOUR_MS,
} from "../../rules/clauses/creation-history.js";
import { historyScopeSince } from "../../rules/clauses/creation-history-scope.js";
import { DIGEST_INDEX_SUFFIX, parseDigest } from "../../rules/clauses/creator-digest.js";
import { listingFailureWords } from "../../state/s3.js";
import { INDEX_ROOT } from "../../verifier/intake/event-index.js";
import { digestKey } from "../../verifier/standing/night-baseline.js";
import { resolveTemplate, usesEventHistory } from "../../verifier/standing/templates.js";
import type { RequestContext } from "../types.js";

type HistorySource = "AWS event history" | "live intake";
export type HistoryLine = Pick<
  CreatorHistoryStatus,
  "account" | "state" | "readyThrough" | "missingDays" | "reason"
> & {
  readonly source: HistorySource;
  readonly listingWarnings?: string[];
};

export function creatorHistorySource(order: StandingOrder): HistorySource | null {
  if (order.subtype === "night_watch") return "live intake";
  const template = resolveTemplate(order.template);
  return template.ok && usesEventHistory(template.template) ? "AWS event history" : null;
}

async function liveStatus(ctx: RequestContext, root: string, now: number) {
  const days: number[] = [];
  const warnings = new Map<number, string>();
  for (let day = dayStart(now - BASELINE_DAYS * DAY_MS - 900_000); day <= now; day += DAY_MS) days.push(day);
  const results = await Promise.all(
    days.map(async (day) => {
      try {
        const name = dayName(day);
        const bytes = await ctx.deps.store.state.getBytes(root + digestKey(name), 4 * 1024 * 1024);
        if (bytes === null) return "missing";
        const digest = parseDigest(Buffer.from(bytes).toString("utf8"), name);
        if (digest === null) return "unavailable";
        const dir = `${root}${INDEX_ROOT}${name.replaceAll("-", "/")}/`;
        const listed = await ctx.deps.store.state.listKeys(dir, { maxPages: 10, keepPartial: true });
        if (!listed.complete)
          warnings.set(day, `${name} ${listed.failure ? listingFailureWords(listed.failure) : "Listing incomplete."}`);
        const unfolded = listed.keys
          .map((key) => key.slice(dir.length))
          .some((key) => DIGEST_INDEX_SUFFIX.test(key) && !digest.folded.has(key));
        if (!digest.complete || unfolded) return "gap";
        return listed.complete ? "ready" : "unavailable";
      } catch {
        return "unavailable";
      }
    }),
  );
  const first = results.findIndex((r) => r !== "ready");
  const missingDays = days.filter((_, index) => results[index] !== "ready");
  const contiguousEnd = first < 0 ? now : (days[first] ?? now);
  const state = results.includes("unavailable")
    ? "unavailable"
    : results.includes("gap")
      ? "gap"
      : missingDays.length > 0
        ? "loading"
        : "ready";
  return {
    state,
    ...(warnings.size && { listingWarnings: days.flatMap((day) => warnings.get(day) ?? []) }),
    readyThrough: first === 0 ? null : Math.min(now - HOUR_MS, contiguousEnd),
    missingDays,
  } as const;
}

export async function creatorHistoryLines(
  ctx: RequestContext,
  state: FoldState,
  accounts: readonly string[],
  source: HistorySource,
): Promise<HistoryLine[]> {
  if (accounts.length === 0) return [];
  const config = defendConfig(state);
  const unavailable = (account: string): HistoryLine => ({
    account,
    source,
    state: "unavailable",
    readyThrough: null,
    missingDays: [],
  });
  if (config === null || state.degraded !== null) return accounts.map(unavailable);
  const root = `${statePrefix(ctx.deps.store.state.scope)}/`;
  const now = ctx.now.getTime();
  const { scope } = config;
  if (source === "live intake") {
    const status = await liveStatus(ctx, root, now);
    return accounts.map((account) =>
      scope.accounts.includes(account) ? { ...status, account, source } : unavailable(account),
    );
  }
  const get = async (key: string) => {
    const bytes = await ctx.deps.store.state.getBytes(root + key, HISTORY_MAX_BYTES);
    return bytes === null ? null : Buffer.from(bytes).toString("utf8");
  };
  const since = historyScopeSince(state, config, now);
  const lines: HistoryLine[] = [];
  for (let offset = 0; offset < accounts.length; offset += 4) {
    const batch = accounts.slice(offset, offset + 4);
    lines.push(
      ...(await Promise.all(
        batch.map(async (account) =>
          scope.accounts.includes(account)
            ? { ...(await readCreatorHistoryStatus(get, account, now, since)), source }
            : unavailable(account),
        ),
      )),
    );
  }
  return lines;
}
