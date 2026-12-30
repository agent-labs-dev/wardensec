// The Uninstall sections' reads, drawn in Install › Uninstall; GET /uninstall redirects there
// (pages/install.ts). Each read that fails is "not read", never an empty answer.

import { lockRowFor } from "../../authority/kernel/kinds/index.js";
import { quorumNeed } from "../../authority/kernel/quorum.js";
import { soloLockSeconds } from "../../authority/kernel/solo.js";
import { stackSetOf } from "../../footprint/expected.js";
import {
  defendExecutorsAbsent,
  defendStacksAbsent,
  neverEnabledDefend,
  planHolds,
} from "../../footprint/plan-holds.js";
import { readProgress } from "../../footprint/uninstall-progress.js";
import { bootstrapCloseSentence } from "../../gate/bootstrap-close-observation.js";
import { errorInfo } from "../../obs/errors.js";
import { AUTHORITY_DRAFT_FORM, decisionCensus } from "../authority/draft.js";
import { readCauseOf } from "../model/read-model.js";
import { heldRows } from "../model/singles-held.js";
import type { Read, UninstallView } from "../pages/uninstall.js";
import type { RequestContext } from "../types.js";
import { defendHeld } from "./defend.js";
import { readFootprint } from "./footprint.js";

const unread = { kind: "unread" } as const;
const read = <T>(value: T): Read<T> => ({ kind: "read", value });

type What = "authority" | "defend_live" | "uninstall_progress" | "uninstall_stack_inventory";

// A read that threw: told apart from a null answer, so a failed read is never drawn as "nothing there".
const FAILED: unique symbol = Symbol("read failed");

async function attempt<T>(
  ctx: RequestContext,
  what: What,
  f: () => Promise<T>,
  failure?: (reason: string) => void,
): Promise<T | typeof FAILED> {
  try {
    return await f();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: what, error: errorInfo(e) });
    const cause = readCauseOf(e);
    const throttled =
      e instanceof Error &&
      /^(Throttling(Exception)?|TooManyRequestsException)$/.test(e.name === "Error" ? e.message : e.name);
    failure?.(throttled ? "throttled" : cause === "unavailable" ? "request failed" : cause);
    return FAILED;
  }
}
const orNull = <T>(v: T | typeof FAILED): T | null => (v === FAILED ? null : v);

export async function readUninstall(
  ctx: RequestContext,
  deployment: { readonly kind: string; readonly stacks?: string } | null = null,
): Promise<UninstallView> {
  const now_ms = ctx.now.getTime();
  const fp = await readFootprint(ctx);
  const a = ctx.deps.authority;
  const state = a === undefined ? null : orNull(await attempt(ctx, "authority", () => a.fold()));
  const u = ctx.deps.uninstall;
  const readStacks = u?.independentTargets;
  const checkedStacks =
    state !== null && readStacks !== undefined
      ? orNull(await attempt(ctx, "uninstall_stack_inventory", () => readStacks(state, now_ms)))
      : null;
  // An inventory found on a listing cut short may be an older one: removal neither plans on it nor shows it as current.
  const current = fp.kind === "inventory" && fp.inventory.inventory_listing_gap === undefined ? fp.inventory : null;
  let holdsFailure: string | undefined;
  let progressFailure: string | undefined;
  const inventory: UninstallView["inventory"] =
    fp.kind === "unread" || (fp.kind === "inventory" && current === null) ? unread : read(current);
  const neverEnabled = state !== null && neverEnabledDefend(state);
  const otherDefend =
    fp.kind === "inventory" &&
    fp.inventory.rows.some(
      ({ origin }) =>
        origin === "stack:wardensec-member-defend" ||
        stackSetOf(origin.slice("stack:".length)) === "wardensec-member-defend" ||
        origin.startsWith("stack:wardensec-defend-cluster-") ||
        origin.startsWith("defend:"),
    );
  const stackPresent =
    (checkedStacks !== null && !defendStacksAbsent(checkedStacks.targets)) ||
    otherDefend ||
    (fp.kind === "inventory" && fp.inventory.rows.some((row) => row.origin === "stack:wardensec-defend"));
  // A verified single-account preview independently reads both stacks. It can settle a missing
  // deployment observation, but cannot overrule evidence that Defend is present.
  const previewAbsent =
    checkedStacks?.singleAccount === true &&
    (deployment === null ||
      (deployment.stacks === undefined &&
        (deployment.kind === "read_failed" ||
          (deployment.kind === "verifying" &&
            state?.decisions?.some(
              (d) =>
                d.kind === "defend.enable" && d.status === "applied" && d.defend_preparation_expires_ms !== undefined,
            )))));
  const absent = neverEnabled && !stackPresent && (deployment?.kind === "absent" || previewAbsent);
  const prepared =
    neverEnabled &&
    !otherDefend &&
    checkedStacks?.defendStage === "prepare" &&
    checkedStacks.issued_ms <= now_ms &&
    checkedStacks.expires_ms >= now_ms &&
    !!checkedStacks.targets["wardensec-defend"] &&
    defendExecutorsAbsent(checkedStacks.targets) &&
    /^(CREATE|UPDATE)_COMPLETE$/.test(checkedStacks.statuses["wardensec-defend"] ?? "") &&
    (deployment === null ||
      ((deployment.stacks === undefined || deployment.stacks === "partial") &&
        ["partial", "verifying", "read_failed"].includes(deployment.kind)));
  const holds =
    absent || prepared
      ? { on: false, live_items: 0 }
      : u === undefined
        ? null
        : orNull(
            await attempt(
              ctx,
              "defend_live",
              () => planHolds(state, stackPresent || deployment !== null ? null : current, () => u.defendLive()),
              (reason) => {
                holdsFailure = reason;
              },
            ),
          );
  let progressWarning: string | undefined;
  const raw =
    u === undefined
      ? FAILED
      : await attempt(
          ctx,
          "uninstall_progress",
          () =>
            u.progress((note) => {
              progressWarning = note;
            }),
          (reason) => {
            progressFailure = reason;
          },
        );
  // Unread when there is no reader or the read threw; read(null) only when the reader answered "none started".
  let progress: UninstallView["progress"] = unread;
  if (raw === null && !progressWarning) progress = read(null);
  else if (raw !== FAILED && raw !== undefined) {
    const p = readProgress(raw);
    progress = p === null ? unread : read(p);
  }
  const keeper = a !== undefined && state !== null && a.keeperOf(ctx.identity, state) !== null;
  const held = holds !== null && holds.live_items > 0 ? await defendHeld(ctx, "all") : null;
  // Unfounded only from a clean awaiting-genesis fold; a degraded or failed fold is unread, never unfounded.
  const genesis: UninstallView["genesis"] =
    state === null || state.degraded !== null
      ? unread
      : read(state.status === "awaiting_genesis" ? "unfounded" : "founded");
  // The close runs after the first signature; this console holds only its refusal observation, so a quiet read is
  // "still pending", never "verified".
  let bootstrapClose: UninstallView["bootstrapClose"] = "unread";
  let bootstrapCloseRefusal: string | undefined;
  if (ctx.deps.bootstrapCloseRefusal !== undefined) {
    try {
      const refusal = await ctx.deps.bootstrapCloseRefusal();
      bootstrapClose = "pending";
      if (refusal !== null) bootstrapCloseRefusal = bootstrapCloseSentence(refusal);
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "bootstrap_close_refusal", error: errorInfo(e) });
    }
  }
  const kind = "install.decommission";
  const need =
    state?.status === "folded" && state.degraded === null && state.roster
      ? quorumNeed(kind, "root", decisionCensus(state, kind, "root"), state.quorums)
      : null;
  return {
    ...(need?.available
      ? {
          approval: {
            count: need.need,
            wait: need.solo
              ? soloLockSeconds(lockRowFor(kind, "root"), state?.policy["assurance.solo_locks"] ?? null)
              : 0,
          },
        }
      : {}),
    genesis,
    bootstrapClose,
    ...(bootstrapCloseRefusal === undefined ? {} : { bootstrapCloseRefusal }),
    defendNeverEnabled: state !== null && holds !== null && holds.live_items === 0 && neverEnabledDefend(state),
    installId: fp.kind === "inventory" ? fp.inventory.install_id : null,
    inventory,
    ...(checkedStacks !== null ? { stackPreview: checkedStacks } : {}),
    defend: holds === null ? unread : read(holds),
    ...(held === null ? {} : { held: heldRows(held, now_ms) }),
    decommissions: state === null ? unread : read(state.install_records.decommissions),
    // The gate and the terminal hold a decommission to the adopted release (verifier/removal.ts), which can be ahead
    // of the release this console's pod runs when a newer chart has not applied.
    release_sha256: state?.trust.adopted?.release_sha256 ?? null,
    progress,
    ...(holdsFailure && { holdsFailure }),
    ...(progressFailure && { progressFailure }),
    ...(progressWarning && { progressWarning }),
    draft_intent: keeper ? ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, now_ms) : null,
    now_ms,
  };
}
