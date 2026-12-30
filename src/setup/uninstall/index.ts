import type { FoldState } from "../../authority/kernel/fold.js";
import { UNINSTALL_WORDS } from "../../console/words/uninstall.js";
import { REMOVAL_STACK_MISMATCH, RemovalStackMismatch } from "../../install/removal-stack-binding.js";
// The uninstall command tree: `warden uninstall`, run under the account administrator's own
// session in the launcher's admin tree, on the estate's adopted release only.

import type { InstallInventory } from "../../footprint/record.js";
import type { TrailChoice, TrailFacts } from "../../footprint/survivors.js";
import {
  type DefendHolds,
  holdInstructions,
  kubernetesEvidenceNote,
  staysText,
  type UninstallPlanInput,
  uninstallPlan,
  uninstallPlanText,
  type ValidationRecord,
} from "../../footprint/uninstall-plan.js";
import { DEFEND_EMPTY } from "../../footprint/uninstall-words.js";
import type { RemovalTargets } from "../../install/removal-target.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { WaitSession } from "../session-renew.js";
import { SharedEvidenceError, sharedProblem } from "../shared-baseline.js";
import { signedRemovalSentence, UNINSTALL_KUBERNETES_UNREAD } from "../uninstall-words.js";
import { confirmUninstall, executeUninstall, type UninstallCode, type UninstallPorts } from "./execute.js";
import { removalCommand, renderRemovalReport } from "./read-report.js";
import type { SessionStop } from "./session-end.js";

export const UNINSTALL_COMMAND = "warden uninstall";

export type RemovalState = "none" | "waiting" | "scheduled" | "in_force" | "ended";
export interface RemovalStatus {
  readonly state: RemovalState;
  readonly effective_at_ms: number | null;
}

const HOUR_MS = 3_600_000;
export const WAIT_UNSIGNED_MS = 24 * HOUR_MS;
/** A generous horizon after the signature first shows: the 1-hour solo wait ends long before it, and the run exits as soon as the removal is in force. */
export const WAIT_SIGNED_MS = 73 * HOUR_MS;
export const WAIT_POLL_MS = 60_000;
export const WAIT_UNREAD_LIMIT = 5;
export const WAIT_REPEAT_MS = 30 * 60_000;

export interface UninstallCommandDeps {
  readonly fenceAttachments?: () => Promise<readonly string[] | null>;
  readonly inventory: () => Promise<InstallInventory | null>;
  readonly stackInventory?: readonly string[];
  readonly survivorReport?: (terminal: boolean) => Promise<readonly string[]>;
  readonly refreshInventory?: () => Promise<InstallInventory | null>;
  /** What Defend holds, from the authority fold; null when not read (the plan then refuses). */
  readonly defend: () => Promise<DefendHolds | null>;
  readonly defendReferences?: UninstallPorts["defendReferences"];
  readonly trail: (inventory: InstallInventory) => Promise<TrailFacts | null | undefined>;
  readonly trailChoice?: TrailChoice;
  readonly stackBinding?: string;
  readonly stackTargets?: RemovalTargets;
  /** The hub stack's DefendEnabled is "yes" (UninstallPlanInput.state_notification); absent when not read. */
  readonly stateNotification?: boolean;
  /** Whether the hub stack names an organization (UninstallPlanInput.organization); absent when not read. */
  readonly organization?: boolean;
  /** The removal this run continues was approved with v0.1.0's steps (UninstallPlanInput.earlier_steps). */
  readonly earlierSteps?: boolean;
  /** Whether a signed `install.decommission` is in force; null when the fold could not be read. */
  readonly decommission: () => Promise<boolean | null>;
  readonly newId: () => string;
  readonly ask: (prompt: string) => Promise<string>;
  readonly confirmInstall?: string;
  readonly print: (lines: readonly string[]) => void;
  /** The ports, or a function that builds them once the removal is in force (they hold the decommission it is signed under). */
  readonly ports: UninstallPorts | ((inventory: InstallInventory) => Promise<UninstallPorts>);
  readonly wait?: boolean;
  readonly decommissionStatus?: () => Promise<RemovalStatus | null>;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly pollMs?: number;
  /** The session the wait's authorized calls use: renewed before each one, never kept alive for the wait itself. */
  readonly waitSession?: WaitSession;
  /** Called with the plan just before the removal runs: what stays and what is removed after its stacks is kept in the journal. */
  readonly beforeRemoval?: (plan: ReturnType<typeof uninstallPlan>, input: UninstallPlanInput) => void | Promise<void>;
  readonly afterRemoval?: (
    plan: ReturnType<typeof uninstallPlan>,
  ) => string | undefined | Promise<string | undefined> | Promise<void> | void;
  readonly unreadReport?: () => Promise<readonly string[]>;
  readonly consoleAddress?: () => Promise<string | null>;
  /** One sentence when the administrator's session ends before this removal usually would, else null. */
  readonly outlasts?: (plan: ReturnType<typeof uninstallPlan>) => Promise<string | null>;
  /** After something failed: the paragraph that ends the run when that session is over, else null. */
  readonly sessionEnded?: (stop: SessionStop) => Promise<string | null>;
  /** This machine approved this removal in an earlier run. */
  readonly continuing?: boolean;
  readonly delegationNotice?: () => Promise<readonly string[]>;
  /** The validation records the edge stack's certificate had AWS write into the person's zone; null when not read. */
  readonly validationRecords?: () => Promise<readonly ValidationRecord[] | null>;
}

export interface UninstallCommandResult {
  readonly approvalExplained?: true;
  readonly exit: 0 | 1;
  readonly code: UninstallCode | "UNINSTALL_NOT_READ" | "UNINSTALL_NOT_SIGNED" | typeof REMOVAL_STACK_MISMATCH | null;
}

/** Prints why the run ends when the session is over; null while it is not. */
async function sessionOver(deps: UninstallCommandDeps, stop: SessionStop = {}): Promise<UninstallCommandResult | null> {
  const said = await deps.sessionEnded?.(stop);
  if (!said) return null;
  deps.print([said]);
  return { exit: 1, code: raiseSetupRefusal("UNINSTALL_SESSION_EXPIRED", "APPROVED") };
}

export async function uninstallCommand(deps: UninstallCommandDeps): Promise<UninstallCommandResult> {
  const inventory = await deps.inventory().catch(() => null);
  const decommission = inventory === null ? null : await deps.decommission().catch(() => null);
  if (inventory === null || decommission === null) {
    const ended = await sessionOver(deps);
    if (ended) return ended;
    deps.print([
      ...renderRemovalReport("R0", {
        path: "signed",
        prerequisite:
          "Uninstall: not read. Warden could not read the install inventory or the ledger. Nothing was started.",
        noChangesVerified: true,
        observedAt: inventory?.at ?? null,
        command: removalCommand({ wait: deps.wait }),
      }),
      ...((await deps.unreadReport?.()) ?? []),
    ]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  }
  if (kubernetesEvidenceNote(inventory) !== null) {
    deps.print(
      renderRemovalReport("R0", {
        path: "signed",
        prerequisite: UNINSTALL_KUBERNETES_UNREAD,
        noChangesVerified: true,
        observedAt: inventory.at,
        command: removalCommand({ wait: deps.wait }),
      }),
    );
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  }
  const fenceAttachments = async () =>
    deps.fenceAttachments === undefined ? {} : { fence_attachments: await deps.fenceAttachments().catch(() => null) };
  let planInput: UninstallPlanInput = {
    inventory,
    ...(await fenceAttachments()),
    defend: await deps.defend().catch(() => null),
    trail: await deps.trail(inventory).catch(() => null),
    ...(deps.stackTargets === undefined ? {} : { stack_targets: deps.stackTargets }),
    ...(deps.trailChoice === undefined ? {} : { trail_choice: deps.trailChoice }),
    ...(deps.stateNotification === undefined ? {} : { state_notification: deps.stateNotification }),
    ...(deps.organization === undefined ? {} : { organization: deps.organization }),
    ...(deps.earlierSteps === true ? { earlier_steps: true } : {}),
  };
  const plan = uninstallPlan(planInput);
  if (deps.confirmInstall !== undefined && deps.confirmInstall !== plan.install_id) {
    deps.print(["--confirm-install does not match this install's id. Nothing was removed."]);
    return { exit: 1, code: null };
  }
  const unheld = plan.refusal === "DEFEND_NOT_READ" ? await sessionOver(deps) : null;
  if (unheld) return unheld;
  // The certificate's validation records are read while the certificate stands: they are named on the card and at the end.
  const validation = (await deps.validationRecords?.().catch(() => null)) ?? null;
  const card = uninstallPlanText(plan, inventory, validation, { fromStacks: deps.stackInventory !== undefined });
  if (deps.stackBinding) card.push(deps.stackBinding);
  card.push(UNINSTALL_WORDS.irreversible);
  if (deps.stackInventory)
    card.push(
      ...deps.stackInventory,
      "This plan covers the verified stacks and chart. Other resources still need the post-removal inventory.",
    );
  card.push(...((await deps.delegationNotice?.()) ?? []));
  if (deps.survivorReport) card.push(...(await deps.survivorReport(false)));
  if (planInput.defend?.live_items === 0) card.push(DEFEND_EMPTY);
  if (plan.refusal === "DEFEND_NOT_READ") card.push(...((await deps.unreadReport?.()) ?? []));
  const references = (await deps.defendReferences?.()) ?? [];
  if (references.length) {
    const ended = await sessionOver(deps);
    if (ended) return ended;
    deps.print([...card, ...references]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_REFUSED", "APPROVED") };
  }
  const page = await deps.consoleAddress?.().catch(() => null);
  const url = page === null || page === undefined ? "the console's Uninstall page" : page;
  if (!decommission && deps.wait !== true) {
    // Nothing below can start without the signed removal, so the person is not asked to type the install id for a run
    // that would stop at its first step: they are told the one thing to do, and what to run afterwards.
    card.push(
      "",
      `Nothing was removed. This install has signed records, so removing it needs one approval first: ${signedRemovalSentence(page)}`,
      "When it is in force, run `warden uninstall` again: it removes everything in order and names what stays. Or run `warden uninstall --wait`: it asks for the install id now and removes by itself when the removal is in force.",
    );
    deps.print(card);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_SIGNED", "APPROVED"), approvalExplained: true };
  }
  const ports = typeof deps.ports === "function" ? await deps.ports(inventory) : deps.ports;
  if (plan.refusal === null) {
    try {
      card.push(...((await ports.approvalEvidence?.(plan)) ?? []));
    } catch {
      const ended = await sessionOver(deps);
      if (ended) return ended;
      deps.print([...card, "The resources requiring approval could not all be read. Nothing was removed."]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
  }
  const short = plan.refusal === null ? await deps.outlasts?.(plan) : null;
  if (short) card.push("", short);
  deps.print(card);
  // The id is typed once, first, so the person can walk away; the wait below never asks again.
  let approved = false;
  if (plan.refusal === null) {
    approved = await confirmUninstall(deps.ask, plan.install_id, deps.confirmInstall);
  }

  let thePlan = plan;
  if (!decommission) {
    if (plan.refusal !== null) return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_SIGNED", "APPROVED") };
    if (!approved) {
      deps.print(["Nothing was removed: the install id was not typed."]);
      return { exit: 1, code: null };
    }
    const waited = await waitForRemoval(deps, url);
    if (waited === "deferred") return { exit: 0, code: null };
    if (waited === "expired") return { exit: 1, code: raiseSetupRefusal("UNINSTALL_SESSION_EXPIRED", "APPROVED") };
    if (waited !== "in_force") return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_SIGNED", "APPROVED") };
    const again = await (deps.refreshInventory ?? deps.inventory)().catch(() => null);
    if (again === null) {
      const ended = await sessionOver(deps);
      if (ended) return ended;
      deps.print([
        ...renderRemovalReport("R0", {
          path: "signed",
          prerequisite: "Uninstall: not read. Warden could not read the install inventory again.",
          noChangesVerified: true,
          observedAt: inventory.at,
          command: removalCommand({ wait: deps.wait }),
        }),
        ...((await deps.unreadReport?.()) ?? []),
      ]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
    if (kubernetesEvidenceNote(again) !== null) {
      deps.print(
        renderRemovalReport("R0", {
          path: "signed",
          prerequisite: UNINSTALL_KUBERNETES_UNREAD,
          noChangesVerified: true,
          observedAt: again.at,
          command: removalCommand({ wait: deps.wait }),
        }),
      );
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
    planInput = {
      inventory: again,
      ...(await fenceAttachments()),
      defend: await deps.defend().catch(() => null),
      trail: await deps.trail(again).catch(() => null),
      ...(deps.stackTargets === undefined ? {} : { stack_targets: deps.stackTargets }),
      ...(deps.trailChoice === undefined ? {} : { trail_choice: deps.trailChoice }),
      ...(deps.stateNotification === undefined ? {} : { state_notification: deps.stateNotification }),
      ...(deps.organization === undefined ? {} : { organization: deps.organization }),
      ...(deps.earlierSteps === true ? { earlier_steps: true } : {}),
    };
    thePlan = uninstallPlan(planInput);
    if (thePlan.install_id !== plan.install_id || thePlan.refusal !== null) {
      const ended = await sessionOver(deps);
      if (ended) return ended;
      deps.print([
        thePlan.install_id !== plan.install_id
          ? "The install changed while this waited (its install id is not the one you typed). Nothing was removed. Run `warden uninstall --wait` again."
          : "The removal is in force, but the plan now refuses it. Nothing was removed. Run `warden uninstall` to see why.",
        ...(thePlan.refusal === "DEFEND_ITEMS_LIVE" ? holdInstructions(thePlan.held_acts) : []),
        ...(thePlan.refusal === "DEFEND_NOT_READ" ? ((await deps.unreadReport?.()) ?? []) : []),
      ]);
      return { exit: 1, code: null };
    }
    if (JSON.stringify(thePlan.steps) !== JSON.stringify(plan.steps)) {
      const ended = await sessionOver(deps);
      if (ended) return ended;
      deps.print(["The removal plan changed while waiting. Nothing was removed. Run `warden uninstall` to review it."]);
      return { exit: 1, code: null };
    }
    // Time has passed since the id was typed: the session may now end before the removal would.
    const late = await deps.outlasts?.(thePlan);
    if (late) deps.print([late]);
  }
  if (thePlan.refusal === null && approved) {
    try {
      await deps.beforeRemoval?.(thePlan, planInput);
    } catch (error) {
      if (error instanceof RemovalStackMismatch) {
        deps.print([`${REMOVAL_STACK_MISMATCH}: ${error.message}`]);
        return { exit: 1, code: raiseSetupRefusal(REMOVAL_STACK_MISMATCH, "APPROVED") };
      }
      const ended = await sessionOver(deps);
      if (ended) return ended;
      deps.print([
        error instanceof SharedEvidenceError
          ? sharedProblem(error) + " Nothing was removed."
          : "The exact approved stack identities could not be recorded. Nothing was removed.",
      ]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
  }
  const r = await executeUninstall(ports, {
    print: deps.print,
    plan: thePlan,
    inventory,
    uninstall_id: deps.newId(),
    decommission_in_force: true,
    approved,
    ...(deps.continuing === undefined ? {} : { continuing: deps.continuing }),
  });
  deps.print(r.lines);
  if (r.ok) {
    const reportError = await deps.afterRemoval?.(thePlan);
    if (typeof reportError === "string" && reportError.length > 0) {
      deps.print([
        ...((await deps.survivorReport?.(true)) ?? []),
        ...renderRemovalReport("R6", { path: "signed", reportError, command: removalCommand() }),
      ]);
      return { exit: 1, code: null };
    }
    deps.print([
      ...((await deps.survivorReport?.(true)) ?? []),
      "",
      "Uninstall finished.",
      ...staysText(thePlan, inventory, {
        ...(r.search === undefined ? {} : { search: r.search }),
        ...(r.organization === undefined ? {} : { organization: r.organization }),
        namespace: r.progress?.namespace ?? null,
        validation: deps.survivorReport && validation ? [] : validation,
      }),
      ...(r.stays ?? []),
    ]);
  }
  return { exit: r.ok ? 0 : 1, code: r.code };
}

const clock = (ms: number): string => {
  const m = Math.max(0, Math.round(ms / 60_000));
  return `${Math.floor(m / 60)} h ${m % 60} min`;
};

/** Polls until the signed removal is in force; it stops at its limits, changing nothing, and so does Ctrl-C. */
/** A wait's authorized call needs at most this long, its retries included. */
export const WAIT_CALL_MS = 60_000;
const utc = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`;

/** Before an authorized call: the session's effective end must outlive it, renewed through the one port if not. */
async function sessionCovers(deps: UninstallCommandDeps, now: number): Promise<boolean> {
  const session = deps.waitSession;
  const end = session?.end() ?? null;
  if (!session || end === null || end - now > WAIT_CALL_MS) return true;
  return session.canRenew && (await session.renew(WAIT_CALL_MS)).state === "renewed";
}

/** The wait handed back: when the removal takes effect, and the one later run that finishes it. */
function waitHandedBack(effectiveAt: number | null, end: number | null): string {
  const ends = end === null ? "has ended" : `ends at ${utc(end)}`;
  return effectiveAt === null
    ? `Your sign-in ${ends}, before this wait could read the removal's status again. Nothing was removed. Run \`warden uninstall --wait\` again after you sign in; it continues from here.`
    : `The signed removal takes effect at ${utc(effectiveAt)}, and your sign-in ${ends}. Nothing was removed, and no AWS session is kept while it waits. Run \`warden uninstall\` after ${utc(effectiveAt)} with one fresh sign-in (one MFA code for an IAM user): it finishes the removal.`;
}

async function waitForRemoval(
  deps: UninstallCommandDeps,
  url: string,
): Promise<"in_force" | "stopped" | "expired" | "deferred"> {
  const now = deps.now ?? (() => Date.now());
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const poll = deps.pollMs ?? WAIT_POLL_MS;
  const start = now();
  let signedAt: number | null = null;
  let said: { state: RemovalState; at: number } | null = null;
  let effectiveAt: number | null = null;
  let unread = 0;
  for (;;) {
    if (!(await sessionCovers(deps, now()))) {
      deps.print([waitHandedBack(effectiveAt, deps.waitSession?.end() ?? null)]);
      return "deferred";
    }
    const st = (await deps.decommissionStatus?.().catch(() => null)) ?? null;
    const t = now();
    unread = st === null ? unread + 1 : 0;
    if (st?.effective_at_ms != null) effectiveAt = st.effective_at_ms;
    // A session that cannot renew here and ends before the removal takes effect is no reason to keep polling.
    const end = deps.waitSession?.canRenew === false ? deps.waitSession.end() : null;
    if (st?.state !== "in_force" && effectiveAt !== null && end !== null && end <= effectiveAt) {
      deps.print([waitHandedBack(effectiveAt, end)]);
      return "deferred";
    }
    if (unread >= WAIT_UNREAD_LIMIT) {
      if (await sessionOver(deps, { waiting: true })) return "expired";
      deps.print([
        `Could not read the removal's status ${WAIT_UNREAD_LIMIT} times in a row (is your AWS sign-in still valid?). Nothing was removed. Sign in again and run \`warden uninstall --wait\`.`,
        ...((await deps.unreadReport?.()) ?? []),
      ]);
      return "stopped";
    }
    if (st !== null && st.state === "in_force") {
      deps.print(["The removal is in force. Removing now."]);
      return "in_force";
    }
    if (st !== null && st.state === "ended") {
      deps.print([`The signed removal's window ended before it ran: sign it again on ${url}.`]);
      return "stopped";
    }
    if (st !== null && st.state !== "none" && signedAt === null) signedAt = t;
    const limit =
      signedAt === null
        ? start + WAIT_UNSIGNED_MS
        : effectiveAt === null
          ? signedAt + WAIT_SIGNED_MS
          : effectiveAt + HOUR_MS;
    if (t >= limit) {
      const hours = Math.floor((t - start) / HOUR_MS);
      deps.print([
        st === null
          ? `The removal's status could not be read for the last poll, after ${hours} hours of waiting, so it is not known whether it is in force. Nothing was removed. Sign in again and run \`warden uninstall --wait\`.`
          : `Not in force after ${hours} hours. Nothing was removed. Run \`warden uninstall --wait\` again.`,
        ...(st === null ? ((await deps.unreadReport?.()) ?? []) : []),
      ]);
      return "stopped";
    }
    if (st !== null && (said === null || said.state !== st.state || t - said.at >= WAIT_REPEAT_MS)) {
      said = { state: st.state, at: t };
      if (st.state === "none") {
        deps.print([
          `Waiting for the removal to be signed: an approver signs it with their passkey at ${url}. This waits up to 24 hours. Ctrl-C stops waiting and changes nothing.`,
        ]);
      } else {
        const at = st.effective_at_ms;
        const when =
          at === null
            ? "after its 1-hour wait"
            : `at ${new Date(at).toISOString().slice(0, 16).replace("T", " ")} UTC (in ${clock(at - t)})`;
        deps.print([
          `The removal is signed. With one approver it takes effect ${when}. Still waiting; Ctrl-C changes nothing, and \`warden uninstall\` after that time finishes it.`,
        ]);
      }
    }
    // Wake at the signed effective time, then read the authority again before any removal.
    const untilEffective = effectiveAt === null ? 0 : effectiveAt - t;
    await sleep(Math.min(poll, limit - t, untilEffective > 0 ? untilEffective : poll));
  }
}

export function removalStatusOf(state: FoldState): RemovalStatus {
  const adopted = state.trust.adopted?.release_sha256 ?? null;
  const mine = state.install_records.decommissions.filter((v) => v.release_sha256 === adopted);
  const pick = (st: string) => mine.find((v) => v.status === st);
  const v = pick("in_force") ?? pick("scheduled") ?? pick("waiting") ?? pick("ended");
  if (v === undefined) return { state: "none", effective_at_ms: null };
  return { state: v.status, effective_at_ms: v.effective_at_ms ?? v.from_ms };
}
