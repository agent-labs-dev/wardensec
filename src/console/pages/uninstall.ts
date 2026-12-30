import { durationWords } from "../../authority/kernel/describe.js";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import type { RetirePreview } from "../../footprint/retire-preview.js";
import { stackBindingLine, stackRows } from "../../install/removal-stack-binding.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { administratorTerminalSession, commandSnippet, commandStep, OPERATOR_SESSION } from "../terminal-command.js";
import { readFailures } from "../words/read-failures.js";
// Uninstall, the guided path (it renders inside the install's page, today /footprint, and /uninstall
// redirects there).

import { canon } from "../../authority/kernel/canon.js";
import type { DecommissionView } from "../../authority/kernel/fold.js";
import type { InstallInventory } from "../../footprint/record.js";
import { progressWords } from "../../footprint/uninstall-controllers.js";
import { type DefendHolds, type KeptInCluster, stepText, uninstallPreview } from "../../footprint/uninstall-plan.js";
import type { Progress } from "../../footprint/uninstall-progress.js";
import {
  clusterGrantsWhy,
  NAMESPACE_KEPT_WHY,
  NAMESPACED_GRANTS_WHY,
  RETIRE_GROUP,
  SCANNER_STOP_STEP,
  UNINSTALL_PROGRESS_SOURCE,
} from "../../footprint/uninstall-words.js";
import { shortCommand } from "../../release/command.js";
import { escHtml } from "../../render/escape.js";
import { clockDayWords } from "../words/blocks.js";
import { LEDGER_WORDS } from "../words/ledger.js";
import { UNINSTALL_READ_REFUSALS } from "../words/refusals.js";
import { DEFEND_CONTROL_WORDS as DW } from "../words/settings.js";
import { ADMINISTRATOR_REMOVAL_PROCEDURE, UNINSTALL_WORDS } from "../words/uninstall.js";
import type { HeldRow } from "./settings/defend.js";

export const UNINSTALL_COMMAND = shortCommand("uninstall");

/** How long a decommission the page drafts stays in force once its lock has run. */
export const DECOMMISSION_SPAN_MS = 14 * 24 * 3600 * 1000;

export type Read<T> = { readonly kind: "read"; readonly value: T } | { readonly kind: "unread" };

export interface UninstallView {
  readonly approval?: { readonly count: number; readonly wait: number };
  /** The inventory, null when none is written yet. */
  readonly inventory: Read<InstallInventory | null>;
  readonly stackPreview?: RetirePreview;
  /** What Defend holds: the kernel's defendOn and the live items; unread when either could not be read. */
  readonly defend: Read<DefendHolds>;
  /** Each item Defend holds, as Settings › Defend names it; absent when it was not read. */
  readonly held?: readonly HeldRow[];
  /** Every decommission the fold holds (not refused, vetoed or withdrawn). */
  readonly decommissions: Read<readonly DecommissionView[]>;
  /** The release this console runs, for the decommission it drafts; null when not known. */
  readonly release_sha256: string | null;
  /** The newest progress document, null when no uninstall has started. */
  readonly holdsFailure?: string;
  readonly progressFailure?: string;
  readonly progressWarning?: string;
  readonly progress: Read<Progress | null>;
  /** The intent for POST /authority/install.decommission/draft; null for a viewer or when no draft can be made. */
  readonly draft_intent: string | null;
  readonly now_ms: number;
  /** Verified unfounded only from a clean awaiting-genesis fold; a failed or degraded read is unread, never unfounded. */
  readonly genesis: Read<"unfounded" | "founded">;
  /** The install service's setup-window close: verified, still pending, or not readable. Absence is never verified. */
  readonly bootstrapClose: "verified" | "pending" | "unread";
  /** The recorded close refusal, in one sentence, when the close was refused. */
  readonly bootstrapCloseRefusal?: string;
  /** The signed records prove Defend was never turned on (only read with the Defend holds). */
  readonly defendNeverEnabled: boolean;
  /** This install's id, when a read carries it; the unsigned command asks the person to type it. */
  readonly installId: string | null;
}

export type DefendLedgerState = "never_enabled" | "clear" | "active_or_held" | "unread";
export type PreviewState =
  | { readonly kind: "missing" }
  | { readonly kind: "fresh"; readonly receipt: RetirePreview }
  | { readonly kind: "expired"; readonly receipt: RetirePreview };
export type ScanState = "ready" | "partial" | "none" | "unread";

/**
 * Every Uninstall screen is one of these, decided from the reads in one place: no flag conflates a missing preview,
 * an unread Defend check, an incomplete scan and the time before the first signature.
 */
export type UninstallPageState =
  | { readonly kind: "genesis_unread" }
  | { readonly kind: "pre_signature" }
  | { readonly kind: "decommissions_unread"; readonly defend: DefendLedgerState; readonly preview: PreviewState }
  | {
      readonly kind: "signed";
      readonly signed: DecommissionView;
      readonly releaseMatches: boolean;
      readonly previewDiffers: boolean;
      readonly defend: DefendLedgerState;
      readonly preview: PreviewState;
      readonly scan: ScanState;
    }
  | { readonly kind: "preview_first"; readonly preview: PreviewState; readonly defend: DefendLedgerState }
  | { readonly kind: "blocked_defend"; readonly preview: PreviewState; readonly defend: DefendLedgerState }
  | {
      readonly kind: "blocked_scan";
      readonly preview: PreviewState;
      readonly defend: DefendLedgerState;
      readonly scan: ScanState;
    }
  | { readonly kind: "signable"; readonly preview: PreviewState; readonly defend: DefendLedgerState };

function defendLedgerState(v: UninstallView): DefendLedgerState {
  if (v.defend.kind === "unread") return "unread";
  if (v.defend.value.live_items > 0) return "active_or_held";
  return v.defendNeverEnabled ? "never_enabled" : "clear";
}

function previewState(v: UninstallView): PreviewState {
  const receipt = v.stackPreview;
  if (receipt === undefined) return { kind: "missing" };
  return v.now_ms > receipt.expires_ms ? { kind: "expired", receipt } : { kind: "fresh", receipt };
}

function scanState(v: UninstallView): ScanState {
  if (v.inventory.kind === "unread") return "unread";
  const inv = v.inventory.value;
  if (inv === null) return v.stackPreview?.singleAccount ? "ready" : "none";
  return inv.unread.length > 0 ? "partial" : "ready";
}

type VerifiedStacks = {
  readonly rows: ReturnType<typeof stackRows>;
  readonly digest: string;
  readonly statuses: RetirePreview["statuses"];
  readonly targets: RetirePreview["targets"];
};

function resolveUninstall(
  v: UninstallView,
  needPlan: boolean,
): { state: UninstallPageState; plan: ReturnType<typeof uninstallPreview> | null; stacks: VerifiedStacks | null } {
  if (v.genesis.kind === "unread") return { state: { kind: "genesis_unread" }, plan: null, stacks: null };
  if (v.genesis.value === "unfounded") return { state: { kind: "pre_signature" }, plan: null, stacks: null };
  const defend = defendLedgerState(v);
  const preview = previewState(v);
  const scan = scanState(v);
  const stacks = needPlan && preview.kind === "fresh" ? verifiedStacks(v) : null;
  const computePlan = (stackTargets = stacks?.targets): ReturnType<typeof uninstallPreview> | null =>
    v.inventory.kind === "read" && v.inventory.value !== null
      ? uninstallPreview(v.inventory.value, v.defend.kind === "read" ? v.defend.value : null, {
          keptInCluster: "omit",
          ...(stackTargets === undefined ? {} : { stackTargets }),
        })
      : null;
  if (v.decommissions.kind === "unread") {
    return {
      state: { kind: "decommissions_unread", defend, preview },
      plan: needPlan ? computePlan() : null,
      stacks,
    };
  }
  const signed = current(v.decommissions.value);
  if (signed !== null) {
    const signedStacks = stacks ?? (preview.kind === "fresh" ? verifiedStacks(v) : null);
    const signedTargets = signed.stack_targets?.map(([name, , , id]) => [name, id] as const);
    return {
      state: {
        kind: "signed",
        signed,
        releaseMatches: v.release_sha256 === null || signed.release_sha256 === v.release_sha256,
        previewDiffers: signedStacks !== null && signed.stack_digest !== signedStacks.digest,
        defend,
        preview,
        scan,
      },
      plan: needPlan ? computePlan(signedTargets === undefined ? undefined : Object.fromEntries(signedTargets)) : null,
      stacks: signedStacks,
    };
  }
  if (preview.kind !== "fresh") {
    return { state: { kind: "preview_first", preview, defend }, plan: needPlan ? computePlan() : null, stacks };
  }
  if (defend === "active_or_held" || defend === "unread") {
    return { state: { kind: "blocked_defend", preview, defend }, plan: needPlan ? computePlan() : null, stacks };
  }
  const plan = computePlan();
  if (scan === "unread" || scan === "none" || (plan !== null && plan.refusal !== null)) {
    return { state: { kind: "blocked_scan", preview, defend, scan }, plan, stacks };
  }
  return { state: { kind: "signable", preview, defend }, plan, stacks };
}

/** The one state machine behind the Uninstall sections (see UninstallPageState). Pure: the same reads, the same state. */
export function uninstallPageState(v: UninstallView): UninstallPageState {
  return resolveUninstall(v, false).state;
}

const e = escHtml;
const iso = (ms: number): string => `${new Date(Math.floor(ms / 1000) * 1000).toISOString().slice(0, 19)}Z`;
const when = (ms: number | null): string => (ms === null ? "a time not yet set" : iso(ms));

function closeLine(v: UninstallView): string {
  if (v.bootstrapCloseRefusal !== undefined) return `<p class="warn">${e(v.bootstrapCloseRefusal)}</p>`;
  if (v.bootstrapClose === "verified")
    return `<p>The install service's setup window has closed and the close is verified.</p>`;
  return `<p>${e(v.bootstrapClose === "unread" ? UNINSTALL_WORDS.close_unread : UNINSTALL_WORDS.close_pending)}</p>`;
}

const leftWords = (ms: number): string => {
  const s = Math.max(0, Math.floor(ms / 1000));
  return s >= 60 ? `${Math.floor(s / 60)} ${Math.floor(s / 60) === 1 ? "minute" : "minutes"}` : `${s} seconds`;
};

function receiptLine(v: UninstallView, receipt: RetirePreview): string {
  return `<p>${e(UNINSTALL_WORDS.receipt_line(iso(receipt.issued_ms), iso(receipt.expires_ms), leftWords(receipt.expires_ms - v.now_ms)))}</p>`;
}

function holdsHtml(v: UninstallView, defend: DefendLedgerState): string {
  const h = '<h3 id="uninstall-holds">What Defend holds</h3>';
  if (defend === "unread" || v.defend.kind === "unread") {
    return `${h}<p class="warn" data-code="defend_holds_unread">${e(UNINSTALL_READ_REFUSALS.holds)}${v.holdsFailure ? ` (${e(v.holdsFailure)})` : ""} ${e(UNINSTALL_WORDS.defend_unread_next)}</p>`;
  }
  const { live_items: n } = v.defend.value;
  if (n === 0)
    return defend === "never_enabled"
      ? `${h}<p>${e(UNINSTALL_WORDS.defend_never)}</p>`
      : `${h}<p>Defend holds nothing. Warden never leaves a deny with nobody to lift it.</p>`;
  const held = v.held ?? [];
  const list =
    held.length === 0
      ? ""
      : `<ul class="uninstall-holds">${held.map((x) => `<li>${heldLine(x, v.now_ms)}</li>`).join("")}</ul>`;
  // Every item already has its undo signed: nothing more to ask for, only when each takes effect.
  if (held.length === n && held.every((x) => x.undo !== undefined))
    return `${h}<p class="warn">${e(DW.uninstall_undone)}</p>${list}`;
  return `${h}<p class="warn">Defend is holding ${n} ${n === 1 ? "item" : "items"}. Undo everything Defend is holding first; nothing below starts until then.</p>${list}<p><a class="button" href="/defend">Undo everything Defend is holding</a></p>`;
}

/** One held item: the action, what it holds, when it ends by itself, and any undo signed for it. */
function heldLine(x: HeldRow, nowMs: number): string {
  const what =
    x.target !== undefined
      ? ` <code>${e(x.target)}</code>`
      : x.plan !== undefined
        ? ` <span class="muted">${e(DW.plan_step)}</span> <a href="/c/${e(x.plan.case_id)}#response">${x.plan.headline_html}</a>`
        : "";
  const undo = x.undo === undefined ? "" : ` ${e(x.undo)}`;
  return `<b>${e(x.action_words)}</b>${what}. ${e(DW.ends_at(clockDayWords(x.expires_ms, nowMs)))}${undo}`;
}

const mono = (s: string): string => `<code class="mono">${e(s)}</code>`;

/**
 * What the cluster keeps, from the same facts the terminal's list says with kinds, names and commands: here the
 * objects are named as the steps name them, in mono, and the commands are left to the terminal's list.
 */
export function keptInClusterHtml(f: KeptInCluster): string {
  const objects = f.objects.map((o) => `${e(o.kind)} ${mono(o.name)}`).join(" and ");
  const W = UNINSTALL_WORDS;
  switch (f.what) {
    case "namespace_unchecked":
      return `${objects} in cluster ${e(f.cluster)}: ${e(W.kept_unchecked)}`;
    case "namespace":
      return `${objects} in cluster ${e(f.cluster)}${f.inside.length === 0 ? "" : `, with ${f.inside.map(mono).join(", ")}`}: ${e(NAMESPACE_KEPT_WHY)}. ${e(W.kept_check)}`;
    case "namespaced_grants":
      return `${objects} in namespace ${mono("wardensec")} in cluster ${e(f.cluster)}: ${e(NAMESPACED_GRANTS_WHY)}; ${e(RETIRE_GROUP)}. ${e(W.kept_with_namespace)}`;
    case "cluster_grants":
      return `${objects} in cluster ${e(f.cluster)}: ${e(clusterGrantsWhy)}; ${e(RETIRE_GROUP)}. ${e(W.kept_delete)}`;
  }
}

function removalLine(line: string, inFold = true): string {
  const inspect = /\bwarden (?:verify --defend|defend undo --print [0-9a-f]{12})\b/.exec(line)?.[0];
  if (inspect) return commandStep(line, inspect, LEDGER_WORDS.export_session, inFold);
  const after = shortCommand("footprint", undefined, ["--after-uninstall"]);
  if (line.includes(after)) return commandStep(line, after, OPERATOR_SESSION, inFold);
  const wait = shortCommand("uninstall", undefined, ["--wait"]);
  return commandStep(line, line.includes(wait) ? wait : UNINSTALL_COMMAND, OPERATOR_SESSION, inFold);
}

function dryRunHtml(v: UninstallView, plan: ReturnType<typeof uninstallPreview> | null): string {
  const h = '<h3 id="uninstall-plan">What goes and what stays</h3>';
  if (plan === null && v.stackPreview?.singleAccount) return h;
  if (v.inventory.kind === "unread")
    return `${h}<p class="warn" data-code="inventory_unread">${e(UNINSTALL_READ_REFUSALS.inventory)}</p>`;
  const inv = v.inventory.value;
  if (inv === null || plan === null)
    return `${h}<div data-code="no_inventory">${commandStep(UNINSTALL_READ_REFUSALS.no_inventory, UNINSTALL_COMMAND, OPERATOR_SESSION)}</div>`;
  // Keep the inventory and terminal plan intact. The empty address stack has no user action.
  const lines = plan.lines.filter(
    (line) => !/^NothingToCreate \(AWS::CloudFormation::WaitConditionHandle\):/.test(line),
  );
  const steps = plan.steps.map((step) => {
    const objects =
      step.kube_objects
        ?.map((id) => `<li><code class="mono">${e(id).replaceAll("/", "/<wbr>")}</code></li>`)
        .join("") ?? "";
    return `<li>${step.action === "after_uninstall_proof" ? removalLine(stepText(step)) : e(stepText(step))}${objects === "" ? "" : `<ul>${objects}</ul>`}</li>`;
  });
  const words = lines.filter((l) => !/^[0-9]+\. /.test(l) && !l.startsWith("   "));
  const stays = [
    ...words.filter((l) => l.startsWith("  ")).map((l) => `<li>${removalLine(l.trim())}</li>`),
    ...plan.kept.map((f) => `<li>${keptInClusterHtml(f)}</li>`),
  ];
  const commands = plan.kept.length === 0 ? "" : `<p class="muted">${e(UNINSTALL_WORDS.kept_commands)}</p>`;
  const said = words
    .filter((l) => !l.startsWith("  "))
    .map((l, i) =>
      l === "What stays:"
        ? `<h4>What stays</h4><ul class="uninstall-stays">${stays.join("")}</ul>${commands}`
        : `<div class="plan-line">${removalLine(l, i >= 2)}</div>`,
    );
  const unlisted =
    inv.unread.length === 0
      ? ""
      : `<p class="muted">${e(UNINSTALL_WORDS.unlisted)} <a href="#footprint-unread">See where</a></p>`;
  const lead = said.slice(0, 2).join("");
  const detail = `${said.slice(2).join("")}${unlisted}<h4>The steps, in order</h4><ol class="uninstall-steps">${steps.join("")}</ol>`;
  return `${h}${lead}<details class="fold"><summary>Full uninstall plan</summary>${detail}</details><p class="muted">Review the removal inventory in a terminal.</p>${commandSnippet(shortCommand("footprint", undefined, ["--uninstall-plan"]), administratorTerminalSession(v.stackPreview?.region))}`;
}

function verifiedStacks(v: UninstallView) {
  const preview = v.stackPreview;
  if (preview === undefined || v.now_ms > preview.expires_ms) return null;
  const rows = stackRows(preview.targets, preview.region);
  return { rows, digest: removalStackDigest(rows), statuses: preview.statuses, targets: preview.targets };
}

function stackPreviewHtml(v: UninstallView, stacks: VerifiedStacks | null): string {
  if (!stacks || v.stackPreview === undefined) return "";
  return `${receiptLine(v, v.stackPreview)}<p>${e(stackBindingLine(stacks.rows, stacks.digest))}</p><ul>${stacks.rows
    .map(
      ([name, region, phase, id]) =>
        `<li><code>${e(id ?? name)}</code> · ${e(region)} · ${phase === "administrator" ? "Administrator step" : "Install service"} · ${e(stacks.statuses[name] ?? "Absent")}</li>`,
    )
    .join("")}</ul>`;
}

/** The decommission that matters now: the newest that has not ended. */
function current(ds: readonly DecommissionView[]): DecommissionView | null {
  return [...ds].reverse().find((d) => d.status !== "ended") ?? null;
}

/** The signed reference itself: digest, stack list and window. Newer scans and previews never replace it here. */
function signedReferenceHtml(d: DecommissionView): string {
  const rows = d.stack_targets ?? [];
  const digest = d.stack_digest ?? d.body_sha256;
  const list =
    rows.length === 0
      ? ""
      : `<ul>${rows
          .map(
            ([name, region, phase, id]) =>
              `<li><code>${e(id ?? name)}</code> \u00b7 ${e(region)} \u00b7 ${phase === "administrator" ? "Administrator step" : "Install service"}</li>`,
          )
          .join("")}</ul>`;
  const window =
    d.from_ms === null && d.until_ms === null
      ? ""
      : ` <span>Window: ${e(when(d.from_ms))} to ${e(when(d.until_ms))}.</span>`;
  return `<p>${e(UNINSTALL_WORDS.signed_reference(digest.slice(0, 12), rows.length))}${window}</p>${list}`;
}

function approvalLine(v: UninstallView): string {
  const a = v.approval;
  if (!a) return "Check that enough enrolled approvers can sign before removal.";
  const signatures = a.count === 1 ? "One approver must sign." : `${a.count} approvers must sign.`;
  return `${signatures} ${a.wait === 0 ? "There is no lock after approval." : `The lock lasts ${durationWords(a.wait)}, with notices on every channel.`}`;
}

function signedStatusHtml(v: UninstallView, d: DecommissionView): string {
  if (d.status === "waiting") {
    return `<p>Signed. ${e(approvalLine(v))} Any approver can veto it from <a href="/pending">Pending</a>.</p>`;
  }
  if (d.status === "scheduled") return `<p>Signed; it takes effect at ${e(when(d.effective_at_ms ?? d.from_ms))}.</p>`;
  return `<p>In force until ${e(when(d.until_ms))}. The uninstall needs the deploy role, which Warden's own identities never hold: an AWS administrator runs it, in CloudShell or a terminal with administrator credentials:</p>${commandSnippet(UNINSTALL_COMMAND, administratorTerminalSession(v.stackPreview?.region))}<p class="muted">It reads this decommission, checks the live removal plan, writes its progress where this page reads it and sends the ending notice before closing delivery.</p>`;
}

/** One card, one copyable command: how a signed removal starts when no fresh verified stack list is in force. */
function previewCardHtml(v: UninstallView, preview: PreviewState): string {
  const W = UNINSTALL_WORDS;
  const line = preview.kind === "expired" ? W.preview_expired(iso(preview.receipt.expires_ms)) : W.preview_missing;
  return `<div class="card uninstall-preview"><h4>${e(W.preview_title)}</h4><p>${e(W.preview_proves)}</p><p>${e(line)}</p><p>${e(approvalLine(v))} ${e(W.preview_signers_check)}</p>${commandSnippet(shortCommand("uninstall", undefined, ["--wait"]), administratorTerminalSession(v.stackPreview?.region))}</div>`;
}

function decommissionHtml(
  v: UninstallView,
  state: UninstallPageState,
  blocked: boolean,
  stacks: VerifiedStacks | null,
): string {
  const h = '<h3 id="uninstall-decommission">Sign the decommission</h3>';
  switch (state.kind) {
    case "decommissions_unread":
      return `${h}<p class="warn">Warden could not read the signed record because its check failed. Open Ledger and retry before removal.</p>`;
    case "signed": {
      const d = state.signed;
      const reference = `${signedReferenceHtml(d)}${state.releaseMatches ? signedStatusHtml(v, d) : ""}`;
      if (!state.releaseMatches)
        return `${h}<p class="warn">The signed decommission names another release than the one running. It does not apply to this one; sign a new one.</p>${reference}${state.preview.kind === "fresh" ? formHtml(v, blocked, stacks) : previewCardHtml(v, state.preview)}`;
      if (state.previewDiffers)
        return `${h}${reference}<p class="warn">${e(UNINSTALL_WORDS.preview_differs)}</p>${formHtml(v, blocked, stacks)}`;
      return `${h}${reference}`;
    }
    case "preview_first": {
      const viewer =
        v.draft_intent === null
          ? `<p class="muted">${e(UNINSTALL_WORDS.approvers_only)} <a href="/settings#people">${e(UNINSTALL_WORDS.who)}</a></p>`
          : "";
      const release = v.release_sha256 === null ? `<p class="muted">${e(UNINSTALL_WORDS.release_unknown)}</p>` : "";
      return `${h}${previewCardHtml(v, state.preview)}${viewer}${release}`;
    }
    default:
      return `${h}${formHtml(v, blocked, stacks)}`;
  }
}

function formHtml(v: UninstallView, blocked: boolean, stacks: VerifiedStacks | null): string {
  const intro = `An approver signs the removal with a passkey. ${e(approvalLine(v))} If you cannot wait or required approvers cannot sign (for example, every passkey is lost or one of two enrolled approvers loses access), remove the account stacks directly as the AWS account administrator using your setup record. Warden records any unsigned removal as tampering.`;
  if (blocked)
    return `<p>${intro}</p><p class="muted">Resolve the reads above first; this page names each one and what clears it.</p>`;
  // No button is shown only for a reason the page can name: it is the approvers' to sign, or the release is not known.
  if (v.release_sha256 === null) {
    return `<p>${intro}</p><p class="muted">${e(UNINSTALL_WORDS.release_unknown)}</p>`;
  }
  if (v.draft_intent === null) {
    return `<p>${intro}</p><p class="muted">${e(UNINSTALL_WORDS.approvers_only)} <a href="/settings#people">${e(UNINSTALL_WORDS.who)}</a></p>`;
  }
  // A decommission removes what the verified list above names: with no fresh list there is nothing to sign yet.
  const inventory = v.inventory.kind === "read" ? v.inventory.value : null;
  if (stacks === null || v.stackPreview === undefined) return `<p>${intro}</p>${previewCardHtml(v, previewState(v))}`;
  if (inventory === null && !v.stackPreview.singleAccount)
    return `<p>${intro}</p><div class="muted">${commandStep(UNINSTALL_READ_REFUSALS.no_inventory, UNINSTALL_COMMAND, OPERATOR_SESSION)}</div>`;
  const fields = canon({
    release_sha256: v.release_sha256,
    reason: "retire",
    stack_targets: stacks.rows,
    stack_digest: stacks.digest,
    not_before: iso(v.now_ms),
    expires: iso(v.now_ms + DECOMMISSION_SPAN_MS),
  });
  const scanner = inventory?.rows.some((row) => row.origin === "stack:wardensec-ecs")
    ? `<p>${e(SCANNER_STOP_STEP)}</p>`
    : "";
  return `<p>${intro}</p><p>${e(UNINSTALL_WORDS.irreversible)}</p>${scanner}${receiptLine(v, v.stackPreview)}${authorityDraftForm("install.decommission", `<input type="hidden" name="intent" value="${e(v.draft_intent)}"><input type="hidden" name="class" value="root"><input type="hidden" name="fields" value="${e(fields)}"><div class="why-field"><label for="decommission-note">Why (one line, recorded with the decommission)</label><input type="text" id="decommission-note" name="note" maxlength="200" required autocomplete="off" placeholder="For example: moving Warden to another account"></div><p><button class="button primary" type="submit">Continue to sign with your passkey</button></p>`)}`;
}

/** Before the first signature: the unsigned command, the close state, and what signing would change. */
function preSignatureHtml(v: UninstallView): string {
  const W = UNINSTALL_WORDS;
  const id = v.installId === null ? "" : `<p>${e(W.pre_signature_id(v.installId))}</p>`;
  return `<h3 id="uninstall-pre-signature">${e(W.pre_signature_title)}</h3><p>${e(W.pre_signature_lede)}</p>${id}${commandSnippet(UNINSTALL_COMMAND, administratorTerminalSession(v.stackPreview?.region))}${closeLine(v)}<p>${e(W.pre_signature_after)}</p>`;
}

/** The self-contained way out when nobody can sign; the same words ship with the site facts. */
function administratorRemovalHtml(): string {
  return `<details class="fold"><summary>${e(UNINSTALL_WORDS.admin_removal_title)}</summary><ol>${ADMINISTRATOR_REMOVAL_PROCEDURE.map(
    (step) => `<li>${e(step)}</li>`,
  ).join("")}</ol></details>`;
}

const STATE_WORDS: Readonly<Record<Progress["state"], string>> = {
  running: "Running.",
  stopped: "Stopped.",
  proving: "Every step has run; searching for anything left.",
  done: "Done: nothing is left beyond what stays.",
  proof_failed: "Every step ran, but the search found something that should not be there.",
  proof_not_read: readFailures.uninstall("incomplete"),
};

function progressHtml(v: UninstallView): string {
  const h =
    '<h3 id="uninstall-progress">Progress</h3>' +
    (v.progressWarning ? `<p class="warn">${e(v.progressWarning)}</p>` : "");
  if (v.progress.kind === "unread")
    return `${h}<p class="warn">Warden could not read the uninstall's progress. The progress read failed${v.progressFailure ? ` (${e(v.progressFailure)})` : ""}. Check access to the uninstall records and reload this page.</p>`;
  const p = v.progress.value;
  if (p === null) return `${h}<p>No uninstall has started.</p>`;
  const mailed =
    p.report_mailed_at === null
      ? "The final report has not been mailed yet."
      : `The final report was mailed at ${e(p.report_mailed_at)}.`;
  return `${h}<p>${UNINSTALL_PROGRESS_SOURCE}</p><p>${e(STATE_WORDS[p.state])} Last written ${e(p.updated_at)}. ${mailed}</p><ol class="uninstall-progress">${progressWords(
    p,
  )
    .map((l) => `<li>${commandStep(l.replace(/^[0-9]+\. /, ""), UNINSTALL_COMMAND, OPERATOR_SESSION)}</li>`)
    .join(
      "",
    )}</ol><p class="muted">This page follows the uninstall until the console workload is removed. After that, continue in your terminal.</p>`;
}

/** The Uninstall sections, drawn inside the install's page. */
export function uninstallSections(v: UninstallView): string {
  const { state, plan, stacks } = resolveUninstall(v, true);
  const open = `<section class="card uninstall" id="uninstall"><h2>Uninstall</h2><p class="lede">${e(UNINSTALL_WORDS.lede)}</p>`;
  if (state.kind === "pre_signature")
    return `${open}${preSignatureHtml(v)}${administratorRemovalHtml()}${progressHtml(v)}</section>`;
  if (state.kind === "genesis_unread")
    return `${open}<p class="warn">${e(UNINSTALL_WORDS.founded_unread)}</p>${administratorRemovalHtml()}${progressHtml(v)}</section>`;
  const defend = v.defend.kind === "read" ? v.defend.value : null;
  const blocked =
    state.kind === "blocked_defend" || state.kind === "blocked_scan"
      ? true
      : plan
        ? plan.refusal !== null
        : defend === null || defend.live_items > 0;
  return `${open}${holdsHtml(v, state.defend)}${dryRunHtml(v, plan)}${stackPreviewHtml(v, stacks)}${decommissionHtml(v, state, blocked, stacks)}${administratorRemovalHtml()}${progressHtml(v)}</section>`;
}
