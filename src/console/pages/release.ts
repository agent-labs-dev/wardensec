import { hubWatchOrganization } from "../../install/hub-names.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { commandSnippet, OPERATOR_SESSION } from "../terminal-command.js";
// the Release page. A release cannot widen trust on its own. It never reads a release's own summary of itself.

import { durationWords } from "../../authority/kernel/describe.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { FOLD_RULE_WORDS, FOLD_RULES_FORECLOSE } from "../../authority/kernel/fold-rule-words.js";
import {
  type DeltaChange,
  type DeltaItem,
  FOLD_RULE_TABLE,
  type FoldRule,
  type ReleaseRef,
} from "../../authority/kernel/trust.js";
import { inEffectOrder } from "../../gate/adoption-order.js";
import { releaseCommand } from "../../release/command.js";
import { CLASS_SHORT, pendingLines, type ReleaseTrust, rootLine } from "../../release/posture.js";
import { shownVersion } from "../../release/shown.js";
import { escHtml } from "../../render/escape.js";
import type { AffectedRules } from "../../rules/custom/upgrade.js";
import { inlineCopyCell } from "../components.js";
import { advisoryStatusHtml, type CanonicalAdvisoryStatus } from "../model/advisory-fetch.js";
import {
  adoptFields,
  adoptionDropsRules,
  adoptionHold,
  allowedRelease,
  type ConsoleStack,
  foldRulesTurnOn,
  goesBack,
  indexEnded,
  latestSigned,
  missingFoldRules,
  type ReturnOffer,
  repairAdoptFields,
  returnOffer,
  runningSourceCommit,
  type StockedRead,
  type StockedRelease,
  stockedOffer,
  type VersionChange,
  type WaitingAdoption,
} from "../stocked-releases.js";
import { VERSION_VERDICT_WORDS as VVW } from "../words/ops.js";
import { adoptionHoldWords, VERSION_WORDS as VW } from "../words/version.js";
import { isoDateTimeWords } from "../words/when.js";
import { isWaiting, type Signing, stopButton, vetoTooLate } from "./pending.js";

/** One sentence per delta change. Widening first, as the kernel lists them. */
export const DELTA_WORDS: Readonly<Record<DeltaChange, string>> = {
  root_added: "Trusts a new hardware root",
  model_trusted: "Trusts a passkey model it denied",
  license_key_added: "Accepts a new license key",
  license_key_extended: "Accepts a license key for longer",
  never_quiet_removed: "Lets a rule be quieted that never could be",
  default_quieter: "Makes a default quieter",
  floor_lowered: "Lowers a floor",
  kernel_changed: "Changes the kernel, the code that decides what counts",
  guard_changed:
    "Changes the code that keeps a compromise to denial only (the verifier, the function that writes containment policies or the enclave)",
  guard_unknown: "Names no guarded code this console can compare",
  unreadable: "Holds a trust file this console could not compare",
  duty_removed: "Drops a duty the Watchdog must perform",
  duty_weakened: "Weakens a duty the Watchdog must perform",
  root_removed: "Stops trusting a hardware root",
  model_denied: "Denies a passkey model",
  license_key_removed: "Stops accepting a license key",
  license_key_shortened: "Accepts a license key for less time",
  never_quiet_added: "Adds a rule that can never be quieted",
  default_louder: "Makes a default louder",
  floor_raised: "Raises a floor",
  duty_added: "Adds a duty the Watchdog must perform",
  duty_strengthened: "Strengthens a duty the Watchdog must perform",
};

export interface ReleaseInput {
  readonly state: FoldState;
  /** The release this console runs, as its launcher verified it; absent when the console does not know. */
  readonly running: ReleaseRef | null;
  readonly signing: Signing | null;
  /** The time of this request (ms). The read of the release bucket can be some minutes older. */
  readonly now_ms: number;
  /** The keys behind the running release, as its launcher verified them; null or absent when not known. */
  readonly trust?: ReleaseTrust | null;
  /**
   * The written rules that read a field the release removes or changes (rules/custom/upgrade.ts affectedByDelta, over
   * the gate's derived detection delta); absent or null when this console does not know it.
   */
  readonly affected_rules?: AffectedRules | null;
  /** The loaded releases, verified; null when unread, absent when not wired. */
  readonly stocked?: StockedRead | null;
  /** How the stack this console runs in stands for a return; absent is unread, so no return is offered. */
  readonly consoleStack?: ConsoleStack;
  /** The signed adoptions still in their wait. */
  readonly waiting?: readonly WaitingAdoption[];
  readonly repairCommitment?: string;
  /** Canonical advisory-list freshness, shared identically with Settings, Install, Health, and Vulnerabilities. */
  readonly advisory?: CanonicalAdvisoryStatus;
}

const deltaList = (items: readonly DeltaItem[]): string =>
  `<ul class="delta">${items
    .map(
      (i) =>
        `<li>${escHtml(DELTA_WORDS[i.change])}: <span class="mono">${escHtml(i.subject)}</span> (${escHtml(i.file)})</li>`,
    )
    .join("")}</ul>`;

const adoptForm = (
  signing: Signing,
  fields: string,
  id: string,
  repair?: string,
  words?: { readonly cls: string; readonly note: string; readonly button: string },
): string =>
  authorityDraftForm(
    "release.adopt",
    `<input type="hidden" name="intent" value="${escHtml(signing.intent)}"><input type="hidden" name="class" value="${escHtml(words?.cls ?? "root")}"><input type="hidden" name="fields" value="${escHtml(fields)}">${repair === undefined ? "" : `<input type="hidden" name="repair_commitment" value="${escHtml(repair)}">`}<label for="${id}">${escHtml(words?.note ?? (repair === undefined ? "Why you adopt it" : "Why you are repairing it"))}</label><input type="text" id="${id}" name="note" maxlength="200" required><button type="submit" class="primary">${escHtml(words?.button ?? (repair === undefined ? "Adopt this release" : "Review repair"))}</button>`,
  );

/** The Ledger rules block: the one turn-on record after an upgrade that left rules off, or since when they are in force. */
function ledgerRulesHtml(input: ReleaseInput): string {
  const adopted = input.state.trust.adopted;
  if (adopted === null) return "";
  const head = `<section class="release-rules" id="ledger-rules"><h2>${escHtml(VW.rules_heading)}</h2>`;
  const turnOn = foldRulesTurnOn(input.state);
  if (turnOn !== null) {
    const items = turnOn.missing
      .map((r) => `<li>${escHtml(FOLD_RULE_WORDS[r as keyof typeof FOLD_RULE_WORDS] ?? r)}</li>`)
      .join("");
    const form =
      input.signing === null
        ? ""
        : adoptClosed(input, adopted.release_sha256) ||
          adoptForm(input.signing, turnOn.fields, "rules-note", undefined, {
            cls: turnOn.missing.every((r) => FOLD_RULE_TABLE[r as FoldRule].restraining) ? "restraint" : "root",
            note: VW.rules_note_label,
            button: VW.rules_button,
          });
    return `${head}<p>${escHtml(VW.rules_off)}</p><p>${escHtml(VW.rules_turn_on(turnOn.missing.length))}:</p><ul class="delta">${items}</ul><p>${escHtml(FOLD_RULES_FORECLOSE)}</p>${form}</section>`;
  }
  if (missingFoldRules(input.state).length > 0) return "";
  const since = inEffectOrder(input.state.install_records.adoptions).at(-1)?.effective_at ?? null;
  if (since === null) return `${head}<p>${escHtml(VW.rules_in_force_genesis)}</p></section>`;
  const at = new Date(since).toISOString();
  return `${head}<p>${escHtml(VW.rules_in_force_since(isoDateTimeWords(at)))}</p></section>`;
}

function adoptionWait(state: FoldState): string {
  return VW.wait(state.adoption_review === undefined ? undefined : durationWords(state.adoption_review.lock_s));
}

const releaseLine = (r: StockedRelease): string =>
  VW.release(shownVersion(r.version), r.seq, r.channel === "candidate");

/** The line that stands where a release's form would, or "" when it can be adopted. The draft route decides again. */
function adoptClosed(input: ReleaseInput, release_sha256: string, hold = holdOf(input, release_sha256)): string {
  if (hold === null) return "";
  return `<p class="warn" data-adopt-closed>${escHtml(adoptionHoldWords(hold, input.stocked))}</p>`;
}
const holdOf = (input: ReleaseInput, release_sha256: string) =>
  adoptionHold(input.stocked, release_sha256, input.now_ms);

/** What the install service will also see change, from the two releases' own file lines. */
function changesHtml(changes: readonly VersionChange[], from: string): string {
  if (changes.length === 0) return `<p>${escHtml(VW.changes_none)}</p>`;
  const line = (c: VersionChange): string =>
    c.kind === "catalogue"
      ? VW.catalogue(c.file)
      : c.kind === "params"
        ? VW.params
        : c.kind === "trust_path"
          ? VW.trust_path(c.file)
          : VW.schema(c.store, c.to, from);
  return `<p>${escHtml(VW.changes_head)}</p><ul class="delta">${changes.map((c) => `<li>${escHtml(line(c))}</li>`).join("")}</ul><p>${escHtml(VW.changes_scope)}</p>`;
}

/** The one older release this install may go back to: the plan command and the approval, or why it may not. */
function returnHtml(input: ReleaseInput, back: ReturnOffer): string {
  const r = back.release;
  const version = shownVersion(r.version);
  const closed = back.blocked === null ? adoptClosed(input, r.release_sha256) : "";
  const offered = back.blocked === null && closed === "";
  const heading = offered ? VW.return_heading(version) : VW.return_refused_heading(version);
  const head = `<h3 id="return">${escHtml(heading)}</h3><p>${escHtml(VW.return_loaded(releaseLine(r)))}<span class="mono">${escHtml(r.release_sha256)}</span>.</p>`;
  if (back.blocked !== null) return `${head}<p class="warn">${escHtml(VW.return_blocked[back.blocked])}</p>`;
  if (closed !== "") return `${head}${closed}`;
  const form =
    input.signing === null
      ? ""
      : adoptForm(input.signing, back.fields, "adopt-return-note", undefined, {
          cls: "root",
          note: VW.return_note_label,
          button: VW.return_heading(version),
        });
  return `${head}<p>${escHtml(VW.return_steps)}</p>${commandSnippet(releaseCommand("upgrade", undefined, [], version), OPERATOR_SESSION)}<p>${escHtml(`${adoptionWait(input.state)} ${VW.return_settings}`)}</p>${form}`;
}

/** A signed return in its wait while the console stack is not settled: why it cannot finish, and the way to stop it
 * while there still is one here. */
function returnWaitingHtml(input: ReleaseInput, read: StockedRead, stack: ConsoleStack): string {
  if (stack === "usable") return "";
  const back = input.waiting?.find(({ release }) => release !== null && goesBack(input.state, read, release) === true);
  const release = allowedRelease(read, back?.release?.release_sha256 ?? "");
  if (back === undefined || release === undefined) return "";
  const { decision } = back;
  const open = isWaiting(decision) && !vetoTooLate(decision, input.now_ms, true);
  const head = `<h3 id="return">${escHtml(VW.return_waits_heading(shownVersion(release.version)))}</h3><p class="warn">${escHtml((open ? VW.return_waits : VW.return_closing)[stack])}</p>`;
  if (!open) return head;
  const stop = input.signing === null ? null : stopButton(decision, input.signing, input.now_ms);
  return `${head}${stop || `<p>${escHtml(VW.return_waits_cancel)} <a href="/pending">${escHtml(VW.return_waits_link)}</a></p>`}`;
}

/** Install › Version's Available block: the newer releases loaded into the release bucket, Adopt for the newest, and
 * the return to the one before. */
export function availableHtml(input: ReleaseInput): string {
  const read = input.stocked;
  if (read === undefined) return "";
  const head = '<section class="release-available"><h2>Available</h2>';
  if (read === null) return `${head}<p>${escHtml(VW.unread)}</p></section>`;
  const o = stockedOffer(input.state, read);
  const parts: string[] = [head];
  if (o.adoptedRefused !== null) parts.push(`<p class="warn">${escHtml(VW.adopted_refused(o.adoptedRefused))}</p>`);
  if (o.offer === null) {
    parts.push(`<p>${escHtml(o.blocked === null ? VW.none_newer : VW[o.blocked])}</p>`);
  } else {
    const r = o.offer.release;
    parts.push(
      `<p>${escHtml(VW.loaded(releaseLine(r)))}<span class="mono">${escHtml(r.release_sha256)}</span>, kernel <span class="mono">${escHtml(r.kernel_sha256)}</span>.</p>`,
      `<p>${escHtml(`${VW.moves(shownVersion(r.version))} ${adoptionWait(input.state)}`)}</p>`,
      `<p>${escHtml(VW.keeps_trust)}</p>`,
      o.offer.delta.length === 0 ? `<p>${escHtml(VW.same_code)}</p>` : deltaList(o.offer.delta),
      changesHtml(o.offer.changes, input.state.trust.adopted?.version ?? ""),
    );
    const runsIt = !input.state.trust.current && input.running?.release_sha256 === r.release_sha256;
    const closed = adoptClosed(input, r.release_sha256);
    if (adoptionDropsRules(input.state, r)) parts.push(`<p class="warn">${escHtml(VW.rules_cannot_drop)}</p>`);
    else if (runsIt) parts.push(closed === "" ? `<p>${escHtml(VW.runs_it)}</p>` : "");
    else if (closed !== "") parts.push(closed);
    else if (input.signing !== null) parts.push(adoptForm(input.signing, o.offer.fields, "adopt-stocked-note"));
  }
  const stack = input.consoleStack ?? "unread";
  const back = returnOffer(input.state, read, stack);
  const waits = returnWaitingHtml(input, read, stack);
  if (waits !== "") parts.push(waits);
  else if (back !== null) parts.push(returnHtml(input, back));
  for (const r of o.skipped) parts.push(`<p>${escHtml(VW.skipped(releaseLine(r)))}</p>`);
  for (const r of o.candidates) parts.push(`<p>${escHtml(VW.candidate(releaseLine(r)))}</p>`);
  for (const r of o.older) {
    if (r.release_sha256 !== back?.release.release_sha256) parts.push(`<p>${escHtml(VW.older(releaseLine(r)))}</p>`);
  }
  for (const f of read.refused) {
    parts.push(`<p class="warn">${escHtml(VW.refused(f.release_sha256.slice(0, 12), f.code))}</p>`);
  }
  parts.push("</section>");
  return parts.join("");
}

/** The Adopt card's line on written rules: each customer and pack rule the release's field changes reach, by id;
 * nothing when not known.
 */
export function affectedRulesHtml(affected: AffectedRules | null | undefined): string {
  if (affected === null || affected === undefined) return "";
  if (affected.customer.length === 0 && affected.pack.length === 0) {
    return "<p>No written rule reads a field this release removes or changes.</p>";
  }
  const part = (label: string, ids: readonly string[]) => (ids.length === 0 ? [] : [`${label} ${ids.join(", ")}`]);
  const named = [...part("your rules", affected.customer), ...part("pack rules", affected.pack)].join("; ");
  return `<p class="affected-rules">${escHtml(`This release removes or changes a field these written rules read: ${named}. Each is unobserved until it is updated, and says so every run.`)}</p>`;
}

/** The release-trust block: every line escaped, each from a closed shape (trust-card.ts releaseTrustOf). */
export function releaseTrustHtml(trust: ReleaseTrust | null): string {
  const head = `<section class="release-trust"><h2>${VW.keys_heading}</h2>`;
  if (trust === null) return `${head}<p>${VW.keys_unread}</p></section>`;
  const signers = new Set(trust.signers.map((signer) => signer.kid));
  const rows = trust.keys
    .map(
      (key) =>
        `<tr><th scope="row"><code>${escHtml(key.kid)}</code></th><td>${escHtml(key.role)}</td><td>${escHtml(CLASS_SHORT[key.class])}</td><td>${escHtml(key.custody ?? "—")}</td><td>${signers.has(key.kid) ? VW.signed : "—"}</td></tr>`,
    )
    .join("");
  const columns = VW.key_columns.map((column) => `<th scope="col">${escHtml(column)}</th>`).join("");
  const pending = pendingLines(trust);
  return [
    head,
    `<p>${escHtml(rootLine(trust))}. ${escHtml(VW.signature_count(signers.size, trust.thresholds.release))}</p>`,
    `<div class="scroll"><table class="release-keys"><thead><tr>${columns}</tr></thead><tbody>${rows}</tbody></table></div>`,
    trust.keys.some((key) => key.class === "software") ? `<p class="muted">${escHtml(VW.custody)}</p>` : "",
    pending.length === 0
      ? `<p>${VW.no_pending}</p>`
      : `<ul>${pending.map((line) => `<li>${escHtml(line)}</li>`).join("")}</ul>`,
    "</section>",
  ].join("");
}

/** The Release page's body. */
export function releaseBody(input: ReleaseInput): string {
  return `<h1>Release</h1>${versionHtml(input)}`;
}

/** A release fingerprint short enough to compare by eye, its whole value behind an inline Copy control. */
function hashCell(sha: string): string {
  return inlineCopyCell({
    shortText: sha.slice(0, 12),
    fullValue: sha,
    copyAttr: "release",
    ariaLabel: "Copy the whole fingerprint",
    buttonText: VW.copy,
    tag: "span",
  });
}

/** The latest signed release on offer: one line of words, and its fingerprint cell. */
function latestRow(input: ReleaseInput): { words: string; cell: string; kernel: string } {
  const read = input.stocked;
  if (read === undefined) return { words: VW.latest_unwired, cell: "", kernel: "" };
  if (read === null) return { words: VW.latest_unread, cell: "", kernel: "" };
  const latest = latestSigned(read);
  if (latest === null) return { words: VW.latest_none, cell: "", kernel: "" };
  const adopted = input.state.trust.adopted;
  const at = adopted === null ? undefined : read.releases.find((r) => r.release_sha256 === adopted.release_sha256);
  const same = input.running?.release_sha256 === latest.release_sha256;
  const note = same
    ? VW.latest_same
    : latest.channel === "candidate"
      ? VW.latest_candidate
      : at === undefined
        ? VW.latest_uncompared
        : latest.seq <= at.seq
          ? VW.latest_older
          : VW.latest_newer;
  const when =
    read.read_at_ms === undefined
      ? ""
      : ` ${VW.latest_checked(isoDateTimeWords(new Date(read.read_at_ms).toISOString()))}`;
  return {
    words: `${VW.latest_line(shownVersion(latest.version), latest.seq, note)}.${when}`,
    cell: hashCell(latest.release_sha256),
    // The signed release list names each release by its own fingerprint only; its kernel is read once it is loaded.
    kernel: "",
  };
}

/** The release table at the top of Install › Version: three rows, the fingerprints shortened, nothing in running prose. */
function releaseTable(input: ReleaseInput): string {
  const adopted = input.state.trust.adopted;
  const latest = latestRow(input);
  const row = (name: string, words: string, cell: string, kernel: string) =>
    `<tr><th scope="row">${escHtml(name)}</th><td>${escHtml(words)}</td><td>${cell}</td><td>${kernel}</td></tr>`;
  const rows = [
    row(
      VW.row_running,
      input.running === null ? VW.not_running : shownVersion(input.running.version),
      input.running === null ? "" : hashCell(input.running.release_sha256),
      input.running === null ? "" : hashCell(input.running.kernel_sha256),
    ),
    row(
      VW.row_adopted,
      adopted === null ? VW.none_adopted : shownVersion(adopted.version),
      adopted === null ? "" : hashCell(adopted.release_sha256),
      adopted === null ? "" : hashCell(adopted.kernel_sha256),
    ),
    row(VW.row_latest, latest.words, latest.cell, latest.kernel),
  ].join("");
  return `<div class="scroll"><table class="release-now" data-release-now><thead><tr>${VW.heads.map((h) => `<th scope="col">${h === "" ? '<span class="sr-only">Item</span>' : escHtml(h)}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div>`;
}

export function releaseSourceHtml(commit: string | null): string {
  return commit === null ? "" : `<p class="muted">Release source <code>${escHtml(commit)}</code>.</p>`;
}

/** Plain-English first block answering "Genuine & current?" + structured "How to upgrade". */
function versionVerdictHtml(input: ReleaseInput): string {
  const runningVer = input.running === null ? VW.not_running : shownVersion(input.running.version);
  const trust = input.trust ?? null;
  const sigCount = trust === null ? 0 : new Set(trust.signers.map((s) => s.kid)).size;
  const sigReq = trust?.thresholds.release ?? 0;
  const genuine = input.running !== null && trust !== null && sigReq > 0 && sigCount >= sigReq;
  const sigText = trust === null ? VVW.sigs_unread : VVW.sigs_verified(sigCount, sigReq);
  const read = input.stocked;
  const adopted = input.state.trust.adopted;
  const at = read?.releases.find((r) => r.release_sha256 === adopted?.release_sha256);
  const matches =
    input.running !== null &&
    adopted !== null &&
    input.running.release_sha256 === adopted.release_sha256 &&
    input.running.kernel_sha256 === adopted.kernel_sha256;
  const reason =
    read === undefined
      ? VW.latest_unwired
      : read === null
        ? VW.unread
        : adopted === null
          ? VW.none_adopted
          : !matches
            ? VVW.adoption_mismatch
            : at === undefined
              ? VW.adopted_unknown
              : null;
  const verified = genuine && reason === null;
  const newer = at === undefined ? undefined : read?.releases.find((r) => r.channel === "stable" && r.seq > at.seq);
  const answer = !verified ? VVW.unknown : newer ? VVW.no : VVW.yes;
  const tone = !verified ? "neutral" : newer ? "warn" : "ok";
  const line =
    input.running === null
      ? VW.not_running
      : !genuine
        ? VVW.unverified(runningVer)
        : reason !== null
          ? VVW.current_unknown(runningVer, sigText, reason)
          : newer
            ? VVW.genuine_behind(runningVer, shownVersion(newer.version), sigText)
            : VVW.genuine_current(runningVer, sigText);
  const wait = input.state.adoption_review?.lock_s;
  const upgrade = hubWatchOrganization(input.state.genesis?.params ?? [])
    ? `<p>${escHtml(VVW.upgrade_organization)}</p>`
    : `<ul><li>${escHtml(VVW.upgrade_source)}</li>` +
      `<li>${escHtml(VVW.upgrade_command_label)} ${commandSnippet(VVW.upgrade_command, OPERATOR_SESSION)}</li>` +
      `<li>${escHtml(VVW.upgrade_delay(wait === undefined ? undefined : durationWords(wait)))}</li>` +
      `<li>${escHtml(VVW.upgrade_rollback)}</li></ul>`;
  const pillCls = tone === "ok" ? " ok" : tone === "warn" ? " warn" : "";
  return `<section class="card" data-version-verdict="${tone}"><h2>${escHtml(VVW.heading)} <span class="pill${pillCls}">${escHtml(answer)}</span></h2><p>${escHtml(line)}</p></section><section class="card" data-upgrade-block><h2>${escHtml(VVW.upgrade_heading)}</h2>${upgrade}</section>`;
}

/** The end date of the signed release index, judged now. */
function indexEndHtml(read: StockedRead | null | undefined, now: number): string {
  if (read?.index_expires === undefined) return "";
  const at = isoDateTimeWords(read.index_expires);
  const ended = indexEnded(read, now);
  return `<p${ended ? ' class="warn"' : ""} data-index-end>${escHtml(ended ? VW.index_ended(at) : VW.index_ends(at))}</p>`;
}

/** Install › Version: genuine/current verdict first, upgrade block, release table, and folded signing details. */
export function versionHtml(input: ReleaseInput): string {
  const t = input.state.trust;
  const parts: string[] = [
    versionVerdictHtml(input),
    releaseTable(input),
    indexEndHtml(input.stocked, input.now_ms),
    releaseSourceHtml(runningSourceCommit(input.stocked)),
  ];
  if (input.advisory !== undefined) parts.push(advisoryStatusHtml(input.advisory));
  parts.push(
    `<details class="fold" data-signing-details><summary>${escHtml(VVW.signing_fold)}</summary>${releaseTrustHtml(input.trust ?? null)}</details>`,
  );
  const repair = repairAdoptFields(input.state, input.stocked);
  const repairForm =
    input.signing !== null && repair !== null && input.repairCommitment !== undefined
      ? adoptClosed(input, t.adopted?.release_sha256 ?? "") ||
        adoptForm(input.signing, repair, "repair-note", input.repairCommitment)
      : "";
  if (t.current) {
    if (input.running !== null && input.running.release_sha256 === t.adopted?.release_sha256)
      parts.push(`<p>${escHtml(VW.console_matches_adoption)}</p>`);
    parts.push(repairForm);
    parts.push(availableHtml(input));
    parts.push(ledgerRulesHtml(input));
    return parts.join("");
  }
  if (input.running !== null && input.running.release_sha256 !== t.adopted?.release_sha256)
    parts.push(`<p>${escHtml(VW.console_differs_from_adoption)}</p>`);
  parts.push(repairForm);
  if (t.delta === null) {
    parts.push(
      `<p>The adopted release's files are not held here, so this console cannot say what adopting would change. ${escHtml(adoptionWait(input.state))}</p>`,
    );
  } else {
    parts.push(`<p>${escHtml(t.delta.widens ? VW.widens : VW.narrows)} ${escHtml(adoptionWait(input.state))}</p>`);
    parts.push(t.delta.items.length === 0 ? "<p>The trust files are the same.</p>" : deltaList(t.delta.items));
  }
  parts.push(affectedRulesHtml(input.affected_rules));
  if (t.distrust_pending.length > 0) {
    parts.push(
      `<p>${escHtml(`Passkey models this release would distrust, which stay usable until adoption: ${t.distrust_pending.join(", ")}.`)}</p>`,
    );
  }
  const own = t.own;
  if (input.running !== null && adoptionDropsRules(input.state, input.running)) {
    parts.push(`<p class="warn">${escHtml(VW.rules_cannot_drop)}</p>`);
  } else if (input.running !== null && own !== null) {
    // Adopting what this console runs can be a return, and Available judges that one. Anything else is offered here,
    // but only as the bucket holds it: `running` can be what this console was started with.
    const { running, stocked, signing } = input;
    const sha = running.release_sha256;
    const back = goesBack(input.state, stocked ?? null, running);
    const verified = stocked?.running?.release_sha256 === sha ? stocked.running : null;
    const closed = adoptClosed(input, sha) || (verified === null ? adoptClosed(input, sha, "not_listed") : "");
    if (back === "unread") parts.push(closed || `<p class="warn">${escHtml(VW.return_blocked.unread)}</p>`);
    // Available names no return to a release that the index refuses, so the reason stands here.
    else if (back) parts.push(holdOf(input, sha) === "not_listed" ? closed : "");
    else if (signing !== null)
      parts.push(closed || (verified === null ? "" : adoptForm(signing, adoptFields(verified, own), "adopt-note")));
  }
  parts.push(availableHtml(input));
  parts.push(ledgerRulesHtml(input));
  return parts.join("");
}
