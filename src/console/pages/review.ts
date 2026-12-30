import { FIRST_SIGNATURE_WORDS } from "../../authority/words/first-signature.js";
import { runRequestBodyHash } from "../../policy/run-requests.js";
import { escHtml } from "../../render/dashboard.js";
import type { RenewQueueSkipped } from "../authority/renew-queue.js";
import { errorCard } from "../components.js";
import { button, pageHeader, shell } from "../html.js";
import { html } from "../http.js";
import {
  type BodySection,
  type DecideTarget,
  type Draft,
  describeBody,
  FRESH_MS,
  HANDOFF_TTL_MS,
  type Refusal,
  runDecideFormId,
  signLink,
  targetPaths,
  whenText,
} from "../review.js";
import { activeNavForPath } from "../route-registry.js";
import { signingKeysOf } from "../signing-keys.js";
import type { ConsoleResponse, RequestContext } from "../types.js";
import { RENEW_BATCH_WORDS } from "../words/exceptions.js";
import { PASSKEY_WORDS } from "../words/passkeys.js";
import { REVIEW_WORDS } from "../words/review.js";
import { dateWords } from "../words/when.js";
import { passkeyFingerprint } from "./keepers.js";
import { checkChips } from "./plan.js";

// The review page: what an operator reads before the signer asks for a passkey.

// The last step: what the scanner does with this signature.
function scannerStep(): string {
  return "reads the request at its next scan and, if this install's limits allow it, continues straight into a run.";
}

export function sectionsHtml(sections: readonly BodySection[]): string {
  return sections
    .map(
      (s) =>
        `<section class="card"><h2>${escHtml(s.heading)}</h2><table class="decision"><thead class="sr-only"><tr><th scope="col">Field</th><th scope="col">Value</th></tr></thead><tbody>${s.rows
          .map(([label, value]) => `<tr><th scope="row">${escHtml(label)}</th><td>${escHtml(value)}</td></tr>`)
          .join("")}</tbody></table></section>`,
    )
    .join("");
}

export async function renderReview(ctx: RequestContext, draft: Draft): Promise<ConsoleResponse> {
  const cfg = ctx.deps.config.config;
  const paths = targetPaths(draft.target);
  const signing = cfg.console.signing_hostname ?? null;
  const keys = await signingKeysOf(ctx);
  const credentials = keys.all.map((c) => c.id);
  let action: string;
  if (signing === null) {
    action =
      '<p class="bad">console.signing_hostname is not set, so nothing can be signed. Set it in the config and redeploy the console and the signer.</p>';
  } else if (credentials.length === 0 && keys.unread) {
    action = `<p class="bad">${escHtml(PASSKEY_WORDS.ledger_unread)}</p>`;
  } else if (credentials.length === 0) {
    action =
      '<p>You hold no passkey yet, so you cannot sign this.</p><p><a class="button" href="/passkeys">Register a passkey</a></p>';
  } else {
    // The intent is for the decide route, bound to this exact body's hash so it cannot be replayed on another body.
    const decideForm = draft.body.kind === "run" ? runDecideFormId(runRequestBodyHash(draft.body)) : paths.decideForm;
    const intent = ctx.deps.intents.issue(ctx.identity.key, decideForm, ctx.now.getTime(), HANDOFF_TTL_MS);
    const href = signLink(signing, {
      v: 1,
      return: paths.decide,
      intent,
      body: draft.body,
      credentials,
      context: { title: draft.title },
    });
    // The signer states the same deadline, worked out from the body's own creation time.
    const deadline = whenText(new Date(Date.parse(draft.body.created) + FRESH_MS).toISOString());
    const late = `Sign before ${escHtml(deadline)}: the console refuses a draft more than 15 minutes old.`;
    // A new tab: signing in on the signer's host can drop the fragment, and this page, rendered from a POST, stays open
    // for a second click instead of a second draft.
    action = `<p><a class="button" href="${escHtml(href)}" target="_blank" rel="noopener">Sign with passkey</a></p><p class="muted">The signer opens ${escHtml(signing)} in a new tab and this page stays open: if signing in there loses the decision, choose Sign with passkey again. ${late}</p>`;
  }
  const step = scannerStep();
  const second =
    "Your passkey signs on this device. The signer sends the signature back here, and the console checks it and records the decision at once.";
  const next = `<ol><li>The signer is a separate page on ${escHtml(signing ?? "the signing hostname")} that the console cannot serve or change. It reads this decision from its own link, shows it again in these words and computes what your passkey signs. Check that it says what this page says.</li><li>${escHtml(second)}</li><li>The scanner verifies the signature again and ${escHtml(step)}</li></ol>`;
  const body = `<h1>Review before you sign</h1><p class="lede">${escHtml(draft.summary)}</p>${sectionsHtml(describeBody(draft.body))}<div class="card"><h2>What happens next</h2>${next}${action}</div><p><a href="${escHtml(paths.back)}">${escHtml(paths.backLabel)} without signing</a></p>`;
  return html(
    200,
    shell({
      title: "Review a decision",
      nonce: ctx.nonce,
      instance: cfg.instance_id,
      role: ctx.role,
      active: null,
      body,
    }),
  );
}

// Every refusal is a sentence that names the fix, and says nothing was drafted or recorded.
export function renderRefusal(
  ctx: Pick<RequestContext, "nonce" | "deps" | "role">,
  target: DecideTarget,
  refusal: Refusal,
  stage: "draft" | "decide",
): ConsoleResponse {
  const paths = targetPaths(target);
  const title = stage === "draft" ? "Not drafted" : "Not recorded";
  const back = { href: paths.back, label: paths.backLabel };
  return html(
    refusal.status,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: activeNavForPath(back.href),
      flash: { kind: "error", text: refusal.text },
      body: errorCard({ status: refusal.status, title, cause: refusal.text, back }),
    }),
  );
}

// A plain GET on a POST-only action path: nothing was submitted. Answer 405 Method Not Allowed with Allow: POST and a
// link back to the owning page instead of blaming an ended sign-in session.
export function renderNotRecorded(
  ctx: Pick<RequestContext, "nonce" | "deps" | "role">,
  target: DecideTarget | null,
  firstSignature = false,
): ConsoleResponse {
  const paths = target === null ? null : targetPaths(target);
  const from = firstSignature ? "your first signature" : paths === null ? "its page" : paths.draftFrom;
  const back = firstSignature
    ? { href: "/genesis", label: "Back to your first signature" }
    : paths === null
      ? { href: "/", label: "Back to Home" }
      : { href: paths.back, label: paths.backLabel };
  const said = firstSignature
    ? `Nothing was sent or signed: this address accepts form submissions only. Start from ${from}.`
    : `Nothing was sent: this address accepts form submissions only. Start from ${from}.`;
  return {
    ...html(
      405,
      shell({
        title: "Nothing was sent",
        nonce: ctx.nonce,
        instance: ctx.deps.config.config.instance_id,
        role: ctx.role,
        active: activeNavForPath(back.href),
        body: errorCard({ status: 405, title: "Nothing was sent", cause: said, back }),
      }),
    ),
    allow: "POST",
  };
}

// ---------------------------------------------------------------------------------------------------------------
//
// The authority review page and the Recorded page. The review leads with the change in plain words: what changes, from
// what to what, what kind of change it is, how many keepers must sign and why.

export interface AuthorityReviewInput {
  /** The setting's headline, or the kernel's sentence for the body; null when neither could be read. */
  readonly lede: string | null;
  /** A setting's value before and after, formatted as Settings formats it; null for any other decision. */
  readonly fromTo: string | null;
  /** What kind of change it is, in sentences: the warrant line, or the kernel's class and waiting words. */
  readonly effect: readonly string[];
  readonly quorum: number;
  /** The note the body carries: the why. */
  readonly note: string;
  /** The signer link, carrying the exact record below. */
  readonly link: string;
  /** The body's canonical text, exactly as the signer link carries it. */
  readonly text: string;
  readonly decisionWords: string;
  readonly installWords: string;
  readonly floating: boolean;
  /** What a kind shows beyond its warrant, as HTML built from the record's own body: a managed order's review. */
  readonly detail?: string;
}

export function authorityReviewBody(r: AuthorityReviewInput): string {
  const lede = r.lede === null ? "" : `<p class="lede">${escHtml(r.lede)}</p>`;
  const change = r.fromTo === null ? "" : `<p class="change">${escHtml(r.fromTo)}</p>`;
  const effect = r.effect.length === 0 ? "" : `<p class="warrant">${escHtml(r.effect.join(" "))}</p>`;
  const why = `<dl><dt>${escHtml(REVIEW_WORDS.why)}</dt><dd>${escHtml(r.note)}</dd></dl>${r.detail ?? ""}`;
  const rows: [string, string][] = [
    [REVIEW_WORDS.decision_words, r.decisionWords],
    [REVIEW_WORDS.install_words, r.installWords],
    [REVIEW_WORDS.if_first, r.floating ? REVIEW_WORDS.floating : REVIEW_WORDS.re_sign],
  ];
  const exact = `<details class="exact-record"><summary>${escHtml(REVIEW_WORDS.exact)}</summary><dl>${rows
    .map(([k, v]) => `<dt>${escHtml(k)}</dt><dd>${escHtml(v)}</dd>`)
    .join("")}</dl><pre class="body mono">${escHtml(r.text)}</pre></details>`;
  return `<div class="card review"><h1>${escHtml(REVIEW_WORDS.title)}</h1>${lede}${change}${effect}<p>${escHtml(
    REVIEW_WORDS.keepers(r.quorum),
  )}</p>${why}<p><a class="button primary" href="${escHtml(r.link)}">${escHtml(REVIEW_WORDS.open_signer)}</a></p><p class="muted">${escHtml(
    REVIEW_WORDS.signer_note,
  )}</p>${exact}</div>`;
}

export function renderAuthorityReview(ctx: RequestContext, r: AuthorityReviewInput): ConsoleResponse {
  return html(
    200,
    shell({
      title: REVIEW_WORDS.title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: null,
      body: authorityReviewBody(r),
    }),
  );
}

export interface BatchRenewReviewItem {
  readonly seq: number;
  readonly label: string;
  readonly currentExpiresMs: number;
  readonly newExpiresIso: string | null;
  readonly effect: readonly string[];
  readonly quorum: number;
  readonly note: string;
  /** Present ONLY on the item currently drafted against the real ledger head; absent on queued items 2..N. */
  readonly drafted?: {
    readonly link: string;
    readonly text: string;
    readonly decisionWords: string;
    readonly installWords: string;
    readonly floating: boolean;
  };
}

function renderExactRecord(d: NonNullable<BatchRenewReviewItem["drafted"]>): string {
  const rows: [string, string][] = [
    [REVIEW_WORDS.decision_words, d.decisionWords],
    [REVIEW_WORDS.install_words, d.installWords],
    [REVIEW_WORDS.if_first, d.floating ? REVIEW_WORDS.floating : REVIEW_WORDS.re_sign],
  ];
  return `<details class="exact-record"><summary>${escHtml(REVIEW_WORDS.exact)}</summary><dl>${rows
    .map(([k, v]) => `<dt>${escHtml(k)}</dt><dd>${escHtml(v)}</dd>`)
    .join("")}</dl><pre class="body mono">${escHtml(d.text)}</pre></details>`;
}

/**
 * Single review page for a multi-exception renewal workflow: lists every selected exception in full in fold order,
 * explains that each is signed separately and takes effect one by one, and offers a signer link ONLY for item 1.
 */
export function renderBatchRenewReview(ctx: RequestContext, items: readonly BatchRenewReviewItem[]): ConsoleResponse {
  const total = items.length;
  const cards = items
    .map((item, idx) => {
      const step = idx + 1;
      const effect = item.effect.length === 0 ? "" : `<p class="warrant">${escHtml(item.effect.join(" "))}</p>`;
      const currentExpiry = dateWords(item.currentExpiresMs);
      const change = `<p>${escHtml(
        item.newExpiresIso === null
          ? RENEW_BATCH_WORDS.queued_expiry(currentExpiry)
          : RENEW_BATCH_WORDS.changes_until(currentExpiry, item.newExpiresIso.slice(0, 10)),
      )}</p>`;
      const action =
        item.drafted !== undefined
          ? `<p><a class="button primary" href="${escHtml(item.drafted.link)}">${escHtml(RENEW_BATCH_WORDS.open_signer(step, total))}</a></p>${renderExactRecord(item.drafted)}`
          : `<p class="muted" data-renew-queued>${escHtml(RENEW_BATCH_WORDS.queued_note(step))}</p>`;
      return (
        `<li class="card review" data-renew-item="${item.seq}" data-renew-step="${step}">` +
        `<h2>${escHtml(RENEW_BATCH_WORDS.step(step, total))}: ${escHtml(item.label)}</h2>` +
        change +
        effect +
        `<p>${escHtml(REVIEW_WORDS.keepers(item.quorum))}</p>` +
        `<dl><dt>${escHtml(REVIEW_WORDS.why)}</dt><dd>${escHtml(item.note)}</dd></dl>` +
        action +
        `</li>`
      );
    })
    .join("");
  const body =
    `<div class="card"><h1>${escHtml(RENEW_BATCH_WORDS.heading(total))}</h1>` +
    `<p>${escHtml(RENEW_BATCH_WORDS.intro(total))}</p>` +
    `<p class="muted">${escHtml(REVIEW_WORDS.signer_note)}</p>` +
    `<p><a href="/findings">${escHtml(RENEW_BATCH_WORDS.back)}</a></p></div>` +
    `<ol class="renew-queue" data-renew-queue>${cards}</ol>`;
  return html(
    200,
    shell({
      title: RENEW_BATCH_WORDS.title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "findings",
      body,
    }),
  );
}

export interface RenewQueueStepInput {
  readonly landedSeq: number;
  readonly landedWords: string;
  readonly done: number;
  readonly total: number;
  readonly skipped: readonly RenewQueueSkipped[];
  readonly next: {
    readonly step: number;
    readonly seq: number;
    readonly label: string;
    readonly currentExpiresMs: number;
    readonly newExpiresIso: string;
    readonly effect: readonly string[];
    readonly quorum: number;
    readonly note: string;
    readonly drafted: NonNullable<BatchRenewReviewItem["drafted"]>;
  } | null;
  readonly remainingAfterNext: readonly number[];
}

/** Shown right after one queued renewal lands: confirms the landed record, shows skipped items, and hands off the next. */
export function renderRenewQueueStep(ctx: RequestContext, input: RenewQueueStepInput): ConsoleResponse {
  const words =
    input.landedWords === ""
      ? ""
      : ` ${escHtml(REVIEW_WORDS.recorded_words_label)} <span class="mono">${escHtml(input.landedWords)}</span>.`;
  const receipt = `<p>${escHtml(REVIEW_WORDS.recorded(input.landedSeq))}${words}</p>`;
  const progress = `<p class="lede" data-renew-progress>${escHtml(RENEW_BATCH_WORDS.progress(input.done, input.total))}</p>`;
  const skippedHtml =
    input.skipped.length === 0
      ? ""
      : `<section class="card" data-renew-skipped><h2>${escHtml(RENEW_BATCH_WORDS.skipped_heading)}</h2><ul>${input.skipped
          .map(
            (s) =>
              `<li data-renew-skipped-seq="${s.seq}" data-renew-skipped-reason="${escHtml(s.reason)}">${escHtml(RENEW_BATCH_WORDS.skipped_row(s.seq, s.reason))}</li>`,
          )
          .join("")}</ul></section>`;
  if (input.next === null) {
    const body =
      `<div class="card review" data-renew-complete><h1>${escHtml(RENEW_BATCH_WORDS.complete_heading(input.done, input.total))}</h1>` +
      progress +
      receipt +
      `<p><a class="button primary" href="/findings">${escHtml(RENEW_BATCH_WORDS.back)}</a></p></div>` +
      skippedHtml;
    return html(
      200,
      shell({
        title: RENEW_BATCH_WORDS.complete_heading(input.done, input.total),
        nonce: ctx.nonce,
        instance: ctx.deps.config.config.instance_id,
        role: ctx.role,
        active: "findings",
        body,
      }),
    );
  }
  const n = input.next;
  const effect = n.effect.length === 0 ? "" : `<p class="warrant">${escHtml(n.effect.join(" "))}</p>`;
  const change = `<p>${escHtml(
    RENEW_BATCH_WORDS.changes_until(dateWords(n.currentExpiresMs), n.newExpiresIso.slice(0, 10)),
  )}</p>`;
  const remainingHtml =
    input.remainingAfterNext.length === 0
      ? ""
      : `<p class="muted" data-renew-remaining="${input.remainingAfterNext.length}">${escHtml(
          `${input.remainingAfterNext.length} more queued after this step.`,
        )}</p>`;
  const body =
    `<div class="card"><h1>${escHtml(RENEW_BATCH_WORDS.next_heading(input.done, input.total))}</h1>` +
    progress +
    receipt +
    `<p class="muted">${escHtml(RENEW_BATCH_WORDS.stop_early_note(input.done))}</p>` +
    `<p><a href="/findings">${escHtml(RENEW_BATCH_WORDS.stop_early)}</a></p></div>` +
    skippedHtml +
    `<section class="card review" data-renew-item="${n.seq}" data-renew-step="${n.step}">` +
    `<h2>${escHtml(RENEW_BATCH_WORDS.step(n.step, input.total))}: ${escHtml(n.label)}</h2>` +
    change +
    effect +
    `<p>${escHtml(REVIEW_WORDS.keepers(n.quorum))}</p>` +
    `<dl><dt>${escHtml(REVIEW_WORDS.why)}</dt><dd>${escHtml(n.note)}</dd></dl>` +
    `<p><a class="button primary" href="${escHtml(n.drafted.link)}">${escHtml(RENEW_BATCH_WORDS.open_signer(n.step, input.total))}</a></p>` +
    `<p class="muted">${escHtml(REVIEW_WORDS.signer_note)}</p>` +
    remainingHtml +
    renderExactRecord(n.drafted) +
    `</section>`;
  return html(
    200,
    shell({
      title: RENEW_BATCH_WORDS.next_heading(input.done, input.total),
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "findings",
      body,
    }),
  );
}

export interface RecordedInput {
  readonly seq: number;
  /** The record's check words. */
  readonly words: string;
  readonly firstSignature?: true;
  readonly firstPasskeys?: readonly { readonly fingerprint: string; readonly model: string | null }[];
  readonly back: { readonly href: string; readonly label: string };
  /** The changed setting's row as Settings renders it now, or null when the decision changed no setting. */
  readonly row: string | null;
}

/** The notary wrote it: say that, and only that, and show where it lands. `row` is rendered HTML from Settings. */
export function renderRecorded(ctx: RequestContext, r: RecordedInput): ConsoleResponse {
  // The check words are a code the keeper compares, not prose: monospace, which the plain-words reading skips.
  const status = r.firstSignature ? FIRST_SIGNATURE_WORDS.recorded(r.seq) : REVIEW_WORDS.recorded(r.seq);
  const label = r.firstSignature ? FIRST_SIGNATURE_WORDS.install : REVIEW_WORDS.recorded_words_label;
  const receipt = (r.firstPasskeys ?? [])
    .map(
      ({ fingerprint, model }) =>
        `<p>${escHtml(FIRST_SIGNATURE_WORDS.first_passkey_receipt)} ${passkeyFingerprint(fingerprint)}${model === null ? "" : ` · ${escHtml(model)}`}.</p>`,
    )
    .join("");
  const words = r.words === "" ? "" : ` ${escHtml(label)} <span class="mono">${escHtml(r.words)}</span>.`;
  const row =
    r.row === null ? "" : `<h2>${escHtml(REVIEW_WORDS.row_now)}</h2><div class="settings-body">${r.row}</div>`;
  const back = r.firstSignature
    ? `<a href="${escHtml(r.back.href)}">${escHtml(r.back.label)}</a>`
    : button(r.back.href, r.back.label, "primary");
  const record = `<p>${escHtml(status)}${words}</p>${receipt}${row}<p>${back}</p>`;
  const title = r.firstSignature ? REVIEW_WORDS.first_title : REVIEW_WORDS.recorded_title;
  return html(
    200,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: null,
      // The last page of the setup: the state of the account is on Home, one button away.
      ...(r.firstSignature ? { setupOnly: true } : {}),
      body: r.firstSignature
        ? firstSignatureBody(r.words, record)
        : `<div class="card"><h1>${escHtml(title)}</h1>${record}</div>`,
    }),
  );
}

/** After the first signature: the way on, then the two things worth a minute today. The record is for who looks. */
function firstSignatureBody(words: string, record: string): string {
  const W = REVIEW_WORDS;
  const card = (title: string, text: string, more: string): string =>
    `<section class="card"><h2>${escHtml(title)}</h2><p>${escHtml(text)}</p>${more}</section>`;
  return [
    pageHeader(escHtml(W.first_title)),
    `<p class="lede">${button("/", W.first_next, "primary")}</p>`,
    card(W.spare_title, W.spare_why, `<p><a href="/settings#your-passkeys">${escHtml(W.spare_link)}</a></p>`),
    words === "" ? "" : card(W.fake_title, W.fake_text, checkChips(words.split(" "))),
    `<details class="fold"><summary>${escHtml(W.details_title)}</summary>${record}</details>`,
  ].join("");
}
