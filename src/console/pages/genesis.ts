import { FIRST_SIGNATURE_WORDS } from "../../authority/words/first-signature.js";
import { bootstrapCloseSentence } from "../../gate/bootstrap-close-observation.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { readCauseOf } from "../model/read-model.js";
import { terminalCommand } from "../terminal-command.js";
import { readFailures } from "../words/read-failures.js";
// (flow G, 3.15 "Before genesis"; 2.2, 5): the genesis page.

import { canon, hasHiddenChar } from "../../authority/kernel/canon.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { normaliseAddress, ownerCommitment, ownerFingerprint } from "../../authority/kernel/genesis.js";
import { readGenesisDeployment } from "../../authority/kernel/genesis-deployment.js";
import { MAX_DISPLAY_CHARS } from "../../authority/kernel/keepers.js";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import { seal } from "../../authority/kernel/seal.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { codeFromWords } from "../../authority/setup-words.js";
import { hubWatchOrganization } from "../../install/hub-names.js";
import { openSetupLicense } from "../../license/setup-carry.js";
import { consoleOrigin } from "../../model/config.js";
import { ulid } from "../../model/ulid.js";
import { logId } from "../../obs/fields.js";
import { escHtml } from "../../render/escape.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import {
  draftGenesis,
  enrolFormId,
  GENESIS_DRAFT_FORM,
  type GenesisDraft,
  genesisDoorBinding,
  genesisEnrolLink,
  STALE_SNAPSHOT,
} from "../authority/genesis.js";
import { isFounder, notFounder } from "../authority/routes.js";
import { deploymentOf } from "../defend-deployment.js";
import { firstScanStage } from "../first-scan.js";
import { button, messagePage, pageHeader, shell } from "../html.js";
import { formValue, html } from "../http.js";
import { readLive, snapOf } from "../live-read.js";
import { installWindowNeedsClose, readInstallWindow } from "../model/install-window.js";
import { readRouteGaps } from "../model/scan-read.js";
import { activeNavForPath } from "../route-registry.js";
import { installedAiLine } from "../scanner-ai.js";
import type { AuthorityConsoleDeps, ConsoleGenesis, ConsoleResponse, RequestContext, Route } from "../types.js";
import { SETUP_WORDS_FILE } from "../words/before-signature.js";
import {
  BENCH_LINE,
  GENESIS_DRAFT_WORDS,
  GENESIS_WORDS,
  ONBOARDING_SCREENS,
  ONBOARDING_WORDS,
  REFUSAL_WORDS,
  wordsWhy,
} from "../words/onboarding.js";
import { settingValueWords } from "../words/settings.js";
import { waitingBeforeSignature, waitingPage } from "./before-signature.js";
import { firstSignatureLines, ledgerUnread, page, readFold, sealWords } from "./ledger.js";
import {
  afterOnboardingCard,
  type ChoiceRefusal,
  carryOf,
  choicesAsFields,
  choicesFromForm,
  DEFAULT_CHOICES,
  firstSignatureForm,
  firstSignatureRemovalDisclosure,
  licenceUnlocksDefend,
  ONBOARDING_REVIEW_FORM,
  type OnboardingChoices,
  type OnboardingFacts,
  type ReviewView,
  readChoices,
  reviewBody,
  reviewGroups,
  viewOfBody,
  viewOfCarry,
  type WordsHandover,
  watchLine,
} from "./onboarding.js";
import { checkChips, sigilHtml } from "./plan.js";

// the page's sentences live in words/onboarding.ts; the names stay exported from here.
export { BENCH_LINE, GENESIS_DRAFT_WORDS };

/** The policy keys whose effective value differs from the default, sorted. */
export function differsFromDefaults(state: FoldState): readonly string[] {
  return Object.keys(state.policy)
    .filter((k) => canon(state.policy[k] ?? null) !== canon(POLICY_DEFAULTS[k] ?? null))
    .sort();
}

// The first-signature pages keep the console's frame, so the attack strip and sign-out stay in sight. The status of an
// install that is not finished says nothing here that the step itself does not.
function setupPage(
  ctx: RequestContext,
  status: number,
  title: string,
  left: { readonly body: string; readonly refreshSeconds?: number },
): ConsoleResponse {
  return html(
    status,
    shell({
      title,
      crumb: escHtml(ONBOARDING_WORDS.finish_setup),
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: activeNavForPath(ctx.req.path),
      setupOnly: true,
      ...left,
    }),
  );
}

function framed(ctx: RequestContext, status: number, title: string, body: string): ConsoleResponse {
  return setupPage(ctx, status, title, { body: `${pageHeader(escHtml(title))}${body}` });
}

const para = (text: string): string => `<p>${escHtml(text)}</p>`;

/** Step 1 of 2, for the form with the setup words and for the one setup's own terminal waits for. */
function stepOne(ctx: RequestContext, status: number, body: string): ConsoleResponse {
  return framed(ctx, status, ONBOARDING_WORDS.title, `${para(ONBOARDING_WORDS.step_one)}${body}`);
}

function benchCommand(): string {
  return `<p class="quiet">${escHtml(BENCH_LINE)} ${terminalCommand(["setup"])}</p>`;
}

export interface GenesisUnfinished {
  /** Defend was asked for and is not running yet. */
  readonly defendOff: boolean;
  /** Defend was never asked for: an offer, not something left undone. */
  readonly defendOffer?: boolean;
  readonly defendUnread?: boolean;
  readonly bootstrapOpen: boolean;
  readonly bootstrapUnread?: boolean;
  readonly regionsMissing: { readonly missing: number; readonly total: number } | null;
  readonly regionsSubmitted?: { readonly submitted: number; readonly total: number } | null;
  readonly regionsPartialUnread?: { readonly unread: number; readonly total: number } | null;
  readonly regionsUnread?: boolean;
  readonly regionsNoEvidence?: boolean;
  readonly regionsDeclaredUnknown?: boolean;
}

function unfinishedBlock(u: GenesisUnfinished | undefined): string {
  if (u === undefined) return "";
  const W = GENESIS_WORDS;
  const items: string[] = [];
  const item = (words: string, href: string, link: string): void => {
    items.push(`<li class="need"><p>${escHtml(words)}</p><p><a href="${href}">${escHtml(link)}</a></p></li>`);
  };
  const defend = (words: string) => item(words, "/settings#defend", W.unfinished_defend_link);
  const setupAccess = (words: string) => item(words, "/install#parameters", W.unfinished_bootstrap_link);
  const regions = (words: string) => item(words, "/install#health", W.unfinished_regions_link);
  if (u.defendUnread === true) defend(W.unfinished_defend_unread);
  else if (u.defendOff) defend(W.unfinished_defend);
  if (u.bootstrapOpen) setupAccess(W.unfinished_bootstrap);
  else if (u.bootstrapUnread === true) setupAccess(W.unfinished_bootstrap_unread);
  if (u.regionsUnread === true) regions(W.unfinished_regions_unread);
  else if (u.regionsNoEvidence === true) regions(W.unfinished_regions_unverified);
  else {
    if (u.regionsMissing !== null && u.regionsMissing.missing > 0)
      regions(W.unfinished_regions(u.regionsMissing.missing, u.regionsMissing.total));
    if (u.regionsSubmitted != null && u.regionsSubmitted.submitted > 0)
      regions(W.unfinished_regions_submitted(u.regionsSubmitted.submitted, u.regionsSubmitted.total));
    if (u.regionsPartialUnread != null && u.regionsPartialUnread.unread > 0)
      regions(W.unfinished_regions_partial_unread(u.regionsPartialUnread.unread, u.regionsPartialUnread.total));
    if (u.regionsDeclaredUnknown === true) regions(W.unfinished_regions_declared_unknown);
  }
  if (items.length === 0) return "";
  return `<section class="card" data-genesis-unfinished><h2>${escHtml(W.unfinished_title)}</h2><ul class="needs">${items.join("")}</ul></section>`;
}

function fingerprintBlock(label: string, sha256: string): string {
  return `<div class="check-seal" data-fingerprint><p>${escHtml(label)} <span class="mono">${escHtml(sealWords(sha256))}</span></p><p class="hint">${escHtml(GENESIS_WORDS.fingerprint_note)}</p></div>`;
}

/** What the page after the first signature adds around the record itself. */
export interface AfterGenesis {
  readonly scanRunning?: boolean;
  /** Notices that belong under what is left to do. */
  readonly notices?: string;
}

/** The page after genesis: it worked, what is left to do, and the whole record one fold below. */
export function afterGenesisBody(state: FoldState, unfinished?: GenesisUnfinished, extra: AfterGenesis = {}): string {
  const W = GENESIS_WORDS;
  if (state.degraded !== null) {
    return `${pageHeader(escHtml(W.first))}${para(W.unverified(String(state.degraded)))}`;
  }
  const lines = firstSignatureLines(state);
  const founder = state.roster.keepers.find((k) => k.accept === null);
  if (lines === null || state.install === null || founder === undefined) {
    return `${pageHeader(escHtml(W.first))}${para(W.nothing_back)}`;
  }
  const carried = (state.genesis?.carry ?? null) !== null && state.carried_head !== null ? state.carried_head : null;
  const differs = differsFromDefaults(state);
  const policy =
    differs.length === 0
      ? para(W.nowhere)
      : `<ul>${differs
          .map(
            (k) =>
              `<li><a href="/ledger/value/${escHtml(k)}"><span class="mono">${escHtml(k)}</span></a> is <span class="mono">${escHtml(settingValueWords({ key: k }, state.policy[k] ?? null, state.policy))}</span>; the default is <span class="mono">${escHtml(settingValueWords({ key: k }, POLICY_DEFAULTS[k] ?? null, POLICY_DEFAULTS))}</span>.</li>`,
          )
          .join("")}</ul>`;
  return [
    pageHeader(escHtml(W.done_title)),
    para(`${W.signed_by(founder.display)}${extra.scanRunning === true ? ` ${W.scan_running}` : ""}`),
    `<p class="lede">${button("/", W.go_home, "primary")}</p>`,
    unfinishedBlock(unfinished),
    unfinished?.defendOffer === true
      ? `<p data-defend-offer>${escHtml(W.defend_off)} <a href="/settings#defend">${escHtml(W.defend_off_link)}</a></p>`
      : "",
    extra.notices ?? "",
    fingerprintBlock(FIRST_SIGNATURE_WORDS.install, state.install.genesis_hash),
    carried === null ? "" : fingerprintBlock(W.carried, carried),
    `<details class="fold"><summary>${escHtml(W.record(lines.length))}</summary>`,
    `<h2>${escHtml(W.read_back)}</h2>`,
    para(ONBOARDING_WORDS.line_name(founder.display)),
    para(W.holds),
    `<ul class="mono readback">${lines.map((line) => `<li>${escHtml(line)}</li>`).join("")}</ul>`,
    `<h2>${escHtml(W.differs)}</h2>${policy}</details>`,
  ].join("");
}

// What the browser genesis needs from this console, or null when it cannot offer the form at all.
interface GenesisSeams {
  readonly authority: AuthorityConsoleDeps;
  readonly install: ConsoleGenesis;
  readonly emailHmac: (email: string) => string;
  readonly signing: string;
  readonly consoleOrigin: string;
}

function seamsOf(ctx: RequestContext): GenesisSeams | null {
  const authority = ctx.deps.authority;
  const install = authority?.genesis;
  const emailHmac = authority?.emailHmac;
  const signing = ctx.deps.config.config.console.signing_hostname;
  const origin = consoleOrigin(ctx.deps.config.config.console);
  if (authority === undefined || install === undefined || emailHmac === undefined) return null;
  if (typeof signing !== "string" || signing === "" || origin === undefined) return null;
  return { authority, install, emailHmac, signing, consoleOrigin: origin };
}

export function choicesFor(install: Pick<ConsoleGenesis, "params" | "hubAccountId">): OnboardingChoices {
  return hubWatchOrganization(install.params)
    ? DEFAULT_CHOICES
    : { ...DEFAULT_CHOICES, accounts: { mode: "only", items: [install.hubAccountId] } };
}

async function genesisRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await readFold(ctx);
  if (state === null) return ledgerUnread(ctx, "Your first signature");
  const seams = seamsOf(ctx);
  if (state.status === "awaiting_genesis") {
    const waiting = state.degraded === null ? await waitingPage(ctx) : null;
    if (waiting !== null) return setupPage(ctx, 200, ONBOARDING_WORDS.finish_setup, waiting);
    if (seams === null || state.degraded !== null)
      return framed(ctx, 200, ONBOARDING_WORDS.finish_setup, benchCommand());
    const [change, words, options] = ["change", "words", "options"].map((name) => ctx.req.query.get(name) === "1");
    const offer = await offeredDefaults(ctx, seams);
    if (offer.kind === "offered" && !change && !words && !options)
      return pairedReview(ctx, seams, offer.choices, offer.entitled && offer.deployment === null);
    if (offer.kind === "offered" && !words)
      return onboardingPage(ctx, { ...offer.choices, options: options === true }, 200, {
        paired: true,
        offeredDefend: offer.choices.defend === "now",
      });
    // Only the review with the terminal links to ?change=1, so an offer that cannot be read there is worth saying.
    const line =
      offer.kind === "stopped"
        ? ONBOARDING_WORDS.offer_stopped
        : change && offer.kind === "unread"
          ? ONBOARDING_WORDS.offer_unread
          : null;
    const proposed =
      offer.kind === "offered" ? offer.choices : line === null ? choicesFor(seams.install) : founderChoices(seams);
    return onboardingPage(ctx, { ...proposed, options: options === true, defend: "watch" }, 200, {
      ...(offer.kind === "offered" ? { offeredDefend: offer.entitled } : {}),
      ...(line === null ? {} : { handover: { line } }),
    });
  }
  // right after the first signature, the first keeper's one more touch for a no-terminal Defend choice.
  let card = "";
  if (seams !== null && state.degraded === null && isFounder(ctx, seams.authority)) {
    const intent = ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime());
    card = afterOnboardingCard(state, ctx.now.getTime(), intent);
  }
  const [deployment, installWindow, routes, scan] = await Promise.all([
    deploymentOf(ctx, state),
    readInstallWindow(ctx, state),
    readRouteGaps(ctx.deps.regionalAudit, ctx.now.getTime()),
    firstScanStage(ctx.deps, ctx.now.getTime()),
  ]);
  // Read the hub's declared RegionalAuditRegions using the same path as live-audit.ts:229.
  const declaredParam =
    state.install_records?.params?.find((p) => p.stack === "hub" && p.name === "RegionalAuditRegions") ??
    state.genesis?.params?.find((p) => p.stack === "hub" && p.name === "RegionalAuditRegions");
  const declaredRegions =
    typeof declaredParam?.shown !== "string"
      ? null
      : declaredParam.shown
          .split(",")
          .map((r) => r.trim())
          .filter((r) => r.length > 0);
  const homeOnly = declaredRegions !== null && declaredRegions.length === 0;
  let missingRegions = 0;
  let submittedRegions = 0;
  let unreadRegions = 0;
  let totalRegions = 0;
  if (!homeOnly && routes.kind === "read") {
    const deployedSet = new Set(routes.deployed);
    const failedSet = new Set(routes.failed);
    const absentSet = new Set(routes.absent ?? []);
    const submittedSet = new Set(routes.submitted ?? []);
    const unreadSet = new Set(routes.unread ?? []);
    if (declaredRegions !== null) {
      const all = new Set([
        ...declaredRegions,
        ...deployedSet,
        ...failedSet,
        ...absentSet,
        ...submittedSet,
        ...unreadSet,
      ]);
      totalRegions = all.size;
      for (const r of all) {
        if (deployedSet.has(r)) continue;
        if (submittedSet.has(r)) submittedRegions += 1;
        else if (unreadSet.has(r)) unreadRegions += 1;
        else missingRegions += 1;
      }
    } else {
      missingRegions = failedSet.size + absentSet.size;
      submittedRegions = submittedSet.size;
      unreadRegions = unreadSet.size;
      totalRegions = deployedSet.size + missingRegions + submittedRegions + unreadRegions;
    }
  }
  const defendUnread = deployment === null || deployment.kind === "read_failed";
  const bootstrapOpen = installWindowNeedsClose(installWindow);
  const bootstrapUnread = !bootstrapOpen && (installWindow.kind === "read_failed" || installWindow.kind === "unknown");
  const regionsUnread = !homeOnly && routes.kind !== "read";
  const regionsNoEvidence = !homeOnly && declaredRegions === null && routes.kind === "read" && totalRegions === 0;
  const regionsDeclaredUnknown = !homeOnly && declaredRegions === null && routes.kind === "read" && totalRegions > 0;
  const unfinished: GenesisUnfinished = {
    // The first approver's own card, when there is one, already says what Defend waits for.
    defendOff: card === "" && !defendUnread && deployment.kind !== "active" && deployment.kind !== "absent",
    defendOffer: card === "" && !defendUnread && deployment.kind === "absent",
    defendUnread,
    bootstrapOpen,
    bootstrapUnread,
    regionsMissing:
      !homeOnly && routes.kind === "read" && missingRegions > 0
        ? { missing: missingRegions, total: totalRegions }
        : null,
    regionsSubmitted:
      !homeOnly && routes.kind === "read" && submittedRegions > 0
        ? { submitted: submittedRegions, total: totalRegions }
        : null,
    regionsPartialUnread:
      !homeOnly && routes.kind === "read" && unreadRegions > 0 ? { unread: unreadRegions, total: totalRegions } : null,
    regionsUnread,
    regionsNoEvidence,
    regionsDeclaredUnknown,
  };
  const ai = ctx.deps.config.installedScanner ? installedAiLine(state, snapOf(await readLive(ctx))) : "";
  return page(
    ctx,
    200,
    GENESIS_WORDS.first,
    afterGenesisBody(state, unfinished, { scanRunning: scan.kind === "running", notices: `${card}${ai}` }),
  );
}

/** What the carried fields need of this install, for the signed-in founder. */
function factsOf(seams: GenesisSeams): OnboardingFacts {
  return {
    hubAccountId: seams.install.hubAccountId,
    install: seams.install,
    generation: seams.install.generation,
    emailHmac: seams.emailHmac,
    newKeeperId: () => `k_${ulid(Date.now())}`,
    nowMs: Date.now(),
  };
}

/** The install's own choices with the owner's address as the name, as the setup terminal's offer proposes them. */
function founderChoices(seams: GenesisSeams): OnboardingChoices {
  const display = [...seams.install.founderEmail].slice(0, MAX_DISPLAY_CHARS).join("");
  return { ...choicesFor(seams.install), display };
}

interface OfferedChoices {
  readonly kind: "offered";
  readonly tag: string;
  readonly choices: OnboardingChoices;
  readonly deployment: ReturnType<typeof readGenesisDeployment>;
  readonly entitled: boolean;
}

/** `none`: nothing was ever offered here. `stopped`: an offer is on record and its time is over. `unread`: not known. */
type SetupOffer = OfferedChoices | { readonly kind: "none" | "stopped" | "unread" };

async function offeredDefaults(ctx: RequestContext, seams: GenesisSeams): Promise<SetupOffer> {
  const pairing = seams.install.pairing;
  if (pairing === undefined) return { kind: "none" };
  const tag = await hubCommitment(seams.authority);
  if (tag === null) return { kind: "none" };
  if (tag === "unread") return { kind: "unread" };
  const now = ctx.now.getTime();
  try {
    const offer = await pairing.offer(tag, now);
    if (offer === null) {
      // The same offer asked for as of the epoch: only one whose time has passed answers then and not now.
      return { kind: (await pairing.offer(tag, 0)) === null ? "none" : "stopped" };
    }
    const entitled = licenceUnlocksDefend(offer.license, seams.install.hubAccountId, now);
    const deployment = readGenesisDeployment(offer.deployment as unknown as Json);
    const choices: OnboardingChoices = {
      ...founderChoices(seams),
      license: offer.license,
      defend: entitled && deployment !== null ? "now" : "watch",
    };
    return { kind: "offered", tag, choices, deployment, entitled };
  } catch {
    return { kind: "unread" };
  }
}

/** Whether setup sealed a license under this install's words, so the words form can offer Defend. */
async function sealedLicense(authority: AuthorityConsoleDeps): Promise<boolean> {
  if (authority.genesisLicense === undefined) return false;
  const tag = await hubCommitment(authority);
  return tag !== null && tag !== "unread" && (await authority.genesisLicense(tag).catch(() => null)) !== null;
}

/** The paired step once its terminal is gone: the words form, with every choice the person posted still on it. */
async function continueWithWords(
  ctx: RequestContext,
  seams: GenesisSeams,
  offer: SetupOffer["kind"],
  form: URLSearchParams,
): Promise<ConsoleResponse> {
  const defaults = founderChoices(seams);
  const wanted = form.get("defend") === "now";
  const available = await sealedLicense(seams.authority);
  const posted = form.get("pair_edit") === "1" ? choicesFromForm(form, defaults) : defaults;
  const scope = (c: OnboardingChoices) => canon([c.accounts, c.regions, c.clusters] as unknown as Json);
  const choices: OnboardingChoices = {
    ...posted,
    // The next form reads an invitation or a limit only while its optional part is open.
    options: posted.options || posted.invite !== null || scope(posted) !== scope(defaults),
    defend: wanted && available ? "now" : "watch",
  };
  return onboardingPage(ctx, choices, 200, {
    offeredDefend: available,
    handover: {
      line: offer === "stopped" ? ONBOARDING_WORDS.offer_stopped : ONBOARDING_WORDS.offer_unread,
      kept: wanted && !available ? ONBOARDING_WORDS.choices_kept_not_defend : ONBOARDING_WORDS.choices_kept,
    },
  });
}

/** Step 1 while setup's own terminal waits: who signs, what is watched, and one button. */
async function pairedReview(
  ctx: RequestContext,
  seams: GenesisSeams,
  choices: OnboardingChoices,
  defendUnavailable: boolean,
): Promise<ConsoleResponse> {
  const W = ONBOARDING_WORDS;
  const carried = carryOf(choices, factsOf(seams));
  const view = carried.ok ? viewOfCarry(choices.display, carried.carry) : null;
  // An offer this console cannot carry is not one to sign: the words form can, and says why it is here.
  if (view === null) {
    const text = (carried.ok ? undefined : carried.why) ?? REFUSAL_WORDS.body_bad;
    return onboardingPage(ctx, { ...choices, defend: "watch" }, 200, { error: { text } });
  }
  const owner = seams.install.founderEmail;
  const intent = ctx.deps.intents.issue(
    ctx.identity.key,
    PAIRED_SIGNATURE_FORM,
    ctx.now.getTime(),
    FIRST_SIGNATURE_FORM_MS,
  );
  const defend =
    choices.defend === "now"
      ? `<label><input type="checkbox" name="defend" value="now" checked> ${escHtml(W.defend_after)}</label>`
      : escHtml(defendUnavailable ? W.gate_reader_unavailable : W.defend_off);
  const rows: [string, string][] = [
    [W.row_approver, escHtml(view.display === owner ? owner : `${view.display} (${owner})`)],
    [W.row_second, escHtml(W.second_none)],
    [W.row_watch, escHtml(watchLine(view, seams.install.hubAccountId))],
    [W.row_defend, defend],
  ];
  return stepOne(
    ctx,
    200,
    [
      authorityDraftForm(
        "genesis",
        [
          `<input type="hidden" name="intent" value="${escHtml(intent)}">`,
          '<input type="hidden" name="pair" value="1">',
          `<dl class="rows-grid">${rows.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd>${value}</dd>`).join("")}</dl>`,
          para(`${W.paired_terminal} ${W.paired_wait}`),
          await removalDisclosure(ctx, true),
          `<button type="submit" class="primary">${escHtml(W.passkey_open)}</button>`,
        ].join(""),
        "review-form",
      ),
      `<details class="fold before-passkeys"><summary>${escHtml(W.signs_title)}</summary>${signedValues(ctx, seams, view)}</details>`,
      `<p class="button-row">${[
        ["/genesis?change=1", W.paired_change],
        ["/genesis?options=1", W.options_link],
        ["/genesis?words=1", W.paired_words],
      ]
        .map(([href, text]) => `<a href="${href}">${escHtml(text ?? "")}</a>`)
        .join("")}</p>`,
    ].join(""),
  );
}

/** Every value the first signature sets, one line each. */
function signedValues(ctx: RequestContext, seams: GenesisSeams, view: ReviewView, later = false): string {
  const groups = reviewGroups(view, {
    later,
    owner: seams.install.founderEmail,
    installedScanner: ctx.deps.config.installedScanner,
  });
  const line = (text: string): string => `<span class="review-line">${escHtml(text)}</span>`;
  return `<dl class="review rows-grid">${groups
    .map((g) => `<dt>${escHtml(g.title)}</dt><dd>${g.lines.map(line).join(" ")}</dd>`)
    .join("")}</dl>`;
}

const PAIRED_SIGNATURE_FORM = "paired-first-signature";

const FIRST_SIGNATURE_FORM = "first-signature";
const FIRST_SIGNATURE_FIELDS = new Set([
  "intent",
  "first_signature",
  "display",
  "words",
  "defend",
  "defend_class",
  "options",
  "invite_name",
  "invite_email",
  "accounts_mode",
  "accounts",
  "regions_mode",
  "regions",
  "clusters_mode",
  "clusters",
  "cluster_pick",
]);

function isFirstSignature(form: URLSearchParams | null): boolean {
  return form?.get("first_signature") === "1";
}

// Finding the words file can take longer than the ten minutes other forms live.
const FIRST_SIGNATURE_FORM_MS = 3_600_000;

/** The name setup gave the file with the words of the install whose hub role carries this commitment. */
const wordsFileOf = (tag: string): string => `${SETUP_WORDS_FILE}${tag.slice(0, 16)}.txt`;
/** An install that can pair draws 27 words. One without it is older and has 13; both kinds are accepted. */
const wordCountOf = (install: ConsoleGenesis | undefined): number => (install?.pairing === undefined ? 13 : 27);

// Setup answers like name and the Defend choice can be shown again. Setup words and license text are never echoed.
async function onboardingPage(
  ctx: RequestContext,
  choices: OnboardingChoices,
  status: number,
  how: {
    readonly error?: { readonly text: string; readonly field?: string };
    readonly paired?: boolean;
    readonly offeredDefend?: boolean | undefined;
    readonly handover?: WordsHandover;
  } = {},
): Promise<ConsoleResponse> {
  const paired = how.paired === true;
  const authority = ctx.deps.authority;
  const intent = ctx.deps.intents.issue(
    ctx.identity.key,
    paired ? PAIRED_SIGNATURE_FORM : FIRST_SIGNATURE_FORM,
    ctx.now.getTime(),
    FIRST_SIGNATURE_FORM_MS,
  );
  const disclosure = await removalDisclosure(ctx, true);
  const read = paired || authority === undefined ? null : await hubCommitment(authority);
  const tag = read === "unread" ? null : read;
  // Older words-only installs seal the license until the owner supplies the words.
  const defendAvailable =
    how.offeredDefend ?? (paired || authority === undefined ? false : await sealedLicense(authority));
  const plainHref = ctx.req.query.get("words") === "1" ? "/genesis?words=1" : "/genesis";
  return stepOne(
    ctx,
    status,
    // The cluster field shows only the shape of a name: nobody has proved to be the owner yet.
    firstSignatureForm(
      intent,
      choices,
      how.error,
      authority?.genesis?.hub !== undefined,
      paired,
      disclosure,
      defendAvailable,
      {
        wordsFile: tag === null ? null : wordsFileOf(tag),
        wordCount: wordCountOf(authority?.genesis),
        nonce: ctx.nonce,
        plainHref,
        handover: how.handover,
        optionsHref: `${plainHref}${plainHref.includes("?") ? "&" : "?"}options=1`,
      },
    ),
  );
}

/** The removal disclosure for both first-signature screens, from the close's refusal observation alone. */
async function removalDisclosure(ctx: RequestContext, folded = false): Promise<string> {
  const read = ctx.deps.bootstrapCloseRefusal;
  if (read === undefined) return firstSignatureRemovalDisclosure({ state: "unread" }, folded);
  try {
    const refusal = await read();
    return firstSignatureRemovalDisclosure(
      refusal === null ? { state: "pending" } : { state: "pending", refusal: bootstrapCloseSentence(refusal) },
      folded,
    );
  } catch (error) {
    return firstSignatureRemovalDisclosure(
      { state: "unread", refusal: readFailures.bootstrapClose(readCauseOf(error)) },
      folded,
    );
  }
}

function notReviewed(
  ctx: RequestContext,
  seams: GenesisSeams,
  refusal: ChoiceRefusal,
  offered?: OfferedChoices,
): Promise<ConsoleResponse> {
  const screen = ONBOARDING_SCREENS.find((s) => s.id === refusal.screen)?.title ?? refusal.screen;
  const defaults = offered ? { ...offered.choices, defend: "watch" as const } : choicesFor(seams.install);
  return onboardingPage(ctx, choicesFromForm(ctx.req.form, defaults), 422, {
    error: {
      text: refusal.why ?? ONBOARDING_WORDS.refused(screen),
      ...(refusal.reason !== undefined
        ? { field: "ob-defend" }
        : refusal.field === undefined
          ? {}
          : { field: refusal.field }),
    },
    paired: offered !== undefined,
    offeredDefend: offered ? offered.choices.defend === "now" : refusal.reason === undefined ? undefined : false,
  });
}

// The earlier review POST still accepts its form for existing callers. The setup page drafts directly.
async function reviewRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const seams = seamsOf(ctx);
  if (seams === null) return notOffered(ctx);
  if (!isFounder(ctx, seams.authority)) return notFounder(ctx);
  const state = await readFold(ctx);
  if (state === null) return ledgerUnread(ctx, "Your first signature");
  if (state.status !== "awaiting_genesis" || state.degraded !== null) return alreadySetUp(ctx, state);
  const read = readPostedChoices(ctx, seams);
  if (!read.ok) return notReviewed(ctx, seams, read);
  const carried = carryOf(read.choices, factsOf(seams));
  if (!carried.ok) return notReviewed(ctx, seams, carried);
  const view = viewOfCarry(read.choices.display, carried.carry);
  if (view === null) {
    const hidden = hasHiddenChar(read.choices.display);
    return notReviewed(ctx, seams, {
      ok: false,
      screen: "you",
      why: hidden ? REFUSAL_WORDS.display_hidden : REFUSAL_WORDS.body_bad,
      ...(hidden ? { field: "ob-display" } : {}),
    });
  }
  const groups = reviewGroups(view, {
    later: read.choices.defend === "later",
    owner: seams.install.founderEmail,
    installedScanner: ctx.deps.config.installedScanner,
  });
  const intent = ctx.deps.intents.issue(ctx.identity.key, GENESIS_DRAFT_FORM, ctx.now.getTime());
  return page(
    ctx,
    200,
    ONBOARDING_WORDS.review_title,
    reviewBody(
      groups,
      read.choices,
      intent,
      "",
      undefined,
      ctx.deps.config.installedScanner,
      await removalDisclosure(ctx),
    ),
  );
}

// The hub role's genesis commitment: null when there is none, "unread" when it could not be read.
async function hubCommitment(authority: AuthorityConsoleDeps): Promise<string | null | "unread"> {
  if (authority.genesisCommitment === undefined) return "unread";
  try {
    return await authority.genesisCommitment();
  } catch {
    return "unread";
  }
}

function readPostedChoices(ctx: RequestContext, seams: GenesisSeams, firstSignature = false) {
  if (ctx.req.form?.has("license")) {
    return { ok: false as const, screen: "defend" as const, why: REFUSAL_WORDS.body_bad };
  }
  return readChoices(ctx.req.form, choicesFor(seams.install), ctx.deps.config.installedScanner, firstSignature);
}

// The licence setup sealed under these words, or why none could be opened: a refusal names that cause, not a licence.
type SetupLicence =
  | { readonly license: string }
  | { readonly license: null; readonly why: "none" | "no_commitment" | "words" | "unread" };

async function setupLicenseOf(seams: GenesisSeams, words: string, tag: string | null): Promise<SetupLicence> {
  if (seams.authority.genesisLicense === undefined) return { license: null, why: "none" };
  if (tag === null) return { license: null, why: "no_commitment" };
  if (tag === "unread") return { license: null, why: "unread" };
  const parsed = codeFromWords(words);
  if (!parsed.ok) return { license: null, why: "words" };
  const owner = ownerFingerprint(parsed.code, seams.install.founderEmail);
  if (owner === null || ownerCommitment(parsed.code, owner) !== tag) return { license: null, why: "words" };
  let bytes: Uint8Array | null;
  try {
    bytes = await seams.authority.genesisLicense(tag);
  } catch {
    return { license: null, why: "unread" };
  }
  const license = bytes === null ? null : openSetupLicense(bytes, parsed.code, tag);
  return license === null ? { license: null, why: "none" } : { license };
}

// Review again, with why nothing was drafted.
async function reviewRefused(
  ctx: RequestContext,
  seams: GenesisSeams,
  choices: OnboardingChoices,
  carry: Parameters<typeof viewOfCarry>[1],
  text: string,
): Promise<ConsoleResponse> {
  if (isFirstSignature(ctx.req.form)) {
    return onboardingPage(ctx, choices, 422, { error: { text, field: "genesis-words" } });
  }
  const view = viewOfCarry(choices.display, carry);
  if (view === null) return notReviewed(ctx, seams, { ok: false, screen: "you", why: text });
  const groups = reviewGroups(view, {
    later: choices.defend === "later",
    owner: seams.install.founderEmail,
    installedScanner: ctx.deps.config.installedScanner,
  });
  const intent = ctx.deps.intents.issue(ctx.identity.key, GENESIS_DRAFT_FORM, ctx.now.getTime());
  return page(
    ctx,
    422,
    ONBOARDING_WORDS.review_error_title,
    reviewBody(groups, choices, intent, "", text, ctx.deps.config.installedScanner, await removalDisclosure(ctx)),
  );
}

/** A second tab or a second click: the step is done, and nothing was drafted. */
function alreadySetUp(ctx: RequestContext, state: FoldState): ConsoleResponse {
  const W = ONBOARDING_WORDS;
  return state.degraded === null
    ? framed(ctx, 409, W.done_title, `${para(W.done_text)}<p>${button("/", W.done_next, "primary")}</p>`)
    : messagePage(ctx, 409, "This step is closed", GENESIS_WORDS.taken, { href: "/genesis", label: "See why" });
}

function notOffered(ctx: RequestContext): ConsoleResponse {
  return framed(ctx, 503, "Finish setup in your terminal", benchCommand());
}

const UNSEALED_INVITE: ChoiceRefusal = {
  ok: false,
  screen: "you",
  why: REFUSAL_WORDS.invite_unsealed,
  field: "ob-invite_name",
};

function inviteDoor(seams: GenesisSeams, choices: OnboardingChoices, challenge: string): string | undefined {
  if (choices.invite === null) return undefined;
  const address = normaliseAddress(choices.invite.email);
  return address === null ? undefined : seams.authority.sealDoor?.(address, genesisDoorBinding(challenge));
}

// POST /genesis/draft: the founder's words and name become the genesis pre-body, and the review hands the signer's
// enrolment page a link bound to its challenge.
async function genesisDraftRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const seams = seamsOf(ctx);
  if (seams === null) return notOffered(ctx);
  if (!isFounder(ctx, seams.authority)) return notFounder(ctx);
  let state: FoldState;
  try {
    state = await seams.authority.fold();
  } catch {
    return ledgerUnread(ctx, "Your first signature");
  }
  if (state.status !== "awaiting_genesis" || state.degraded !== null) return alreadySetUp(ctx, state);
  if (ctx.req.form?.get("pair") === "1") return pairedDraft(ctx, seams);
  const form = ctx.req.form;
  if (!isFirstSignature(form) && form?.get("change") === "1") {
    // Back from step 2, to the form this person came from.
    const offered = form.get("pair_edit") === "1" ? await offeredDefaults(ctx, seams) : null;
    if (offered?.kind !== "offered") return onboardingPage(ctx, choicesFromForm(form, choicesFor(seams.install)), 200);
    return onboardingPage(ctx, choicesFromForm(form, offered.choices), 200, {
      paired: true,
      offeredDefend: offered.choices.defend === "now",
    });
  }
  const typed = choicesFromForm(form, choicesFor(seams.install));
  if (
    form !== null &&
    isFirstSignature(form) &&
    (form.getAll("first_signature").length !== 1 ||
      [...form.keys()].some((key) => !FIRST_SIGNATURE_FIELDS.has(key)) ||
      (form.has("defend") && form.get("defend") !== "now"))
  ) {
    return onboardingPage(ctx, typed, 422, { error: { text: REFUSAL_WORDS.body_bad } });
  }
  // The form can be older than the setup run that is still going.
  if ((await waitingBeforeSignature(ctx))?.kind === "setup_running")
    return onboardingPage(ctx, typed, 422, {
      error: { text: REFUSAL_WORDS.setup_running, field: "genesis-words" },
    });
  // The posted choices are judged again.
  const read = readPostedChoices(ctx, seams, isFirstSignature(form));
  if (!read.ok) return notReviewed(ctx, seams, read);
  const words = formValue(ctx.req.form, "words", 400) ?? "";
  const pasted = words.split(/[\s,.-]+/).filter((word) => word !== "").length;
  const badWords = (why: string | undefined) => wordsWhy(why, pasted, wordCountOf(seams.install));
  const tag = await hubCommitment(seams.authority);
  const setup = await setupLicenseOf(seams, words, tag);
  const facts = factsOf(seams);
  const carriedWithLicense = carryOf({ ...read.choices, license: setup.license }, facts);
  const carried =
    !carriedWithLicense.ok && carriedWithLicense.reason !== undefined && read.choices.defend === "watch"
      ? carryOf(read.choices, facts)
      : carriedWithLicense;
  if (!carried.ok) {
    // Defend was refused for want of a licence: say why setup's licence could not be opened, when that is the cause.
    const parsedWords = codeFromWords(words);
    const why =
      carried.reason === undefined || setup.license !== null || setup.why === "none"
        ? null
        : !parsedWords.ok
          ? badWords(parsedWords.why)
          : setup.why === "words" && tag !== null
            ? REFUSAL_WORDS.words_install(wordsFileOf(tag))
            : setup.why === "no_commitment"
              ? REFUSAL_WORDS.setup_running
              : REFUSAL_WORDS.body_bad;
    if (why !== null) return notReviewed(ctx, seams, { ok: false, screen: "you", field: "genesis-words", why });
    return notReviewed(ctx, seams, carried);
  }
  const input = {
    words,
    display: formValue(ctx.req.form, "display", 256) ?? "",
    emailHmac: seams.emailHmac(ctx.identity.email),
    instanceId: ctx.deps.config.config.instance_id,
    signingHostname: seams.signing,
    consoleOrigin: seams.consoleOrigin,
    install: seams.install,
    carry: carried.carry,
  };
  // Bound to the first operator as the launcher binds it, checked against the hub tag; a v1 tag gets words alone.
  let outcome = draftGenesis({ ...input, owner: seams.install.founderEmail }, ctx.now);
  let mismatch: "no_commitment" | "commitment_mismatch" | null = null;
  if (outcome.ok) {
    if (tag === "unread") ctx.deps.log.warn("genesis.draft.unchecked", { reason: "commitment_unread" });
    else if (tag === null) mismatch = "no_commitment";
    else if (tag !== outcome.draft.commitment) {
      const plain = draftGenesis(input, ctx.now);
      if (plain.ok && plain.draft.commitment === tag) outcome = plain;
      else mismatch = "commitment_mismatch";
    }
  }
  if (mismatch !== null) {
    ctx.deps.log.warn("genesis.draft.refused", { refusal: mismatch, reason: null, path: null });
    const text = tag === null ? REFUSAL_WORDS.setup_running : REFUSAL_WORDS.words_install(wordsFileOf(tag));
    return reviewRefused(ctx, seams, read.choices, carried.carry, text);
  }
  if (!outcome.ok) {
    if (outcome.refusal === "bad_body" || outcome.refusal === "too_large") {
      ctx.deps.log.warn("genesis.draft.refused", {
        refusal: outcome.refusal,
        reason: outcome.kernel?.reason ?? null,
        path: outcome.kernel?.path === undefined ? null : logId("field_path", outcome.kernel.path.replaceAll("[]", "")),
      });
    }
    if (outcome.refusal === "bad_display") {
      return notReviewed(ctx, seams, { ok: false, screen: "you", why: REFUSAL_WORDS.name_bad, field: "ob-display" });
    }
    const text =
      outcome.refusal === "bad_words"
        ? badWords(outcome.why)
        : outcome.refusal === "too_large"
          ? (outcome.why ?? GENESIS_DRAFT_WORDS.too_large)
          : outcome.refusal === "bad_owner"
            ? REFUSAL_WORDS.owner_bad
            : outcome.why === STALE_SNAPSHOT
              ? STALE_SNAPSHOT
              : REFUSAL_WORDS.body_bad;
    return reviewRefused(ctx, seams, read.choices, carried.carry, text);
  }
  const d = outcome.draft;
  // Thirty minutes to make the passkeys and come back, for this person and this enrolment challenge alone.
  const intent = ctx.deps.intents.issue(ctx.identity.key, enrolFormId(d.challenge), ctx.now.getTime(), 1_800_000);
  const door = inviteDoor(seams, read.choices, d.challenge);
  if (read.choices.invite !== null && !door) return notReviewed(ctx, seams, UNSEALED_INVITE);
  return passkeyPage(ctx, seams, d, genesisEnrolLink(seams.signing, d, intent, door), read.choices);
}

/** Step 2 of 2: what the passkey page must show, who else is invited, the way there and the way back. */
function passkeyPage(
  ctx: RequestContext,
  seams: GenesisSeams,
  d: GenesisDraft,
  link: string,
  choices: OnboardingChoices,
  paired = false,
): ConsoleResponse {
  const W = ONBOARDING_WORDS;
  const check = seal(d.facts.install_sha256);
  const view = viewOfBody(JSON.parse(d.text));
  const intent = ctx.deps.intents.issue(
    ctx.identity.key,
    GENESIS_DRAFT_FORM,
    ctx.now.getTime(),
    FIRST_SIGNATURE_FORM_MS,
  );
  const back = authorityDraftForm(
    "genesis",
    `<input type="hidden" name="intent" value="${escHtml(intent)}">${paired ? '<input type="hidden" name="pair_edit" value="1">' : ""}${choicesAsFields(choices)}<button type="submit" class="link" name="change" value="1" formnovalidate>${escHtml(W.passkey_back)}</button>`,
    "ob-again",
  );
  return framed(
    ctx,
    200,
    W.passkey_title,
    [
      para(W.passkey_lede(seams.signing)),
      '<div class="before-passkeys">',
      // The same six words, sigil and label the passkey page draws, so the two can be matched by eye.
      `<div class="check-seal"><p class="seal-label">${escHtml(FIRST_SIGNATURE_WORDS.draft)}</p>${check === null ? `<p class="mono">${escHtml(sealWords(d.facts.install_sha256))}</p>` : `${checkChips(check.words)}${sigilHtml(check.sigil)}`}</div>`,
      choices.invite === null ? "" : para(W.passkey_invite(choices.invite.display, choices.invite.email)),
      paired ? para(W.paired_terminal) : "",
      `<div class="button-row"><a class="button primary" id="first-signature-link" href="${escHtml(link)}">${escHtml(W.passkey_open)}</a></div>${back}</div>`,
      view === null
        ? ""
        : `<details class="fold before-passkeys"${choices.options ? " open" : ""}><summary>${escHtml(W.signs_title)}</summary>${signedValues(ctx, seams, view, choices.defend === "later")}</details>`,
      // With the terminal waiting, the page goes on by itself; the button is for a browser without scripts.
      paired
        ? `<script nonce="${escHtml(ctx.nonce)}">location.assign(document.getElementById("first-signature-link").href)</script>`
        : "",
    ].join(""),
  );
}

async function pairedDraft(ctx: RequestContext, seams: GenesisSeams): Promise<ConsoleResponse> {
  const form = ctx.req.form;
  const edited = form?.get("pair_edit") === "1";
  if (
    form === null ||
    form.getAll("pair").length !== 1 ||
    form.getAll("pair_edit").length > 1 ||
    form.getAll("defend").length > 1 ||
    [...form.keys()].some(
      (key) =>
        key !== "intent" &&
        key !== "pair" &&
        key !== "defend" &&
        !(edited && key !== "license" && key !== "words" && (key === "pair_edit" || FIRST_SIGNATURE_FIELDS.has(key))),
    ) ||
    (form.has("defend") && form.get("defend") !== "now")
  )
    return onboardingPage(ctx, founderChoices(seams), 422, { error: { text: REFUSAL_WORDS.body_bad } });
  const offered = await offeredDefaults(ctx, seams);
  if (offered.kind !== "offered") return continueWithWords(ctx, seams, offered.kind, form);
  const defend = form.get("defend") === "now";
  if (defend && (!offered.entitled || offered.deployment === null))
    return notReviewed(
      ctx,
      seams,
      {
        ok: false,
        screen: "defend",
        why: offered.entitled ? ONBOARDING_WORDS.gate_reader_unavailable : ONBOARDING_WORDS.refused_defend_licence,
      },
      offered,
    );
  const read = edited ? readChoices(form, offered.choices, ctx.deps.config.installedScanner, true) : null;
  if (read?.ok === false) return notReviewed(ctx, seams, read, offered);
  const choices = {
    ...(read?.choices ?? offered.choices),
    license: offered.choices.license,
    defend: defend ? ("now" as const) : ("watch" as const),
  };
  const carried = carryOf(choices, factsOf(seams));
  if (!carried.ok) return notReviewed(ctx, seams, carried, offered);
  // The terminal keeps the first set of choices it is sent, so an invitation that cannot be carried is refused before.
  if (choices.invite !== null && seams.authority.sealDoor === undefined)
    return notReviewed(ctx, seams, UNSEALED_INVITE, offered);
  const asked = Date.now();
  const d = await seams.install.pairing
    ?.prepare(offered.tag, {
      pairedCommitment: offered.tag,
      display: choices.display,
      emailHmac: seams.emailHmac(ctx.identity.email),
      instanceId: ctx.deps.config.config.instance_id,
      signingHostname: seams.signing,
      consoleOrigin: seams.consoleOrigin,
      install: seams.install,
      carry: {
        ...carried.carry,
        ...(defend ? { defendDeployment: offered.deployment as unknown as Json } : {}),
      },
    })
    .catch(() => null);
  if (d == null) {
    // The wait for the terminal's answer can outlast the offer itself.
    const after = await offeredDefaults({ ...ctx, now: new Date(ctx.now.getTime() + Date.now() - asked) }, seams);
    return continueWithWords(ctx, seams, after.kind, form);
  }
  const intent = ctx.deps.intents.issue(ctx.identity.key, enrolFormId(d.challenge), ctx.now.getTime(), 1_800_000);
  const door = inviteDoor(seams, choices, d.challenge);
  if (choices.invite !== null && !door) return notReviewed(ctx, seams, UNSEALED_INVITE, offered);
  return passkeyPage(ctx, seams, d, genesisEnrolLink(seams.signing, d, intent, door), choices, true);
}

export const GENESIS_ROUTES: Route[] = [
  { method: "GET", pattern: /^\/onboarding$/, template: "/onboarding", role: "viewer", handle: genesisRoute },
  { method: "GET", pattern: /^\/genesis$/, template: "/genesis", role: "viewer", handle: genesisRoute },
];

/** the founder's write path. Listed with the other draft routes, so a GET to it answers "Not recorded". */
export const GENESIS_WRITE_ROUTES: Route[] = [
  {
    method: "POST",
    pattern: /^\/genesis\/review$/,
    template: "/genesis/review",
    role: "keeper",
    form: ONBOARDING_REVIEW_FORM,
    handle: reviewRoute,
  },
  {
    method: "POST",
    pattern: /^\/genesis\/draft$/,
    template: "/genesis/draft",
    role: "keeper",
    form: (_params, form) =>
      form?.get("pair") === "1"
        ? PAIRED_SIGNATURE_FORM
        : isFirstSignature(form)
          ? FIRST_SIGNATURE_FORM
          : GENESIS_DRAFT_FORM,
    handle: genesisDraftRoute,
  },
];
