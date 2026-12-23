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
  genesisDoorBinding,
  genesisEnrolLink,
  STALE_SNAPSHOT,
} from "../authority/genesis.js";
import { isFounder, notFounder } from "../authority/routes.js";
import { deploymentOf } from "../defend-deployment.js";
import { messagePage, pageHeader } from "../html.js";
import { formValue } from "../http.js";
import { readLive, snapOf } from "../live-read.js";
import { installWindowNeedsClose, readInstallWindow } from "../model/install-window.js";
import { readRouteGaps } from "../model/scan-read.js";
import { installedAiLine } from "../scanner-ai.js";
import type { AuthorityConsoleDeps, ConsoleGenesis, ConsoleResponse, RequestContext, Route } from "../types.js";
import {
  BENCH_LINE,
  BROWSER_POSTURE,
  FOUNDER_ONLY,
  GENESIS_DRAFT_WORDS,
  GENESIS_WORDS,
  ONBOARDING_SCREENS,
  ONBOARDING_WORDS,
  REFUSAL_WORDS,
  wordsWhy,
} from "../words/onboarding.js";
import { settingValueWords } from "../words/settings.js";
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
  readChoices,
  reviewBody,
  reviewGroups,
  viewOfBody,
  viewOfCarry,
} from "./onboarding.js";
import { checkChips, sigilHtml } from "./plan.js";

// the page's sentences live in words/onboarding.ts; the names stay exported from here.
export { BENCH_LINE, BROWSER_POSTURE, FOUNDER_ONLY, GENESIS_DRAFT_WORDS };

/** The policy keys whose effective value differs from the default, sorted. */
export function differsFromDefaults(state: FoldState): readonly string[] {
  return Object.keys(state.policy)
    .filter((k) => canon(state.policy[k] ?? null) !== canon(POLICY_DEFAULTS[k] ?? null))
    .sort();
}

// The first-signature pages keep the console's frame, so the attack strip and sign-out stay in sight.
function framed(ctx: RequestContext, status: number, title: string, body: string): ConsoleResponse {
  return page(ctx, status, title, `${pageHeader(escHtml(title))}${body}`);
}

function benchCommand(): string {
  return `<p class="quiet">${escHtml(BENCH_LINE)} ${terminalCommand(["setup"])}</p>`;
}

export interface GenesisUnfinished {
  readonly defendOff: boolean;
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
  const items: string[] = [];
  if (u.defendUnread === true) {
    items.push(
      `<li>${escHtml(GENESIS_WORDS.unfinished_defend_unread)} <a href="/settings#defend">${escHtml(GENESIS_WORDS.unfinished_defend_check_link)}</a></li>`,
    );
  } else if (u.defendOff) {
    items.push(
      `<li>${escHtml(GENESIS_WORDS.unfinished_defend)} <a href="/settings#defend">${escHtml(GENESIS_WORDS.unfinished_defend_link)}</a></li>`,
    );
  }
  if (u.bootstrapOpen) {
    items.push(
      `<li>${escHtml(GENESIS_WORDS.unfinished_bootstrap)} <a href="/install#parameters">${escHtml(GENESIS_WORDS.unfinished_bootstrap_link)}</a></li>`,
    );
  } else if (u.bootstrapUnread === true) {
    items.push(
      `<li>${escHtml(GENESIS_WORDS.unfinished_bootstrap_unread)} <a href="/install#parameters">${escHtml(GENESIS_WORDS.unfinished_bootstrap_link)}</a></li>`,
    );
  }
  if (u.regionsUnread === true) {
    items.push(
      `<li>${escHtml(GENESIS_WORDS.unfinished_regions_unread)} <a href="/install#health">${escHtml(GENESIS_WORDS.unfinished_regions_link)}</a></li>`,
    );
  } else if (u.regionsNoEvidence === true) {
    items.push(
      `<li>${escHtml(GENESIS_WORDS.unfinished_regions_unverified)} <a href="/install#health">${escHtml(GENESIS_WORDS.unfinished_regions_link)}</a></li>`,
    );
  } else {
    if (u.regionsMissing !== null && u.regionsMissing.missing > 0) {
      items.push(
        `<li>${escHtml(GENESIS_WORDS.unfinished_regions(u.regionsMissing.missing, u.regionsMissing.total))} <a href="/install#health">${escHtml(GENESIS_WORDS.unfinished_regions_link)}</a></li>`,
      );
    }
    if (u.regionsSubmitted != null && u.regionsSubmitted.submitted > 0) {
      items.push(
        `<li>${escHtml(GENESIS_WORDS.unfinished_regions_submitted(u.regionsSubmitted.submitted, u.regionsSubmitted.total))} <a href="/install#health">${escHtml(GENESIS_WORDS.unfinished_regions_link)}</a></li>`,
      );
    }
    if (u.regionsPartialUnread != null && u.regionsPartialUnread.unread > 0) {
      items.push(
        `<li>${escHtml(GENESIS_WORDS.unfinished_regions_partial_unread(u.regionsPartialUnread.unread, u.regionsPartialUnread.total))} <a href="/install#health">${escHtml(GENESIS_WORDS.unfinished_regions_link)}</a></li>`,
      );
    }
    if (u.regionsDeclaredUnknown === true) {
      items.push(
        `<li>${escHtml(GENESIS_WORDS.unfinished_regions_declared_unknown)} <a href="/install#health">${escHtml(GENESIS_WORDS.unfinished_regions_link)}</a></li>`,
      );
    }
  }
  const inner = items.length === 0 ? `<p>${escHtml(GENESIS_WORDS.nothing_open)}</p>` : `<ul>${items.join("")}</ul>`;
  return `<section class="card" data-genesis-unfinished><h2>${escHtml(GENESIS_WORDS.unfinished_title)}</h2>${inner}</section>`;
}

function fingerprintBlock(label: string, sha256: string): string {
  return `<div class="check-seal" data-fingerprint><p>${escHtml(label)} <span class="mono">${escHtml(sealWords(sha256))}</span></p><p class="hint">${escHtml(GENESIS_WORDS.fingerprint_note)}</p></div>`;
}

/** The page after genesis: unfinished items, readback list, and where the policy differs from the defaults. */
export function afterGenesisBody(state: FoldState, unfinished?: GenesisUnfinished): string {
  if (state.degraded !== null) {
    return `<h1>${GENESIS_WORDS.first}</h1><p>${escHtml(GENESIS_WORDS.unverified(String(state.degraded)))}</p>`;
  }
  const lines = firstSignatureLines(state);
  const founder = state.roster.keepers.find((k) => k.accept === null);
  if (lines === null || state.install === null || founder === undefined) {
    return `<h1>${GENESIS_WORDS.first}</h1><p>${escHtml(GENESIS_WORDS.nothing_back)}</p>`;
  }
  const parts = [
    "<h1>Your first signature</h1>",
    unfinishedBlock(unfinished),
    fingerprintBlock(FIRST_SIGNATURE_WORDS.install, state.install.genesis_hash),
    "<h2>Read back from the first signature</h2>",
    `<p>${escHtml(`First approver: ${founder.display}`)}</p>`,
    `<p>${escHtml(GENESIS_WORDS.holds)}</p>`,
    `<ul class="mono readback">${lines.map((line) => `<li>${escHtml(line)}</li>`).join("")}</ul>`,
  ];
  const carry = state.genesis?.carry ?? null;
  if (carry !== null && state.carried_head !== null) {
    parts.push(fingerprintBlock(GENESIS_WORDS.carried, state.carried_head));
  }
  const differs = differsFromDefaults(state);
  parts.push(`<h2>${escHtml(GENESIS_WORDS.differs)}</h2>`);
  parts.push(
    differs.length === 0
      ? `<p>${escHtml(GENESIS_WORDS.nowhere)}</p>`
      : `<ul>${differs
          .map(
            (k) =>
              `<li><a href="/ledger/value/${escHtml(k)}"><span class="mono">${escHtml(k)}</span></a> is <span class="mono">${escHtml(settingValueWords({ key: k }, state.policy[k] ?? null, state.policy))}</span>; the default is <span class="mono">${escHtml(settingValueWords({ key: k }, POLICY_DEFAULTS[k] ?? null, POLICY_DEFAULTS))}</span>.</li>`,
          )
          .join("")}</ul>`,
  );
  return parts.join("");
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
    if (seams !== null && state.degraded === null && isFounder(ctx, seams.authority)) {
      const proposed = await offeredDefaults(ctx, seams);
      if (ctx.req.query.get("change") === "1")
        return onboardingPage(
          ctx,
          proposed?.choices ?? choicesFor(seams.install),
          200,
          undefined,
          proposed !== null,
          proposed?.choices.defend === "now",
        );
      if (ctx.req.query.get("words") === "1") {
        const choices = proposed?.choices ?? choicesFor(seams.install);
        return onboardingPage(ctx, { ...choices, defend: "watch" }, 200, undefined, false, proposed?.entitled);
      }
      if (proposed !== null)
        return pairedReview(ctx, seams, proposed.choices, proposed.entitled && proposed.deployment === null);
      return onboardingPage(ctx, choicesFor(seams.install), 200);
    }
    if (seams !== null && state.degraded === null) {
      return framed(ctx, 200, ONBOARDING_WORDS.finish_setup, `<p>${escHtml(FOUNDER_ONLY)}</p>`);
    }
    return framed(ctx, 200, ONBOARDING_WORDS.finish_setup, benchCommand());
  }
  // right after the first signature, the first keeper's one more touch for a no-terminal Defend choice.
  let card = "";
  if (seams !== null && state.degraded === null && isFounder(ctx, seams.authority)) {
    const intent = ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime());
    card = afterOnboardingCard(state, ctx.now.getTime(), intent);
  }
  const [deployment, installWindow, routes] = await Promise.all([
    deploymentOf(ctx, state),
    readInstallWindow(ctx, state),
    readRouteGaps(ctx.deps.regionalAudit, ctx.now.getTime()),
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
    defendOff: !defendUnread && deployment.kind !== "active",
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
  return page(
    ctx,
    200,
    "Your first signature",
    `${card}${ctx.deps.config.installedScanner ? installedAiLine(state, snapOf(await readLive(ctx))) : ""}${afterGenesisBody(state, unfinished)}`,
  );
}

/** the first keeper's first sign-in lands on onboarding. */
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

async function offeredDefaults(ctx: RequestContext, seams: GenesisSeams) {
  const pairing = seams.install.pairing;
  if (pairing === undefined) return null;
  const tag = await hubCommitment(seams.authority);
  if (tag === null || tag === "unread") return null;
  const now = ctx.now.getTime();
  const offer = await pairing.offer(tag, now).catch(() => null);
  if (offer === null) return null;
  const base = choicesFor(seams.install);
  const display = [...seams.install.founderEmail].slice(0, MAX_DISPLAY_CHARS).join("");
  const entitled = licenceUnlocksDefend(offer.license, seams.install.hubAccountId, now);
  const deployment = readGenesisDeployment(offer.deployment as unknown as Json);
  const choices: OnboardingChoices = {
    ...base,
    display,
    license: offer.license,
    defend: entitled && deployment !== null ? "now" : "watch",
  };
  return { tag, choices, deployment, entitled };
}

function pairedReview(
  ctx: RequestContext,
  seams: GenesisSeams,
  choices: OnboardingChoices,
  defendUnavailable: boolean,
): ConsoleResponse {
  const carried = carryOf(choices, factsOf(seams));
  if (!carried.ok) return notOffered(ctx);
  const view = viewOfCarry(choices.display, carried.carry);
  if (view === null) return notOffered(ctx);
  const intent = ctx.deps.intents.issue(ctx.identity.key, PAIRED_SIGNATURE_FORM, ctx.now.getTime());
  const groups = reviewGroups(view, {
    later: false,
    owner: seams.install.founderEmail,
    installedScanner: ctx.deps.config.installedScanner,
  });
  return framed(
    ctx,
    200,
    ONBOARDING_WORDS.title,
    [
      authorityDraftForm(
        "genesis",
        [
          `<input type="hidden" name="intent" value="${escHtml(intent)}">`,
          '<input type="hidden" name="pair" value="1">',
          '<dl class="review rows-grid">',
          ...groups.map(
            (g) => `<dt>${escHtml(g.title)}</dt><dd>${g.lines.map((line) => `<p>${escHtml(line)}</p>`).join("")}</dd>`,
          ),
          "</dl>",
          choices.defend === "now"
            ? '<label><input type="checkbox" name="defend" value="now" checked> Deploy Defend after signing</label>'
            : defendUnavailable
              ? `<p>${escHtml(ONBOARDING_WORDS.gate_reader_unavailable)}</p>`
              : "",
          `<p>${escHtml(FIRST_SIGNATURE_WORDS.terminalReview)}</p>`,
          '<button type="submit" class="primary">Continue to signer</button>',
        ].join(""),
        "review-form",
      ),
      '<p><a href="/genesis?change=1">Change</a> · <a href="/genesis?words=1">Use setup words</a></p>',
    ].join(""),
  );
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

// Setup answers like name and the Defend choice can be shown again. Setup words and license text are never echoed.
async function onboardingPage(
  ctx: RequestContext,
  choices: OnboardingChoices,
  status: number,
  error?: { readonly text: string; readonly field?: string },
  paired = false,
  offeredDefend?: boolean,
): Promise<ConsoleResponse> {
  const hub = ctx.deps.authority?.genesis?.hub;
  const board = hub === undefined ? null : await ctx.deps.store.dashboard().catch(() => null);
  const clusters =
    hub === undefined
      ? undefined
      : [
          ...(hub.cluster_arn === null ? [] : [hub.cluster_arn]),
          ...(board?.coverage.cluster_rows ?? [])
            .map((c) => `arn:aws:eks:${c.region}:${c.account}:cluster/${c.name}`)
            .filter((arn) => arn !== hub.cluster_arn)
            .sort()
            .slice(0, 199),
        ];
  const intent = ctx.deps.intents.issue(
    ctx.identity.key,
    paired ? PAIRED_SIGNATURE_FORM : FIRST_SIGNATURE_FORM,
    ctx.now.getTime(),
  );
  const disclosure = paired ? "" : await removalDisclosure(ctx, true);
  // Older words-only installs seal the license until the founder supplies the words.
  let defendAvailable = offeredDefend;
  if (defendAvailable === undefined && !paired && ctx.deps.authority?.genesisLicense) {
    const tag = await hubCommitment(ctx.deps.authority);
    defendAvailable =
      tag !== null && tag !== "unread" && (await ctx.deps.authority.genesisLicense(tag).catch(() => null)) !== null;
  }
  return framed(
    ctx,
    status,
    ONBOARDING_WORDS.title,
    firstSignatureForm(intent, choices, error, clusters, paired, disclosure, defendAvailable),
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
  offered?: NonNullable<Awaited<ReturnType<typeof offeredDefaults>>>,
): Promise<ConsoleResponse> {
  const screen = ONBOARDING_SCREENS.find((s) => s.id === refusal.screen)?.title ?? refusal.screen;
  const defaults = offered ? { ...offered.choices, defend: "watch" as const } : choicesFor(seams.install);
  return onboardingPage(
    ctx,
    choicesFromForm(ctx.req.form, defaults),
    422,
    {
      text: refusal.why ?? ONBOARDING_WORDS.refused(screen),
      ...(refusal.reason !== undefined
        ? { field: "ob-defend" }
        : refusal.field === undefined
          ? {}
          : { field: refusal.field }),
    },
    offered !== undefined,
    offered ? offered.choices.defend === "now" : refusal.reason === undefined ? undefined : false,
  );
}

// The earlier review POST still accepts its form for existing callers. The setup page drafts directly.
async function reviewRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const seams = seamsOf(ctx);
  if (seams === null) return notOffered(ctx);
  if (!isFounder(ctx, seams.authority)) return notFounder(ctx);
  const state = await readFold(ctx);
  if (state === null) return ledgerUnread(ctx, "Your first signature");
  if (state.status !== "awaiting_genesis" || state.degraded !== null) return alreadySetUp(ctx);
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
    return onboardingPage(ctx, choices, 422, { text, field: "genesis-words" });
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

function alreadySetUp(ctx: RequestContext): ConsoleResponse {
  return messagePage(ctx, 409, "Already set up", GENESIS_WORDS.taken, { href: "/genesis", label: "Read it back" });
}

function notOffered(ctx: RequestContext): ConsoleResponse {
  return framed(ctx, 503, "Finish setup in your terminal", benchCommand());
}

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
  if (state.status !== "awaiting_genesis" || state.degraded !== null) return alreadySetUp(ctx);
  if (ctx.req.form?.get("pair") === "1") return pairedDraft(ctx, seams);
  if (!isFirstSignature(ctx.req.form) && ctx.req.form?.get("change") === "1") {
    return onboardingPage(ctx, choicesFromForm(ctx.req.form, choicesFor(seams.install)), 200);
  }
  const form = ctx.req.form;
  if (
    form !== null &&
    isFirstSignature(form) &&
    (form.getAll("first_signature").length !== 1 ||
      [...form.keys()].some((key) => !FIRST_SIGNATURE_FIELDS.has(key)) ||
      (form.has("defend") && form.get("defend") !== "now"))
  ) {
    return onboardingPage(ctx, choicesFor(seams.install), 422, { text: REFUSAL_WORDS.body_bad });
  }
  // The posted choices are judged again.
  const read = readPostedChoices(ctx, seams, isFirstSignature(form));
  if (!read.ok) return notReviewed(ctx, seams, read);
  const words = formValue(ctx.req.form, "words", 400) ?? "";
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
          ? REFUSAL_WORDS.words_bad(wordsWhy(parsedWords.why))
          : setup.why === "words"
            ? REFUSAL_WORDS.words_install
            : setup.why === "no_commitment"
              ? REFUSAL_WORDS.no_commitment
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
    const text = mismatch === "no_commitment" ? REFUSAL_WORDS.no_commitment : REFUSAL_WORDS.words_install;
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
        ? REFUSAL_WORDS.words_bad(wordsWhy(outcome.why))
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
  if (read.choices.invite !== null && !door) return notOffered(ctx);
  const link = genesisEnrolLink(seams.signing, d, intent, door);
  const check = seal(d.facts.install_sha256);
  const view = viewOfBody(JSON.parse(d.text));
  const review =
    view === null
      ? []
      : reviewGroups(view, {
          later: read.choices.defend === "later",
          owner: seams.install.founderEmail,
          installedScanner: ctx.deps.config.installedScanner,
        });
  const again = authorityDraftForm(
    "genesis",
    `<input type="hidden" name="intent" value="${escHtml(ctx.deps.intents.issue(ctx.identity.key, GENESIS_DRAFT_FORM, ctx.now.getTime()))}">${choicesAsFields(read.choices)}<button type="submit" name="change" value="1" formnovalidate>${escHtml(ONBOARDING_WORDS.review_again)}</button>`,
    "ob-again",
  );
  const body = [
    `<div class="card before-passkeys">`,
    // The same six words and the same sigil the signer draws, so the two pages can be matched by eye.
    `<div class="check-seal"><p class="seal-label">${escHtml(FIRST_SIGNATURE_WORDS.draft)}</p>${check === null ? `<p class="mono">${escHtml(sealWords(d.facts.install_sha256))}</p>` : `${checkChips(check.words)}${sigilHtml(check.sigil)}`}</div>`,
    `<p>${escHtml(BROWSER_POSTURE)}</p>`,
    `<div class="button-row"><a class="button primary" href="${escHtml(link)}">Open the signer</a>${again}</div>`,
    `<p class="hint">${escHtml(ONBOARDING_WORDS.passkey_again_hint)}</p></div>`,
    `<details class="fold"><summary>${escHtml(ONBOARDING_WORDS.review_title)}</summary><dl class="onboarding-review">${review
      .map((g) => `<dt>${escHtml(g.title)}</dt><dd>${g.lines.map((line) => `<p>${escHtml(line)}</p>`).join("")}</dd>`)
      .join("")}</dl></details>`,
  ].join("");
  return framed(ctx, 200, "Check your first signature", body);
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
    return notOffered(ctx);
  const offered = await offeredDefaults(ctx, seams);
  if (offered === null) return notOffered(ctx);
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
  if (d == null) return notOffered(ctx);
  const intent = ctx.deps.intents.issue(ctx.identity.key, enrolFormId(d.challenge), ctx.now.getTime(), 1_800_000);
  const door = inviteDoor(seams, choices, d.challenge);
  if (choices.invite !== null && !door) return notOffered(ctx);
  const link = genesisEnrolLink(seams.signing, d, intent, door);
  return framed(
    ctx,
    200,
    "Your first signature",
    `<p><a id="first-signature-link" class="button primary" href="${escHtml(link)}">Open the signer</a></p><script nonce="${escHtml(ctx.nonce)}">location.assign(document.getElementById("first-signature-link").href)</script>`,
  );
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
