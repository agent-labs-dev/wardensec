import type { FoldState } from "../../authority/kernel/fold.js";
import { AGENT_ROLES, MODEL_OFF } from "../../authority/kernel/policykeys/intel.js";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import { CHECK_IDS, type CheckAnswer, type CheckId, REASON_WORDS } from "../../checks/catalogue.js";
import { MODEL_LANE_ROLES } from "../../footprint/identities.js";
import { inventoryPriceBasis, inventorySubtotalIncomplete } from "../../footprint/list-prices.js";
import { PLACE_WORDS, type Place, whereItLives } from "../../footprint/where.js";
import {
  changeGroups,
  DEPLOY_WINDOW_ORG_WORDS,
  DEPLOY_WINDOW_PARTS,
  parseWhoCanChange,
  WHO_CAN_CHANGE_WORDS,
  type WhoCanChangeWarden,
} from "../../footprint/who-can-change.js";
import { GATE_STACK_NAMES, type GateStack } from "../../gate/api.js";
import { bootstrapCloseSentence } from "../../gate/bootstrap-close-observation.js";
import { defendCreateFailureWords } from "../../gate/defend-create-failure.js";
import type { DoorRow } from "../../gate/door.js";
import type { AdoptionJournalView, InstallStackObservation } from "../../gate/journal.js";
import { SILENCE_COUNTS_FROM } from "../../install/contract.js";
import { hubWatchOrganization } from "../../install/hub-names.js";
import { changedTrailFlag } from "../../install/parameter-changes.js";
import { NO_TRAIL_GROUP } from "../../install/trail-group.js";
import { EXTERNAL_SECRETS_CONTROLLER } from "../../model/config.js";
import { ECS_NOT_THERE_HEADING, ECS_NOT_THERE_LINES } from "../../model/hosting-words.js";
import { silenceStartMs } from "../../model/scan-deadline.js";
import { signedModelRuleDeclared } from "../../model/scanner-route.js";
import { errorInfo } from "../../obs/errors.js";
import { escHtml, untrustedHtml } from "../../render/escape.js";
import { dnsUncheckedSentence } from "../../selfcheck/console-edge.js";
import { optionalWrite } from "../../state/optional-details.js";
import type { SelfVulnView } from "../../vulns/self.js";
import { type CheckFailure, checkFailure } from "../checks.js";
import { takeDisplayReadFailure } from "../display-reads.js";
import { doorIdentityHtml, doorNames, sessionHoursOf, sessionHoursSentence } from "../door-names.js";
import { dearest, type HomeCosts, homeCosts, inventoryLines, money } from "../home/costs.js";
import { discloseSentences, messagePage } from "../html.js";
import { redirect, SIGN_OUT_FORM } from "../http.js";
import { readLive } from "../live-read.js";
import { accountReadsOf } from "../model/account-reads.js";
import { advisoryStatusHtml, type CanonicalAdvisoryStatus } from "../model/advisory-fetch.js";
import type { CostLine } from "../model/cases.js";
import {
  INSTALL_CHECK_RETENTION_DAYS,
  type InstallCheckRecord,
  installCheckProblem,
  MAX_INSTALL_CHECK_HISTORY,
  readInstallCheckHistory,
  writeInstallCheckRecord,
} from "../model/install-checks.js";
import { installWindowNoticeHtml } from "../model/install-window.js";
import { liveAudit, readLiveAudit } from "../model/live-audit.js";
import { stackHealthRows } from "../model/own-health.js";
import { stateOrUnknown } from "../model/verdict-read.js";
import { readFootprint, verifiedParameterStacks } from "../routes/footprint.js";
import { nextFullScanAt, savedFindings } from "../routes/read.js";
import { readUninstall } from "../routes/uninstall.js";
import { installedAiWords, MODEL_SETTINGS } from "../scanner-ai.js";
import { setupRows } from "../setup.js";
import { consoleStack, stockedFor, waitingAdoptions } from "../stocked-releases.js";
import { commandStep, OPERATOR_SESSION, releaseInstructions, terminalCommand } from "../terminal-command.js";
import type { ConsoleResponse, HealthWindow, RequestContext, Route } from "../types.js";
import { modelPreview } from "../words/agents.js";
import {
  ADOPTION_WORDS,
  adoptionWords,
  CHECK_WORDS,
  DEPLOY_WINDOW_FOLD,
  DOOR_WORDS,
  INSTALL_PAGE,
  OBSERVED_WORDS,
  PLACEMENT_WORDS,
  returnHeldBy,
  SELF_VULN_WORDS,
  TRAIL_ALARMS,
  TRAIL_ALARMS_ABSENT,
  TRAIL_ALARMS_NO_GROUP,
  WHO_CAN_CHANGE_CAUGHT,
} from "../words/install.js";
import { OBSERVED_ROLES_WORDS } from "../words/install-roles.js";
import { auditScopeHtml } from "../words/live-audit.js";
import { PIECES_SUMMARY_WORDS } from "../words/ops.js";
import { PARAMS_WORDS as SWITCH_WORDS } from "../words/params.js";
import { configWords, FOOTPRINT_CARD_WORDS as FC } from "../words/proactive.js";
import { SUBJECT_WORDS } from "../words/settings.js";
import { STATUS_WORDS } from "../words/status.js";
import { clockOrDateTimeWords, isoDateTimeWords } from "../words/when.js";
import { whenUtc } from "./clusters.js";
import { type FootprintRead, footprintSections, hubRegionOf, installConfig } from "./footprint.js";
import { type AbsentAlarms, ALARM_NOT_READ, afterNeeds, currentChecks, healthParts, windowOf } from "./health.js";
import { DECLARED_IDENTITIES_HEADING, DECLARED_IDENTITIES_NOTE, observedRolesHtml } from "./install-roles.js";
import { page, readFold } from "./ledger.js";
import { featureTable, footprintSection } from "./now.js";
import { atGenesis, type ParamsView, paramChangeLink, paramRowKeys, paramsHtml, paramsView } from "./params.js";
import { signingFor } from "./pending.js";
import { type ReleaseInput, versionHtml } from "./release.js";
import { adoptedPacks } from "./rules.js";
import { roleCall } from "./settings/agents.js";
import { defendChosenNotRun } from "./settings/defend.js";
import { moved } from "./settings/index.js";
import { consoleSetupHtml } from "./setup.js";
import { uninstallSections } from "./uninstall.js";
import { mergeVerdictIntoStatus, shellVerdictStrip } from "./verdict-banner.js";
import { readCanonicalAdvisory } from "./vuln-read.js";

export const INSTALL_CHECK_ACTION = "/install/check";
export const installCheckForm = (check: string): string => `install-check-${check}`;

export interface CheckView {
  readonly signedModelChecks?: boolean;
  readonly preview?: boolean;
  readonly installedScanner?: true;
  readonly intents: Readonly<Partial<Record<CheckId, string>>> | null;
  readonly checkable: boolean;
  readonly asked: {
    readonly check: CheckId;
    readonly answer: CheckAnswer | null;
    readonly failure?: CheckFailure;
  } | null;
  /** Newest stored results kept per check, newest first (at most 20 per check). */
  readonly historyErrors?: Partial<Record<CheckId, string>>;
  readonly history?: Readonly<Partial<Record<CheckId, readonly InstallCheckRecord[]>>>;
  /** The Bedrock model id each agent role calls, as configured: shown as data, never as a family nickname. */
  readonly models?: readonly { readonly role: string; readonly id: string | null }[];
}

/** Each role's configured Bedrock model id, from the signed policy over the release's defaults; null when off. */
export function configuredModels(state: FoldState | null): { role: string; id: string | null }[] {
  if (state === null) return [];
  const policy = { ...POLICY_DEFAULTS, ...state.policy };
  const region = state.genesis?.hub?.home_region ?? null;
  return AGENT_ROLES.map((role) => {
    const id = roleCall(policy, role, region);
    return { role: SUBJECT_WORDS["agents.models"]?.[role] ?? role, id: id === MODEL_OFF ? null : id };
  });
}

function modelsLine(models: CheckView["models"]): string {
  if (models === undefined || models.length === 0) return "";
  const items = models
    .map(
      (m) => `${escHtml(m.role)}: ${m.id === null ? escHtml(CHECK_WORDS.model_off) : `<code>${escHtml(m.id)}</code>`}`,
    )
    .join("; ");
  return `<p class="muted models-line">${escHtml(CHECK_WORDS.models)} ${items}.</p>`;
}

export interface InstallView {
  readonly verdict?: string;
  readonly consoleVerdict?: string;
  readonly health: string;
  readonly version: ReleaseInput | null;
  readonly adoption: AdoptionJournalView | null;
  readonly checks: CheckView;
  readonly signedInAt?: string;
  readonly sessionHours?: number;
  readonly doorIdentity?: string;
  readonly doors: {
    readonly at: string;
    readonly rows: readonly DoorRow[];
    readonly names: ReadonlyMap<string, string>;
  } | null;
  readonly state: FoldState | null;
  readonly consoleSetup: string;
  /** Who else can change Warden, as the newest sweep read it; null when not read. */
  readonly whoCanChange: WhoCanChangeWarden | null;
  readonly whoReads: boolean;
  readonly footprint: string;
  readonly nextInventoryScan?: number | null;
  readonly nextScanWords?: string | null;
  readonly stackObservation?: InstallStackObservation | null;
  readonly stackFailure?: string;
  readonly footprintRead: FootprintRead;
  /** Defend was chosen at setup and its stack is not deployed: the footprint says its cost is not counted yet. */
  readonly defendChosen?: boolean;
  /** The running-costs table's lines and the figures above it, so the card leads with the same total and rows. */
  readonly footprintCosts?: CardCosts | null;
  readonly uninstall: string;
  /** The release's own vulnerabilities; null when they were not checked or could not be read. */
  readonly selfVulns?: SelfVulnView | null;
  /** Canonical advisory-list status, shared identically with Settings, Health, Version, and Vulnerabilities. */
  readonly advisory?: CanonicalAdvisoryStatus;
  readonly params?: ParamsView;
  /** "ecs" when Warden runs as ECS tasks: Placement then says so and lists what is not there, not the node group. */
  readonly hosting?: "ecs";
}

const EMPTY_PARAMS: ParamsView = Object.freeze({ state: null, manifest: null, release: null, intent: null });

const short = (sha: string) => sha.slice(0, 12);

/** The Version section's line about the gate's newest adoption. Versions come from the fold when it knows them. */
export function adoptionHtml(
  a: AdoptionJournalView | null,
  state: FoldState | null,
  now_ms: number,
  hosting?: "ecs",
): string {
  const words = releaseInstructions(
    adoptionWords(a, state, now_ms, hosting),
    hubWatchOrganization(state?.genesis?.params ?? []),
  );
  if (a === null) return `<div class="adoption">${words}</div>`;
  const j = a.adoption;
  const at = new Date(a.proofDetail ? a.at_ms : j.since_ms).toISOString();
  const cls =
    j.phase === "rolled_back" || j.phase === "rolling_back" || j.phase === "held" || returnHeldBy(j) !== undefined
      ? "adoption warn"
      : "adoption";
  return `<div class="${cls}" data-adoption="${escHtml(j.phase)}">${words} <time datetime="${escHtml(at)}">${escHtml(isoDateTimeWords(at))}</time></div>`;
}

function recoveryHtml(): string {
  const items = ADOPTION_WORDS.recovery
    .map(
      (r) =>
        `<li>${commandStep(r, r.includes("warden refresh") ? "warden refresh" : "warden door reissue <e-mail>", OPERATOR_SESSION, true)}</li>`,
    )
    .join("");
  return `<details class="fold" data-recovery><summary>${escHtml(ADOPTION_WORDS.recovery_title)}</summary><ul>${items}</ul></details>`;
}

function checkAnswerHtml(answer: CheckAnswer | null, failure?: CheckFailure, preview = false): string {
  if (failure !== undefined)
    return `<p class="warn" data-check-failure="${escHtml(failure)}">${escHtml(CHECK_WORDS.failure[failure])} (<code>${escHtml(failure)}</code>)</p>`;
  if (answer === null) return `<p class="warn">${escHtml(CHECK_WORDS.no_answer)}</p>`;
  const status = `<p><span class="pill ${answer.status === "done" || answer.status === "not_needed" ? "ok" : "warn"}">${escHtml(CHECK_WORDS.status[answer.status])}</span>${
    answer.at === null
      ? ""
      : ` ${escHtml(CHECK_WORDS.checked_at)} <time datetime="${escHtml(answer.at)}">${escHtml(whenUtc(answer.at))}</time>.`
  }</p>`;
  if (answer.items.length === 0) return status;
  const rows = answer.items
    .map(
      (i) =>
        `<li><code>${escHtml(i.subject)}</code>${i.detail === undefined ? "" : ` <code>${escHtml(i.detail)}</code>`}: ${escHtml(CHECK_WORDS.status[i.status])}. ${escHtml(REASON_WORDS[i.reason])}${modelPreview(preview && answer.check === "bedrock_access")}</li>`,
    )
    .join("");
  return `${status}<ul class="check-items">${rows}</ul>`;
}

function checkHistoryHtml(
  check: CheckId,
  records: readonly InstallCheckRecord[] | undefined,
  incomplete: boolean,
): string {
  if (records === undefined || records.length === 0) return "";
  const items = records
    .map((r) => {
      const outcome =
        r.failure !== undefined
          ? `${escHtml(CHECK_WORDS.failure[r.failure])} (<code>${escHtml(r.failure)}</code>)`
          : r.answer === null
            ? escHtml(CHECK_WORDS.no_answer_short)
            : escHtml(CHECK_WORDS.status[r.answer.status]);
      return `<li data-check-at="${escHtml(r.at)}"${r.failure === undefined ? "" : ` data-check-failure="${escHtml(r.failure)}"`}><time datetime="${escHtml(r.at)}">${escHtml(whenUtc(r.at))}</time> · ${r.check === check && (!r.answer || r.answer.check === check) ? "" : `<strong>${escHtml(CHECK_WORDS.titles[r.check !== check ? r.check : (r.answer?.check ?? check)])}</strong> · `}${outcome}</li>`;
    })
    .join("");
  const heading = incomplete
    ? CHECK_WORDS.partial_checks
    : CHECK_WORDS.recent_checks(records.length, MAX_INSTALL_CHECK_HISTORY, INSTALL_CHECK_RETENTION_DAYS);
  return `<p class="muted">${escHtml(heading)}</p><ul class="check-history" data-check-history>${items}</ul>`;
}

export function checksHtml(v: CheckView, hosting?: "ecs"): string {
  // Access entries are how Warden reads a cluster from inside it; on ECS clusters are read through AWS alone.
  const rows = CHECK_IDS.filter(
    (id) =>
      (id !== "bedrock_access" || !v.installedScanner || v.signedModelChecks) &&
      (id !== "eks_access_entries" || hosting !== "ecs"),
  )
    .map((id) => {
      if (id === "bedrock_access" && v.signedModelChecks) {
        return `<tr data-check="bedrock_access"><th scope="row">${escHtml(CHECK_WORDS.lane_access)}</th><td>${escHtml(CHECK_WORDS.lane_probe)}</td><td><a href="${MODEL_SETTINGS}">${escHtml(CHECK_WORDS.review_probes)}</a></td></tr>`;
      }
      const asked = v.asked !== null && v.asked.check === id ? v.asked : null;
      const history = v.history?.[id];
      const reason = v.historyErrors?.[id];
      const prior =
        checkHistoryHtml(id, history, reason !== undefined) +
        (reason ? `<p>${escHtml(CHECK_WORDS.history_warning(reason))}</p>` : "");
      const latest = reason ? undefined : history?.find((r) => !installCheckProblem(r, id));
      const intent = v.intents?.[id];
      const button =
        id === "email_confirmed" || !v.checkable || intent === undefined
          ? ""
          : `<form method="post" action="${INSTALL_CHECK_ACTION}/${id}" class="inline"><input type="hidden" name="intent" value="${escHtml(intent)}"><button type="submit">${escHtml(CHECK_WORDS.check)}</button></form>`;
      const unasked = CHECK_WORDS.not_asked_by[id];
      const result =
        id === "email_confirmed"
          ? '<p><a href="/settings#alerts">Check recipients in Settings › Alerts</a></p>' +
            (asked !== null && asked.answer?.at == null
              ? checkAnswerHtml(asked.answer, asked.failure, v.preview)
              : "") +
            prior
          : asked !== null
            ? `${checkAnswerHtml(asked.answer, asked.failure, v.preview)}${prior}`
            : latest !== undefined
              ? `${checkAnswerHtml(latest.answer, latest.failure, v.preview)}${prior}`
              : reason
                ? prior
                : `<p class="quiet">${escHtml(CHECK_WORDS.not_asked)}${button === "" ? "" : ` ${escHtml(CHECK_WORDS.not_asked_press)}`}${unasked === "" ? "" : ` ${escHtml(unasked)}`}</p>`;
      const models = id === "bedrock_access" ? modelsLine(v.models) : "";
      return `<tr data-check="${id}"><th scope="row">${escHtml(CHECK_WORDS.titles[id])}</th><td>${result}${models}</td><td>${button}</td></tr>`;
    })
    .join("");
  const cannot = v.checkable ? "" : `<p>${escHtml(CHECK_WORDS.cannot_check)}</p>`;
  return `<p class="lede">${escHtml(CHECK_WORDS.lede)}</p>${cannot}<div class="scroll"><table><thead><tr><th scope="col">Step</th><th scope="col">What the check found</th><th scope="col"><span class="sr-only">Action</span></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

export { doorNames };

export function doorsHtml(d: InstallView["doors"], signedInAt?: string): string {
  const own =
    signedInAt === undefined ? "" : `<p>${escHtml(OBSERVED_WORDS.signed_in(isoDateTimeWords(signedInAt)))}</p>`;
  if (d === null)
    return `${own}<p>${escHtml(signedInAt === undefined ? DOOR_WORDS.unread : DOOR_WORDS.other_unread)} <a href="/install/reference/door">${escHtml(DOOR_WORDS.read_again)}</a></p>`;
  const source = `<p class="quiet">${escHtml(OBSERVED_WORDS.door_read(isoDateTimeWords(d.at)))}</p>`;
  if (d.rows.length === 0) return `${own}${source}<p>${escHtml(DOOR_WORDS.none)}</p>`;
  const rows = d.rows
    .map((r) => {
      const username = r.username.toLowerCase();
      const who = d.names.get(username);
      const name = who === undefined ? `<code>${escHtml(r.username)}</code>` : escHtml(who);
      const cls = r.state === "open" || r.state === "invited" || r.state === "resent" ? "ok" : "warn";
      const status =
        username === "wd-owner" && r.record_sha256 === null && r.state === "address_taken"
          ? DOOR_WORDS.setupConflict
          : DOOR_WORDS.states[r.state];
      return `<tr data-door="${escHtml(r.state)}"><th scope="row">${name}</th><td><span class="pill ${cls}">${escHtml(status)}</span></td></tr>`;
    })
    .join("");
  return `${own}${source}<div class="scroll"><table><thead><tr><th>Person</th><th>Sign-in</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

/** Placement on ECS: where Warden runs, and what it does not have there. No node group, delivery or controller row. */
function ecsPlacementHtml(): string {
  const lines = ECS_NOT_THERE_LINES.map((l) => `<li>${escHtml(l)}</li>`).join("");
  return `<p class="lede">${escHtml(PLACEMENT_WORDS.ecs_lede)}</p><div class="scroll"><table><thead><tr><th>Setting</th><th>How it stands</th></tr></thead><tbody><tr data-hosting="ecs"><th scope="row">${escHtml(PLACEMENT_WORDS.ecs_title)}</th><td>${escHtml(PLACEMENT_WORDS.ecs_where)}</td></tr><tr data-console="on"><th scope="row">${escHtml(PLACEMENT_WORDS.console_title)}</th><td>${escHtml(PLACEMENT_WORDS.console_on)}</td></tr></tbody></table></div><h3>${escHtml(ECS_NOT_THERE_HEADING)}</h3><ul>${lines}</ul>`;
}

export function placementHtml(
  state: FoldState | null,
  params: ReadonlySet<string> | null = null,
  hosting?: "ecs",
  applied?: ReadonlySet<string>,
): string {
  // On ECS nothing here comes from the ledger: where Warden runs and what is not there are said whether or not it reads.
  if (hosting === "ecs") return ecsPlacementHtml();
  if (state === null || state.degraded !== null)
    return `<p class="lede">${escHtml(PLACEMENT_WORDS.lede)}</p><p>${escHtml(PLACEMENT_WORDS.unread)}</p>`;
  const rows = PLACEMENT_WORDS.rows
    .map((r) => {
      const signed = state.install_records.params.filter((p) => p.name === r.name);
      if (signed.some((p) => (p.by === null ? !atGenesis(state, p) : !applied?.has(p.by)))) {
        return `<tr data-param="${escHtml(r.name)}"><th scope="row">${escHtml(r.title)}</th><td>${escHtml(PLACEMENT_WORDS.unverified)}</td><td></td></tr>`;
      }
      const by = signed.find((p) => p.by !== null)?.by ?? null;
      const held = r.stack === null ? null : (signed.find((p) => p.stack === r.stack)?.shown ?? null);
      const shown = held === "" ? null : held;
      const what =
        r.name === "EsoServiceAccount"
          ? `<code>${escHtml(signed.find((p) => typeof p.shown === "string" && p.shown !== "")?.shown ?? EXTERNAL_SECRETS_CONTROLLER)}</code> ${escHtml(by === null ? PLACEMENT_WORDS.release_default : PLACEMENT_WORDS.signed)} ${escHtml(PLACEMENT_WORDS.secrets_controller)}`
          : r.stack === null
            ? escHtml(
                signed.some((p) => p.value_sha256 !== EMPTY_SHA256)
                  ? PLACEMENT_WORDS.delivery_gitops
                  : PLACEMENT_WORDS.delivery_setup,
              )
            : `${shown === null ? "" : `<code>${escHtml(shown)}</code> `}${escHtml(by === null ? PLACEMENT_WORDS.release_default : PLACEMENT_WORDS.signed)}`;
      const ref = by === null ? "" : ` <span class="mono">${escHtml(short(by))}</span>`;
      const change = r.stack === null ? "" : paramChangeLink(r.stack, r.name, params);
      return `<tr data-param="${escHtml(r.name)}"><th scope="row">${escHtml(r.title)}</th><td>${what}${ref}</td><td>${change}</td></tr>`;
    })
    .join("");
  // The console is not a parameter a keeper sets: it is required, and the gate reads it from the edge stack.
  const consoleRow = `<tr data-console="on"><th scope="row">${escHtml(PLACEMENT_WORDS.console_title)}</th><td>${escHtml(PLACEMENT_WORDS.console_on)}</td><td></td></tr>`;
  return `<p class="lede">${escHtml(PLACEMENT_WORDS.lede)}</p><div class="scroll"><table><thead><tr><th scope="col">Setting</th><th scope="col">How it stands</th><th scope="col"><span class="sr-only">Action</span></th></tr></thead><tbody>${rows}${consoleRow}</tbody></table></div>`;
}

const STACK_WHEN: Readonly<Record<string, string>> = Object.freeze({
  always: "",
  defend: " Part of a Defend deployment.",
  optional: " Only when you install it.",
  domain_elsewhere: "",
});

/** A stack's purpose with when it exists, said once: a sentence that already says so gets no second copy. */
export function stackWhat(what: string, when: string): string {
  const tail = STACK_WHEN[when] ?? "";
  return tail !== "" && what.toLowerCase().includes(tail.trim().replace(/\.$/, "").toLowerCase())
    ? what
    : `${what}${tail}`;
}

/** The live row: every principal by name, escaped; never "nobody" when the read failed. */
/** The deploy window: one short paragraph, and its parts in a fold, each once on the page. */
export function deployWindowHtml(): string {
  const P = DEPLOY_WINDOW_PARTS;
  const F = DEPLOY_WINDOW_FOLD;
  const rows = [
    [F.opens, P.opens],
    [F.closes, P.closes],
    [F.stop, P.stop],
    [F.left, P.left],
    [F.org, DEPLOY_WINDOW_ORG_WORDS],
  ]
    .map(
      ([k, v]) =>
        `<li><b>${escHtml(k as string)}</b> ${v === P.stop ? (["stop", "start", "remove"] as const).map((action) => `<p>${action === "start" ? "Reopen the console. " : ""}${terminalCommand(["edge", action], action === "remove" ? OPERATOR_SESSION : SWITCH_WORDS.switch_approver)}</p>`).join("") : v === DEPLOY_WINDOW_ORG_WORDS ? releaseInstructions(v) : escHtml(v as string)}</li>`,
    )
    .join("");
  return `<p data-deploy-window>${escHtml(P.lead)} ${escHtml(P.short)}</p><details class="deploy-window"><summary>${escHtml(F.summary)}</summary><ul>${rows}</ul></details>`;
}

// `reads`: whether this install reads the list at all; without a read the page promises none.
// `said`: the section's own lead already says who can change Warden and that each change raises an alert, so neither is
// said twice.
export function whoCanChangeHtml(r: WhoCanChangeWarden | null, reads = true, said = false): string {
  const W = WHO_CAN_CHANGE_WORDS;
  const caught = said ? "" : `<p>${escHtml(WHO_CAN_CHANGE_CAUGHT)}</p>`;
  if (r === null && !reads) {
    return `<p data-who-can-change="none">${escHtml(W.not_made)}</p>${deployWindowHtml()}${caught}`;
  }
  if (r === null) return `<p data-who-can-change="unread">${escHtml(W.not_read)}</p>`;
  const groups = changeGroups(r);
  const items = [
    `<li>${escHtml(W.root)}</li>`,
    ...groups.map((g) => `<li>${escHtml(g.words)}: ${g.arns.map((a) => `<code>${escHtml(a)}</code>`).join(", ")}</li>`),
    ...(r.unread.length === 0
      ? []
      : [
          `<li class="warn">${escHtml(W.unread)}: ${r.unread.map((a) => `<code>${escHtml(a)}</code>`).join(", ")}</li>`,
        ]),
  ].join("");
  return `<p data-who-can-change="read">${escHtml(W.lede)}:</p><ul class="who-can-change">${items}</ul>${deployWindowHtml()}${caught}`;
}

/** Which of the release's templates this install has a stack for, by the inventory's own rows; null when not read. */
export function installedParts(read: FootprintRead): ReadonlySet<string> | null {
  if (read.kind !== "inventory") return null;
  return new Set(read.inventory.rows.filter((r) => r.origin.startsWith("stack:")).map((r) => r.part));
}

const partOfStack = (stack: string): string => stack.replace(/^wardensec-/, "");

/** What the hub's place is called when its home Region and its global one are the same Region: one group, one name. */
const HUB_ONE_REGION = (region: string): string => `Warden's account, ${region}`;

/**
 * A long cell shows its first words and, behind "Show all", the whole text, so no row of a table runs past a screenful:
 * every word is in the page, and one click shows it. A short cell is just its text.
 */
function clamped(text: string, max: number): string {
  if (text.length <= max) return escHtml(text);
  const cut = text.lastIndexOf(" ", max);
  const preview = text.slice(0, cut > max / 2 ? cut : max);
  return `<details class="cell-more"><summary><span class="pv">${escHtml(preview)}…</span><span class="less">Show less</span></summary><span class="cell-full">${escHtml(text)}</span></details>`;
}

/** Install › Where it lives: the generated tables, from the same data the website and the CLI read. */
export function whereHtml(
  who: WhoCanChangeWarden | null,
  reads = true,
  installed: ReadonlySet<string> | null = null,
  homeRegion: string | null = null,
  installedScanner = false,
  hosting?: "ecs",
  inventoryAt: string | null = null,
  workloadsSeen: ReadonlySet<string> | null = null,
  observedRoles = "",
  inventoryFailed = false,
  modelFold?: FoldState | null,
): string {
  const w = whereItLives(installedScanner, hosting, modelFold);
  const roleLabel = (name: string) => (MODEL_LANE_ROLES.includes(name) ? name.replace(/-0+$/, "-<revision>") : name);
  const stacksForInstall = w.stacks.filter((s) => hosting !== "ecs" || s.place !== "member");
  const WHO_ELSE = "Who else can change Warden";
  const answer = w.answer
    .filter((a) => a.title !== WHO_ELSE)
    .map((a) => `<dt>${escHtml(a.title)}</dt><dd>${escHtml(a.text)}</dd>`)
    .join("");
  const whoElse = w.answer.find((a) => a.title === WHO_ELSE);
  const isIn = (s: { stack: string }): boolean =>
    installed === null ? !installedScanner : installed.has(partOfStack(s.stack));
  // The hub's two places are one group when its home Region is the global one.
  const oneRegion = homeRegion === "us-east-1";
  const placeName = (place: Place): string =>
    oneRegion && (place === "hub" || place === "hub_global") ? HUB_ONE_REGION("us-east-1") : PLACE_WORDS[place];
  const stackRow = (s: (typeof w.stacks)[number]): string =>
    `<tr data-stack="${escHtml(s.stack)}"><th scope="row"><code>${escHtml(s.stack)}</code></th><td>${escHtml(stackWhat(s.what, s.when))}</td><td>${
      s.runs_as.length === 0
        ? escHtml("None of its own")
        : s.runs_as.map((r) => `<code>${escHtml(roleLabel(r))}</code>`).join(", ")
    }<br>CloudFormation: ${escHtml(s.execution)}</td><td>${escHtml(s.uninstall)} ${escHtml(s.recovery)}</td></tr>`;
  const workloadRow = (k: (typeof w.workloads)[number]): string =>
    `<tr data-workload="${escHtml(k.name)}"><th scope="row"><code>${escHtml(k.name)}</code> ${escHtml(k.kind)}</th><td>${escHtml(k.what)}</td><td><code>${escHtml(k.service_account)}</code></td><td>${escHtml("Removed.")}</td></tr>`;
  const clusterObjectRow = (o: (typeof w.cluster_objects)[number]): string =>
    `<tr data-cluster-object="${escHtml(o.kind)}:${escHtml(o.names.join(","))}"><th scope="row">${escHtml(o.kind)} ${o.names.map((n) => `<code>${escHtml(n)}</code>`).join(", ")}</th><td>${escHtml(o.what)}</td></tr>`;
  const table = (rows: string): string =>
    `<div class="scroll"><table><thead><tr><th>Piece</th><th>What it is for</th><th>Roles and execution</th><th>Uninstall</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  // The places in order, the hub's two merged when they are one Region, each holding only what is installed.
  const order = (Object.keys(PLACE_WORDS) as Place[]).filter((p) => !(oneRegion && p === "hub_global"));
  const places = order
    .map((place) => {
      const stacks = stacksForInstall.filter(
        (s) => (s.place === place || (oneRegion && place === "hub" && s.place === "hub_global")) && isIn(s),
      );
      const work =
        place !== "cluster"
          ? []
          : workloadsSeen === null
            ? []
            : w.workloads.filter((workload) => workloadsSeen.has(`${workload.kind}/${workload.name}`));
      const rows = [...stacks.map(stackRow), ...work.map(workloadRow)].join("");
      const count = stacks.length + work.length;
      const section =
        stacks.length === 0 && work.length === 0
          ? ""
          : `<details class="where-place"><summary><h3>${escHtml(placeName(place))}</h3><span class="muted">${installed === null ? (inventoryFailed ? INSTALL_PAGE.inventory_missing : INSTALL_PAGE.inventory_wait) : `${count} ${count === 1 ? "piece" : "pieces"} ${work.length ? "listed" : "installed"}`}</span></summary>${table(rows)}</details>`;
      if (place !== "cluster") return section;
      const objectCount = w.cluster_objects.reduce((n, o) => n + o.names.length, 0);
      const clusterObjects =
        w.cluster_objects.length === 0
          ? ""
          : `<details class="where-place" data-cluster-objects><summary><h3>Cluster-wide objects</h3><span class="muted">${objectCount} ${objectCount === 1 ? "object" : "objects"} listed</span></summary><div class="scroll"><table><thead><tr><th>Object</th><th>What it is for</th></tr></thead><tbody>${w.cluster_objects.map(clusterObjectRow).join("")}</tbody></table></div></details>`;
      const clusterDeps =
        w.cluster_dependencies.length === 0
          ? ""
          : `<details class="where-place" data-cluster-dependencies><summary><h3>Uses, not installed by Warden</h3><span class="muted">${w.cluster_dependencies.length} ${w.cluster_dependencies.length === 1 ? "cluster component" : "cluster components"}</span></summary><ul>${w.cluster_dependencies.map((line) => `<li>${escHtml(line)}</li>`).join("")}</ul></details>`;
      return `${section}${clusterObjects}${clusterDeps}`;
    })
    .join("");
  // What this release can add and this install has not: named apart, never counted as installed.
  const absent = installed === null ? [] : stacksForInstall.filter((s) => !isIn(s));
  const notInstalled =
    absent.length === 0
      ? ""
      : `<details class="where-place where-absent" data-not-installed><summary><h3>Not installed</h3><span class="muted">${absent.length} ${absent.length === 1 ? "piece" : "pieces"} this release can add</span></summary>${table(absent.map(stackRow).join(""))}</details>`;
  const unread = installed === null ? `<p class="muted">${escHtml(PLACEMENT_WORDS.installed_unread)}</p>` : "";
  const unknown =
    workloadsSeen === null && hosting !== "ecs" && w.workloads.length > 0
      ? `${unread}<p class="muted" data-workloads-unread>${escHtml(PLACEMENT_WORDS.workloads_unread)}</p>`
      : unread;
  const ids = w.identities
    .map(
      (i) =>
        `<tr data-identity="${escHtml(i.names[0] ?? "")}"><th scope="row">${i.names.map((n) => `<code>${escHtml(roleLabel(n).replace(/^k8s:/, ""))}</code>`).join(", ")}${i.kind === "k8s" ? " ServiceAccount" : ""}</th><td data-label="Who uses it">${clamped(i.who, 110)}</td><td data-label="Read">${clamped(i.read, 120)}</td><td data-label="Write">${clamped(i.write, 150)}</td><td data-label="Never">${clamped(i.never, 120)}</td></tr>`,
    )
    .join("");
  const P = PIECES_SUMMARY_WORDS;
  const capabilitySummary =
    `<section class="card" data-pieces-summary><h2>${escHtml(P.heading)}</h2>` +
    `<p>${escHtml(P.lede)}</p>` +
    `<div class="scroll"><table><thead><tr><th>${escHtml(P.col_category)}</th><th>${escHtml(P.col_scope)}</th></tr></thead><tbody>` +
    `<tr><th scope="row">${escHtml(P.reads_label)}</th><td>${escHtml(P.reads_value)}</td></tr>` +
    `<tr><th scope="row">${escHtml(P.writes_label)}</th><td>${escHtml(P.writes_value)}</td></tr>` +
    `<tr><th scope="row">${escHtml(P.readonly_label)}</th><td>${escHtml(P.readonly_value)}</td></tr>` +
    `</tbody></table></div></section>`;
  const archDetails = `<details class="fold" data-pieces-architecture><summary>${escHtml(P.architecture_fold)}</summary><dl class="where-answer rows-grid">${answer}</dl></details>`;
  return [
    capabilitySummary,
    archDetails,
    `<h3>${escHtml(WHO_ELSE)}</h3>${whoElse === undefined ? "" : `<p>${escHtml(whoElse.text)}</p>`}${whoCanChangeHtml(who, reads, whoElse !== undefined)}`,
    unknown,
    inventoryAt === null ? "" : `<p class="muted">Inventory from ${escHtml(isoDateTimeWords(inventoryAt))}.</p>`,
    places,
    notInstalled,
    `${observedRoles}<h3 data-declared-identities>${escHtml(DECLARED_IDENTITIES_HEADING)}</h3><p class="muted">${escHtml(DECLARED_IDENTITIES_NOTE)}</p><div class="scroll"><table class="identities keep-grid"><thead><tr><th>Identity</th><th>Who uses it</th><th>Read</th><th>Write</th><th>Never</th></tr></thead><tbody>${ids}</tbody></table></div>`,
  ].join("");
}

export function selfVulnsHtml(v: SelfVulnView | null | undefined): string {
  const W = SELF_VULN_WORDS;
  const head = `<h3>${escHtml(INSTALL_PAGE.self_vulns_title)}</h3><p class="lede">${escHtml(W.lede)}</p>`;
  if (v === null || v === undefined) return `${head}<p class="warn">${escHtml(W.not_read)}</p>`;
  const unread =
    v.unread_components > 0 ? `<p class="warn">${escHtml(W.unread_components(v.unread_components))}</p>` : "";
  if (v.vulns.length === 0) return `${head}<p>${escHtml(W.none(v.release))}</p>${unread}`;
  const rows = v.vulns
    .map((x) => {
      const fixedBy = x.fixed_in_release === null ? W.none_fixed : `release ${x.fixed_in_release}`;
      return `<tr><td data-label="${W.heads[0]}"><code>${escHtml(x.advisory)}</code></td><td data-label="${W.heads[1]}">${untrustedHtml(x.component)}</td><td data-label="${W.heads[2]}">${untrustedHtml(x.installed)}</td><td data-label="${W.heads[3]}">${x.fixed === null ? escHtml(W.no_fix) : untrustedHtml(x.fixed)}</td><td data-label="${W.heads[4]}">${escHtml(W.bands[x.band])}</td><td data-label="${W.heads[5]}">${escHtml(x.workloads.join(", "))}</td><td data-label="${W.heads[6]}">${escHtml(fixedBy)}</td></tr>`;
    })
    .join("");
  return `${head}<p>${escHtml(W.some(v.release, v.vulns.length))}</p><p class="muted">${escHtml(W.raises)}</p><table><thead><tr>${W.heads.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table>${unread}`;
}

const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/** The signed expectation determines whether an absent alarm is missing. It cannot prove delivery. */
function installedTrailAlarms(state: FoldState | null): boolean | null {
  if (state?.degraded !== null) return null;
  const params = state.install_records?.params ?? [];
  const changed = changedTrailFlag(params);
  if (changed === null) return null;
  const shown =
    changed ??
    (state.install_records?.params ?? state.genesis?.params)?.find(
      (p) => p.stack === "hub" && p.name === "TrailLogGroupInAccount",
    )?.shown;
  return shown === "true" ? true : shown === "false" ? false : null;
}

/** Missing install evidence leaves the trail alarms unread, even after a whole alarm read. */
export function absentAlarmRows(state: FoldState | null): AbsentAlarms {
  const installed = installedTrailAlarms(state);
  return new Map(installed === true ? [] : TRAIL_ALARMS.map((a) => [a, installed === false ? null : ALARM_NOT_READ]));
}

function currentStacks(read: InstallStackObservation | null | undefined, early: boolean): string {
  if (read == null) return "";
  const words = {
    settled: STATUS_WORDS.ok,
    pending: STATUS_WORDS.running,
    attention: STATUS_WORDS.look,
    mismatch: INSTALL_PAGE.stack_mismatch,
    absent: STATUS_WORDS.not_deployed,
    unread: STATUS_WORDS.unknown,
  };
  const rows = stackHealthRows(read).map(({ name, status, raw, count }) => {
    const inventory =
      !early || count == null ? "" : `, ${count} ${count === 1 ? "stack resource" : "stack resources"} observed`;
    return `<li><code>${escHtml(name)}</code> ${escHtml(words[status] + inventory)}${raw === "unread" || raw === "absent" || raw === "mismatch" ? "" : ` · <code>${escHtml(raw)}</code>`}</li>`;
  });
  const stackLabel = (stack: string): string => {
    if (stack in OBSERVED_ROLES_WORDS.stack_labels) {
      return escHtml(OBSERVED_ROLES_WORDS.stack_labels[stack as keyof typeof OBSERVED_ROLES_WORDS.stack_labels]);
    }
    if (stack in GATE_STACK_NAMES) return `<code>${escHtml(GATE_STACK_NAMES[stack as GateStack])}</code>`;
    return escHtml(stack);
  };
  const resources = Object.entries(early ? (read.resources ?? {}) : {}).flatMap(([stack, items]) =>
    items.map(
      ({ logical, type }) => `<li><code>${escHtml(logical)}</code> ${escHtml(type)} (${stackLabel(stack)})</li>`,
    ),
  );
  const list =
    resources.length === 0
      ? ""
      : `<details><summary>${escHtml(OBSERVED_WORDS.early_resources)}</summary><ul>${resources.join("")}</ul></details>`;
  return `<p>CloudFormation, ${escHtml(isoDateTimeWords(new Date(read.at_ms).toISOString()))}.</p><ul>${rows.join("")}</ul>${list}`;
}

type InstallSection = (typeof INSTALL_PAGE.sections)[number]["id"];

function sectionTitle(id: InstallSection): string {
  return INSTALL_PAGE.sections.find((section) => section.id === id)?.title ?? id;
}

function installSection(id: InstallSection, inner: string): string {
  return `<section class="install-section" id="${id}"><h2>${escHtml(sectionTitle(id))}</h2>${inner}</section>`;
}

function pieces(v: InstallView): string {
  const inventory = v.footprintRead.kind === "inventory" ? v.footprintRead.inventory : null;
  const workloads =
    inventory === null
      ? null
      : new Set(
          inventory.rows
            .filter((row) => row.origin === "chart" && row.state === "present")
            .map((row) => `${row.kind.split("/").at(-1)}/${row.name}`),
        );
  return (
    currentStacks(v.stackObservation, v.footprintRead.kind !== "inventory") +
    whereHtml(
      v.whoCanChange,
      v.whoReads,
      installedParts(v.footprintRead),
      v.state?.genesis?.hub?.home_region ?? hubRegionOf(v.footprintRead),
      v.checks.installedScanner,
      v.hosting,
      inventory?.at ?? null,
      workloads,
      observedRolesHtml(v.footprintRead, v.stackObservation, v.stackFailure),
      v.footprintRead.kind === "unread",
      v.state,
    )
  );
}

function installReference(v: InstallView, id: InstallSection): string {
  switch (id) {
    case "health": {
      const meta = `${v.advisory === undefined ? "" : advisoryStatusHtml(v.advisory)}${v.nextScanWords == null ? "" : `<p class="muted" data-next-scan>Next full scan: ${escHtml(v.nextScanWords)}.</p>`}`;
      const metaGroup = meta === "" ? "" : `<div class="install-status-meta">${meta}</div>`;
      return `${v.verdict ?? ""}${metaGroup}${v.health}`;
    }
    case "where":
      return pieces(v);
    case "footprint": {
      const address = v.footprintRead.kind === "inventory" ? v.footprintRead.inventory.ecs_egress_cidr : undefined;
      return `${address === undefined ? "" : `<p>Warden egress address: <code>${escHtml(address)}</code></p>`}${footprintCard(v.footprintRead, v.footprintCosts ?? null, v.defendChosen === true, v.nextInventoryScan)}${v.footprint}`;
    }
    case "version":
      return `<p class="muted">${escHtml(INSTALL_PAGE.release_checks)}</p>${adoptionHtml(v.adoption, v.state, v.version?.now_ms ?? 0, v.hosting)}${v.version === null ? `<p>${escHtml(INSTALL_PAGE.version_unread)}</p>` : versionHtml(v.version)}${selfVulnsHtml(v.selfVulns)}${recoveryHtml()}`;
    case "checks":
      return checksHtml(v.checks, v.hosting);
    case "door":
      return `<p>${escHtml(DOOR_WORDS.first_sign_in)}</p>${v.sessionHours === undefined ? "" : `<p>${escHtml(sessionHoursSentence(v.sessionHours))}</p>`}${v.doorIdentity ?? ""}${doorsHtml(v.doors, v.signedInAt)}`;
    case "placement":
      return `${placementHtml(v.state, paramRowKeys(v.params ?? EMPTY_PARAMS), v.hosting, v.params?.applied)}${v.consoleSetup}`;
    case "parameters":
      return paramsHtml(v.params ?? EMPTY_PARAMS, v.checks.installedScanner);
    case "uninstall":
      return v.uninstall;
  }
}

function referencePath(id: Exclude<InstallSection, "health">): string {
  return id === "where" ? "/install/pieces" : `/install/reference/${id}`;
}

/** After the first signature, Install opens on health alone, with every reference section one link away. */
const installOverview = (v: Pick<InstallView, "state">): boolean => v.state?.genesis != null;

/** Install opens with observed health. The reference sections retain their section anchors. */
export function installBody(v: InstallView): string {
  const absent = installedTrailAlarms(v.state) === false;
  const noGroup = (v.state?.install_records?.params ?? v.state?.genesis?.params)?.some(
    (p) => p.stack === "hub" && p.name === "TrailLogGroupName" && p.shown === NO_TRAIL_GROUP,
  );
  const trailNotice = noGroup ? `${TRAIL_ALARMS_ABSENT} ${TRAIL_ALARMS_NO_GROUP}` : TRAIL_ALARMS_ABSENT;
  const nextLine =
    v.nextScanWords == null ? "" : `<p class="muted" data-next-scan>Next full scan: ${escHtml(v.nextScanWords)}.</p>`;
  const metaContent = `${v.advisory === undefined ? "" : advisoryStatusHtml(v.advisory)}${nextLine}`;
  const metaLines = metaContent === "" ? "" : `<div class="install-status-meta">${metaContent}</div>`;
  const overview = installOverview(v);
  const health = `<section class="install-section${overview ? " install-overview" : ""}" id="health" aria-label="Health">${v.verdict ?? ""}${metaLines}${v.health}${absent ? `<p>${escHtml(trailNotice)}</p>` : ""}</section>`;
  const nav = INSTALL_PAGE.sections.map((s) => `<a href="#${s.id}">${escHtml(s.title)}</a>`).join(" ");
  const referenceNote = (id: Exclude<InstallSection, "health">): string => {
    const inv = v.footprintRead.kind === "inventory" ? v.footprintRead.inventory : null;
    const notes = INSTALL_PAGE.reference_notes;
    switch (id) {
      case "where":
        return inv === null
          ? INSTALL_PAGE.pieces_unread
          : INSTALL_PAGE.pieces_read(inv.rows.length, isoDateTimeWords(inv.at));
      case "footprint": {
        const fixed = v.footprintCosts?.costs.fixed?.usd ?? inv?.totals.usd_month_fixed;
        return fixed === undefined ? notes.footprint_unread : FC.lead_install(money(fixed));
      }
      case "version":
        return v.version?.running ? notes.version_running(v.version.running.version) : notes.version_fallback;
      case "checks":
        return notes.checks;
      case "door":
        return v.doors == null ? notes.door_fallback : notes.door_count(v.doors.rows.length);
      case "placement":
        return v.hosting === "ecs" ? notes.placement_ecs : notes.placement_eks;
      case "parameters":
        return notes.parameters;
      case "uninstall":
        return notes.uninstall;
    }
  };
  const references = INSTALL_PAGE.sections
    .map(({ id, title }) => {
      if (id === "health") return overview ? "" : health;
      if (!overview) {
        const body = installReference(v, id);
        return id === "uninstall" ? body : installSection(id, body);
      }
      // The section's name, with what it holds; its link is in the heading's row.
      return `<section class="install-ref-item"><span class="install-ref-name">${escHtml(title)}</span><p class="muted">${escHtml(referenceNote(id))}</p></section>`;
    })
    .join("");
  // After the first signature every section is one click from the heading's row, under its old anchor; the fold below
  // says what each page holds.
  const pages = INSTALL_PAGE.sections
    .flatMap(({ id, title }) => {
      if (id === "health") return [];
      const link = `<a href="${referencePath(id)}">${escHtml(title)}</a>`;
      return [
        `<span class="install-page" id="${id}">${id === "footprint" ? `<span id="features">${link}</span>` : link}</span>`,
      ];
    })
    .join(" ");
  const head = overview
    ? `<div class="install-head"><h1>${escHtml(INSTALL_PAGE.title)}</h1><nav class="install-pages" aria-label="${escHtml(INSTALL_PAGE.reference_nav)}">${pages}</nav></div>`
    : `<h1>${escHtml(INSTALL_PAGE.title)}</h1>`;
  return `${v.consoleVerdict ?? ""}${head}${overview ? "" : `<nav class="owned install-links" aria-label="Sections">${nav}</nav>`}${overview ? `${health}<details class="fold install-reference-links"><summary>${escHtml(INSTALL_PAGE.reference_fold)}</summary><div class="install-reference-list">${references}</div></details>` : references}`;
}

export interface CardCosts {
  readonly lines: readonly CostLine[];
  readonly costs: HomeCosts;
  readonly preview?: boolean;
}

/**
 * The card the page opens with: one total and the parts that add up to it, what the install is priced for, the
 * three dearest lines of the running-costs table below it, and the way to all of it.
 */
export function footprintCard(
  read: FootprintRead,
  table: CardCosts | null = null,
  chosen = false,
  nextScan: number | null = null,
): string {
  const head = `<section class="card footprint-card" data-footprint-card><h2>${FC.title}</h2>`;
  const link = `<p class="more"><a href="/install/reference/footprint#every-resource">${FC.link}</a></p>`;
  // Without an inventory there is no list to go on to.
  if (read.kind === "none") {
    const due =
      nextScan === null ? "" : ` Next full scan starts ${escHtml(isoDateTimeWords(new Date(nextScan).toISOString()))}.`;
    return `${head}<p>${table?.costs.fixed == null ? FC.none_unpriced : FC.none}${due}</p></section>`;
  }
  if (read.kind === "unread") return `${head}<p class="warn">${FC.unread}</p></section>`;
  const inv = read.inventory;
  const lines = table?.lines ?? inventoryLines(inv);
  const c = table?.costs ?? homeCosts({ inventory: inv.totals, footprint: null });
  const install = money(c.fixed?.usd ?? inv.totals.usd_month_fixed);
  const lead = inventorySubtotalIncomplete(inv.totals.usd_month_usage_note)
    ? `Incomplete monthly subtotal ${install}`
    : !table?.preview && c.total !== null && c.month !== null
      ? FC.lead(money(c.total), install, money(c.month.usd))
      : FC.lead_install(install);
  const preview =
    table?.preview && c.month !== null && c.total !== null
      ? `<details class="fold muted" data-recorded-cost><summary>${escHtml(FC.preview_ai(money(c.month.usd)))}${modelPreview(true)}</summary><p data-cost-lead><b>${escHtml(FC.lead(money(c.total), install, money(c.month.usd)))}</b></p></details>`
      : "";
  const top = dearest(lines)
    .map((l) => `<li>${escHtml(l.item)} <span class="muted">${escHtml(money(l.usd_month ?? 0))}</span></li>`)
    .join("");
  const warning = inv.inventory_listing_gap ? `<p class="warn">${escHtml(inv.inventory_listing_gap)}</p>` : "";
  const config = `<p class="muted">${escHtml(FC.count(inv.rows.length))} as of ${escHtml(isoDateTimeWords(inv.at))}.</p><p class="muted" data-footprint-config>${escHtml(configWords(installConfig(inv, chosen)))}</p>`;
  return `${head}<p class="money" data-cost-lead><b>${escHtml(lead)}</b></p>${preview}${warning}${config}${discloseSentences(inventoryPriceBasis(inv.totals.usd_month_usage_note), "Pricing assumptions", { className: "muted" })}${top === "" ? "" : `<h3>${FC.top_head}</h3><ol>${top}</ol>`}${link}</section>`;
}

/**
 * The running costs' source: the live record's lines, or, when it prices none of its own, the inventory's lines,
 * so the table and the card above it read the same rows.
 */
export function runningCosts(live: readonly CostLine[], read: FootprintRead): readonly CostLine[] {
  if (read.kind !== "inventory" || live.some((l) => l.place !== "bedrock")) return live;
  return [...inventoryLines(read.inventory), ...live];
}

async function quiet<T>(
  ctx: RequestContext,
  what:
    | "gate_adoption"
    | "gate_doors"
    | "who_can_change"
    | "release_trust"
    | "self_vulns"
    | "stocked_releases"
    | "change_checks"
    | "bootstrap_close_refusal"
    | "defend_create_failure",
  read: (() => Promise<T>) | undefined,
): Promise<T | null> {
  if (read === undefined) return null;
  try {
    return await read();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: what, error: errorInfo(e) });
    return null;
  }
}

/** Every read the page draws, each a "not read" on failure, never an empty answer. */
export async function installView(
  ctx: RequestContext,
  window: HealthWindow,
  asked: CheckView["asked"],
  healthReference = false,
): Promise<InstallView> {
  const now = ctx.now.getTime();
  const folding = readFold(ctx);
  const historyErrors: Partial<Record<CheckId, string>> = {};
  const [
    health,
    state,
    adoption,
    doorRows,
    rows,
    footprint,
    uninstall,
    live,
    who,
    trust,
    selfVulns,
    defendFailure,
    bootstrapCloseRefusal,
    stackObservation,
    lane,
    advisory,
    checkHistory,
  ] = await Promise.all([
    healthParts(
      ctx,
      window,
      asked?.check === "email_confirmed" ? asked.answer : null,
      folding.then(absentAlarmRows),
      !healthReference && ctx.deps.config.installedScanner === true,
      healthReference,
    ),
    folding,
    quiet(ctx, "gate_adoption", ctx.deps.gateAdoption),
    quiet(ctx, "gate_doors", ctx.deps.gateDoors),
    setupRows(ctx).catch((e: unknown) => {
      ctx.deps.log.debug("console.read.failed", { read: "setup_rows", error: errorInfo(e) });
      return null;
    }),
    readFootprint(ctx),
    currentChecks(ctx).then(({ deployment }) => readUninstall(ctx, deployment)),
    readLive(ctx),
    quiet(ctx, "who_can_change", ctx.deps.whoCanChange),
    quiet(ctx, "release_trust", ctx.deps.authority?.releaseTrust),
    quiet(ctx, "self_vulns", ctx.deps.selfVulns),
    ctx.deps.defendDeployment === undefined ? quiet(ctx, "defend_create_failure", ctx.deps.defendCreateFailure) : null,
    quiet(ctx, "bootstrap_close_refusal", ctx.deps.bootstrapCloseRefusal),
    currentChecks(ctx).then((checks) => checks.stacks),
    readLiveAudit(ctx.deps, ctx.now),
    readCanonicalAdvisory(ctx),
    readInstallCheckHistory(ctx.deps.store.state, MAX_INSTALL_CHECK_HISTORY, (id, reason, slot) => {
      const message = slot ? `${slot}: ${reason}` : reason;
      historyErrors[id] = [historyErrors[id], message].filter(Boolean).join(", ");
    }).catch((e: unknown) => {
      ctx.deps.log.debug("console.read.failed", { read: "install_checks", error: errorInfo(e) });
      return {};
    }),
  ]);
  const stockedRead = ctx.deps.authority?.stocked;
  const waiting =
    state === null || ctx.deps.authority === undefined ? [] : await waitingAdoptions(ctx.deps.authority, state);
  const [signing, params, stocked, stackRead, installWindow] = await Promise.all([
    state === null
      ? Promise.resolve(null)
      : signingFor(
          ctx,
          state,
          waiting.map(({ decision }) => decision.body_sha256),
        ),
    paramsView(ctx, state),
    state === null || stockedRead === undefined
      ? Promise.resolve(undefined)
      : quiet(ctx, "stocked_releases", () => stockedFor(stockedRead, state)),
    verifiedParameterStacks(ctx, footprint),
    currentChecks(ctx).then((checks) => checks.installWindow),
  ]);
  const chosen = ctx.deps.defendDeployment === undefined && state !== null && defendChosenNotRun(state);
  const boot = silenceStartMs(
    ctx.deps.authority?.genesis?.params.find((p) => p.stack === "hub" && p.name === SILENCE_COUNTS_FROM)?.shown,
  );
  const hourly =
    boot !== undefined && now >= boot && now < boot + 3_600_000 && typeof ctx.deps.store.hourly === "function"
      ? await quiet(ctx, "change_checks", () => ctx.deps.store.hourly())
      : null;
  const firstChangeCheckNotDue = hourly !== null && hourly.history === null && hourly.board === null;
  const fixed = footprint.kind === "inventory" ? footprint.inventory.totals.usd_month_fixed : null;
  const {
    board: { board: scanned, failed: boardFailed },
    stackFailure,
  } = await currentChecks(ctx);
  const scannedFindings =
    scanned?.run != null && scanned.findings?.some((f) => f.rule_id === "V-002") === true
      ? await savedFindings(ctx, scanned.run.run_id)
      : null;
  const planned = scanned?.run == null ? null : await accountReadsOf(ctx, scanned);
  const costed =
    live.kind === "ok"
      ? {
          ...live.snap,
          footprint: {
            ...live.snap.footprint,
            lines: [...runningCosts(live.snap.footprint.lines, footprint)],
            ...(footprint.kind === "inventory"
              ? { usage_note: inventoryPriceBasis(footprint.inventory.totals.usd_month_usage_note) }
              : {}),
          },
        }
      : null;
  const costs =
    costed === null
      ? null
      : homeCosts({
          inventory: fixed === null ? null : { usd_month_fixed: fixed },
          footprint: costed.footprint,
          installed: ctx.deps.config.installedScanner ?? false,
        });
  // During an upgrade this console still runs the earlier release, so a repair can be due while `current` is false.
  const adopted = signing !== null ? state?.trust.adopted?.release_sha256 : undefined;
  const review =
    adopted === undefined ? null : await ctx.deps.authority?.reviewReleaseDeployment?.(adopted).catch(() => null);
  const repairCommitment =
    typeof review === "object" && review !== null && review.repair === true ? review.commitment : undefined;
  const { hostname, edge } = ctx.deps.config.config.console;
  const consoleAddress = hostname ?? edge.zone;
  const keeper = ctx.role === "keeper";
  const intents = keeper
    ? Object.fromEntries(
        CHECK_IDS.map((id) => [id, ctx.deps.intents.issue(ctx.identity.key, installCheckForm(id), now)]),
      )
    : null;
  const ledgerRead =
    ctx.req.path === "/install" || ctx.req.path.replace(/\/$/, "") === "/install/reference/health"
      ? takeDisplayReadFailure("ledger")
      : undefined;
  const [needs, rest] = afterNeeds(health.rows);
  const nextMs = await nextFullScanAt(ctx).catch(() => null);
  const computedVerdict = await stateOrUnknown(ctx, {
    fold: state,
    board: scanned,
    boardFailed,
  });
  return {
    verdict: mergeVerdictIntoStatus(health.verdict, computedVerdict),
    consoleVerdict: shellVerdictStrip(computedVerdict),
    health:
      (ledgerRead ? `<p class="warn" data-ledger-read>${escHtml(ledgerRead)}</p>` : "") +
      installWindowNoticeHtml(installWindow) +
      needs +
      (bootstrapCloseRefusal === null
        ? ""
        : `<p class="warn">${escHtml(bootstrapCloseSentence(bootstrapCloseRefusal))}</p>`) +
      (defendFailure === null ? "" : `<p class="warn">${escHtml(defendCreateFailureWords(defendFailure))}</p>`) +
      (firstChangeCheckNotDue ? "<p>The first change check is not due yet.</p>" : "") +
      auditScopeHtml(liveAudit(lane, now, state, scanned, planned)) +
      rest +
      (scanned?.console_dns_unchecked === true && consoleAddress != null
        ? `<p class="muted" data-console-dns-unchecked>${escHtml(dnsUncheckedSentence(consoleAddress))}</p>`
        : ""),
    version:
      state === null
        ? null
        : {
            state,
            running: stocked?.running ?? ctx.deps.authority?.release ?? null,
            now_ms: now,
            signing,
            trust,
            ...(stocked === undefined ? {} : { stocked }),
            consoleStack: consoleStack(ctx.deps, stackObservation, now),
            waiting,
            ...(repairCommitment === undefined ? {} : { repairCommitment }),
            ...(advisory === undefined ? {} : { advisory }),
          },
    adoption,
    checks: {
      preview: live.kind === "ok" && Boolean(live.snap.label),
      intents,
      checkable: ctx.deps.checks !== undefined,
      asked,
      historyErrors,
      ...(Object.keys(checkHistory).length === 0 ? {} : { history: checkHistory }),
      ...(ctx.deps.config.installedScanner
        ? { installedScanner: true as const, signedModelChecks: signedModelRuleDeclared(state) }
        : { models: configuredModels(state) }),
    },
    ...(ctx.deps.identity?.provider === "alb-cognito" ? { signedInAt: ctx.now.toISOString() } : {}),
    sessionHours: sessionHoursOf(state, ctx.deps.config.config.console.session_hours),
    doorIdentity: doorIdentityHtml(ctx.deps.config.config),
    doors:
      doorRows === null || doorRows.at_ms <= 0 || !Number.isFinite(new Date(doorRows.at_ms).getTime())
        ? null
        : {
            at: new Date(doorRows.at_ms).toISOString(),
            rows: doorRows.rows,
            names: doorNames(state, {
              rows: doorRows.rows,
              ownerEmail: ctx.deps.authority?.genesis?.founderEmail ?? null,
            }),
          },
    state,
    whoCanChange: who === null ? null : parseWhoCanChange(who),
    whoReads: ctx.deps.whoCanChange !== undefined,
    consoleSetup:
      rows === null
        ? `<h3>This console</h3><p>${escHtml(INSTALL_PAGE.console_unread)}</p>`
        : consoleSetupHtml(
            rows,
            ctx.deps.config.hosting,
            ctx.deps.intents.issue(ctx.identity.key, SIGN_OUT_FORM, ctx.now.getTime()),
          ),
    // The live costs and what can be turned on, when the live record answers; then the inventory.
    footprint: `${costed === null ? "" : `${footprintSection(costed, true, fixed, ctx.deps.config.installedScanner)}${featureTable(costed, scanned, ctx.deps.config.installedScanner, scannedFindings, state, adoptedPacks(state))}`}${footprintSections(footprint, costs?.fixed != null, chosen, ctx.deps.config.hosting)}`,
    footprintRead: footprint,
    ...(stackFailure && { stackFailure }),
    ...(stackObservation === undefined ? {} : { stackObservation }),
    nextInventoryScan: footprint.kind === "none" ? nextMs : null,
    nextScanWords: nextMs === null ? null : clockOrDateTimeWords(nextMs, now),
    defendChosen: chosen,
    footprintCosts:
      costed === null || costs === null
        ? null
        : { lines: costed.footprint.lines, costs, preview: Boolean(costed.label) },
    uninstall: uninstallSections(uninstall),
    selfVulns,
    ...(advisory === undefined ? {} : { advisory }),
    params: {
      ...params,
      installed: installedParts(footprint),
      writableStacks: stackRead.stacks,
      ...(stackRead.warning === undefined ? {} : { stackWarning: stackRead.warning }),
      ...(stackRead.live === undefined ? {} : { live: stackRead.live, liveReadAt: ctx.now.toISOString() }),
      installWindow,
    },
    ...(ctx.deps.config.hosting === undefined ? {} : { hosting: ctx.deps.config.hosting }),
  };
}

async function renderInstall(
  ctx: RequestContext,
  asked: CheckView["asked"],
  asReference?: InstallSection,
): Promise<ConsoleResponse> {
  const window = windowOf(ctx.req.query) ?? "24h";
  const view = await installView(ctx, window, asked, asReference === "health");
  // A Check answer is drawn in the checks section, which the overview folds away: it opens on that section instead.
  const reference = asReference ?? (asked !== null && installOverview(view) ? "checks" : undefined);
  const title =
    reference === undefined
      ? INSTALL_PAGE.title
      : reference === "where"
        ? INSTALL_PAGE.pieces
        : sectionTitle(reference);
  const body =
    reference === undefined
      ? installBody(view)
      : `${reference === "health" ? (view.consoleVerdict ?? "") : ""}<div class="install-ref-head"><h1${reference === "uninstall" ? "" : ` id="${reference}"`}>${escHtml(title)}</h1><p class="install-back"><a href="/install#${reference}">${INSTALL_PAGE.back}</a></p></div>${installReference(view, reference)}`;
  // The setup banner says "Continue at /install": on this page it would contradict itself (install backlog I11).
  return {
    ...page(ctx, 200, title, body, reference === "health" ? "health" : "install"),
    hideSetupBanner: true as const,
  };
}

const CHECK_PATH = /^\/install\/check\/(?<check>[a-z_]{1,40})$/;
const isCheck = (v: string | undefined): v is CheckId => (CHECK_IDS as readonly string[]).includes(v ?? "");

const redirectTo = (fragment: InstallSection) => (ctx: RequestContext) => {
  const q = ctx.req.query.toString();
  const query = q === "" ? "" : `?${q}`;
  return Promise.resolve(
    moved(
      ctx.deps.config.installedScanner && fragment !== "health"
        ? `${referencePath(fragment)}${query}`
        : `/install${query}#${fragment}`,
    ),
  );
};

/** The footprint is a page of its own under Install, on every install. */
const toFootprint = (ctx: RequestContext) => {
  const q = ctx.req.query.toString();
  return Promise.resolve(moved(`${referencePath("footprint")}${q === "" ? "" : `?${q}`}`));
};

export const INSTALL_ROUTES: readonly Route[] = [
  {
    method: "GET",
    pattern: /^\/install\/?$/,
    template: "/install",
    role: "viewer",
    handle: (ctx) => renderInstall(ctx, null),
  },
  {
    method: "GET",
    pattern: /^\/install\/pieces\/?$/,
    template: "/install/pieces",
    role: "viewer",
    handle: (ctx) => renderInstall(ctx, null, "where"),
  },
  {
    method: "GET",
    pattern:
      /^\/install\/reference\/(?<section>health|footprint|version|checks|door|placement|parameters|uninstall)\/?$/,
    template: "/install/reference/:section",
    role: "viewer",
    handle: (ctx) => renderInstall(ctx, null, ctx.params.section as Exclude<InstallSection, "where">),
  },
  // A keeper's read-only Check: one invocation of the checks function's live alias, for an id on its list.
  {
    method: "POST",
    pattern: CHECK_PATH,
    template: "/install/check/:check",
    role: "keeper",
    form: (params) => installCheckForm(isCheck(params.check) ? params.check : "unknown"),
    handle: async (ctx) => {
      const check = ctx.params.check;
      if (!isCheck(check)) return renderInstall(ctx, null);
      if (check === "bedrock_access" && ctx.deps.config.installedScanner) {
        const state = await readFold(ctx);
        return signedModelRuleDeclared(state)
          ? redirect(MODEL_SETTINGS)
          : messagePage(ctx, 422, CHECK_WORDS.titles[check], installedAiWords(state));
      }
      let answer: CheckAnswer | null = null;
      const call = ctx.deps.checks;
      let failure: CheckFailure | undefined = call === undefined ? "unconfigured" : undefined;
      if (call !== undefined) {
        try {
          answer = await call(check);
        } catch (e) {
          failure = checkFailure(e);
          ctx.deps.log.debug("console.read.failed", { read: "check", error: errorInfo(e) });
        }
      }
      optionalWrite(
        async () => {
          const saved = await writeInstallCheckRecord(
            ctx.deps.store.state,
            {
              check,
              started_at: ctx.now.toISOString(),
              at: ctx.deps.clock().toISOString(),
              answer,
              ...(failure === undefined ? {} : { failure }),
            },
            (slot) => ctx.deps.log.warn("console.read.failed", { read: "invalid_install_check_slot", check, slot }),
          );
          return saved ? "saved" : "refused";
        },
        (outcome) =>
          ctx.deps.log.info("console.check.record", {
            check,
            status: outcome.state,
            ...(outcome.state === "failed" && { reason: outcome.reason }),
          }),
      );
      return renderInstall(
        ctx,
        { check, answer, ...(failure === undefined ? {} : { failure }) },
        ctx.deps.config.installedScanner ? "checks" : undefined,
      );
    },
  },
  { method: "GET", pattern: /^\/setup$/, template: "/setup", role: "viewer", handle: redirectTo("placement") },
  { method: "GET", pattern: /^\/health$/, template: "/health", role: "viewer", handle: redirectTo("health") },
  { method: "GET", pattern: /^\/release$/, template: "/release", role: "viewer", handle: redirectTo("version") },
  { method: "GET", pattern: /^\/footprint$/, template: "/footprint", role: "viewer", handle: toFootprint },
  { method: "GET", pattern: /^\/uninstall$/, template: "/uninstall", role: "viewer", handle: redirectTo("uninstall") },
];
