import { createHash } from "node:crypto";
import { lockRow } from "../../authority/kernel/classes.js";
import { durationWords } from "../../authority/kernel/describe.js";
import type { FoldState, InstallParamValue } from "../../authority/kernel/fold.js";
import { lockRowFor } from "../../authority/kernel/kinds/index.js";
import type { ParamsManifest } from "../../authority/kernel/kinds/install-params.js";
import { quorumNeed } from "../../authority/kernel/quorum.js";
import { soloLockSeconds } from "../../authority/kernel/solo.js";
import { parameterTargets } from "../../install/parameter-changes.js";
import { parsePosture } from "../../posture/assurance.js";
import { escHtml } from "../../render/escape.js";
import { AUTHORITY_DRAFT_FORM, decisionCensus } from "../authority/draft.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import {
  EMPTY_SHA256,
  PARAM_VALUE_MAX,
  PARAMS_FORM_FIELD,
  type ParamRow,
  paramAnchor,
  paramRows,
  previousRefusal,
  settingsHold,
  stackPresent,
} from "../authority/params-form.js";
import { inlineCopyCell } from "../components.js";
import { discloseSentences } from "../html.js";
import { type InstallWindowStatus, installWindowNeedsClose, installWindowNoticeHtml } from "../model/install-window.js";
import { terminalGroup } from "../terminal-command.js";
import type { RequestContext } from "../types.js";
import { LEDGER_WORDS } from "../words/ledger.js";
import { PARAM_TIER_WORDS } from "../words/ops.js";
import { PARAMS_FORM_WORDS, paramLabel, switchCommands, PARAMS_WORDS as W } from "../words/params.js";
import { dateTimeWords, isoDateTimeWords } from "../words/when.js";
import { hidden } from "./keepers.js";
import type { JournalEntry } from "./settings/state.js";

// Install › Parameters: every keeper parameter of the adopted release's params.json, the value the ledger signed last,
// what a change would be, and a Change form that drafts `install.params` for it. The rows the design names elsewhere
// (Install › Placement, Settings › Watching › CloudTrail) link to the same form by its anchor.

export interface ParamsView {
  /** The fold, or null when the ledger could not be read. */
  readonly state: FoldState | null;
  /** The adopted release's params.json; null when there is no adopted release or it could not be read. */
  readonly manifest: ParamsManifest | null;
  /** False when this console has no reader for a release's params.json at all: not a failed read. */
  readonly reader?: boolean;
  readonly release: string | null;
  /** The draft form's intent for a keeper; null for a viewer. */
  readonly intent: string | null;
  /** Why this console may sign no setting now. The rows stay, without a form. */
  readonly hold?: ReturnType<typeof settingsHold>;
  readonly journal?: readonly JournalEntry[] | null | undefined;
  readonly applied?: ReadonlySet<string>;
  readonly hosting?: "ecs" | undefined;
  readonly flowLogs?: "on" | "off" | undefined;
  readonly stackWarning?: string;
  readonly writableStacks?: ReadonlySet<string> | null;
  /** The parameter values the running stacks hold, by `stack.name`, from the console's own reads of them. */
  readonly live?: ReadonlyMap<string, string>;
  /** ISO timestamp when `live` was read from CloudFormation. */
  readonly liveReadAt?: string;
  /** Live vs signed install-window state, when read. */
  readonly installWindow?: InstallWindowStatus | null;
  /**
   * The stacks this install has made, by template name without its prefix ("hub", "defend-cluster"), as the inventory
   * lists them; null or absent when that is not known, and every stack is then drawn as it is.
   */
  readonly installed?: ReadonlySet<string> | null;
}

/** Whether the install has made a parameter's stack; true when that is not known. */
function madeStack(v: Pick<ParamsView, "installed" | "writableStacks">, stack: ParamRow["stack"]): boolean {
  if (v.installed === undefined || v.installed === null) return true;
  return stackPresent(v.installed, stack) || stackPresent(v.writableStacks ?? null, stack);
}

/** A value that can break at a path or list separator, not in the middle of a word. */
function breakable(text: string): string {
  return escHtml(text).replace(/([/:,])/g, "$1<wbr>");
}

/** Watch settings need the same row list as Install without issuing a parameter change intent. */
export async function parameterRowsView(ctx: RequestContext, state: FoldState | null) {
  const release = state?.trust.adopted?.release_sha256 ?? null;
  const read = ctx.deps.authority?.paramsManifest;
  let manifest: ParamsManifest | null = null;
  if (state?.degraded === null && release !== null && read !== undefined) {
    try {
      manifest = await read(release);
    } catch {
      manifest = null;
    }
  }
  return { state, release, manifest, hosting: ctx.deps.config.hosting, reader: read !== undefined };
}

export async function paramsView(ctx: RequestContext, state: FoldState | null): Promise<ParamsView> {
  const rows = await parameterRowsView(ctx, state);
  const journal = state?.install_records.params.some((p) => p.by !== null)
    ? await ctx.deps.gateJournal?.().catch(() => null)
    : null;
  const posture = parsePosture(await ctx.deps.assurance?.().catch(() => null));
  const intent =
    ctx.role === "keeper" ? ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime()) : null;
  return {
    ...rows,
    intent,
    hold: state === null ? null : settingsHold(ctx.deps.authority, state),
    flowLogs: posture?.flow_logs?.live ?? undefined,
    journal,
    applied: new Set(journal?.filter((r) => r.outcome === "applied").map((r) => r.record_sha256)),
  };
}

const short = (sha: string) => sha.slice(0, 12);

export function atGenesis(state: FoldState, p: InstallParamValue): boolean {
  return (
    p.by === null &&
    p.reverted_at_ms === undefined &&
    state.genesis?.params.some((g) => g.stack === p.stack && g.name === p.name && g.value_sha256 === p.value_sha256) ===
      true
  );
}

/** A digest shown short, with the full value on its title and a compact inline Copy control. */
function digestHtml(r: ParamRow, digest: string): string {
  const id = `${paramAnchor(r.stack, r.name)}-copy`;
  const copy = inlineCopyCell({
    shortText: short(digest),
    fullValue: digest,
    copyAttr: "",
    copyFrom: id,
    ariaLabel: `Copy ${r.name} digest`,
    buttonText: W.copy,
    tag: "code",
  });
  return `${copy}<noscript> <code>${escHtml(digest)}</code></noscript>`;
}

function valueHtml(r: ParamRow, state: FoldState, made: boolean, running: string | undefined): string {
  const p = r.signed;
  if (!made && (p === null || p.by === null)) return escHtml(W.not_installed);
  // No signed change: the running value where the console read it and the value may be shown, else that it is not shown.
  if (p === null)
    return running === undefined || !comparable(r)
      ? escHtml(W.none_signed)
      : `${running === "" ? escHtml(W.empty) : `<code>${breakable(running)}</code>`} <span class="muted">${escHtml(W.running_now)}</span>`;
  const value =
    p.shown !== null && /^[a-f0-9]{64}$/.test(p.shown)
      ? digestHtml(r, p.shown)
      : p.shown !== null && p.shown !== ""
        ? `<code>${breakable(p.shown)}</code>`
        : p.value_sha256 === EMPTY_SHA256
          ? escHtml(r.name === "GenesisHash" ? W.genesis_hash_empty : W.empty)
          : `${escHtml(W.not_shown)} ${digestHtml(r, p.value_sha256)}`;
  // A value the first signature set says nothing of it here: the list says so once.
  const by =
    p.by === null
      ? atGenesis(state, p)
        ? ""
        : escHtml(W.reverted)
      : `${escHtml(W.record)} <span class="mono">${escHtml(short(p.by))}</span>.`;
  const until =
    p.until_ms === null
      ? ""
      : ` ${escHtml(W.until)} <time datetime="${escHtml(new Date(p.until_ms).toISOString())}">${escHtml(dateTimeWords(p.until_ms))}</time>.`;
  const pre = made ? "" : `${escHtml(W.not_installed_signed)} `;
  return `${pre}${value}${by === "" && until === "" ? "" : ` <span class="muted">${by}${until}</span>`}`;
}

/** How long a signed change to the row waits after its last approval, in seconds. */
function waitOf(r: ParamRow, state: FoldState): number {
  const need = quorumNeed(
    "install.params",
    r.cls,
    decisionCensus(state, "install.params", r.cls, undefined, { long: r.long }),
    state.quorums,
  );
  const row = lockRowFor("install.params", r.cls, { long: r.long });
  return need.available && need.solo
    ? soloLockSeconds(row, state.policy["assurance.solo_locks"] ?? null)
    : lockRow(row).lock_s;
}

/** What a change to the row would be, said once for every row that shares it: its effect, its class and its wait. */
export function changeBase(r: ParamRow, state: FoldState): string {
  const wait = waitOf(r, state);
  const cls = r.long ? W.long_root : (W.classes[r.cls] ?? r.cls);
  const waits = wait === 0 ? "" : ` It waits ${durationWords(wait)} after the last approval.`;
  return `${W.effects[r.effect]}: ${cls}.${waits}`;
}

/** What is true of this row beyond its group: a time box, a mailed owner address, an administrator's step. */
function changeExtras(r: ParamRow): string {
  const box = r.name === "GateBootstrap" ? W.bootstrap_window : r.time_boxed ? W.time_boxed : "";
  const mail = r.name === "OwnerEmail" ? W.owner_mail : "";
  const admin = r.stack === "base" && r.control === "unavailable" ? W.admin_applies : "";
  return [box, mail, admin].filter((x) => x !== "").join(" ");
}

/** What a change to the row would be: its effect, its class and how long it waits, with what is true of it alone. */
export function changeWords(r: ParamRow, state: FoldState): string {
  // No record changes an administrator's switch, so there is no class or wait to state.
  if (r.control === "admin") return W.admin_switch.split("\n")[0] ?? "";
  const extras = changeExtras(r);
  return `${changeBase(r, state)}${extras === "" ? "" : ` ${extras}`}`;
}

type ParamRiskTier = "security" | "scope" | "schedule" | "display";

const SECURITY_PARAM_RE =
  /(?:passkey|console|owneremail|gatebootstrap|breakglass|signin|sign_in|auth|mfa|waiver|cognito)/i;
const SCOPE_PARAM_RE = /(?:region|account|cluster|scope|trail|flowlog|recon|sensor|bucket|vpc|subnet|kms)/i;
const SCHEDULE_PARAM_RE = /(?:schedule|retention|interval|window|hours|days|ttl|timeout|rate|cap|limit|budget)/i;

function paramRiskTier(r: ParamRow): ParamRiskTier {
  if (SECURITY_PARAM_RE.test(r.name) || r.cls === "root") return "security";
  if (SCOPE_PARAM_RE.test(r.name)) return "scope";
  if (SCHEDULE_PARAM_RE.test(r.name)) return "schedule";
  return "display";
}

const TIER_ORDER: readonly ParamRiskTier[] = ["security", "scope", "schedule", "display"];

function formHtml(r: ParamRow, intent: string, refused: boolean, inFold: boolean, isSecurity = false): string {
  const id = paramAnchor(r.stack, r.name);
  const before = r.signed?.value_sha256 ?? EMPTY_SHA256;
  const choices = parameterTargets(r.stack, r.name);
  const currentShown = r.signed?.shown ?? "";
  const field =
    choices === null
      ? `<input type="text" id="${id}-value" name="value" maxlength="${PARAM_VALUE_MAX}" autocomplete="off" spellcheck="false">`
      : `<select id="${id}-value" name="value" required>${choices
          .map((v) => `<option value="${escHtml(v)}"${v === currentShown ? " selected" : ""}>${escHtml(v)}</option>`)
          .join("")}</select>`;
  const location =
    r.stack === "hub" && r.name === "TrailLogGroupName"
      ? `<label for="${id}-location">${escHtml(W.trail_location)}</label><select id="${id}-location" name="trail_location" required><option value="">${escHtml(W.trail_choose)}</option><option value="local">${escHtml(W.trail_local)}</option><option value="other">${escHtml(W.trail_remote)}</option></select>`
      : "";
  const confirmNote = isSecurity ? `<p class="warn">${escHtml(PARAM_TIER_WORDS.security_confirm)}</p>` : "";
  const form = authorityDraftForm(
    "install.params",
    `${hidden("intent", intent)}${hidden(PARAMS_FORM_FIELD, "1")}${hidden("stack", r.stack)}${hidden("name", r.name)}${hidden("before", before)}${refused && r.signed?.by ? hidden("refused_record", r.signed.by) : ""}<label for="${id}-value">${escHtml(W.value_label)}</label>${field}${location}<label for="${id}-note">${escHtml(W.why_label)}</label><input type="text" id="${id}-note" name="note" maxlength="200" required><button type="submit">${escHtml(W.review)}</button>`,
  );
  const cls = isSecurity ? "param-change setting-change" : "param-change";
  return inFold
    ? `${confirmNote}${form}`
    : `<details class="${cls}"><summary class="button">${escHtml(W.change)}</summary>${confirmNote}${form}</details>`;
}

export { formHtml as parameterChangeForm };

function controlHtml(
  r: ParamRow,
  intent: string | null,
  refused: boolean,
  inFold: boolean,
  isSecurity = false,
): string {
  switch (r.control) {
    case "fixed":
      return escHtml(W.fixed);
    case "setting":
      return escHtml(W.setting);
    case "not_public":
      return escHtml(W.not_public);
    case "admin":
    case "unavailable":
      return "";
    case "change":
      return intent === null ? escHtml(W.viewer) : formHtml(r, intent, refused, inFold, isSecurity);
  }
}

// The hub reads flow logs only from a named bucket (HasFlowLogBucket): "on" with no bucket reads nothing, as Settings ›
// Watching says.
function sensorNote(rows: readonly ParamRow[]): string {
  const value = (name: string) => rows.find((r) => r.stack === "hub" && r.name === name)?.signed ?? null;
  const sensor = value("FlowLogsSensor");
  const bucket = value("FlowLogBucket");
  if (sensor?.shown !== "on" || bucket === null) return "";
  const empty = bucket.shown === "" || (bucket.shown === null && bucket.value_sha256 === EMPTY_SHA256);
  return empty ? `<p class="muted" data-sensor-reads="none">${escHtml(W.sensor_no_bucket)}</p>` : "";
}

function reconNote(row: ParamRow): string {
  if (row.name !== "ReconEnabled") return "";
  return `<p class="muted">${escHtml(`${W.recon_cost} ${row.stack === "org" ? W.recon_org : W.recon_hub}`)}</p>`;
}

const EFFECT_ORDER: readonly string[] = ["widens", "quiets", "louder", "neutral", "narrows"];

// A location is signed alongside its group. Unlike a value derived by the gate it has a signed value to compare.
function comparable(r: ParamRow): boolean {
  return (
    r.control !== "not_public" && r.control !== "admin" && (r.control !== "setting" || r.changedWith !== undefined)
  );
}

/** Whether the running stack holds something other than the value signed last. */
function differs(r: ParamRow, v: ParamsView): boolean {
  const held = v.live?.get(`${r.stack}.${r.name}`);
  return (
    held !== undefined &&
    r.signed !== null &&
    comparable(r) &&
    createHash("sha256").update(held, "utf8").digest("hex") !== r.signed.value_sha256
  );
}

function rowHtml(
  r: ParamRow,
  v: ParamsView,
  state: FoldState,
  note: string,
  controls: boolean,
  inFold = false,
): string {
  const made = madeStack(v, r.stack);
  const extras = changeExtras(r);
  // The console switch says first when a signed switch takes effect; how to sign one is folded only outside another fold.
  const commands = r.control === "admin" ? `<p>${terminalGroup(switchCommands(state))}</p>` : "";
  const adminHow = `<p class="param-note muted">${escHtml(changeWords(r, state))} <a href="/runbooks/R-console-edge">${W.admin_runbook}</a></p>${commands}`;
  const alone =
    r.control === "admin"
      ? `<p class="param-when">${escHtml(W.admin_when(waitOf(r, state) === 0 ? null : durationWords(waitOf(r, state))))}</p>${inFold ? adminHow : `<details class="param-how"><summary>${escHtml(W.admin_how)}</summary>${adminHow}</details>`}`
      : extras === ""
        ? ""
        : `<p class="param-note muted">${escHtml(extras)}</p>`;
  const what = W.notes[r.name];
  const meaning = what === undefined ? "" : `<p class="param-note muted">${escHtml(what)}</p>`;
  const groupLink =
    r.changedWith !== undefined && made
      ? `<p class="param-note muted"><a href="/install/reference/parameters#${paramAnchor(r.stack, r.changedWith)}">${escHtml(W.trail_group_link)}</a></p>`
      : "";
  const flow =
    r.stack !== "hub" || r.name !== "FlowLogsSensor"
      ? ""
      : note +
        (v.flowLogs === undefined
          ? ""
          : `<p class="${r.signed?.shown === v.flowLogs ? "muted" : "warn"}">${escHtml(W.hub_stack_value(v.flowLogs))}</p>`);
  // Only a row a person can change has a Change cell: the others say why once, in their group's heading.
  const refusal = previousRefusal(r.signed?.by, v.journal);
  const pending = v.journal?.some((item) => item.record_sha256 === r.signed?.by && item.outcome === "pending");
  const reason = pending
    ? `<p class="warn">${escHtml(LEDGER_WORDS.attempt_pending)}</p>`
    : refusal
      ? `<p class="warn">${escHtml(LEDGER_WORDS.parameter_refusal(refusal.refusal))}</p>`
      : "";
  const heldLive = v.live?.get(`${r.stack}.${r.name}`);
  const liveDiffers = differs(r, v);
  const readTime = v.liveReadAt === undefined ? null : isoDateTimeWords(v.liveReadAt);
  const liveDiffHtml = liveDiffers
    ? `<p class="warn" data-param-live-diff>${escHtml(W.diff_row(r.signed?.shown ?? short(r.signed?.value_sha256 ?? ""), heldLive ?? "", readTime))}</p>`
    : "";
  const tier = paramRiskTier(r);
  const isSecurity = tier === "security";
  const badge = isSecurity ? ` <span class="pill">${escHtml(PARAM_TIER_WORDS.security_badge)}</span>` : "";
  const change =
    made && r.control === "change" && !pending
      ? reason + (v.hold ? escHtml(W.held) : controlHtml(r, v.intent, !!refusal, inFold, isSecurity))
      : reason;
  return `<tr id="${paramAnchor(r.stack, r.name)}" data-param="${escHtml(`${r.stack}.${r.name}`)}" data-control="${r.control}" data-risk-tier="${tier}"${liveDiffers ? ' data-param-drift="true"' : ""}><th scope="row">${escHtml(paramLabel(r.name))} <code class="muted">${escHtml(r.name)}</code></th><td data-label="${escHtml(W.heads[1])}"><code>${escHtml(r.stack)}</code>${badge}</td><td data-label="${escHtml(W.heads[2])}">${valueHtml(r, state, made, heldLive)}${liveDiffHtml}${flow}${reconNote(r)}${meaning}${groupLink}${alone}${controls ? "" : reason}</td>${controls ? `<td data-label="${escHtml(W.heads[3])}">${change}</td>` : ""}</tr>`;
}

function tableHtml(body: string, controls: boolean): string {
  const heads = (controls ? W.heads : W.heads.slice(0, -1)).map((h) => `<th>${escHtml(h)}</th>`).join("");
  return `<div class="scroll"><table class="params"><thead><tr>${heads}</tr></thead>${body}</table></div>`;
}

// Parameters of EKS alone: a cluster and its nodes, access entries, audit log and load balancer controller. An ECS
// install holds none of them, so no row is drawn for them there.
const EKS_ONLY_STACKS: ReadonlySet<string> = new Set(["cluster", "defendCluster"]);
const EKS_ONLY_PARAMS: ReadonlySet<string> = new Set([
  "base.NodeRoleArn",
  "gate.NodeRoleArn",
  "release.NodeRoleArn",
  "gate.ClusterName",
  "gate.BreakglassPrincipals",
  "hub.ClusterName",
  "hub.ClusterAuditLogGroup",
  "org.ClusterName",
  "edge.ControllerRoleArn",
  "edge.ControllerServiceAccount",
  "edge.ControllerDenyWaiver",
]);

function drawnRows(
  manifest: ParamsManifest,
  state: FoldState,
  hosting: "ecs" | undefined,
  writable?: ReadonlySet<string> | null,
): readonly ParamRow[] {
  const rows = paramRows(manifest, state, hosting, writable);
  if (hosting !== "ecs") return rows;
  return rows.filter((r) => !EKS_ONLY_STACKS.has(r.stack) && !EKS_ONLY_PARAMS.has(`${r.stack}.${r.name}`));
}

/** Keep the first view to signed, non-sensitive switches. Hidden values and digests stay in the detailed table. */
function signedHighlights(rows: readonly ParamRow[]): string {
  const keys = ["StateRetentionDays", "FlowLogsSensor", "ExportSecurityHub", "ExportEventBridge"];
  const items = keys.flatMap((name) => {
    const r = rows.find((row) => row.stack === "hub" && row.name === name);
    const value = r?.signed?.shown;
    if (!r || !value) return [];
    const retention = name === "StateRetentionDays";
    if (retention ? !/^\d{1,6}$/.test(value) : !/^(?:on|off|yes|no|true|false)$/i.test(value)) return [];
    const display = retention
      ? `${value} ${value === "1" ? "day" : "days"}`
      : /^(?:on|yes|true)$/i.test(value)
        ? "On"
        : "Off";
    return [
      `<dt><a href="#${paramAnchor(r.stack, name)}">${escHtml(paramLabel(name))}</a></dt><dd>${escHtml(display)}</dd>`,
    ];
  });
  return items.length === 0
    ? ""
    : `<section class="card" data-param-highlights><h3>Signed settings</h3><dl class="kv">${items.join("")}</dl></section>`;
}

/** Install › Parameters. */
export function paramsHtml(v: ParamsView, compact = false): string {
  const lede = `<p class="lede">${escHtml(W.lede)}</p>`;
  if (v.state === null || v.state.degraded !== null) return `${lede}<p>${escHtml(W.ledger_unread)}</p>`;
  if (v.release === null) return `${lede}<p>${escHtml(W.no_release)}</p>`;
  if (v.manifest === null && v.reader === false) return `${lede}<p>${escHtml(W.no_reader)}</p>`;
  if (v.manifest === null) return `${lede}<p class="warn">${escHtml(W.unread)}</p>`;
  const state = v.state;
  const all = drawnRows(v.manifest, state, v.hosting, v.writableStacks ?? null);
  const note = sensorNote(
    all.filter(
      (r) => r.signed !== null && (r.signed.by === null ? atGenesis(state, r.signed) : v.applied?.has(r.signed.by)),
    ),
  );
  // The stacks the install has not made go to the end, apart: a value cannot be "kept" where there is no stack.
  const made = all.filter((r) => madeStack(v, r.stack));
  const absent = all.filter((r) => !madeStack(v, r.stack));
  // Each group says once what a change to its rows does and how long it waits; the administrator's switch is its own.
  const NOT_CHANGED: Readonly<Record<string, string>> = {
    fixed: W.fixed,
    setting: W.setting,
    not_public: W.not_public,
    unavailable: W.unavailable,
  };
  const groups = new Map<
    string,
    { key: string; head: string; tier: ParamRiskTier; effect: string; long: boolean; rows: ParamRow[] }
  >();
  for (const r of made) {
    const tier = paramRiskTier(r);
    const tierTitle = PARAM_TIER_WORDS[tier];
    // A row nobody changes here is grouped by risk tier and change class.
    const sub =
      r.control === "change"
        ? W.group_head(changeBase(r, state))
        : r.control === "admin"
          ? ""
          : (NOT_CHANGED[r.control] ?? "");
    const head = sub === "" ? tierTitle : `${tierTitle} — ${sub}`;
    const key = `${tier}:${r.control === "change" ? sub : `~${r.control}`}`;
    const g = groups.get(key) ?? {
      key,
      head,
      tier,
      effect: r.control === "change" ? r.effect : "zz",
      long: r.long,
      rows: [],
    };
    g.rows.push(r);
    groups.set(key, g);
  }
  const rank = (e: string): number => (EFFECT_ORDER.includes(e) ? EFFECT_ORDER.indexOf(e) : EFFECT_ORDER.length);
  const ordered = [...groups.values()].sort(
    (a, b) =>
      TIER_ORDER.indexOf(a.tier) - TIER_ORDER.indexOf(b.tier) ||
      rank(a.effect) - rank(b.effect) ||
      Number(b.long) - Number(a.long) ||
      a.key.localeCompare(b.key),
  );
  // One table, so the columns line up from the first group to the last; a group's line says what its rows share.
  const table = (selected: (row: ParamRow) => boolean, inFold = false) => {
    const controls = made.some((row) => selected(row) && row.control === "change");
    const rows = ordered.flatMap((group) => {
      const shown = group.rows.filter(selected);
      if (shown.length === 0) return [];
      const head =
        group.head === ""
          ? ""
          : `<tr class="param-group-row"><th colspan="${controls ? 4 : 3}" scope="colgroup">${escHtml(group.head)}</th></tr>`;
      return [`<tbody>${head}${shown.map((row) => rowHtml(row, v, state, note, controls, inFold)).join("")}</tbody>`];
    });
    return rows.length === 0 ? "" : tableHtml(rows.join(""), controls);
  };
  // What nobody can change from this page is folded; it opens itself when one of its values is not the signed one.
  const readOnly = (row: ParamRow): boolean => !compact && row.control !== "change" && row.control !== "admin";
  const fixedRows = made.filter(readOnly);
  const body = table((row) => (compact ? row.signed?.by != null : !readOnly(row)));
  const fixedFold =
    fixedRows.length === 0
      ? ""
      : `<details class="fold" data-param-read-only${fixedRows.some((row) => differs(row, v)) ? " open" : ""}><summary>${escHtml(W.read_only(fixedRows.length))}</summary>${table(readOnly, true)}</details>`;
  const rest = compact ? made.filter((row) => row.signed?.by == null) : [];
  const allLink =
    rest.length === 0
      ? ""
      : `<details class="fold param-all"><summary>${escHtml(W.show_all(all.length))}</summary><p class="muted">${escHtml(W.genesis)}</p>${table((row) => row.signed?.by == null, true)}</details>`;
  const apart =
    absent.length === 0
      ? ""
      : `<details class="fold param-absent" data-not-installed><summary>${escHtml(W.absent_head)} (${absent.length})</summary><p class="muted">${escHtml(W.absent_lede)}</p>${tableHtml(`<tbody>${absent.map((r) => rowHtml(r, v, state, note, false, true)).join("")}</tbody>`, false)}</details>`;
  const warning = v.stackWarning ?? (v.writableStacks == null ? W.inventory_unread : null);
  const unread =
    warning === null
      ? ""
      : `<p class="warn"${warning === W.inventory_unread ? ' data-code="inventory_unread"' : ""}>${escHtml(warning)}</p>`;
  const verdict = liveVerdict(v, state, made, all.length);
  const held = v.hold ? `<p class="warn" data-params-held>${escHtml(PARAMS_FORM_WORDS[v.hold])}</p>` : "";
  const windowNotice = installWindowNeedsClose(v.installWindow) ? installWindowNoticeHtml(v.installWindow) : "";
  const intro = compact
    ? `<p>${body === "" ? W.no_changes : W.changed}</p>`
    : `${lede}${discloseSentences(`${W.grouped} ${W.as_installed_note} ${W.genesis}`, "How parameter changes work", { className: "muted" })}`;
  return `${held}${unread}${windowNotice}${verdict}${signedHighlights(made)}${intro}${body}${allLink}${fixedFold}${apart}`;
}

interface ParamDriftItem {
  readonly row: ParamRow;
  readonly signed: string;
  readonly running: string;
}

function bootstrapDiffItem(w: InstallWindowStatus | null | undefined): string {
  if (!installWindowNeedsClose(w) || w.signedValue === "yes") return "";
  const signed = w.signedValue ?? "unknown";
  const readTime = isoDateTimeWords(w.readAt);
  const anchor = paramAnchor("gate", "GateBootstrap");
  return `<li><a href="#${anchor}"><b>${escHtml(paramLabel("GateBootstrap"))}</b></a> <code>gate.GateBootstrap</code>: ${escHtml(W.diff_row(signed, "yes", readTime))}</li>`;
}

// The applied signed value of every row, against what its running stack holds. A value not yet applied, one the gate
// derives from a signed setting, one that is not public and the administrator's switch (changed by a signed plan, not a
// parameter record) are not compared.
function liveVerdict(v: ParamsView, state: FoldState, made: readonly ParamRow[], totalRows: number): string {
  const bootstrapItem = bootstrapDiffItem(v.installWindow);
  if (v.live === undefined) {
    return bootstrapItem === ""
      ? ""
      : `<section class="card warn" data-param-diffs><h3>${escHtml(W.diff_card_title)}</h3><ul>${bootstrapItem}</ul></section>`;
  }
  let same = 0;
  const missing: ParamRow[] = [];
  const departed: ParamDriftItem[] = [];
  for (const r of made) {
    const p = r.signed;
    if (p === null || !comparable(r)) continue;
    if (!(p.by === null ? atGenesis(state, p) : v.applied?.has(p.by))) continue;
    const held = v.live.get(`${r.stack}.${r.name}`);
    if (held === undefined) missing.push(r);
    else if (createHash("sha256").update(held, "utf8").digest("hex") === p.value_sha256) same += 1;
    else {
      departed.push({
        row: r,
        signed: p.shown ?? short(p.value_sha256),
        running: held,
      });
    }
  }
  const unread = missing.length;
  const missingList =
    unread === 0
      ? ""
      : `<details class="fold" data-param-unread>${W.live_missing_html(unread)}<ul>${missing.map((r) => `<li><a href="#${paramAnchor(r.stack, r.name)}">${escHtml(paramLabel(r.name))}</a> · ${escHtml(r.stack)}</li>`).join("")}</ul></details>`;
  const comparedAndUnread = same + departed.length + unread;
  const notComparable = Math.max(0, totalRows - comparedAndUnread);
  const names = departed.map((d) => `${paramLabel(d.row.name)} (${d.row.stack})`);
  const summary =
    comparedAndUnread === 0
      ? ""
      : `<p class="${departed.length > 0 ? "warn" : "muted"}" data-live-verdict>${escHtml(W.live_verdict(same, names, unread))}</p><p class="muted" data-live-accounting>${escHtml(W.live_accounting(same, departed.length, unread, notComparable))}</p>${missingList}`;
  const hasBootstrap = departed.some((d) => d.row.stack === "gate" && d.row.name === "GateBootstrap");
  const readTime = v.liveReadAt === undefined ? null : isoDateTimeWords(v.liveReadAt);
  const items = [
    ...(hasBootstrap || bootstrapItem === "" ? [] : [bootstrapItem]),
    ...departed.map((d) => {
      const anchor = paramAnchor(d.row.stack, d.row.name);
      return `<li><a href="#${anchor}"><b>${escHtml(paramLabel(d.row.name))}</b></a> <code>${escHtml(d.row.stack)}.${escHtml(d.row.name)}</code>: ${escHtml(W.diff_row(d.signed, d.running, readTime))}</li>`;
    }),
  ].join("");
  if (items === "") return summary;
  const pinned = `<section class="card warn" data-param-diffs><h3>${escHtml(W.diff_card_title)}</h3><ul>${items}</ul></section>`;
  return `${pinned}${summary}`;
}

/** The rows Install › Parameters draws (`stack.name`), or null when the page cannot say (no params view at hand). */
export function paramRowKeys(
  v: Pick<ParamsView, "state" | "manifest" | "hosting" | "release"> | undefined,
): ReadonlySet<string> | null {
  if (v === undefined) return null;
  if (v.state?.degraded !== null || v.release === null || v.manifest === null) return new Set();
  return new Set(drawnRows(v.manifest, v.state, v.hosting).map((r) => `${r.stack}.${r.name}`));
}

/**
 * A Change link to a parameter's row in Install › Parameters, for the rows the design names on other pages. When the
 * page knows its rows and this one is not among them (the release's parameter list could not be read), the link goes
 * to the Parameters section, which says why, never to a row that is not there.
 */
export function paramChangeLink(
  stack: ParamRow["stack"],
  name: string,
  rows: ReadonlySet<string> | null,
  label: string = W.view_parameter,
): string {
  const available = rows?.has(`${stack}.${name}`);
  const to = available ? paramAnchor(stack, name) : "parameters";
  return `<a class="param-link" href="/install/reference/parameters#${to}">${escHtml(available ? label : "View parameter status")}</a>`;
}
