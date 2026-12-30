import type { AuthorityKind } from "../../../authority/kernel/body.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { LANES } from "../../../authority/kernel/policykeys/model-target.js";
import { POLICY_KEY_TABLE } from "../../../authority/kernel/policykeys.js";
import { CONFIGURED_CLASSES, DEFAULT_QUORUMS } from "../../../authority/kernel/quorum.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { enabledModelChoices } from "../../../authority/scanner-ai.js";
import { NO_TRAIL_GROUP } from "../../../install/trail-group.js";
import type { AlertDelivery } from "../../../notify/alert-delivery.js";
import { dayInWords } from "../../../notify/license.js";
import type { DashboardInput } from "../../../render/dashboard-types.js";
import { escHtml } from "../../../render/html-escape.js";
import { pauseOf } from "../../../run/schedule.js";
import { laneChoice } from "../../authority/model-target-form.js";
import { planName } from "../../data/plans.js";
import { deploymentNeedsAttention, type ObservedDefend } from "../../defend-deployment.js";
import { inertAiSetting } from "../../scanner-ai.js";
import { sendToSection } from "../../section-script.js";
import type { ConsoleLicenseRead } from "../../types.js";
import { failureCopy } from "../../words/failure-copy.js";
import { SETTINGS_TABS_WORDS } from "../../words/ops.js";
import { SECTION_WORDS, settingScreenValueWords } from "../../words/settings.js";
import { dateTimeWords } from "../../words/when.js";
import { census } from "../keepers.js";
import { defendNow } from "./defend.js";
import { rowId } from "./row.js";
import { type RowState, SECTIONS, type SectionId, sectionOf } from "./state.js";
import { trailOf } from "./watching.js";

// The index of Settings: one line for each setting, with the value it has now and one link to the page that changes it.
// The words beside each name are the ones people type into the search, so a setting is found by what they call it.

/** What the index knows of the install. A part that was not read is null, and then its line shows no value. */
export interface LinesInput {
  readonly state: FoldState;
  readonly policy: Readonly<Record<string, Json>>;
  /** What each policy row says now, for what still waits. */
  readonly rows: ReadonlyMap<string, RowState>;
  readonly board: DashboardInput | null;
  readonly licence: ConsoleLicenseRead | null;
  readonly delivery: AlertDelivery | null;
  readonly deployment: ObservedDefend | null;
  /** The pause that Defend's own verifier set, read as Defend's section reads it. It is no part of the signed record. */
  readonly verifierPause?: boolean;
  /** Its record was not read far enough to say whether that pause stands. */
  readonly pauseUnread?: boolean;
  /** The scanner of this install takes no legacy model setting. */
  readonly installedScanner?: boolean;
  readonly now_ms: number;
}

export interface SettingLine {
  /** The place on the section page the line opens. */
  readonly at: string;
  readonly section: SectionId;
  readonly name: string;
  /** What people call it. */
  readonly words: readonly string[];
  /** The policy rows behind the line: what waits on one of them is said here, and the first one gives the value. */
  readonly keys: readonly string[];
  /** The signed changes that set it without a policy row: an open one is said on the line. */
  readonly kinds?: readonly AuthorityKind[];
  readonly value?: (i: LinesInput) => string;
  readonly waits?: (i: LinesInput) => string;
}

const count = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
const mode = (v: Json | undefined): unknown =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Readonly<Record<string, Json>>).mode : undefined;

function shown(i: LinesInput, key: string): string {
  const row = POLICY_KEY_TABLE[key];
  return row === undefined ? "" : settingScreenValueWords(row, i.policy[key] ?? null, i.policy);
}

/** "All 17 Regions" while the scope is everything, else what was signed. */
function scoped(key: string, one: string, many: string, seen: (b: DashboardInput) => number) {
  return (i: LinesInput): string => {
    const all = (mode(i.policy[key]) ?? "all") === "all";
    if (!all) return shown(i, key);
    const n = i.board === null ? 0 : seen(i.board);
    return n === 0 ? `All ${many}` : n === 1 ? `1 ${one}` : `All ${n} ${many}`;
  };
}

/** How many of a line's rows differ from what Warden ships with. */
const changed =
  (keys: readonly string[]) =>
  (i: LinesInput): string => {
    const n = keys.filter((k) => i.rows.get(k)?.provenance.kind === "signed").length;
    return n === 0 ? "Standard" : `${n} changed`;
  };

const entries =
  (keys: readonly string[], one: string, many = `${one}s`) =>
  (i: LinesInput): string => {
    const size = (v: Json | undefined): number =>
      Array.isArray(v) ? v.length : typeof v === "object" && v !== null ? Object.keys(v).length : 0;
    const n = keys.reduce((sum, k) => sum + size(i.policy[k]), 0);
    return n === 0 ? "None" : count(n, one, many);
  };

const keysOf = (...starts: readonly string[]): readonly string[] =>
  Object.keys(POLICY_KEY_TABLE).filter((k) => starts.some((s) => k === s || k.startsWith(`${s}.`)));

const channels = (i: LinesInput, chat: boolean): number =>
  (i.state.witness_records.channels ?? []).filter((c) => c.kind === "webhook" && (c.format === "chat") === chat).length;

/** The address of the alarms, and beside it an alarm for Warden's own silence that does not get to that address. */
function mail(i: LinesInput): string {
  const said = subscribers(i);
  return i.delivery?.kind === "cannot_page" ? `${said}. The silence alarm has no route` : said;
}

/** From the newest count of confirmed addresses, or else from what the last scan said of them. */
function subscribers(i: LinesInput): string {
  const topic = i.delivery?.topics?.pager;
  if (topic != null)
    return topic.confirmed === 0
      ? "No confirmed address"
      : `${count(topic.confirmed, "address", "addresses")}, confirmed`;
  const kind = i.delivery?.subscribed ?? "unread";
  if (kind === "unread") return "Not known";
  return mailWaits(i) || ["none", "no_email", "awaiting_defend"].includes(kind) ? "No confirmed address" : "Confirmed";
}

function mailWaits(i: LinesInput): boolean {
  const topic = i.delivery?.topics?.pager;
  return topic != null
    ? topic.pending > 0 || topic.confirmed === 0
    : i.delivery?.subscribed === "pending" || i.delivery?.subscribed === "unconfirmed";
}

function defend(i: LinesInput): string {
  const now = defendNow(i.state, i.now_ms);
  const paused = now.paused || (now.on && i.verifierPause === true);
  if (now.on && !paused) {
    // The signature alone does not make Defend act: its part in AWS has to be there too.
    if (i.deployment?.kind === "read_failed") return failureCopy`On, state in AWS not known`;
    if (deploymentNeedsAttention(i.deployment)) return "On, but not ready in AWS";
    if (i.pauseUnread === true) return failureCopy`On, pause not known`;
  }
  if (i.deployment?.kind === "active" || now.on) return paused ? "Paused" : "On";
  return i.licence !== null && !(i.licence.status.features ?? []).includes("defend")
    ? "Off, not in your license"
    : "Off";
}

function licence(i: LinesInput): string {
  const l = i.licence?.status.license;
  if (i.licence === null) return "";
  return l === undefined ? "None" : `${planName(l.plan)}, until ${dayInWords(Date.parse(l.expires_at))}`;
}

const DAY_LIMITS = keysOf("budget", "sensors.eks_audit_gb_per_run");
const CHECKS = keysOf("rules", "detectors", "vulns");
const DEPTH = keysOf("kubernetes", "guardduty", "revocations", "dns");
const WAITS = ["assurance.solo_locks", "assurance.unlocked_caps", "assurance.critical_hold"];
const KNOWN_GOOD = keysOf("allowlists", "assets.public_by_design", "network", "cognito");

export const SETTING_LINES: readonly SettingLine[] = Object.freeze([
  {
    at: "s-scope-accounts",
    section: "watching",
    name: "AWS accounts",
    words: ["account", "add account", "organization", "scope"],
    keys: ["scope.accounts"],
    value: scoped("scope.accounts", "account", "accounts", (b) => b.coverage.accounts[1]),
  },
  {
    at: "s-scope-regions",
    section: "watching",
    name: "Regions",
    words: ["region", "location", "scope"],
    keys: ["scope.regions"],
    value: scoped("scope.regions", "Region", "Regions", (b) => b.coverage.regions[1]),
  },
  {
    at: "s-scope-clusters",
    section: "watching",
    name: "Kubernetes clusters",
    words: ["cluster", "EKS", "k8s", "scope"],
    keys: ["scope.clusters"],
    value: scoped("scope.clusters", "cluster", "clusters", (b) => (b.coverage.cluster_rows ?? []).length),
  },
  {
    at: "w-schedule",
    section: "watching",
    name: "Full scan",
    words: ["pause", "turn off", "stop", "schedule", "how often", "scan time"],
    keys: keysOf("scan"),
    value: (i) => (pauseOf(i.state, i.now_ms) === null ? shown(i, "scan.interval_seconds") : "Paused"),
  },
  {
    at: "w-cloudtrail",
    section: "watching",
    name: "CloudTrail log",
    words: ["trail", "audit log", "live events"],
    keys: [],
    value: (i) => {
      const group = trailOf(i.state, null)?.shown ?? null;
      return group === NO_TRAIL_GROUP ? "No log group" : (group ?? "Not known");
    },
  },
  {
    at: "s-sensors-flowlogs",
    section: "watching",
    name: "Network flow logs",
    words: ["VPC", "traffic", "network"],
    keys: ["sensors.flowlogs"],
  },
  {
    at: "w-budgets",
    section: "watching",
    name: "Log reading limit",
    words: ["cost", "budget", "price", "spending", "API calls"],
    keys: DAY_LIMITS,
    value: (i) => shown(i, "budget.insights_gb_per_run"),
  },
  {
    at: "w-checks",
    section: "watching",
    name: "Checks",
    words: ["rule", "detection", "disable a rule", "custom rule", "turn off"],
    keys: CHECKS,
    value: changed(CHECKS),
  },
  {
    at: "w-knowledge",
    section: "watching",
    name: "List of known flaws",
    words: ["CVE", "vulnerability", "advisory", "software"],
    keys: ["intel.advisories.fetch"],
  },
  {
    at: "w-lists",
    section: "watching",
    name: "Software lists from Inspector",
    words: ["SBOM", "package", "container image", "Inspector"],
    keys: ["intel.advisories.sbom_export", "intel.advisories.sbom_admin_account"],
  },
  {
    at: "w-matters",
    section: "watching",
    name: "Sensitive buckets",
    words: ["important data", "S3", "customer data", "crown jewels"],
    keys: ["assets.sensitive_buckets", "assets.classes", "assets.signing_apis"],
    value: entries(["assets.sensitive_buckets"], "bucket"),
  },
  {
    at: "s-assets-embers",
    section: "watching",
    name: "Decoys",
    words: ["honeypot", "canary", "trap"],
    keys: ["assets.embers"],
    value: entries(["assets.embers"], "decoy"),
  },
  {
    at: "w-depth",
    section: "watching",
    name: "Reading depth",
    words: ["ConfigMap", "GuardDuty", "revoked key"],
    keys: DEPTH,
    value: changed(DEPTH),
  },
  {
    at: "s-llm-enabled",
    section: "agents",
    name: "AI agents",
    words: ["AI", "LLM", "turn off", "pause"],
    keys: ["llm.enabled"],
  },
  {
    at: "s-agents-models",
    section: "agents",
    name: "AI models",
    words: ["model", "Bedrock", "inference"],
    keys: ["agents.models", "agents.model_target", "agents.allow_global_profile"],
    value: changed(["agents.models", "agents.model_target"]),
  },
  {
    at: "s-agents-budget-day_usd",
    section: "agents",
    name: "AI spending limit",
    words: ["cost", "budget", "price", "money"],
    keys: keysOf("agents.budget", "agents.max_cases", "agents.max_gb_scanned_day"),
    value: (i) => shown(i, "agents.budget.day_usd"),
  },
  {
    at: "s-agent-standing_rules",
    section: "agents",
    name: "Instructions for the agents",
    words: ["prompt", "standing rules", "proposal"],
    keys: ["agent.standing_rules", "agents.proposals"],
    value: entries(["agent.standing_rules"], "instruction"),
  },
  {
    at: "defend",
    section: "defend",
    name: "Defend",
    words: ["block", "contain", "stop an attack", "pause", "turn off", "turn on"],
    keys: ["assurance.key_floor.defend", "assurance.key_floor.defend_critical"],
    value: defend,
    waits: (i) => {
      const now = defendNow(i.state, i.now_ms);
      return now.waiting || now.enable_at !== undefined ? "a change waits" : now.starting ? "waits for a command" : "";
    },
  },
  {
    at: "people",
    section: "people",
    name: "Approvers",
    words: ["invite", "add user", "colleague", "approver", "team", "admin", "remove user"],
    keys: [],
    kinds: ["keeper.invite", "keeper.confirm", "keeper.remove"],
    value: (i) => count(census(i.state), "approver"),
    waits: (i) => {
      const n = i.state.roster.keepers.filter((k) => k.state === "pending_confirm").length;
      return n === 0 ? "" : `${count(n, "invitation")} ${n === 1 ? "waits" : "wait"}`;
    },
  },
  {
    at: "people",
    section: "people",
    name: "Viewers",
    words: ["invite", "add user", "colleague", "read only", "auditor"],
    keys: [],
    kinds: ["people.set"],
    value: (i) => (i.state.people.length === 0 ? "None" : count(i.state.people.length, "viewer")),
  },
  {
    at: "your-passkeys",
    section: "people",
    name: "Passkeys",
    words: ["passkey", "security key", "YubiKey", "lost phone", "password", "sign in", "freeze"],
    kinds: ["credential.add", "credential.revoke"],
    keys: keysOf("assurance.key_floor.authority", "assurance.enrol_min"),
    value: (i) =>
      count(i.state.roster.keepers.flatMap((k) => k.credentials.filter((c) => c.state === "live")).length, "passkey"),
  },
  {
    at: "people",
    section: "people",
    name: "Approvals needed",
    words: ["quorum", "second approver", "two people", "four eyes"],
    kinds: ["quorum.set"],
    keys: keysOf("assurance.second_path", "assurance.second_path_classes"),
    value: (i) => {
      const need = CONFIGURED_CLASSES.map((c) => ({ ...DEFAULT_QUORUMS, ...i.state.quorums })[c]);
      const [low, high] = [Math.min(...need), Math.max(...need)];
      return low === high ? `${low} for each change` : `${low} to ${high}`;
    },
  },
  {
    at: "s-assurance-solo_locks",
    section: "people",
    name: "Waiting times",
    words: ["wait", "delay", "hold"],
    keys: WAITS,
    value: changed(WAITS),
  },
  {
    at: "s-assurance-away_until",
    section: "people",
    name: "Away",
    words: ["vacation", "holiday", "absence"],
    keys: ["assurance.away_until"],
  },
  {
    at: "s-alert-email",
    section: "alerts",
    name: "E-mail",
    words: ["e-mail", "email", "mail", "alert", "notification", "address", "test alert"],
    kinds: ["witness.channels"],
    keys: [],
    value: mail,
    waits: (i) => (mailWaits(i) ? "waits for the confirm link" : ""),
  },
  {
    at: "s-alert-slack",
    section: "alerts",
    name: "Slack",
    words: ["Slack", "chat", "channel", "alert"],
    keys: [],
    value: (i) => (channels(i, true) === 0 ? "Off" : count(channels(i, true), "channel")),
  },
  {
    at: "s-alert-webhooks",
    section: "alerts",
    name: "Webhooks",
    words: ["webhook", "PagerDuty", "HTTP", "alert"],
    keys: [],
    value: (i) => (channels(i, false) === 0 ? "Off" : count(channels(i, false), "webhook")),
  },
  {
    at: "alerts",
    section: "alerts",
    name: "Daily summary",
    words: ["digest", "report", "reminder", "weekly"],
    keys: keysOf("digest", "notify"),
    value: changed(keysOf("digest", "notify")),
  },
  {
    at: "alerts",
    section: "alerts",
    name: "Exports and metrics",
    words: ["SIEM", "Prometheus", "export", "logs"],
    keys: keysOf("export", "observe"),
    value: entries(["export.targets"], "export"),
  },
  {
    at: "exceptions",
    section: "exceptions",
    name: "Exceptions",
    words: ["exception", "accept", "suppress", "ignore", "silence", "false positive"],
    kinds: ["suppress", "accept_class", "pass.extend"],
    keys: [],
    value: (i) => {
      const n = i.state.exceptions.filter((x) => x.expires_ms > i.now_ms).length;
      return n === 0 ? "None" : `${n} in force`;
    },
  },
  {
    at: "secret-sync",
    section: "exceptions",
    name: "Expected and trusted",
    words: ["allowlist", "trust", "public on purpose", "known good", "accept"],
    keys: KNOWN_GOOD,
    value: entries(KNOWN_GOOD, "entry", "entries"),
  },
  {
    at: "s-licence",
    section: "licence",
    name: "License",
    words: ["license", "licence", "plan", "renew", "billing"],
    kinds: ["license.install"],
    keys: [],
    value: licence,
  },
] satisfies SettingLine[]);

/** The lanes with a signed model. A pause of model access keeps them. */
const lanesChosen = (map: Json | undefined): number =>
  LANES.filter((lane) => (laneChoice(map, lane)?.target.kind ?? "off") !== "off").length;

/** Whether a signed model may run: an installed scanner runs none until an approver chose one for a lane. */
function modelAccess({ state }: LinesInput): string {
  if (state.status !== "folded" || state.degraded !== null || !state.trust.current) return "Not known";
  if (state.policy["llm.enabled"] === false) return "Paused";
  return enabledModelChoices(state).length === 0 ? "Off" : "On";
}

/**
 * The lines of this install. An installed scanner takes only the model choices that an approver signs for each lane, so
 * there a line for a setting that has no effect is left out, and "AI agents" says what does run.
 */
export function settingLines(installed: boolean, state: FoldState | null): readonly SettingLine[] {
  if (!installed) return SETTING_LINES;
  return SETTING_LINES.flatMap((line): SettingLine[] => {
    if (line.at === "s-llm-enabled")
      return inertAiSetting(state, "llm.enabled")
        ? [
            {
              ...line,
              at: "agents",
              words: [...line.words, "model", "Bedrock"],
              keys: [],
              value: () => "Off, fixed rules only",
            },
          ]
        : [{ ...line, value: modelAccess }];
    if (line.at === "s-agents-models") {
      const key = "agents.model_target";
      const chosen = (i: LinesInput) => `${lanesChosen(i.policy[key]) || "None"} chosen`;
      return inertAiSetting(state, key) ? [] : [{ ...line, at: rowId(key), keys: [key], value: chosen }];
    }
    const keys = line.keys.filter((key) => !inertAiSetting(state, key));
    return keys.length === 0 && line.keys.length > 0 ? [] : [{ ...line, keys }];
  });
}

/** Jobs people look for in Settings that have their page elsewhere. */
export const JOBS_ELSEWHERE = Object.freeze([
  {
    name: "Upgrade Warden",
    href: "/install/reference/version",
    words: ["upgrade", "update", "version", "release"],
  },
  {
    name: "Remove Warden",
    href: "/install/reference/uninstall",
    words: ["uninstall", "remove", "delete", "turn off"],
  },
  {
    name: "What Warden runs and costs",
    href: "/install/reference/footprint",
    words: ["cost", "price", "bill", "footprint", "resources"],
  },
]);

/** The page of a section, at one place on it. */
export function sectionHref(section: SectionId, at = ""): string {
  const tab = section === "exceptions" ? "waits" : section;
  return `/settings?tab=${tab}${at === "" || at === section ? "" : `#${at}`}`;
}

export const sectionTitle = (s: SectionId): string =>
  s === "exceptions" ? SETTINGS_TABS_WORDS.waits : SECTION_WORDS[s].title;

const squash = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]+/g, "");

/** Whether a typed word is the name of this line, or one of the words people use for it. */
export function calledSo(line: { readonly name: string; readonly words: readonly string[] }, q: string): boolean {
  const want = squash(q);
  // From the start of a word, so that "AI" does not find "e-mail" or "daily".
  const starts = (w: string): boolean => {
    const parts = w.split(/\s+/);
    return parts.some((_, at) => squash(parts.slice(at).join("")).startsWith(want));
  };
  return want !== "" && [line.name, ...line.words].some((w) => starts(w) || want === `${squash(w)}s`);
}

/** What a line waits for, in a few words; empty when nothing is open. */
export function waitsFor(line: SettingLine, i: LinesInput): string {
  const own = line.waits?.(i) ?? "";
  if (own !== "") return own;
  const open = i.state.decisions.find(
    (d) => (d.status === "pending" || d.status === "locked") && line.kinds?.includes(d.kind) === true,
  );
  if (open !== undefined)
    return open.need > open.counted.length
      ? `waits for ${count(open.need - open.counted.length, "signature")}`
      : `changes ${dateTimeWords(open.effective_at ?? open.apply_at ?? open.lm)}`;
  for (const key of line.keys) {
    const s = i.rows.get(key);
    const next = s?.pending[0];
    if (next?.kind === "approvals") return `waits for ${count(next.more, "signature")}`;
    if (next?.kind === "waiting") return `changes ${dateTimeWords(next.until_ms)}`;
    if (s?.status.kind === "could_not_apply") return "not applied";
    if (s !== undefined && ["waits_gate", "applying", "attempt_unknown"].includes(s.status.kind))
      return "signed, not applied yet";
  }
  return "";
}

/** The value a line shows now, in a few words. */
export function lineValue(line: SettingLine, i: LinesInput): string {
  const [first] = line.keys;
  return line.value !== undefined ? line.value(i) : first === undefined ? "" : shown(i, first);
}

/** The index: the tabs as groups, one line for each setting, what waits first. With no ledger it shows no value. */
export function indexHtml(
  i: LinesInput | null,
  sections: readonly SectionId[] = SECTIONS,
  installed = i?.installedScanner === true,
): string {
  const shownLines = settingLines(installed, i?.state ?? null);
  const groups = sections.map((s) => {
    const lines = shownLines
      .filter((l) => l.section === s)
      .map((line) => ({
        line,
        value: i === null ? "" : lineValue(line, i),
        waits: i === null ? "" : waitsFor(line, i),
      }));
    const items = [...lines.filter((l) => l.waits !== ""), ...lines.filter((l) => l.waits === "")].map(
      ({ line, value, waits }) =>
        `<li${line.at === s ? "" : ` id="${escHtml(line.at)}"`}${waits === "" ? "" : " data-waits"}><a href="${escHtml(sectionHref(s, line.at))}">${escHtml(line.name)}</a> <span>${escHtml(value)}${waits === "" ? "" : `${value === "" ? "" : ", "}<b>${escHtml(waits)}</b>`}</span></li>`,
    );
    return `<section id="${s}"><h2>${escHtml(sectionTitle(s))}</h2><ul>${items.join("")}</ul></section>`;
  });
  return `<div class="settings-index" data-settings-index>${groups.join("")}</div>`;
}

// A link of an older mail, runbook or bookmark names a place on the one long page Settings was. The part after the "#"
// never reaches the server, so the index itself goes on to the section page that holds the place now.
const PLACES: readonly (readonly [start: string, section: SectionId])[] = Object.freeze([
  ["license", "licence"],
  ["s-licence", "licence"],
  ["clusters", "watching"],
  ["w-", "watching"],
  ["decoys", "watching"],
  ["s-defend", "defend"],
  ["defend-", "defend"],
  ["your-passkeys", "people"],
  ["s-agents", "agents"],
  ["s-alert-", "alerts"],
  ["alert-", "alerts"],
  ["s-email-", "alerts"],
  ["s-manage-", "alerts"],
  ["s-stage-", "alerts"],
  ["s-add-", "alerts"],
  ["s-ch-", "alerts"],
  ["secret-sync", "exceptions"],
  ["x-", "exceptions"],
] as const);

const ROW_PLACES: Readonly<Record<string, SectionId>> = Object.freeze(
  Object.fromEntries(
    Object.values(POLICY_KEY_TABLE).map((row) => [`s-${row.key.replaceAll(".", "-")}`, sectionOf(row)] as const),
  ),
);

/** The section page that holds a place, such as "s-scope-accounts" or "your-passkeys"; null for one nothing holds. */
export function sectionOfPlace(id: string): SectionId | null {
  if ((SECTIONS as readonly string[]).includes(id)) return id as SectionId;
  const row = Object.keys(ROW_PLACES)
    .filter((place) => id === place || id === `${place}-change`)
    .map((place) => ROW_PLACES[place])[0];
  return row ?? PLACES.find(([start]) => id.startsWith(start))?.[1] ?? null;
}

/** Sends an old link to a place on the long page on to its section page. */
export function placeScript(nonce: string): string {
  const pages = Object.fromEntries(SECTIONS.map((s) => [s, sectionHref(s)]));
  const data = JSON.stringify({ pages, rows: ROW_PLACES, starts: PLACES }).replaceAll("<", "\\u003c");
  return `<script nonce="${escHtml(nonce)}">${sendToSection(data)}</script>`;
}
