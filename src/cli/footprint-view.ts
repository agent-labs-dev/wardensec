import { searchScopeLines } from "../footprint/after-uninstall-scope.js";
import {
  inventoryPriceBasis,
  inventorySubtotalIncomplete,
  MANAGEMENT_BILL_NOTE,
  RETAINED_STORAGE_BASIS,
  retainedStorageReference,
} from "../footprint/list-prices.js";
import { arnResourceIs, parseArn, podIdentityAddonCluster } from "../footprint/live.js";
import { withheldIdWords } from "../footprint/physical-id-words.js";
import { FootprintReadError, footprintReadReason, NO_SCAN_INVENTORY } from "../footprint/read.js";
import {
  CENSUS_DEADLINE,
  type FootprintRow,
  type InstallInventory,
  isAwsPlace,
  type Place,
  parseInventory,
} from "../footprint/record.js";
import { strandedCertificateLines } from "../footprint/stranded-certificate.js";
import {
  APPLIER_SURVIVORS,
  AWS_KEEPS,
  edgeLogsOfHub,
  type Survivor,
  survivorsOf,
  TRAIL_NAME,
  taskRevisionLines,
} from "../footprint/survivors.js";
import { type UninstallPlan, uninstallPlanLines } from "../footprint/uninstall-plan.js";
import {
  ADMINISTRATOR_GROUPS,
  AWS_RECORDS,
  afterUninstallCount,
  custodyWords,
  DECOYS_MAY_STAY,
  defendLeftovers,
  recordWords,
  uncheckedWords,
} from "../footprint/uninstall-words.js";
import { inventoryHosting, whereItLives, whereItLivesLines } from "../footprint/where.js";
import {
  parseWhoCanChange,
  STACK_EXECUTION,
  WHO_CAN_CHANGE_WORDS,
  whoCanChangeLines,
} from "../footprint/who-can-change.js";
import { whySentence } from "../footprint/why.js";
import { displayNameOf } from "../normalise/handles.js";
import { ownStderr, ownStdout } from "../obs/stdio-guard.js";
import { displayName } from "../render/escape.js";
import { detailWords } from "../state/optional-details.js";
import type { FootprintView } from "./args.js";
import { commandLines, terminalWidth, wrapLines } from "./terminal.js";
import type { CommandHandler } from "./types.js";
import { FOOTPRINT_WORDS } from "./words.js";

export const AFTER_NOT_READ_LINE = FOOTPRINT_WORDS.afterUnread;

export interface FootprintCliDeps {
  /** The newest inventory in the state bucket; parsed by parseInventory. Absent: the inventory is not read. */
  read?: () => Promise<unknown>;
  caller?: string;
  hubId?: string;
  removalPlan?: UninstallPlan;
  /** The tag search after an uninstall: `{ account, region, arn }` per resource still carrying the install tag. */
  tagSearch?: () => Promise<unknown>;
  /** The administrator's own network groups, proven now. Absent or null: none is proven, so each one left is a stray. */
  administratorGroups?: AdministratorGroupsRead;
  /** who else can change Warden, as the newest sweep stored it. Absent: it is not read. */
  whoCanChange?: () => Promise<unknown>;
  /** The ordered removal, as lines. */
  uninstallPlan: (inv: InstallInventory) => readonly string[] | Promise<readonly string[]>;
  /** The available width for the inventory and its totals. */
  columns?: number;
}

const OWN_NAME = /^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,252}$/;

function placeText(p: Place): string {
  if (isAwsPlace(p)) return p.region === "" ? p.account : `${p.account}/${p.region}`;
  const ns = p.namespace === null ? "" : OWN_NAME.test(p.namespace) ? `/${p.namespace}` : `/${shown(p.namespace)}`;
  return `${p.cluster}${ns}`;
}

const shown = (s: string): string => displayName(displayNameOf(s));
const nameText = (r: { name: string; quarantined?: boolean }): string =>
  r.quarantined === true || !OWN_NAME.test(r.name) ? shown(r.name) : r.name;
const money = (n: number | null): string => (n === null ? "-" : n.toFixed(2));
const FATE: Readonly<Record<FootprintRow["uninstall"], string>> = {
  removed: "removed",
  retained_ledger: "kept",
  removed_when_acts_end: "when-acts-end",
  removed_when_unused: "when-unused",
  keeper_task: "approver task",
};

/** Price observed stack resources from the same rows as the console. */
function stackCosts(inv: InstallInventory): string[] {
  const stacks = new Map<string, { cents: number; unpriced: number }>();
  for (const row of inv.rows) {
    if (row.state !== "present" || !row.origin.startsWith("stack:")) continue;
    const key = `${placeText(row.place)} ${shown(row.origin.slice("stack:".length))}`;
    const cost = stacks.get(key) ?? { cents: 0, unpriced: 0 };
    // In whole cents, as the inventory's own total is summed.
    if (row.usd_month === null) cost.unpriced++;
    else cost.cents += Math.round(row.usd_month * 100);
    stacks.set(key, cost);
  }
  return [...stacks].map(([stack, cost]) => FOOTPRINT_WORDS.stackCost(stack, cost.cents, cost.unpriced));
}

function withheldSuffix(row: FootprintRow): string {
  const words = withheldIdWords(row.id);
  return words === null ? "" : ` — ${words}`;
}

function resourceLines(head: readonly string[], rows: readonly string[][], columns?: number): string[] {
  const widths = head.map((label, i) => rows.reduce((max, row) => Math.max(max, row[i]?.length ?? 0), label.length));
  const gridWidth = widths.reduce((total, width) => total + width, 2 * (widths.length - 1));
  if (columns === undefined || gridWidth <= columns) {
    return [head, ...rows].map((row) =>
      row
        .map((value, i) => value.padEnd(widths[i] ?? 0))
        .join("  ")
        .trimEnd(),
    );
  }
  const labelWidth = Math.max(...head.map((label) => label.length)) + 3;
  const labels = head.map((label) => `${label}:`.padEnd(labelWidth));
  return rows.flatMap((row, index) => [
    ...(index === 0 ? [] : [""]),
    ...wrapLines(
      row.map((value, i) => `${labels[i]}${value}`),
      columns,
    ),
  ]);
}

function count(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}

/** The resources, totals and drift printed by `warden footprint`. */
export function footprintText(inv: InstallInventory, columns?: number): string[] {
  const hosting = inventoryHosting(inv);
  const head = ["PLACE", "KIND", "NAME", "WHY", "$/MONTH", "UNINSTALL"];
  const rows = inv.rows.map((r) => [
    placeText(r.place),
    r.kind,
    `${nameText(r)}${withheldSuffix(r)}${r.state === "present" ? "" : ` (${r.state.replace("_", " ")})`}`,
    r.why === null ? "-" : whySentence(r.why, hosting),
    r.usd_basis.startsWith("no list price available in ") ? "Unavailable" : money(r.usd_month),
    FATE[r.uninstall],
  ]);
  const t = inv.totals;
  const pods =
    hosting === "ecs"
      ? ""
      : inv.rows.some((r) => !isAwsPlace(r.place) && r.state === "present")
        ? `, ${count(t.pods, "pod")}`
        : FOOTPRINT_WORDS.podsUnread;
  const out = [
    ...taskRevisionLines(inv),
    "",
    `${inventorySubtotalIncomplete(t.usd_month_usage_note) ? "Incomplete subtotal" : "Total"}: $${t.usd_month_fixed.toFixed(2)} a month at list price; ${count(inv.rows.length, "resource")}, ${count(t.stacks, "stack")}, ${count(t.accounts, "account")}, ${count(t.regions, "Region")}${pods}.`,
    ...stackCosts(inv),
    inventoryPriceBasis(t.usd_month_usage_note),
    FOOTPRINT_WORDS.scanSource(inv.at),
    ...(inv.rows.some(({ kind, name }) => kind === "AWS::S3::Bucket" && name === "AuthorityBucket")
      ? [retainedStorageReference("authority"), RETAINED_STORAGE_BASIS]
      : []),
    ...(inv.rows.some(({ kind, name }) => kind === "AWS::S3::Bucket" && name === "StateBucket")
      ? [retainedStorageReference("findings")]
      : []),
  ];
  if (inv.ecs_egress_cidr !== undefined) out.push(`Warden egress address: ${inv.ecs_egress_cidr}`);
  for (const g of inv.unread)
    out.push(
      `Not read this scheduled check: ${placeText(g.place)} (${g.source}${g.stack === undefined ? "" : `: ${g.stack === CENSUS_DEADLINE ? "stack census reached the stage deadline" : g.stack}`}). Drift is unknown there.`,
    );
  const billed = t.usd_billed_last_30d;
  if (!t.usd_month_usage_note.includes(MANAGEMENT_BILL_NOTE))
    out.push(
      billed === null
        ? "Billed over the last 30 days: the bill could not be read in full."
        : `Billed over the last 30 days: ${billed < 0 ? "-" : ""}$${Math.abs(billed).toFixed(2)}.`,
    );
  const { unexpected, missing } = inv.drift;
  if (unexpected.length === 0 && missing.length === 0 && inv.unread.length === 0) out.push("Drift: none.");
  for (const r of unexpected)
    out.push(`Drift: not declared: ${placeText(r.place)} ${r.kind} ${shown(r.name)}${withheldSuffix(r)}`);
  for (const r of missing) out.push(`Drift: missing: ${placeText(r.place)} ${r.kind} ${nameText(r)}`);
  if (inv.inventory_listing_gap) out.push(inv.inventory_listing_gap);
  if (inv.certificate_details_unread) out.push(`Certificate details ${detailWords(inv.certificate_details_unread)}`);
  out.push(...strandedCertificateLines(inv.stranded_certificates ?? []));
  return [...resourceLines(head, rows, columns), ...(columns === undefined ? out : wrapLines(out, columns))];
}

// ---- after uninstall ----

/** One resource the after-uninstall search found, with what its own service said of it (src/install/tag-states.ts). */
export interface Left {
  readonly account: string;
  readonly region: string;
  readonly arn: string;
  /** The resource service definitively reported the tagged identity absent. */
  readonly stale?: true;
  /** AWS's record of a deleted resource: the state read, and the deletion date AWS gave, if any. */
  readonly record?: { readonly state: string; readonly until?: number };
  /** Its state could not be read: the command that reads it. */
  readonly unread?: string;
  /** That read was refused for want of permission. Any other failure says nothing of who may read it. */
  readonly denied?: true;
}

const RECORD_STATE = /^[A-Za-z][A-Za-z_-]{0,31}$/;
const READ_COMMAND = /^aws [a-z0-9-]+ [a-z0-9-]+ --region [a-z0-9-]+ [A-Za-z0-9 ./:_+=@#*-]{1,1500}$/;

function parseRecord(v: unknown): Left["record"] | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const { state, until, ...rest } = v as Record<string, unknown>;
  if (Object.keys(rest).length > 0 || typeof state !== "string" || !RECORD_STATE.test(state)) return null;
  if (until === undefined) return { state };
  return typeof until === "number" && Number.isFinite(until) ? { state, until } : null;
}

/** The search's answer, exactly its shape, or null: an answer of any other shape is not read. */
export function parseLeft(v: unknown): Left[] | null {
  if (!Array.isArray(v) || v.length > 10_000) return null;
  const out: Left[] = [];
  for (const x of v) {
    if (typeof x !== "object" || x === null || Array.isArray(x)) return null;
    const { account, region, arn, record, unread, denied, stale, ...rest } = x as Record<string, unknown>;
    if (Object.keys(rest).length > 0 || typeof arn !== "string" || typeof account !== "string") return null;
    if (typeof region !== "string" || !/^[0-9]{12}$/.test(account)) return null;
    if (denied !== undefined && (denied !== true || unread === undefined)) return null;
    if (stale !== undefined) {
      if (stale !== true || record !== undefined || unread !== undefined) return null;
      out.push({ account, region, arn, stale });
    } else if (record !== undefined && unread !== undefined) return null;
    else if (record !== undefined) {
      const r = parseRecord(record);
      if (r === null) return null;
      out.push({ account, region, arn, record: r });
    } else if (unread !== undefined) {
      if (typeof unread !== "string" || !READ_COMMAND.test(unread)) return null;
      out.push({ account, region, arn, unread, ...(denied === true ? { denied } : {}) });
    } else out.push({ account, region, arn });
  }
  return out;
}

/**
 * The security groups of the network stack the administrator approved for this install and removes after it. The reader
 * proves the stack's recorded id, its exact template and each group's tags against AWS before it names one.
 */
export interface AdministratorGroups {
  readonly install: string;
  readonly arns: readonly string[];
  /** The administrator's command that removes the stack and its groups. */
  readonly command: string;
}
export type AdministratorGroupsRead = () => Promise<AdministratorGroups | null>;

/** Asked only when the search left a security group; a read that fails proves nothing. */
export async function administratorGroupsFor(
  left: readonly Left[],
  read: AdministratorGroupsRead | undefined,
): Promise<AdministratorGroups | null> {
  const asks = left.some((l) => {
    const a = parseArn(l.arn);
    return a?.service === "ec2" && a.resource.startsWith("security-group/");
  });
  return asks && read ? await read().catch(() => null) : null;
}

/**
 * What the search found, by class: AWS's records of deleted resources, the survivors uninstall keeps, the
 * administrator's network groups, what could not be checked, and what should not be there. Only the last two keep the
 * search from passing. The custodian's buckets are said as not verified, for the custodian to check.
 */
export interface AfterUninstall {
  readonly left: readonly Left[];
  readonly records: readonly Left[];
  readonly stale: readonly Left[];
  readonly kept: readonly Left[];
  /** Live, and removed by the administrator's own command after the uninstall. */
  readonly administrator: readonly Left[];
  readonly unread: readonly Left[];
  /** Unread because the deployment custodian's own bucket policy, which stays by design, refuses every other session. */
  readonly custody: readonly Left[];
  readonly stray: readonly Left[];
}

export function afterUninstallOf(
  left: readonly Left[],
  inv: InstallInventory | null,
  hubId?: string | null,
  plan?: UninstallPlan,
  groups?: AdministratorGroups | null,
): AfterUninstall {
  const stale = left.filter((l) => l.stale === true);
  const found = left.filter((l) => l.stale !== true);
  const records = found.filter((l) => l.record !== undefined);
  const named = plan?.survivors ?? (inv ? survivorsOf(inv).survivors : []);
  const kept = found.filter((l) => {
    // Meant to stay is not read as standing: one whose own read was refused is counted with what was not checked.
    if (l.record !== undefined || l.unread !== undefined) return false;
    if (plan?.trail.state === "removed" && plan.trail.arn === l.arn) return false;
    return isSurvivor(l.arn, inv, hubId, named, l.account);
  });
  const unread = found.filter((l) => l.unread !== undefined);
  const custodian = named.filter((s) => (APPLIER_SURVIVORS as readonly string[]).includes(s.name));
  const custody = unread.filter(
    (l) =>
      l.denied === true &&
      custodian.some((s) => l.arn.endsWith(`:::${s.id}`) && isSurvivor(l.arn, inv, hubId, [s], l.account)),
  );
  const live = found.filter((l) => l.record === undefined && l.unread === undefined && !kept.includes(l));
  const proven = new Set(inv !== null && groups?.install === inv.install_id ? groups.arns : []);
  const administrator = live.filter((l) => {
    const a = parseArn(l.arn);
    return proven.has(l.arn) && a?.account === l.account && a.region === l.region;
  });
  return {
    left: found,
    records,
    stale,
    kept,
    administrator,
    unread: unread.filter((l) => !custody.includes(l)),
    custody,
    stray: live.filter((l) => !administrator.includes(l)),
  };
}

/** The count sentence of a search. */
export const afterUninstallLine = (a: AfterUninstall, label?: string): string =>
  afterUninstallCount(
    {
      left: a.left.length,
      stray: a.stray.length,
      unread: a.unread.length,
      custody: a.custody.length,
      records: a.records.length,
      administrator: a.administrator.length,
    },
    label,
  );

/** Match declared physical identities only. Tagged drift and service records never excuse a live leftover. */
export function isSurvivor(
  arn: string,
  inv: InstallInventory | null,
  hubId?: string | null,
  named: readonly Survivor[] = inv ? survivorsOf(inv).survivors : [],
  account?: string,
): boolean {
  const a = parseArn(arn);
  if (a === null || (account && a.account && a.account !== account)) return false;
  if (a.service === "cloudtrail" && a.resource === `trail/${TRAIL_NAME}`) return true;
  if (inv === null) return false;
  const logs = edgeLogsOfHub(hubId, inv.install_id);
  if (arn === logs?.arn && (!account || account === logs.place.account)) return true;
  return named.some((r) => {
    if (r.quarantined || AWS_KEEPS.has(r.reason) || r.reason === "undeclared" || !isAwsPlace(r.place)) return false;
    if ((account && account !== r.place.account) || (a.account && a.account !== r.place.account)) return false;
    if (a.service === "s3" && (r.kind !== "AWS::S3::Bucket" || a.region || a.account)) return false;
    if (r.kind.split("::")[1]?.toLowerCase() !== a.service) return false;
    return arnResourceIs(a, r.id, r.place.region);
  });
}

// ---- the command ----

async function readInventory(deps: FootprintCliDeps): Promise<InstallInventory> {
  if (deps.read === undefined) throw new FootprintReadError(FOOTPRINT_WORDS.noReader);
  const raw = await deps.read();
  if (raw === null) throw new FootprintReadError(NO_SCAN_INVENTORY, { code: "FOOTPRINT_NOT_YET" });
  const inventory = parseInventory(raw);
  if (inventory === null) throw new FootprintReadError(FOOTPRINT_WORDS.invalid);
  return inventory;
}

const CALLER_ARN = /^arn:aws(?:-[a-z]+)*:(?:sts|iam)::[0-9]{12}:[A-Za-z0-9+=,.@_/-]{1,512}$/;
export const PLAIN_ARN =
  /^arn:aws(?:-[a-z]+)*:[a-z0-9-]{1,64}:[a-z0-9-]{0,32}:(?:[0-9]{12})?:[A-Za-z0-9+=,.@_/:-]{1,1024}$/;

/** The session's own ARN in full, since a person needs it to fix access; anything else is fenced like estate text. */
export function callerWords(arn: string | undefined): string {
  if (arn === undefined) return "";
  return FOOTPRINT_WORDS.caller(CALLER_ARN.test(arn) ? arn : shown(arn));
}

/** A refusal's one line: its code, the cause, then the next step the code calls for. */
export function footprintStopLine(e: unknown, caller: string, after = false): string {
  const code = e instanceof FootprintReadError ? e.code : after ? "AFTER_UNINSTALL_UNREAD" : "FOOTPRINT_UNREAD";
  const cause =
    e instanceof FootprintReadError
      ? e.message
      : after
        ? FOOTPRINT_WORDS.tagFailed(footprintReadReason(e))
        : FOOTPRINT_WORDS.readFailed(footprintReadReason(e));
  const next =
    code === "FOOTPRINT_NOT_YET"
      ? ` ${FOOTPRINT_WORDS.notYetNext}`
      : code === "FOOTPRINT_NO_HUB"
        ? ` ${e instanceof FootprintReadError && e.basePresent ? FOOTPRINT_WORDS.noHubWithBaseNext : FOOTPRINT_WORDS.noHubNext}`
        : "";
  return `${FOOTPRINT_WORDS.stopped(code, `${cause}${next}`)}${caller}\n`;
}

/** One printed row per resource the tag search left; `kept` says which the removal meant to keep. */
export function leftLines(
  left: readonly Left[],
  kept: (l: Left) => boolean,
  other: string,
  administrator: (l: Left) => boolean = () => false,
  custody: (l: Left) => boolean = () => false,
): string[] {
  // A plain ASCII ARN is printed whole, so a person can find what is left; anything else is fenced estate text.
  const arn = (a: string) => (PLAIN_ARN.test(a) ? `‹${a}›` : shown(a));
  const at = (l: Left) => `${l.account}/${l.region} ${arn(l.arn)}`;
  const lines = left.map((l) =>
    l.stale === true
      ? `STALE       ${at(l)}`
      : l.record !== undefined
        ? `AWS-RECORD  ${at(l)}: ${recordWords(l.record.state, l.record.until)}`
        : kept(l)
          ? `KEPT        ${at(l)}`
          : l.unread !== undefined
            ? `UNCHECKED   ${at(l)}: ${custody(l) ? custodyWords(l.unread) : uncheckedWords(l.unread)}`
            : `${(administrator(l) ? "ADMIN-STEP" : other).padEnd(11)} ${at(l)}`,
  );
  for (const l of left) {
    if (l.stale || l.record || l.unread || !kept(l)) continue;
    const parsed = parseArn(l.arn);
    const cluster = parsed && podIdentityAddonCluster(parsed);
    if (cluster && parsed.account === l.account)
      lines.push(
        "Optional, only if other workloads no longer need Pod Identity:",
        `aws eks delete-addon --cluster-name ${cluster} --addon-name eks-pod-identity-agent --region ${parsed.region}`,
      );
  }
  return lines;
}

export function footprintCommandWith(deps: FootprintCliDeps): CommandHandler {
  return async (ctx) => {
    const write = ctx.stdout ?? ownStdout;
    const fail = ctx.stderr ?? ownStderr;
    const view: FootprintView = ctx.command.name === "footprint" ? ctx.command.view : "table";
    const wrap = (lines: readonly string[]) => (deps.columns === undefined ? lines : wrapLines(lines, deps.columns));
    const caller = callerWords(deps.caller);
    let inv: InstallInventory;
    try {
      inv = await readInventory(deps);
    } catch (e) {
      fail(footprintStopLine(e, caller));
      return { kind: "exit", code: 1 };
    }
    if (view === "plain") {
      let who = null;
      if (deps.whoCanChange !== undefined) {
        try {
          who = parseWhoCanChange(await deps.whoCanChange());
        } catch {
          who = null;
        }
      }
      const none = deps.whoCanChange === undefined ? WHO_CAN_CHANGE_WORDS.not_made : WHO_CAN_CHANGE_WORDS.not_read;
      const deploy = inv.rows.filter(
        (r) =>
          r.state === "present" &&
          !r.quarantined &&
          r.origin === "stack:wardensec-base" &&
          r.kind === "AWS::IAM::Role" &&
          r.name === "DeployRole",
      );
      const role = deploy.length === 1 ? deploy[0] : undefined;
      const scope =
        role &&
        isAwsPlace(role.place) &&
        (role.id === STACK_EXECUTION.deployRole || role.id === STACK_EXECUTION.freshDeployRole)
          ? {
              partition: ctx.config?.config.partition ?? "aws",
              account: role.place.account,
              ...(role.id === STACK_EXECUTION.freshDeployRole ? { deployRoleSuffix: "V2" as const } : {}),
            }
          : undefined;
      const live = who === null ? [none] : whoCanChangeLines(who, scope).map(fenceArns);
      const reference = whereItLives(undefined, ctx.config?.hosting ?? inventoryHosting(inv));
      const stacks = new Set(inv.rows.filter((r) => r.state === "present").map((r) => r.origin));
      // The identities by name only, under the heading the reference ends with: what each may do is the console's.
      const lines = whereItLivesLines({
        ...reference,
        stacks: reference.stacks.filter((r) => stacks.has(`stack:${r.stack}`)),
        identities: [],
      });
      lines.push(
        ...reference.identities.map((r) => `  ${r.names.join(", ")}`),
        "",
        ...wrapLines([FOOTPRINT_WORDS.identitiesDetail], 100),
      );
      // A permissions inventory that cannot be read is said first; what was read is still the report.
      const failed = who === null && deps.whoCanChange !== undefined;
      if (failed) fail(footprintStopLine(new FootprintReadError(FOOTPRINT_WORDS.permissionsUnread), caller));
      write(
        `${wrap([FOOTPRINT_WORDS.plainSource(inv.at), ...lines, "", "WHO CAN CHANGE WARDEN", ...live]).join("\n")}\n`,
      );
      return { kind: "exit", code: failed ? 1 : 0 };
    }
    if (view === "after_uninstall") {
      let left: Left[] | null = null;
      if (deps.tagSearch !== undefined) {
        try {
          left = parseLeft(await deps.tagSearch());
        } catch (e) {
          fail(footprintStopLine(e, caller, true));
          return { kind: "exit", code: 1 };
        }
      }
      if (left === null) {
        fail(
          footprintStopLine(new FootprintReadError(AFTER_NOT_READ_LINE, { code: "AFTER_UNINSTALL_UNREAD" }), caller),
        );
        return { kind: "exit", code: 1 };
      }
      const groups = await administratorGroupsFor(left, deps.administratorGroups);
      const a = afterUninstallOf(left, inv, deps.hubId, deps.removalPlan, groups);
      const lines = leftLines(
        left,
        (l) => a.kept.includes(l),
        "SHOULD-NOT",
        (l) => a.administrator.includes(l),
        (l) => a.custody.includes(l),
      );
      if (a.stale.length > 0) lines.push(`${a.stale.length} stale tag entries confirmed absent by direct reads.`);
      lines.push(afterUninstallLine(a), ...(a.records.length === 0 ? [] : [`AWS-RECORD: ${AWS_RECORDS}`]));
      // The command is printed whole, never wrapped, so it can be copied.
      const cleanup =
        a.administrator.length > 0 && groups ? [...wrap([`ADMIN-STEP: ${ADMINISTRATOR_GROUPS}`]), groups.command] : [];
      // Nor are the searches this count does not stand for.
      const beyond = [...searchScopeLines(inv), ...defendLeftovers(), ...DECOYS_MAY_STAY].flatMap((line) => {
        const at = line.indexOf(": aws ");
        return at === -1 || deps.columns === undefined
          ? wrap([line])
          : [...wrap([line.slice(0, at + 1)]), ...commandLines(line.slice(at + 2), deps.columns)];
      });
      write(`${[...wrap(lines), ...beyond, ...cleanup].join("\n")}\n`);
      return { kind: "exit", code: a.stray.length + a.unread.length === 0 ? 0 : 1 };
    }
    if (view === "json") {
      write(`${JSON.stringify(inv, null, 2)}\n`);
      return { kind: "exit", code: 0 };
    }
    if (view === "uninstall_plan") {
      try {
        write(`${wrap(await deps.uninstallPlan(inv)).join("\n")}\n`);
        return { kind: "exit", code: 0 };
      } catch (e) {
        fail(footprintStopLine(e, caller));
        return { kind: "exit", code: 1 };
      }
    }
    write(`${footprintText(inv, deps.columns).join("\n")}\n`);
    return { kind: "exit", code: 0 };
  };
}

/** A principal name is estate text: printed fenced, with any hidden character named. */
function fenceArns(line: string): string {
  return line.replace(/arn:[^\s,]+/g, (a) => shown(a));
}

/** What the production command is built with: the plan. The inventory reader needs the loaded config. */
export const FOOTPRINT_DEPS: FootprintCliDeps = Object.freeze({
  uninstallPlan: uninstallPlanLines,
  columns: terminalWidth(),
});
