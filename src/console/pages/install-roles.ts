import type { FootprintRow, InstallInventory, MissingRow, Place } from "../../footprint/record.js";
import { isAwsPlace } from "../../footprint/record.js";
import { GATE_STACK_NAMES, type GateStack } from "../../gate/api.js";
import type { InstallStackObservation } from "../../gate/journal.js";
import { escHtml, untrustedHtml } from "../../render/escape.js";
import { OBSERVED_ROLES_WORDS as W } from "../words/install-roles.js";
import { isoDateTimeWords } from "../words/when.js";
import type { FootprintRead } from "./footprint.js";

// Live IAM role readback on Install, beside the static identity catalogue declared by this release.
// Uses only the console's existing read grants: StateRead (install inventory) and GateJournalRead (stack observation).

export const OBSERVED_ROLES_HEADING = W.heading;
export const DECLARED_IDENTITIES_HEADING = W.declared_heading;
export const DECLARED_IDENTITIES_NOTE = W.declared_note;

type RoleStateLabel = (typeof W.states)[keyof typeof W.states];
type RoleStackKey = keyof typeof W.stack_labels;
type StackReadIssue = keyof typeof W.stack_issues;

const ROLE_STACKS: readonly RoleStackKey[] = ["hub", "gate", "runtime"];
const SETTLED_STACK_STATES: ReadonlySet<string> = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"]);

interface ObservedRoleRow {
  readonly labelHtml: string;
  readonly sortKey: string;
  readonly stackHtml: string;
  readonly where: string;
  readonly state: RoleStateLabel;
}

function joinWords(items: readonly string[]): string {
  if (items.length <= 1) return items[0] ?? "";
  return `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;
}

function whereText(place: Place): string {
  if (!isAwsPlace(place)) return place.cluster;
  return place.region === "" ? place.account : `${place.account}, ${place.region}`;
}

function stackCellHtml(origin: string): string {
  if (origin === "install:tag") return escHtml(W.found_by_install_tag);
  const name = origin.startsWith("stack:") ? origin.slice("stack:".length) : origin;
  return `<code>${escHtml(name)}</code>`;
}

function roleName(value: string): string {
  // Prefer word boundaries to arbitrary breaks in long logical and physical names.
  const name = escHtml(value);
  const wrapped = value.length > 24 ? name.replace(/([a-z0-9])(?=[A-Z])|([-_/])/g, "$&<wbr>") : name;
  return `<code>${wrapped}</code>`;
}

function roleList(table: string, count: number, issues = 0): string {
  if (count <= 8) return table;
  const attention = issues ? ` · ${issues} to review` : "";
  return `<details class="fold"><summary>Review ${count} IAM roles${attention}</summary>${table}</details>`;
}

function roleLabelHtml(row: Pick<FootprintRow, "id" | "name" | "quarantined">): string {
  const shown = row.id !== "" ? row.id : row.name;
  return row.quarantined ? untrustedHtml(shown) : roleName(shown);
}

function inventoryRoleRows(inventory: InstallInventory): ObservedRoleRow[] {
  const out: ObservedRoleRow[] = [];
  for (const row of inventory.rows) {
    if (row.kind !== "AWS::IAM::Role") continue;
    const state = W.states[row.state];
    out.push({
      labelHtml: roleLabelHtml(row),
      sortKey: `${row.id || row.name}\0${row.origin}\0${whereText(row.place)}`,
      stackHtml: stackCellHtml(row.origin),
      where: whereText(row.place),
      state,
    });
  }
  for (const row of inventory.drift.unexpected) {
    if (row.kind !== "AWS::IAM::Role") continue;
    out.push({
      labelHtml: roleLabelHtml(row),
      sortKey: `${row.id || row.name}\0${row.origin}\0${whereText(row.place)}`,
      stackHtml: stackCellHtml(row.origin),
      where: whereText(row.place),
      state: W.states.unexpected,
    });
  }
  for (const row of inventory.drift.missing as readonly MissingRow[]) {
    if (row.kind !== "AWS::IAM::Role") continue;
    out.push({
      labelHtml: roleName(row.name),
      sortKey: `${row.name}\0${row.origin}\0${whereText(row.place)}`,
      stackHtml: stackCellHtml(row.origin),
      where: whereText(row.place),
      state: W.states.missing,
    });
  }
  return out.sort((a, b) => a.sortKey.localeCompare(b.sortKey));
}

function roleTable(rows: readonly ObservedRoleRow[]): string {
  const body = rows
    .map(
      (r) =>
        `<tr data-observed-role-state="${escHtml(r.state)}"><th scope="row">${r.labelHtml}</th><td>${r.stackHtml}</td><td>${escHtml(r.where)}</td><td>${escHtml(r.state)}</td></tr>`,
    )
    .join("");
  return `<div class="scroll"><table class="observed-roles-table"><thead><tr><th>Role</th><th>Stack</th><th>Where</th><th>State</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

function inventoryUnreadNote(inv: InstallInventory): string {
  const unreadStacks = inv.unread.filter((gap) => gap.source === "stack").length;
  const tagGaps = inv.unread.filter((gap) => gap.source === "tag");
  const notes: string[] = [];
  if (unreadStacks > 0) notes.push(W.unread_stacks(unreadStacks));
  if (tagGaps.length > 0) {
    const places = [...new Set(tagGaps.map((gap) => whereText(gap.place)))].sort().join("; ");
    notes.push(W.unread_tags(tagGaps.length, places));
  }
  return notes.length === 0 ? "" : `<p class="muted" data-observed-roles-partial>${escHtml(notes.join(" "))}</p>`;
}

interface InspectedStackRead {
  readonly key: RoleStackKey;
  readonly stackName: string;
  readonly status: "complete" | StackReadIssue;
  readonly items: readonly { readonly logical: string; readonly type: string }[];
}

function inspectGateStacks(observation: InstallStackObservation): InspectedStackRead[] {
  const keys = ROLE_STACKS.filter(
    (key) =>
      Object.hasOwn(observation.states, key) ||
      Object.hasOwn(observation.resources ?? {}, key) ||
      Object.hasOwn(observation.resource_counts ?? {}, key),
  );
  return keys.map((key) => {
    const stackName = GATE_STACK_NAMES[key as GateStack] ?? key;
    const state = observation.states[key];
    if (state === undefined || state === "unread") return { key, stackName, status: "unread", items: [] };
    if (state === "absent") return { key, stackName, status: "absent", items: [] };
    if (!SETTLED_STACK_STATES.has(state)) return { key, stackName, status: "not_settled", items: [] };
    const items = observation.resources?.[key];
    const count = observation.resource_counts?.[key];
    if (typeof count === "number" && Array.isArray(items) && items.length === count) {
      return { key, stackName, status: "complete", items };
    }
    if (Array.isArray(items) && items.length > 0) return { key, stackName, status: "partial", items };
    return { key, stackName, status: "list_failed", items: [] };
  });
}

function gateObservedRolesHtml(footprintKind: "none" | "unread", stackObservation: InstallStackObservation): string {
  const at = isoDateTimeWords(new Date(stackObservation.at_ms).toISOString());
  const inspected = inspectGateStacks(stackObservation);
  const stackWords = joinWords(inspected.map((s) => W.stack_labels[s.key]));
  const intro =
    footprintKind === "unread"
      ? stackWords === ""
        ? W.gate_after_unread_no_stacks(at)
        : W.gate_after_unread_inventory(at, stackWords)
      : stackWords === ""
        ? W.gate_at_no_stacks(at)
        : W.gate_at(at, stackWords);
  const incomplete = inspected.filter(
    (s): s is InspectedStackRead & { readonly status: StackReadIssue } => s.status !== "complete",
  );
  const incompleteWords = joinWords(incomplete.map((s) => `${s.stackName} (${W.stack_issues[s.status]})`));
  const anyRead = inspected.some((s) => s.status === "complete" || s.status === "partial");
  if (!anyRead) {
    const failedIntro = footprintKind === "unread" ? W.gate_after_unread_failed(at) : W.gate_at_no_stacks(at);
    const failed = incompleteWords === "" ? W.gate_all_failed_none : W.gate_all_failed(incompleteWords);
    return `<div class="observed-roles" data-observed-roles="gate"><h3>${escHtml(W.heading)}</h3><p class="muted">${escHtml(failedIntro)}</p><p class="muted" data-observed-roles-partial>${escHtml(failed)}</p></div>`;
  }
  const rows = inspected
    .flatMap((s) =>
      s.items
        .filter((item) => item.type === "AWS::IAM::Role")
        .map((item) => ({ logical: item.logical, stack: s.stackName })),
    )
    .sort((a, b) => `${a.stack}\0${a.logical}`.localeCompare(`${b.stack}\0${b.logical}`));
  const notice =
    incomplete.length === 0
      ? ""
      : `<p class="muted" data-observed-roles-partial>${escHtml(W.gate_incomplete(incompleteWords))}</p>`;
  const table =
    rows.length === 0
      ? `<p class="muted">${escHtml(incomplete.length === 0 ? W.gate_empty : W.gate_empty_partial)}</p>`
      : `<div class="scroll"><table class="observed-roles-table"><thead><tr><th>Logical role</th><th>Stack</th><th>State</th></tr></thead><tbody>${rows
          .map(
            (r) =>
              `<tr data-observed-role-state="${escHtml(W.states.present)}"><th scope="row">${roleName(r.logical)}</th><td><code>${escHtml(r.stack)}</code></td><td>${escHtml(W.states.present)}</td></tr>`,
          )
          .join("")}</tbody></table></div>`;
  return `<div class="observed-roles" data-observed-roles="gate"><h3>${escHtml(W.heading)}</h3><p class="muted">${escHtml(intro)}</p>${notice}${roleList(table, rows.length)}</div>`;
}

/** Live IAM role readback for Install, strictly separate from the release's static identity catalogue. */
export function observedRolesHtml(
  footprintRead: FootprintRead,
  stackObservation?: InstallStackObservation | null,
  stackFailure?: string,
): string {
  if (footprintRead.kind === "inventory") {
    const inv = footprintRead.inventory;
    const rows = inventoryRoleRows(inv);
    const unreadNote = inventoryUnreadNote(inv);
    const body =
      rows.length === 0
        ? `<p class="muted">${escHtml(W.inventory_empty)}</p>`
        : roleList(roleTable(rows), rows.length, rows.filter((r) => r.state !== W.states.present).length);
    return `<div class="observed-roles" data-observed-roles="inventory"><h3>${escHtml(W.heading)}</h3><p class="muted">${escHtml(W.inventory_at(isoDateTimeWords(inv.at)))}</p>${unreadNote}${body}</div>`;
  }
  if (stackObservation != null) return gateObservedRolesHtml(footprintRead.kind, stackObservation);
  const reason = stackFailure ?? (footprintRead.kind === "unread" ? W.unread_failed : W.unread_none);
  return `<div class="observed-roles" data-observed-roles="unread"><h3>${escHtml(W.heading)}</h3><p class="muted">${escHtml(reason)}</p></div>`;
}
