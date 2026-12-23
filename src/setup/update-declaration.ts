import type { Act, DeclaredChange } from "./act.js";
import { type ChangeRow, replacedRows } from "./changeset.js";
import type { GateClient, GatePlan } from "./gate-client.js";
import { gateReview, MASKED_PARAMETER } from "./plan.js";
import { raiseSetupRefusal } from "./refusal.js";

// A stack act on a stack that already exists is an UPDATE, and its declaration is AWS's change list for it, not the
// template's first-install list. One source: the rows of a change set the install service planned, folded here into
// the act the step summary shows (renderCard), the plan hash covers (Plan.declared) and the gate holds AWS's change
// list to (gateChanges). The same rows, the same fold, so the comparison matches by construction; it refuses only when
// the change set CloudFormation reports at apply time is not the one the card showed.

/** The rows of the install service's plan, as the change-set gate and the card read them. */
export function rowsOfGatePlan(plan: Pick<GatePlan, "changes">): ChangeRow[] {
  return plan.changes.map((c) => ({
    action: c.action,
    logicalId: c.logical_id,
    resourceType: c.resource_type,
    replacement: c.replacement === "True" || c.replacement === "Conditional" ? c.replacement : "False",
  }));
}

const ACTIONS: ReadonlySet<string> = new Set(["Add", "Modify", "Remove"]);

/** What a row declares: replaced covers "may be replaced", which AWS cannot settle until it runs. */
export function declaredOfRow(row: ChangeRow): DeclaredChange {
  return {
    logicalId: row.logicalId,
    type: row.resourceType,
    action: row.action as DeclaredChange["action"],
    ...(row.replacement === "True" || row.replacement === "Conditional" ? { replacement: true as const } : {}),
  };
}

/** The declared list, in a fixed order, as the plan hash covers it. */
export function declaredOfRows(rows: readonly ChangeRow[]): DeclaredChange[] {
  return rows.map(declaredOfRow).sort((a, b) => (a.logicalId < b.logicalId ? -1 : a.logicalId > b.logicalId ? 1 : 0));
}

/** Why a change list cannot be declared, or null: every row is an Add, Modify or Remove AWS named. */
export function undeclarable(rows: readonly ChangeRow[]): string | null {
  const bad = rows.filter((r) => !ACTIONS.has(r.action) || r.logicalId === "" || r.resourceType === "");
  if (bad.length === 0) return null;
  return `CloudFormation reported ${bad.length} change(s) in words this step cannot declare (${bad
    .slice(0, 3)
    .map((r) => `${r.action || "no action"} ${r.logicalId || "no id"}`)
    .join(", ")})`;
}

/** One value that differs between the stack as it is and the plan. A NoEcho value is never shown. */
export interface ParameterMove {
  readonly name: string;
  readonly from: string | null;
  readonly to: string | null;
  readonly secret: boolean;
}

/** The parameters whose value changes: the live stack's against the plan's. A value the plan leaves to the template is not a move. */
export function parameterMoves(
  live: Readonly<Record<string, string>>,
  planned: Readonly<Record<string, string>>,
  noEcho: ReadonlySet<string>,
): ParameterMove[] {
  const moves: ParameterMove[] = [];
  for (const name of Object.keys(planned).sort()) {
    const to = planned[name] ?? "";
    const has = Object.hasOwn(live, name);
    const from = has ? (live[name] ?? "") : null;
    // CloudFormation answers **** for a NoEcho value: it says nothing about whether the value moves.
    if (from === MASKED_PARAMETER) continue;
    if (from !== to) moves.push({ name, from, to, secret: noEcho.has(name) });
  }
  return moves;
}

const SHOWN = 18;
const short = (v: string | null): string => {
  if (v === null) return "(not set)";
  if (v === "") return "(empty)";
  return v.length > SHOWN ? `${v.slice(0, SHOWN - 1)}…` : v;
};

export function moveText(m: ParameterMove): string {
  return m.secret ? `${m.name}: changes (NoEcho, not shown)` : `${m.name}: ${short(m.from)} → ${short(m.to)}`;
}

/** What the card says about an update, beside the act's own words. */
export interface UpdateView {
  readonly stack: string;
  readonly status: string;
  readonly rows: readonly ChangeRow[];
  readonly moves: readonly ParameterMove[];
}

export function updateCounts(rows: readonly ChangeRow[]): {
  add: number;
  modify: number;
  remove: number;
  replaced: number;
} {
  return {
    add: rows.filter((r) => r.action === "Add").length,
    modify: rows.filter((r) => r.action === "Modify").length,
    remove: rows.filter((r) => r.action === "Remove").length,
    replaced: replacedRows(rows).length,
  };
}

/**
 * The act as an update of the stack that exists: its creates, modifies, removes and change list are the change set's
 * rows, and its cost lines are cleared (the first-install estimate prices every resource of a stack this one already
 * carries). What the act will not do stays the catalogue's words; what is irreversible is its replacements, and how it
 * fails is an update's.
 */
export function updateActOf(act: Act, rows: readonly ChangeRow[]): Act {
  const declared = declaredOfRows(rows);
  const byId = new Map(rows.map((r) => [r.logicalId, r]));
  const replaced = new Set(replacedRows(rows).map((r) => r.logicalId));
  const of = (action: DeclaredChange["action"]) => declared.filter((c) => c.action === action);
  const d = act.disclosure;
  return {
    ...act,
    disclosure: {
      ...d,
      creates: of("Add").map((c) => ({
        logicalId: c.logicalId,
        type: c.type,
        name: "",
        sentence: `${c.logicalId} (${c.type}) is added to the stack`,
      })),
      modifies: of("Modify").map((c) => ({
        logicalId: c.logicalId,
        what: `${c.logicalId} (${c.type})`,
        from: "as it is now",
        to: "as this release's template has it",
        sentence:
          byId.get(c.logicalId)?.replacement === "True"
            ? "Replaced: CloudFormation builds a new one and deletes the old."
            : replaced.has(c.logicalId)
              ? "May be replaced: CloudFormation cannot say until it runs."
              : "Changed in place.",
      })),
      removes: of("Remove").map((c) => ({
        logicalId: c.logicalId,
        type: c.type,
        name: "",
        sentence: "taken out of the stack; CloudFormation deletes it unless it is set to be retained",
      })),
      changes: declared,
      cost: [],
      // What the catalogue lists as irreversible is what creating this stack does (Object Lock on a new bucket); an
      // update's own irreversible acts are its replacements.
      irreversible: declared
        .filter((c) => c.replacement === true && c.action === "Modify")
        .map(
          (c) =>
            `${c.logicalId} (${c.type}) is, or may be, replaced: the old resource is deleted once the new one exists.`,
        ),
      onFailure: [
        "CloudFormation rolls the stack back to the template and values it has now (UPDATE_ROLLBACK_COMPLETE).",
        "Warden prints what it found and stops. It never deletes and never rolls back.",
      ],
    },
  };
}

/** The card's update block: the stack exists and is brought to this release's template; what moves. */
export function updateLines(view: UpdateView): string[] {
  const n = updateCounts(view.rows);
  const total = view.rows.length;
  return [
    `${view.stack} already exists (${view.status}). This step does not create it: it brings the stack to this release's template.`,
    total === 0
      ? "CloudFormation's change set for it lists no change."
      : `CloudFormation's change set for it lists ${total} change${total === 1 ? "" : "s"}: ${n.add} added, ${n.modify} modified (${n.replaced} of them replaced or possibly replaced), ${n.remove} removed.`,
    ...(view.moves.length === 0
      ? ["No parameter changes value."]
      : ["Parameters that change value:", ...view.moves.map((m) => `  ${moveText(m)}`)]),
  ];
}

export type PreviewResult =
  | { ok: true; rows: readonly ChangeRow[]; fields?: Record<string, string> }
  | { ok: false; code: string; detail: string };

/**
 * The change set the install service plans for this stack with these values, read and not applied: the one preview of
 * an update. The install service deletes the change set once it has read it, so a preview leaves nothing on the stack.
 * A plan that carries refusals still has rows; the refusal surfaces when the plan is applied.
 */
export async function previewThroughGate(
  client: GateClient,
  input: { releaseSha256: string; stack: string; keeperParams: Readonly<Record<string, string>> },
): Promise<PreviewResult> {
  const planned = await client.send({
    op: "plan",
    release_sha256: input.releaseSha256,
    index_chain: [],
    stack: input.stack,
    keeper_params: { ...input.keeperParams },
    // Read and not applied: the install service deletes the change set once it has read it.
    preview: true,
  });
  if (!planned.ok) return { ok: false, code: planned.code, detail: planned.detail };
  if (planned.op !== "plan") {
    return {
      ok: false,
      code: raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
      detail: "the install service did not answer a plan",
    };
  }
  const rows = rowsOfGatePlan(planned.plan);
  const why = undeclarable(rows);
  if (why !== null)
    return {
      ok: false,
      code: raiseSetupRefusal("GATE_CHANGE_UNDECLARABLE", "APPROVED"),
      detail: why,
    };
  return { ok: true, rows, fields: gateReview(planned.plan, input.keeperParams).fields };
}
