import { z } from "zod";
import type { Act, DeclaredChange } from "./act.js";
import { changeFieldEvidence } from "./change-row-evidence.js";

// The change set, read beside Warden's own words. AWS's change list is the only description of what is about to
// happen that Warden did not write, so it is rendered next to the disclosure rather than instead of it, and the two
// must agree:

const ChangeTarget = z
  .object({
    Attribute: z.string().optional(),
    Name: z.string().optional(),
    Path: z.string().optional(),
    AttributeChangeType: z.string().max(64).optional(),
    RequiresRecreation: z.string().max(64).optional(),
    BeforeValue: z.string().optional(),
    AfterValue: z.string().optional(),
  })
  .passthrough();
type ChangeTarget = z.infer<typeof ChangeTarget>;

export const ChangeSetOut = z.object({
  ChangeSetId: z.string().optional(),
  CreationTime: z.coerce.date().optional(),
  ChangeSetName: z.string().optional(),
  StackId: z.string().optional(),
  Status: z.string().optional(),
  StatusReason: z.string().optional(),
  ExecutionStatus: z.string().optional(),
  Parameters: z
    .array(
      z.object({
        ParameterKey: z.string(),
        ParameterValue: z.string().optional(),
        UsePreviousValue: z.boolean().optional(),
      }),
    )
    .optional(),
  Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
  Changes: z
    .array(
      z
        .object({
          Type: z.string().optional(),
          ResourceChange: z
            .object({
              Action: z.string().optional(),
              LogicalResourceId: z.string().optional(),
              ResourceType: z.string().optional(),
              Replacement: z.string().optional(),
              BeforeContext: z.string().optional(),
              AfterContext: z.string().optional(),
              // What caused the change (DescribeChangeSet `Details`): a parameter, another resource, or a direct edit.
              Details: z
                .array(
                  z
                    .object({
                      ChangeSource: z.string().optional(),
                      CausingEntity: z.string().optional(),
                      Target: ChangeTarget.optional(),
                    })
                    .passthrough(),
                )
                .optional(),
              PolicyAction: z.unknown().optional(),
              Scope: z.unknown().optional(),
              ModuleInfo: z.unknown().optional(),
              ChangeSetId: z.unknown().optional(),
            })
            .passthrough()
            .optional(),
        })
        .passthrough(),
    )
    .optional(),
  NextToken: z.string().optional(),
});
export type ChangeSetOut = z.infer<typeof ChangeSetOut>;

// CloudFormation SDK Change and ResourceChange shapes. Extra fields survive parsing for diagnostics.
const CHANGE_FIELDS = new Set(["Type", "ResourceChange", "HookInvocationCount"]);
const ROW_FIELDS = new Set([
  "Action",
  "LogicalResourceId",
  "ResourceType",
  "Replacement",
  "PolicyAction",
  "Scope",
  "ModuleInfo",
  "ChangeSetId",
  "Details",
  "PhysicalResourceId",
  "BeforeContext",
  "AfterContext",
  "PreviousDeploymentContext",
  "ResourceDriftStatus",
  "ResourceDriftIgnoredAttributes",
]);

// CloudFormation SDK ResourceAttribute values.
const RESOURCE_ATTRIBUTES = new Set([
  "CreationPolicy",
  "DeletionPolicy",
  "Metadata",
  "Properties",
  "Tags",
  "UpdatePolicy",
  "UpdateReplacePolicy",
]);

// The inventory omits scope because the pinned template and proven parameters fix what changes.
function representedScope(action: string, scope: unknown): boolean {
  if (action === "Modify")
    return Array.isArray(scope) && scope.every((attribute) => RESOURCE_ATTRIBUTES.has(attribute));
  return scope === undefined || (Array.isArray(scope) && scope.length === 0);
}

// The tuple compared to approval also fixes the only disposal this release accepts for that operation.
function policyActionFor(action: string, replacement: string): string | undefined {
  if (action === "Remove") return "Delete";
  if (action === "Modify" && replacement !== "False") return "ReplaceAndDelete";
  return undefined;
}

/** Validate the row before inventory comparison, which only compares identity, action and replacement. */
export function unrepresentedChange(page: ChangeSetOut, unknownField?: (name: string) => void): string | null {
  if (!page.Changes) return "unread change list";
  const notice = (fields: Record<string, unknown>, known: ReadonlySet<string>) => {
    if (!unknownField) return;
    const keys = Object.keys(fields).filter((key) => !known.has(key));
    if (keys.length) unknownField(JSON.stringify(changeFieldEvidence(keys)));
  };
  for (const change of page.Changes) {
    notice(change, CHANGE_FIELDS);
    const row = change.ResourceChange;
    if (!row) return "change without a resource";
    notice(row, ROW_FIELDS);
    const id = row.LogicalResourceId;
    if (id === undefined || !/^[A-Za-z][A-Za-z0-9]{0,254}$/.test(id)) return "unread logical ID";
    const action = row.Action ?? "";
    const replacement = row.Replacement ?? "";
    if (
      change.Type !== "Resource" ||
      !["Add", "Modify", "Remove"].includes(action) ||
      !row.ResourceType ||
      row.ResourceType.length > 256 ||
      (action === "Modify" ? !["True", "False", "Conditional"].includes(replacement) : row.Replacement !== undefined) ||
      row.PolicyAction !== policyActionFor(action, replacement) ||
      !representedScope(action, row.Scope) ||
      row.ModuleInfo !== undefined ||
      row.ChangeSetId !== undefined
    )
      return id;
  }
  return null;
}

export interface ChangeRow {
  action: string;
  logicalId: string;
  resourceType: string;
  replacement: "True" | "False" | "Conditional" | "";
  targets?: readonly ChangeTarget[];
  scope?: readonly string[];
  details?: readonly {
    attribute: string | undefined;
    path: string | undefined;
    beforeValue: string | undefined;
    afterValue: string | undefined;
    attributeChangeType: string | undefined;
    requiresRecreation: string | undefined;
    changeSource: string | undefined;
    causingEntity: string | undefined;
  }[];
  beforeContext?: string;
  afterContext?: string;
  /** Each cause AWS gave (`Details`): its ChangeSource and CausingEntity, "" where absent. */
  causes?: readonly { readonly source: string; readonly entity: string }[];
}

export function changeRows(described: ChangeSetOut, propertyValues = false): ChangeRow[] {
  const rows: ChangeRow[] = [];
  for (const change of described.Changes ?? []) {
    const rc = change.ResourceChange;
    if (rc === undefined) continue;
    const replacement = rc.Replacement ?? "";
    const targets = propertyValues ? rc.Details?.flatMap((d) => (d.Target === undefined ? [] : [d.Target])) : undefined;
    rows.push({
      ...(targets === undefined ? {} : { targets }),
      ...(propertyValues &&
      Array.isArray(rc.Scope) &&
      rc.Scope.length <= 7 &&
      rc.Scope.every((v) => RESOURCE_ATTRIBUTES.has(v))
        ? { scope: rc.Scope as string[] }
        : {}),
      ...(propertyValues && rc.Details !== undefined
        ? {
            details: rc.Details.map(({ ChangeSource, CausingEntity, Target }) => ({
              attribute: Target?.Attribute,
              path: Target?.Path,
              beforeValue: Target?.BeforeValue,
              afterValue: Target?.AfterValue,
              attributeChangeType: Target?.AttributeChangeType,
              requiresRecreation: Target?.RequiresRecreation,
              changeSource: ChangeSource,
              causingEntity: CausingEntity,
            })),
          }
        : {}),
      ...(propertyValues && rc.BeforeContext !== undefined && rc.AfterContext !== undefined
        ? { beforeContext: rc.BeforeContext, afterContext: rc.AfterContext }
        : {}),
      action: rc.Action ?? "",
      logicalId: rc.LogicalResourceId ?? "",
      resourceType: rc.ResourceType ?? "",
      ...(rc.Details === undefined
        ? {}
        : { causes: rc.Details.map((d) => ({ source: d.ChangeSource ?? "", entity: d.CausingEntity ?? "" })) }),
      replacement:
        replacement === "True" || replacement === "False" || replacement === "Conditional" ? replacement : "",
    });
  }
  return rows;
}

const KEPT_ATTRIBUTES = new Set(["Arn", "RoleId"]);

function keepsIdentity(row: ChangeRow, byId: ReadonlyMap<string, ChangeRow>): boolean {
  const keeps = (entity: string) => {
    const [, id = "", attribute = ""] = /^([A-Za-z0-9]+)\.([A-Za-z0-9]+)$/.exec(entity) ?? [];
    const held = byId.get(id);
    return (
      KEPT_ATTRIBUTES.has(attribute) &&
      (held === undefined ||
        (held.resourceType === "AWS::IAM::Role" && held.action === "Modify" && held.replacement === "False"))
    );
  };
  const causes = row.causes ?? [];
  return causes.length > 0 && causes.every((c) => c.source === "ResourceAttribute" && keeps(c.entity));
}

export function replacedRows(rows: readonly ChangeRow[]): ChangeRow[] {
  const byId = new Map(rows.map((r) => [r.logicalId, r]));
  return rows.filter((r) => r.replacement === "True" || (r.replacement === "Conditional" && !keepsIdentity(r, byId)));
}

export function rowWords(r: ChangeRow, replaced: boolean): string {
  const how = r.replacement === "True" ? "replaced" : "may be replaced";
  return `${r.action.toLowerCase()} ${r.logicalId} (${r.resourceType}${replaced ? `, ${how}` : ""})`;
}

// An empty change set is success, not failure: "already as you asked".
const NO_CHANGES = /(didn't contain changes|did not contain changes|No updates are to be performed)/i;

export function isEmptyChangeSet(described: ChangeSetOut): boolean {
  return (described.Status ?? "") === "FAILED" && NO_CHANGES.test(described.StatusReason ?? "");
}

export interface GateFinding {
  row: ChangeRow;
  why: "not declared" | "replacement not declared" | "declared as another action" | "declared as another type";
  declared: DeclaredChange | null;
}

export interface GateResult {
  ok: boolean;
  findings: readonly GateFinding[];
  // Rows AWS reports that the card predicted, in AWS's order.
  matched: readonly ChangeRow[];
  // Declared changes AWS did not report. Not a stop: a template that produced fewer changes than predicted has done
  // less than the operator approved, never more.
  unfulfilled: readonly DeclaredChange[];
}

export interface GateOptions {
  // The logical ids the stack already carries. An act's disclosure is built from its template and therefore always
  // describes a FIRST install: every resource is an Add.
  existingResources?: ReadonlySet<string>;
}

export function gateChanges(act: Act, rows: readonly ChangeRow[], opts: GateOptions = {}): GateResult {
  const declared = new Map(act.disclosure.changes.map((c) => [c.logicalId, c]));
  const existing = opts.existingResources ?? new Set<string>();
  const findings: GateFinding[] = [];
  const matched: ChangeRow[] = [];
  const seen = new Set<string>();
  for (const row of rows) {
    seen.add(row.logicalId);
    const prediction = declared.get(row.logicalId);
    if (prediction === undefined) {
      findings.push({ row, why: "not declared", declared: null });
      continue;
    }
    const updatesWhatItDeclaredAdding =
      prediction.action === "Add" && row.action === "Modify" && existing.has(row.logicalId);
    if (prediction.action !== row.action && !updatesWhatItDeclaredAdding) {
      findings.push({ row, why: "declared as another action", declared: prediction });
      continue;
    }
    if (row.resourceType !== "" && prediction.type !== row.resourceType) {
      findings.push({ row, why: "declared as another type", declared: prediction });
      continue;
    }
    // "True" is AWS saying it WILL destroy this and build a new one. "Conditional" is AWS saying it cannot tell until
    // it runs.
    const unpredictableOnUpdate = row.replacement === "Conditional" && existing.has(row.logicalId);
    if (row.replacement === "True" && prediction.replacement !== true) {
      findings.push({ row, why: "replacement not declared", declared: prediction });
      continue;
    }
    if (row.replacement === "Conditional" && prediction.replacement !== true && !unpredictableOnUpdate) {
      findings.push({ row, why: "replacement not declared", declared: prediction });
      continue;
    }
    matched.push(row);
  }
  return {
    ok: findings.length === 0,
    findings,
    matched,
    // A declared change AWS does not report. On a first install this is a card that over-predicted and someone should
    // fix it.
    unfulfilled: act.disclosure.changes.filter((c) => !seen.has(c.logicalId) && !existing.has(c.logicalId)),
  };
}

function rowText(row: ChangeRow): string {
  const replacement =
    row.replacement === "True"
      ? "  REPLACED — AWS will destroy this and build a new one"
      : row.replacement === "Conditional"
        ? "  MAY BE REPLACED — AWS cannot say until it runs"
        : "";
  return `  ${row.action.padEnd(7)} ${row.logicalId.padEnd(34)} ${row.resourceType}${replacement}`;
}

// AWS's list, then Warden's disagreements with it.
export function renderChanges(act: Act, gate: GateResult, rows?: readonly ChangeRow[]): string[] {
  const lines =
    rows === undefined
      ? []
      : [
          `${act.stack?.name ?? act.id}: ${rows.length} AWS change${rows.length === 1 ? "" : "s"}`,
          ...rows.map(rowText),
        ];
  // One line each: a subscription a template condition skipped, with what that means for delivery, apart from the rest.
  const name = act.stack?.name ?? act.id;
  const skipped = gate.unfulfilled.filter((change) => change.type === "AWS::SNS::Subscription");
  const routed = skipped.filter((change) => change.logicalId === "EdgeTopicSubscription");
  const silent = skipped.filter((change) => change.logicalId !== "EdgeTopicSubscription");
  const other = gate.unfulfilled.filter((change) => change.type !== "AWS::SNS::Subscription");
  const ids = (changes: readonly DeclaredChange[]) => changes.map((change) => change.logicalId).join(", ");
  if (routed.length > 0) {
    lines.push(
      `${name}: ${ids(routed)} skipped because alerts route to the hub's wardensec-pager topic instead of creating a separate topic.`,
    );
  }
  if (silent.length > 0) {
    lines.push(
      `${name}: ${silent.length} subscription${silent.length === 1 ? "" : "s"} skipped by your setup answers, so nothing is delivered through ${silent.length === 1 ? "it" : "them"}: ${ids(silent)}.`,
    );
  }
  if (other.length > 0) {
    lines.push(
      `${name}: ${other.length} declared change${other.length === 1 ? "" : "s"} AWS does not report: ${ids(other)}.`,
    );
  }
  if (gate.ok) return lines;
  lines.push("", "NOT DECLARED — this step stops here. Nothing has been executed.");
  for (const f of gate.findings) {
    lines.push(`  ${f.row.action} ${f.row.logicalId} (${f.row.resourceType}): ${f.why}`);
    if (f.declared !== null) {
      lines.push(
        `    the step summary said: ${f.declared.action} ${f.declared.logicalId} (${f.declared.type})${f.declared.replacement === true ? ", replaced" : ", not replaced"}`,
      );
    }
  }
  lines.push("", "Fix the release so the step summary matches, then run the step again.");
  return lines;
}
