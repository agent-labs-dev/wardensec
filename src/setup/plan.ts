import { type Sha256Hex, sha256Hex } from "../model/primitives.js";
import { canonicalHash } from "../normalise/canonical.js";
import type { Act, ActId, DeclaredChange } from "./act.js";
import type { GatePlan } from "./gate-client.js";
import type { TemplateResource } from "./template-intent.js";

/** A fresh change set has a fresh nonce. Compare its contents, then apply the original by its digest. */
export interface GateReview {
  gateHash: string;
  fields: Record<string, string>;
}

export function fieldName(name: string): string {
  return /^[A-Za-z][A-Za-z0-9]{0,200}$/.test(name) ? name : `field-${sha256Hex(name).slice(0, 16)}`;
}

export function gateParameterChanges(
  plan: GatePlan,
  beforeValues: Readonly<Record<string, string>>,
): Record<string, string> {
  const changed: Record<string, string> = {};
  const effective = new Map(plan.params.map((p) => [p.name, p.value_sha256]));
  for (const name of new Set([...effective.keys(), ...Object.keys(beforeValues)])) {
    const before = beforeValues[name];
    const after = effective.get(name);
    if (before === undefined || after !== sha256Hex(before)) changed[fieldName(name)] = after ?? "removed";
  }
  return changed;
}

export function gateReview(
  plan: GatePlan,
  keeper: Readonly<Record<string, string>>,
  gateHash = plan.plan_sha256,
): GateReview {
  const fields: Record<string, string> = {
    stack: sha256Hex(plan.stack),
    release: plan.release_sha256,
    template: canonicalHash(plan.template),
    "change details": plan.changes_sha256,
  };
  for (const [name, value] of Object.entries(keeper)) fields[`requested ${fieldName(name)}`] = sha256Hex(value);
  for (const param of plan.params) {
    fields[`parameter ${fieldName(param.name)}`] = canonicalHash({ ...param });
  }
  for (const row of plan.changes) {
    const id = fieldName(row.logical_id);
    fields[`resource ${id}`] = canonicalHash({ ...row });
    fields[`replacement ${id}`] = sha256Hex(row.replacement);
  }
  return { gateHash, fields };
}

// The plan.

export const sharedStackAct = (id: string) => ["A05", "A05e", "A06", "A07", "A08", "A10", "A10b", "A11e"].includes(id);

export const HELD_PLAN =
  "Wardensec-Deploy keeps its six hosting policies attached across approved setup stacks, including regional forwarding, from change-set creation through change-list checks and execution. Setup detaches them during release copy and public DNS polling. Each segment allows 60 minutes from first attachment including the next operation and the full 1-minute close. A running operation may overrun and closes before another dispatch. Setup closes at run end, on error, before a prompt or signature, before an external DNS delegation or pause, and before starting a new segment. An uncertain operation retains its lease and marker for recovery." as const;

export type Plan = {
  readonly deploy_window?: typeof HELD_PLAN;
  readonly act_id: ActId;
  readonly stack_name: string;
  readonly region: string;
  readonly account: string;
  readonly template_url: string;
  readonly template_sha256: Sha256Hex;
  readonly parameters: Readonly<Record<string, string>>;
  readonly capabilities: readonly string[];
  readonly watch?: { readonly watch_scope: string; readonly organization_id: string };
  readonly recover_stack_id?: string;
  /**
   * An update of a stack that exists: the change list the install service planned for it, as declared (Add, Modify,
   * Remove; replaced or not). Absent for a create, whose declaration is the template's.
   */
  readonly creation?: readonly TemplateResource[];
  readonly gateFields?: Readonly<Record<string, string>>;
  readonly declared?: readonly DeclaredChange[];
};

// The release file this act submits: where CloudFormation fetches it from, and the digest release.json records for it.
export interface PlanTemplate {
  readonly url: string;
  readonly sha256: Sha256Hex;
}

export function planFor(act: Act, parameters: Readonly<Record<string, string>>, template: PlanTemplate): Plan {
  const stack = act.stack;
  if (stack === undefined) throw new Error(`${act.id} is a ${act.kind} step and has no stack to plan`);
  return {
    act_id: act.id,
    stack_name: stack.name,
    region: stack.region,
    account: stack.account,
    template_url: template.url,
    template_sha256: template.sha256,
    parameters: { ...parameters },
    capabilities: [...stack.capabilities].sort(),
  };
}

// The hash.
export function planSha256(plan: Plan): Sha256Hex {
  return canonicalHash({
    act_id: plan.act_id,
    account: plan.account,
    capabilities: [...plan.capabilities].sort(),
    ...(plan.deploy_window && { deploy_window: plan.deploy_window }),
    parameters: { ...plan.parameters },
    region: plan.region,
    stack_name: plan.stack_name,
    template_sha256: plan.template_sha256,
    template_url: plan.template_url,
    ...(plan.watch === undefined ? {} : { watch: plan.watch }),
    ...(plan.recover_stack_id === undefined ? {} : { recover_stack_id: plan.recover_stack_id }),
    ...(plan.creation && { creation: plan.creation.map((row) => ({ ...row })) }),
    ...(plan.gateFields && { gate_fields: plan.gateFields }),
    ...(plan.declared === undefined
      ? {}
      : {
          declared: plan.declared.map((c) => ({
            action: c.action,
            logical_id: c.logicalId,
            replaced: c.replacement === true,
            type: c.type,
          })),
        }),
  });
}

// CloudFormation's idempotency token: `[a-zA-Z0-9][-a-zA-Z0-9]*`, at most 128 characters.
export function clientTokenFor(planSha256Hex: Sha256Hex, attempt: number): string {
  if (!Number.isInteger(attempt) || attempt < 1) throw new Error("an attempt number is a positive integer");
  return sha256Hex(`${planSha256Hex}:${attempt}`);
}

// `[a-zA-Z][-a-zA-Z0-9]*`, at most 128 characters.
export function changeSetNameFor(planSha256Hex: Sha256Hex, act: Act, attempt: number): string {
  return `wardensec-${act.id.toLowerCase()}-${attempt}-${planSha256Hex.slice(0, 12)}`;
}

// ---- parameters as the journal stores them ----

export type JournalParameter = string | { readonly noEcho: true; readonly sha256: Sha256Hex };

// A NoEcho value never reaches the journal; its digest does, so a later reader can prove WHICH ExternalId was used
// without the ExternalId being in the file.
export function parameterText(value: JournalParameter): string {
  return typeof value === "string" ? value : `(NoEcho) sha256 ${value.sha256.slice(0, 16)}…`;
}

export function journalParameters(
  parameters: Readonly<Record<string, string>>,
  noEcho: ReadonlySet<string>,
): Record<string, JournalParameter> {
  const out: Record<string, JournalParameter> = {};
  for (const name of Object.keys(parameters).sort()) {
    const value = parameters[name] ?? "";
    out[name] = noEcho.has(name) ? { noEcho: true, sha256: sha256Hex(value) } : value;
  }
  return out;
}

// ---- re-derivation from the estate ----

// What DescribeStacks reports in place of a NoEcho parameter. It is not the value and never was; a comparison that
// treated it as one would call every install with a NoEcho parameter diverged.
export const MASKED_PARAMETER = "****";

export interface ReportedParameter {
  ParameterKey?: string | undefined;
  ParameterValue?: string | undefined;
}

export interface Rederivation {
  // False only when a comparable value differs, or a parameter is present on one side and not the other. A masked
  // parameter is never a difference and never a reason to proceed either: it is reported as unverifiable.
  ok: boolean;
  planned: Sha256Hex;
  // The hash recomputed from what AWS reports, or null when a masked parameter makes the map unreproducible.
  reported: Sha256Hex | null;
  differences: readonly { name: string; planned: string; reported: string }[];
  missing: readonly string[];
  extra: readonly string[];
  masked: readonly string[];
  // Reported by AWS, absent from the plan, and excluded from `extra` because the template declares a DefaultValue for
  // them and the operator supplied none.
  defaulted: readonly string[];
}

// graft: take the stack's own Parameters and rebuild the plan from them. A template parameter with a DefaultValue that
// the act supplied no value for is legal (readForPlan admits it) and never enters `plan.parameters` — but
// DescribeStacks reports it all the same, with the template's own default.
export function rederivePlan(
  plan: Plan,
  reported: readonly ReportedParameter[],
  templateDefaulted: ReadonlySet<string> = new Set(),
): Rederivation {
  const seen = new Map<string, string>();
  for (const p of reported) {
    const key = p.ParameterKey;
    if (key !== undefined && key !== "") seen.set(key, p.ParameterValue ?? "");
  }
  const differences: { name: string; planned: string; reported: string }[] = [];
  const missing: string[] = [];
  const masked: string[] = [];
  const rebuilt: Record<string, string> = {};
  for (const name of Object.keys(plan.parameters).sort()) {
    const want = plan.parameters[name] ?? "";
    if (!seen.has(name)) {
      missing.push(name);
      continue;
    }
    const got = seen.get(name) ?? "";
    if (got === MASKED_PARAMETER && want !== MASKED_PARAMETER) {
      masked.push(name);
      rebuilt[name] = want;
      continue;
    }
    rebuilt[name] = got;
    if (got !== want) differences.push({ name, planned: want, reported: got });
  }
  const unplanned = [...seen.keys()].filter((name) => !Object.hasOwn(plan.parameters, name)).sort();
  const defaulted = unplanned.filter((name) => templateDefaulted.has(name));
  const extra = unplanned.filter((name) => !templateDefaulted.has(name));
  const ok = differences.length === 0 && missing.length === 0 && extra.length === 0;
  return {
    ok,
    planned: planSha256(plan),
    reported: masked.length > 0 ? null : planSha256({ ...plan, parameters: rebuilt }),
    differences,
    missing,
    extra,
    masked,
    defaulted,
  };
}

// The sentence a diverged act prints.
export function divergenceLines(r: Rederivation): string[] {
  const lines = [`plan as approved   ${r.planned}`, `plan as AWS reports ${r.reported ?? "not reproducible"}`];
  for (const d of r.differences) lines.push(`  ${d.name}: approved ${d.planned} — AWS reports ${d.reported}`);
  for (const name of r.missing) lines.push(`  ${name}: approved, and AWS reports no such parameter`);
  for (const name of r.extra) lines.push(`  ${name}: AWS reports it and no one approved it`);
  if (r.masked.length > 0) {
    lines.push(
      `  not compared: ${r.masked.join(", ")} — CloudFormation answers ${MASKED_PARAMETER} for a NoEcho parameter,`,
      "  so nothing here says whether the value AWS holds is the value you approved.",
    );
  }
  return lines;
}
