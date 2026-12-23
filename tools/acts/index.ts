import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { TemplateName } from "../../src/footprint/why.js";
import { INSTALL_ROWS, RELEASE_FILES, type ReleaseFile } from "../../src/install/contract.js";
import { GLOBAL_REGION, sha256Hex } from "../../src/model/primitives.js";
import { canonicalJson } from "../../src/normalise/canonical.js";
import {
  BOOTSTRAP_ROW,
  EDGE_PROTECTION_ROW,
  GATE_HUB_ROW,
  PREFLIGHT_ROW,
  SETUP_ROW,
  STOCK_ROW,
} from "../../src/setup/act.js";
import { ACT_RECORD, catalogueId } from "../../src/setup/act-record.js";
import { MEASURED_TIMING } from "../../src/setup/catalogue.js";
import { isParameterSource, keptSource, NOT_A_SOURCE } from "../../src/setup/sources.js";
import { type CfnObject, conditionReads, parseTemplate } from "../cfn.js";
import { glob } from "../defend-iam.js";
import { deployDocuments, deployPolicyIssues } from "../deploy-policy.js";
import { carriedOnUpdate, classify, ONE_SHOT } from "../param-class.js";
import {
  conditionStates,
  PLAN_TEMPLATES,
  PlanError,
  type PlanResource,
  type PlanTemplateName,
  planKey,
  planResources,
  planSet,
  ROOT,
  type TemplatePlan,
  WILL_NOT_BANK,
} from "../plan.js";
import { A00 } from "./a00.js";
import { A01 } from "./a01.js";
import { A02 } from "./a02.js";
import { A03 } from "./a03.js";
import { A04 } from "./a04.js";
import { A05 } from "./a05.js";
import { A05e } from "./a05e.js";
import { A06 } from "./a06.js";
import { A06b } from "./a06b.js";
import { A06c } from "./a06c.js";
import { A07 } from "./a07.js";
import { A07b } from "./a07b.js";
import { A08 } from "./a08.js";
import { A09 } from "./a09.js";
import { A10 } from "./a10.js";
import { A10b } from "./a10b.js";
import { A11 } from "./a11.js";
import { A11b } from "./a11b.js";
import { A11e } from "./a11e.js";
import { A11eClose } from "./a11eclose.js";
import { A13 } from "./a13.js";
import { A15 } from "./a15.js";
import { A16 } from "./a16.js";
import { A17 } from "./a17.js";
import { A17b } from "./a17b.js";
import { A17c } from "./a17c.js";
import { A18 } from "./a18.js";
import { conditionalPrices, quotedCost, quotedRows } from "./pricing.js";
import type { ActKind, ActParameterSpec, ActSpec, ActStackSpec, RegionSource, StackNameKey } from "./spec.js";

// THE ACT CATALOGUE.

export const ACTS_FILE = "acts.json" satisfies string;
export const ACTS_VERSION = 1;

// Operations common to reviewing, applying and reconciling stack changes.
export const STACK_ACT_ACTIONS: readonly (readonly [string, string])[] = [
  ["cloudformation", "GetTemplateSummary"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "DescribeEvents"],
  ["cloudformation", "GetTemplate"],
  ["cloudformation", "DeleteChangeSet"],
  ["cloudformation", "GetStackPolicy"],
  ["cloudformation", "SetStackPolicy"],
  ["cloudformation", "UpdateTerminationProtection"],
  ["lambda", "InvokeFunction"],
  ["s3", "GetObject"],
  ["s3", "HeadObject"],
  ["sts", "AssumeRole"],
];

// ---- the authored table ------------------------------------------------------------------------------------------

// The types each act is written in, and the acts themselves, one file each under tools/acts/.
export * from "./spec.js";

// THE ORDER is the catalogue of record (src/setup/act-record.ts), and catalogueIssues holds this array to it: every act
// at the id the record gives it, the record's reserved ids left empty (embers, Witness and the cluster reader are not
// built in this release), and four legacy acts, each a `b` straight after the act it belongs beside, kept only until
// the template change that retires it lands.
export const ACT_SPECS: readonly ActSpec[] = [
  A00,
  A01,
  A02,
  A03,
  A04,
  A05,
  A05e,
  A06,
  A06b,
  A06c,
  A07,
  A07b,
  A08,
  A09,
  A10,
  A10b,
  A11,
  A11b,
  A11e,
  A11eClose,
  A13,
  A15,
  A16,
  A17,
  A17b,
  A17c,
  A18,
];

// ---- the emitted catalogue ---------------------------------------------------------------------------------------

export interface CatalogueChange {
  logicalId: string;
  type: string;
  action: "Add" | "Modify" | "Remove";
  replacement?: true;
}

export interface CatalogueDisclosure {
  creates: readonly { logicalId: string; type: string; name: string; sentence: string }[];
  modifies: readonly { logicalId: string; what: string; from: string; to: string; sentence: string }[];
  removes: readonly { logicalId: string; type: string; name: string; sentence: string }[];
  retains: readonly { logicalId: string; type: string; name: string; why: "DeletionPolicy" | "UpdateReplacePolicy" }[];
  changes: readonly CatalogueChange[];
  cost: readonly Omit<Extract<import("../../src/setup/act.js").CostLine, { kind: "quoted" }>, "usdPerMonth">[];
  irreversible: readonly string[];
  onFailure: readonly string[];
  willNot: readonly string[];
  actions: readonly (readonly [string, string])[];
  typicalMs: number;
}

export interface CatalogueStack {
  nameKey: StackNameKey;
  templateFile: ReleaseFile;
  templateSha256: string;
  region: RegionSource;
  capabilities: readonly ("CAPABILITY_IAM" | "CAPABILITY_NAMED_IAM")[];
  parameters: readonly ActParameterSpec[];
  typed?: readonly string[];
  fixed?: Readonly<Record<string, string>>;
  // The template default of each derived parameter the act leaves to it: before genesis the gate plans none unasked.
  defaults?: Readonly<Record<string, string>>;
  planRules?: Readonly<Record<string, string>>;
  noDryRun?: true;
}

export interface CatalogueAct {
  id: string;
  title: string;
  kind: ActKind;
  purpose: string;
  who?: string;
  cardNotes?: readonly string[];
  stack?: CatalogueStack;
  needs: readonly string[];
  because: readonly string[];
  optional: boolean;
  verifiedBy: string;
  disclosure: CatalogueDisclosure;
  costVariants?: { profiles: string[]; cost: CatalogueDisclosure["cost"] }[];
}

export interface CatalogueBody {
  v: number;
  release: string;
  hosting: readonly ["ecs"] | readonly ["ecs", "eks"];
  measured_timing?: typeof MEASURED_TIMING;
  acts: readonly CatalogueAct[];
}

export interface Catalogue extends CatalogueBody {
  measured_timing: typeof MEASURED_TIMING;
  sha256: string;
}

// The same hash the capability manifest takes of itself (src/model/capabilities.ts): sha256 over RFC 8785 canonical
// JSON of the body without its own sha256 field.
export function actsSha256(body: CatalogueBody): string {
  return sha256Hex(canonicalJson(JSON.parse(JSON.stringify(body)) as never));
}

// The template file each plan is published as.
export function releaseFileFor(plan: TemplatePlan): ReleaseFile | null {
  const base = plan.file.slice(plan.file.lastIndexOf("/") + 1);
  return (RELEASE_FILES as readonly string[]).includes(base) ? (base as ReleaseFile) : null;
}

const IAM_TYPES = /^AWS::IAM::(Role|ManagedPolicy|Policy|Group|User|InstanceProfile)$/;
const IAM_NAME_PROPERTIES = [
  "RoleName",
  "ManagedPolicyName",
  "PolicyName",
  "GroupName",
  "UserName",
  "InstanceProfileName",
];

// Which capability an act acknowledges by name, read out of the template rather than typed beside it.
export function capabilitiesFor(template: CfnObject): ("CAPABILITY_IAM" | "CAPABILITY_NAMED_IAM")[] {
  const resources = template.Resources;
  if (resources === null || typeof resources !== "object" || Array.isArray(resources)) return [];
  let iam = false;
  let named = false;
  for (const raw of Object.values(resources as Record<string, unknown>)) {
    if (raw === null || typeof raw !== "object") continue;
    const resource = raw as { Type?: unknown; Properties?: unknown };
    if (typeof resource.Type !== "string" || !IAM_TYPES.test(resource.Type)) continue;
    iam = true;
    const properties = resource.Properties;
    if (properties !== null && typeof properties === "object") {
      if (IAM_NAME_PROPERTIES.some((p) => (properties as Record<string, unknown>)[p] !== undefined)) named = true;
    }
  }
  if (!iam) return [];
  return named ? ["CAPABILITY_NAMED_IAM"] : ["CAPABILITY_IAM"];
}

const SENTENCE_MAX = 400;

// A derived sentence is the template's own note.
function sentence(text: string): string {
  const one = text.replace(/\s+/g, " ").trim();
  return one.length <= SENTENCE_MAX ? one : `${one.slice(0, SENTENCE_MAX - 1)}…`;
}

function noteFor(plan: TemplatePlan, authored: Readonly<Record<string, string>>, r: PlanResource): string {
  const note = authored[planKey(r.type, r.kind)] ?? authored[r.type];
  if (note === undefined) {
    throw new PlanError(
      `${plan.template}: ${planKey(r.type, r.kind)} is declared by this template and Metadata.Wardensec.Plan has no note for it, so ${r.logicalId} would appear on a step summary as a resource type with no sentence`,
    );
  }
  return sentence(note);
}

function authoredNotes(template: CfnObject): Record<string, string> {
  const metadata = template.Metadata;
  const wardensec = metadata !== null && typeof metadata === "object" ? (metadata as CfnObject).Wardensec : undefined;
  const plan = wardensec !== null && typeof wardensec === "object" ? (wardensec as CfnObject).Plan : undefined;
  const notes = plan !== null && typeof plan === "object" ? (plan as CfnObject).notes : undefined;
  const out: Record<string, string> = {};
  if (notes !== null && typeof notes === "object" && !Array.isArray(notes)) {
    for (const [key, value] of Object.entries(notes as Record<string, unknown>)) {
      if (typeof value === "string") out[key] = value;
    }
  }
  return out;
}

function authoredEntries(template: CfnObject, key: "modifies" | "removes"): { resource: string; what: string }[] {
  const metadata = template.Metadata;
  const wardensec = metadata !== null && typeof metadata === "object" ? (metadata as CfnObject).Wardensec : undefined;
  const plan = wardensec !== null && typeof wardensec === "object" ? (wardensec as CfnObject).Plan : undefined;
  const raw = plan !== null && typeof plan === "object" ? (plan as CfnObject)[key] : undefined;
  const out: { resource: string; what: string }[] = [];
  for (const entry of Array.isArray(raw) ? raw : []) {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) continue;
    const e = entry as Record<string, unknown>;
    if (typeof e.resource === "string" && typeof e.what === "string") out.push({ resource: e.resource, what: e.what });
  }
  return out;
}

// What an act with fixed parameter values takes away, and what it never makes at all.
export interface ConditionalResources {
  // Logical ids in the stack today that this act's own values delete: AWS reports a Remove for each.
  removed: ReadonlySet<string>;
  // Logical ids this act neither makes nor deletes, because the condition gating them is off before it runs and off
  // after. AWS reports nothing for these, so the change list must not name them either.
  neverMade: ReadonlySet<string>;
}

// THE RULE, AND WHY IT IS THIS NARROW. Each of those keeps its Add: a card that over-predicts prints a line and never
// stops an act, and a card that guessed wrong stops one that was right.
export function conditionalResources(template: CfnObject, stack: ActStackSpec | undefined): ConditionalResources {
  const removed = new Set<string>();
  const neverMade = new Set<string>();
  const fixed = stack?.fixed ?? {};
  // An act that decides nothing decides nothing: the change list it had before this existed is the right one, and no
  // condition is evaluated on its behalf.
  if (Object.keys(fixed).length === 0) return { removed, neverMade };
  const supplied = new Set<string>([...(stack?.parameters ?? []).map((p) => p.name), ...(stack?.typed ?? [])]);
  const parameters = (template.Parameters ?? {}) as Record<string, Record<string, unknown>>;
  const byDefault = conditionStates(template);
  const underFixed = conditionStates(template, fixed);
  const declared = (template.Resources ?? {}) as Record<string, { Condition?: unknown }>;
  for (const [logicalId, resource] of Object.entries(declared)) {
    const condition = resource?.Condition;
    if (typeof condition !== "string") continue;
    const reads = conditionReads(template, condition);
    if (reads.readsMapping) continue;
    if ([...reads.refs].some((r) => r.startsWith("AWS::"))) continue;
    if (![...reads.refs].some((r) => Object.hasOwn(fixed, r))) continue;
    const guessed = [...reads.refs].some(
      (r) => !Object.hasOwn(fixed, r) && (supplied.has(r) || !Object.hasOwn(parameters[r] ?? {}, "Default")),
    );
    if (guessed) continue;
    if (underFixed[condition] === true) continue;
    if (byDefault[condition] === true) removed.add(logicalId);
    else neverMade.add(logicalId);
  }
  return { removed, neverMade };
}

function stackCost(
  name: PlanTemplateName,
  template: CfnObject,
  stack?: ActStackSpec,
  parameters: Record<string, string> = {},
  region: string = GLOBAL_REGION,
) {
  const rows = quotedRows(name, template, { ...parameters, ...stack?.fixed }, region);
  const prior = ACT_SPECS.find((act) => act.id === stack?.pricedBy)?.stack;
  const alreadyPriced = new Set(
    prior === undefined ? [] : quotedRows(name, template, { ...parameters, ...prior.fixed }, region).map((r) => r.name),
  );
  return quotedCost(rows.filter((r) => !alreadyPriced.has(r.name)));
}

// The disclosure a stack act carries, resource by resource.
export function disclosureFor(plan: TemplatePlan, template: CfnObject, stack?: ActStackSpec): CatalogueDisclosure {
  const notes = authoredNotes(template);
  const modifiesBy = new Map(authoredEntries(template, "modifies").map((m) => [m.resource, m.what]));
  const removesBy = new Map(authoredEntries(template, "removes").map((r) => [r.resource, r.what]));
  const { removed, neverMade } = conditionalResources(template, stack);
  // creates, modifies and retains all describe what the stack holds once this act has run, so a resource it deletes and
  // a resource it never makes belong under none of them.
  const resources = planResources(template, plan.template).filter(
    (r) => !removed.has(r.logicalId) && !neverMade.has(r.logicalId),
  );
  const creates: CatalogueDisclosure["creates"] = resources
    .filter((r) => !modifiesBy.has(r.logicalId))
    .map((r) => ({ logicalId: r.logicalId, type: r.type, name: "", sentence: noteFor(plan, notes, r) }));
  const modifies: CatalogueDisclosure["modifies"] = resources
    .filter((r) => modifiesBy.has(r.logicalId))
    .map((r) => ({
      logicalId: r.logicalId,
      what: r.logicalId,
      from: "whatever it is now",
      to: "what this template declares",
      sentence: sentence(modifiesBy.get(r.logicalId) ?? ""),
    }));
  const retains: CatalogueDisclosure["retains"] = resources
    .filter((r) => r.retains !== undefined)
    .map((r) => ({ logicalId: r.logicalId, type: r.type, name: "", why: r.retains as "DeletionPolicy" }));
  // What this act takes away, in the operator's words.
  const removes: CatalogueDisclosure["removes"] = planResources(template, plan.template)
    .filter((r) => removed.has(r.logicalId))
    .map((r) => {
      const what = removesBy.get(r.logicalId);
      if (what === undefined) {
        throw new PlanError(
          `${plan.template}: this step removes ${r.logicalId} and Metadata.Wardensec.Plan has no removes sentence for it, so the step summary would say a resource goes and not say what goes with it`,
        );
      }
      return { logicalId: r.logicalId, type: r.type, name: "", sentence: sentence(what) };
    });
  // WHAT A CHANGE ROW IS, AND WHAT IT IS NOT. A Remove is the one action a template alone cannot predict, because it
  // depends on what the act submits: see conditionalResources above.
  const replaces = stack?.replaces ?? {};
  const changes: CatalogueChange[] = [
    ...resources.map((r) => ({
      logicalId: r.logicalId,
      type: r.type,
      action: "Add" as const,
      ...(Object.hasOwn(replaces, r.logicalId) ? { replacement: true as const } : {}),
    })),
    ...removes.map((r) => ({ logicalId: r.logicalId, type: r.type, action: "Remove" as const })),
  ];
  const onFailure: string[] = [];
  for (const f of plan.failure) {
    onFailure.push(sentence(f.when));
    onFailure.push(sentence(f.leaves.length === 0 ? "it leaves nothing behind" : `it leaves ${f.leaves.join("; ")}`));
    onFailure.push(sentence(f.recovery));
  }
  const cost = stackCost(plan.template as PlanTemplateName, template, stack);
  return {
    creates,
    modifies,
    removes,
    retains,
    changes,
    cost,
    irreversible: [...Object.values(replaces).filter((w) => w !== ""), ...plan.irreversible].map(sentence).slice(0, 20),
    onFailure: onFailure.slice(0, 20),
    willNot: plan.willNot
      .filter((w) => w !== WILL_NOT_BANK.costsMoney || cost.length === 0)
      .map(sentence)
      .slice(0, 20),
    actions: STACK_ACT_ACTIONS,
    typicalMs: 0,
  };
}

// An act nobody's AWS session performs still has a card, and the card still has to say what it costs and what cannot be
// undone.
function handoffDisclosure(spec: ActSpec): CatalogueDisclosure {
  const actsInAws = (spec.actions?.length ?? 0) > 0;
  return {
    creates: [],
    modifies: [...(spec.modifies ?? [])],
    removes: [],
    retains: [],
    changes: [],
    cost: [],
    irreversible: [],
    onFailure: [
      actsInAws
        ? "Setup stops and prints the operation that could not be verified."
        : spec.kind === "handoff"
          ? "Nothing of Warden's runs here, so nothing of Warden's can fail here. What can go wrong is that it does not happen, which the row that verifies this step reads directly rather than assuming."
          : "Nothing here submits anything to AWS. If it does not work, the row that verifies this step says what it read and what it expected.",
    ],
    willNot: actsInAws
      ? []
      : [
          "run anything in your name",
          "hold a credential for the system this step touches",
          "record that this happened on anybody's say-so — the row that verifies it reads your environment",
        ],
    actions: spec.actions ?? [],
    typicalMs: spec.typicalMs,
  };
}

// A local act that creates stacks of its own (A02): what each of its templates creates unconditionally, priced and
// said resource by resource, as a stack act's card is. Its change rows stay empty: a local act submits no stack act,
// and AWS's own change list is printed before each of its change sets executes.
function performedDisclosure(spec: ActSpec, root: string): CatalogueDisclosure {
  const p = spec.performs;
  if (p === undefined) throw new PlanError(`${spec.id} performs nothing`);
  const resources = p.stacks.flatMap((s) => {
    const template = parseTemplate(readFileSync(resolve(root, `infra/cloudformation/${s.stack}.yaml`), "utf8"));
    const active =
      s.quote === undefined
        ? null
        : new Set(
            quotedRows(s.stack.slice("wardensec-".length) as PlanTemplateName, template, s.quote).map((r) => r.name),
          );
    return planResources(template, s.stack)
      .filter((r) =>
        active === null
          ? (template.Resources as Record<string, CfnObject>)[r.logicalId]?.Condition === undefined
          : active.has(r.logicalId),
      )
      .map((r) => {
        const resource = (template.Resources as Record<string, CfnObject>)[r.logicalId];
        const retention = (resource?.Properties as CfnObject | undefined)?.RetentionInDays;
        return {
          ...r,
          stack: s.stack,
          as: s.as,
          retention: r.type === "AWS::Logs::LogGroup" && typeof retention === "number" ? retention : undefined,
        };
      });
  });
  if (spec.id === "A02") {
    const base = p.stacks.find(({ stack }) => stack === "wardensec-base");
    if (base === undefined) throw new PlanError("A02 has no base template");
    const template = parseTemplate(readFileSync(resolve(root, `infra/cloudformation/${base.stack}.yaml`), "utf8"));
    const visible = new Set(["OwnVpc", "PublicZone"]);
    const first = planResources(template, base.stack)
      .filter(({ logicalId }) => visible.has(logicalId))
      .map((resource) => ({ ...resource, stack: base.stack, as: base.as, retention: undefined }));
    resources.unshift(...first);
  }
  const gateRetention = resources.find((r) => r.logicalId === "GateLogGroup")?.retention;
  return {
    creates: resources.map((r) => ({
      logicalId: r.logicalId,
      type: r.type,
      name: r.stack,
      sentence: `in ${r.stack}, ${r.as}`,
    })),
    modifies: [],
    removes: [],
    retains: resources
      .filter((r) => r.retains !== undefined)
      .map((r) => ({ logicalId: r.logicalId, type: r.type, name: r.stack, why: r.retains as "DeletionPolicy" })),
    changes: [],
    cost: quotedCost(
      p.stacks.flatMap(({ stack, quote }) =>
        quotedRows(
          stack.slice("wardensec-".length) as PlanTemplateName,
          parseTemplate(readFileSync(resolve(root, `infra/cloudformation/${stack}.yaml`), "utf8")),
          quote,
        ),
      ),
    ).map((line) =>
      line.what === "CloudWatch log groups" && gateRetention !== undefined
        ? { ...line, unit: `${line.unit} (gate logs kept for ${gateRetention} days)` }
        : line,
    ),
    irreversible: [...p.irreversible],
    onFailure: [...p.onFailure],
    willNot: [...p.willNot],
    actions: p.actions,
    typicalMs: spec.typicalMs,
  };
}

export interface BuildOptions {
  release: string;
  root?: string;
}

// The signed catalogue is the release CLI's source for offering EKS. While either shared-cluster
// hold (shared-network or controller-identity) remains open, this returns ["ecs"], blocking EKS until cleared.
// The deploy documents are generated from the tree, so one answer per root serves every catalogue built from it.
const hostingByRoot = new Map<string, CatalogueBody["hosting"]>();

export function releaseHosting(
  root: string,
  sharedClusterHolds: readonly ("shared-network" | "controller-identity")[],
): CatalogueBody["hosting"] {
  if (sharedClusterHolds.length > 0) return ["ecs"];
  const known = hostingByRoot.get(root);
  if (known !== undefined) return known;
  const hosting = eksHosting(root);
  hostingByRoot.set(root, hosting);
  return hosting;
}

function eksHosting(root: string): CatalogueBody["hosting"] {
  // Check every generated branch, including conditional statements, and verify the shipped bytes agree.
  const tagsAssociations = deployDocuments(root, "eks")
    .flat()
    .some(
      (statement) =>
        statement.Action.some((action) => glob(action, "eks:TagResource", true)) &&
        (statement.Resource === "*" ||
          statement.Resource.some((resource) => {
            if (typeof resource !== "string") return true;
            const arn = resource.replace(/\$\{[^}]+\}/g, "*").split(":");
            if (arn.length !== 6) return true;
            return (
              glob(arn[2] ?? "", "eks", true) && glob(arn[5]?.split("/")[0] ?? "", "podidentityassociation", false)
            );
          })),
    );
  if (tagsAssociations || deployPolicyIssues(root).length > 0) return ["ecs"];
  return ["ecs", "eks"];
}

// One build per root and release serves every caller in the process: the catalogue is derived only from the files
// under the root, which do not change under a running process, and the first build pays seconds of deploy-policy
// generation that tests asking again (a founded ledger and a whole setup walk build one each) would each pay inside
// their per-test timeouts. Callers get a clone, so one caller's edits never reach another's catalogue.
const catalogueByRootRelease = new Map<string, Catalogue>();

export function buildCatalogue(opts: BuildOptions): Catalogue {
  const key = `${opts.root ?? ROOT} ${opts.release}`;
  const known = catalogueByRootRelease.get(key);
  if (known !== undefined) return structuredClone(known);
  const built = buildCatalogueUncached(opts);
  catalogueByRootRelease.set(key, built);
  return structuredClone(built);
}

function buildCatalogueUncached(opts: BuildOptions): Catalogue {
  const root = opts.root ?? ROOT;
  const plans = new Map<PlanTemplateName, TemplatePlan>();
  for (const plan of planSet(root)) plans.set(plan.template as PlanTemplateName, plan);
  const templates = new Map<PlanTemplateName, CfnObject>();
  for (const spec of PLAN_TEMPLATES) {
    templates.set(spec.name, parseTemplate(readFileSync(resolve(root, spec.file), "utf8")));
  }

  const acts: CatalogueAct[] = ACT_SPECS.map((spec) => {
    if (spec.stack === undefined) {
      const act: CatalogueAct = {
        id: catalogueId(spec.id),
        title: spec.title,
        kind: spec.kind,
        purpose: spec.purpose,
        ...(spec.who === undefined ? {} : { who: spec.who }),
        ...(spec.cardNotes === undefined ? {} : { cardNotes: spec.cardNotes }),
        needs: spec.needs,
        because: spec.because,
        optional: spec.optional,
        verifiedBy: spec.verifiedBy,
        disclosure: spec.performs === undefined ? handoffDisclosure(spec) : performedDisclosure(spec, root),
      };
      if (spec.id === "A02") {
        const foundations = (spec.performs?.stacks ?? []).map(({ stack }) => ({
          name: stack.slice("wardensec-".length) as TemplateName,
          template: parseTemplate(readFileSync(resolve(root, `infra/cloudformation/${stack}.yaml`), "utf8")),
        }));
        const base = foundations.find((f) => f.name === "base");
        if (!base) throw new PlanError("The administrator price needs its base template");
        Object.assign(
          act,
          conditionalPrices(base.template, { region: "session" }, act.disclosure.cost, (parameters, region) =>
            quotedCost(
              foundations.flatMap((f) =>
                quotedRows(f.name, f.template, { ...parameters, DefendProduct: "watch" }, region),
              ),
            ),
          ),
        );
      }
      return act;
    }
    const plan = plans.get(spec.stack.template);
    const template = templates.get(spec.stack.template);
    if (plan === undefined || template === undefined) {
      throw new PlanError(`${spec.id} names the template ${spec.stack.template}, which PLAN_TEMPLATES does not carry`);
    }
    const file = releaseFileFor(plan);
    if (file === null) {
      throw new PlanError(
        `${spec.id} submits ${plan.file}, which this release does not publish. A step can only submit a URL in the release bucket, so a template outside RELEASE_FILES has to be a hand-off`,
      );
    }
    const disclosure = disclosureFor(plan, template, spec.stack);
    const planRules = { ...spec.stack.rendered };
    for (const name of [...ONE_SHOT, "SilenceCountsFrom"]) {
      const rule = spec.stack.defaulted?.[name];
      if (rule !== undefined) planRules[name] = rule;
    }
    return {
      ...conditionalPrices(template, spec.stack, disclosure.cost, (params, region) =>
        stackCost(plan.template as PlanTemplateName, template, spec.stack, params, region),
      ),
      id: spec.id,
      title: spec.title,
      kind: spec.kind,
      purpose: spec.purpose,
      ...(spec.who === undefined ? {} : { who: spec.who }),
      ...(spec.cardNotes === undefined ? {} : { cardNotes: spec.cardNotes }),
      stack: {
        nameKey: spec.stack.nameKey,
        templateFile: file,
        templateSha256: plan.templateSha256,
        region: spec.stack.region,
        capabilities: capabilitiesFor(template),
        parameters: [...spec.stack.parameters, ...keptParameters(spec.stack)],
        ...(spec.stack.typed === undefined ? {} : { typed: spec.stack.typed }),
        ...(spec.stack.fixed === undefined ? {} : { fixed: spec.stack.fixed }),
        ...derivedDefaults(spec.stack, template),
        ...(Object.keys(planRules).length ? { planRules } : {}),
        ...(spec.stack.noDryRun === undefined ? {} : { noDryRun: spec.stack.noDryRun }),
      },
      needs: spec.needs,
      because: spec.because,
      optional: spec.optional,
      verifiedBy: spec.verifiedBy,
      disclosure: { ...disclosure, typicalMs: spec.typicalMs },
    };
  });

  const body = {
    v: ACTS_VERSION,
    release: opts.release,
    hosting: releaseHosting(root, []),
    measured_timing: MEASURED_TIMING,
    acts: acts.map((act, index) => ({
      ...act,
      disclosure: {
        ...act.disclosure,
        actions: [
          ...new Map(
            [...act.disclosure.actions, ...(ACT_SPECS[index]?.actions ?? [])].map((pair) => [pair.join(":"), pair]),
          ).values(),
        ],
      },
    })),
  } satisfies CatalogueBody;
  return { ...body, sha256: actsSha256(body) };
}

/**
 * The approver-chosen parameters of a step: the ones it leaves to the template's default on a first install (its
 * `defaulted` table) that the class model calls `keeper`, less the one-shot ones. Each is read back from the step's own
 * stack on every later run (source `kept.<stack>.<name>`), so an update never resets what an approver chose; a first
 * install, with no stack to read, still leaves it to the template.
 */
export function keptParameters(stack: ActStackSpec): ActParameterSpec[] {
  const supplied = new Set(stack.parameters.map((p) => p.name));
  return Object.keys(stack.defaulted ?? {})
    .filter((name) => !supplied.has(name) && carriedOnUpdate(name))
    .sort()
    .map((name) => ({ name, from: keptSource(stack.nameKey, name) }));
}

export function derivedDefaults(stack: ActStackSpec, template: CfnObject): { defaults?: Record<string, string> } {
  const parameters = (template.Parameters ?? {}) as Record<string, { Default?: unknown }>;
  const out: Record<string, string> = {};
  for (const name of Object.keys(stack.defaulted ?? {}).sort()) {
    if (classify(name)?.class !== "derived") continue;
    const d = parameters[name]?.Default;
    if (typeof d === "string" || typeof d === "number" || typeof d === "boolean") out[name] = String(d);
  }
  return Object.keys(out).length === 0 ? {} : { defaults: out };
}

// ---- the gate ------------------------------------------------------------------------------------------------

// catalogueIssues refuses an act that omits a parameter with NO default, because AWS refuses the stack over one of
// those and the walk would meet it as CloudFormation's own error after an act id was typed.
function defaultedIssues(specs: readonly ActSpec[], root: string): string[] {
  const issues: string[] = [];
  const parametersOf = new Map<PlanTemplateName, Record<string, { Default?: unknown }>>();
  for (const t of PLAN_TEMPLATES) {
    const parsed = parseTemplate(readFileSync(resolve(root, t.file), "utf8"));
    parametersOf.set(t.name, (parsed.Parameters ?? {}) as Record<string, { Default?: unknown }>);
  }
  for (const spec of specs) {
    const stack = spec.stack;
    if (stack === undefined) continue;
    const parameters = parametersOf.get(stack.template);
    if (parameters === undefined) continue;
    const supplied = new Set<string>([
      ...stack.parameters.map((p) => p.name),
      ...(stack.typed ?? []),
      ...Object.keys(stack.fixed ?? {}),
    ]);
    const said = stack.defaulted ?? {};
    const rendered = stack.rendered ?? {};
    const left = Object.keys(parameters)
      .filter(
        (name) =>
          !supplied.has(name) && !Object.hasOwn(rendered, name) && Object.hasOwn(parameters[name] ?? {}, "Default"),
      )
      .sort();
    for (const name of left) {
      const why = (said[name] ?? "").trim();
      if (why === "") {
        issues.push(
          `${spec.id}: ${stack.template} declares ${name} with a Default and this step neither supplies it nor says why it means to leave it. CloudFormation applies the default on every run, including an update to a stack that holds another value, and says nothing — give it a source, or a sentence in defaulted`,
        );
      }
    }
    // A rendered parameter is the install service's on every plan: never supplied, never left to a default that the
    // step itself would send, and only a parameter the class model calls derived.
    for (const name of Object.keys(rendered).sort()) {
      if (!Object.hasOwn(parameters, name)) {
        issues.push(`${spec.id}: rendered names ${name}, which is not a parameter of ${stack.template}`);
      } else if (supplied.has(name) || Object.hasOwn(said, name)) {
        issues.push(
          `${spec.id}: ${name} is rendered by the install service and this step also supplies or defaults it`,
        );
      } else if (classify(name)?.class !== "derived") {
        issues.push(`${spec.id}: rendered names ${name}, which the class model does not call derived`);
      } else if ((rendered[name] ?? "").trim() === "") {
        issues.push(
          `${spec.id}: rendered names ${name} with no sentence saying from what the install service renders it`,
        );
      }
    }
    for (const name of Object.keys(said).sort()) {
      if (!Object.hasOwn(parameters, name)) {
        issues.push(`${spec.id}: defaulted names ${name}, which is not a parameter of ${stack.template}`);
      } else if (supplied.has(name)) {
        issues.push(
          `${spec.id}: defaulted says why ${name} is left to its default, and this step supplies a value for it — the sentence outlived the omission it described`,
        );
      } else if (!Object.hasOwn(parameters[name] ?? {}, "Default")) {
        issues.push(
          `${spec.id}: defaulted names ${name}, which ${stack.template} declares with no Default — AWS refuses the stack without it, so it cannot be left out`,
        );
      }
    }
  }
  return issues;
}

// Every way the catalogue can be wrong, as sentences.
export function catalogueIssues(catalogue: Catalogue, root = ROOT, specs: readonly ActSpec[] = ACT_SPECS): string[] {
  const issues: string[] = [...defaultedIssues(specs, root)];
  // Every parameter an act declares must be a parameter of the template it submits.
  const declared = new Map<string, { all: ReadonlySet<string>; required: ReadonlySet<string> }>();
  for (const spec of PLAN_TEMPLATES) {
    const parsed = parseTemplate(readFileSync(resolve(root, spec.file), "utf8"));
    const params = (parsed.Parameters ?? {}) as Record<string, { Default?: unknown }>;
    // A parameter with no Default is one AWS will refuse the stack without.
    const required = Object.keys(params).filter((k) => !Object.hasOwn(params[k] ?? {}, "Default"));
    // Keyed by the file the release publishes, which is what a catalogue act records.
    declared.set(spec.file.split("/").pop() ?? spec.file, {
      all: new Set(Object.keys(params)),
      required: new Set(required),
    });
  }
  for (const act of catalogue.acts) {
    const template = act.stack?.templateFile;
    if (template === undefined) continue;
    const names = declared.get(template);
    if (names === undefined) continue;
    const supplied = new Set<string>([
      ...(act.stack?.parameters ?? []).map((p) => p.name),
      ...(act.stack?.typed ?? []),
      ...Object.keys(act.stack?.fixed ?? {}),
      ...Object.keys(act.stack?.defaults ?? {}),
    ]);
    for (const name of supplied) {
      if (!names.all.has(name)) {
        issues.push(
          `${act.id}: parameter ${name} is not a parameter of ${template} — the step and the template disagree`,
        );
      }
    }
    for (const name of [...names.required].sort()) {
      if (!supplied.has(name)) {
        issues.push(
          `${act.id}: ${template} requires ${name} and this step supplies no source for it — setup would stop at AWS's own refusal, after a step id was typed`,
        );
      }
    }
  }
  const ids = catalogue.acts.map((a) => a.id);
  const seen = new Set<string>();
  const built = ACT_RECORD.filter((e) => e.status !== "reserved");
  for (const entry of built) {
    if (!ids.includes(entry.id)) issues.push(`${entry.id} ${entry.title} is in the catalog of record and not built`);
  }
  let cursor = -1;
  for (const [index, act] of catalogue.acts.entries()) {
    if (seen.has(act.id)) issues.push(`${act.id} appears twice`);
    seen.add(act.id);
    const at = ACT_RECORD.findIndex((e) => e.id === act.id);
    const entry = ACT_RECORD[at];
    if (entry === undefined) issues.push(`${act.id} is not an id of the catalog of record`);
    else if (entry.status === "reserved") issues.push(`${act.id} is reserved: ${entry.why}`);
    else {
      if (at < cursor) issues.push(`${act.id} is out of the record's order`);
      cursor = Math.max(cursor, at);
      if (entry.title !== act.title)
        issues.push(`${act.id} is titled "${act.title}"; the record calls it "${entry.title}"`);
    }
    if (act.id.endsWith("b")) {
      const before = catalogue.acts[index - 1]?.id;
      if (before === undefined || act.id !== `${before}b`) {
        issues.push(`${act.id} is not straight after ${act.id.slice(0, -1)}; a second step follows its first`);
      }
    }
    for (const note of act.cardNotes ?? []) {
      if (note.trim() === "" || note.length > 400)
        issues.push(`${act.id}: a step summary note is not one sentence of at most 400 characters`);
    }
    if ((act.cardNotes?.length ?? 0) > 4) issues.push(`${act.id}: more than four step summary notes`);
    const spec = specs.find((s) => catalogueId(s.id) === act.id);
    const pricedBy = spec?.stack?.pricedBy;
    if (pricedBy !== undefined) {
      const earlier = catalogue.acts.slice(0, index).find((a) => a.id === pricedBy);
      if (earlier?.stack?.templateFile !== act.stack?.templateFile || earlier?.stack?.nameKey !== act.stack?.nameKey)
        issues.push(`${act.id} is priced by ${pricedBy}, which is not an earlier step submitting the same stack`);
    }
    for (const id of Object.keys(spec?.stack?.replaces ?? {})) {
      if (!act.disclosure.changes.some((c) => c.logicalId === id && c.replacement === true)) {
        issues.push(`${act.id} replaces ${id}, which its template does not make`);
      }
    }
    if (act.needs.length !== act.because.length) {
      issues.push(`${act.id}: ${act.needs.length} ordering edge(s) and ${act.because.length} reason(s) for them`);
    }
    for (const need of act.needs) {
      if (!ids.includes(need)) issues.push(`${act.id} needs ${need}, which is not a step`);
      else if (ids.indexOf(need) > index) issues.push(`${act.id} needs ${need}, which comes after it`);
    }
    if ((act.stack?.parameters ?? []).some((p) => p.from === "installId") && !act.needs.includes("A02")) {
      issues.push(`${act.id} reads the install id, which only A02 draws, and does not need A02`);
    }
    // R0 is setup mode's own verifier and is deliberately not a checklist row: it reads the release bucket, which the
    // hosted page holds no s3:GetObject to do, and it answers before there is a front door to read a row through.
    if (
      act.verifiedBy !== SETUP_ROW &&
      act.verifiedBy !== PREFLIGHT_ROW &&
      act.verifiedBy !== BOOTSTRAP_ROW &&
      act.verifiedBy !== STOCK_ROW &&
      act.verifiedBy !== GATE_HUB_ROW &&
      !(act.id === "A10b" && act.verifiedBy === EDGE_PROTECTION_ROW) &&
      !INSTALL_ROWS.some((r) => r.id === act.verifiedBy)
    ) {
      issues.push(`${act.id} is verified by ${act.verifiedBy}, which is not a checklist row`);
    }
    for (const p of act.stack?.parameters ?? []) {
      if (!isParameterSource(p.from)) {
        issues.push(`${act.id}: parameter ${p.name} comes from ${p.from}, ${NOT_A_SOURCE}`);
      }
    }
  }

  // A row nothing names, and no named row needs, is a check the walk never reaches.
  const reached = new Set<string>(catalogue.acts.map((a) => a.verifiedBy));
  for (const id of reached) for (const need of INSTALL_ROWS.find((r) => r.id === id)?.needs ?? []) reached.add(need);
  for (const row of INSTALL_ROWS) {
    if (!reached.has(row.id)) {
      issues.push(`${row.id} verifies no step: nothing in setup would ever make it green`);
    }
  }

  // THE GATE src/setup/act.ts promises.
  const published = new Map<string, Set<string>>();
  for (const act of catalogue.acts) {
    const file = act.stack?.templateFile;
    if (file === undefined) continue;
    const said = published.get(file) ?? new Set<string>();
    for (const c of act.disclosure.creates) if (c.sentence.trim() !== "") said.add(c.type);
    for (const m of act.disclosure.modifies) {
      const type = act.disclosure.changes.find((ch) => ch.logicalId === m.logicalId)?.type;
      if (type !== undefined && m.sentence.trim() !== "") said.add(type);
    }
    published.set(file, said);
  }
  for (const plan of planSet(root)) {
    const file = releaseFileFor(plan);
    if (file === null) {
      // wardensec-member.yaml is the one template on an install path that no release publishes, so no act can submit
      // it.
      continue;
    }
    const said = published.get(file);
    if (said === undefined) {
      issues.push(`${file} is published by this release and no step submits it`);
      continue;
    }
    const declared = new Set(
      planResources(parseTemplate(readFileSync(resolve(root, plan.file), "utf8"))).map((r) => r.type),
    );
    for (const type of [...declared].sort()) {
      if (!said.has(type)) issues.push(`${file} declares ${type} and no step says a sentence about it`);
    }
  }
  return issues;
}

export const AREA_INDEX = {
  area: "Setup's step specifications, one file per step.",
  short: "Setup step specifications",
  tests: "`tools/acts.test.ts` and beside the code",
  site: { label: "install", path: "install" },
} as const;
