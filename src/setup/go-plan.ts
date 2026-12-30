import { admissionParameter } from "../install/cidr-patterns.js";
import type { DnsCutEvidence } from "../install/dns-cut.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { networkRoundTripMs } from "../install/network-profile.js";
import { GLOBAL_REGION, type JsonValue, type Sha256Hex } from "../model/primitives.js";
import { canonicalHash } from "../normalise/canonical.js";
import { type Act, costPerMonth, monthlyPlanCost, regionCost } from "./act.js";
import { ECS_CLOSE } from "./act-record.js";
import type { Answers } from "./answers.js";
import type { RegionalAuditIntent } from "./audit-regions.js";
import type { BoundCatalogue } from "./catalogue.js";
import { plannedSignedKey, plannedSignedSha256 } from "./code-signing.js";
import type { EksReaderPlanRow } from "./eks-reader-plan.js";
import { administratorCost, computedValues, derivationRule, ECS_RULES } from "./go-rules.js";
import { ECS_IN_PLACE_OF, type HostingKind } from "./hosting-view.js";
import type { SetupChartObject } from "./kube-apply.js";
import type { EmbeddedNetworkReceipt } from "./network/administrator.js";
import { HELD_PLAN, sharedStackAct } from "./plan.js";
import {
  actStepBudget,
  ECS_CLOSE_WORK_MS,
  SETUP_PROPOSAL_ESTIMATE_MS,
  WINDOW_CLOSE_BUDGET_MS,
} from "./session-budget.js";
import { type ParameterSource, parseKeptSource } from "./sources.js";
import { actionNames, CLOSE_ACTIONS, PAIRING_ACTIONS } from "./step-actions.js";
import type { TemplateResource } from "./template-intent.js";
import { parametersFor, savedAdmissionAnswer } from "./walk.js";

export const GO_ACTS = ["A02", "A03", "A05", "A06", "A06c", "A07", "A08", "A09", "A10", "A10b", "A11"] as const;
export const CLOSE = "A11 close";
export const GO_RESUME_EXIT = 75;

export interface PlanAct {
  readonly deploy_window?: typeof HELD_PLAN;
  readonly id: string;
  readonly title: string;
  readonly actions?: readonly string[];
  readonly does: "stack" | "performed" | "delegation" | "close";
  readonly stack?: string;
  readonly region?: string;
  readonly template_sha256?: string;
  readonly committed: Readonly<Record<string, string>>;
  readonly derived: readonly { readonly name: string; readonly source?: string; readonly rule: string }[];
  readonly irreversible: readonly string[];
  readonly inventory?: readonly string[];
  readonly resourceIds?: readonly string[];
  readonly creation?: readonly TemplateResource[];
  readonly chart?: readonly SetupChartObject[];
  readonly addsToExistingStack?: true;
  readonly usd_per_month: number;
  readonly cost_incomplete?: true;
  readonly audit_forwarder?: {
    readonly logical_id: "HubTrailGlobalAudit";
    readonly resource_type: "AWS::Events::Rule";
    readonly rule_name: "wardensec-trail-hub-global-audit";
    readonly region: string;
    readonly target: { readonly id: "hub"; readonly arn: string; readonly role_arn: string };
  };
}

export interface WholePlan {
  readonly baselineSha256?: string;
  readonly v: 1;
  readonly estimate_minutes?: number;
  readonly supplied_roles_sha256?: string;
  readonly release: string;
  readonly release_sha256: string;
  readonly acts_sha256: string;
  readonly account: string;
  readonly region: string;
  readonly watch_scope: Answers["watchScope"];
  readonly organization_id: string;
  /** The account's organization identity, carried separately from the Watch scope's organization. */
  readonly organization_identity_id?: string;
  readonly setup_license?: { readonly key: string; readonly sha256: string };
  readonly acts: readonly PlanAct[];
  readonly first_signature_actions?: readonly string[];
  readonly foundation_default_bus_rules?: number;
  readonly eksReaders?: readonly EksReaderPlanRow[];
  readonly eksReaderInstallId?: string;
  readonly eksReaderProofSha256?: string;
  readonly eksReaderReceiptPending?: true;
  readonly regional_audit?: RegionalAuditIntent;
  readonly usd_per_month: number;
  readonly cost_incomplete?: true;
  /** EKS: the sha256 of the cluster access manifest the cluster holds, read back before approval. */
  readonly eks_access_sha256?: string;
  readonly eks_controller?: { readonly namespace: string; readonly name: string; readonly cluster_arn: string };
  readonly embedded_network?: EmbeddedNetworkReceipt;
  readonly eks_target_prefix?: string;
}

/** Partial or older disclosures cannot authorize carrying a live lease between steps. */
export function approvesSharedWindow(plan: WholePlan) {
  return (
    plan.acts.some((act) => act.deploy_window === HELD_PLAN) &&
    plan.acts.every((act) => {
      if (["A03", "A09", "A11", "A11r"].includes(act.id)) return act.deploy_window === undefined;
      return (
        act.deploy_window === HELD_PLAN &&
        (sharedStackAct(act.id) || ["A02", "A06c", CLOSE, ECS_CLOSE].includes(act.id))
      );
    })
  );
}

export const wholePlanSha256 = (plan: WholePlan): Sha256Hex => canonicalHash(plan as unknown as JsonValue);

export { ECS_CLOSE };

export interface PlanInput {
  readonly releaseBackedWindow?: boolean;
  readonly pairing?: boolean;
  readonly hosting?: HostingKind;
  readonly catalogue: BoundCatalogue;
  readonly answers: Answers;
  readonly organizationId: string;
  readonly organizationIdentityId?: string;
  readonly capabilitiesSha256: string;
  readonly account: string;
  readonly region: string;
  readonly partition?: string;
  readonly regionalAudit?: RegionalAuditIntent;
  readonly releaseSha256: string;
  /** The verified release's SHA-256 for wardensec-signer.zip (signerZipOf); null when it lists none. */
  readonly signerZipSha256?: string | null;
  readonly commitment: string | null;
  readonly typed: Readonly<Record<string, string>>;
  readonly observed?: ReadonlyMap<ParameterSource, string>;
  readonly performed: Readonly<Record<string, Readonly<Record<string, string>>>>;
  readonly inventory?: Readonly<Record<string, readonly string[]>>;
  readonly resourceIds?: Readonly<Record<string, readonly string[]>>;
  readonly foundationDefaultBusRules?: number | undefined;
  readonly performedDerived: Readonly<Record<string, readonly { name: string; rule: string }[]>>;
  readonly dnsCut?: DnsCutEvidence | undefined;
}

const SIGNER_ZIP = "wardensec-signer.zip";
const HEX64 = /^[0-9a-f]{64}$/;

/** The digest the verified release lists for the signer zip, which A10's signed key and digest are planned from. */
export function signerZipOf(verified: {
  readonly text: { readonly files: readonly { name: string; sha256: string }[] };
}): string | null {
  const listed = verified.text.files.find((f) => f.name === SIGNER_ZIP)?.sha256;
  return listed !== undefined && HEX64.test(listed) ? listed : null;
}

export function typedFor(
  catalogue: BoundCatalogue,
  id: string,
  typed: Readonly<Record<string, string>>,
): Record<string, string> {
  const names = new Set([
    ...(catalogue.parameters.get(id) ?? []).map((p) => p.name),
    ...(catalogue.typed.get(id) ?? []),
  ]);
  return Object.fromEntries(Object.entries(typed).filter(([name]) => names.has(name)));
}

/** "<step> <name>" of every committed value that a --parameter set, for the summary to show as set. */
export function typedKeys(
  catalogue: BoundCatalogue,
  plan: WholePlan,
  typed: Readonly<Record<string, string>>,
): ReadonlySet<string> {
  return new Set(
    plan.acts.flatMap((a) =>
      Object.keys(typedFor(catalogue, a.id, typed))
        .filter((name) => Object.hasOwn(a.committed, name))
        .map((name) => `${a.id} ${name}`),
    ),
  );
}

function stackAct(input: PlanInput, act: Act): PlanAct {
  const { catalogue, answers } = input;
  const template = catalogue.templates.get(act.id);
  const mapped = catalogue.parameters.get(act.id) ?? [];
  const commitment = mapped.find((p) => p.from === "genesisCommitment");
  const extra = {
    ...typedFor(catalogue, act.id, input.typed),
    ...(commitment === undefined || input.commitment === null ? {} : { [commitment.name]: input.commitment }),
  };
  const computed = computedValues(answers, input.region, input.hosting);
  const resolution =
    input.observed === undefined
      ? computed
      : {
          ...computed,
          values: new Map([...computed.values, ...input.observed]),
        };
  const committed = parametersFor({
    catalogue,
    act,
    answers,
    capabilitiesSha256: input.capabilitiesSha256,
    resolution,
    extra,
  });
  // A10's signer key and digest exist only once a signing job has run; the plan commits what is fixed before it, the
  // values planned from the release's zip digest, and `do` holds the signing to them (dispatch.ts settleSigner).
  if (act.id === "A06" && input.regionalAudit !== undefined) {
    committed.RegionalAuditRegions = input.regionalAudit.regions.map((row) => row.region).join(",");
    committed.RegionalAuditOptOut = input.regionalAudit.opted_out.join(",");
  }
  const zip = input.signerZipSha256 ?? null;
  if (zip !== null) {
    for (const p of mapped) {
      if (p.from === "signerSignedKey") committed[p.name] = plannedSignedKey(SIGNER_ZIP, zip);
      if (p.from === "signerCodeSha256") committed[p.name] = plannedSignedSha256(SIGNER_ZIP, zip);
    }
  }
  const rules = template?.planRules ?? {};
  // The gate owns these template defaults (for example, the hub's start of silence).
  for (const name of Object.keys(rules)) {
    if (Object.hasOwn(catalogue.defaults.get(act.id) ?? {}, name) && !Object.hasOwn(extra, name))
      delete committed[name];
  }
  for (const p of mapped) {
    const kept = parseKeptSource(p.from);
    if (kept === null || Object.hasOwn(extra, p.name) || savedAdmissionAnswer(p.from, answers) !== undefined) continue;
    if (kept.stack === "edge" && admissionParameter(kept.parameter) && input.observed?.has(p.from)) continue;
    delete committed[p.name];
  }
  const derived = mapped
    .filter((p) => !(p.name in committed))
    .map((p) => ({
      name: p.name,
      source: p.from,
      rule: (input.hosting === "ecs" ? ECS_RULES[p.from] : undefined) ?? derivationRule(p.from, answers),
    }));
  const allRules = [
    ...derived,
    ...Object.entries(rules)
      .filter(([name]) => !Object.hasOwn(committed, name))
      .map(([name, rule]) => ({ name, rule })),
  ].sort((a, b) => a.name.localeCompare(b.name));
  const partition = input.partition ?? "aws";
  const auditForwarder: PlanAct["audit_forwarder"] =
    act.id === "A07" &&
    committed.HubRegion &&
    (committed.GlobalRegion ?? catalogue.defaults.get(act.id)?.GlobalRegion) === GLOBAL_REGION &&
    committed.HubRegion !== GLOBAL_REGION
      ? {
          logical_id: "HubTrailGlobalAudit",
          resource_type: "AWS::Events::Rule",
          rule_name: "wardensec-trail-hub-global-audit",
          region: GLOBAL_REGION,
          target: {
            id: "hub",
            arn: `arn:${partition}:events:${committed.HubRegion}:${input.account}:event-bus/wardensec-trail`,
            role_arn: `arn:${partition}:iam::${input.account}:role/Wardensec-Trail-Forward`,
          },
        }
      : undefined;
  // Bind the quote to the same resolved parameters as the approval, including a count supplied for this step.
  const cost =
    committed.NodeCount === undefined
      ? act.disclosure.cost
      : act.disclosure.cost.map((line) => regionCost(line, act.stack?.region ?? input.region, committed.NodeCount));
  return {
    id: act.id,
    title: act.title,
    does: "stack",
    ...(input.releaseBackedWindow && sharedStackAct(act.id) ? { deploy_window: HELD_PLAN } : {}),
    ...(act.stack === undefined ? {} : { stack: act.stack.name, region: act.stack.region }),
    ...(template === undefined ? {} : { template_sha256: template.sha256 }),
    committed,
    ...(auditForwarder === undefined ? {} : { audit_forwarder: auditForwarder }),
    derived: allRules,
    irreversible: [...act.disclosure.irreversible],
    usd_per_month: costPerMonth({ cost }),
    ...(cost.some((line) => line.kind === "quoted" && line.incomplete) ? { cost_incomplete: true as const } : {}),
  };
}

const goActOrder = (hosting?: HostingKind) =>
  hosting === "ecs" ? GO_ACTS.map((id) => ECS_IN_PLACE_OF[id] ?? id) : GO_ACTS;

export function buildWholePlan(input: PlanInput): WholePlan {
  const acts: PlanAct[] = [];
  const bound = new Map(input.catalogue.acts.map((a) => [a.id, a]));
  for (const id of goActOrder(input.hosting)) {
    const act = bound.get(id);
    if (act === undefined) continue;
    if (id === "A09") {
      acts.push({
        id,
        title: act.title,
        does: "delegation",
        committed: {
          whereDnsLives: input.answers.whereDnsLives,
          zone: input.answers.zone,
          ...(input.answers.whereDnsLives === "elsewhere" ? { nsTtlSeconds: String(DELEGATION_TTL_SECONDS) } : {}),
          ...(input.dnsCut === undefined
            ? {}
            : {
                closestParentCut: input.dnsCut.cutZone,
                delegationState: input.dnsCut.delegationState,
                ...(input.dnsCut.parentZoneId === null ? {} : { parentZoneId: input.dnsCut.parentZoneId }),
                ...(input.dnsCut.observedTtl === null ? {} : { observedTtlSeconds: String(input.dnsCut.observedTtl) }),
              }),
        },
        derived: [
          {
            name: "NameServers",
            rule:
              input.answers.whereDnsLives === "elsewhere"
                ? "the four name servers of the zone A02 creates. Setup prints them once and waits for public DNS to delegate"
                : "none: Route 53 in this account already serves the name",
          },
        ],
        irreversible: [],
        usd_per_month: 0,
      });
      continue;
    }
    if (act.stack !== undefined) {
      acts.push(stackAct(input, act));
      continue;
    }
    acts.push({
      id,
      title: act.title,
      does: "performed",
      ...(input.releaseBackedWindow && (id === "A02" || id === "A06c") ? { deploy_window: HELD_PLAN } : {}),
      committed: { ...(input.performed[id] ?? {}) },
      derived: [...(input.performedDerived[id] ?? [])],
      irreversible: [...act.disclosure.irreversible],
      ...(input.inventory?.[id] === undefined ? {} : { inventory: input.inventory[id] }),
      ...(input.resourceIds?.[id] === undefined ? {} : { resourceIds: input.resourceIds[id] }),
      usd_per_month:
        costPerMonth(act.disclosure) +
        (id === "A02" ? (administratorCost(input.region, input.performed[id] ?? {}) ?? 0) : 0),
      ...((id === "A02" && administratorCost(input.region, input.performed[id] ?? {}) === null) ||
      act.disclosure.cost.some((line) => line.kind === "quoted" && line.incomplete)
        ? { cost_incomplete: true as const }
        : {}),
    });
  }
  const firstSignature = bound.get("A13")?.disclosure.actions;
  const deploy = bound.get(input.hosting === "ecs" ? "A11e" : "A11");
  if (deploy !== undefined) {
    acts.push({
      id: input.hosting === "ecs" ? ECS_CLOSE : CLOSE,
      title:
        (input.hosting === "ecs" ? input.catalogue.ecsClose?.title : undefined) ??
        "Close the install service's bootstrap window",
      does: "close",
      ...(input.releaseBackedWindow ? { deploy_window: HELD_PLAN } : {}),
      committed: { stack: "wardensec-gate", ...(input.performed[CLOSE] ?? {}) },
      derived: input.performedDerived[CLOSE] ?? [],
      irreversible: [],
      usd_per_month: 0,
    });
  }
  return {
    v: 1,
    release: input.catalogue.release,
    release_sha256: input.releaseSha256,
    acts_sha256: input.catalogue.sha256,
    account: input.account,
    region: input.region,
    watch_scope: input.answers.watchScope,
    organization_id: input.organizationId,
    ...(input.organizationIdentityId === undefined || input.organizationIdentityId === input.organizationId
      ? {}
      : { organization_identity_id: input.organizationIdentityId }),
    acts: acts.map((step) => {
      const pairs = step.does === "close" ? CLOSE_ACTIONS : bound.get(step.id)?.disclosure.actions;
      return pairs?.length ? { ...step, actions: actionNames(pairs) } : step;
    }),
    ...(input.foundationDefaultBusRules === undefined
      ? {}
      : { foundation_default_bus_rules: input.foundationDefaultBusRules }),
    ...(input.pairing
      ? { first_signature_actions: actionNames(firstSignature?.length ? firstSignature : PAIRING_ACTIONS) }
      : {}),
    ...(acts.some((act) => act.cost_incomplete) ? { cost_incomplete: true as const } : {}),
    ...(input.regionalAudit === undefined ? {} : { regional_audit: input.regionalAudit }),
    usd_per_month: monthlyPlanCost(acts.map((a) => ({ id: a.id, stack: a.stack, usd: a.usd_per_month }))),
  };
}

export function setupTimes(catalogue: BoundCatalogue, hosting: HostingKind) {
  const times = new Map(catalogue.acts.map((act) => [act.id, act.disclosure.typicalMs]));
  if (hosting === "ecs") {
    // The original catalogue bundled proposal and two closes into the work field.
    const legacy = SETUP_PROPOSAL_ESTIMATE_MS + 2 * WINDOW_CLOSE_BUDGET_MS;
    const work = catalogue.ecsClose?.disclosure.typicalMs;
    times.set(ECS_CLOSE, !work || work === legacy ? ECS_CLOSE_WORK_MS : work);
  }
  return times;
}

// The two measured installs each took about half the sum of the individual step estimates. DNS
// delegation depends on the operator and is shown separately. Round up to a whole minute.
export function installEstimateMinutes(
  hosting: HostingKind,
  typicalMs: ReadonlyMap<string, number>,
  rttMs = networkRoundTripMs(),
): number {
  const work = goActOrder(hosting).reduce((ms, id) => ms + (id === "A09" ? 0 : (typicalMs.get(id) ?? 0)), 0);
  // The source can renew between steps, but it must fit the entire close in one session.
  const duration = typicalMs.get(hosting === "ecs" ? ECS_CLOSE : CLOSE) ?? 0;
  const budget = actStepBudget({ id: ECS_CLOSE }, duration, false, rttMs);
  const close = hosting === "ecs" && duration ? budget.workMs + budget.closeMs : duration;
  return Math.ceil(Math.max((work + close) / 2, close) / 60_000);
}
