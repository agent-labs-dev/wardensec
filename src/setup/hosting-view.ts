import { DEFEND_CLUSTER_NETWORK } from "../install/defend-network.js";
import { releaseCommand } from "../release/command.js";
import { type CostLine, regionCost } from "./act.js";
import { ACT } from "./act-record.js";
import { ANSWERS_VERSION, type Answers, type AnswersRead, flagFor } from "./answers.js";
import { type BoundCatalogue, priceProfile, type QuoteDns } from "./catalogue.js";
import { HostingAnswers } from "./hosting.js";

// One catalogue, two walks. A release carries every act; which of them an install walks depends on where Warden runs.
// On ECS, A05e and A11e stand in for A05 and A11 (the cluster and the chart), and A17c, Defend inside each cluster, is
// not offered: Warden runs in no cluster. On EKS neither `e` act is offered. Every other act is the same act on both.

export type HostingKind = "eks" | "ecs";

export const EKS_BOOTSTRAP_ACCESS =
  "HandsAccessEntry maps the executor to wardensec-gate without an EKS access policy. Its cluster rights are the Warden namespace, named roles, bindings and admission policies that a cluster administrator applies before approval.";

export const EKS_SHARED_ADMISSION = [
  "The cluster’s own API server evaluates shared rules within its evaluation budget, with no call to Warden. An evaluation error admits the request under this policy, and Warden reports the observed cause as a gap.",
  "The administrator owns wardensec-guard-shared and its binding. Outside Warden they protect Warden grants, identities, secret paths and target groups, prevent the console from starting workloads, and protect the self-test namespace.",
  "The administrator’s other bindings limit the workload, image and connection guards to namespaced requests in wardensec. Shared protection changes require a separately reviewed manifest and approved hash.",
];
/** The acts ECS walks in place of an EKS act, by the act they replace. */
export const ECS_IN_PLACE_OF: Readonly<Record<string, string>> = Object.freeze({
  [ACT.cluster]: ACT.ecsNetwork,
  [ACT.deploy]: ACT.ecsDeploy,
});

/** Acts never offered on ECS beyond the two replaced: Defend in each cluster needs a cluster. */
export const ECS_NOT_OFFERED: readonly string[] = Object.freeze([ACT.defendClusters]);

const ECS_ONLY: ReadonlySet<string> = new Set([...Object.values(ECS_IN_PLACE_OF), "A11e close"]);
const ECS_DROPPED: ReadonlySet<string> = new Set([...Object.keys(ECS_IN_PLACE_OF), ...ECS_NOT_OFFERED]);

/** Whether an install with this hosting walks this act. */
export function offeredOn(hosting: HostingKind, id: string): boolean {
  return hosting === "ecs" ? !ECS_DROPPED.has(id) : !ECS_ONLY.has(id);
}

/**
 * The catalogue an install with this hosting walks: the acts it is offered, in the release's order, each needing the
 * act that stands in for what it needs on EKS. The ECS Defend act also drops the cluster network inputs and changes.
 */
export function catalogueFor(
  catalogue: BoundCatalogue,
  hosting: HostingKind,
  dns: QuoteDns = "elsewhere",
  reuseEndpoints = false,
  installRegion?: string,
  footprint: "standard" | "small" = "standard",
  nodeCount?: string,
): BoundCatalogue {
  const defendCosts = new Map<string, CostLine[]>();
  const enclaveOnly = ({ logicalId }: { logicalId: string }) =>
    !/^(HubPeering|(?:Cluster|Return)Route[1-4])$/.test(logicalId);
  const acts = catalogue.acts
    .filter((act) => offeredOn(hosting, act.id))
    .map((original) => {
      const variants = catalogue.costVariants?.get(original.id) ?? [];
      const selected = (defend: boolean) =>
        variants.find((v) =>
          v.profiles.includes(
            priceProfile(hosting, dns, defend, original.stack?.region ?? "", reuseEndpoints, footprint),
          ),
        )?.cost ?? original.disclosure.cost;
      const region = installRegion === undefined ? undefined : (original.stack?.region ?? installRegion);
      const regional = (lines: CostLine[]) =>
        region === undefined
          ? lines
          : lines.map((line) => regionCost(line, region, original.id === ACT.cluster ? nodeCount : undefined));
      const watch = regional(selected(false));
      const on = regional(selected(true));
      if (on !== watch) defendCosts.set(original.id, on);
      const cost = original.id === ACT.defend ? on : watch;
      const creates =
        original.id === ACT.bootstrap
          ? original.disclosure.creates.filter(
              ({ logicalId }) =>
                (logicalId !== "OwnVpc" || hosting === "ecs") && (logicalId !== "PublicZone" || dns === "elsewhere"),
            )
          : original.disclosure.creates;
      const retains =
        original.id === ACT.bootstrap && dns === "route53-here"
          ? original.disclosure.retains.filter(({ logicalId }) => logicalId !== "PublicZone")
          : original.disclosure.retains;
      const modifies =
        hosting === "ecs" && original.id === ACT.gateLearnsHub
          ? original.disclosure.modifies.filter(({ logicalId }) => logicalId !== "NodeRoleArn")
          : original.disclosure.modifies;
      const act =
        cost === original.disclosure.cost &&
        modifies === original.disclosure.modifies &&
        creates === original.disclosure.creates &&
        retains === original.disclosure.retains
          ? original
          : { ...original, disclosure: { ...original.disclosure, cost, creates, modifies, retains } };
      if (hosting !== "ecs") return act;
      const needs = act.needs
        .map((need) => ECS_IN_PLACE_OF[need] ?? need)
        .filter((need, at, all) => !ECS_DROPPED.has(need) && all.indexOf(need) === at);
      if (act.id === ACT.defend) {
        const { disclosure } = act;
        return {
          ...act,
          needs,
          disclosure: {
            ...disclosure,
            creates: disclosure.creates.filter(enclaveOnly),
            changes: disclosure.changes.filter(enclaveOnly),
          },
        };
      }
      return needs.length === act.needs.length && needs.every((n, i) => n === act.needs[i]) ? act : { ...act, needs };
    });
  const priced = installRegion === undefined ? {} : { priceRegion: installRegion };
  if (hosting !== "ecs") return { ...catalogue, ...priced, defendCosts, acts };
  const parameters = new Map(catalogue.parameters);
  const defend = parameters.get(ACT.defend);
  if (defend !== undefined)
    parameters.set(
      ACT.defend,
      defend.filter((p) => !DEFEND_CLUSTER_NETWORK.has(p.name)),
    );
  return { ...catalogue, ...priced, defendCosts, acts, parameters };
}

/**
 * The answers an ECS walk acts on, in the answer file's own shape: the saved ECS answers with an empty cluster, since
 * Warden runs in no EKS cluster. The hub reads that empty name as its ECS branch; no EKS read is made from it.
 */
export function ecsWalkAnswers(raw: Readonly<Record<string, unknown>> | undefined, release?: string): AnswersRead {
  const parsed = HostingAnswers.safeParse(raw);
  if (raw === undefined) return { ok: false, reason: "absent" };
  if (!parsed.success || parsed.data.hosting !== "ecs") {
    return {
      ok: false,
      reason: "invalid",
      message: `The ECS answer file is invalid. Fix it with \`${releaseCommand("setup", "answers", ["--hosting", "ecs"], release)}\` and the required answer flags.`,
    };
  }
  const { hosting: _hosting, v: _v, whereDnsLives, ...rest } = parsed.data;
  if (whereDnsLives === undefined) {
    return {
      ok: false,
      reason: "invalid",
      message: `The ECS answer file does not say where DNS for ${rest.zone} is served. Add it with \`${releaseCommand("setup", "answers", ["--hosting", "ecs", flagFor("whereDnsLives"), "<elsewhere|route53-here>"], release)}\`.`,
    };
  }
  const answers: Answers = { ...rest, v: ANSWERS_VERSION, cluster: "", whereDnsLives };
  return { ok: true, answers };
}

export function deployTaggingReach(hosting: HostingKind): readonly string[] {
  return [
    "The administrator creates the wardensec-trail custom event bus and the wardensec-log-delivery policy for Warden’s DNS and firewall logs.",
    "In the install Region, the deploy role can tag an untagged ACM certificate with wardensec:install and optionally wardensec:edge, product and managed-by.",
    ...(hosting === "ecs"
      ? [
          "Previous task definition revisions of wardensec-console, wardensec-scanner, wardensec-egress and wardensec-lane remain active after upgrades and are removed at uninstall.",
          "The administrator creates the VPC. Cloud Map may create its private zone only in that VPC in the install Region.",
          "In the install Region, the deploy role can set wardensec:install and optionally wardensec:edge, product and managed-by on Cloud Map resources, including resources owned by others.",
          "The deploy role may remove product and managed-by tags from Cloud Map resources in the install Region.",
        ]
      : [
          // The stack tag cannot hold this write: EKS omits it from aws:RequestTag.
          "The deploy role can write the install tag onto an EKS access entry, add-on or node group no other install has tagged, including ones owned by others, and then change or remove it. It holds no Pod Identity permission.",
        ]),
  ];
}
