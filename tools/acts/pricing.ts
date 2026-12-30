import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expectedFromTemplate, templateFacts } from "../../src/footprint/expected.js";
import { hasRegionalPrice, type PriceFacts } from "../../src/footprint/prices.js";
import { TEMPLATE_NAMES, type TemplateName } from "../../src/footprint/why.js";
import { GLOBAL_REGION } from "../../src/model/primitives.js";
import { MODEL_GRANT_PARAMS, unavailableModelParameter } from "../../src/model/scanner-route.js";
import { priceProfile } from "../../src/setup/catalogue.js";
import { type CfnObject, parseTemplate } from "../cfn.js";
import { conditionStates, ROOT } from "../plan.js";
import type { CatalogueDisclosure } from "./index.js";
import type { ActStackSpec } from "./spec.js";

export const QUOTE_PLACE = { account: "111111111111", region: "us-east-1" };

export const pricingTemplate = (root: string, name: TemplateName): CfnObject =>
  parseTemplate(readFileSync(resolve(root, "infra/cloudformation", `wardensec-${name}.yaml`), "utf8"));

// Installation choices for the published reference estimate. Conditions decide which resources are actually made.
export function quoteParameters(name: TemplateName): Record<string, string> {
  switch (name) {
    case "address":
      return { WhereDnsLives: "elsewhere" };
    case "hub":
      return {
        EndpointSubnetIds: "subnet-a,subnet-b",
        LogProfile: "true",
        TrailLogGroupInAccount: "true",
        ClusterAuditLogGroup: "/aws/eks/reference/cluster",
        NotaryCodeVersion: "stocked",
        ChecksCodeVersion: "stocked",
        AdvisoriesCodeVersion: "stocked",
        ConsoleEnabled: "true",
      };
    default:
      return {};
  }
}

export function quotedRows(
  name: TemplateName,
  template: CfnObject,
  overrides: Readonly<Record<string, string>> = {},
  region = QUOTE_PLACE.region,
) {
  const parameters = { ...quoteParameters(name), ...overrides };
  for (const key of MODEL_GRANT_PARAMS) if (unavailableModelParameter(name, key)) parameters[key] = "";
  const conditions = conditionStates(template, parameters, region);
  return expectedFromTemplate({
    template: name,
    stack: `wardensec-${name}`,
    place: QUOTE_PLACE,
    body: template,
    parameters,
    conditions,
    includePriceFacts: true,
  });
}

const PRICE_LABELS: Readonly<Record<string, string>> = {
  "AWS::AccessAnalyzer::Analyzer": "Access analyzer",
  "AWS::CloudWatch::Alarm": "CloudWatch alarms",
  "AWS::CloudWatch::Dashboard": "CloudWatch dashboard",
  "AWS::EC2::EIP": "Public IPv4 address",
  "AWS::EC2::NatGateway": "NAT gateway",
  "AWS::EC2::VPCEndpoint": "Interface endpoints",
  "AWS::ECR::Repository": "Image and chart storage",
  "AWS::EKS::Nodegroup": "Dedicated nodes and disks",
  "AWS::ElasticLoadBalancingV2::LoadBalancer": "Console load balancer",
  "AWS::KMS::Key": "Encryption keys",
  "AWS::Lambda::Function": "Lambda functions",
  "AWS::Logs::LogGroup": "CloudWatch log groups",
  "AWS::Logs::MetricFilter": "Log metrics",
  "AWS::Route53::HostedZone": "DNS hosted zone",
  "AWS::SecretsManager::Secret": "Secrets",
  "AWS::ServiceDiscovery::PrivateDnsNamespace": "Private DNS hosted zone",
  "AWS::WAFv2::WebACL": "Web firewall",
};

export function quotedCost(rows: ReturnType<typeof quotedRows>): CatalogueDisclosure["cost"] {
  type Recipe = { resourceType: string; facts: PriceFacts; count: number };
  const groups = new Map<string, { count: number; unit: string; recipes: Map<string, Recipe> }>();
  for (const row of rows) {
    const scanner = row.kind === "AWS::Scheduler::Schedule" && row.priceFacts?.fargate !== undefined;
    const byUse =
      scanner ||
      row.kind === "AWS::Lambda::Function" ||
      row.kind === "AWS::ECR::Repository" ||
      row.kind === "AWS::Logs::LogGroup";
    if (!row.usd_month && !byUse) continue;
    const what = scanner
      ? "Scheduled Fargate scanner task"
      : row.kind === "AWS::ECS::Service"
        ? row.name.replace(/Service$/, " tasks")
        : (PRICE_LABELS[row.kind] ?? row.kind);
    const group = groups.get(what) ?? {
      count: 0,
      unit: byUse ? "resource, billed per use" : "resource",
      recipes: new Map<string, Recipe>(),
    };
    const facts = row.priceFacts ?? {};
    if (hasRegionalPrice(row.kind, facts)) {
      const key = JSON.stringify([row.kind, facts]);
      const recipe = group.recipes.get(key) ?? { resourceType: row.kind, facts, count: 0 };
      recipe.count++;
      group.recipes.set(key, recipe);
    }
    group.count++;
    groups.set(what, group);
  }
  return [...groups].map(([what, { count, unit, recipes }]) => ({
    kind: "quoted",
    what,
    count,
    unit,
    priceGroups: [...recipes.values()],
  }));
}

function* priceProfiles(globalStack: boolean) {
  for (const region of globalStack ? [GLOBAL_REGION] : [GLOBAL_REGION, "eu-west-1"]) {
    for (const network of ["eks", "eks-reuse", "ecs", "ecs-small"] as const) {
      const hosting = network === "ecs" || network === "ecs-small" ? "ecs" : "eks";
      const footprint = network === "ecs-small" ? "small" : "standard";
      for (const dns of ["elsewhere", "route53-here"] as const) {
        for (const defend of [false, true]) {
          yield {
            region,
            key: priceProfile(hosting, dns, defend, region, network === "eks-reuse", footprint),
            parameters: {
              Hosting: hosting,
              FootprintSize: footprint,
              ClusterAuditLogGroup: hosting === "ecs" ? "" : "/aws/eks/reference/cluster",
              WhereDnsLives: dns,
              PublicZoneName: dns === "elsewhere" ? "wardensec.example.com" : "",
              DefendEnabled: defend ? "yes" : "no",
              // The administrator boundaries make the confirmation key for this product, before Defend is turned on.
              DefendProduct: defend ? "defend" : "watch",
              ReuseEndpointIds: network === "eks" ? "" : "reused-endpoints",
            },
          };
        }
      }
    }
  }
}

/** Only distinct alternatives travel in the signed catalogue. The act's normal disclosure supplies the base price. */
export function conditionalPrices(
  template: CfnObject,
  stack: Pick<ActStackSpec, "region">,
  base: CatalogueDisclosure["cost"],
  price: (parameters: Record<string, string>, region: string) => CatalogueDisclosure["cost"],
) {
  const variants = new Map<string, { profiles: string[]; cost: CatalogueDisclosure["cost"] }>();
  const declared = new Set(Object.keys(template.Parameters ?? {}));
  const baseKey = JSON.stringify(base);
  const byParams = new Map<string, CatalogueDisclosure["cost"]>();
  for (const profile of priceProfiles(stack.region === "global")) {
    const params = Object.fromEntries(Object.entries(profile.parameters).filter(([k]) => declared.has(k)));
    const paramsKey = JSON.stringify([profile.region, params]);
    const cost = byParams.get(paramsKey) ?? price(params, profile.region);
    byParams.set(paramsKey, cost);
    const key = JSON.stringify(cost);
    if (key === baseKey) continue;
    const variant = variants.get(key) ?? { profiles: [], cost };
    variant.profiles.push(profile.key);
    variants.set(key, variant);
  }
  return variants.size === 0 ? {} : { costVariants: [...variants.values()] };
}

function factsLiteral(facts: PriceFacts | NonNullable<PriceFacts["fargate"]>): string {
  const properties = Object.entries(facts).map(
    ([key, value]) => `${key}: ${typeof value === "object" ? factsLiteral(value) : JSON.stringify(value)}`,
  );
  return `{ ${properties.join(", ")} }`;
}

export function renderListingPriceFacts(root = ROOT): string {
  const entries: [string, PriceFacts][] = [];
  for (const name of TEMPLATE_NAMES) {
    const body = pricingTemplate(root, name);
    const parameters = quoteParameters(name);
    const conditions = conditionStates(body, parameters, QUOTE_PLACE.region);
    for (const [id, resource] of Object.entries(body.Resources as Record<string, CfnObject>)) {
      const facts = templateFacts(resource, {}, body, parameters, conditions);
      if (Object.keys(facts).length > 0) entries.push([`${name}/${id}`, facts]);
    }
  }
  const lines = entries.map(([key, facts]) => `  ${JSON.stringify(key)}: ${factsLiteral(facts)},`);
  const ecs = pricingTemplate(root, "ecs");
  const small = { FootprintSize: "small", Workload: "on" };
  const conditions = conditionStates(ecs, small, QUOTE_PLACE.region);
  const ecsSmall = Object.entries(ecs.Resources as Record<string, CfnObject>)
    .filter(([, resource]) => resource.Type === "AWS::ECS::Service")
    .map(([id, resource]) => `  ${id}: ${factsLiteral(templateFacts(resource, {}, ecs, small, conditions))},`);
  return [
    "// Generated by tools/acts/pricing.ts from the CloudFormation templates.",
    'import type { PriceFacts } from "./prices.js";',
    "",
    "export const LISTING_PRICE_FACTS: Readonly<Record<string, PriceFacts>> = {",
    ...lines,
    "};",
    "",
    "export const ECS_SMALL_PRICE_FACTS: Readonly<Record<string, PriceFacts>> = {",
    ...ecsSmall,
    "};",
    "",
  ].join("\n");
}

export const LISTING_PRICE_FILE = resolve(ROOT, "src/footprint/configured-prices.generated.ts");
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  writeFileSync(LISTING_PRICE_FILE, renderListingPriceFacts());
}
