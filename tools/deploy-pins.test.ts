import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  DEPLOY_STAYS_WIDER,
  DEPLOY_STAYS_WIDER_ECS,
  DEPLOY_TAG_BYPASSABLE,
  IDENTITY_ROWS,
} from "../src/footprint/identities.js";
import { whereItLives } from "../src/footprint/where.js";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import {
  HANDLER_CALLS,
  ID_SERVICES,
  ID_TYPES,
  INSTALL_TAG,
  idTypesUsed,
  loadResourceSchemas,
  NAME_PROPERTIES,
  NAMED,
  RESOURCE_SCHEMAS_FILE,
  recordForms,
  recordWriters,
  SERVICE_URLS,
  serviceOfType,
  tagged,
  tagPath,
  tagsOnCreate,
} from "./deploy-pins.js";
import {
  DeployPolicyError,
  deployPins,
  deployResources,
  HANDLERS_FILE,
  loadDeployTemplates,
  loadServiceReference,
  ROOT,
  SERVICE_REFERENCE_FILE,
  valuesAt,
} from "./deploy-policy.js";

// The facts the generated-id pins are read from (AWS's service reference and resource provider schemas, vendored),
// the templates' install tags and wardensec- names the pins rely on, and the residual the generator states.

const templates = loadDeployTemplates();
const schemas = loadResourceSchemas(ROOT);
const reference = loadServiceReference();
const pins = deployPins();
const isObj = (v: CfnValue | undefined): v is CfnObject => v !== null && typeof v === "object" && !Array.isArray(v);
const json = (file: string): Record<string, unknown> =>
  JSON.parse(readFileSync(resolve(ROOT, file), "utf8")) as Record<string, unknown>;

/** Every resource of the generated-id services' types whose own tag list lacks wardensec:install = !Ref InstallId. */
function untagged(ts: ReadonlyMap<string, CfnObject>): string[] {
  const out: string[] = [];
  for (const r of deployResources(ts)) {
    if (!idTypesUsed(ts).includes(r.type) || !tagged(r.type, schemas)) continue;
    const where = `${r.file} ${r.logicalId}`;
    const lists =
      r.type === "AWS::EC2::LaunchTemplate"
        ? valuesAt(r.resource, "TagSpecifications[]").filter((s) => isObj(s) && s.ResourceType === "launch-template")
        : [{ Tags: valuesAt(r.resource, tagPath(r.type, schemas) as string)[0] ?? [] } as CfnObject];
    const carries = lists.some((l) => {
      const tags = (l as CfnObject).Tags as CfnValue;
      if (Array.isArray(tags))
        return tags.some((t) => isObj(t) && t.Key === INSTALL_TAG && isObj(t.Value) && t.Value.Ref === "InstallId");
      return isObj(tags) && isObj(tags[INSTALL_TAG]) && (tags[INSTALL_TAG] as CfnObject).Ref === "InstallId";
    });
    if (!carries) out.push(where);
    const params = (templates.get(r.file) ?? ts.get(r.file))?.Parameters as CfnObject | undefined;
    if (!isObj(params?.InstallId)) out.push(`${r.file}: no InstallId parameter`);
  }
  return [...new Set(out)];
}

/** Every resource of a named type whose template does not set a literal wardensec- name. */
function unnamed(ts: ReadonlyMap<string, CfnObject>): string[] {
  const out: string[] = [];
  for (const r of deployResources(ts)) {
    const n = NAME_PROPERTIES[r.type];
    if (n === undefined) continue;
    const v = valuesAt(r.resource, n.property)[0];
    const text = typeof v === "string" ? v : isObj(v) && typeof v["Fn::Sub"] === "string" ? v["Fn::Sub"] : null;
    if (text === null || !text.startsWith(n.prefix)) out.push(`${r.file} ${r.logicalId}`);
  }
  return out;
}

const reservedTypes = [
  "AWS::Cognito::ManagedLoginBranding",
  "AWS::Cognito::UserPool",
  "AWS::Cognito::UserPoolClient",
  "AWS::Cognito::UserPoolDomain",
  "AWS::KMS::Alias",
  "AWS::KMS::Key",
  "AWS::Route53Resolver::ResolverQueryLoggingConfig",
  "AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation",
  "AWS::WAFv2::LoggingConfiguration",
  "AWS::WAFv2::WebACL",
];
const adminResources = Object.assign(
  {},
  ...["base", "base-sign-in", "boundaries"].map(
    (n) => parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation", `wardensec-${n}.yaml`), "utf8")).Resources,
  ),
) as Record<string, CfnObject>;
describe("the vendored AWS facts", () => {
  it("vendors every resource type the deploy templates declare, and the generator stops on one it lacks", () => {
    const doc = json(RESOURCE_SCHEMAS_FILE);
    expect(doc.source).toBe("https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip");
    expect(doc.fetched).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    const types = [...new Set(deployResources(templates).map((r) => r.type))].sort();
    expect(Object.keys(schemas).sort()).toEqual([...new Set([...types, ...reservedTypes])].sort());
    for (const t of reservedTypes)
      expect(
        Object.values(adminResources).some((r) => r.Type === t),
        t,
      ).toBe(true);
    for (const t of types) {
      expect(schemas[t]?.typeName, t).toBe(t);
      expect(Array.isArray(schemas[t]?.create), t).toBe(true);
      expect(Array.isArray(schemas[t]?.update), t).toBe(true);
    }
    const extra = structuredClone(templates.get("wardensec-edge.yaml") as CfnObject);
    (extra.Resources as CfnObject).Probe = { Type: "AWS::EC2::FlowLog", Properties: {} };
    const withExtra = new Map(templates);
    withExtra.set("wardensec-edge.yaml", extra);
    expect(() => deployPins(ROOT, withExtra)).toThrow(DeployPolicyError);
  });

  it("keeps the schemas' create and update handler permissions the ones the role is generated from", () => {
    const handlers = (json(HANDLERS_FILE).types ?? {}) as Record<string, { create?: string[]; update?: string[] }>;
    for (const [t, s] of Object.entries(schemas)) {
      expect([...s.create].sort(), `${t} create`).toEqual([...(handlers[t]?.create ?? [])].sort());
      expect([...s.update].sort(), `${t} update`).toEqual([...(handlers[t]?.update ?? [])].sort());
    }
  });

  it("vendors the thirteen services' references with resource types, action keys and each type's keys", () => {
    const doc = json(SERVICE_REFERENCE_FILE);
    expect(doc.fetched).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    const services = ["lambda", "logs", "events", "sns", "sqs", "scheduler", ...ID_SERVICES];
    expect(Object.keys(reference).sort()).toEqual([...services].sort());
    for (const svc of services) {
      const ref = reference[svc];
      expect(Object.keys(ref?.actions ?? {}).length, svc).toBeGreaterThan(5);
      for (const [name, a] of Object.entries(ref?.actions ?? {})) {
        expect(typeof a.write, `${svc}:${name}`).toBe("boolean");
        expect(Array.isArray(a.conditions), `${svc}:${name}`).toBe(true);
        for (const t of Object.keys(a.resources)) expect(ref?.resourceTypes[t], `${svc}:${name} ${t}`).toBeDefined();
      }
    }
    // The facts the pins lean on, as AWS lists them.
    expect(reference.ec2?.actions.CreateVpc?.resources.vpc).toContain("aws:RequestTag/${TagKey}");
    expect(reference.ec2?.actions.CreateTags?.conditions).toContain("ec2:CreateAction");
    expect(reference.elasticloadbalancing?.actions.AddTags?.conditions).toContain("elasticloadbalancing:CreateAction");
    expect(reference.kms?.resourceTypes.key?.conditions).toContain("aws:ResourceTag/${TagKey}");
    expect(reference.route53?.resourceTypes.hostedzone?.conditions).toEqual([]);
    expect(reference.eks?.actions.CreateAccessEntry?.conditions).toEqual(
      expect.arrayContaining(["eks:principalArn", "eks:kubernetesGroups"]),
    );
    expect(reference.eks?.actions.AssociateAccessPolicy?.conditions).toContain("eks:policyArn");
    expect(reference.wafv2?.actions.PutLoggingConfiguration?.conditions).toContain("wafv2:LogDestinationResource");
    expect(reference.elasticloadbalancing?.actions.SetWebACL).toBeUndefined();
  });
});

describe("the generated-id types the templates create", () => {
  it("names every one, with the reference's resource type and its create call's tags field and API page", () => {
    const used = idTypesUsed(templates);
    const historyTypes = new Set([...used, ...reservedTypes.filter((t) => ID_TYPES[t])]);
    expect(historyTypes.size).toBeGreaterThan(30);
    for (const t of used) {
      const id = ID_TYPES[t];
      expect(id, t).toBeDefined();
      const svc = serviceOfType(t);
      if (id?.resource !== undefined) expect(reference[svc]?.resourceTypes[id.resource], t).toBeDefined();
      if (id?.create !== undefined) {
        expect(id.create.url, t).toMatch(
          /^https:\/\/docs\.aws\.amazon\.com\/[A-Za-z0-9-]+\/latest\/APIReference\/API_/,
        );
        expect(id.create.url, t).toContain(`API_${id.create.action.split(":")[1]}.html`);
        const ref = reference[svc]?.actions[id.create.action.split(":")[1] as string];
        expect(ref?.write, t).toBe(true);
      }
    }
    // A create call that takes no tags is said so: CreateHostedZone and CreateAlias.
    const none = used.filter((t) => ID_TYPES[t]?.create !== undefined && ID_TYPES[t]?.create?.tags === null);
    expect(none).toEqual([]);
  });

  it("classes a type as tagging on create from its schema and its create call, never from a tag call in the handler", () => {
    const onCreate = idTypesUsed(templates).filter((t) => tagsOnCreate(t, schemas));
    expect(onCreate).toEqual([
      "AWS::EC2::EIP",
      "AWS::EC2::InternetGateway",
      "AWS::EC2::LaunchTemplate",
      "AWS::EC2::NatGateway",
      "AWS::EC2::RouteTable",
      "AWS::EC2::SecurityGroup",
      "AWS::EC2::Subnet",
      "AWS::EC2::VPC",
      "AWS::EC2::VPCEndpoint",
      "AWS::EC2::VPCPeeringConnection",
      "AWS::EKS::AccessEntry",
      "AWS::EKS::Addon",
      "AWS::EKS::Nodegroup",
      "AWS::ElasticLoadBalancingV2::Listener",
      "AWS::ElasticLoadBalancingV2::ListenerRule",
      "AWS::ElasticLoadBalancingV2::LoadBalancer",
      "AWS::ElasticLoadBalancingV2::TargetGroup",
      "AWS::WAFv2::IPSet",
    ]);
    // The create handlers of these list their tag call: AWS asks for it to authorise the create's own tags.
    for (const [t, call] of [
      ["AWS::KMS::Key", "kms:TagResource"],
      ["AWS::Cognito::UserPool", "cognito-idp:TagResource"],
      ["AWS::EKS::Nodegroup", "eks:TagResource"],
      ["AWS::ElasticLoadBalancingV2::LoadBalancer", "elasticloadbalancing:AddTags"],
      ["AWS::WAFv2::WebACL", "wafv2:TagResource"],
      ["AWS::EC2::VPCEndpoint", "ec2:CreateTags"],
    ] as const) {
      expect(schemas[t]?.create, t).toContain(call);
      expect(tagsOnCreate(t, schemas), t).toBe(true);
    }
    // Tagged after create: the launch template (its schema declares no tag on create) and the hosted zone (its create
    // call takes no tags).
    const after = idTypesUsed(templates).filter((t) => tagged(t, schemas) && !tagsOnCreate(t, schemas));
    expect(after).toEqual([]);
  });

  it("tags every taggable resource of these services with the install id, and a missing tag is caught", () => {
    expect(untagged(templates)).toEqual([]);
    const gate = structuredClone(templates.get("wardensec-gate.yaml") as CfnObject);
    delete ((gate.Resources as CfnObject).HandsAccessEntry as CfnObject & { Properties: CfnObject }).Properties.Tags;
    const missing = new Map(templates);
    missing.set("wardensec-gate.yaml", gate);
    expect(untagged(missing)).toEqual(["wardensec-gate.yaml HandsAccessEntry"]);
    // The node launch template tags what the launch creates, which the node group's RunInstances check reads.
    const lt = deployResources(templates).find((r) => r.type === "AWS::EC2::LaunchTemplate") as never as {
      resource: CfnObject;
    };
    const specs = valuesAt(lt.resource, "LaunchTemplateData.TagSpecifications[]") as CfnObject[];
    const made = HANDLER_CALLS["AWS::EKS::Nodegroup"]?.["ec2:RunInstances"]?.new ?? [];
    for (const t of made) {
      const spec = specs.find((s) => s.ResourceType === t);
      expect(JSON.stringify(spec?.Tags), t).toContain(`{"Key":"${INSTALL_TAG}","Value":{"Ref":"InstallId"}}`);
    }
  });

  it("names every load balancer, target group, web ACL, IP set and key alias wardensec-, and a foreign name is caught", () => {
    expect(unnamed(templates)).toEqual([]);
    for (const t of Object.keys(NAME_PROPERTIES)) expect([...idTypesUsed(templates), ...reservedTypes], t).toContain(t);
    expect(Object.keys(NAMED).sort()).toEqual(
      ["alias", "ipset", "listener-rule/app", "listener/app", "loadbalancer/app/", "targetgroup", "webacl"].sort(),
    );
    const edge = structuredClone(templates.get("wardensec-edge.yaml") as CfnObject);
    (edge.Resources as CfnObject).WebAcl = structuredClone(adminResources.WebAcl as CfnObject);
    ((edge.Resources as CfnObject).WebAcl as CfnObject & { Properties: CfnObject }).Properties.Name = "edge";
    const renamed = new Map(templates);
    renamed.set("wardensec-edge.yaml", edge);
    expect(unnamed(renamed)).toEqual(["wardensec-edge.yaml WebAcl"]);
  });

  it("derives the record names from every handler that writes records, and stops on one it has no form for", () => {
    expect(recordWriters(templates, schemas)).toEqual([
      "AWS::CertificateManager::Certificate",
      "AWS::Route53::RecordSet",
      "AWS::ServiceDiscovery::PrivateDnsNamespace",
    ]);
    // The private namespace takes the service default TTL and makes no public-zone record change.
    const namespace = deployResources(templates).find((r) => r.type === "AWS::ServiceDiscovery::PrivateDnsNamespace");
    expect(recordForms(namespace as never)).toEqual([]);
    const unnamed = {
      ...(namespace as object),
      resource: { Properties: { Properties: { DnsProperties: { SOA: { TTL: 300 } } } } },
    };
    expect(() => recordForms(unnamed as never)).toThrow(DeployPolicyError);
    const cert = deployResources(templates).find((r) => r.type === "AWS::CertificateManager::Certificate");
    expect(recordForms(cert as never)).toEqual([
      { type: "CNAME", name: "_*.console.*" },
      { type: "CNAME", name: "_*.sign.*" },
    ]);
    const odd = {
      file: "x.yaml",
      logicalId: "Odd",
      type: "AWS::Route53::RecordSet",
      resource: { Type: "AWS::Route53::RecordSet", Properties: { Type: "TXT", Name: { Ref: "ZoneName" } } },
    };
    expect(() => recordForms(odd as never)).toThrow(DeployPolicyError);
    const writer = { ...odd, type: "AWS::Route53::RecordSetGroup" };
    expect(() => recordForms(writer as never)).toThrow(DeployPolicyError);
  });
});

describe("the residual the generator states", () => {
  const deployRow = IDENTITY_ROWS.find((r) => r.names.includes("Wardensec-Deploy"));

  it("names each tag-pin-bypassable type with its reason, the same set in the table and on the footprint row", () => {
    const derived = pins.bypassable.map((b) => b.type).sort();
    // EKS objects: their create-time tag write cannot name the stack tag EKS drops from aws:RequestTag.
    expect(derived).toEqual(["AWS::EKS::AccessEntry", "AWS::EKS::Addon", "AWS::EKS::Nodegroup"]);
    const table = pins.residual
      .filter((r) => r.kind === "tag pin bypassable")
      .map((r) => r.subject)
      .sort();
    expect(table).toEqual(derived);
    for (const b of pins.bypassable) expect(b.reason).toMatch(/tag/);
    expect([...DEPLOY_TAG_BYPASSABLE].sort()).toEqual(pins.bypassable.map((b) => b.noun).sort());
    for (const noun of DEPLOY_TAG_BYPASSABLE) expect(deployRow?.write).toContain(noun);
    expect(deployRow?.write).toContain(
      "no other install has tagged can take the install tag, including ones owned by others",
    );
    expect(deployRow?.write).toContain("It holds no Pod Identity permission");
    expect(deployRow?.write).toContain(DEPLOY_STAYS_WIDER);
  });

  it("says the same residual on an ECS install, of the network ECS has and without a cluster's", () => {
    const ecs = whereItLives(undefined, "ecs").identities.find((r) => r.names.includes("Wardensec-Deploy"));
    expect(ecs?.write).toContain(DEPLOY_STAYS_WIDER_ECS);
    expect(ecs?.write).not.toContain("the cluster's own VPC");
    // Not a page that explains EKS: no longer than the EKS words.
    expect(DEPLOY_STAYS_WIDER_ECS).not.toContain("on EKS are");
    expect(DEPLOY_STAYS_WIDER_ECS.length).toBeLessThanOrEqual(DEPLOY_STAYS_WIDER.length);
    expect(DEPLOY_STAYS_WIDER_ECS).toContain("administrator-created VPC");
    expect(DEPLOY_STAYS_WIDER_ECS).toContain("approved public hosted zone");
    for (const noun of DEPLOY_TAG_BYPASSABLE) expect(ecs?.write).not.toContain(noun);
    expect(whereItLives().identities.find((r) => r.names.includes("Wardensec-Deploy"))?.write).toContain(
      DEPLOY_STAYS_WIDER,
    );
  });

  it("claims nowhere that no foreign resource can be tagged into scope", () => {
    const words = JSON.stringify(IDENTITY_ROWS);
    expect(words).not.toMatch(/no (foreign|other|customer) resource can be tagged|cannot be tagged into/i);
  });

  it("gives every residual entry a reason and its service's AWS page", () => {
    expect(pins.residual.length).toBeGreaterThan(5);
    for (const r of pins.residual) {
      expect(r.reason.length, `${r.service} ${r.subject}`).toBeGreaterThan(20);
      expect(r.url).toBe(SERVICE_URLS[r.service]);
    }
    // Every write of these services the policy leaves on "*" is a residual entry, and nothing else is.
    const open = pins.residual
      .filter((r) => r.kind === "on *")
      .map((r) => r.subject)
      .sort();
    expect(open).toEqual([]);
  });
});
