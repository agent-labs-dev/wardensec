import { canon } from "../src/authority/kernel/canon.js";
import {
  choiceGeneration,
  type Enabled,
  type Grant,
  type Lane,
  type ModelTargetV1,
  modelTargetRevision,
} from "../src/authority/kernel/policykeys/model-target.js";
import {
  laneEndpointPolicy,
  modelLaneParam,
  modelLaneValues,
  renderSignedModelRoute,
} from "../src/model/scanner-route.js";
import { extractPolicyDocuments, findPolicyDoc, type NormaliseMap } from "./cfn.js";
import { INSTALL_VALUES, loadTemplate, placeholderDoc, type SizedDoc, TEMPLATES } from "./policy-docs.js";
import { LONGEST_REGION } from "./proof-sizes.js";
import { renderJson } from "./render-placeholders.js";

const sessionLimit = 2_048;
const account = "000000000000";
const region = LONGEST_REGION;
const installId = "size-census";
const scope = { account, region, installId, partition: "aws" };

function profile(lane: Lane, global: boolean, length: number): ModelTargetV1 {
  const regional = ["ap-southeast-1", "ap-southeast-2", region].sort();
  const directArn = `arn:aws:bedrock:${region}:${account}:application-inference-profile/${"p".repeat(64)}`;
  const backing = (destination: string) =>
    `arn:aws:bedrock:${destination}::foundation-model/example.${"m".repeat(length)}-v1:0`;
  const grant = (resources: string[], profileArn: string | null, requestedRegion: Grant["requestedRegion"]): Grant => ({
    action: "bedrock:InvokeModel",
    scope: "exact",
    resources: resources.sort(),
    profileArn,
    requestedRegion,
  });
  const grants = [
    grant([directArn], null, null),
    grant((global ? [region] : regional).map(backing), directArn, null),
    ...(global ? [grant([backing("")], directArn, "unspecified")] : []),
  ].sort((a, b) => (canon(a) < canon(b) ? -1 : 1));
  const target: Enabled = {
    kind: "application-profile",
    invokeId: directArn,
    directArn,
    sourceRegion: region,
    backingModelArn: backing(region),
    geography: global ? { kind: "aws-global" } : { kind: "fixed", regions: regional },
    maker: null,
    caps: { maxIn: 2048, maxOut: 256, dayIn: 8192, dayOut: 1024, price: { mode: "tokens-only" } },
    probe: { mode: "single-billed-attempt", maxIn: 256, maxOut: 64, timeoutMs: 15000 },
    globalConsent: global,
    wideConsentSha256: null,
    grants,
  };
  const content = {
    v: 1,
    before: null,
    ref: { lane, accountId: account, installId, generation: choiceGeneration(installId, account, 1) },
    target,
  } as const;
  return { ...content, ref: { ...content.ref, revision: modelTargetRevision(content) } };
}

function longestRoute(lane: Lane, global: boolean) {
  // These profiles fit at the given ID length. Extending either backing ID by one character exceeds STS's limit.
  const length = global ? 556 : 449;
  const route = renderSignedModelRoute(profile(lane, global, length), scope);
  const longer = renderSignedModelRoute(profile(lane, global, length + 1), scope);
  if (!route.ok || longer.ok)
    throw new Error(
      `model lane size fixture drifted: ${route.ok ? route.value.policy.length : route.notRead}, ${longer.ok ? longer.value.policy.length : longer.notRead}`,
    );
  return route.value;
}

export function sizedModelLaneDocs(): SizedDoc[] {
  const routes = [
    longestRoute("lead", false),
    longestRoute("triage", true),
    longestRoute("hunt", false),
    longestRoute("refuter", true),
  ];
  const endpoint = laneEndpointPolicy(routes);
  if (!endpoint.ok) throw new Error(endpoint.notRead);
  const hub = TEMPLATES.find((template) => template.name === "hub");
  if (hub === undefined) throw new Error("hub template missing from the policy census");
  const docs = extractPolicyDocuments(loadTemplate(hub));
  const map: NormaliseMap = {
    ...hub.map,
    refs: { ...hub.map.refs, "AWS::Partition": scope.partition, "AWS::AccountId": account },
    conditions: { ...hub.map.conditions },
  };
  const refs = { ...map.refs };
  const conditions = { ...map.conditions };
  for (const route of routes) {
    const lane = route.choice.ref.lane;
    const label = modelLaneParam(lane, "Role").slice("ModelLane".length, -"Role".length);
    const values = modelLaneValues(route);
    Object.assign(refs, values);
    for (const field of ["BackingArns", "EndpointBackingArns"] as const) {
      const name = modelLaneParam(lane, field);
      refs[name] = (values[name] ?? "").split(",");
    }
    conditions[`SignedModel${label}`] = true;
    conditions[`SignedModel${label}Backings`] = values[modelLaneParam(lane, "BackingArns")] !== "";
    conditions[`SignedModel${label}Global`] = values[modelLaneParam(lane, "GlobalArn")] !== "";
    const inline = findPolicyDoc(docs, `ModelLane${label}Invoke`, "Policies[0].PolicyDocument");
    if (canon(placeholderDoc(inline, { ...map, refs, conditions })) !== canon(JSON.parse(route.policy)))
      throw new Error(`model lane role diverges from its session policy at the size limit: ${lane}`);
  }
  const endpointDoc = renderJson(
    placeholderDoc(findPolicyDoc(docs, "SignedModelEndpoint", "PolicyDocument"), { ...map, refs, conditions }),
    INSTALL_VALUES,
    { strict: true },
  );
  if (canon(endpointDoc) !== canon(JSON.parse(endpoint.value)))
    throw new Error("model lane endpoint diverges from the installed policy at the size limit");
  return [
    ...routes.slice(0, 2).map((route) => ({
      template: "model-lane",
      logicalId: route.choice.target.geography.kind,
      path: "SessionPolicy",
      type: "SessionPolicy",
      size: route.policy.length,
      cap: sessionLimit,
      doc: JSON.parse(route.policy),
    })),
    {
      template: "model-lane",
      logicalId: "SignedModelEndpoint",
      path: "FourMaximalLanes",
      type: "AWS::EC2::VPCEndpoint",
      size: endpoint.value.length,
      cap: 20_480,
      doc: endpointDoc,
    },
  ];
}
