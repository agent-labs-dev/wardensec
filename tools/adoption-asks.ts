import type { HttpRequest } from "../src/awslite/http.js";
import { lambdaGateInvoke } from "../src/setup/gate-client.js";
import { type CfnValue, normalise } from "./cfn.js";
import { type LambdaAsk, lambdaAsks, type Where } from "./lambda-requests.js";
import { GATE_MAP, loadTemplate, placeholderDoc, TEMPLATES } from "./policy-docs.js";
import { evaluate, type Policy } from "./policy-eval.js";

// What IAM is asked by the requests an adoption sends, read off the requests themselves (tools/lambda-requests.ts for
// Lambda), and the install service's own policy as the gate template renders it. The repository's service reference
// (data/iam/service-reference.json) carries neither CloudFormation nor S3: their ARNs are the forms AWS documents, a
// stack's `stack/<name>/<id>` and an object's `<bucket>/<key>`, and a read of an object by its version id is asked as
// s3:GetObjectVersion.

// A stack named by name is authorized on its ARN, whose id the request does not carry: any id, as a policy that names
// the stack must allow every id of it.
const STACK_ID = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";

/** The IAM asks of one CloudFormation request, by its operation and the stack it names. */
export function stackAsk(operation: string, stack: string, at: Where): LambdaAsk {
  const resource = stack.startsWith("arn:")
    ? stack
    : `arn:${at.partition}:cloudformation:${at.region}:${at.account}:stack/${stack}/${STACK_ID}`;
  return { action: `cloudformation:${operation}`, resource, via: `${operation} ${stack}` };
}

const CFN_READS = new Set(["DescribeStacks", "GetTemplate", "DescribeStackResources", "ListStackResources"]);

type AdoptionAsk = LambdaAsk & { readonly context?: Readonly<Record<string, string>> };

function ecsReadAsks(req: HttpRequest, at: Where): AdoptionAsk[] {
  const action = req.headers["x-amz-target"]?.split(".").at(-1);
  const body = JSON.parse(req.body.toString("utf8"));
  const arn = `arn:${at.partition}:ecs:${at.region}:${at.account}`;
  const ask = (resource: string) => ({ action: `ecs:${action}`, resource, via: `${action} ${resource}` });
  switch (action) {
    case "DescribeServices":
      return (body.services as string[]).map((name) => ask(`${arn}:service/${body.cluster}/${name}`));
    case "DescribeTasks":
      return (body.tasks as string[]).map(ask);
    case "ListTasks":
      return [{ ...ask("*"), context: { "ecs:cluster": `${arn}:cluster/${body.cluster}` } }];
    case "DescribeTaskDefinition":
      return [ask("*")];
    default:
      throw new Error(`no reader for ECS ${action}`);
  }
}

/** The IAM asks one request sends, for the services an adoption's reads reach. */
export function requestAsks(req: HttpRequest, at: Where): AdoptionAsk[] {
  const service = /^(?:(.+)\.)?(lambda|cloudformation|s3|ecs|ecr)\.[a-z0-9-]+\.amazonaws\.com$/.exec(req.host);
  if (service === null) throw new Error(`no reader for a request to ${req.host}`);
  if (service[2] === "ecs") return ecsReadAsks(req, at);
  if (service[2] === "ecr") {
    const action = req.headers["x-amz-target"]?.split(".").at(-1);
    const { registryId, repositoryName } = JSON.parse(req.body.toString("utf8"));
    if ((action !== "BatchGetImage" && action !== "BatchCheckLayerAvailability") || typeof repositoryName !== "string")
      throw new Error(`no reader for ECR ${action}`);
    const resource = `arn:${at.partition}:ecr:${at.region}:${registryId ?? at.account}:repository/${repositoryName}`;
    return [{ action: `ecr:${action}`, resource, via: `${action} ${repositoryName}` }];
  }
  if (service[2] === "lambda") return lambdaAsks(req, at);
  if (service[2] === "cloudformation") {
    const form = new URLSearchParams(req.body.toString("utf8"));
    const action = form.get("Action") ?? "";
    const stack = form.get("StackName");
    if (!CFN_READS.has(action) || stack === null) throw new Error(`no reader for CloudFormation ${action}`);
    return [stackAsk(action, stack, at)];
  }
  const bucket = service[1];
  if (bucket === undefined || (req.method !== "GET" && req.method !== "HEAD"))
    throw new Error(`no reader for S3 ${req.method} ${req.host}${req.path}`);
  const key = decodeURIComponent(req.path.slice(1));
  const versioned = new URLSearchParams(req.queryString).has("versionId");
  return [
    {
      action: versioned ? "s3:GetObjectVersion" : "s3:GetObject",
      resource: `arn:${at.partition}:s3:::${bucket}/${key}`,
      via: `${req.method} ${bucket}/${key}${versioned ? " by version" : ""}`,
    },
  ];
}

const EMPTY: Policy = { Version: "2012-10-17", Statement: [] };
type Res = { Type: string; Properties: Record<string, CfnValue> };
const GATE = TEMPLATES.find((t) => t.name === "gate");
if (GATE === undefined) throw new Error("the gate template is not in TEMPLATES");
const GATE_RESOURCES = (loadTemplate(GATE) as { Resources: Record<string, Res> }).Resources;

/** Wardensec-Gate's attached policies and its boundary, as the gate template renders them for one hosting. */
export function gateHead(ecs: boolean, archiveSha256?: string): { identity: Policy; boundary: Policy } {
  const map = {
    ...GATE_MAP,
    refs: archiveSha256 === undefined ? GATE_MAP.refs : { ...GATE_MAP.refs, GateZipSha256: archiveSha256 },
    conditions: { ...GATE_MAP.conditions, IsEks: !ecs, IsEcs: ecs },
  };
  const doc = (raw: CfnValue) => placeholderDoc(raw, map) as Policy;
  const role = GATE_RESOURCES.GateRole?.Properties;
  const owner = TEMPLATES.find((t) => t.name === "boundaries");
  if (!owner) throw new Error("No administrator boundaries template");
  const policies = (loadTemplate(owner) as { Resources: Record<string, Res> }).Resources;
  if (
    normalise(role?.PermissionsBoundary as CfnValue, map) !== `arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Gate`
  )
    throw new Error("Gate role boundary ARN mismatch");
  const inline = (role?.Policies ?? []) as { PolicyDocument: CfnValue }[];
  const managed = ((role?.ManagedPolicyArns ?? []) as { Ref?: string }[]).flatMap(({ Ref }) => {
    const document = Ref === undefined ? undefined : GATE_RESOURCES[Ref]?.Properties.PolicyDocument;
    return document === undefined ? [] : [document];
  });
  return {
    identity: {
      ...EMPTY,
      Statement: [...inline.map(({ PolicyDocument }) => PolicyDocument), ...managed].flatMap(
        (document) => doc(document).Statement,
      ),
    },
    boundary: doc(policies.GateBoundary?.Properties.PolicyDocument as CfnValue),
  };
}

/** Where the rendered gate template puts the install service: its placeholders. */
export const GATE_AT: Where = { partition: "<P>", region: "<REGION>", account: "<HUB_ACCT>" };
const HEAD = "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate";
const OWN = { "lambda:SourceFunctionArn": "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate" };

/** "allow", or what refused it: the head's policy, then its boundary. */
export function headVerdict(
  ecs: boolean,
  action: string,
  resource: string,
  context?: AdoptionAsk["context"],
  archiveSha256?: string,
): string {
  const { identity, boundary } = gateHead(ecs, archiveSha256);
  const req = { principal: HEAD, action, resource, context: { ...context, ...OWN } };
  const own = evaluate(EMPTY, identity, req, "<HUB_ACCT>");
  if (own.verdict !== "allow") return `policy: ${own.verdict}`;
  const capped = evaluate(EMPTY, boundary, req, "<HUB_ACCT>").verdict;
  return capped === "allow" ? "allow" : `boundary: ${capped}`;
}

/** The install a recorded world runs as: its values, which the rendered template names by placeholder. */
export interface Install extends Where {
  readonly install: string;
  readonly archiveSha256At?: (request: HttpRequest) => string | undefined;
}

/**
 * Of the requests the head sent, the adoption's reads: every Lambda request, the gate stack's description and
 * template, and versioned objects. For ECS, include runtime and image readback too. Ask the head's policy and
 * boundary about each action and name the originating request for every refusal.
 */
export function refusedAdoptionReads(
  sent: readonly HttpRequest[],
  ecs: boolean,
  at: Install,
): { asked: AdoptionAsk[]; refused: string[] } {
  const placeholders = (resource: string) =>
    resource
      .replace(`arn:${at.partition}:`, "arn:<P>:")
      .replace(
        `wardensec-templates-${at.account}-${at.region}-${at.install}/`,
        "wardensec-templates-<HUB_ACCT>-<REGION>-<INSTALL_ID>/",
      )
      .replaceAll(`:${at.region}:`, ":<REGION>:")
      .replaceAll(at.account, "<HUB_ACCT>")
      .replaceAll(at.install, "<INSTALL_ID>");
  const reads = sent.filter((req) => {
    if (req.host.startsWith("lambda.") || (ecs && /^(ecs|api\.ecr)\./.test(req.host))) return true;
    if (req.host.startsWith("cloudformation.")) {
      const form = new URLSearchParams(req.body.toString("utf8"));
      const action = form.get("Action");
      const stack = form.get("StackName");
      return (
        (stack === "wardensec-gate" && CFN_READS.has(action ?? "")) ||
        (ecs && stack === "wardensec-ecs" && (action === "DescribeStackResources" || action === "ListStackResources"))
      );
    }
    return req.host.includes(".s3.") && req.method === "GET" && new URLSearchParams(req.queryString).has("versionId");
  });
  const asked = new Map<string, { ask: AdoptionAsk; archiveSha256: string | undefined }>();
  for (const req of reads)
    for (const ask of requestAsks(req, at)) {
      const resource = placeholders(ask.resource);
      const context = Object.fromEntries(Object.entries(ask.context ?? {}).map(([k, v]) => [k, placeholders(v)]));
      const archiveSha256 = at.archiveSha256At?.(req);
      asked.set(`${ask.action} ${resource} ${JSON.stringify(context)} ${archiveSha256 ?? ""}`, {
        ask: { ...ask, resource, context },
        archiveSha256,
      });
    }
  const refused = [...asked.values()]
    .map(({ ask, archiveSha256 }) => ({
      ...ask,
      verdict: headVerdict(ecs, ask.action, ask.resource, ask.context, archiveSha256),
    }))
    .filter((a) => a.verdict !== "allow")
    .map((a) => `${a.action} on ${a.resource} (${a.via}): ${a.verdict}`);
  return { asked: [...asked.values()].map(({ ask }) => ask), refused };
}

/** The installer's invoke of the install service, as setup's own client sends it (src/setup/gate-client.ts). */
export async function gateInvokeAsks(at: Where): Promise<LambdaAsk[]> {
  const sent: HttpRequest[] = [];
  const invoke = lambdaGateInvoke({
    region: at.region,
    credentials: async () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "fixture".repeat(6) }),
    transport: (req) => {
      sent.push(req);
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.from("{}") });
    },
  });
  await invoke({ op: "status" }).catch(() => undefined);
  if (sent.length !== 1) throw new Error(`the gate client sent ${sent.length} requests for one invoke`);
  return sent.flatMap((req) => lambdaAsks(req, at));
}
