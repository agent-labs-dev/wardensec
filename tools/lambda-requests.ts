import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { HttpRequest, Transport } from "../src/awslite/http.js";
import { lambdaClient } from "../src/awslite/svc/lambda.js";
import { lambdaVersionsClient } from "../src/awslite/svc/lambda-versions.js";
import { gateAliasProof } from "../src/gate/code-pin.js";
import { installHosting } from "../src/verifier/inputs.js";
import { ROOT } from "./policy-docs.js";

// What IAM is asked when the live-alias proof runs, read from the HTTP requests its own clients send, never from a
// list somebody keeps. Before this, the installer's door test asked every Lambda action of the alias ARN by hand,
// which is the very form IAM does not authorize GetAlias on, so a grant that named only the alias passed every test
// and would otherwise be refused ("no identity-based policy allows the lambda:GetAlias
// action" on arn:...:function:wardensec-gate).
//
// The resource each action is authorized on comes from AWS's service reference (data/iam/service-reference.json):
// every Lambda action here names the resource type `function`, whose ARN has no qualifier. A request that carries a
// Qualifier is asked of the qualified ARN only for InvokeFunction, which this product's installs prove live (the
// installer's one invoke grant names the gate's live alias). For any other action AWS's reading of a qualifier was not
// verified offline, so such a request is asked of both forms and must be allowed under either.

export interface LambdaAsk {
  readonly action: string;
  readonly resource: string;
  /** The request it was read from: method, path and query. */
  readonly via: string;
}

type Reference = {
  services: {
    lambda: {
      actions: Record<string, { resources: Record<string, unknown> }>;
      resourceTypes: Record<string, { arns: string[] }>;
    };
  };
};
const REFERENCE = (JSON.parse(readFileSync(join(ROOT, "data/iam/service-reference.json"), "utf8")) as Reference)
  .services.lambda;

/** Lambda's REST routes, method and path to the IAM action. */
const ROUTES: readonly (readonly [string, RegExp, string])[] = [
  ["GET", /^\/2015-03-31\/functions\/([^/]+)\/aliases\/[^/]+$/, "GetAlias"],
  ["GET", /^\/2015-03-31\/functions\/([^/]+)\/versions$/, "ListVersionsByFunction"],
  ["GET", /^\/2015-03-31\/functions\/([^/]+)\/configuration$/, "GetFunctionConfiguration"],
  ["GET", /^\/2015-03-31\/functions\/([^/]+)\/policy$/, "GetPolicy"],
  ["POST", /^\/2015-03-31\/functions\/([^/]+)\/invocations$/, "InvokeFunction"],
];
const QUALIFIED_PROVEN = new Set(["InvokeFunction"]);

export interface Where {
  readonly partition: string;
  readonly region: string;
  readonly account: string;
}

/** The IAM asks one Lambda request makes. */
export function lambdaAsks(req: Pick<HttpRequest, "method" | "path" | "queryString">, at: Where): LambdaAsk[] {
  const via = `${req.method} ${req.path}${req.queryString ? `?${req.queryString}` : ""}`;
  const route = ROUTES.find(([method, path]) => method === req.method && path.test(req.path));
  if (route === undefined) throw new Error(`no Lambda route reads ${via}`);
  const action = route[2];
  const types = Object.keys(REFERENCE.actions[action]?.resources ?? {});
  if (types.length !== 1 || types[0] !== "function")
    throw new Error(`the service reference names ${types} for ${action}`);
  const name = decodeURIComponent(route[1].exec(req.path)?.[1] ?? "");
  if (name.includes(":"))
    throw new Error(`${via} names a function by ARN or qualifier, which this reader does not take`);
  // The reference's one ARN format for `function`, its variables filled: no qualifier is part of it.
  const values: Record<string, string> = {
    Partition: at.partition,
    Region: at.region,
    Account: at.account,
    FunctionName: name,
  };
  const formats = REFERENCE.resourceTypes.function?.arns ?? [];
  if (formats.length !== 1) throw new Error(`the service reference gives ${formats.length} function ARN formats`);
  const unqualified = (formats[0] ?? "").replace(/\$\{(\w+)\}/g, (_, key: string) => {
    const value = values[key];
    if (value === undefined) throw new Error(`the function ARN format names a variable this reader lacks: ${key}`);
    return value;
  });
  if (unqualified !== `arn:${at.partition}:lambda:${at.region}:${at.account}:function:${name}`)
    throw new Error(`the service reference's function ARN is now ${formats[0]}`);
  const qualifier = new URLSearchParams(req.queryString).get("Qualifier");
  const forms =
    qualifier === null
      ? [unqualified]
      : QUALIFIED_PROVEN.has(action)
        ? [`${unqualified}:${qualifier}`]
        : [unqualified, `${unqualified}:${qualifier}`];
  return forms.map((resource) => ({ action: `lambda:${action}`, resource, via }));
}

/** Every request the live-alias proof sends for one hosting, answered so that every alias proves. */
export async function aliasProofRequests(hosting: "eks" | "ecs"): Promise<HttpRequest[]> {
  const hex = "d".repeat(64);
  const sent: HttpRequest[] = [];
  const transport: Transport = (req) => {
    sent.push(req);
    const name = decodeURIComponent(req.path.split("/")[3] ?? "");
    const answer = req.path.endsWith("/versions")
      ? { Versions: [{ FunctionName: name, Version: "3", CodeSha256: Buffer.from(hex, "hex").toString("base64") }] }
      : {
          AliasArn: `arn:aws:lambda:eu-west-1:111122223333:function:${name}:live`,
          Name: "live",
          FunctionVersion: "3",
          RevisionId: "r1",
        };
    return Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(answer)) });
  };
  const opts = {
    region: "eu-west-1",
    credentials: () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "fixture".repeat(6) }),
    transport,
  };
  const proof = await gateAliasProof(
    { aliases: lambdaClient(opts), versions: lambdaVersionsClient(opts) },
    hex,
    installHosting(hosting),
  );
  if (proof.kind !== "proven") throw new Error(`the proof did not prove against its own answers: ${proof.kind}`);
  return sent;
}

/** The IAM asks of the live-alias proof, one per distinct action and resource. */
export async function aliasProofAsks(hosting: "eks" | "ecs", at: Where): Promise<LambdaAsk[]> {
  const out = new Map<string, LambdaAsk>();
  for (const req of await aliasProofRequests(hosting))
    for (const ask of lambdaAsks(req, at)) out.set(`${ask.action} ${ask.resource}`, ask);
  return [...out.values()];
}
