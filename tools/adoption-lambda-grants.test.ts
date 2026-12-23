import { describe, expect, it } from "vitest";
import type { HttpRequest, Transport } from "../src/awslite/http.js";
import { lambdaClient } from "../src/awslite/svc/lambda.js";
import { CONTEXT } from "../src/gate/__fixtures__/head-world.js";
import { GATE_AT, gateInvokeAsks, headVerdict } from "./adoption-asks.js";
import { ACCOUNT, P, REGION, verdict } from "./installer-session-fixture.js";
import { aliasProofAsks, aliasProofRequests, lambdaAsks } from "./lambda-requests.js";
import { evaluate, type Policy } from "./policy-eval.js";

// The adoption's Lambda reads, as AWS authorizes them. An adoption in place proves the install service's live aliases
// twice: setup as Wardensec-Installer before and after it moves the gate stack, and the gate head as Wardensec-Gate
// before it lets the workloads move. Both run src/gate/code-pin.ts. Each request it sends is read off its own clients
// (tools/lambda-requests.ts), turned into the action and ARN IAM checks, and asked of each role's policies as the
// templates render them, so a grant that names a resource AWS does not check fails here and not on a customer's
// install.

const EMPTY: Policy = { Version: "2012-10-17", Statement: [] };
const HEAD = "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate";

/** The requests a real client sends for one call; what it makes of the answer does not matter here. */
async function sentBy(call: (transport: Transport) => Promise<unknown>): Promise<HttpRequest[]> {
  const sent: HttpRequest[] = [];
  await call((req) => {
    sent.push(req);
    return Promise.resolve({ status: 200, headers: {}, body: Buffer.from("{}") });
  }).catch(() => undefined);
  return sent;
}
const opts = (transport: Transport) => ({
  region: REGION,
  credentials: () => ({ accessKeyId: "WDSTEXAMPLEEXAMPLE01", secretAccessKey: "fixture".repeat(6) }),
  transport,
});

describe("the live-alias proof's requests, as IAM is asked them", () => {
  it("reads the function's alias and its versions by the function's name alone, for each hosting's functions", async () => {
    const names = (reqs: { path: string }[]) => [...new Set(reqs.map((r) => r.path.split("/")[3]))];
    const eks = await aliasProofRequests("eks");
    expect(names(eks)).toEqual([
      "wardensec-gate",
      "wardensec-gate-kube",
      "wardensec-gate-retire",
      "wardensec-gate-retire-kube",
    ]);
    expect(names(await aliasProofRequests("ecs"))).toEqual(["wardensec-gate", "wardensec-gate-retire"]);
    expect(eks.every((r) => !r.queryString.includes("Qualifier"))).toBe(true);
    const asks = await aliasProofAsks("eks", GATE_AT);
    expect(new Set(asks.map((a) => a.action))).toEqual(new Set(["lambda:GetAlias", "lambda:ListVersionsByFunction"]));
    // GetAlias names the alias in its path and is still authorized on the function: the form the live trail showed.
    expect(asks.filter((a) => a.action === "lambda:GetAlias").map((a) => a.resource)).toContain(
      "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate",
    );
    expect(asks.every((a) => !a.resource.endsWith(":live"))).toBe(true);
  });

  it("asks a qualified request of the alias only where that is proven, and of both forms elsewhere", () => {
    const at = { partition: "aws", region: "eu-west-1", account: "111122223333" };
    const fn = "arn:aws:lambda:eu-west-1:111122223333:function:wardensec-gate";
    const ask = (method: string, path: string, queryString = "") =>
      lambdaAsks({ method, path, queryString }, at).map((a) => a.resource);
    expect(ask("POST", "/2015-03-31/functions/wardensec-gate/invocations", "Qualifier=live")).toEqual([`${fn}:live`]);
    expect(ask("GET", "/2015-03-31/functions/wardensec-gate/configuration", "Qualifier=live")).toEqual([
      fn,
      `${fn}:live`,
    ]);
    expect(ask("GET", "/2015-03-31/functions/wardensec-gate/aliases/live")).toEqual([fn]);
    expect(() => ask("GET", "/2015-03-31/functions/wardensec-gate/concurrency")).toThrow(/no Lambda route/);
  });
});

describe("each role that runs the proof may make every request it sends", () => {
  for (const hosting of ["eks", "ecs"] as const) {
    it(`Wardensec-Installer (${hosting})`, async () => {
      const at = { partition: P, region: REGION, account: ACCOUNT };
      const refused = (await aliasProofAsks(hosting, at))
        .map((a) => ({ ...a, verdict: verdict({ action: a.action, resource: a.resource }) }))
        .filter((a) => a.verdict !== "allow")
        .map((a) => `${a.action} on ${a.resource} (${a.via}): ${a.verdict}`);
      expect(refused).toEqual([]);
    });

    it(`Wardensec-Gate, through its policy and its boundary (${hosting})`, async () => {
      const ecs = hosting === "ecs";
      const refused = (await aliasProofAsks(hosting, GATE_AT))
        .map((a) => ({ ...a, verdict: headVerdict(ecs, a.action, a.resource) }))
        .filter((a) => a.verdict !== "allow")
        .map((a) => `${a.action} on ${a.resource} (${a.via}): ${a.verdict}`);
      expect(refused).toEqual([]);
    });
  }

  it("holds both roles to the install's own functions: the reads reach no other function", () => {
    const at = { partition: P, region: REGION, account: ACCOUNT };
    for (const action of ["lambda:GetAlias", "lambda:ListVersionsByFunction"]) {
      const other = `arn:${P}:lambda:${REGION}:${at.account}:function:wardensec-gate-unrelated`;
      expect(verdict({ action, resource: other }), action).not.toBe("allow");
      expect(verdict({ action, resource: `arn:${P}:lambda:${REGION}:${at.account}:function:someone-else` })).not.toBe(
        "allow",
      );
      expect(
        headVerdict(false, action, "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate-unrelated"),
      ).not.toBe("allow");
      expect(headVerdict(false, action, "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:someone-else")).not.toBe("allow");
    }
  });

  it("lets the head read its own function's configuration and no other's, as its client asks it", async () => {
    // The head reads its own configuration (the Defend estate's runtime check) by the name its invocation ARN gives.
    const own = /:function:([A-Za-z0-9_-]{1,64})(?::|$)/.exec(CONTEXT.invokedFunctionArn)?.[1] ?? "";
    const configuration = (name: string) => sentBy((t) => lambdaClient(opts(t)).getFunctionConfiguration(name));
    const asks = async (name: string) => (await configuration(name)).flatMap((req) => lambdaAsks(req, GATE_AT));
    for (const ask of await asks(own)) expect(headVerdict(false, ask.action, ask.resource), ask.via).toBe("allow");
    for (const ask of await asks("wardensec-gate-kube"))
      expect(headVerdict(false, ask.action, ask.resource), ask.via).not.toBe("allow");
    // The installer reads no function's configuration.
    const at = { partition: P, region: REGION, account: ACCOUNT };
    for (const req of await configuration(own))
      for (const ask of lambdaAsks(req, at)) expect(verdict(ask), ask.via).not.toBe("allow");
  });

  it("lets the installer invoke the install service's live alias, as its client sends the invoke", async () => {
    const at = { partition: P, region: REGION, account: ACCOUNT };
    const asks = await gateInvokeAsks(at);
    expect(asks.map((a) => a.resource)).toEqual([`arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate:live`]);
    for (const ask of asks) expect(verdict(ask), ask.via).toBe("allow");
  });

  it("would have refused the grant alpha.3 shipped, which named only the live alias", async () => {
    // The statement both alpha.3 roles carried, rendered: the reads asked of the alias ARN.
    const aliasOnly: Policy = {
      ...EMPTY,
      Statement: [
        {
          Effect: "Allow",
          Action: ["lambda:GetAlias", "lambda:GetFunctionConfiguration"],
          Resource: ["arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate:live"],
        },
      ],
    };
    const [first] = await aliasProofAsks("ecs", GATE_AT);
    expect(first?.action).toBe("lambda:GetAlias");
    const req = { principal: HEAD, action: first?.action ?? "", resource: first?.resource ?? "" };
    expect(evaluate(EMPTY, aliasOnly, req, "<HUB_ACCT>").verdict).toBe("implicit deny");
  });
});
