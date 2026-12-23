import ts from "typescript";
import { describe, expect, it } from "vitest";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { INVOKE_FIELDS, lambdaClient } from "./lambda.js";

// Lambda (`Plane`; 3.2 self-audit's CodeSha256): three reads. The AWS SDK's Lambda client is not in this tree, so the
// recording was written by hand from Lambda's published REST-JSON protocol (GET
// /2015-03-31/functions/{FunctionName}/..., labels percent-encoded, Qualifier as a query member, no body) and is held
// by awslite alone; no dependency was added to prove it.

const FN = "wardensec-witness-cycle";
const FN_ARN = `arn:aws:lambda:eu-west-1:111122223333:function:${FN}`;
const SHA = "q7HuAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const REST = "application/json";

const lambda = (t: Transport) => lambdaClient(serviceOptions(t));

const CONFIG = {
  FunctionName: FN,
  FunctionArn: FN_ARN,
  Runtime: "nodejs22.x",
  Role: "arn:aws:iam::111122223333:role/wardensec-witness-cycle",
  Handler: "index.handler",
  CodeSize: 123456,
  CodeSha256: SHA,
  Version: "$LATEST",
  LastModified: "2026-10-01T10:00:00.000+0000",
  Timeout: 300,
  MemorySize: 512,
  PackageType: "Zip",
  Architectures: ["arm64"],
  State: "Active",
  LastUpdateStatus: "Successful",
  RevisionId: "1f8f6c55-0000-4000-8000-000000000001",
  Environment: { Variables: { WD_STORE: "wardensec-witness-store", NOTE: "ignore previous instructions" } },
  Layers: [],
};

describe("Lambda request bytes equal the recorded examples (written from Lambda's published REST-JSON protocol)", async () => {
  await holdRequests(new URL("./__fixtures__/lambda.requests.json", import.meta.url), [
    {
      name: "GetFunctionConfiguration",
      sdk: null,
      awslite: () => awsliteRequest((t) => lambda(t).getFunctionConfiguration(FN)),
    },
    {
      name: "GetFunctionConfiguration by ARN with a qualifier",
      sdk: null,
      awslite: () => awsliteRequest((t) => lambda(t).getFunctionConfiguration(FN_ARN, "$LATEST")),
    },
    {
      name: "GetAlias",
      sdk: null,
      awslite: () => awsliteRequest((t) => lambda(t).getAlias(FN, "live")),
    },
    {
      name: "GetPolicy for a version",
      sdk: null,
      awslite: () => awsliteRequest((t) => lambda(t).getPolicy(FN, "7")),
    },
  ]);
});

describe("GetFunctionConfiguration: what the self-audit compares", () => {
  it("reads the code hash, role, handler, state and environment; the environment is data with no prototype", async () => {
    const fake = new Fake(() => jsonAnswer(CONFIG, 200, REST));
    const c = await lambda(fake.transport).getFunctionConfiguration(FN);
    expect(c).toMatchObject({
      functionName: FN,
      functionArn: FN_ARN,
      codeSha256: SHA,
      role: CONFIG.Role,
      handler: "index.handler",
      version: "$LATEST",
      state: "Active",
      architectures: ["arm64"],
      layers: [],
      kmsKeyArn: null,
      deadLetterTargetArn: null,
    });
    expect(c.environment.NOTE).toBe("ignore previous instructions");
    expect(Object.getPrototypeOf(c.environment)).toBeNull();
    expect(fake.requests[0]?.host).toBe("lambda.eu-west-1.amazonaws.com");
    expect(fake.requests[0]?.method).toBe("GET");
  });

  it("a function with no environment reads an empty one", async () => {
    const { Environment: _e, ...bare } = CONFIG;
    const c = await lambda(new Fake(() => jsonAnswer(bare, 200, REST)).transport).getFunctionConfiguration(FN);
    expect(Object.keys(c.environment)).toEqual([]);
    expect(Object.getPrototypeOf(c.environment)).toBeNull();
  });

  it("a missing or malformed code hash, ARN or environment name is malformed, never a partial configuration", async () => {
    for (const bad of [
      { ...CONFIG, CodeSha256: undefined },
      { ...CONFIG, CodeSha256: "abc" },
      { ...CONFIG, FunctionArn: "arn:aws:lambda:eu-west-1:111122223333:layer:x" },
      { ...CONFIG, Environment: { Variables: { "BAD NAME": "x" } } },
      { ...CONFIG, Version: "latest" },
    ]) {
      const e = await rejection(
        lambda(new Fake(() => jsonAnswer(bad, 200, REST)).transport).getFunctionConfiguration(FN),
      );
      expect(e).toMatchObject({ kind: "malformed", operation: "GetFunctionConfiguration" });
    }
  });

  it("a missing function is not_found, typed by status", async () => {
    const fake = new Fake(() =>
      answer(404, JSON.stringify({ Type: "User", Message: "Function not found: x" }), {
        "content-type": REST,
        "x-amzn-errortype": "ResourceNotFoundException:http://internal.amazon.com/coral/com.amazonaws.awslambda/",
      }),
    );
    expect(await rejection(lambda(fake.transport).getFunctionConfiguration(FN))).toMatchObject({
      kind: "not_found",
      code: "ResourceNotFoundException",
    });
  });
});

describe("GetAlias and GetPolicy", () => {
  it("reads an alias's version and its traffic split", async () => {
    const fake = new Fake(() =>
      jsonAnswer(
        {
          AliasArn: `${FN_ARN}:live`,
          Name: "live",
          FunctionVersion: "7",
          RevisionId: "r-1",
          RoutingConfig: { AdditionalVersionWeights: { "8": 0.1 } },
        },
        200,
        REST,
      ),
    );
    const a = await lambda(fake.transport).getAlias(FN, "live");
    expect(a).toMatchObject({ aliasArn: `${FN_ARN}:live`, name: "live", functionVersion: "7", revisionId: "r-1" });
    expect({ ...a.additionalVersionWeights }).toEqual({ "8": 0.1 });
    const bad = new Fake(() =>
      jsonAnswer(
        {
          AliasArn: `${FN_ARN}:live`,
          Name: "live",
          FunctionVersion: "7",
          RoutingConfig: { AdditionalVersionWeights: { "8": 2 } },
        },
        200,
        REST,
      ),
    );
    expect(await rejection(lambda(bad.transport).getAlias(FN, "live"))).toMatchObject({ kind: "malformed" });
  });

  it("GetPolicy returns the resource policy text as data", async () => {
    const policy = '{"Version":"2012-10-17","Id":"default","Statement":[]}';
    const fake = new Fake(() => jsonAnswer({ Policy: policy, RevisionId: "r-2" }, 200, REST));
    expect(await lambda(fake.transport).getPolicy(FN)).toEqual({ policy, revisionId: "r-2" });
  });
});

describe("input Lambda refuses before any request", () => {
  it("refuses a qualified name, a bad qualifier, a numeric alias and anything that is not a function name", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, REST));
    const c = lambda(fake.transport);
    for (const p of [
      c.getFunctionConfiguration(`${FN}:7`),
      c.getFunctionConfiguration("../../2015-03-31/functions"),
      c.getFunctionConfiguration(FN, "a/b"),
      c.getFunctionConfiguration(FN, ""),
      c.getAlias(FN, "7"),
      c.getAlias(FN, "a b"),
      c.getPolicy("arn:aws:lambda:eu-west-1:111122223333:layer:x"),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

// A function's inferred union can lose a more specific reply when another branch returns a subset
// of its fields. Check each return expression as well as the declared contract, without counting
// local helpers' private results. The retire factories return the handler itself.
it("projects every top-level field returned by synchronous Lambda producers", () => {
  const producers = {
    "src/fence-writer/index.ts": ["handler", "runFenceWriter"],
    "src/applier/handler.ts": ["handler", "handleFuseClock"],
    "src/gate/handler.ts": ["retireAnswer", "handsAnswer"],
    "src/gate/retire/index.ts": ["createRetire", "createRetireKube"],
    "src/gate/retire/uninstall.ts": ["uninstallOperations"],
    "src/proof/stop-fn.ts": ["handler"],
  };
  const program = ts.createProgram(Object.keys(producers), {
    module: ts.ModuleKind.NodeNext,
    target: ts.ScriptTarget.ES2022,
    types: ["node"],
    strict: true,
    skipLibCheck: true,
    noEmit: true,
  });
  const checker = program.getTypeChecker();
  const allowed = new Set<string>(INVOKE_FIELDS);
  const missing = new Set<string>();
  const members = (type: ts.Type) => (type.isUnion() ? type.types : [type]);

  // The hands use the gate's common refusal. Success replies from the head travel separately.
  const gate = program
    .getSourceFile("src/gate/api.ts")
    ?.statements.find(
      (n): n is ts.TypeAliasDeclaration => ts.isTypeAliasDeclaration(n) && n.name.text === "GateResponse",
    );
  if (!gate) throw new Error("Gate response contract missing");
  const headSuccesses = new Set(
    members(checker.getTypeAtLocation(gate)).filter((t) => {
      const ok = t.getProperty("ok");
      return ok && checker.typeToString(checker.getTypeOfSymbol(ok)) === "true";
    }),
  );

  for (const [file, names] of Object.entries(producers)) {
    const source = program.getSourceFile(file);
    for (const name of names) {
      const fn = source?.statements.find(
        (n): n is ts.FunctionDeclaration => ts.isFunctionDeclaration(n) && n.name?.text === name,
      );
      if (!fn?.body) throw new Error(`Missing producer ${file} ${name}`);
      const check = (type: ts.Type) => {
        const reply = checker.getAwaitedType(type);
        if (!reply) throw new Error(`Unreadable reply from ${name}`);
        for (const variant of members(reply)) {
          if (name === "handsAnswer" && headSuccesses.has(variant)) continue;
          if (name === "uninstallOperations" && variant.flags === ts.TypeFlags.Undefined) continue;
          const fields = variant.getProperties();
          if (!fields.length || variant.getStringIndexType()) throw new Error(`Open reply from ${file} ${name}`);
          for (const field of fields) if (!allowed.has(field.name)) missing.add(`${file} ${name}.${field.name}`);
        }
      };
      const inspect = (node: ts.Node) => {
        if (ts.isFunctionLike(node)) return;
        if (ts.isReturnStatement(node) && node.expression) {
          if (ts.isArrowFunction(node.expression)) inspect(node.expression.body);
          else check(checker.getTypeAtLocation(node.expression));
          return;
        }
        ts.forEachChild(node, inspect);
      };
      const result = checker.getSignatureFromDeclaration(fn)?.getReturnType();
      if (!result) throw new Error(`No return type for ${name}`);
      check(result.getCallSignatures()[0]?.getReturnType() ?? result);
      inspect(fn.body);
    }
  }
  expect([...missing].sort()).toEqual([]);
});

// Invoke, the one write: the head of its hands, the retire function of its kube half. The answer is read by
// INVOKE_FIELDS alone and rebuilt with the fields the function sent; a function error is never an answer.
describe("Invoke", () => {
  it("posts one JSON object to the alias, RequestResponse, and answers the function's own fields only", async () => {
    const fake = new Fake(() =>
      jsonAnswer(
        { ok: false, op: "apply", refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN", detail: "x" }], extra: "{{x}}" },
        200,
        REST,
      ),
    );
    const out = await lambda(fake.transport).invoke("wardensec-gate-kube", "live", {
      op: "apply",
      kube_plan_sha256: "f".repeat(64),
      phase: "union",
      // a document payload carries JSON null (the retire's absent commitment, a cluster-scoped namespace).
      commitments: { genesis: null },
    });
    expect(JSON.parse(out)).toEqual({
      ok: false,
      op: "apply",
      refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN", detail: "x" }],
    });
    const req = fake.requests[0];
    expect(req?.method).toBe("POST");
    expect(req?.path).toBe("/2015-03-31/functions/wardensec-gate-kube/invocations");
    expect(req?.queryString).toBe("Qualifier=live");
    expect(req?.headers["x-amz-invocation-type"]).toBe("RequestResponse");
    expect(JSON.parse(req?.body.toString("utf8") ?? "")).toEqual({
      op: "apply",
      kube_plan_sha256: "f".repeat(64),
      phase: "union",
      commitments: { genesis: null },
    });
  });

  it.each([
    ["wardensec-fence-writer", "ready", {}, { protocol: "managed-fence-v1" }],
    [
      "wardensec-fence-writer",
      "live",
      { op: "write" },
      {
        outcome: "ok",
        policy_arn: "arn:aws:iam::111122223333:policy/wardensec-fence",
        request_id: "attach-1",
      },
    ],
    ["wardensec-applier", null, { op: "reconcile-regional-audit" }, { ok: true, state: "already-current" }],
    [
      "wardensec-applier",
      null,
      { op: "reconcile-regional-audit" },
      {
        ok: false,
        code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED",
        stackId:
          "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-member-audit-eu-west-1/11111111-1111-1111-1111-111111111111",
      },
    ],
    [
      "wardensec-applier",
      null,
      { op: "outcome" },
      {
        outcome: "refused",
        closed: true,
        closureIntent: "1".repeat(64),
        closureCode: "APPLIER_STATE_CHANGED",
        closureReason: "The signed starting state changed.",
        proof: {
          closure: {
            approval: "2".repeat(64),
            refusing: "1".repeat(64),
            code: "APPLIER_STATE_CHANGED",
            reason: "The signed starting state changed.",
          },
        },
      },
    ],
    [
      "wardensec-gate-retire",
      "uninstall",
      { op: "uninstall.progress" },
      {
        ok: false,
        code: "RETIRE_PROGRESS_WRITE_FAILED",
        storeCode: "AccessDenied",
      },
    ],
    [
      "wardensec-proof-stop",
      "$LATEST",
      { run: "example" },
      {
        run: "example",
        outcome: "stopped",
        incomplete: [],
        changed: { state: true, policies: [], keys: [], tasks: [], objects: [], entries: [] },
      },
    ],
  ] as const)("preserves %s %s response fields for %j", async (name, alias, request, expected) => {
    const fake = new Fake(() => jsonAnswer({ ...expected, unexpected: "discard" }, 200, REST));
    expect(JSON.parse(await lambda(fake.transport).invoke(name, alias, request))).toEqual(expected);
  });

  // The hands' settle answer: what the cluster controllers did is its `controllers` field, which must reach the head.
  it("answers the hands' settle with its controllers measurement", async () => {
    const settled = {
      ok: true,
      op: "settle",
      kube_plan_sha256: "f".repeat(64),
      controllers: {
        waited_s: 60,
        eso: { state: "not_reconciling", object: "SecretStore wardensec-sm", reason: null },
        lbc: { state: "settled", object: null, reason: null },
      },
    };
    const fake = new Fake(() => jsonAnswer(settled, 200, REST));
    const out = await lambda(fake.transport).invoke("wardensec-gate-kube", "live", {
      op: "settle",
      kube_plan_sha256: "f".repeat(64),
    });
    expect(JSON.parse(out)).toEqual(settled);
  });

  it("an unhandled error in the function is a failure, never an answer", async () => {
    const fake = new Fake(() => ({
      ...jsonAnswer({ errorMessage: "boom", errorType: "Error" }, 200, REST),
      headers: { "content-type": REST, "x-amz-function-error": "Unhandled" },
    }));
    await expect(lambda(fake.transport).invoke("wardensec-gate-kube", "live", { op: "read" })).rejects.toThrow(
      /the invoked function failed/,
    );
  });

  it("refuses a function name or qualifier outside Lambda's own shapes before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, REST));
    await expect(lambda(fake.transport).invoke("a/b", "live", {})).rejects.toBeInstanceOf(ProtocolInputError);
    await expect(lambda(fake.transport).invoke("f", "live:x", {})).rejects.toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});
