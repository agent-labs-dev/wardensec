import { restJsonClient, restPath } from "../restjson.js";
import { doc, int, list, map, num, opt, req, str, struct } from "../shape.js";
import { ARN, checkPattern, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// Lambda (REST-JSON, 2015-03-31): the reads the reader role's `Plane` statement allows: GetFunctionConfiguration,
// GetAlias and GetPolicy. A function is named by its name or its unqualified ARN; a version or alias goes in
// `qualifier`, so a name can never carry a qualifier the caller did not choose.

const SERVICE = "lambda";
const API = "2015-03-31";

export const LAMBDA_FUNCTION = /^(arn:aws(-[a-z]+)*:lambda:[a-z0-9-]{1,32}:\d{12}:function:)?[A-Za-z0-9_-]{1,64}$/;
const QUALIFIER = /^(\$LATEST|[A-Za-z0-9_-]{1,128})$/;
const ALIAS = /^(?![0-9]+$)[A-Za-z0-9_-]{1,128}$/;
const FUNCTION_ARN =
  /^arn:aws(-[a-z]+)*:lambda:[a-z0-9-]{1,32}:\d{12}:function:[A-Za-z0-9_-]{1,64}(:(\$LATEST|[A-Za-z0-9_-]{1,128}))?$/;
const CODE_SHA256 = /^[A-Za-z0-9+/]{43}=$/;
const VERSION = /^(\$LATEST|[0-9]{1,10})$/;
const WORD = /^[A-Za-z0-9_.-]{1,64}$/;
const ENV_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
// Lambda allows 4 KiB of environment in all; a resource policy is up to 20 KiB.
const MAX_ENV_VALUE = 4096;
const MAX_POLICY = 20_480;

export interface FunctionConfiguration {
  readonly functionName: string;
  readonly functionArn: string;
  readonly runtime: string | null;
  readonly role: string;
  readonly handler: string | null;
  readonly codeSize: number;
  readonly codeSha256: string;
  readonly version: string;
  readonly lastModified: string;
  readonly timeout: number | null;
  readonly memorySize: number | null;
  readonly packageType: string | null;
  readonly architectures: readonly string[];
  readonly state: string | null;
  readonly lastUpdateStatus: string | null;
  readonly revisionId: string | null;
  readonly kmsKeyArn: string | null;
  readonly deadLetterTargetArn: string | null;
  readonly layers: readonly string[];
  /** The runtime version the function runs (RuntimeVersionConfig.RuntimeVersionArn), or null when not given. */
  readonly runtimeVersionArn: string | null;
  // No prototype. Values are data: never parsed or formatted here.
  readonly environment: Readonly<Record<string, string>>;
}

export interface Alias {
  readonly aliasArn: string;
  readonly name: string;
  readonly functionVersion: string;
  readonly revisionId: string | null;
  // Extra versions and their weights, when the alias splits traffic. Empty when it does not.
  readonly additionalVersionWeights: Readonly<Record<string, number>>;
}

export interface FunctionPolicy {
  readonly policy: string;
  readonly revisionId: string | null;
}

export interface LambdaClient {
  /** Invoke `functionName:qualifier` with one JSON object; the function's JSON answer, by INVOKE_FIELDS only. */
  invoke(functionName: string, qualifier: string | null, payload: Readonly<Record<string, unknown>>): Promise<string>;
  getFunctionConfiguration(functionName: string, qualifier?: string | null): Promise<FunctionConfiguration>;
  getAlias(functionName: string, alias: string): Promise<Alias>;
  getPolicy(functionName: string, qualifier?: string | null): Promise<FunctionPolicy>;
}

const Arn = str({ pattern: ARN });
const Word = str({ pattern: WORD });
const RevisionId = str({ pattern: /^[A-Za-z0-9-]{1,64}$/ });

const CONFIGURATION = struct({
  FunctionName: req(str({ pattern: /^[A-Za-z0-9_-]{1,64}$/ })),
  FunctionArn: req(str({ pattern: FUNCTION_ARN })),
  Runtime: opt(Word),
  Role: req(Arn),
  Handler: opt(str({ maxLength: 128 })),
  CodeSize: req(int()),
  CodeSha256: req(str({ pattern: CODE_SHA256 })),
  Version: req(str({ pattern: VERSION })),
  LastModified: req(str({ maxLength: 64 })),
  Timeout: opt(int()),
  MemorySize: opt(int()),
  PackageType: opt(Word),
  Architectures: opt(list(Word, { maxItems: 2 })),
  State: opt(Word),
  LastUpdateStatus: opt(Word),
  RevisionId: opt(RevisionId),
  KMSKeyArn: opt(Arn),
  DeadLetterConfig: opt(struct({ TargetArn: opt(Arn) })),
  Layers: opt(list(struct({ Arn: req(Arn) }), { maxItems: 5 })),
  RuntimeVersionConfig: opt(
    struct({ RuntimeVersionArn: opt(str({ pattern: /^arn:aws[a-z-]*:lambda:[a-z0-9-]+::runtime:[0-9a-f]{64}$/ })) }),
  ),
  Environment: opt(struct({ Variables: opt(map(str({ maxLength: MAX_ENV_VALUE }), { maxEntries: 256 })) })),
});

/** The top-level fields returned by the functions Warden invokes synchronously. */
const INVOKE_GROUPS = [
  ["ok", "op", "render_sha256", "release_sha256", "proof"],
  // Kubernetes plan, apply, reads and settlement.
  ["kube_plan_sha256", "plan", "refusals", "fenced", "phase", "applied", "births", "refusal", "progress"],
  ["what", "objects", "controllers"],
  // Retire and its uninstall alias.
  ["step", "code", "detail", "done", "namespace", "data", "storeCode"],
  // Regional repair and deployment closure. The gate verifies closure against the nested proof.
  ["stackId", "state", "closed", "closureIntent", "closureCode", "closureReason"],
  // Proof stop, the fence writer, and the applier's outcome evidence.
  ["run", "changed", "incomplete"],
  ["protocol", "policy_arn", "request_id", "outcome"],
  ["approval_sha256", "intent_sha256", "policy_name", "document_sha256"],
  // Deploy-window fuse clock.
  ["deadline_s", "version_id", "drift"],
] as const;
export const INVOKE_FIELDS = Object.freeze(INVOKE_GROUPS.flat());
const INVOKE_ANSWER = struct(Object.fromEntries(INVOKE_FIELDS.map((k) => [k, opt(doc())])));
/** A rendered chart's plan can be large; Lambda's own synchronous response limit is 6 MB. */
const MAX_INVOKE_ANSWER = 6 * 1024 * 1024;

export class FunctionError extends Error {}

export function lambdaClient(opts: ServiceOptions): LambdaClient {
  const client = restJsonClient(clientOptions("lambda", opts));
  const fn = (v: string): string => checkPattern(v, LAMBDA_FUNCTION, "function name");
  const qualified = (q: string | null | undefined): ReadonlyArray<readonly [string, string]> =>
    q === null || q === undefined ? [] : [["Qualifier", checkPattern(q, QUALIFIER, "qualifier")]];

  return {
    async invoke(functionName, qualifier, payload) {
      const path = restPath(`/${API}/functions/{FunctionName}/invocations`, { FunctionName: fn(functionName) });
      const r = await client.call(
        "Invoke",
        {
          method: "POST",
          path,
          query: qualified(qualifier),
          headers: { "X-Amz-Invocation-Type": "RequestResponse" },
          body: JSON.parse(JSON.stringify(payload)),
        },
        INVOKE_ANSWER,
        { maxResponseBytes: MAX_INVOKE_ANSWER },
      );
      if (r.headers["x-amz-function-error"] !== undefined) throw new FunctionError("the invoked function failed");
      const v = JSON.parse(JSON.stringify(r.value)) as Record<string, unknown>;
      // The reader gives an absent field as null, so a field sent as null is dropped too; no caller reads a top-level
      // null as anything but absent.
      const sent = INVOKE_FIELDS.filter((k) => v[k] !== undefined && v[k] !== null);
      return JSON.stringify(Object.fromEntries(sent.map((k) => [k, v[k]])));
    },

    async getFunctionConfiguration(functionName, qualifier) {
      const path = restPath(`/${API}/functions/{FunctionName}/configuration`, { FunctionName: fn(functionName) });
      const r = await client.call(
        "GetFunctionConfiguration",
        { method: "GET", path, query: qualified(qualifier) },
        CONFIGURATION,
      );
      const v = r.value;
      const environment = v.Environment?.Variables ?? (Object.create(null) as Record<string, string>);
      for (const name of Object.keys(environment)) {
        if (!ENV_NAME.test(name)) throw malformedAnswer(SERVICE, "GetFunctionConfiguration", r);
      }
      return {
        functionName: v.FunctionName,
        functionArn: v.FunctionArn,
        runtime: v.Runtime,
        role: v.Role,
        handler: v.Handler,
        codeSize: v.CodeSize,
        codeSha256: v.CodeSha256,
        version: v.Version,
        lastModified: v.LastModified,
        timeout: v.Timeout,
        memorySize: v.MemorySize,
        packageType: v.PackageType,
        architectures: [...(v.Architectures ?? [])],
        state: v.State,
        lastUpdateStatus: v.LastUpdateStatus,
        revisionId: v.RevisionId,
        kmsKeyArn: v.KMSKeyArn,
        deadLetterTargetArn: v.DeadLetterConfig?.TargetArn ?? null,
        layers: (v.Layers ?? []).map((l) => l.Arn),
        runtimeVersionArn: v.RuntimeVersionConfig?.RuntimeVersionArn ?? null,
        environment,
      };
    },

    async getAlias(functionName, alias) {
      const path = restPath(`/${API}/functions/{FunctionName}/aliases/{Name}`, {
        FunctionName: fn(functionName),
        Name: checkPattern(alias, ALIAS, "alias name"),
      });
      const r = await client.call(
        "GetAlias",
        { method: "GET", path },
        struct({
          AliasArn: req(str({ pattern: FUNCTION_ARN })),
          Name: req(str({ pattern: ALIAS })),
          FunctionVersion: req(str({ pattern: VERSION })),
          RevisionId: opt(RevisionId),
          RoutingConfig: opt(struct({ AdditionalVersionWeights: opt(map(num(), { maxEntries: 1 })) })),
        }),
      );
      const weights =
        r.value.RoutingConfig?.AdditionalVersionWeights ?? (Object.create(null) as Record<string, number>);
      for (const [version, weight] of Object.entries(weights)) {
        if (!VERSION.test(version) || !(weight >= 0 && weight <= 1)) throw malformedAnswer(SERVICE, "GetAlias", r);
      }
      return {
        aliasArn: r.value.AliasArn,
        name: r.value.Name,
        functionVersion: r.value.FunctionVersion,
        revisionId: r.value.RevisionId,
        additionalVersionWeights: weights,
      };
    },

    async getPolicy(functionName, qualifier) {
      const path = restPath(`/${API}/functions/{FunctionName}/policy`, { FunctionName: fn(functionName) });
      const r = await client.call(
        "GetPolicy",
        { method: "GET", path, query: qualified(qualifier) },
        struct({ Policy: req(str({ maxLength: MAX_POLICY })), RevisionId: opt(RevisionId) }),
      );
      return { policy: r.value.Policy, revisionId: r.value.RevisionId };
    },
  };
}
