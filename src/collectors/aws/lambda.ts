import { GetRuntimeManagementConfigCommand, type LambdaClient, ListFunctionsCommand } from "@aws-sdk/client-lambda";
import type { AccountId, IamAction, Region } from "../../model/primitives.js";
import { type PlatformRaw, platformRaw } from "../../vulns/inventory.js";
import { ReceiptBuilder } from "../receipt.js";
import { absorb, absorbSingle, callOnce, FANOUT_HALTING, paginate, type StopReason } from "./paginate.js";
import type { CollectorResult, ScopeContext } from "./types.js";

// lambda collector, vulnerability scanner: each function's runtime, runtime version, layers, architecture and package
// type, as sw.platform rows.

export const LIST_PAGE = 50;
// Functions kept per region. A region naming more is cut and the cut is counted.
export const FUNCTIONS_MAX = 10_000;
const ARN_MAX = 2_048;
const PLATFORM_VERSION_MAX = 128;

export interface LambdaClientFactory {
  lambda(account: AccountId, region: Region): LambdaClient;
}

export interface LambdaDeps {
  clients: LambdaClientFactory;
}

export interface LambdaInput {
  // Inspector's Lambda coverage already gives runtime and layers in this account and region: ListFunctions is not
  // called at all.
  inspector_covers?: boolean | undefined;
}

export const UPDATE_POLICIES = ["Auto", "Manual", "FunctionUpdate"] as const;
export type UpdatePolicy = (typeof UPDATE_POLICIES)[number];
export const PACKAGE_TYPES = ["Zip", "Image"] as const;
export const ARCHITECTURES = ["x86_64", "arm64"] as const;

export interface LambdaFunctionRead {
  function_arn: string;
  runtime?: string | undefined;
  runtime_version?: string | undefined;
  update_runtime_on?: UpdatePolicy | undefined;
  layers: string[];
  architectures: string[];
  package_type?: string | undefined;
}

export interface LambdaCounts {
  functions: number;
  cut: number;
  runtime_configs: number;
  platform_rows: number;
  unrepresentable: number;
}

export interface LambdaResult extends CollectorResult {
  functions: LambdaFunctionRead[];
  platforms: PlatformRaw[];
  skipped?: "inspector_coverage";
  counts: LambdaCounts;
}

function str(v: unknown, max: number): string | undefined {
  return typeof v === "string" && v.length > 0 && v.length <= max ? v : undefined;
}

// The runtime version is the id after "::runtime:" in its ARN; any other shape is kept whole.
function runtimeVersionOf(arn: string | undefined): string | undefined {
  if (arn === undefined) return undefined;
  const mark = "::runtime:";
  const at = arn.indexOf(mark);
  return at < 0 ? arn : arn.slice(at + mark.length);
}

interface Listed {
  functions: LambdaFunctionRead[];
  next: string | undefined;
}

// The projection. Takes the SDK's response and returns only what the allowlist names.
function project(out: {
  Functions?: readonly {
    FunctionArn?: string;
    Runtime?: string;
    Layers?: readonly { Arn?: string }[];
    Architectures?: readonly string[];
    PackageType?: string;
    RuntimeVersionConfig?: { RuntimeVersionArn?: string };
  }[];
  NextMarker?: string;
}): Listed {
  const functions: LambdaFunctionRead[] = [];
  for (const f of out.Functions ?? []) {
    const arn = str(f.FunctionArn, ARN_MAX);
    if (arn === undefined) continue;
    functions.push({
      function_arn: arn,
      runtime: str(f.Runtime, PLATFORM_VERSION_MAX),
      runtime_version: runtimeVersionOf(str(f.RuntimeVersionConfig?.RuntimeVersionArn, ARN_MAX)),
      layers: (f.Layers ?? []).map((l) => str(l.Arn, ARN_MAX)).filter((a): a is string => a !== undefined),
      architectures: (f.Architectures ?? []).filter((a) => (ARCHITECTURES as readonly string[]).includes(a)),
      package_type: (PACKAGE_TYPES as readonly string[]).includes(f.PackageType ?? "") ? f.PackageType : undefined,
    });
  }
  return { functions, next: str(out.NextMarker, ARN_MAX) };
}

export async function collectLambda(
  ctx: ScopeContext,
  deps: LambdaDeps,
  input: LambdaInput = {},
): Promise<LambdaResult> {
  if (ctx.region === "global") throw new RangeError("lambda collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const receipt = new ReceiptBuilder("lambda", { account: ctx.account, region }, ctx.clock);
  const counts: LambdaCounts = { functions: 0, cut: 0, runtime_configs: 0, platform_rows: 0, unrepresentable: 0 };
  const result = (functions: LambdaFunctionRead[], platforms: PlatformRaw[]): LambdaResult => ({
    receipt: receipt.finish(),
    functions,
    platforms,
    counts,
  });
  if (input.inspector_covers === true) {
    receipt.skip("ByPolicy");
    return { ...result([], []), skipped: "inspector_coverage" };
  }
  const client = deps.clients.lambda(ctx.account, region);
  const bucket = `lambda/${ctx.account}/${region}`;

  const found: LambdaFunctionRead[] = [];
  // Set when the bound stopped the listing while ListFunctions still named a next page: paginate then reports the
  // listing exhausted, so the cut must be declared here or the read claims a completeness it never had.
  let cappedWithMore = false;
  const listed = await paginate<Listed>(
    ctx,
    receipt,
    {
      api: "lambda:ListFunctions",
      bucket,
      request: { MaxItems: LIST_PAGE },
      // The raw response is projected here and goes out of scope: nothing downstream can see an environment.
      send: async (marker) =>
        project(await client.send(new ListFunctionsCommand({ MaxItems: LIST_PAGE, Marker: marker }))),
      nextToken: (o) => {
        if (found.length < FUNCTIONS_MAX) return o.next;
        if (o.next !== undefined && o.next !== "") cappedWithMore = true;
        return undefined;
      },
      items: (o) => o.functions.length,
      body: (o) => ({ items: o.functions.length }),
    },
    (env) => {
      for (const f of env.out.functions) {
        if (found.length >= FUNCTIONS_MAX) counts.cut += 1;
        else found.push(f);
      }
    },
  );
  absorb(receipt, listed, { primary: true, action: "lambda:ListFunctions" as IamAction });
  if (cappedWithMore || counts.cut > 0 || (found.length >= FUNCTIONS_MAX && listed.exhausted === false)) {
    receipt.partial("BudgetExhausted");
    receipt.undrained();
  }
  if (receipt.isFailed) return result([], []);
  found.sort((a, b) => (a.function_arn < b.function_arn ? -1 : a.function_arn > b.function_arn ? 1 : 0));
  counts.functions = found.length;

  // The runtime management policy and the pinned runtime version, for functions that run a managed runtime.
  let halted: StopReason | undefined;
  for (const [i, f] of found.entries()) {
    if (f.runtime === undefined || f.package_type === "Image") continue;
    if (halted !== undefined || ctx.budget.api_calls.remaining === 0) {
      if (halted === undefined) {
        receipt.partial("BudgetExhausted");
        receipt.undrained();
        halted = "ApiBudget";
      }
      receipt.pagesSkipped(found.length - i);
      break;
    }
    const r = await callOnce(ctx, receipt, {
      api: "lambda:GetRuntimeManagementConfig",
      bucket,
      request: {},
      send: async () => {
        const out = await client.send(new GetRuntimeManagementConfigCommand({ FunctionName: f.function_arn }));
        const policy = (UPDATE_POLICIES as readonly string[]).includes(out.UpdateRuntimeOn ?? "")
          ? (out.UpdateRuntimeOn as UpdatePolicy)
          : undefined;
        return { policy, version: runtimeVersionOf(str(out.RuntimeVersionArn, ARN_MAX)) };
      },
      body: () => ({}),
    });
    if (r.ok) {
      counts.runtime_configs += 1;
      f.update_runtime_on = r.env.out.policy;
      f.runtime_version = r.env.out.version ?? f.runtime_version;
      continue;
    }
    absorbSingle(receipt, r, { action: "lambda:GetRuntimeManagementConfig" as IamAction });
    if (FANOUT_HALTING.has(r.stop) || r.stop === "AccessDenied") {
      halted = r.stop;
      receipt.pagesSkipped(found.length - i - 1);
      break;
    }
  }

  const platforms: PlatformRaw[] = [];
  const add = (resource: string, name: string, version: string | undefined): void => {
    if (version === undefined) return;
    const row = platformRaw({ resource, identity_class: "aws_engine", name, version, reported_by: "aws" });
    if (row === null) counts.unrepresentable += 1;
    else platforms.push(row);
  };
  for (const f of found) {
    add(f.function_arn, "lambda/runtime", f.runtime);
    add(f.function_arn, "lambda/runtime-version", f.runtime_version);
    for (const l of f.layers) add(f.function_arn, "lambda/layer", l);
    for (const a of f.architectures) add(f.function_arn, "lambda/architecture", a);
    add(f.function_arn, "lambda/package-type", f.package_type);
  }
  counts.platform_rows = platforms.length;
  if (counts.unrepresentable > 0) receipt.partial("FieldPolicy");
  return result(found, platforms);
}

// Inspector names a runtime by its own enum (NODEJS_20_X, PYTHON_3_12, JAVA_8_AL2, GO_1_X); the listing and the
// advisories name it as Lambda does (nodejs20.x, python3.12, java8.al2, go1.x).
const RUNTIME_FAMILIES = ["NODEJS", "PYTHON", "JAVA", "RUBY", "DOTNETCORE", "DOTNET", "GO"] as const;

export function lambdaRuntimeOfInspector(v: string | undefined): string | undefined {
  if (v === undefined || v.length > 32) return undefined;
  const parts = v.split("_");
  const family = parts[0];
  if (family === undefined || !(RUNTIME_FAMILIES as readonly string[]).includes(family)) return undefined;
  const rest = parts.slice(1);
  if (rest.length === 0) return undefined;
  for (const p of rest) {
    const digits = p.length > 0 && [...p].every((ch) => ch >= "0" && ch <= "9");
    if (!digits && p !== "X" && p !== "AL2") return undefined;
  }
  if (rest[0] === "X" || rest[0] === "AL2") return undefined;
  return `${family.toLowerCase()}${rest.join(".").toLowerCase()}`;
}

/**
 * the platform rows of the functions Inspector's coverage lists, where it covers Lambda in the account (inspector2.ts
 * inspectorCoversLambda) and ListFunctions is not called: the runtime and the layers, as the listing would give them.
 */
export function lambdaPlatformsFromCoverage(
  coverage: readonly {
    account: string;
    resource: string;
    resource_type: string;
    lambda_runtime?: string;
    lambda_layers?: string[];
  }[],
  account: string,
): { platforms: PlatformRaw[]; functions: number; unrepresentable: number } {
  const seen = new Set<string>();
  const platforms: PlatformRaw[] = [];
  let unrepresentable = 0;
  const rows = coverage
    .filter((c) => c.account === account && c.resource_type === "AWS_LAMBDA_FUNCTION")
    .sort((a, b) => (a.resource < b.resource ? -1 : a.resource > b.resource ? 1 : 0));
  for (const c of rows) {
    if (seen.has(c.resource)) continue;
    seen.add(c.resource);
    const add = (name: string, version: string | undefined): void => {
      if (version === undefined) return;
      const row = platformRaw({
        resource: c.resource,
        identity_class: "aws_engine",
        name,
        version,
        reported_by: "aws",
      });
      if (row === null) unrepresentable += 1;
      else platforms.push(row);
    };
    add("lambda/runtime", lambdaRuntimeOfInspector(c.lambda_runtime));
    for (const l of c.lambda_layers ?? []) add("lambda/layer", l);
  }
  return { platforms, functions: seen.size, unrepresentable };
}
