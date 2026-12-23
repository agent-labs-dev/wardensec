import { readFileSync } from "node:fs";
import { Writable } from "node:stream";
import {
  GetRuntimeManagementConfigCommand,
  LambdaClient,
  ListFunctionsCommand,
  type ListFunctionsCommandOutput,
} from "@aws-sdk/client-lambda";
import { mockClient } from "aws-sdk-client-mock";
import { beforeEach, describe, expect, it } from "vitest";
import { createObsLogger } from "../../log.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx } from "./__fixtures__/context.js";
import { collectLambda, FUNCTIONS_MAX, type LambdaClientFactory } from "./lambda.js";

const lambda = mockClient(LambdaClient);
const CREDS = { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };
const clients: LambdaClientFactory = { lambda: (_a, region) => new LambdaClient({ region, credentials: CREDS }) };

const arn = (n: string): string => `arn:aws:lambda:${HOME_REGION}:${ACCOUNT}:function:${n}`;
const LAYER = `arn:aws:lambda:${HOME_REGION}:345678901234:layer:LambdaInsightsExtension:21`;
const RV = `arn:aws:lambda:${HOME_REGION}::runtime:8eeff65f6809a3ce81507fe733fe09b835899b99481ba22fd75b5a7338290ec1`;

// Secrets an environment would hold. If any of these reaches an output, a receipt or a log line, the collector leaks.
const CANARIES = [
  "CANARY_DB_PASSWORD_hunter2",
  "CANARY_VAR_NAME_STRIPE_KEY",
  "CANARY_ERROR_MESSAGE_kms_denied",
  "CANARY_KMS_KEY_ARN_0000",
  "CANARY_CODE_LOCATION_s3",
];

const SHAPES = {
  plain: { Environment: { Variables: { CANARY_VAR_NAME_STRIPE_KEY: "CANARY_DB_PASSWORD_hunter2" } } },
  kms: {
    Environment: { Variables: { CANARY_VAR_NAME_STRIPE_KEY: "CANARY_DB_PASSWORD_hunter2" } },
    KMSKeyArn: "arn:aws:kms:eu-west-1:123456789012:key/CANARY_KMS_KEY_ARN_0000",
  },
  error: {
    Environment: { Error: { ErrorCode: "AccessDeniedException", Message: "CANARY_ERROR_MESSAGE_kms_denied" } },
    KMSKeyArn: "arn:aws:kms:eu-west-1:123456789012:key/CANARY_KMS_KEY_ARN_0000",
  },
  absent: {},
} as const;

function fn(name: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    FunctionName: name,
    FunctionArn: arn(name),
    Runtime: "python3.12",
    Layers: [{ Arn: LAYER, CodeSize: 10 }],
    Architectures: ["arm64"],
    PackageType: "Zip",
    RuntimeVersionConfig: { RuntimeVersionArn: RV },
    Description: "CANARY_CODE_LOCATION_s3",
    ...extra,
  };
}

function captureCtx(opts = {}) {
  const lines: string[] = [];
  const t = makeCtx({ region: HOME_REGION, ...opts });
  const log = createObsLogger({
    level: "trace",
    destination: new Writable({
      write: (c, _e, cb) => {
        lines.push(String(c));
        cb();
      },
    }),
  });
  return { ...t, ctx: { ...t.ctx, log }, lines };
}

beforeEach(() => {
  lambda.reset();
  lambda.on(GetRuntimeManagementConfigCommand).resolves({ UpdateRuntimeOn: "Auto", RuntimeVersionArn: RV });
});

describe("environment never leaves the collector", () => {
  for (const [shape, extra] of Object.entries(SHAPES)) {
    it(`drops a ${shape} environment before any record, receipt or log line`, async () => {
      lambda.on(ListFunctionsCommand).resolves({ Functions: [fn("billing", extra), fn("report", extra)] });
      const { ctx, lines } = captureCtx();
      const r = await collectLambda(ctx, { clients });
      const everything = JSON.stringify([r, r.receipt]) + lines.join("\n");
      for (const c of CANARIES) expect(everything).not.toContain(c);
      expect(everything).not.toContain("Environment");
      expect(everything).not.toContain("Variables");
      expect(r.functions.length).toBe(2);
      expect(CollectorReceipt.safeParse(r.receipt).success).toBe(true);
    });
  }

  it("keeps it out of the error path too", async () => {
    lambda.on(ListFunctionsCommand).resolves({ Functions: [fn("billing", SHAPES.plain)] });
    lambda
      .on(GetRuntimeManagementConfigCommand)
      .rejects(Object.assign(new Error("CANARY_DB_PASSWORD_hunter2"), { name: "ServiceException" }));
    const { ctx, lines } = captureCtx();
    const r = await collectLambda(ctx, { clients });
    const everything = JSON.stringify([r, r.receipt]) + lines.join("\n");
    expect(everything).not.toContain("CANARY_DB_PASSWORD_hunter2");
    expect(r.receipt.status).toBe("PARTIAL");
  });

  it("does not name the field anywhere in the code", () => {
    const code = readFileSync(new URL("./lambda.ts", import.meta.url), "utf8")
      .split("\n")
      .filter((l) => !l.trim().startsWith("//"))
      .join("\n");
    expect(code).not.toMatch(/Environment/);
    expect(code).not.toMatch(/KMSKeyArn/);
  });
});

describe("sw.platform rows", () => {
  it("emits runtime, runtime version, layers, architecture and package type reported by AWS", async () => {
    lambda.on(ListFunctionsCommand).resolves({ Functions: [fn("billing", SHAPES.plain)] });
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients });
    const by = Object.fromEntries(r.platforms.map((p) => [p.name, p]));
    expect(by["lambda/runtime"]).toMatchObject({
      identity_class: "aws_engine",
      version: "python3.12",
      reported_by: "aws",
    });
    expect(by["lambda/runtime-version"]?.version).toBe(
      "8eeff65f6809a3ce81507fe733fe09b835899b99481ba22fd75b5a7338290ec1",
    );
    // an ARN is not a trusted token: it is a handle, never shown
    expect(by["lambda/layer"]).toMatchObject({ version_reported: LAYER });
    expect(by["lambda/layer"]?.version).toBeUndefined();
    expect(by["lambda/architecture"]).toMatchObject({ version: "arm64" });
    expect(by["lambda/package-type"]).toMatchObject({ version_reported: "Zip" });
    expect(r.platforms.every((p) => p.resource === arn("billing"))).toBe(true);
    expect(r.functions[0]?.update_runtime_on).toBe("Auto");
  });

  it("reads no runtime config for container images and takes only closed values for the rest", async () => {
    lambda.on(ListFunctionsCommand).resolves({
      Functions: [
        fn("img", { Runtime: undefined, PackageType: "Image", Layers: [] }),
        fn("odd", { Architectures: ["mips", "x86_64"], PackageType: "Weird", Runtime: "python3.12\u0000x" }),
      ],
    });
    lambda.on(GetRuntimeManagementConfigCommand).resolves({ UpdateRuntimeOn: "Surprise" as never });
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients });
    expect(lambda.commandCalls(GetRuntimeManagementConfigCommand).length).toBe(1);
    const odd = r.functions.find((f) => f.function_arn === arn("odd"));
    expect(odd).toMatchObject({ architectures: ["x86_64"], update_runtime_on: undefined });
    expect(odd?.package_type).toBeUndefined();
    expect(r.platforms.find((p) => p.name === "lambda/runtime" && p.resource === arn("odd"))?.version_reported).toBe(
      "python3.12\u0000x",
    );
  });
});

describe("where it runs", () => {
  it("makes no call where Inspector's Lambda coverage already gives runtime and layers", async () => {
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients }, { inspector_covers: true });
    expect(lambda.calls().length).toBe(0);
    expect(r.skipped).toBe("inspector_coverage");
    expect(r.receipt.status).toBe("SKIPPED");
  });

  it("follows the marker to the end and issues only the two reads", async () => {
    lambda
      .on(ListFunctionsCommand)
      .callsFake(
        (i: { Marker?: string }): Partial<ListFunctionsCommandOutput> =>
          i.Marker === undefined ? { Functions: [fn("a")], NextMarker: "m2" } : { Functions: [fn("b")] },
      );
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients });
    expect(r.functions.map((f) => f.function_arn)).toEqual([arn("a"), arn("b")]);
    const names = new Set(lambda.calls().map((c) => c.args[0].constructor.name));
    expect([...names].sort()).toEqual(["GetRuntimeManagementConfigCommand", "ListFunctionsCommand"]);
    expect(r.receipt.status).toBe("OK");
  });

  it("fails the receipt on a denied listing and keeps the rest of the account's reads going", async () => {
    lambda.on(ListFunctionsCommand).rejects(accessDenied());
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients });
    expect(r.receipt.status).toBe("FAILED");
    expect(r.receipt.expected_actions_denied).toContain("lambda:ListFunctions");
    expect(r.platforms).toEqual([]);
  });

  it("stops asking for runtime configs after a denial and says so", async () => {
    lambda.on(ListFunctionsCommand).resolves({ Functions: [fn("a"), fn("b"), fn("c")] });
    lambda.on(GetRuntimeManagementConfigCommand).rejects(accessDenied());
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients });
    expect(lambda.commandCalls(GetRuntimeManagementConfigCommand).length).toBe(1);
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.reason).toBe("AccessDenied");
    // the listing's own facts are still reported
    expect(r.platforms.some((p) => p.name === "lambda/runtime")).toBe(true);
  });
});

describe("a flooding account", () => {
  it("cuts the function list at the bound, counts the cut and says partial", async () => {
    const page = (from: number) => ({
      Functions: Array.from({ length: 50 }, (_v, i) => fn(`f${from + i}`)),
      NextMarker: `m${from + 50}`,
    });
    lambda
      .on(ListFunctionsCommand)
      .callsFake((i: { Marker?: string }) => page(i.Marker === undefined ? 0 : Number(i.Marker.slice(1))));
    lambda.on(GetRuntimeManagementConfigCommand).resolves({ UpdateRuntimeOn: "Auto" });
    const { ctx } = makeCtx({ region: HOME_REGION, budget: { api_calls: undefined } });
    // Only the listing is under test: a budget that refuses the per-function reads keeps the test fast.
    ctx.budget.api_calls = {
      used: 0,
      max: FUNCTIONS_MAX / 50 + 5,
      take() {
        if (this.used >= this.max) return false;
        this.used += 1;
        return true;
      },
      get remaining() {
        return Math.max(0, this.max - this.used);
      },
    };
    const r = await collectLambda(ctx, { clients });
    expect(r.counts.functions).toBe(FUNCTIONS_MAX);
    expect(r.receipt.status).toBe("PARTIAL");
  });
  it("a cut on a page boundary is still partial and undrained, with every per-function read in budget", async () => {
    // Image functions take no per-function read, and the API budget (25,000 calls) is ample: only the listing's cut can make
    // this receipt partial.
    const page = (from: number) => ({
      Functions: Array.from({ length: 50 }, (_v, i) =>
        fn(`f${from + i}`, { PackageType: "Image", Runtime: undefined }),
      ),
      NextMarker: `m${from + 50}`,
    });
    lambda
      .on(ListFunctionsCommand)
      .callsFake((i: { Marker?: string }) => page(i.Marker === undefined ? 0 : Number(i.Marker.slice(1))));
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients });
    expect(lambda.commandCalls(ListFunctionsCommand).length).toBe(FUNCTIONS_MAX / 50);
    expect(lambda.commandCalls(GetRuntimeManagementConfigCommand).length).toBe(0);
    expect(r.counts.functions).toBe(FUNCTIONS_MAX);
    expect(r.counts.cut).toBe(0);
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.reason).toBe("BudgetExhausted");
  });
  it("a listing that ends exactly at the bound is complete", async () => {
    const page = (from: number) => ({
      Functions: Array.from({ length: 50 }, (_v, i) =>
        fn(`f${from + i}`, { PackageType: "Image", Runtime: undefined }),
      ),
      ...(from + 50 < FUNCTIONS_MAX ? { NextMarker: `m${from + 50}` } : {}),
    });
    lambda
      .on(ListFunctionsCommand)
      .callsFake((i: { Marker?: string }) => page(i.Marker === undefined ? 0 : Number(i.Marker.slice(1))));
    const { ctx } = makeCtx({ region: HOME_REGION });
    const r = await collectLambda(ctx, { clients });
    expect(r.counts.functions).toBe(FUNCTIONS_MAX);
    expect(r.receipt.status).toBe("OK");
  });
});
