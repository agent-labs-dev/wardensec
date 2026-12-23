import { readFileSync } from "node:fs";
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
import { collectPages, ProtocolInputError } from "../protocol.js";
import { bedrockClient } from "./bedrock.js";

// The Bedrock control-plane reads the installer and /agents need. The SDK client for Bedrock is not in this tree (no
// new SDK), so the request recordings are written from the service's published protocol and held by awslite alone; the
// answers are the documented forms.

const FIXTURES = new URL("../__fixtures__/bedrock/", import.meta.url);
const vector = (file: string): Record<string, unknown> =>
  JSON.parse(readFileSync(new URL(file, FIXTURES), "utf8")) as Record<string, unknown>;
const MODELS = vector("foundation-models.json");
const PROFILES = vector("inference-profiles.json");
const LOGGING = vector("logging.json");
const REST = "application/json";

const EU_PROFILE = "eu.anthropic.claude-sonnet-4-5-20250929-v1:0";
const EU_PROFILE_ARN = `arn:aws:bedrock:eu-west-1:111122223333:inference-profile/${EU_PROFILE}`;

const bedrock = (t: Transport) => bedrockClient(serviceOptions(t));

describe("Bedrock control-plane request bytes equal the recorded examples", async () => {
  await holdRequests(new URL("requests.json", FIXTURES), [
    {
      name: "ListFoundationModels, text models on demand",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) =>
          bedrock(t).listFoundationModels({ byOutputModality: "TEXT", byInferenceType: "ON_DEMAND" }),
        ),
    },
    {
      name: "ListInferenceProfiles, system-defined, second page",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) => bedrock(t).listInferenceProfiles({ type: "SYSTEM_DEFINED" }, "eyJwYWdlIjogMn0=")),
    },
    {
      name: "GetInferenceProfile by id",
      sdk: null,
      awslite: () => awsliteRequest((t) => bedrock(t).getInferenceProfile(EU_PROFILE)),
    },
    {
      name: "GetInferenceProfile by ARN: the ARN is one path label",
      sdk: null,
      awslite: () => awsliteRequest((t) => bedrock(t).getInferenceProfile(EU_PROFILE_ARN)),
    },
    {
      name: "GetModelInvocationLoggingConfiguration",
      sdk: null,
      awslite: () => awsliteRequest((t) => bedrock(t).getModelInvocationLoggingConfiguration()),
    },
  ]);
});

describe("ListFoundationModels: what the account has", () => {
  it("reads every summary, on the bedrock host signed for bedrock", async () => {
    const fake = new Fake(() => jsonAnswer(MODELS, 200, REST));
    const models = await bedrock(fake.transport).listFoundationModels({});
    expect(fake.requests[0]?.host).toBe("bedrock.eu-west-1.amazonaws.com");
    expect(fake.requests[0]?.headers.authorization).toContain("/eu-west-1/bedrock/aws4_request");
    expect(models.map((m) => [m.modelId, m.inferenceTypesSupported, m.lifecycleStatus])).toEqual([
      ["anthropic.claude-sonnet-4-5-20250929-v1:0", ["INFERENCE_PROFILE"], "ACTIVE"],
      ["amazon.nova-pro-v1:0", ["ON_DEMAND", "INFERENCE_PROFILE"], "ACTIVE"],
      ["meta.llama3-70b-instruct-v1:0", ["ON_DEMAND"], "LEGACY"],
    ]);
    expect(models[2]).toMatchObject({ modelName: null, responseStreamingSupported: null, providerName: "Meta" });
  });

  it("an empty answer is no models; a summary without an id is malformed", async () => {
    expect(await bedrock(new Fake(() => jsonAnswer({}, 200, REST)).transport).listFoundationModels({})).toEqual([]);
    const bad = { modelSummaries: [{ modelArn: "arn:aws:bedrock:eu-west-1::foundation-model/x.y-v1:0" }] };
    expect(
      await rejection(bedrock(new Fake(() => jsonAnswer(bad, 200, REST)).transport).listFoundationModels({})),
    ).toMatchObject({ kind: "malformed", operation: "ListFoundationModels" });
  });
});

describe("inference profiles: the geography a model is served from", () => {
  it("pages to the end and reads each profile's models", async () => {
    const fake = new Fake((_r, n) => jsonAnswer(n === 0 ? PROFILES["first page"] : PROFILES["last page"], 200, REST));
    const c = bedrock(fake.transport);
    const all = await collectPages((t) => c.listInferenceProfiles({}, t), { maxPages: 10, maxItems: 1000 });
    expect(all.map((p) => p.id)).toEqual([EU_PROFILE, "global.anthropic.claude-sonnet-4-5-20250929-v1:0"]);
    expect(all[0]).toMatchObject({ arn: EU_PROFILE_ARN, type: "SYSTEM_DEFINED", status: "ACTIVE" });
    expect(all[0]?.modelArns).toHaveLength(2);
    expect(all[0]?.createdAt).toEqual(new Date("2025-09-29T19:40:33.012Z"));
    expect(all[1]).toMatchObject({ description: null, updatedAt: null });
  });

  it("a page of another type than asked is malformed", async () => {
    const page = PROFILES["first page"] as { inferenceProfileSummaries: unknown[] };
    const fake = new Fake(() => jsonAnswer(page, 200, REST));
    expect(await rejection(bedrock(fake.transport).listInferenceProfiles({ type: "APPLICATION" }, null))).toMatchObject(
      {
        kind: "malformed",
      },
    );
  });

  it("gets one profile by id or ARN, and refuses an answer about another profile", async () => {
    const one = (PROFILES["first page"] as { inferenceProfileSummaries: unknown[] }).inferenceProfileSummaries[0];
    const fake = new Fake(() => jsonAnswer(one, 200, REST));
    expect((await bedrock(fake.transport).getInferenceProfile(EU_PROFILE)).arn).toBe(EU_PROFILE_ARN);
    expect((await bedrock(fake.transport).getInferenceProfile(EU_PROFILE_ARN)).id).toBe(EU_PROFILE);
    expect(
      await rejection(bedrock(fake.transport).getInferenceProfile("us.anthropic.claude-sonnet-4-5-20250929-v1:0")),
    ).toMatchObject({ kind: "malformed", operation: "GetInferenceProfile" });
  });

  it("refuses a profile id that is not one, before any request", async () => {
    const fake = new Fake(() => answer(200, "{}"));
    for (const bad of ["", "../x", "a b", "arn:aws:iam::111122223333:role/x"]) {
      expect(await rejection(bedrock(fake.transport).getInferenceProfile(bad)), bad).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

describe("GetModelInvocationLoggingConfiguration: whether payloads land in the customer's logs", () => {
  it("off when no destination is set", async () => {
    const fake = new Fake(() => jsonAnswer(LOGGING.off, 200, REST));
    expect(await bedrock(fake.transport).getModelInvocationLoggingConfiguration()).toEqual({
      enabled: false,
      cloudWatch: null,
      s3: null,
      textDataDeliveryEnabled: false,
      imageDataDeliveryEnabled: false,
      embeddingDataDeliveryEnabled: false,
      videoDataDeliveryEnabled: false,
    });
  });

  it("on, with each destination named", async () => {
    const fake = new Fake(() => jsonAnswer(LOGGING["on, both destinations"], 200, REST));
    expect(await bedrock(fake.transport).getModelInvocationLoggingConfiguration()).toEqual({
      enabled: true,
      cloudWatch: {
        logGroupName: "/bedrock/invocations",
        roleArn: "arn:aws:iam::111122223333:role/bedrock-logging",
        largeData: { bucketName: "invocation-large-111122223333", keyPrefix: "large/" },
      },
      s3: { bucketName: "invocation-logs-111122223333", keyPrefix: "bedrock/" },
      textDataDeliveryEnabled: true,
      imageDataDeliveryEnabled: false,
      embeddingDataDeliveryEnabled: false,
      videoDataDeliveryEnabled: false,
    });
  });

  it("a denied read is a typed AwsError, never an answer of off", async () => {
    const fake = new Fake(() =>
      answer(403, "{}", { "content-type": REST, "x-amzn-ErrorType": "AccessDeniedException" }),
    );
    expect(await rejection(bedrock(fake.transport).getModelInvocationLoggingConfiguration())).toMatchObject({
      kind: "denied",
      code: "AccessDeniedException",
    });
  });
});

describe("GetFoundationModelAvailability: whether this account may invoke a model here", () => {
  const MODEL = "anthropic.claude-sonnet-4-6";
  const body = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    modelId: MODEL,
    authorizationStatus: "AUTHORIZED",
    agreementAvailability: { status: "AVAILABLE" },
    entitlementAvailability: "AVAILABLE",
    regionAvailability: "AVAILABLE",
    ...over,
  });

  it("asks the model's own path and reads the four statuses", async () => {
    const fake = new Fake(() => jsonAnswer(body(), 200, REST));
    expect(await bedrock(fake.transport).getFoundationModelAvailability(MODEL)).toEqual({
      modelId: MODEL,
      authorizationStatus: "AUTHORIZED",
      agreementAvailability: "AVAILABLE",
      entitlementAvailability: "AVAILABLE",
      regionAvailability: "AVAILABLE",
    });
    expect(fake.requests).toHaveLength(1);
    expect(JSON.stringify(fake.requests[0])).toContain(`/foundation-model-availability/${MODEL}`);
  });

  it("returns a refused model as it is told, and an answer about another model is no answer", async () => {
    const no = new Fake(() => jsonAnswer(body({ authorizationStatus: "NOT_AUTHORIZED" }), 200, REST));
    expect((await bedrock(no.transport).getFoundationModelAvailability(MODEL)).authorizationStatus).toBe(
      "NOT_AUTHORIZED",
    );
    const other = new Fake(() => jsonAnswer(body({ modelId: "anthropic.claude-opus-4-5" }), 200, REST));
    expect(await rejection(bedrock(other.transport).getFoundationModelAvailability(MODEL))).toBeDefined();
  });

  it("refuses a model id that is not one, before any request", async () => {
    const fake = new Fake(() => answer(200, "{}"));
    for (const bad of ["", "../x", "a b"])
      expect(await rejection(bedrock(fake.transport).getFoundationModelAvailability(bad)), bad).toBeInstanceOf(
        ProtocolInputError,
      );
    expect(fake.requests).toHaveLength(0);
  });
});
