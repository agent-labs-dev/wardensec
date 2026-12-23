import type { Page } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import { bool, list, opt, req, str, struct, time } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// Bedrock control plane (REST-JSON, bedrock.<region>, signed for "bedrock"): the reads the installer and /agents need .

const SERVICE = "bedrock";

const WORD = /^[A-Za-z0-9_.:-]{1,128}$/;
const ENUM = /^[A-Z][A-Z0-9_]{0,63}$/;
const PROVIDER = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
const PROFILE_ID =
  /^[a-zA-Z0-9-:.]{1,64}$|^arn:aws(-[a-z]+){0,2}:bedrock:[a-z0-9-]{1,20}:\d{12}:(application-)?inference-profile\/[a-zA-Z0-9-:.]{1,64}$/;
const LOG_GROUP = /^[.\-_/#A-Za-z0-9]{1,512}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

export type ModelModality = "TEXT" | "IMAGE" | "EMBEDDING";
export type InferenceType = "ON_DEMAND" | "PROVISIONED";

export interface FoundationModel {
  readonly modelId: string;
  readonly modelArn: string;
  readonly modelName: string | null;
  readonly providerName: string | null;
  readonly inputModalities: readonly string[];
  readonly outputModalities: readonly string[];
  readonly inferenceTypesSupported: readonly string[];
  readonly responseStreamingSupported: boolean | null;
  // ACTIVE or LEGACY; null when AWS does not say.
  readonly lifecycleStatus: string | null;
}

export interface InferenceProfile {
  readonly id: string;
  readonly arn: string;
  readonly name: string;
  readonly description: string | null;
  // SYSTEM_DEFINED (the us./eu./apac./global. cross-region profiles) or APPLICATION.
  readonly type: string;
  readonly status: string;
  readonly modelArns: readonly string[];
  readonly createdAt: Date | null;
  readonly updatedAt: Date | null;
}

export interface S3Destination {
  readonly bucketName: string;
  readonly keyPrefix: string | null;
}

export interface InvocationLogging {
  // True when any destination is set: payloads then land in the customer's own logs.
  readonly enabled: boolean;
  readonly cloudWatch: {
    readonly logGroupName: string;
    readonly roleArn: string;
    readonly largeData: S3Destination | null;
  } | null;
  readonly s3: S3Destination | null;
  readonly textDataDeliveryEnabled: boolean;
  readonly imageDataDeliveryEnabled: boolean;
  readonly embeddingDataDeliveryEnabled: boolean;
  readonly videoDataDeliveryEnabled: boolean;
}

export interface BedrockClient {
  listFoundationModels(filter: {
    readonly byProvider?: string;
    readonly byOutputModality?: ModelModality;
    readonly byInferenceType?: InferenceType;
  }): Promise<FoundationModel[]>;
  listInferenceProfiles(
    filter: { readonly type?: "SYSTEM_DEFINED" | "APPLICATION" },
    token: string | null,
  ): Promise<Page<InferenceProfile>>;
  getInferenceProfile(idOrArn: string): Promise<InferenceProfile>;
  getProvisionedModelThroughput(arn: string): Promise<{ modelArn: string; desiredModelArn: string; status: string }>;
  getModelInvocationLoggingConfiguration(): Promise<InvocationLogging>;
  /** Whether this account may invoke a foundation model in this Region (GetFoundationModelAvailability). */
  getFoundationModelAvailability(modelId: string): Promise<ModelAvailability>;
}

/** What Bedrock says of an account's access to one model: each word is the service's own, left unjudged. */
export interface ModelAvailability {
  readonly modelId: string;
  readonly authorizationStatus: string;
  readonly agreementAvailability: string;
  readonly entitlementAvailability: string;
  readonly regionAvailability: string;
}

const Arn = str({ pattern: ARN });
const Enum = str({ pattern: ENUM });
const Enums = opt(list(Enum, { maxItems: 32 }));

const ProfileShape = struct({
  inferenceProfileId: req(str({ pattern: WORD })),
  inferenceProfileArn: req(Arn),
  inferenceProfileName: req(str({ maxLength: 64 })),
  description: opt(str({ maxLength: 500 })),
  type: req(Enum),
  status: req(Enum),
  models: opt(list(struct({ modelArn: opt(Arn) }), { maxItems: 64 })),
  createdAt: opt(time({ format: "iso8601" })),
  updatedAt: opt(time({ format: "iso8601" })),
});

type ProfileWire = {
  readonly inferenceProfileId: string;
  readonly inferenceProfileArn: string;
  readonly inferenceProfileName: string;
  readonly description: string | null;
  readonly type: string;
  readonly status: string;
  readonly models: ReadonlyArray<{ readonly modelArn: string | null }> | null;
  readonly createdAt: Date | null;
  readonly updatedAt: Date | null;
};

function profileOf(p: ProfileWire): InferenceProfile {
  return {
    id: p.inferenceProfileId,
    arn: p.inferenceProfileArn,
    name: p.inferenceProfileName,
    description: p.description,
    type: p.type,
    status: p.status,
    modelArns: (p.models ?? []).flatMap((m) => (m.modelArn === null ? [] : [m.modelArn])),
    createdAt: p.createdAt,
    updatedAt: p.updatedAt,
  };
}

const S3Shape = struct({ bucketName: req(str({ pattern: BUCKET })), keyPrefix: opt(str({ maxLength: 1024 })) });

export function bedrockClient(opts: ServiceOptions): BedrockClient {
  const client = restJsonClient(clientOptions(SERVICE, opts));

  return {
    async listFoundationModels(filter) {
      const query: Array<readonly [string, string]> = [];
      if (filter.byProvider !== undefined) {
        query.push(["byProvider", checkPattern(filter.byProvider, /^[A-Za-z0-9-]{1,63}$/, "provider")]);
      }
      if (filter.byOutputModality !== undefined) {
        query.push(["byOutputModality", checkPattern(filter.byOutputModality, /^(TEXT|IMAGE|EMBEDDING)$/, "modality")]);
      }
      if (filter.byInferenceType !== undefined) {
        query.push(["byInferenceType", checkPattern(filter.byInferenceType, /^(ON_DEMAND|PROVISIONED)$/, "type")]);
      }
      const r = await client.call(
        "ListFoundationModels",
        { method: "GET", path: "/foundation-models", query },
        struct({
          modelSummaries: opt(
            list(
              struct({
                modelId: req(str({ pattern: WORD })),
                modelArn: req(Arn),
                modelName: opt(str({ maxLength: 256 })),
                providerName: opt(str({ pattern: PROVIDER })),
                inputModalities: Enums,
                outputModalities: Enums,
                inferenceTypesSupported: Enums,
                responseStreamingSupported: opt(bool()),
                modelLifecycle: opt(struct({ status: req(Enum) })),
              }),
              { maxItems: 2000 },
            ),
          ),
        }),
      );
      return (r.value.modelSummaries ?? []).map((m) => ({
        modelId: m.modelId,
        modelArn: m.modelArn,
        modelName: m.modelName,
        providerName: m.providerName,
        inputModalities: m.inputModalities ?? [],
        outputModalities: m.outputModalities ?? [],
        inferenceTypesSupported: m.inferenceTypesSupported ?? [],
        responseStreamingSupported: m.responseStreamingSupported,
        lifecycleStatus: m.modelLifecycle?.status ?? null,
      }));
    },

    async listInferenceProfiles(filter, token) {
      const query: Array<readonly [string, string]> = [];
      const t = checkToken(token, 2048);
      if (t !== undefined) query.push(["nextToken", t]);
      if (filter.type !== undefined) {
        query.push(["type", checkPattern(filter.type, /^(SYSTEM_DEFINED|APPLICATION)$/, "profile type")]);
      }
      const r = await client.call(
        "ListInferenceProfiles",
        { method: "GET", path: "/inference-profiles", query },
        struct({
          inferenceProfileSummaries: opt(list(ProfileShape, { maxItems: 1000 })),
          nextToken: opt(str({ maxLength: 2048 })),
        }),
      );
      const items = (r.value.inferenceProfileSummaries ?? []).map(profileOf);
      if (filter.type !== undefined && items.some((p) => p.type !== filter.type)) {
        throw malformedAnswer(SERVICE, "ListInferenceProfiles", r);
      }
      return { items, next: r.value.nextToken };
    },

    async getInferenceProfile(idOrArn) {
      const asked = checkPattern(idOrArn, PROFILE_ID, "inference profile");
      const r = await client.call(
        "GetInferenceProfile",
        { method: "GET", path: restPath("/inference-profiles/{id}", { id: asked }) },
        ProfileShape,
      );
      const p = profileOf(r.value);
      // An answer about another profile than the one asked is not an answer.
      if (p.id !== asked && p.arn !== asked) throw malformedAnswer(SERVICE, "GetInferenceProfile", r);
      return p;
    },

    async getProvisionedModelThroughput(arn) {
      const asked = checkPattern(
        arn,
        /^arn:aws(?:-[a-z]+)*:bedrock:[a-z0-9-]+:\d{12}:provisioned-model\/[a-z0-9]{12}$/,
        "provisioned model ARN",
      );
      const r = await client.call(
        "GetProvisionedModelThroughput",
        { method: "GET", path: restPath("/provisioned-model-throughput/{id}", { id: asked }) },
        struct({
          provisionedModelArn: req(Arn),
          modelArn: req(Arn),
          desiredModelArn: req(Arn),
          status: req(str({ pattern: WORD })),
        }),
      );
      if (r.value.provisionedModelArn !== asked) throw malformedAnswer(SERVICE, "GetProvisionedModelThroughput", r);
      return r.value;
    },

    async getFoundationModelAvailability(modelId) {
      const asked = checkPattern(modelId, WORD, "model id");
      const r = await client.call(
        "GetFoundationModelAvailability",
        { method: "GET", path: restPath("/foundation-model-availability/{id}", { id: asked }) },
        struct({
          modelId: req(str({ pattern: WORD })),
          authorizationStatus: req(Enum),
          agreementAvailability: req(struct({ status: req(Enum) })),
          entitlementAvailability: req(Enum),
          regionAvailability: req(Enum),
        }),
      );
      // An answer about another model than the one asked is not an answer.
      if (r.value.modelId !== asked) throw malformedAnswer(SERVICE, "GetFoundationModelAvailability", r);
      return {
        modelId: r.value.modelId,
        authorizationStatus: r.value.authorizationStatus,
        agreementAvailability: r.value.agreementAvailability.status,
        entitlementAvailability: r.value.entitlementAvailability,
        regionAvailability: r.value.regionAvailability,
      };
    },

    async getModelInvocationLoggingConfiguration() {
      const r = await client.call(
        "GetModelInvocationLoggingConfiguration",
        { method: "GET", path: "/logging/modelinvocations" },
        struct({
          loggingConfig: opt(
            struct({
              cloudWatchConfig: opt(
                struct({
                  logGroupName: req(str({ pattern: LOG_GROUP })),
                  roleArn: req(Arn),
                  largeDataDeliveryS3Config: opt(S3Shape),
                }),
              ),
              s3Config: opt(S3Shape),
              textDataDeliveryEnabled: opt(bool()),
              imageDataDeliveryEnabled: opt(bool()),
              embeddingDataDeliveryEnabled: opt(bool()),
              videoDataDeliveryEnabled: opt(bool()),
            }),
          ),
        }),
      );
      const c = r.value.loggingConfig;
      const cw = c?.cloudWatchConfig ?? null;
      const s3 = c?.s3Config ?? null;
      return {
        enabled: cw !== null || s3 !== null,
        cloudWatch:
          cw === null
            ? null
            : { logGroupName: cw.logGroupName, roleArn: cw.roleArn, largeData: cw.largeDataDeliveryS3Config },
        s3,
        textDataDeliveryEnabled: c?.textDataDeliveryEnabled ?? false,
        imageDataDeliveryEnabled: c?.imageDataDeliveryEnabled ?? false,
        embeddingDataDeliveryEnabled: c?.embeddingDataDeliveryEnabled ?? false,
        videoDataDeliveryEnabled: c?.videoDataDeliveryEnabled ?? false,
      };
    },
  };
}
