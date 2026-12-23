import type { S3Client } from "../awslite/s3.js";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import { type DeploymentIntent, HUB_DEPLOYMENT_ARCHIVES } from "../install/deployment-intent.js";
import type { Json } from "../release/canon.js";
import { type CfnObject, evaluateConditions, normalise, templateMappings } from "../release/cfn-values.js";
import { fileMatches } from "../release/files.js";
import type { VerifiedRelease } from "../release/verify.js";
import { SignedArchiveRefused, type SignedArchiveStore, verifySignedArchive } from "./signing.js";

const HUB_ARCHIVES: Readonly<Record<string, string>> = HUB_DEPLOYMENT_ARCHIVES;

const HUB_SIGNED_ARCHIVES = {
  [STACK_NAMES.edge]: {
    file: "wardensec-signer.zip",
    digestParameter: "SignerCodeSha256",
    step: "A10",
    functions: { SignerFunction: "wardensec-signer" },
  },
  [STACK_NAMES.defend]: {
    file: "wardensec-verifier.zip",
    digestParameter: "VerifierCodeSha256",
    step: "A17",
    functions: {
      VerifierFunction: "wardensec-defend",
      IntakeFunction: "wardensec-defend-intake",
      PlanFunction: "wardensec-defend-plan",
      OrdersFunction: "wardensec-defend-orders",
    },
  },
} satisfies Record<
  string,
  { file: string; digestParameter: string; step: string; functions: Readonly<Record<string, string>> }
>;

export function usesHubSigningConfig(stack: string): stack is keyof typeof HUB_SIGNED_ARCHIVES {
  return Object.hasOwn(HUB_SIGNED_ARCHIVES, stack);
}

export function asObject(value: Json | undefined): CfnObject {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
}

/** Resolve every active function's archive and version before opening a deployment window. */
export async function stackCode(
  s3: Pick<S3Client, "getObject">,
  bucket: string,
  intent: DeploymentIntent,
  template: Json,
  release: VerifiedRelease,
  signing?: {
    readonly store: SignedArchiveStore;
    readonly profileArn: string;
    readonly version: string;
    readonly configArn: string;
  },
) {
  const gate = intent.target.name === STACK_NAMES.gate;
  const hub = intent.target.name === STACK_NAMES.hub;
  const runtime = intent.target.name === STACK_NAMES.runtime;
  const signed = usesHubSigningConfig(intent.target.name) ? HUB_SIGNED_ARCHIVES[intent.target.name] : null;
  const signedFunctions: Readonly<Record<string, string>> = signed?.functions ?? {};
  const root = asObject(template);
  const refs = Object.fromEntries(
    Object.entries(intent.parameters).map(([key, value]) => [
      key,
      asObject(asObject(root.Parameters)[key]).Type === "CommaDelimitedList" ? value.split(",") : value,
    ]),
  );
  const inputs = {
    refs,
    getAtts: {},
    mappings: templateMappings(root),
    pseudo: {
      "AWS::AccountId": intent.account,
      "AWS::Region": intent.region,
      "AWS::Partition": "aws",
      "AWS::URLSuffix": "amazonaws.com",
    },
  };
  const conditions = evaluateConditions(root, inputs);
  const output: Record<string, string> = {};
  const verified = new Set<string>();
  const imageIndex = release.text.image.index;
  const image = `${intent.account}.dkr.ecr.${intent.region}.amazonaws.com/wardensec/${intent.install_id}/wardensec@${imageIndex}`;
  for (const [id, raw] of Object.entries(asObject(root.Resources))) {
    const resource = asObject(raw);
    if (typeof resource.Condition === "string" && conditions[resource.Condition] === false) continue;
    if (resource.Type === "AWS::ECS::TaskDefinition") {
      const containers = asObject(resource.Properties).ContainerDefinitions;
      if (
        !runtime ||
        !/^sha256:[0-9a-f]{64}$/.test(imageIndex) ||
        !Array.isArray(containers) ||
        containers.length === 0
      )
        return null;
      for (const container of containers) {
        if (normalise(asObject(container).Image ?? null, { ...inputs, conditions }) !== image) return null;
      }
      output[id] = imageIndex.slice("sha256:".length);
      continue;
    }
    if (resource.Type !== "AWS::Lambda::Function") continue;
    const properties = asObject(resource.Properties);
    const code = asObject(normalise(properties.Code ?? null, { ...inputs, conditions }));
    if (signed !== null) {
      const functionName = signedFunctions[id];
      const input = release.text.files.find(({ name }) => name === signed.file);
      const digest = typeof code.S3Key === "string" ? /^code\/([0-9a-f]{64})$/.exec(code.S3Key)?.[1] : undefined;
      if (
        functionName === undefined ||
        !input ||
        !signing ||
        digest === undefined ||
        Object.keys(code).length !== 3 ||
        code.S3Bucket !== bucket ||
        typeof code.S3Key !== "string" ||
        !isPinnedS3Version(code.S3ObjectVersion) ||
        normalise(properties.CodeSigningConfigArn ?? null, { ...inputs, conditions }) !== signing.configArn ||
        intent.parameters[signed.digestParameter] !== Buffer.from(digest, "hex").toString("base64")
      )
        return null;
      const archive = `${code.S3Key}/${code.S3ObjectVersion}`;
      if (!verified.has(archive)) {
        const accepted = await verifySignedArchive(signing.store, {
          release: release.text.release,
          input,
          profileArn: signing.profileArn,
          profileVersion: signing.version,
          key: code.S3Key,
          version: code.S3ObjectVersion,
          functionName,
          step: signed.step,
        });
        if (!accepted.ok) throw new SignedArchiveRefused(accepted.code, accepted.detail);
        verified.add(archive);
      }
      output[id] = input.sha256;
      continue;
    }
    const file = gate ? "wardensec-gate.zip" : hub && Object.hasOwn(HUB_ARCHIVES, id) ? HUB_ARCHIVES[id] : null;
    const line = release.text.files.find((entry) => entry.name === file);
    if (line === undefined) return null;
    if (
      Object.keys(code).length !== 3 ||
      code.S3Bucket !== bucket ||
      code.S3Key !== `code/${line.sha256}` ||
      !isPinnedS3Version(code.S3ObjectVersion)
    )
      return null;
    const archive = `${code.S3Key}/${code.S3ObjectVersion}`;
    if (!verified.has(archive)) {
      const object = await s3.getObject(bucket, code.S3Key, { versionId: code.S3ObjectVersion, maxBytes: line.bytes });
      if (object.versionId !== code.S3ObjectVersion || !fileMatches(line.name, object.body, line)) return null;
      verified.add(archive);
    }
    output[id] = line.sha256;
  }
  if (intent.target.name === STACK_NAMES.defend && intent.parameters.DeploymentStage === "prepare")
    return Object.keys(output).length === 0 ? output : null;
  if (signed !== null && Object.keys(signedFunctions).some((id) => !Object.hasOwn(output, id))) return null;
  return output;
}
