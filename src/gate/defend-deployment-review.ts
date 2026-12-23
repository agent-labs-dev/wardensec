import { canon } from "../authority/kernel/canon.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  type DeploymentIntent,
  deploymentTemplateFile,
  HUB_DEPLOYMENT_ARCHIVES,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import { type StartingState, startingStateSha256 } from "../install/deployment-state.js";
import { type Json, parseTemplateStrict } from "../release/canon.js";
import { type CfnObject, evaluateConditions } from "../release/cfn-values.js";
import { fileMatches } from "../release/files.js";
import type { VerifiedRelease } from "../release/verify.js";

type Target = Pick<DeploymentIntent, "account" | "region" | "target">;

function object(value: Json | undefined): CfnObject {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
}

/** Only the verified release and read-only estate values reach the consent card. */
export function defendIntent(input: {
  target: Target;
  installId: string;
  release: VerifiedRelease;
  bytes: Uint8Array;
  before: StartingState;
  desired: Readonly<Record<string, string>>;
  nonce: string;
}): DeploymentIntent | null {
  const { target, installId, release, bytes, before, desired, nonce } = input;
  const file = deploymentTemplateFile(target.target, target.region);
  const line = release.text.files.find(({ name }) => name === file);
  if (!line || file === null || !fileMatches(file, bytes, line)) return null;
  const template = object(parseTemplateStrict(bytes));
  const declared = object(template.Parameters);
  if (Object.keys(desired).some((key) => !Object.hasOwn(declared, key))) return null;
  const parameters: Record<string, string> = {};
  const refs: Record<string, string | readonly string[]> = {};
  for (const [key, spec] of Object.entries(declared)) {
    const definition = object(spec);
    const live = before.stack_id === null ? undefined : before.parameters[key];
    const held =
      desired[key] ??
      live ??
      (typeof definition.Default === "string" || typeof definition.Default === "number"
        ? String(definition.Default)
        : undefined);
    if (held === undefined || held === "****") return null;
    parameters[key] = held;
    refs[key] = definition.Type === "CommaDelimitedList" ? held.split(",") : held;
  }
  const conditions = evaluateConditions(template, {
    refs,
    getAtts: {},
    pseudo: {
      "AWS::AccountId": target.account,
      "AWS::Region": target.region,
      "AWS::Partition": "aws",
      "AWS::URLSuffix": "amazonaws.com",
    },
  });
  const code: Record<string, string> = {};
  for (const [id, raw] of Object.entries(object(template.Resources))) {
    const resource = object(raw);
    if (
      resource.Type !== "AWS::Lambda::Function" ||
      (typeof resource.Condition === "string" && conditions[resource.Condition] === false)
    )
      continue;
    const archive =
      target.target.name === STACK_NAMES.defend
        ? "wardensec-verifier.zip"
        : target.target.name === STACK_NAMES.memberDefend
          ? "wardensec-fence-writer.zip"
          : (HUB_DEPLOYMENT_ARCHIVES as Readonly<Record<string, string>>)[id];
    const digest = release.text.files.find(({ name }) => name === archive)?.sha256;
    if (digest === undefined) return null;
    code[id] = digest;
  }
  return readDeploymentIntent(
    canon({
      ...target,
      v: 2,
      install_id: installId,
      release_sha256: release.release_sha256,
      template_sha256: line.sha256,
      parameters,
      code,
      before_sha256: startingStateSha256(before),
      nonce,
    }),
  );
}
