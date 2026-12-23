import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { exactly, isObject, isSha256 } from "../authority/kernel/kinds/read.js";
import { isPinnedS3Version } from "./contract.js";

export const SIGNING_JOB_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const SIGNING_PROFILE = /^arn:aws:signer:[a-z0-9-]+:[0-9]{12}:\/signing-profiles\/[A-Za-z0-9_]{2,64}$/;
export const SIGNING_PROFILE_VERSION = /^[A-Za-z0-9]{10}$/;

export function protectedSignedArchiveKey(signerKey: string, digest: string): string {
  return `${signerKey.startsWith("signed/wardensec-fence-writer/") ? "member-code" : "code"}/${digest}`;
}

export function signingOutputKey(key: string, inputSha256: string): boolean {
  const match = /^signed\/[A-Za-z0-9-]+\/([0-9a-f]{64})\/[A-Za-z0-9._-]{1,128}$/.exec(key);
  return match?.[1] === inputSha256;
}

export interface SigningEvidence {
  readonly v: 1;
  readonly input_sha256: string;
  readonly profile_arn: string;
  readonly profile_version: string;
  readonly job_id: string;
  readonly signer_output: { readonly key: string; readonly version: string };
  /** The protected copy of the signed output. */
  readonly output: { readonly key: string; readonly version: string; readonly sha256: string };
}

export function signingEvidencePrefix(inputSha256: string, outputSha256: string): string {
  return `signing/${inputSha256}/${outputSha256}/`;
}

export function signingEvidenceKey(evidence: SigningEvidence, recordSha256: string): string {
  return `${signingEvidencePrefix(evidence.input_sha256, evidence.output.sha256)}${recordSha256}.json`;
}

export function readSigningEvidence(text: string): SigningEvidence | null {
  const parsed = parseCanonical(text);
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const value = parsed.value;
  const output = value.output;
  const signerOutput = value.signer_output;
  if (
    !exactly(value, ["v", "input_sha256", "profile_arn", "profile_version", "job_id", "signer_output", "output"]) ||
    value.v !== 1 ||
    !isSha256(value.input_sha256) ||
    typeof value.profile_arn !== "string" ||
    !SIGNING_PROFILE.test(value.profile_arn) ||
    typeof value.profile_version !== "string" ||
    !SIGNING_PROFILE_VERSION.test(value.profile_version) ||
    typeof value.job_id !== "string" ||
    !SIGNING_JOB_ID.test(value.job_id) ||
    !isObject(signerOutput) ||
    !exactly(signerOutput, ["key", "version"]) ||
    typeof signerOutput.key !== "string" ||
    !signingOutputKey(signerOutput.key, value.input_sha256) ||
    !isPinnedS3Version(signerOutput.version) ||
    !isObject(output) ||
    !exactly(output, ["key", "version", "sha256"]) ||
    !isSha256(output.sha256) ||
    output.key !== protectedSignedArchiveKey(signerOutput.key, output.sha256) ||
    !isPinnedS3Version(output.version)
  )
    return null;
  return {
    v: 1,
    input_sha256: value.input_sha256,
    profile_arn: value.profile_arn,
    profile_version: value.profile_version,
    job_id: value.job_id,
    signer_output: { key: signerOutput.key, version: signerOutput.version },
    output: { key: output.key, version: output.version, sha256: output.sha256 },
  };
}

export function signingEvidenceText(evidence: SigningEvidence): string {
  return canon(evidence);
}
