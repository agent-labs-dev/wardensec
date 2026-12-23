import { z } from "zod";
import { callAllPages } from "../install/aws-call.js";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import {
  DEPLOYMENT_TEMPLATE_FILES,
  type DeploymentIntent,
  deploymentTemplateFile,
} from "../install/deployment-intent.js";
import type { StartingState } from "../install/deployment-state.js";
import type { VerifiedRelease } from "../release/verify.js";
import type { SigningCustody } from "./signing-evidence.js";

const DIGEST = /^[0-9a-f]{64}$/;
const TEMPLATE_KEY = /^templates\/wardensec-[a-z-]+\/[0-9a-f]{64}\.yaml$/;
const CODE_KEY = /^(?:member-code|code)\/[0-9a-f]{64}$/;
const EVIDENCE_KEY = /^signing\/([0-9a-f]{64})\/([0-9a-f]{64})\/[0-9a-f]{64}\.json$/;
const VERSION = z.object({ Key: z.string(), VersionId: z.string() });
const LIST = z.object({ Versions: z.array(VERSION).optional(), DeleteMarkers: z.array(VERSION).optional() });

export interface ArtifactReferences {
  keys: Set<string>;
  signingInputs: Set<string>;
  retiredKeys: Set<string>;
  retiredSigningInputs: Set<string>;
}

export type HeldDeployment = Pick<DeploymentIntent, "target" | "region"> & { before: StartingState };

export function deploymentArtifacts(custody: Pick<SigningCustody, "account" | "region" | "installId">): string {
  return `wardensec-templates-${custody.account}-${custody.region}-${custody.installId}`;
}

function releaseArtifacts(releases: readonly VerifiedRelease[]) {
  const keys = new Set<string>();
  const signingInputs = new Set<string>();
  for (const release of releases) {
    for (const { name, sha256 } of release.text.files) {
      if (name.endsWith(".zip")) keys.add(`code/${sha256}`);
      if ((DEPLOYMENT_TEMPLATE_FILES as readonly string[]).includes(name))
        keys.add(`templates/${name.slice(0, -5)}/${sha256}.yaml`);
      if (["wardensec-signer.zip", "wardensec-verifier.zip", "wardensec-fence-writer.zip"].includes(name))
        signingInputs.add(sha256);
    }
  }
  return { keys, signingInputs };
}

/** Prove the live references from the two signed manifests and the named stacks' settled, held parameters. */
export function retainedDeploymentArtifacts(
  current: VerifiedRelease,
  incoming: VerifiedRelease,
  retired: readonly VerifiedRelease[],
  states: readonly HeldDeployment[],
  installedApplier: string,
  installId: string,
): ArtifactReferences | null {
  if (!DIGEST.test(installedApplier)) return null;
  const { keys, signingInputs } = releaseArtifacts([current, incoming]);
  keys.add(`code/${installedApplier}`);
  const past = releaseArtifacts(retired);
  const files = new Map(current.text.files.map((entry) => [entry.name, entry.sha256]));
  const seen = new Set<string>();
  for (const { before, target, region } of states) {
    if (before.stack_id === null) continue;
    const params = before.parameters;
    if (params.InstallId !== undefined && params.InstallId !== installId) continue;
    const file = deploymentTemplateFile(target, region);
    if (file === null || current.text.canon.find(({ name }) => name === file)?.sha256 !== before.template_sha256)
      return null;
    seen.add(target.name);
    if (target.name === STACK_NAMES.hub && params.ReleaseSha256 !== current.release_sha256) return null;
    if (
      target.name === STACK_NAMES.gate &&
      (params.GateZipSha256 !== files.get("wardensec-gate.zip") || !isPinnedS3Version(params.GateZipVersion))
    )
      return null;
    if (target.name === STACK_NAMES.edge || target.name === STACK_NAMES.defend) {
      const edge = target.name === STACK_NAMES.edge;
      const key = params[edge ? "SignerSignedKey" : "VerifierSignedKey"] ?? "";
      const version = params[edge ? "SignerCodeVersion" : "VerifierSignedVersion"];
      if (!CODE_KEY.test(key) || !isPinnedS3Version(version)) return null;
      keys.add(key);
    }
  }
  return seen.has(STACK_NAMES.gate) && seen.has(STACK_NAMES.hub)
    ? { keys, signingInputs, retiredKeys: past.keys, retiredSigningInputs: past.signingInputs }
    : null;
}

/** Prune exact versions, leaving historical release proofs available to the independent ledger fold. */
export async function pruneDeploymentArtifacts(
  custody: SigningCustody,
  retained: ArtifactReferences,
  stillCurrent: () => Promise<boolean>,
): Promise<number | null> {
  const { aws, account } = custody;
  const Bucket = deploymentArtifacts(custody);
  const versions = [];
  for (const Prefix of ["templates/", "code/", "member-code/", "signing/"]) {
    const pages = await callAllPages(
      aws,
      "s3",
      "ListObjectVersions",
      {
        Bucket,
        Prefix,
        ExpectedBucketOwner: account,
      },
      LIST,
    );
    for (const { Versions = [], DeleteMarkers = [] } of pages) {
      for (const entry of [...Versions, ...DeleteMarkers]) {
        if (!entry.Key.startsWith(Prefix) || !isPinnedS3Version(entry.VersionId)) return null;
        versions.push(entry);
      }
    }
  }
  const keys = new Set(retained.keys);
  const retiring = new Set(retained.retiredKeys);
  const receipts = versions.flatMap(({ Key }) => {
    const match = EVIDENCE_KEY.exec(Key);
    return match?.[1] && match[2] ? [{ key: Key, input: match[1], output: match[2] }] : [];
  });
  // A content address can appear on either side of a signing relationship. Close the kept set
  // over all its receipts before deciding which versions are eligible for deletion.
  let count = -1;
  while (count !== keys.size) {
    count = keys.size;
    for (const { key, input, output } of receipts) {
      if (
        !keys.has(key) &&
        !retained.signingInputs.has(input) &&
        !keys.has(`member-code/${output}`) &&
        !keys.has(`code/${output}`)
      )
        continue;
      keys.add(key);
      keys.add(`code/${input}`);
      keys.add(`code/${output}`);
      keys.add(`member-code/${output}`);
    }
  }
  for (const { key, input, output } of receipts) {
    if (!retained.retiredSigningInputs.has(input)) continue;
    retiring.add(key);
    retiring.add(`code/${output}`);
    retiring.add(`member-code/${output}`);
  }
  const removed = versions.filter(
    ({ Key }) =>
      retiring.has(Key) && !keys.has(Key) && (TEMPLATE_KEY.test(Key) || CODE_KEY.test(Key) || EVIDENCE_KEY.test(Key)),
  );
  if (removed.length === 0) return 0;
  for (const { Key, VersionId } of removed) {
    if (!(await stillCurrent())) return null;
    await aws.call("s3", "DeleteObject", { Bucket, Key, VersionId, ExpectedBucketOwner: account }, z.unknown());
  }
  return removed.length;
}
