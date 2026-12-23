import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { openCore, ROOT } from "../open-core-paths.js";
import { CORE_LICENCE, npmVersion, packageLicence, packageMetadata } from "./npm-pack.js";

const registry = "https://registry.npmjs.org";
// Match the registry's provenance descriptor to both the envelope and the signed
// statement. The issuer, workflow and build type are pinned separately.
const predicate = z.string().regex(/^https:\/\/[a-z0-9.-]+\/provenance\/v1$/);
const workflow = ".github/workflows/npm-publish.yml";
const issuer = "https://token.actions.githubusercontent.com";
const legacy = ["0.0.0-stage", "0.0.1"];
const metadata = z.object({
  name: z.literal("wardensec"),
  version: z.string(),
  license: z.literal(CORE_LICENCE),
  repository: z.object({ url: z.string(), directory: z.literal("launcher/npm"), type: z.literal("git") }),
  dist: z.object({
    integrity: z.string(),
    attestations: z.object({ url: z.string(), provenance: z.object({ predicateType: predicate }) }).optional(),
  }),
});
const provenance = z.object({
  _type: z.literal("https://in-toto.io/Statement/v1"),
  predicateType: predicate,
  subject: z.tuple([z.object({ name: z.string(), digest: z.object({ sha512: z.string() }) })]),
  predicate: z.object({
    buildDefinition: z.object({
      buildType: z.literal("https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1"),
      externalParameters: z.object({
        workflow: z.object({ repository: z.string(), path: z.string(), ref: z.string() }),
      }),
      resolvedDependencies: z.tuple([z.object({ uri: z.string(), digest: z.object({ gitCommit: z.string() }) })]),
    }),
  }),
});
type Expected = { release: string; commit: string; repository: string; tarball: Buffer; privatePublisher?: boolean };
type Reader = (url: string) => Promise<unknown>;
type Verifier = (
  bundle: unknown,
  options: { certificateIssuer: string; certificateIdentityURI: RegExp; tlogThreshold: number; ctLogThreshold: number },
) => Promise<void>;

export async function checkRegistry(expected: Expected, read: Reader, verify: Verifier) {
  const version = npmVersion(expected.release);
  const { commit, repository, tarball } = expected;
  if (!/^[a-f0-9]{40}$/.test(commit) || !/^https:\/\/github\.com\/agent-labs-dev\/[a-z0-9.-]+$/.test(repository))
    throw new Error("Invalid release source");
  const ref = `refs/tags/npm/${expected.release}`;
  const digest = createHash("sha512").update(tarball).digest();
  const pkg = metadata.parse(await read(`${registry}/wardensec/${version}`));
  const url = `${registry}/-/npm/v1/attestations/wardensec@${version}`;
  if (
    pkg.version !== version ||
    pkg.repository.url !== `git+${repository}.git` ||
    pkg.dist.integrity !== `sha512-${digest.toString("base64")}`
  )
    throw new Error("Registry package differs from the release");
  const descriptor = pkg.dist.attestations;
  if (descriptor === undefined) {
    if (!expected.privatePublisher) throw new Error("Expected npm provenance");
  } else {
    if (descriptor.url !== url) throw new Error("Registry package differs from the release");
    const { attestations } = z
      .object({ attestations: z.array(z.object({ predicateType: z.string(), bundle: z.unknown() })) })
      .parse(await read(url));
    const { predicateType } = descriptor.provenance;
    const matches = attestations.filter((a) => a.predicateType === predicateType);
    if (matches.length !== 1) throw new Error("Expected exactly one npm provenance statement");
    const bundle = matches[0]?.bundle;
    const { dsseEnvelope } = z
      .object({
        dsseEnvelope: z.object({ payloadType: z.literal("application/vnd.in-toto+json"), payload: z.string() }),
      })
      .parse(bundle);
    const identity = `${repository}/${workflow}@${ref}`.replaceAll(".", "\\.");
    await verify(bundle, {
      certificateIssuer: issuer,
      certificateIdentityURI: new RegExp(`^${identity}$`),
      tlogThreshold: 1,
      ctLogThreshold: 1,
    });
    const statement = provenance.parse(JSON.parse(Buffer.from(dsseEnvelope.payload, "base64").toString("utf8")));
    const { externalParameters, resolvedDependencies } = statement.predicate.buildDefinition;
    const source = externalParameters.workflow;
    if (
      statement.predicateType !== predicateType ||
      statement.subject[0].name !== `pkg:npm/wardensec@${version}` ||
      statement.subject[0].digest.sha512 !== digest.toString("hex") ||
      source.repository !== repository ||
      source.ref !== ref ||
      source.path !== workflow ||
      resolvedDependencies[0].uri !== `git+${repository}@${ref}` ||
      resolvedDependencies[0].digest.gitCommit !== commit
    )
      throw new Error("Provenance does not bind the release, workflow and tarball");
  }
  for (const old of legacy) {
    const record = await read(`${registry}/wardensec/${old}`);
    if (
      !z
        .object({ name: z.literal("wardensec"), version: z.literal(old), deprecated: z.string().trim().min(1) })
        .safeParse(record).success
    )
      throw new Error(`Missing deprecation for wardensec@${old}`);
  }
}

async function registryRead(url: string) {
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Registry read failed");
  return response.json();
}

// After publication, run from the release checkout with the exact tarball produced by pack.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [release, commit, path, mode, ...extra] = process.argv.slice(2);
  if (!release || !commit || !path || (mode !== undefined && mode !== "--private-publisher") || extra.length)
    throw new Error("Usage: npm-check <release> <commit> <tarball> [--private-publisher]");
  const privatePublisher = mode === "--private-publisher";
  const { publication } = openCore();
  const pkg = packageMetadata(
    JSON.parse(readFileSync(join(ROOT, "launcher/npm/package.json"), "utf8")),
    publication,
    packageLicence(ROOT, publication),
  );
  const { url } = z.object({ url: z.string() }).parse(pkg.repository);
  const npm = resolve(dirname(process.execPath), "../lib/node_modules/npm/package.json");
  const verify: Verifier = (bundle, options) => {
    const sigstore: { verify: Verifier } = createRequire(npm)("sigstore");
    return sigstore.verify(bundle, options);
  };
  await checkRegistry(
    { release, commit, tarball: readFileSync(path), repository: url.slice(4, -4), privatePublisher },
    registryRead,
    verify,
  );
  process.stdout.write(
    privatePublisher
      ? "Registry metadata, tarball integrity and both legacy deprecations verified. Provenance was not required.\n"
      : "Registry provenance and both legacy deprecations verified.\n",
  );
}
