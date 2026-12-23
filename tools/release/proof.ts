import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { owedProofDeps } from "../../src/cli/proof.js";
import { ATTESTOR_OWED } from "../../src/proof/attestor-fn.js";
import { CatalogError, expectTable, validPack } from "../../src/proof/catalog.js";
import { moduleTemplate } from "../../src/proof/module/template.js";
import { PROOF_MODULE_LAUNCH_OWED, PROOF_MODULE_OWED } from "../../src/proof/module.js";
import { PRODUCER_OWED } from "../../src/proof/producer.js";
import { referenceArena } from "../../src/proof/reference.js";
import { RUNNER_OWED } from "../../src/proof/runner/io/index.js";
import { reachGaps } from "../../src/proof/runner/io/reach.js";
import { TEARDOWN_OWED } from "../../src/proof/runner/io/teardown.js";
import { runnerActuates } from "../../src/proof/runner/lambda.js";
import { STOP_OWED } from "../../src/proof/stop-fn.js";
import { PROOF_FILES } from "../../src/release/files.js";
import { buildRegistry, registryText } from "../proof-registry.js";

// Internal record of what stands between the Proof code and a release. Proof is out of the product:
// the release build does not consult anything here, writes none of these files and lists none of them in release.txt.
// proofGaps() stays as the list of what is still owed (each piece names the module that owes it), and the source
// checks below stay so the catalogue, registry and module template cannot drift while the feature waits. The reference
// arena, the core catalogue, the registry and the module template are checked against their sources, the module
// template rendered twice and byte-equal; none of them is a release file.

export const PROOF_SOURCES = {
  catalogue: "src/proof/packs/core.json",
  registry: "src/proof/packs/registry.json",
  expect: "src/proof/packs/core.expect.txt",
} as const;

export class ProofTreeError extends Error {
  override readonly name = "ProofTreeError";
}

function read(root: string, rel: string): Buffer {
  const p = join(root, rel);
  if (!existsSync(p)) throw new ProofTreeError(`${rel}: missing from the checkout`);
  return readFileSync(p);
}

/** What stops a Proof running from a release built from this checkout; empty when one can. */
export function proofGaps(): string[] {
  return [
    ...owedProofDeps().map((k) => `the proof command's ${k} is not wired`),
    ...(runnerActuates() ? [] : ["the runner carries no actuator (RELEASE_IO)"]),
    ...RUNNER_OWED.map((m) => `the runner: ${m} is not wired`),
    ...PROOF_MODULE_OWED.map((m) => `the Proof module stack: ${m} is not rendered`),
    ...PROOF_MODULE_LAUNCH_OWED.map((m) => `the Proof module stack: ${m} is not wired`),
    ...ATTESTOR_OWED.map((m) => `the attestor function: ${m} is not wired`),
    ...reachGaps().map((m) => `the run's reach: ${m}`),
    ...TEARDOWN_OWED.map((m) => `the teardown: ${m}`),
    ...STOP_OWED.map((m) => `the kill switch: ${m}`),
    ...PRODUCER_OWED.map((m) => `the statement: ${m}`),
  ];
}

/** The release keys the module template names, `releases/${Release}/<file>`: what CloudFormation fetches. */
const RELEASE_KEY = /releases\/\$\{Release\}\/([^"\\\s]+)/g;

/**
 * The Proof module stack's template as the release carries it: the bytes of the render for the reference install (its
 * account, Region and install names are slots, template.ts), rendered twice and byte-equal, in the canonical form it is
 * written in, and naming only keys the release lists.
 */
export function moduleFile(): Buffer {
  const a = moduleTemplate();
  const b = moduleTemplate();
  if (a.body !== b.body) {
    throw new ProofTreeError(`${PROOF_FILES.module}: the module template does not re-render byte-equal`);
  }
  if (`${JSON.stringify(JSON.parse(a.body), null, 1)}\n` !== a.body) {
    throw new ProofTreeError(`${PROOF_FILES.module}: the module template is not in its canonical form`);
  }
  const files = new Set<string>(Object.values(PROOF_FILES));
  const named = new Set([...a.body.matchAll(RELEASE_KEY)].map((m) => m[1] as string));
  const unknown = [...named].filter((k) => !files.has(k));
  if (unknown.length > 0) {
    throw new ProofTreeError(`${PROOF_FILES.module}: names ${unknown.join(", ")}, which the release does not carry`);
  }
  const unnamed = [PROOF_FILES.runner, PROOF_FILES.stop, PROOF_FILES.attestor].filter((k) => !named.has(k));
  if (unnamed.length > 0) {
    throw new ProofTreeError(`${PROOF_FILES.module}: does not launch ${unnamed.join(", ")}`);
  }
  return Buffer.from(a.body, "utf8");
}

/** The Proof release files, refused while any gap stands (`gaps`, proofGaps() by default). */
export function proofTreeFiles(root: string, gaps: readonly string[] = proofGaps()): Map<string, Buffer> {
  const files = checkedProofSources(root);
  if (gaps.length > 0) throw new ProofTreeError(`a Proof cannot run from this release: ${gaps.join("; ")}`);
  return files;
}

function checkedProofSources(root: string): Map<string, Buffer> {
  const registry = read(root, PROOF_SOURCES.registry);
  if (registry.toString("utf8") !== registryText(buildRegistry(read(root, "techniques.json").toString("utf8")))) {
    throw new ProofTreeError(
      `${PROOF_SOURCES.registry}: not the registry this build makes (run tsx tools/proof-registry.ts --write)`,
    );
  }
  let pack: ReturnType<typeof validPack>["pack"];
  try {
    pack = validPack(join(root, PROOF_SOURCES.catalogue)).pack;
  } catch (e) {
    if (e instanceof CatalogError) throw new ProofTreeError(`${PROOF_SOURCES.catalogue}: ${e.problems.join("; ")}`);
    throw e;
  }
  if (pack.registry !== "registry.json") {
    throw new ProofTreeError(`${PROOF_SOURCES.catalogue}: names registry ${pack.registry}, not registry.json`);
  }
  if (read(root, PROOF_SOURCES.expect).toString("utf8") !== expectTable(pack)) {
    throw new ProofTreeError(`${PROOF_SOURCES.expect}: not the expect table the pack makes`);
  }
  return new Map([
    [PROOF_FILES.arena, Buffer.from(referenceArena().body, "utf8")],
    [PROOF_FILES.catalogue, read(root, PROOF_SOURCES.catalogue)],
    [PROOF_FILES.module, moduleFile()],
    [PROOF_FILES.registry, registry],
  ]);
}
