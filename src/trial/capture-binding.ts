import { z } from "zod";
import { productionArtifacts, productionAuthorities, productionManifest } from "./artifacts.js";
import { partitionOf } from "./broker.js";
import { readWorkerBinding } from "./worker-schema.js";

const context = z.strictObject({
  run: z.string().regex(/^wd-trial-[a-f0-9]{32}$/),
  binding: z.unknown(),
});

export function captureBinding(raw: unknown) {
  const { run, binding } = context.parse(raw);
  const worker = readWorkerBinding(binding);
  const { release, scope, command } = worker;
  const { manifest, authorities } = productionArtifacts();
  if (
    scope.partition !== partitionOf(scope.region) ||
    release.manifestSha256 !== manifest.sha256 ||
    release.authoritySha256 !== authorities.sha256 ||
    !productionAuthorities.authorities.some((row) => row.id === "sts" && row.region === scope.region) ||
    !productionManifest.operations.some((op) => op.phase === "inventory" && op.commands.includes(command))
  )
    throw new Error("TRIAL_CAPTURE_CONTRACT");
  return { run, worker };
}
