import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  BOT_TOKEN,
  EXTERNAL_ID,
  HMAC_KEY_B64,
  MINIMAL_CONFIG_YAML,
  modelsLock,
} from "../../model/__fixtures__/samples.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import type { ConfigPaths } from "../paths.js";

// A throwaway on-disk estate mirroring the CronJob mounts: config, policy dir, secret dirs, namespace file.
export interface EstateOptions {
  config?: string;
  policy?: string;
  allowlists?: string;
  suppressions?: string;
  // the roster; undefined = none written.
  operators?: string;
  // undefined = the default scanner secrets; null = none written.
  secrets?: Record<string, string> | null;
  sinkSecrets?: Record<string, string> | null;
  namespace?: string | null;
  modelsLock?: string | null;
  // Secret wardensec-embers' embers.json; undefined = not mounted (no file).
  embers?: string;
}

// `policyDir` is where an install before mounted its policy files, and `sinkSecretsDir` where the sink's were. Nothing
// reads either any more (there is no ConfigPaths field for them); a test writes a retired file there to prove the loader
// never opens it.
export function makeEstate(
  o: EstateOptions = {},
): ConfigPaths & { readonly policyDir: string; readonly sinkSecretsDir: string } {
  const root = makeTempDir("warden-estate-");
  const policyDir = join(root, "policy");
  const secretsDir = join(root, "secrets");
  const sinkSecretsDir = join(root, "sink-secrets");
  mkdirSync(policyDir);
  mkdirSync(secretsDir);
  mkdirSync(sinkSecretsDir);

  const configFile = join(root, "config.yaml");
  writeFileSync(configFile, o.config ?? MINIMAL_CONFIG_YAML);
  if (o.policy !== undefined) writeFileSync(join(policyDir, "policy.yaml"), o.policy);
  if (o.allowlists !== undefined) writeFileSync(join(policyDir, "allowlists.yaml"), o.allowlists);
  if (o.suppressions !== undefined) writeFileSync(join(policyDir, "suppressions.yaml"), o.suppressions);
  if (o.operators !== undefined) writeFileSync(join(policyDir, "operators.yaml"), o.operators);

  const secrets =
    o.secrets === undefined ? { external_id: EXTERNAL_ID, fingerprint_hmac_key: HMAC_KEY_B64 } : o.secrets;
  for (const [name, value] of Object.entries(secrets ?? {})) writeFileSync(join(secretsDir, name), `${value}\n`);
  const sink = o.sinkSecrets === undefined ? { slack_bot_token: BOT_TOKEN } : o.sinkSecrets;
  for (const [name, value] of Object.entries(sink ?? {})) writeFileSync(join(sinkSecretsDir, name), value);

  const namespaceFile = join(root, "namespace");
  if (o.namespace !== null) writeFileSync(namespaceFile, `${o.namespace ?? "wardensec"}\n`);
  const modelsLockFile = join(root, "models.lock");
  if (o.modelsLock !== null) writeFileSync(modelsLockFile, o.modelsLock ?? JSON.stringify(modelsLock()));

  const embersDir = join(root, "embers");
  if (o.embers !== undefined) {
    mkdirSync(embersDir);
    writeFileSync(join(embersDir, "embers.json"), o.embers);
  }

  // the push step's staged Secret, unmounted unless a test writes it.
  const pushStagedDir = join(root, "push-staged");
  return {
    configFile,
    policyDir,
    secretsDir,
    sinkSecretsDir,
    namespaceFile,
    modelsLock: modelsLockFile,
    embersDir,
    pushStagedDir,
  };
}
