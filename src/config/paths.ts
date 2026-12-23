import { fileURLToPath } from "node:url";

// Mount points from the CronJob and the secret layout.
export interface ConfigPaths {
  configFile: string;
  secretsDir: string;
  namespaceFile: string;
  modelsLock: string;
  // Secret wardensec-embers (src/embers/registry.ts): the decoys' identifiers, mounted read-only into the scanner
  // only.
  embersDir: string;
  // Secret wardensec-push-staged, the push step's staged values (`notify_address`, one per line, and
  // `webhook_signing_key`), written by the install gate after proving each applied secret.stage and mounted read-only
  // into the scanner only. Absent until the gate first writes it.
  pushStagedDir: string;
}

export const DEFAULT_PATHS: Readonly<ConfigPaths> = {
  configFile: "/etc/wardensec/config.yaml",
  secretsDir: "/var/run/secrets/wardensec",
  embersDir: "/var/run/secrets/wardensec-embers",
  pushStagedDir: "/var/run/secrets/wardensec-push",
  namespaceFile: "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
  // Compiled into the image beside package.json.
  modelsLock: fileURLToPath(new URL("../../models.lock", import.meta.url)),
};

const ENV_KEYS: Readonly<Record<keyof ConfigPaths, string>> = {
  configFile: "WARDEN_CONFIG",
  secretsDir: "WARDEN_SECRETS_DIR",
  namespaceFile: "WARDEN_NAMESPACE_FILE",
  modelsLock: "WARDEN_MODELS_LOCK",
  embersDir: "WARDEN_EMBERS_DIR",
  pushStagedDir: "WARDEN_PUSH_STAGED_DIR",
};

export function resolvePaths(overrides: Partial<ConfigPaths> = {}, env: NodeJS.ProcessEnv = process.env): ConfigPaths {
  const out: ConfigPaths = { ...DEFAULT_PATHS };
  for (const key of Object.keys(ENV_KEYS) as (keyof ConfigPaths)[]) {
    const fromEnv = env[ENV_KEYS[key]];
    const fromOverride = overrides[key];
    if (fromOverride !== undefined) out[key] = fromOverride;
    else if (fromEnv !== undefined && fromEnv !== "") out[key] = fromEnv;
  }
  return out;
}
