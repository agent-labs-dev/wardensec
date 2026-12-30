import { readFileSync } from "node:fs";
import { join } from "node:path";
import canonicalize from "canonicalize";
import { parse as parseYaml } from "yaml";
import type { z } from "zod";
import {
  hubAccountOf,
  type LoadedConfig,
  ModelsLock,
  OperatorsFile,
  REVIEW_DAY_AHEAD_MS,
  retiredConfigIssues,
  ScannerSecrets,
  WardenConfig,
} from "../model/config.js";
import {
  type ConfigInvalidCode,
  ConfigInvalidError,
  type ConfigIssue,
  SecretMissingError,
  WardenError,
} from "../model/errors.js";
import { type Sha256Hex, sha256Hex } from "../model/primitives.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";
import { kernelDefaultPolicy } from "./ledger-policy.js";
import { type ConfigPaths, resolvePaths } from "./paths.js";

// What a command needs from the mounts. Everything is validated before any network call.
export interface ConfigNeeds {
  policy: boolean;
  secrets: boolean;
  namespace: boolean;
  models: boolean;
}

export const NEEDS_NONE: Readonly<ConfigNeeds> = {
  policy: false,
  secrets: false,
  namespace: false,
  models: false,
};
export const NEEDS_RUN: Readonly<ConfigNeeds> = {
  policy: true,
  secrets: true,
  namespace: true,
  models: true,
};

export interface LoadOptions {
  paths?: Partial<ConfigPaths>;
  env?: NodeJS.ProcessEnv;
  needs?: Partial<ConfigNeeds>;
  // On ECS, where no namespace file exists: the cluster the task metadata named at the ECS start
  // (runtime/ecs-boot.ts). Absent everywhere else.
  ecsTask?: { readonly clusterArn: string };
}

const ECS_CLUSTER_ARN = /^arn:aws:ecs:[a-z0-9-]{1,32}:(\d{12}):cluster\/([A-Za-z0-9_-]{1,255})$/;
const STATE_ACCOUNT = /^wardensec-state-(\d{12})-/;

// The files read from a policy mount: none.
export const POLICY_FILES: Readonly<Record<string, string>> = Object.freeze({});

function isEnoent(e: unknown): boolean {
  return typeof e === "object" && e !== null && (e as { code?: string }).code === "ENOENT";
}

function issuesOf(error: z.ZodError): ConfigIssue[] {
  return error.issues.map((i) => ({ path: i.path.map(String).join("."), message: i.message }));
}

function codeFor(issues: readonly ConfigIssue[]): ConfigInvalidCode {
  if (issues.some((i) => i.path === "admission.managers")) return "ADMISSION_MANAGERS_UNSET";
  if (issues.some((i) => i.path === "partition")) return "PARTITION_UNSUPPORTED";
  return "CONFIG_INVALID";
}

export function readTextIfExists(file: string): string | undefined {
  try {
    return readFileSync(file, "utf8");
  } catch (e) {
    if (isEnoent(e)) return undefined;
    throw e;
  }
}

const YAML_ALIAS_LIMIT = 100;

function yamlInvalid(e: unknown, source: string): ConfigInvalidError {
  const message = e instanceof Error ? e.message : String(e);
  return new ConfigInvalidError("CONFIG_INVALID", source, [{ path: "", message: `YAML: ${message}` }]);
}

function mappingOf(doc: unknown, source: string): Record<string, unknown> {
  if (doc === null || doc === undefined) return {};
  if (typeof doc !== "object" || Array.isArray(doc)) {
    throw new ConfigInvalidError("CONFIG_INVALID", source, [
      { path: "", message: "expected a mapping at the top level" },
    ]);
  }
  return doc as Record<string, unknown>;
}

// YAML 1.2 core schema: no timestamps, no yes/no booleans, no custom tags.
export function parseYamlObject(text: string, source: string): Record<string, unknown> {
  let doc: unknown;
  try {
    doc = parseYaml(text, { uniqueKeys: true, maxAliasCount: YAML_ALIAS_LIMIT });
  } catch (e) {
    throw yamlInvalid(e, source);
  }
  return mappingOf(doc, source);
}

export function readYamlDocument(file: string): Record<string, unknown> {
  const text = readTextIfExists(file);
  if (text === undefined) {
    throw new ConfigInvalidError("CONFIG_MISSING", file, [{ path: "", message: "file not found" }]);
  }
  return parseYamlObject(text, file);
}

export function parseDocument<S extends z.ZodType>(schema: S, doc: unknown, source: string): z.output<S> {
  const result = schema.safeParse(doc);
  if (!result.success) {
    const issues = issuesOf(result.error);
    throw new ConfigInvalidError(codeFor(issues), source, issues);
  }
  return result.data;
}

function readSecretFile(dir: string, name: string, required: boolean): string | undefined {
  const file = join(dir, name);
  const text = readTextIfExists(file);
  if (text === undefined) {
    if (required) throw new SecretMissingError(file);
    return undefined;
  }
  return text.replace(/[\r\n]+$/u, "");
}

function stripUndefined<T extends Record<string, string | undefined>>(o: T): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined) out[k] = v;
  return out;
}

// Exported for tools/policy-files.test.ts: the day a review is held against.
export function futureReviewDay(now: Date): string {
  return new Date(now.getTime() + REVIEW_DAY_AHEAD_MS).toISOString().slice(0, 10);
}

export function documentHash(doc: unknown): Sha256Hex {
  return sha256Hex(canonicalize(doc) ?? "null");
}

const RELEASE_SHA256 = /^[0-9a-f]{64}$/;

// `setup reader` writes the release beside the config, not in its schema: it says which files judge the signed records
// and is no setting, so it is no part of the config hash.
function takeReaderRelease(
  doc: Record<string, unknown>,
  source: string,
): { rawConfig: Record<string, unknown>; readerRelease?: NonNullable<LoadedConfig["readerRelease"]> } {
  if (!Object.hasOwn(doc, "reader_release")) return { rawConfig: doc };
  const { reader_release: block, ...rawConfig } = doc;
  const fields = typeof block === "object" && block !== null && !Array.isArray(block) ? block : {};
  const { release_sha256, kernel_sha256, bucket, ...others } = fields as Record<string, unknown>;
  const isHash = (v: unknown): v is string => typeof v === "string" && RELEASE_SHA256.test(v);
  if (
    !isHash(release_sha256) ||
    !isHash(kernel_sha256) ||
    typeof bucket !== "string" ||
    Object.keys(others).length > 0
  ) {
    throw new ConfigInvalidError("CONFIG_INVALID", source, [
      { path: "reader_release", message: "expected exactly release_sha256, kernel_sha256 and bucket" },
    ]);
  }
  return { rawConfig, readerRelease: { release: { release_sha256, kernel_sha256 }, bucket } };
}

// Loads and validates config.yaml, the secret files and models.lock in that order.
export function loadConfig(options: LoadOptions = {}): LoadedConfig {
  const paths = resolvePaths(options.paths, options.env);
  const needs: ConfigNeeds = { ...NEEDS_NONE, ...options.needs };
  const warnings: string[] = [];

  const env = options.env ?? process.env;
  const installed = options.ecsTask !== undefined || env.KUBERNETES_SERVICE_HOST !== undefined;
  // An installed config keeps the block, and the strict schema refuses it: a cluster is not told its release this way.
  const document = readYamlDocument(paths.configFile);
  const { rawConfig, readerRelease } = installed
    ? { rawConfig: document }
    : takeReaderRelease(document, paths.configFile);
  // Before the schema, so a leftover Slack block is refused with the sentence that says where Slack went.
  const retired = retiredConfigIssues(rawConfig);
  if (retired.length > 0) throw new ConfigInvalidError("CONFIG_INVALID", paths.configFile, retired);
  const config = parseDocument(WardenConfig, rawConfig, paths.configFile);
  // The same name `setup reader` checks before it writes one: this install's, in the account its state bucket names.
  const releaseBucket = `wardensec-release-${hubAccountOf(config.state.bucket)}-${config.instance_id}`;
  if (readerRelease !== undefined && readerRelease.bucket !== releaseBucket) {
    throw new ConfigInvalidError("CONFIG_INVALID", paths.configFile, [
      { path: "reader_release", message: "bucket is not the release bucket of this install" },
    ]);
  }

  // Detection's policy keys start from the kernel's defaults; the run replaces them with the ledger's once the
  // authority fold has run (run/steps/scope.ts).
  const { policy, allowlists } = kernelDefaultPolicy();
  // The frozen decision ledger's operators: none.
  const operators = parseDocument(OperatorsFile, {}, paths.configFile);

  const loaded: LoadedConfig = {
    config,
    policy,
    allowlists,
    // Suppressions and class acceptances are the ledger's (config/policy.ts withLedgerPolicy puts them on the run).
    suppressions: [],
    invalid_suppressions: [],
    operators,
    hashes: {
      // The config hash an install with no operators file always carried: `policy` and the operators are those of the
      // retired files left empty, so every existing ledger record keeps its hash.
      config_hash: documentHash({ config: rawConfig, policy: {} }),
      // The hash an install that shipped the empty file carried, so its records keep it until the ledger holds one.
      suppressions_hash: documentHash({ suppressions: [] }),
      allowlists_hash: documentHash({}),
    },
    warnings,
    ...(installed ? { installedScanner: true as const } : {}),
    ...(options.ecsTask === undefined ? {} : { hosting: "ecs" as const }),
    ...(readerRelease === undefined ? {} : { readerRelease }),
  };

  if (needs.secrets) {
    const dir = paths.secretsDir;
    // external_id is optional: no spoke trust requires an sts:ExternalId, and the hub never seeds one into the scanner
    // secret.
    const listed = Array.isArray(config.accounts) ? config.accounts : null;
    const raw = stripUndefined({
      external_id: readSecretFile(dir, "external_id", false),
      fingerprint_hmac_key: readSecretFile(dir, "fingerprint_hmac_key", true),
      fingerprint_hmac_key_prev: readSecretFile(dir, "fingerprint_hmac_key_prev", false),
    });
    loaded.secrets = parseDocument(ScannerSecrets, raw, `${dir}/*`);
    for (const account of listed ?? []) {
      if (account.external_id_ref !== undefined) readSecretFile(dir, account.external_id_ref, true);
    }
  }

  if (needs.namespace && options.ecsTask !== undefined) {
    // The task's own cluster stands where the namespace file stands on EKS: Warden's cluster is named as its namespace,
    // in the account that holds the state bucket.
    const m = ECS_CLUSTER_ARN.exec(options.ecsTask.clusterArn);
    const account = STATE_ACCOUNT.exec(config.state.bucket)?.[1];
    if (m === null || m[1] !== account || m[2] !== config.namespace) {
      throw new ConfigInvalidError("NAMESPACE_MISMATCH", "ECS task metadata", [
        {
          path: "namespace",
          message: `the task's cluster is not cluster ${config.namespace} in the state bucket's account`,
        },
      ]);
    }
  } else if (needs.namespace) {
    const ns = readTextIfExists(paths.namespaceFile)?.trim();
    if (ns === undefined) {
      throw new ConfigInvalidError("NAMESPACE_MISMATCH", paths.namespaceFile, [
        { path: "namespace", message: "downward-API namespace file absent; the config namespace cannot be asserted" },
      ]);
    }
    if (ns !== config.namespace) {
      throw new ConfigInvalidError("NAMESPACE_MISMATCH", paths.namespaceFile, [
        { path: "namespace", message: `namespace ${ns} != config namespace ${config.namespace}` },
      ]);
    }
  }

  if (needs.models) {
    const text = readTextIfExists(paths.modelsLock);
    if (text === undefined) {
      if (!installed) warnings.push(`${paths.modelsLock} absent: model layer disabled`);
    } else {
      try {
        let doc: unknown;
        try {
          doc = JSON.parse(text);
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          throw new ConfigInvalidError("CONFIG_INVALID", paths.modelsLock, [{ path: "", message: `JSON: ${message}` }]);
        }
        const models = parseDocument(ModelsLock, doc, paths.modelsLock);
        if (installed) loaded.installedModelLock = models;
        else loaded.models = models;
      } catch (error) {
        if (!installed) throw error;
        warnings.push("Could not read the investigation limits. The scanner can still run its rules.");
      }
    }
  }

  return loaded;
}

// Boot wrapper: logs the failure (issues carry paths and messages, never values) and exits with the error's code — 65
// for invalid config, 64 for a missing secret — before any network call.
export function loadConfigOrExit(
  options: LoadOptions,
  log: ObsLog,
  exit: (code: number) => never = (code) => process.exit(code),
): LoadedConfig {
  try {
    return loadConfig(options);
  } catch (e) {
    if (e instanceof WardenError) {
      // The source and each issue's path and message are written as their hashes; `warden preflight` prints them.
      log.fatal("config.invalid", {
        code: e.code,
        exit_code: e.exitCode,
        source: e instanceof ConfigInvalidError ? untrusted(e.source) : null,
        issues:
          e instanceof ConfigInvalidError
            ? e.issues.map((i) => ({ path: untrusted(i.path), message: untrusted(i.message) }))
            : [],
      });
      return exit(e.exitCode);
    }
    throw e;
  }
}
