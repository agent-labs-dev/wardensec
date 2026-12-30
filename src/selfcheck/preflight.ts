import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { ClientFactory, GLOBAL_SERVICES, SERVICE_NAMES, type ServiceName } from "../aws/clients.js";
import { CredentialBroker, detectIdentityMode, type HubSession } from "../aws/identity.js";
import { configIssueLines } from "../cli/stop-format.js";
import type { CommandHandler } from "../cli/types.js";
import { loadConfig, readTextIfExists } from "../config/load.js";
import { type ConfigPaths, resolvePaths } from "../config/paths.js";
import {
  type LoadedConfig,
  RETIRED_SLACK_SENTENCE,
  SERVICE_ACCOUNT_IDENTITY,
  STATE_BUCKET_PATTERN,
} from "../model/config.js";
import { ConfigInvalidError, SecretMissingError, UsageError, WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { type IsoDateTime, Region } from "../model/primitives.js";
import { createRequestHandler, noProxyList, type ProbeResult, type ProxyEnv, probeTcp } from "../net/http.js";
import { inCidr, parseCidr, parseIp } from "../normalise/ipclass.js";
import type { ObsLog } from "../obs/log.js";
import { ulid } from "../run/lifecycle.js";
import { STATIC_REGIONS } from "../run/scope.js";
import { ECS_BOOT_ENV, ECS_SCANNER_SECRET_ENV, fetchTaskMetadata, readEcsTask } from "../runtime/ecs-boot.js";
import { ECS_EGRESS_CONFIG_PATH, ECS_PUSH_STAGED_ENV } from "../runtime/ecs-paths.js";
import { VERSION } from "../version.js";

// `warden preflight` (phase 0): one table of what this deployment can
// prove about itself before a run.

export type CheckStatus = "PASS" | "FAIL" | "SKIP" | "INFO";
export type PreflightSection = "config" | "placeholders" | "network" | "identity";

export interface PreflightRow {
  id: string;
  section: PreflightSection;
  check: string;
  status: CheckStatus;
  detail: string;
}

export interface PreflightReport {
  started: IsoDateTime;
  mode: "pod" | "ecs" | "laptop";
  instance_id: string | null;
  rows: PreflightRow[];
  gaps: number;
  config_invalid: boolean;
  exit_code: 0 | 2 | 65;
}

export interface CallerInput {
  env: ProxyEnv;
  region: Region;
  partition: string;
  spokeRoleName: string;
  log: ObsLog;
}

export interface PreflightDeps {
  resolve?: (host: string) => Promise<string[]>;
  probe?: (host: string, port: number, timeoutMs: number) => Promise<ProbeResult>;
  caller?: (input: CallerInput) => Promise<HubSession>;
  /** GET of the ECS task metadata endpoint, as parsed JSON. */
  metadata?: (url: string) => Promise<unknown>;
  now?: () => Date;
  timeoutMs?: number;
}

export interface PreflightInput {
  paths: ConfigPaths;
  env: ProxyEnv;
  log: ObsLog;
}

export const POD_IDENTITY_AGENT = "169.254.170.23";
// Where an ECS task's credentials and metadata answer; the one address its NO_PROXY names.
export const ECS_TASK_ENDPOINT = "169.254.170.2";
export const DEFAULT_PROBE_TIMEOUT_MS = 3_000;
const SEP = " · ";
const PLACEHOLDER_RE = /<([A-Z][A-Z0-9_]*)>/g;
// STATE_BUCKET_PATTERN, not a copy: a copy that drifted from the hub's name would report the install's own bucket as
// naming no account at all.
const ACCOUNT_IN_BUCKET_RE = STATE_BUCKET_PATTERN;
// The hub role's name is fixed: there is one Warden per estate, and only survivors carry the install's id.
const HUB_ROLE_NAME = "Wardensec-Hub-ReadOnly";
const HUB_ROLE_RE = /^Wardensec-Hub-ReadOnly$/;

// The DNS host of each SDK client in the home region; null = reached through the scanner proxy rather than an endpoint
// — the global services, and the home-region hosts with no PrivateLink service of their own (S3 Control).
export const ENDPOINT_HOST: Readonly<Record<ServiceName, string | null>> = {
  accessanalyzer: "access-analyzer",
  account: null,
  // The flow-log sensor's Athena client rides the proxy in the bucket's region only; no home host.
  athena: null,
  cloudtrail: "cloudtrail",
  cloudwatch: "monitoring",
  logs: "logs",
  ec2: "ec2",
  eks: "eks",
  events: "events",
  guardduty: "guardduty",
  iam: null,
  kms: "kms",
  organizations: null,
  rds: "rds",
  s3: "s3",
  s3control: null,
  secretsmanager: "secretsmanager",
  sns: "sns",
  sts: "sts",
  // The vulnerability collectors' clients ride the scanner proxy in every region, home included.
  inspector2: null,
  ecr: null,
  ecs: null,
  ssm: null,
  lambda: null,
  elasticache: null,
  memorydb: null,
  opensearch: null,
  kafka: null,
  mq: null,
  elasticbeanstalk: null,
};

// RFC 1918, RFC 6598 (a VPC may use 100.64/10) and IPv6 ULA: what an endpoint host resolves to with private DNS on.
const PRIVATE_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"].flatMap((c) => {
  const cidr = parseCidr(c);
  return cidr === null ? [] : [cidr];
});

export function isPrivateAddress(address: string): boolean {
  const ip = parseIp(address);
  return ip !== null && PRIVATE_RANGES.some((c) => inCidr(ip, c));
}

export function inPod(env: ProxyEnv): boolean {
  return (env.KUBERNETES_SERVICE_HOST ?? "") !== "";
}

// The explicit signal the ECS start also keys on; a Kubernetes pod never carries it.
export function onEcs(env: ProxyEnv): boolean {
  return env.WARDEN_RUNTIME === "ecs";
}

export function leftoverPlaceholders(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(PLACEHOLDER_RE)) if (m[1] !== undefined) out.add(m[1]);
  return [...out].sort();
}

function homeRegion(env: ProxyEnv): Region | null {
  const r = Region.safeParse(env.AWS_REGION ?? env.AWS_DEFAULT_REGION ?? env.WARDEN_HOME_REGION);
  return r.success ? r.data : null;
}

function errorCode(e: unknown): string {
  if (e instanceof WardenError) return e.code;
  if (e instanceof Error) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === undefined ? e.name : `${e.name}:${code}`;
  }
  return "Error";
}

const PREFIX: Readonly<Record<PreflightSection, string>> = {
  config: "C",
  placeholders: "P",
  network: "N",
  identity: "I",
};

class Rows {
  readonly rows: PreflightRow[] = [];
  private readonly counters: Record<PreflightSection, number> = { config: 0, placeholders: 0, network: 0, identity: 0 };

  add(section: PreflightSection, check: string, status: CheckStatus, detail: string): PreflightRow {
    this.counters[section] += 1;
    const row: PreflightRow = { id: `${PREFIX[section]}${this.counters[section]}`, section, check, status, detail };
    this.rows.push(row);
    return row;
  }
}

// ---- config ----

/** The stop's own lines for a refused configuration, as one row's text: no parser excerpt, no secret. */
function issueText(e: ConfigInvalidError): { source: string; issues: string } {
  const [source = "", ...issues] = configIssueLines(e);
  return { source, issues: issues.map((line) => line.trim()).join("; ") };
}

function checkConfig(input: PreflightInput, rows: Rows): { config: LoadedConfig | null; invalid: boolean } {
  let config: LoadedConfig;
  try {
    config = loadConfig({ paths: input.paths, env: input.env as NodeJS.ProcessEnv, needs: { policy: true } });
  } catch (e) {
    if (e instanceof ConfigInvalidError) {
      const { source, issues } = issueText(e);
      rows.add("config", "config.yaml validates", "FAIL", `${e.code} in ${source}${issues && `: ${issues}`}`);
      // The push row says the block is still there rather than going quiet with the rest of the config rows.
      const retired = e.issues.filter((i) => i.message === RETIRED_SLACK_SENTENCE).map((i) => i.path);
      if (retired.length > 0)
        rows.add(
          "config",
          "push destinations",
          "FAIL",
          `config.yaml still carries ${retired.join(" and ")}: ${RETIRED_SLACK_SENTENCE}`,
        );
      return { config: null, invalid: true };
    }
    if (e instanceof WardenError) {
      rows.add("config", "config.yaml validates", "FAIL", `${e.code}: ${e.message}`);
      return { config: null, invalid: true };
    }
    throw e;
  }
  const c = config.config;
  const accounts = c.accounts === "auto" ? "accounts auto" : `${c.accounts.length} accounts listed`;
  rows.add(
    "config",
    "config.yaml validates",
    "PASS",
    `instance ${c.instance_id}${SEP}aws ${c.aws.enabled}${SEP}k8s ${c.kubernetes.enabled}${SEP}${accounts}${SEP}org.mode ${c.org.mode}`,
  );
  const humans = c.admission.managers.filter((m) => !SERVICE_ACCOUNT_IDENTITY.test(m));
  rows.add(
    "config",
    "admission.managers are service accounts",
    humans.length === 0 ? "PASS" : "INFO",
    humans.length === 0
      ? `${c.admission.managers.length} manager(s)${SEP}groups ${c.admission.manager_groups.join(", ")}`
      : `human identity: ${humans.join(", ")} (ADMISSION_MANAGER_IS_HUMAN, medium, raised at every run)`,
  );
  // Each code below is raised at every run (run/analyse.ts signalsFromIssues and signalsFromConfig).
  const standing: string[] = [];
  if (c.identity.mode === "irsa") standing.push("identity.mode irsa → IDENTITY_MODE_IRSA (high)");
  if (!c.workload.dedicated_node) {
    standing.push(
      "workload.dedicated_node false → the scanner shares nodes with your workloads (an assurance panel row)",
    );
  }
  if (c.secret.source === "eso-cluster") {
    standing.push("secret.source eso-cluster → SECRET_STORE_SHARED (medium)");
  }
  if (c.cloudtrail.source === "lookup") standing.push("cloudtrail.source lookup → no volume source, CWLOGS_ABSENT NA");
  rows.add(
    "config",
    "standing self findings this config accepts",
    standing.length === 0 ? "PASS" : "INFO",
    standing.length === 0 ? "none" : standing.join(SEP),
  );
  // Which push destinations this install has, and what an absent one costs.
  const destinations = c.notify.destinations;
  const listed = destinations.length === 0 ? "none declared" : `notify.destinations [${destinations.join(", ")}]`;
  rows.add(
    "config",
    "push destinations",
    "INFO",
    `no Slack bot: Slack is an incoming-webhook channel signed in the console${SEP}the digest is still written to the state bucket and the board, the run is still in the ledger, and wardensec-deadman still pages — it counts runs, not notifications${SEP}${listed}`,
  );
  return { config, invalid: false };
}

// ---- placeholders ----

function checkMountedPlaceholders(input: PreflightInput, rows: Rows): void {
  // no policy mount; config.yaml is the one mounted file a value could be left unrendered in.
  const files = [["config.yaml", input.paths.configFile]] as const;
  const left: string[] = [];
  let scanned = 0;
  for (const [name, file] of files) {
    const text = readTextIfExists(file);
    if (text === undefined) continue;
    scanned += 1;
    const tokens = leftoverPlaceholders(text);
    if (tokens.length > 0) left.push(`${name}: <${tokens.join(">, <")}>`);
  }
  rows.add(
    "placeholders",
    "mounted config carries no unrendered <PLACEHOLDER>",
    left.length === 0 ? "PASS" : "FAIL",
    left.length === 0 ? `${scanned} file(s) scanned` : left.join(SEP),
  );
}

// The proxy URL as the table may print it: origin only, so a userinfo part never reaches a terminal or a log.
function proxyForDisplay(raw: string): string {
  try {
    const url = new URL(raw);
    return url.username === "" && url.password === "" ? url.origin : `${url.origin} (credentials redacted)`;
  } catch {
    return "(not a URL)";
  }
}

function checkEnv(input: PreflightInput, rows: Rows, pod: boolean, ecs: boolean): void {
  if (!pod && !ecs) {
    rows.add("placeholders", "CronJob env rendered (NO_PROXY, HTTPS_PROXY, AWS_REGION)", "SKIP", "not in a pod");
    return;
  }
  const label = ecs
    ? "task env rendered (NO_PROXY, HTTPS_PROXY, AWS_REGION)"
    : "CronJob env rendered (NO_PROXY, HTTPS_PROXY, AWS_REGION)";
  const env = input.env;
  const bad: string[] = [];
  for (const key of ["NO_PROXY", "HTTPS_PROXY", "AWS_REGION"]) {
    const v = env[key] ?? "";
    if (v === "") bad.push(`${key} unset`);
    else if (v.includes("<")) bad.push(`${key} unrendered`);
  }
  rows.add(
    "placeholders",
    label,
    bad.length === 0 ? "PASS" : "FAIL",
    bad.length === 0
      ? `AWS_REGION ${env.AWS_REGION}${SEP}NO_PROXY ${noProxyList(env).length} entries${SEP}HTTPS_PROXY ${proxyForDisplay(env.HTTPS_PROXY ?? "")}`
      : bad.join(SEP),
  );
  // ECS takes the digest from the task definition. This row checks the EKS fallback.
  if (ecs) return;
  const optional = ["WARDEN_IMAGE_DIGEST"];
  const absent = optional.filter((k) => (env[k] ?? "") === "");
  rows.add(
    "placeholders",
    "composer env (image digest)",
    "INFO",
    absent.length === 0
      ? "set"
      : `absent: ${absent.join(", ")} — the composer reads the pod's imageID and falls back to 0000000 (STATUS B15)`,
  );
}

interface NetDeps {
  resolve: (host: string) => Promise<string[]>;
  probe: (host: string, port: number, timeoutMs: number) => Promise<ProbeResult>;
  timeoutMs: number;
}

function endpointHostsFromNoProxy(env: ProxyEnv): string[] {
  return noProxyList(env).filter((e) => /^[a-z0-9-]+(\.[a-z0-9-]+)*\.amazonaws\.com(\.cn)?$/.test(e));
}

async function checkNetwork(
  input: PreflightInput,
  config: LoadedConfig | null,
  rows: Rows,
  net: NetDeps,
): Promise<void> {
  const env = input.env;
  const noProxy = noProxyList(env);
  const has = (entry: string): boolean => noProxy.includes(entry.toLowerCase());

  // kube-apiserver ClusterIP (NO_PROXY).
  const apiHost = env.KUBERNETES_SERVICE_HOST ?? "";
  const apiPort = Number(env.KUBERNETES_SERVICE_PORT ?? "443");
  {
    const parts: string[] = [];
    let ok = true;
    if (!isPrivateAddress(apiHost)) {
      parts.push(`${apiHost} is not a private ClusterIP`);
      ok = false;
    }
    const r = await net.probe(apiHost, apiPort, net.timeoutMs);
    parts.push(`${apiHost}:${apiPort} ${r}`);
    if (r !== "connected") ok = false;
    if (!has(apiHost)) {
      parts.push("not in NO_PROXY (would be proxied)");
      ok = false;
    }
    rows.add("network", "kube-apiserver ClusterIP reachable, direct", ok ? "PASS" : "FAIL", parts.join(SEP));
  }

  // The downward-API namespace and the projected token (sa-token volume; config namespace == downward-API namespace).
  {
    const ns = readTextIfExists(input.paths.namespaceFile)?.trim();
    const expected = config?.config.namespace;
    if (ns === undefined)
      rows.add("network", "namespace == config namespace (downward API)", "FAIL", "namespace file absent");
    else if (expected !== undefined && ns !== expected) {
      rows.add(
        "network",
        "namespace == config namespace (downward API)",
        "FAIL",
        `namespace ${ns} != config namespace ${expected} (NAMESPACE_MISMATCH, exit 65 at run)`,
      );
    } else rows.add("network", "namespace == config namespace (downward API)", "PASS", `namespace ${ns}`);
    const token = join(dirname(input.paths.namespaceFile), "token");
    rows.add(
      "network",
      "service-account token projected",
      existsSync(token) ? "PASS" : "FAIL",
      existsSync(token) ? token : `${token} absent (sa-token projected volume)`,
    );
  }

  // Pod Identity agent.
  {
    const r = await net.probe(POD_IDENTITY_AGENT, 80, net.timeoutMs);
    const parts = [`${POD_IDENTITY_AGENT}:80 ${r}`];
    let ok = r === "connected";
    if (!has(POD_IDENTITY_AGENT)) {
      parts.push("not in NO_PROXY");
      ok = false;
    }
    rows.add("network", "Pod Identity agent reachable (row 5a)", ok ? "PASS" : "FAIL", parts.join(SEP));
  }

  // Endpoint hosts resolve privately: private DNS is on and the interface endpoints exist (row 6.1).
  {
    const hosts = endpointHostsFromNoProxy(env);
    if (hosts.length === 0) {
      rows.add(
        "network",
        "endpoint hosts resolve to private addresses (private DNS)",
        "FAIL",
        "NO_PROXY names no endpoint host",
      );
    } else {
      const bad: string[] = [];
      for (const host of hosts) {
        let addresses: string[];
        try {
          addresses = await net.resolve(host);
        } catch (e) {
          bad.push(`${host} → ${errorCode(e)}`);
          continue;
        }
        if (addresses.length === 0) bad.push(`${host} → no address`);
        const pub = addresses.filter((a) => !isPrivateAddress(a));
        if (pub.length > 0) bad.push(`${host} → public ${pub.join(",")}`);
      }
      rows.add(
        "network",
        "endpoint hosts resolve to private addresses (private DNS)",
        bad.length === 0 ? "PASS" : "FAIL",
        bad.length === 0
          ? `${hosts.length} hosts → RFC 1918/6598`
          : `${bad.join(SEP)} (private DNS off or endpoint missing, row 6.1)`,
      );
    }
  }

  // Every regional SDK client has a NO_PROXY host; the global three stay proxied (gen-noproxy).
  {
    const region = homeRegion(env);
    if (region === null) {
      rows.add("network", "regional clients endpoint-served (NO_PROXY)", "SKIP", "AWS_REGION unset");
    } else {
      const missing: string[] = [];
      let regional = 0;
      for (const service of SERVICE_NAMES) {
        const host = ENDPOINT_HOST[service];
        if (host === null) continue;
        regional += 1;
        const fqdn = `${host}.${region}.amazonaws.com`;
        if (!has(fqdn)) missing.push(fqdn);
        if (service === "s3" && !has(`.${fqdn}`)) missing.push(`.${fqdn}`);
      }
      rows.add(
        "network",
        "regional clients endpoint-served (NO_PROXY)",
        missing.length === 0 ? "PASS" : "FAIL",
        missing.length === 0
          ? `${regional} regional clients direct${SEP}${[...GLOBAL_SERVICES].join(", ")} proxied (global)`
          : `would be proxied (TCP_DENIED on the scanner proxy): ${missing.join(", ")}`,
      );
    }
  }

  await checkProxyAndEgress(env, rows, net, "NetworkPolicy");
}

// The proxy rows both hostings share: the egress proxy answers, and a direct connection past it does not.
async function checkProxyAndEgress(env: ProxyEnv, rows: Rows, net: NetDeps, dropper: string): Promise<void> {
  // The scanner proxy.
  {
    const raw = env.HTTPS_PROXY ?? env.https_proxy ?? "";
    if (raw === "") rows.add("network", "egress proxy reachable (HTTPS_PROXY)", "FAIL", "HTTPS_PROXY unset");
    else {
      let url: URL | null = null;
      try {
        url = new URL(raw);
      } catch {
        url = null;
      }
      if (url === null) rows.add("network", "egress proxy reachable (HTTPS_PROXY)", "FAIL", "HTTPS_PROXY is not a URL");
      else {
        const port = url.port === "" ? 3128 : Number(url.port);
        const r = await net.probe(url.hostname, port, net.timeoutMs);
        rows.add(
          "network",
          "egress proxy reachable (HTTPS_PROXY)",
          r === "connected" ? "PASS" : "FAIL",
          `${url.hostname}:${port} ${r}`,
        );
      }
    }
  }

  // a direct TLS connect to a cross-region STS host bypassing the proxy must fail.
  {
    const home = homeRegion(env);
    const region = STATIC_REGIONS.find((r) => r !== home) ?? "us-east-2";
    const host = `sts.${region}.amazonaws.com`;
    const r = await net.probe(host, 443, net.timeoutMs);
    const dropped = r === "timeout" || r === "unreachable";
    rows.add(
      "network",
      `direct cross-region egress dropped (${dropper})`,
      dropped ? "PASS" : "FAIL",
      dropped
        ? `${host}:443 ${r}`
        : `${host}:443 ${r}: direct egress reachable; every scan makes this probe and raises SELF_DRIFT on an answer`,
    );
  }
}

// ---- ECS: what a Fargate task really has ----

// The account and the cluster name in an ECS cluster ARN.
const ECS_CLUSTER = /^arn:aws:ecs:[a-z0-9-]{1,32}:(\d{12}):cluster\/([A-Za-z0-9_-]{1,255})$/;

async function checkEcsNetwork(
  input: PreflightInput,
  config: LoadedConfig | null,
  rows: Rows,
  net: NetDeps,
  metadata: (url: string) => Promise<unknown>,
): Promise<void> {
  const env = input.env;
  const NS = "cluster == config namespace (task metadata)";
  // The task's own record stands where the downward-API namespace and the token stand on EKS.
  const found = await readEcsTask(env as NodeJS.ProcessEnv, metadata);
  if ("reason" in found) {
    rows.add(
      "network",
      "ECS task metadata names a Fargate task",
      "FAIL",
      `${found.reason} (the task metadata address is not answering or is not Fargate's)`,
    );
    rows.add("network", NS, "SKIP", "no task metadata");
  } else {
    const t = found.task;
    const cluster = ECS_CLUSTER.exec(t.clusterArn)?.[2] ?? "?";
    rows.add(
      "network",
      "ECS task metadata names a Fargate task",
      "PASS",
      `task ${t.taskId}${SEP}cluster ${cluster}${SEP}${t.region}${SEP}account ${t.account}`,
    );
    if (config === null) rows.add("network", NS, "SKIP", "config invalid");
    else {
      const stateAccount = ACCOUNT_IN_BUCKET_RE.exec(config.config.state.bucket)?.[1];
      const ok = cluster === config.config.namespace && t.account === stateAccount;
      rows.add(
        "network",
        NS,
        ok ? "PASS" : "FAIL",
        ok
          ? `cluster ${cluster} in account ${t.account}`
          : `the task runs in cluster ${cluster} of account ${t.account}, but the config names cluster ${config.config.namespace} in the state bucket's account (NAMESPACE_MISMATCH, exit 65 at run)`,
      );
    }
  }

  // A task's role credentials and metadata answer at one link-local address that must not go through the proxy.
  const direct = noProxyList(env).includes(ECS_TASK_ENDPOINT);
  rows.add(
    "network",
    `task credentials and metadata reached directly (NO_PROXY ${ECS_TASK_ENDPOINT})`,
    direct ? "PASS" : "FAIL",
    direct
      ? `${ECS_TASK_ENDPOINT} is not proxied`
      : `${ECS_TASK_ENDPOINT} is not in NO_PROXY, so the task's own credentials would be sent to the egress proxy`,
  );
  rows.add(
    "network",
    "endpoint host rows (EKS only)",
    "SKIP",
    `an ECS task's NO_PROXY names only ${ECS_TASK_ENDPOINT}: the Kubernetes endpoint-host and regional-client rows do not apply`,
  );
  await checkProxyAndEgress(env, rows, net, "security groups");
}

// The config objects the install service set, as the ECS start fetched and wrote them: each file on the task's private
// disk must still hold the bytes the install service pinned, and the scanner secret must be out of the environment.
function checkEcsObjects(input: PreflightInput, rows: Rows): void {
  const env = input.env;
  const SHA = /^[0-9a-f]{64}$/;
  const where: Readonly<Record<string, string | undefined>> = {
    config: input.paths.configFile,
    log_config: env.WARDEN_LOG_CONFIG,
    egress: ECS_EGRESS_CONFIG_PATH,
  };
  const CHECK = "config objects equal the ones the install service set";
  let doc: unknown;
  try {
    doc = JSON.parse(env[ECS_BOOT_ENV] ?? "");
  } catch {
    doc = null;
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc) || Object.keys(doc).length === 0) {
    rows.add(
      "config",
      CHECK,
      "FAIL",
      `${ECS_BOOT_ENV} is not set or is not a list of config objects: the ECS start did not run in this process, so the task has no config objects`,
    );
  } else {
    const bad: string[] = [];
    const names: string[] = [];
    for (const [name, pin] of Object.entries(doc)) {
      const sha = (pin as { sha256?: unknown } | null)?.sha256;
      const path = Object.hasOwn(where, name) ? where[name] : undefined;
      if (path === undefined || path === "") {
        bad.push(`${name}: not a config object a task may hold`);
        continue;
      }
      if (typeof sha !== "string" || !SHA.test(sha)) {
        bad.push(`${name}: the recorded sha256 is missing or malformed`);
        continue;
      }
      let bytes: Buffer;
      try {
        bytes = readFileSync(path);
      } catch {
        bad.push(`${name}: file ${path} is absent or unreadable`);
        continue;
      }
      if (createHash("sha256").update(bytes).digest("hex") !== sha)
        bad.push(`${name}: file ${path} differs from the sha256 the install service set`);
      else names.push(`${name} ${sha.slice(0, 12)}`);
    }
    rows.add(
      "config",
      CHECK,
      bad.length === 0 ? "PASS" : "FAIL",
      bad.length === 0 ? `${names.join(SEP)}${SEP}each file holds the bytes the install service pinned` : bad.join(SEP),
    );
  }
  const left = [ECS_SCANNER_SECRET_ENV, ECS_PUSH_STAGED_ENV].find((key) => env[key] !== undefined);
  rows.add(
    "config",
    "scanner secret taken out of the environment",
    left ? "FAIL" : "PASS",
    left
      ? `${left} is still in the environment: any child process could read it (the ECS start removes it first)`
      : "not in the environment; the secret reaches the process only as files",
  );
}

// ---- identity ----

// Decoded byte count of a base64 text (padded or not), as Buffer.from(text, "base64") would produce.
export function base64DecodedLength(text: string): number {
  const clean = text.replace(/[^A-Za-z0-9+/=_-]/g, "");
  const pad = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  return Math.floor(((clean.length - pad) * 3) / 4);
}

async function defaultCaller(input: CallerInput): Promise<HubSession> {
  const runId = ulid(Date.now());
  const clients = new ClientFactory({
    runId,
    env: input.env,
    requestHandler: createRequestHandler(input.env),
    log: input.log,
  });
  try {
    const broker = new CredentialBroker({
      runId,
      partition: input.partition,
      stsRegion: input.region,
      spokeRoleName: input.spokeRoleName,
      clients,
      log: input.log,
      env: input.env,
    });
    return await broker.hub();
  } finally {
    clients.destroy();
  }
}

async function checkIdentity(
  input: PreflightInput,
  config: LoadedConfig | null,
  rows: Rows,
  pod: boolean,
  ecs: boolean,
  caller: (input: CallerInput) => Promise<HubSession>,
): Promise<void> {
  const env = input.env;
  // A pod or a task: the places where secrets are mounted and the role is the install's own.
  const hosted = pod || ecs;
  const region = homeRegion(env);
  if (region === null) {
    rows.add("identity", "sts:GetCallerIdentity", "FAIL", "AWS_REGION unset (exit 65 at run): identity checks skipped");
    return;
  }
  const partition = config?.config.partition ?? "aws";
  const spokeRoleName = config?.config.spoke_role_name ?? "Wardensec-Spoke-ReadOnly";
  let hub: HubSession;
  try {
    hub = await caller({ env, region, partition, spokeRoleName, log: input.log });
  } catch (e) {
    const detail =
      e instanceof SecretMissingError
        ? `no AWS credentials resolvable (exit 64 at run): ${ecs ? "the task role's credential address did not answer (check the task role on the task definition)" : pod ? "Pod Identity association wardensec/wardensec (row 6.2) or the agent (row 5a)" : "set AWS_PROFILE"}`
        : e instanceof ConfigInvalidError
          ? `${e.code}: ${issueText(e).issues} (exit 65 at run)`
          : `${errorCode(e)}`;
    rows.add("identity", "sts:GetCallerIdentity", "FAIL", detail);
    return;
  }
  rows.add(
    "identity",
    "sts:GetCallerIdentity",
    "PASS",
    `${hub.arn}${SEP}session ${hub.session_name}${SEP}sts ${hub.sts_region}`,
  );

  if (config === null) rows.add("identity", "caller account == state.bucket account", "SKIP", "config invalid");
  else {
    const m = ACCOUNT_IN_BUCKET_RE.exec(config.config.state.bucket);
    const expected = m?.[1];
    if (expected === undefined) {
      rows.add(
        "identity",
        "caller account == state.bucket account",
        "FAIL",
        `${config.config.state.bucket} names no account`,
      );
    } else {
      rows.add(
        "identity",
        "caller account == state.bucket account",
        expected === hub.account ? "PASS" : "FAIL",
        expected === hub.account
          ? `hub account ${hub.account}`
          : `caller ${hub.account} != ${expected} (${config.config.state.bucket})`,
      );
    }
  }

  const mode = detectIdentityMode(env);
  const roleName = hub.role_arn?.split("/").at(-1);
  if (hosted) {
    rows.add(
      "identity",
      `caller is the hub role ${HUB_ROLE_NAME}`,
      HUB_ROLE_RE.test(roleName ?? "") ? "PASS" : "FAIL",
      HUB_ROLE_RE.test(roleName ?? "")
        ? (hub.role_arn ?? hub.arn)
        : `${hub.arn}: not ${HUB_ROLE_NAME} (${ecs ? "the task definition names another task role?" : "Pod Identity association names another role?"})`,
    );
  } else
    rows.add(
      "identity",
      `caller is the hub role ${HUB_ROLE_NAME}`,
      "INFO",
      `${mode === "ecs-task-role" ? "task" : "non-pod"} caller ${hub.arn}`,
    );

  if (ecs) {
    rows.add(
      "identity",
      "hub credentials via the ECS task role",
      mode === "ecs-task-role" ? "PASS" : "FAIL",
      mode === "ecs-task-role"
        ? `the task's own credential address is in the environment${SEP}session ${hub.session_name}`
        : `this task has no ECS task-role credential address in its environment (found: ${mode}); the hub session could not come from the task role`,
    );
  } else if (pod) {
    const configured = config?.config.identity.mode ?? "pod-identity";
    if (mode === "pod-identity") {
      rows.add(
        "identity",
        "hub credentials via Pod Identity (D3)",
        configured === "pod-identity" ? "PASS" : "INFO",
        configured === "pod-identity"
          ? "EKS Pod Identity credential endpoint in environment"
          : `env is pod-identity, config says ${configured}`,
      );
    } else if (mode === "irsa") {
      rows.add(
        "identity",
        "hub credentials via Pod Identity (D3)",
        configured === "irsa" ? "INFO" : "FAIL",
        configured === "irsa"
          ? "IRSA by config: IDENTITY_MODE_IRSA (high) stands"
          : `IDENTITY_MODE_IRSA: credentials via IRSA, config expects ${configured}`,
      );
    } else if (mode === "ecs-task-role") {
      rows.add(
        "identity",
        "hub credentials via Pod Identity (D3)",
        "FAIL",
        "ECS task-role credentials found, but WARDEN_RUNTIME is not ecs: this pod was not started as a Warden ECS task.",
      );
    } else {
      rows.add(
        "identity",
        "hub credentials via Pod Identity (D3)",
        "FAIL",
        "no recognized Pod Identity or IRSA credential environment: agent add-on (row 5a) or association (row 6.2)",
      );
    }
  } else if (mode === "ecs-task-role") {
    rows.add(
      "identity",
      "hub credentials via Pod Identity (D3)",
      "FAIL",
      "ECS task-role credentials found, but WARDEN_RUNTIME is not ecs: this process was not started as a Warden ECS task.",
    );
  } else rows.add("identity", "hub credentials via Pod Identity (D3)", "SKIP", "not in a pod");

  if (config === null) {
    rows.add("identity", "watched account roles (dry: no AssumeRole)", "SKIP", "config invalid");
    return;
  }
  const c = config.config;
  // Presence only: the value is a secret and nothing here needs it.
  const hasExternalId = existsSync(join(input.paths.secretsDir, "external_id"));
  if (c.accounts === "auto") {
    rows.add(
      "identity",
      "watched account roles (dry: no AssumeRole)",
      hosted && c.aws.enabled && !hasExternalId ? "FAIL" : "INFO",
      `accounts auto: discovered by DescribeOrganization at run (org.mode ${c.org.mode})${SEP}trust from ${hub.role_arn ?? hub.arn}${SEP}RoleSessionName wardensec-<run_id>, SourceIdentity wardensec-run-<run_id>${SEP}ExternalId ${hosted ? (hasExternalId ? "present" : "ABSENT (exit 64 at run)") : "n/a on a laptop"}`,
    );
  } else {
    const spokes = c.accounts.filter((a) => a.id !== hub.account);
    const required =
      c.aws.enabled &&
      (c.accounts.length > 1 || (c.org.mode !== "none" && spokes.some((a) => a.external_id_ref === undefined)));
    const perAccount = spokes.filter((a) => a.external_id_ref !== undefined);
    const missingRefs = hosted
      ? perAccount.filter((a) => !existsSync(join(input.paths.secretsDir, a.external_id_ref ?? "")))
      : [];
    const externalId = !required
      ? "not required"
      : hosted
        ? hasExternalId
          ? "present"
          : "ABSENT (exit 64 at run)"
        : "n/a on a laptop";
    const fail = hosted && ((required && !hasExternalId) || missingRefs.length > 0);
    rows.add(
      "identity",
      "watched account roles (dry: no AssumeRole)",
      fail ? "FAIL" : "INFO",
      `${spokes.length} watched account(s): ${spokes.map((a) => `arn:${partition}:iam::${a.id}:role/${spokeRoleName}`).join(", ") || "none"}${SEP}trust from ${hub.role_arn ?? hub.arn}${SEP}RoleSessionName wardensec-<run_id>, SourceIdentity wardensec-run-<run_id>${SEP}ExternalId ${externalId}${missingRefs.length > 0 ? `${SEP}per-account refs absent: ${missingRefs.map((a) => a.external_id_ref).join(", ")}` : ""}`,
    );
  }

  if (!hosted) {
    rows.add("identity", "fingerprint_hmac_key mounted", "SKIP", "not in a pod");
    return;
  }
  const key = readTextIfExists(join(input.paths.secretsDir, "fingerprint_hmac_key"));
  if (key === undefined) {
    rows.add("identity", "fingerprint_hmac_key mounted", "FAIL", "absent (exit 64 at run)");
  } else {
    // Length from the base64 text alone: the key bytes are never materialised here.
    const bytes = base64DecodedLength(key.trim());
    const prev = existsSync(join(input.paths.secretsDir, "fingerprint_hmac_key_prev"));
    rows.add(
      "identity",
      "fingerprint_hmac_key mounted",
      bytes >= 32 ? "PASS" : "FAIL",
      `${bytes} bytes${bytes >= 32 ? "" : " (< 32: exit 65 at run)"}${prev ? `${SEP}fingerprint_hmac_key_prev present: a rotation run is pending` : ""}`,
    );
  }
}

// ---- report ----

export async function runPreflight(input: PreflightInput, deps: PreflightDeps = {}): Promise<PreflightReport> {
  const now = deps.now?.() ?? new Date();
  const ecs = onEcs(input.env);
  const pod = inPod(input.env) && !ecs;
  const rows = new Rows();
  const net: NetDeps = {
    resolve: deps.resolve ?? (async (host) => (await lookup(host, { all: true })).map((r) => r.address)),
    probe: deps.probe ?? probeTcp,
    timeoutMs: deps.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS,
  };

  const { config, invalid } = checkConfig(input, rows);
  checkMountedPlaceholders(input, rows);
  checkEnv(input, rows, pod, ecs);
  if (ecs) checkEcsObjects(input, rows);

  if (ecs) {
    await checkEcsNetwork(input, config, rows, net, deps.metadata ?? fetchTaskMetadata);
  } else if (pod) {
    await checkNetwork(input, config, rows, net);
  } else {
    rows.add(
      "network",
      "network shape (endpoints, proxy, kube-apiserver)",
      "SKIP",
      "not in a pod (KUBERNETES_SERVICE_HOST unset)",
    );
  }
  await checkIdentity(input, config, rows, pod, ecs, deps.caller ?? defaultCaller);

  const gaps = rows.rows.filter((r) => r.status === "FAIL").length;
  return {
    started: now.toISOString(),
    mode: ecs ? "ecs" : pod ? "pod" : "laptop",
    instance_id: config?.config.instance_id ?? null,
    rows: rows.rows,
    gaps,
    config_invalid: invalid,
    exit_code: invalid ? ExitCode.CONFIG_INVALID : gaps > 0 ? ExitCode.PARTIAL : ExitCode.OK,
  };
}

function renderTable(rows: readonly (readonly string[])[]): string {
  const widths: number[] = [];
  for (const row of rows) {
    row.forEach((cell, i) => {
      widths[i] = Math.max(widths[i] ?? 0, cell.length);
    });
  }
  return rows
    .map((row) =>
      row
        .map((cell, i) => (i === row.length - 1 ? cell : cell.padEnd(widths[i] ?? cell.length)))
        .join("  ")
        .trimEnd(),
    )
    .join("\n");
}

export function renderPreflight(report: PreflightReport): string {
  const header = `WARDEN PREFLIGHT${SEP}${report.started}${SEP}warden ${VERSION}${SEP}${report.mode}${SEP}instance ${report.instance_id ?? "?"}`;
  const table = renderTable([
    ["ID", "SECTION", "CHECK", "RESULT", "DETAIL"],
    ...report.rows.map((r) => [r.id, r.section, r.check, r.status, r.detail]),
  ]);
  const failed = report.rows.filter((r) => r.status === "FAIL").map((r) => r.id);
  const result = report.config_invalid
    ? `result: CONFIG_INVALID${SEP}exit ${report.exit_code}`
    : report.gaps === 0
      ? `result: COMPLETE${SEP}no gaps${SEP}exit ${report.exit_code}`
      : `result: PARTIAL${SEP}${report.gaps} gap(s): ${failed.join(", ")}${SEP}exit ${report.exit_code}`;
  return `${header}\n${table}\n${result}\n`;
}

export function makePreflightCommand(deps: PreflightDeps = {}): CommandHandler {
  return async (ctx) => {
    if (ctx.command.name !== "preflight") throw new UsageError("preflight handler invoked for another command");
    const env = ctx.env ?? process.env;
    const paths = ctx.paths ?? resolvePaths({}, env);
    const stdout = ctx.stdout ?? ((text: string) => void process.stdout.write(text));
    const report = await runPreflight(
      {
        paths,
        env,
        log: ctx.log,
      },
      deps,
    );
    stdout(renderPreflight(report));
    ctx.log.info("selfcheck.preflight", {
      mode: report.mode,
      gaps: report.gaps,
      config_invalid: report.config_invalid,
      exit_code: report.exit_code,
    });
    return { kind: "exit", code: report.exit_code };
  };
}

export const preflightCommand: CommandHandler = makePreflightCommand();
