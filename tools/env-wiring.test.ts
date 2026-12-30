import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "./manifests.js";

// An environment variable is wiring the chart, a stack or the launcher sets, never a setting. Settings
// are signed records in the authority ledger. This test lists every variable the code reads and fails on a read outside
// the list, so a setting cannot come back in through the environment unseen.
//
// What counts as a read: in src/ and setup/ code (comments stripped, tests and fixtures excluded), a quoted name that
// starts WARDEN_ or WD_, `env.NAME` / `env?.NAME`, `env["NAME"]` and `process.env.NAME`.
//
// WARDEN_POLICY_DIR, WARDEN_POLICY_GIT_SHA, WARDEN_GIT_SHA and WARDEN_SETUP_OPERATORS are retired
// (with the decision ledger, the operators file and the policy mount). A retired name the code still reads is in
// RETIRING, which may only shrink.

const ENV_WIRING: readonly string[] = [
  "AWS_CONTAINER_CREDENTIAL_FULL_URI",
  "AWS_CONTAINER_CREDENTIAL_RELATIVE_URI",
  // The SDK container provider uses the full URI for the EKS Pod Identity endpoint.
  "AWS_CONTAINER_CREDENTIALS_FULL_URI",
  // ECS supplies the task-role credential path.
  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
  "AWS_DEFAULT_REGION",
  "AWS_DEFAULT_PROFILE",
  "AWS_EXECUTION_ENV",
  "AWS_PROFILE",
  "AWS_REGION",
  "AWS_ROLE_ARN",
  "AWS_SDK_JS_LOG",
  "AWS_WEB_IDENTITY_TOKEN_FILE",
  "CLUSTER_ARN",
  // The launcher pins capture and cleanup to the same local Docker socket.
  "DOCKER_HOST",
  // ECS hosting signals select the verified scanner startup path.
  "ECS_CONTAINER_METADATA_URI",
  "ECS_CONTAINER_METADATA_URI_V4",
  // The applier stack wires the fuse clock's estate-wide S3 ETag CAS lock object.
  "FUSE_LOCK_BUCKET",
  "FUSE_LOCK_KEY",
  "WARDEN_ACCEPTED_GAPS",
  "WARDEN_ACTS_FILE",
  // the advisory fetch function's bucket and cadence.
  "WARDEN_ADVISORIES_BUCKET",
  "WARDEN_ADVISORIES_FETCH",
  "WARDEN_ALB_ARN",
  "WARDEN_AUTHORITY_BUCKET",
  "WARDEN_CHECKPOINT_BUCKET",
  "WARDEN_CHECKPOINT_PREFIX",
  "WARDEN_CLIENT_ID",
  // the scan cronjob's own image and pod uid, which the chart sets, so a case notice names the writer that sent it.
  "WARDEN_CASE_NOTICE_WRITER",
  "WARDEN_CASE_NOTICE_POD_UID",
  "WARDEN_CLUSTER_ARN",
  "WARDEN_CLUSTER_NAME",
  "WARDEN_COGNITO_DOMAIN",
  "WARDEN_CONFIG",
  "WARDEN_CONSOLE_HOSTNAME",
  "WARDEN_CONSOLE_LISTEN",
  "WARDEN_DOOR_BUCKET",
  // Owned ECS console route and region for its dedicated signing-key tunnel.
  "WARDEN_ECS_ALB_KEY_PROXY",
  "WARDEN_ECS_ALB_KEY_TUNNEL_REGION",
  // The ECS start's config objects (key, S3 version, sha256), set by the install service (src/runtime/ecs-boot.ts).
  "WARDEN_ECS_BOOT",
  "WARDEN_EDGE_STACK_NAME",
  // the content address of the allowlist the render gave the egress pod, checked against its mount.
  "WARDEN_EGRESS_CONFIG_SHA16",
  "WARDEN_EMBERS_DIR",
  "WARDEN_EMBERS_SECRET",
  "WARDEN_FOUNDER_EMAIL",
  "WARDEN_HOME_REGION",
  "WARDEN_HUB_ROLE",
  "WARDEN_IMAGE_DIGEST",
  // Non-secret workload generation paired with the install id in the ECS task plan.
  "WARDEN_INSTALL_GENERATION",
  // the install id the notary, checks and signer functions bind records and state keys to.
  "WARDEN_INSTALL_ID",
  "WARDEN_INSTALL_PARAMS",
  "WARDEN_IP_RANGES_PATH",
  "WARDEN_JOURNAL_DIR",
  "WARDEN_JOURNAL_HOST",
  "WARDEN_KERNEL_SHA256",
  // The event lane's container memory limit in MiB, wired from the chart and ECS task definition.
  "WARDEN_LANE_MEMORY_LIMIT_MIB",
  "WARDEN_LEDGER_LOG_GROUP",
  "WARDEN_LOGIN_ORIGIN",
  "WARDEN_LOG_CONFIG",
  "WARDEN_LOG_SUSPENDED",
  "WARDEN_MAILBOX_BUCKET",
  "WARDEN_MODELS_LOCK",
  "WARDEN_MODEL_PRICES_PATH",
  "WARDEN_NAMESPACE_FILE",
  "WARDEN_PASSKEY_SIGN_IN",
  "WARDEN_PSL_PATH",
  // the push step's staged Secret mount (tests and local runs point it elsewhere).
  "WARDEN_PUSH_STAGED_DIR",
  "WARDEN_RELEASE_BUCKET",
  "WARDEN_RELEASE_SEQ",
  "WARDEN_RELEASE_SHA256",
  "WARDEN_RELEASE_VERSION",
  // the optional SBOM export's constant destination.
  "WARDEN_RUNTIME",
  "WARDEN_SBOM_ADMIN_ROLE",
  // ECS injects fingerprint keys into all three workers and staged push values only into the scanner.
  "WARDEN_SCANNER_SECRET",
  "WARDEN_PUSH_STAGED",
  "WARDEN_SBOM_BUCKET",
  "WARDEN_SBOM_KEY_ARN",
  "WARDEN_SECRETS_DIR",
  // the launcher's session expiry, which the session file it mounts cannot carry.
  // Separate expiry of the verified setup approval's source session, kept when the launcher assumes the installer.
  "WARDEN_APPROVED_SETUP_EXPIRY",
  // Optional on older installations. Fresh v2 Gate functions use it to select the invocation-local window authority.
  "DEPLOY_ROLE_SUFFIX",
  "WARDEN_SESSION_EXPIRES",
  // The originating profile is display and recovery context. The SDK still uses the mounted session.
  "WARDEN_SOURCE_PROFILE",
  // The launcher already printed the complete command to retry in a terminal.
  "WARDEN_SETUP_TERMINAL_HINT",
  // The launcher's id for one `setup go` across its fresh sessions: names the run log and the approved hash's file.
  "WARDEN_SETUP_RUN",
  // How the launcher chose a stopped removal's release (own-release or now): a variable, because older releases refuse
  // an argument they do not know.
  "WARDEN_REMOVAL_CHOICE",
  "WARDEN_BOOTSTRAP_MFA",
  // The launcher reports device discovery so setup can hold before approval if MFA is unavailable.
  "WARDEN_MFA_DEVICE_PROBLEM",
  // The launcher supplies the issuance time so setup can compare the remaining MFA trust window to the plan.
  "WARDEN_MFA_STARTED",
  // The launcher session provenance is specific to its isolated mount and provider profile.
  "AWS_SHARED_CREDENTIALS_FILE",
  "AWS_CONFIG_FILE",
  "WARDEN_SIGNING_HOSTNAME",
  "WARDEN_SPOKE_ROLE",
  "WARDEN_STATE_BUCKET",
  "WARDEN_THREAT_FEEDS_DIR",
  // the root the launcher verified and pinned on the run line, checked against the mounted trust directory.
  "WARDEN_TRUST_ROOT",
  "WARDEN_USER_POOL_ID",
  "WD_CONFIRM_MAC_ARN",
  "WD_DEFEND_EIP",
  "WD_ENVTEST_BIN",
  "WD_ENVTEST_REQUIRED",
  "WD_ENVTEST_SET",
  "WD_GENESIS_SHA256",
  "WD_HOSTING",
  "WD_HUB_ACCOUNT",
  // the verifier's instance and state prefix: the hub's InstallId.
  "WD_INSTALL_ID",
  "WD_PAGER_TOPIC",
  "WD_PROTECTED_PRINCIPALS",
  "WD_FENCE_POLICY_ARN",
  "WD_FENCE_ENROLLED_ARN",
  "WD_RELEASE",
  "WD_SIGNING_HOST",
  "WD_STATE_BUCKET",
  "WD_AUTHORITY_BUCKET",
  "WD_STS_VPCE_DNS",
  "WD_INTAKE_QUEUE",
  "WD_ORDER_QUEUE",
  "WD_ORDER_WIDE_QUEUE",
  "WD_TRAIL_QUEUE",
  "HOSTING",
  "HOSTNAME",
  "HTTPS_PROXY",
  "KUBERNETES_SERVICE_HOST",
  "KUBERNETES_SERVICE_PORT",
  "LAMBDA_TASK_ROOT",
  "NODE_DEBUG",
  "NODE_DEBUG_NATIVE",
  // the CA bundle the launcher mounts into the setup image, named on A00's card.
  "NODE_EXTRA_CA_CERTS",
  "NODE_OPTIONS",
  "RELEASE_BUCKET",
  // The person's terminal type: the local look redraws no line on a dumb terminal.
  "TERM",
  // the retire functions read two more of the gate's closed variables (src/gate/main.ts GATE_ENV), which
  // wardensec-gate.yaml sets on them.
  "AUTHORITY_BUCKET",
  "INSTALL_ID",
];

// Retired, 4.11 and read nowhere.
const RETIRED: readonly string[] = [
  "WARDEN_POLICY_DIR",
  "WARDEN_POLICY_GIT_SHA",
  "WARDEN_GIT_SHA",
  "WARDEN_SETUP_OPERATORS",
  "WARDEN_SECRET_SLACK_TOKEN",
  "WARDEN_SECRET_MODEL_KEY",
  // the sink holds no secret file, so no directory is mounted for one.
  "WARDEN_SINK_SECRETS_DIR",
  // the console serves the runbooks, so no repository is named.
  "WARDEN_RUNBOOK_REPO",
];

// Retired and still read; shrink-only.
const RETIRING: readonly string[] = ["WARDEN_LOG_LEVEL"];

function sourceFiles(dir: string, keep: (name: string) => boolean): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name === "__fixtures__" || name === "__snapshots__" || name === "node_modules" || name === "dist") continue;
      out.push(...sourceFiles(p, keep));
    } else if (keep(name)) out.push(p);
  }
  return out;
}

const isCode = (name: string) => /\.(ts|mts|js|mjs)$/.test(name) && !/\.test\.ts$/.test(name);

// Code without its comments: a comment may name a variable, a read may not.
function code(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");
}

const READ =
  /["'`]((?:WARDEN|WD)_[A-Z0-9_]+)["'`]|\benv\??\.((?:WARDEN|WD)_[A-Z0-9_]+|[A-Z][A-Z0-9_]+)\b|process\.env\.([A-Z_][A-Z0-9_]*)|\benv\[\s*["']([A-Z_][A-Z0-9_]*)["']\s*\]/g;

/** Every environment variable read in src/ and setup/ code, with the files that read it. */
function envReads(root = ROOT): Map<string, string[]> {
  const reads = new Map<string, string[]>();
  for (const f of [...sourceFiles(join(root, "src"), isCode), ...sourceFiles(join(root, "setup"), isCode)]) {
    for (const m of code(readFileSync(f, "utf8")).matchAll(READ)) {
      const name = m[1] ?? m[2] ?? m[3] ?? m[4] ?? "";
      reads.set(name, [...new Set([...(reads.get(name) ?? []), relative(root, f)])]);
    }
  }
  return reads;
}

describe("environment variables are wiring, listed", () => {
  const reads = envReads();

  it("reads no variable outside the list", () => {
    const allowed = new Set([...ENV_WIRING, ...RETIRING]);
    const outside = [...reads].filter(([n]) => !allowed.has(n)).map(([n, files]) => `${n}: ${files.join(", ")}`);
    expect(outside).toEqual([]);
  });

  it("lists no variable nothing reads, so the list cannot hide a retired one", () => {
    expect(ENV_WIRING.filter((n) => !reads.has(n))).toEqual([]);
    expect(RETIRING.filter((n) => !reads.has(n))).toEqual([]);
    expect(new Set(ENV_WIRING).size).toBe(ENV_WIRING.length);
  });

  it("reads a retired variable nowhere, and no image, template, chart or stack sets one", () => {
    for (const n of RETIRED) expect(reads.get(n), n).toBeUndefined();
    const shipped = [
      join(ROOT, "Dockerfile"),
      ...sourceFiles(join(ROOT, "charts"), (n) => /\.(ya?ml|tpl|json)$/.test(n)),
      ...sourceFiles(join(ROOT, "infra"), (n) => /\.(ya?ml|json)$/.test(n)),
    ];
    const offenders: string[] = [];
    for (const f of shipped) {
      const text = readFileSync(f, "utf8");
      for (const n of RETIRED.slice(0, 4))
        if (new RegExp(`\\b${n}\\b`).test(text)) offenders.push(`${relative(ROOT, f)}: ${n}`);
    }
    expect(offenders).toEqual([]);
  });
});
