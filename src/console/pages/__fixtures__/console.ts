import {
  Allowlists,
  type ApprovalQuorum,
  type ConsoleProvider,
  type LoadedConfig,
  type OperatorsFile,
  PolicyFile,
  WardenConfig,
} from "../../../model/config.js";
import type { SnapshotManifest } from "../../../model/manifest.js";
import { DASH_INSTANCE, DASH_RUN_ID, DASH_TODAY, dashRunId } from "../../../render/__fixtures__/dashboard.js";
import { rosterSource } from "../../__fixtures__/roster.js";

// The console's configuration and people beside the board fixture. Notes and entries carry markup an operator could
// type, and one reviewer-facing reason must never reach a page.

export const HOST = "console.wardensec.example.com";
export const OP_A = "op@example.com";
export const OP_B = "second@example.com";
export const VIEWER = "viewer@example.com";
export const NOW = new Date("2026-09-12T10:00:00Z");
export const HOSTILE_NOTE = `until the <script>alert("note")</script> & 'rollout' ends`;
export const SECRET_REASON = "partner <b>contract</b> reason";
export const DEPLOYER = "arn:aws:iam::234567890123:role/deploy-<x>";
export const FP_A = "a".repeat(64);
export const FP_B = "b".repeat(64);
export const CLASS_FACTS = { http_tokens: "optional", instance_count: 5 };

// The sample ledger's statuses are what a reader computes under a quorum of two for every kind (D2 and D5 wait for a
// second approval); a page test of the default quorum passes SOLO_APPROVALS instead.
export const PAIR_APPROVALS: ApprovalQuorum = { critical_suppress: 2, accept_class: 2, overlay: 2 };

export const SOLO_DEFEND_APPROVAL = {
  planFloor: "synced",
  manual: { floor: "synced", approvers: 1, holdSeconds: 900 },
  critical: { floor: "synced", approvers: 1, holdSeconds: 900 },
} as const;

export const OPERATORS: OperatorsFile = {
  viewers: [VIEWER],
  operators: [
    { email: OP_A, credentials: [] },
    { email: OP_B, credentials: [] },
  ],
  admins: [OP_A],
  approvals: { ...PAIR_APPROVALS },
};

// the same people as the ledger's roster, which is what the console's door reads.
export const ROSTER = rosterSource([OP_A, OP_B], [VIEWER]);

export const GIT_ALLOWLISTS = {
  deployer_principals: ["arn:aws:iam::*:role/ci-deployer"],
  known_external_accounts: [{ id: "111122223333", reason: SECRET_REASON, expires: "2026-12-31" }],
  intentionally_public_buckets: ["assets.example.org"],
  weak_imds_asgs: [{ asg_or_lt_tag: "team=batch", max_count: 2 }],
  image_registries: [],
};

// A whole fictional edge in the state bucket's account (zone wardensec.example.com), so the schema's cross-field rules
// pass for a console on HOST. The load balancer and sign-in names are fictional valid ones; nothing reads them as the
// edge stack's own.
export const EDGE_REGION = "eu-central-1";
export const EDGE_ACCOUNT = "123456789012";
export const ALB_NAME = "wardensec-wardensec-dev";
export const CLIENT_ID = "1example23456789abcdefghij";
export const COGNITO_DOMAIN = `wardensec-edge-abcdefgh.auth.${EDGE_REGION}.amazoncognito.com`;

// The console block for the one provider (Cloudflare Access is deleted), on `host` and the zone's signing address,
// sign.<zone>.
export function consoleBlock(
  provider: ConsoleProvider,
  host: string = HOST,
  signingHost = "sign.wardensec.example.com",
): Record<string, unknown> {
  const common = { enabled: true, hostname: host, signing_hostname: signingHost };
  const arn = (resource: string, name: string, id: string) =>
    `arn:aws:elasticloadbalancing:${EDGE_REGION}:${EDGE_ACCOUNT}:${resource}/${name}/${id}`;
  return {
    ...common,
    provider,
    edge: {
      alb_arn: arn("loadbalancer/app", ALB_NAME, "0123456789abcdef"),
      user_pool_id: `${EDGE_REGION}_Example123`,
      client_id: CLIENT_ID,
      cognito_domain: COGNITO_DOMAIN,
      zone: signingHost.replace(/^sign\./, ""),
      zone_name_servers: ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"],
      edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
      setup_secret_name: "wardensec/abcdefgh/bootstrap-operator",
      tg_console_arn: arn("targetgroup", `${ALB_NAME}-con`, "0123456789abcdef"),
      tg_signer_arn: arn("targetgroup", `${ALB_NAME}-sgn`, "fedcba9876543210"),
    },
  };
}

export function loadedConfig(
  operators: OperatorsFile = OPERATORS,
  allowlists: unknown = GIT_ALLOWLISTS,
  provider: ConsoleProvider = "alb-cognito",
): LoadedConfig {
  return {
    config: WardenConfig.parse({
      state: { bucket: "wardensec-state-123456789012-abcdefgh" },
      admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
      console: consoleBlock(provider),
    }),
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse(allowlists),
    suppressions: [],
    invalid_suppressions: [],
    operators,
    hashes: { config_hash: "0".repeat(64), suppressions_hash: "0".repeat(64), allowlists_hash: "0".repeat(64) },
    warnings: [],
  };
}

export function decisionId(i: number): string {
  return `D-01J9Q7ZK${String(i).padStart(18, "0")}`;
}

export function manifestStub(over: Partial<SnapshotManifest> = {}): SnapshotManifest {
  return {
    run_id: DASH_RUN_ID,
    instance_id: DASH_INSTANCE,
    started: DASH_TODAY,
    finished: "2026-09-10T06:04:10Z",
    state: "PARTIAL",
    image_digest: `sha256:${"ab".repeat(32)}`,
    rulepack_version: "v1.4",
    policy_git_sha: "c0ffee1234567",
    baseline_run_id: dashRunId(38),
    baseline_status: "OK",
    ...over,
  } as unknown as SnapshotManifest;
}
