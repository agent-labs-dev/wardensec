// Valid values or items of every policy row, shared by the policy-key tests and the warrant's lossless-value tests
// (fix v1-16th). Moved verbatim from kernel/policykeys.test.ts.
import type { Json } from "../kernel/strictjson.js";

// Valid items per row: whatever the kernel admits, the loader admits.
export const GOOD: Record<string, Json[]> = {
  "rules.packs": ["crypto-signing", "cognito", "edge"],
  "rules.shadow_days": [1, 30, 90],
  "vulns.ami_max_age_days": [30, 365, 3650],
  "vulns.image_max_age_days": [30, 365, 3650],
  "rules.precision_bar": [0, 900, 1000],
  "rules.min_reviews": [1, 100],
  "digest.min_severity": ["medium", "critical"],
  "llm.enabled": [false],
  "intel.advisories.fetch": ["hourly", "daily", "on_request"],
  "intel.advisories.sbom_export": [true],
  "intel.advisories.sbom_admin_account": ["210987654321"],
  "kubernetes.configmap_values": ["names-only", "off"],
  "guardduty.optional_protections": ["ignore"],
  "guardduty.empty_region_exceptions": ["123456789012:eu-west-1"],
  "agent.standing_rules": ["Never touch the payments database."],
  "detectors.packs": ["crypto"],
  "assets.classes": [
    { match: { arn_pattern: "arn:aws:s3:::vault-*" }, class: "signing_key" },
    { match: { tag: "tier=prod" }, class: "prod_db" },
  ],
  "assets.sensitive_buckets": ["audit-logs.example"],
  "assets.public_by_design": ["arn:aws:s3:::public-site"],
  "assets.signing_apis": ["arn:aws:execute-api:us-east-1:123456789012:abcdef0123/prod/POST/sign"],
  "network.org_egress_cidrs": ["10.0.0.0/8", "203.0.113.7/32", "2001:db8::/32", "2001:db8:0:0:0:0:0:1/128"],
  revocations: [{ kind: "access_key", id: "AKIAEXAMPLE", revoked_at: "2026-09-01T00:00:00Z" }],
  "allowlists.deployer_principals": ["arn:aws:iam::*:role/deploy"],
  "allowlists.known_external_accounts": [{ id: "123456789012", reason: "vendor", expires: "2027-01-01" }],
  "allowlists.intentionally_public_buckets": ["www.example.org"],
  "allowlists.weak_imds_asgs": [{ asg_or_lt_tag: "team=legacy", max_count: 2 }],
  "allowlists.image_registries": ["registry.example.org:5000"],
  "allowlists.dormant_by_design": [
    {
      arn: "arn:aws:iam::123456789012:role/team!ops/break-glass",
      kind: "break_glass",
      owner: "sec",
      reason: "r",
      reviewed: "2026-09-01",
      expires: "2026-11-30",
    },
  ],
  "allowlists.cluster_admins": [
    {
      arn: "arn:aws:iam::123456789012:user/alice",
      owner: "sec",
      reason: "r",
      reviewed: "2026-09-01",
      expires: "2026-10-01",
    },
  ],
  "allowlists.cdn_provider": ["cloudflare"],
  "observe.endpoint": [
    { families: ["detail"], health_json: false },
    { families: ["detail", "estate", "defend"], health_json: true },
  ],
  "observe.labels": [
    { scope: "account", rules: false, orders: false },
    { scope: "none", rules: true, orders: true },
  ],
  "observe.emf": ["summary", "detailed"],
  "observe.otlp": [{ signals: ["metrics", "logs"], endpoint_sha256: "a".repeat(64) }],
  "observe.log_level": ["debug"],
  "export.targets": [
    {
      id: "x-01",
      sink: "files",
      formats: ["ocsf", "csv"],
      content: ["findings"],
      min_severity: "high",
      text_mode: "ids_only",
    },
    {
      id: "x-16",
      sink: "securityhub",
      formats: ["asff"],
      content: ["findings", "health"],
      min_severity: "info",
      text_mode: "escaped",
    },
  ],
};
// 4.12: the new rows whose change and reverse never both take a one-keeper class.
Object.assign(GOOD, {
  "scope.accounts": [
    { mode: "only", accounts: ["111111111111", "222222222222"] },
    { mode: "except", accounts: ["222222222222"] },
  ],
  "scope.regions": [{ mode: "only", regions: ["us-east-1", "eu-west-1"] }],
  "scope.clusters": [
    { mode: "except", clusters: ["arn:aws:eks:us-east-1:111111111111:cluster/other"] },
    { mode: "only", clusters: ["arn:aws:eks:us-east-1:111111111111:cluster/home"] },
  ],
  "kubernetes.crd_groups": ["cert-manager.io", "external-secrets.io"],
  "sensors.flowlogs": [
    { on: true, regions: ["us-east-1"], max_gb_per_run: 20 },
    { on: false, regions: [], max_gb_per_run: 10 },
  ],
  "sensors.eks_audit_gb_per_run": [1, 64, 200],
  "scan.interval_seconds": [3600, 43_200],
  "scan.manual_min_gap_seconds": [600, 86_400],
  "scan.manual_max_per_day": [1, 24],
  "scan.paused": [{ until: "2026-10-21T00:00:00Z" }],
  "budget.api_calls_per_account": [5000, 50_000, 200_000],
  "budget.region_concurrency": [1, 8, 16],
  "budget.bytes_per_collector": [16, 1024],
  "budget.insights_gb_per_run": [1, 200],
  "digest.max_items": [1, 20],
  "digest.critical_reminder_days": [1, 30],
  "digest.high_reminder_days": [1, 90],
  "digest.quiet_posts": [true],
  "digest.dashboard": [false],
  "notify.vuln_ids": [true],
  "agents.models": [],
  "agents.allow_global_profile": [true],
} satisfies Record<string, Json[]>);
// The new rows outside that check, held to the loader all the same. When, not whether (anchor, zone, board day) is loud
// both ways; lowering an agent ceiling to its default or above is restraint and raising it back loud, because less
// agent time quiets nothing; intel.test.ts holds the ceilings' quiet floor instead.
export const WHEN_AND_SPEND: Record<string, Json[]> = {
  "scan.anchor_utc": ["00:00", "23:59"],
  "digest.timezone": ["UTC", "Europe/Berlin", "America/Argentina/Salta", "Etc/GMT+5"],
  "digest.board_weekday": ["fri"],
  "agents.budget.day_usd": [0, 3000, 50_000],
  "agents.budget.attack_reserve_usd": [0, 50_000],
  "agents.budget.chat_day_usd": [0, 600],
  "agents.max_cases": [1, 12],
  "agents.max_gb_scanned_day": [1, 50],
  "agents.proposals": ["suppress"],
};
// Rows outside the one-keeper pair check below: prices are loud both ways, because they change no data and send
// nothing. Held to the loader all the same.
export const PRICES: Record<string, Json[]> = {
  "observe.unit_prices": [{ unit: "custom_metric_month", usd_micros: 300_000, dated: "2026-10-01" }],
};
