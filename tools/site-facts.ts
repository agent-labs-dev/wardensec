import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import ts from "typescript";
import { AUTHORITY_KINDS, KIND_CLASSES } from "../src/authority/kernel/body.js";
import {
  DEFEND_FEATURE,
  MAX_TERM_DAYS,
  PRODUCT_LICENSE_FAILURES,
  PROOF_FEATURE,
  WDL1_FAILURES,
} from "../src/authority/kernel/license.js";
import {
  EXPIRING_DAYS,
  KEYS_HORIZON_NOTICE_DAYS,
  LICENSE_STATE_RANK,
  RENEWAL_GRACE_HOURS,
} from "../src/authority/kernel/licstate.js";
import { LANES, MODEL_TARGET_RESOURCE_TYPES } from "../src/authority/kernel/policykeys/model-target.js";
import { OWN_FOLD_RULES } from "../src/authority/kernel/trust.js";
import { EXPORT_KIND } from "../src/cli/authority.js";
import {
  guidedHelp,
  LAUNCHER_HELP,
  launcherFlags,
  launcherHelpForm,
  RELOCATED_COMMAND_HELP,
  SETUP_SUBCOMMANDS,
  setupCommandHelp,
} from "../src/cli/catalogue.js";
import {
  CLI_FAILURE_CAUSES,
  READER_COMMAND_HELP,
  REMOVAL_HELP,
  UNEXPECTED_CLI_FAILURE,
  usageText,
} from "../src/cli/words.js";
import { demoEstateBoard } from "../src/console/__fixtures__/big-board.js";
import { demoPosture } from "../src/console/__fixtures__/demo-estate.js";
import { DEMO_ACCOUNTS, DEMO_CLUSTERS } from "../src/console/__fixtures__/demo-install.js";
import { DEMO_PREVIEW_WORDS } from "../src/console/demo/banner.js";
import { AGENT_JOB_CADENCE } from "../src/console/words/agents.js";
import { ACCOUNT_STATUS_WORDS, CASE_STATUS_WORDS, RUN_STATE_WORDS, STATUS_WORDS } from "../src/console/words/status.js";
import { ADMINISTRATOR_REMOVAL_PROCEDURE } from "../src/console/words/uninstall.js";
import { sbomExportDisclosure } from "../src/footprint/identities.js";
import {
  AUTHORITY_RETENTION_YEARS,
  PRICES,
  QUOTE_BASIS,
  regionalPriceSource,
  retainedStorageCost,
  S3_GIB,
} from "../src/footprint/list-prices.js";
import { templateRetains } from "../src/footprint/plan-inventory.js";
import { modelCeilingPrice, priceOf } from "../src/footprint/prices.js";
import {
  APPLIER_CUSTODY_AFTER_REMOVAL,
  APPLIER_DISPOSITIONS,
  AUTHORITY_ACCESS_AFTER_HUB,
  FINDINGS_ACCESS_AFTER_HUB,
} from "../src/footprint/uninstall-words.js";
import { TEMPLATE_NAMES } from "../src/footprint/why.js";
import { GATE_CODES } from "../src/gate/codes.js";
import { ADDRESS_OUTPUTS, ADDRESS_PARAMETERS, EDGE_OUTPUTS, EDGE_PARAMETERS } from "../src/install/contract.js";
import { MAX_DNS_WAIT_MS } from "../src/install/dns-records.js";
import { FOOTPRINT_SIZES, LANE_FOOTPRINT_BUDGETS } from "../src/install/footprint-size.js";
import { VENDOR_CONTACT } from "../src/install/vendor-contact.js";
import { KUBERNETES_FALLBACK } from "../src/launch/network.js";
import { DEFAULT_AGENT_CEILINGS, PolicyFile, WardenConfig } from "../src/model/config.js";
import embeddedNode from "../src/model/embedded-node.json" with { type: "json" };
import {
  EXIT_WORDS,
  ExitCode,
  exitCodeForStopClass,
  isStopCode,
  launcherStopExit,
  STOP_CLASSES,
} from "../src/model/exit.js";
import { INSTALLED_MODEL_CHOICE } from "../src/model/scanner-words.js";
import { NOTARY_OWN_REFUSALS } from "../src/notary/admit.js";
import {
  BASELINE_SHARDS,
  INSTALL_AGE_FLOOR_HOURS,
  INSTALL_AGE_FLOOR_SENTENCE,
  installCommandSnippet,
  PORTABLE_SHA256_CHECK,
} from "../src/release/files.js";
import { ProductFactsV1 } from "../src/release/product-facts.js";
import { RULES } from "../src/rules/index.js";
import { catalogueId } from "../src/setup/act-record.js";
import { METRIC_GROUP_READ } from "../src/setup/actions.js";
import { hardCeilingSentence } from "../src/setup/agents.js";
import { bindCatalogue, CatalogueFile } from "../src/setup/catalogue.js";
import { CONTROLLER_SERVICE_ACCOUNT_NEED } from "../src/setup/controller-identity.js";
import { buildNetworkQuotaRows } from "../src/setup/dns-handoff.js";
import { DOH_RESOLVERS } from "../src/setup/doh.js";
import { Hosting } from "../src/setup/hosting.js";
import { catalogueFor, offeredOn } from "../src/setup/hosting-view.js";
import { STACKSET_RCP_SCOPE } from "../src/setup/org/door.js";
import { SETUP_REFUSAL_STAGES, SETUP_REFUSALS } from "../src/setup/refusal.js";
import { SETUP_SESSION_WORDS } from "../src/setup/session-card.js";
import { installPrices } from "../src/setup/walk.js";
import { ACT_SPECS, buildCatalogue } from "./acts/index.js";
import { pricingTemplate, QUOTE_PLACE, quotedRows } from "./acts/pricing.js";
import { FIRST_TEMPLATES, factsMissing, SWARM_HISTORY_DAYS } from "./bench/swarm.js";
import { gateInventoryGrants } from "./capabilities/gate.js";
import type { CfnObject } from "./cfn.js";
import { demoPostureFacts } from "./demo-posture.js";
import { harvestProductCommands } from "./printed-commands.js";
import { shellCode } from "./release/bash32.js";
import { checkoutLockfiles, noticePackages, RELEASE_NOTICES_FILE, SERVED_NOTICES_FILE } from "./release/notices.js";
import { launcherOverviewRows, launcherRunShell } from "./setup-cmd.js";

// The facts the website states about this build, read off the build.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const source = (path: string): string => readFileSync(join(ROOT, path), "utf8");

// A closed list a module declares but does not export, read off its source as the earlier document oracle did.
function quotedList(text: string, declaration: RegExp): string[] {
  const body = declaration.exec(text)?.[1];
  if (body === undefined) throw new Error(`site-facts: ${String(declaration)} not found`);
  return [...body.matchAll(/"([a-z_]+)"/g)].map((m) => m[1] as string);
}

function offlineModelCosts(): unknown {
  const llm = WardenConfig.shape.llm.parse({});
  const ceilings = DEFAULT_AGENT_CEILINGS;
  const budget = PolicyFile.shape.agents.parse({}).budget;
  return {
    agents: {
      // The signed policy keeps US cents; the ceilings the sink enforces keep dollars. The test holds them equal.
      day_usd: DEFAULT_AGENT_CEILINGS.day_usd,
      attack_reserve_usd: DEFAULT_AGENT_CEILINGS.attack_reserve_usd,
      chat_day_usd: DEFAULT_AGENT_CEILINGS.normal.chat_day_usd,
      policy_cents: { ...budget },
      hard_ceiling: hardCeilingSentence(DEFAULT_AGENT_CEILINGS),
    },
    model: {
      run_cap_usd: Math.min(ceilings.normal.run_usd, ceilings.day_usd),
      day_cap_usd: ceilings.day_usd,
      chat_day_cap_usd: llm.chat.spend_cap_day_usd,
      month_at_daily_cap: modelCeilingPrice(ceilings.day_usd),
      month_at_open_case_cap: modelCeilingPrice(ceilings.day_usd, ceilings.attack_reserve_usd),
    },
  };
}

function authority() {
  const help = usageText("setup");
  const cli = source("src/cli/authority.ts");
  const usages = [...help.matchAll(/^ {2}(authority [a-z-]+[^\n]*?)(?: {2,}|$)/gm)].map((m) => (m[1] ?? "").trim());
  const exitNames = [...new Set([...cli.matchAll(/ExitCode\.([A-Z_]+)/g)].map((m) => m[1] as keyof typeof ExitCode))];
  const floors = JSON.parse(source("src/authority/kernel/data/floors.json")) as {
    locks: Record<string, { lock_s: number; solo_lock_s: number }>;
  };
  return {
    commands: usages.map((u) => `warden ${u}`),
    exit_codes: exitNames.map((n) => ExitCode[n]).sort((a, b) => a - b),
    export_kind: EXPORT_KIND,
    export_keys: quotedList(cli, /const EXPORT_KEYS = \[([\s\S]*?)\] as const/),
    export_object_keys: quotedList(cli, /const OBJECT_KEYS = \[([\s\S]*?)\] as const/),
    notary_refusals: [...NOTARY_OWN_REFUSALS],
    record_kinds: Object.fromEntries(AUTHORITY_KINDS.map((k) => [k, [...KIND_CLASSES[k]]])),
    locks: Object.fromEntries(
      Object.entries(floors.locks)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([row, l]) => [row, { lock_s: l.lock_s, solo_lock_s: l.solo_lock_s }]),
    ),
  };
}

// A sentence the licensing page may state only while the named test in this repository proves it.
export const LICENSING_CLAIMS = [
  {
    text: "The watch never depends on the license.",
    proven_by: "src/license/boot.test.ts",
    test: "never blocks a watch-only install: an expired or invalid license changes no exit code (above), and usage says so",
  },
  {
    text: "No license server, no fetch, no revocation list.",
    proven_by: "src/license/boot.test.ts",
    test: "imports no network module and calls no fetch",
  },
] as const;

function licensing() {
  const keys = JSON.parse(source("src/authority/kernel/data/license-keys.json")) as { keys: { kid: string }[] };
  return {
    page: "/docs/licensing",
    commands: READER_COMMAND_HELP.license.map((form) => `warden ${form}`),
    failures: [...WDL1_FAILURES, ...PRODUCT_LICENSE_FAILURES],
    states: Object.keys(LICENSE_STATE_RANK).sort(),
    expiring_days: EXPIRING_DAYS,
    keys_horizon_notice_days: KEYS_HORIZON_NOTICE_DAYS,
    max_term_days: MAX_TERM_DAYS,
    renewal_grace_hours: RENEWAL_GRACE_HOURS,
    built_in_keys: keys.keys.map((k) => k.kid),
    claims: LICENSING_CLAIMS.map((c) => ({ ...c })),
  };
}

function stacks(): unknown {
  return {
    address: { parameters: ADDRESS_PARAMETERS.map((p) => p.name), outputs: [...ADDRESS_OUTPUTS] },
    edge: { parameters: EDGE_PARAMETERS.map((p) => p.name), outputs: [...EDGE_OUTPUTS] },
  };
}

function hostingCostProfiles(publicZonePrice: number) {
  const catalogue = bindCatalogue(CatalogueFile.parse(buildCatalogue({ release: "v0.0.0-site" })), QUOTE_PLACE);
  if (!catalogue.ok) throw new Error(catalogue.lines.join("\n"));
  const { region } = QUOTE_PLACE;
  const hostingProfiles = [
    ["ecs", "standard"],
    ["ecs", "small"],
    ["eks", "standard"],
    ["eks", "small"],
  ] as const;
  return hostingProfiles.flatMap(([hosting, capacity]) => {
    const view = catalogueFor(catalogue.catalogue, hosting, "elsewhere", true, region, capacity);
    const prices = installPrices(view);
    const topology =
      hosting === "ecs"
        ? "ECS reuses its network endpoints."
        : `EKS uses the VPC's existing endpoints with EKS audit logging on. The event lane uses ${LANE_FOOTPRINT_BUDGETS[capacity].memoryMib} MiB on the existing node.`;
    return (["single-account", "organization"] as const).map((scope) => ({
      hosting,
      capacity,
      scope,
      region,
      watch_usd_month_fixed: prices.watch,
      defend_usd_month_fixed: prices.withDefend,
      defend_increment_usd_month_fixed: prices.defend,
      incomplete: prices.incomplete,
      basis: `Reference sizing for ${scope === "organization" ? "the organization hub" : "one account"} with ${capacity} capacity, local trail monitoring and agents off. ${topology} ${regionalPriceSource(region)}. ${QUOTE_BASIS}. External DNS uses a new Route 53 public hosted zone. An existing Route 53 zone in this account reduces this subtotal by $${publicZonePrice.toFixed(2)} a month.`,
      ...(scope === "organization"
        ? {
            extra_usage:
              "Hub fixed subtotal. Event forwarding, queue, storage, and member workload usage vary with the number of accounts and Regions.",
          }
        : {}),
    }));
  });
}

function installInventoryFacts() {
  const templates = new Map(TEMPLATE_NAMES.map((name) => [name, pricingTemplate(ROOT, name)]));
  const ecs = pricingTemplate(ROOT, "ecs");
  const hub = pricingTemplate(ROOT, "hub");
  const edge = pricingTemplate(ROOT, "edge");
  const parameters = hub.Parameters as Record<string, CfnObject>;
  const retention = parameters.StateRetentionDays;
  const { region } = QUOTE_PLACE;
  const base = pricingTemplate(ROOT, "base");
  const publicZone = quotedRows("base", base, { PublicZoneName: "wardensec.example.com" }).find(
    ({ name }) => name === "PublicZone",
  );
  if (publicZone?.usd_month == null) throw new Error("The reference Route 53 hosted zone price is missing");
  return {
    price_source: regionalPriceSource(region),
    setup_price_region: "Setup uses the install Region's list prices.",
    hosting_profiles: hostingCostProfiles(publicZone.usd_month),
    authority_retention: {
      years: AUTHORITY_RETENTION_YEARS,
      mode: "COMPLIANCE",
      storage_usd_per_gib_month: PRICES.s3StandardGibMonth,
      storage_usd_per_gib_full_term: retainedStorageCost(S3_GIB, 12 * AUTHORITY_RETENTION_YEARS),
      authority_reader: AUTHORITY_ACCESS_AFTER_HUB,
    },
    sbom_key: {
      provisioned_with_export_off: quotedRows("base", base).some(({ name }) => name === "SbomKey"),
      usd_month: priceOf("AWS::KMS::Key", {}, region)?.usd_month,
    },
    ecs_workload: {
      selection: "--set footprintSize=small",
      scope:
        "Costs from the ECS stack, including its network. Foundation, hub, edge, AWS requests and scheduled task runtime are extra.",
      by_capacity: Object.fromEntries(
        FOOTPRINT_SIZES.map((capacity) => {
          const rows = quotedRows("ecs", ecs, { FootprintSize: capacity, Workload: "on" }, region);
          const priced = rows.map((row) => ({
            logical_id: row.name,
            type: row.kind,
            ...(row.kind === "AWS::ECS::Service" && row.priceFacts?.fargate
              ? { task_count: row.priceFacts.fargate.tasks }
              : {}),
            ...(priceOf(row.kind, row.priceFacts, region) ?? { usd_month: null, usd_basis: row.usd_basis }),
          }));
          return [
            capacity,
            {
              usd_month_fixed:
                Math.round(priced.reduce((cents, row) => cents + Math.round((row.usd_month ?? 0) * 100), 0)) / 100,
              lines: priced.filter((row) => (row.usd_month ?? 0) > 0 || row.type === "AWS::Scheduler::Schedule"),
            },
          ];
        }),
      ),
    },
    edge: quotedRows("edge", edge, {}, region)
      .filter(({ kind }) => kind === "AWS::ElasticLoadBalancingV2::LoadBalancer")
      .map(({ name, priceFacts, kind }) => ({
        logical_id: name,
        public_ipv4_minimum: priceFacts?.publicIpv4,
        ...priceOf(kind, priceFacts, region),
      })),
    unused_access_analyzer: {
      default_enabled: parameters.CreateUnusedAccessAnalyzer?.Default === "true",
      selection: "--parameter CreateUnusedAccessAnalyzer=true",
      usd_principal_month: PRICES.unusedAccessPrincipalMonth,
    },
    state_retention: {
      minimum_days: retention?.MinValue,
      default_days: retention?.Default,
      usd_per_gib_month: PRICES.s3StandardGibMonth,
      reference_costs: [30, Number(retention?.Default)].map((days) => ({
        days,
        storage_usd_per_gib: retainedStorageCost(S3_GIB, (12 * days) / 365),
      })),
      findings_reader: FINDINGS_ACCESS_AFTER_HUB,
    },
    applier_custody: APPLIER_CUSTODY_AFTER_REMOVAL,
    applier_dispositions: APPLIER_DISPOSITIONS,
    trails: [...templates].flatMap(([template, body]) =>
      Object.entries(body.Resources as Record<string, CfnObject>)
        .filter(([, resource]) => resource.Type === "AWS::CloudTrail::Trail")
        .map(([logical_id, resource]) => ({ template: `wardensec-${template}.yaml`, logical_id, type: resource.Type })),
    ),
    org_stackset_rcp_scope: STACKSET_RCP_SCOPE,
    template_retention: [...templates].flatMap(([template, body]) =>
      Object.entries(body.Resources as Record<string, CfnObject>)
        .filter(([, resource]) => templateRetains(resource))
        .map(([id, resource]) => ({
          template: `wardensec-${template}.yaml`,
          logical_id: id,
          type: resource.Type,
          ...(typeof resource.Condition === "string" ? { condition: resource.Condition } : {}),
          ...(resource.Type === "AWS::KMS::Key" ? priceOf(resource.Type, {}, region) : {}),
        })),
    ),
  };
}

function setupActs(): unknown {
  return {
    bootstrap_stacks: ACT_SPECS.find(({ id }) => id === "A02")?.performs?.stacks.map(({ stack }) => stack) ?? [],
    acts: ACT_SPECS.map((a) => ({
      id: catalogueId(a.id),
      title: a.title,
      kind: a.kind,
      optional: a.optional,
      verified_by: a.verifiedBy,
    })),
    kubernetes: {
      min: KUBERNETES_FALLBACK.min,
      max: KUBERNETES_FALLBACK.max,
      sentence: "every version EKS currently supports",
    },
    preflight_needs: { CONTROLLER_SERVICE_ACCOUNT: CONTROLLER_SERVICE_ACCOUNT_NEED },
  };
}

// When each agent job runs, as the Agents page and docs/architecture.md say it.
function agents(): unknown {
  return {
    installed_availability: INSTALLED_MODEL_CHOICE,
    offline: {
      cadence: { intro: AGENT_JOB_CADENCE.intro, jobs: [...AGENT_JOB_CADENCE.jobs] },
      costs: offlineModelCosts(),
    },
  };
}

export type VendorDecision = string | { kind: "not_offered"; text: string } | { kind: "not_stated"; text?: string };

function vendorDecisions(keys: Record<string, { value: unknown }>): Record<string, VendorDecision> {
  return Object.fromEntries(
    Object.entries(keys).map(([key, { value }]) => {
      if (typeof value === "string" && value.trim()) return [key, value];
      if (value && typeof value === "object" && "kind" in value) {
        const text = "text" in value ? value.text : undefined;
        if (
          (value.kind === "not_offered" || value.kind === "not_stated") &&
          ((typeof text === "string" && text.trim()) || (value.kind === "not_stated" && text === undefined))
        ) {
          return [key, value];
        }
      }
      throw new Error(`site-facts: missing or invalid vendor decision ${key}`);
    }),
  );
}

function vendorFacts(): unknown {
  const manifest = JSON.parse(source("data/vendor-statements.json")) as {
    decision_keys: Record<string, { value: unknown }>;
    statements: Record<string, { statement: string }>;
  };
  const decisions = vendorDecisions(manifest.decision_keys);
  const edge = source("infra/cloudformation/wardensec-edge.yaml");
  const sslPolicy = /SslPolicy:\s*(\S+)/.exec(edge)?.[1];
  if (!sslPolicy) throw new Error("site-facts: console ALB SslPolicy not found");
  const launcher = source("launcher/warden");
  const custodyPhrase = "self-reported custody label";
  if (!launcher.includes(custodyPhrase)) throw new Error("site-facts: launcher custody phrase not found");
  const requireStated = (id: string): string => {
    const text = manifest.statements[id]?.statement;
    if (!text) throw new Error(`site-facts: missing stated disclosure ${id}`);
    return text;
  };
  return {
    security_contact: VENDOR_CONTACT.security,
    support_contact: VENDOR_CONTACT.support,
    in_scope: [
      "Warden releases and container images",
      "CLI and launcher",
      "Setup installer and CloudFormation templates",
      "Console",
      "Install service (gate)",
      "Deployment applier",
      "Advisory feed",
      "Public trust record",
      "wardensec npm package",
    ],
    outside_review: {
      completed: false,
      statement: requireStated("outside_review"),
    },
    post_quantum: {
      console_alb_ssl_policy: sslPolicy,
      signing_key_classes: {
        root: {
          algorithm: "Ed25519 + ML-DSA (parameter 87)",
          format: "ssh-ed25519 and ML-DSA (parameter 87) companion",
          target: "Ed25519 + ML-DSA (parameter 87)",
        },
        release: {
          algorithm: "Ed25519 + ML-DSA (parameter 87)",
          format: "ssh-ed25519 and ML-DSA (parameter 87) companion",
          target: "Ed25519 + ML-DSA (parameter 87)",
        },
        feed: { algorithm: "ECDSA P-256", format: "SPKI DER", target: "ECDSA P-256" },
        licence: {
          algorithm: "Ed25519 (WDL1), Ed25519 + ML-DSA (parameter 87) (WDL2)",
          format: "WDL1 or WDL2",
          target: "WDL2",
        },
        webhook: { algorithm: "ECDSA P-256", format: "SHA-256 DER", target: "ECDSA P-256" },
      },
      migration_plan: requireStated("post_quantum"),
    },
    release_custody: {
      launcher_label_phrase: custodyPhrase,
      statement: requireStated("release_custody"),
    },
    open_core: {
      licence_check_model: requireStated("licence_checks"),
      release_history_invariant: requireStated("release_provenance"),
      decoy_naming_model: requireStated("decoy_naming"),
    },
    decisions,
    pending_owner_keys: [],
  };
}

export function productFacts(): ProductFactsV1 {
  const licence = licensing();
  return ProductFactsV1.parse({
    setup: {
      sbom_export_when_enabled: sbomExportDisclosure(
        "the configured Inspector account",
        "the install Region",
        "Warden's account",
      ),
      metric_filter_group_read: {
        action: METRIC_GROUP_READ.join(":"),
        resource: "*",
        purpose: "Verify each approved metric-filter log group's exact name and ARN.",
      },
    },
    v: 1,
    words: {
      account: ACCOUNT_STATUS_WORDS,
      cases: CASE_STATUS_WORDS,
      health: STATUS_WORDS,
      runs: RUN_STATE_WORDS,
    },
    hosting: Hosting.options.map((id) => ({
      id,
      catalogue_acts: ACT_SPECS.map((act) => catalogueId(act.id)).filter((act) => offeredOn(id, act)),
    })),
    embedded_node_default: { instance_type: embeddedNode.instanceType, count: embeddedNode.nodeCount },
    capabilities: {
      kubernetes_fallback: KUBERNETES_FALLBACK,
      registered_rules: RULES.length,
      gate_inventory: gateInventoryGrants(ROOT),
    },
    licence: {
      states: licence.states,
      commands: licence.commands,
      max_term_days: licence.max_term_days,
      expiring_days: licence.expiring_days,
      renewal_grace_hours: licence.renewal_grace_hours,
    },
    commands: {
      authority: authority().commands,
      catalogue: commandCatalogue(),
      exit_codes: Object.entries(EXIT_WORDS).map(([code, meaning]) => ({ code: Number(code), meaning })),
    },
  });
}

function installManifest(): unknown {
  const sample = JSON.parse(source("data/webhook/receiver-sample.json")) as {
    language: string;
    function: string;
  };
  const harvested = harvestProductCommands();
  const base = {
    origin: "<release origin>",
    installerSha256: "<script sha256>",
    root1Sha256: "<root 1 sha256>",
    release: "<signed release>",
  };
  return {
    page: "/docs/install",
    checksum_check: PORTABLE_SHA256_CHECK,
    install_commands: {
      after_age_floor: installCommandSnippet({ ...base, now: false }),
      inside_age_floor: installCommandSnippet({ ...base, now: true }),
      age_floor_hours: INSTALL_AGE_FLOOR_HOURS,
      age_floor_sentence: INSTALL_AGE_FLOOR_SENTENCE,
    },
    documented_commands: {
      concrete: harvested.concrete,
      templated: harvested.templated,
    },
    product_samples: [
      {
        path: "data/webhook/receiver-sample.json",
        language: sample.language,
        function: sample.function,
      },
    ],
  };
}

function commandCatalogue() {
  return {
    relocated: RELOCATED_COMMAND_HELP,
    launcher: LAUNCHER_HELP.map(([usage, summary, forms, group, detail]) => ({
      id: `cmd-${usage.match(/^[a-z-]+(?: [a-z-]+)*/)?.[0].replaceAll(" ", "-") ?? usage}`,
      usage,
      summary,
      flags: launcherFlags(usage === "setup go" ? usage : (usage.split(" ")[0] ?? "")),
      forms: forms ?? [],
      ...(group === undefined ? {} : { group }),
      help: guidedHelp(usage.split(" ")[0] ?? "") ?? [
        detail ?? summary,
        ...new Set([usage, ...(forms ?? [])].map((form) => `  warden ${launcherHelpForm(form)}`)),
        ...(usage.startsWith("uninstall ") ? REMOVAL_HELP : []),
      ],
    })),
    setup: Object.entries(SETUP_SUBCOMMANDS).map(([verb, entry]) => ({
      verb,
      hosting: entry.hosting,
      help: setupCommandHelp(verb),
    })),
  };
}

export function launcherHelpText(): string[] {
  return [
    "Usage: warden [--profile=<name>] [--root-sha256=<root-sha256>] <command>",
    "See warden help <command>, warden help operators or warden help --all.",
    ...launcherOverviewRows("tasks"),
  ];
}

/** How each standing-order template fares in the release's own simulation (tools/bench/swarm.ts). */
export function standingOrderSimulation() {
  const held = new Set(factsMissing());
  return {
    proven_by: "tools/bench/swarm.ts, run at assembly by tools/release/swarm-gate.ts",
    templates: FIRST_TEMPLATES.map((id) => ({
      id,
      in_simulation: held.has(id) ? "held: its trigger needs facts this release does not read" : "acts",
    })),
    acting: FIRST_TEMPLATES.filter((id) => !held.has(id)),
    held: FIRST_TEMPLATES.filter((id) => held.has(id)),
    install_holds:
      "Acting is what the simulation proves. In a live install today, every T3-escalation and T4-console-door match holds for human review because the 30-minute caller-history and customer-policy settling windows exceed the live judgement wait; every T6-trail-tamper EventBridge rule match holds because no production collector currently emits events.rule evidence; and any match in an account whose latest full scan did not cover every region holds for human review.",
    history_days: SWARM_HISTORY_DAYS.baseline,
    young_install: {
      history_days: SWARM_HISTORY_DAYS.young,
      outcome: "Every fresh-key and fresh-identity match waits for a person: the creator's history cannot be read yet.",
    },
  };
}

/** The demo's recorded estate and its ranked risks, counted from the board the demo is drawn from. */
export function demoFacts() {
  const board = demoEstateBoard().input.findings;
  return {
    hosting: "eks",
    accounts: DEMO_ACCOUNTS.length,
    clusters: DEMO_CLUSTERS.length,
    ai_preview_words: DEMO_PREVIEW_WORDS,
    posture: demoPostureFacts(board, demoPosture(board)),
  };
}

/** The spare Elastic IP addresses ECS preflight requires: found from where its refusal starts, not from its words. */
function elasticIps(defendLicensed: boolean): number {
  const quota = 10;
  const blocked = (eipsUsed: number) =>
    buildNetworkQuotaRows({
      region: "us-east-1",
      ecs: true,
      defendLicensed,
      defendPresent: false,
      ecsNetworkPresent: false,
      vpcs: [],
      vpcQuota: 5,
      eipsUsed,
      regionalAmazonEips: eipsUsed,
      eipQuota: quota,
    }).some((row) => row.id === "ECS_EIP_EXHAUSTED");
  let used = 0;
  while (used <= quota && !blocked(used)) used++;
  return quota - (used - 1);
}

/** What the release is, said once for every page that states it: each value read off the build. */
/**
 * Whether shipped setup sends a model probe: a setup source (tests and fixtures aside) that calls the model-access
 * check, which is what probes. Read off the tree, so the site never says setup probes while it does not, or the reverse.
 */
export function setupCallsModelProbe(files: ReadonlyMap<string, string> = setupSources()): boolean {
  return [...files].some(([name, text]) => {
    // A call in the code, however it is spaced or reached; a comment or a string that names it is not one.
    let calls = false;
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        const name = ts.isIdentifier(callee)
          ? callee.text
          : ts.isPropertyAccessExpression(callee)
            ? callee.name.text
            : "";
        if (name === "checkModelAccess") calls = true;
      }
      if (!calls) ts.forEachChild(node, visit);
    };
    visit(ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true));
    return calls;
  });
}

function setupSources(): Map<string, string> {
  const dir = join(ROOT, "src/setup");
  return new Map(
    (readdirSync(dir, { recursive: true }) as string[])
      .filter((f) => f.endsWith(".ts") && !/\.test\.ts$|__fixtures__/.test(f))
      .map((f) => [f, readFileSync(join(dir, f), "utf8")]),
  );
}

export function releaseTruth() {
  const notices = noticePackages(checkoutLockfiles(ROOT));
  const licences: Record<string, number> = {};
  for (const p of notices) licences[p.licence] = (licences[p.licence] ?? 0) + 1;
  return {
    notices: {
      file: RELEASE_NOTICES_FILE,
      published_at: `releases/<release>/${SERVED_NOTICES_FILE}`,
      in_npm_package: true,
      bound_to: "the lockfile digests of the release's signed provenance",
      packages: notices.length,
      licences,
    },
    installed_ai: {
      model_route: OWN_FOLD_RULES.includes("model_target_v1"),
      words: INSTALLED_MODEL_CHOICE,
      lanes: [...LANES],
      target_kinds: Object.keys(MODEL_TARGET_RESOURCE_TYPES).filter((k) => k !== "marketplace"),
      model_chat: false,
      setup_model_probe: setupCallsModelProbe(),
    },
    setup_session: { ...SETUP_SESSION_WORDS },
    prerequisites: {
      ecs: { elastic_ips: { watch: elasticIps(false), with_defend: elasticIps(true) } },
    },
    public_dns: { doh_resolvers: DOH_RESOLVERS.map((r) => r.host), max_wait_minutes: MAX_DNS_WAIT_MS / 60_000 },
    advisory_sources: [...BASELINE_SHARDS],
    licence_features: ["watch", DEFEND_FEATURE, PROOF_FEATURE],
    first_command: {
      local_trial: { status: "verified", command: "warden try", sign_ins: [], time_to_first_result: null },
      watch: { license_required: false, access: LICENSING_CLAIMS[0].text },
      install: { page: "/install", docs: "/docs/install" },
    },
    standing_orders: standingOrderSimulation(),
    demo: demoFacts(),
  };
}

function launcherRefusalCodes(): ReadonlySet<string> {
  const shell = shellCode(`${source("launcher/warden")}\n${launcherRunShell()}`).text;
  const codes = new Set<string>();
  for (const pattern of [
    /\bwd_(?:die|bad|session_refusal)[ \t]+([A-Z][A-Z0-9_]+)\b/g,
    /\bwd_need[^\n]+?[ \t](?:release|root)[ \t]+([A-Z][A-Z0-9_]+)\b/g,
  ]) {
    for (const [, code] of shell.matchAll(pattern)) if (code !== undefined) codes.add(code);
  }
  return codes;
}

function refusalFacts() {
  const records = source("data/setup-refusals.tsv").trimEnd().split("\n").slice(1);
  const descriptions = new Map(
    records.map((record) => {
      const [code = "", , reason = "", alternate] = record.split("\t");
      return [code, { reason, alternate }] as const;
    }),
  );
  const entries: { code: string; phase: string; reason: string; alternate?: string }[] = Object.entries(
    SETUP_REFUSALS,
  ).map(([code, [stage]]) => {
    const words = descriptions.get(code);
    if (words === undefined) throw new Error(`Missing setup refusal description for ${code}`);
    const { reason, alternate } = words;
    return { code, phase: SETUP_REFUSAL_STAGES[stage], reason, ...(alternate === undefined ? {} : { alternate }) };
  });
  const recorded = new Set(entries.map(({ code }) => code));
  for (const [code, reason] of Object.entries({ ...CLI_FAILURE_CAUSES, COMMAND_FAILED: UNEXPECTED_CLI_FAILURE })) {
    if (!recorded.has(code)) {
      entries.push({ code, phase: "CLI", reason });
      recorded.add(code);
    }
  }
  const gateCodes = new Set<string>(GATE_CODES);
  for (const code of Object.keys(STOP_CLASSES)) {
    if (!recorded.has(code))
      entries.push({
        code,
        phase: gateCodes.has(code) ? "install service" : "CLI",
        reason: gateCodes.has(code)
          ? "The install service refused the step for this condition."
          : "This refusal applies to the command’s own session or input.",
      });
  }
  const launcherCodes = launcherRefusalCodes();
  return entries
    .sort((a, b) => a.code.localeCompare(b.code))
    .map((entry) => {
      const { code } = entry;
      const classification = isStopCode(code) ? STOP_CLASSES[code] : undefined;
      return {
        ...entry,
        ...(classification === undefined ? {} : { classification, exit: exitCodeForStopClass(classification) }),
        ...(launcherCodes.has(code) ? { launcher_exit: launcherStopExit(code) } : {}),
      };
    });
}

function commandFacts() {
  return {
    page: "/docs/commands",
    help_text: launcherHelpText(),
    ...commandCatalogue(),
    exit_codes: EXIT_WORDS,
    refusals: refusalFacts(),
    // The self-contained way out when nobody can sign, in the console's own words (never "ask support").
    administrator_removal: ADMINISTRATOR_REMOVAL_PROCEDURE,
  };
}

export const SITE_FACTS = {
  "agents.json": agents,
  "product-facts.json": productFacts,
  "costs.json": () => ({ page: "/docs/install", installed_ai_checks: INSTALLED_MODEL_CHOICE }),
  "install-inventory.json": installInventoryFacts,
  "authority.json": authority,
  "licensing.json": licensing,
  "stacks.json": stacks,
  "setup-acts.json": setupActs,
  "commands.json": commandFacts,
  "vendor.json": vendorFacts,
  "install-manifest.json": installManifest,
  "release-truth.json": releaseTruth,
} as const;

export function renderSiteFacts(): Record<keyof typeof SITE_FACTS, unknown> {
  const out = {} as Record<keyof typeof SITE_FACTS, unknown>;
  for (const [name, facts] of Object.entries(SITE_FACTS) as [keyof typeof SITE_FACTS, () => unknown][]) {
    // Through JSON and back, so what is compared is exactly what a file can hold.
    out[name] = JSON.parse(JSON.stringify(facts()));
  }
  return out;
}

export const PLACEHOLDER_TOKEN = /\{([a-z][a-z0-9_]*)\}/;
export const RAW_PLACEHOLDER = /\b(?:TBD|TODO|FIXME|XXX)\b|\(to confirm\)/i;

export function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value !== null && typeof value === "object") {
    for (const v of Object.values(value)) collectStrings(v, out);
  }
  return out;
}

/** Names every fact that still holds an unfinished word or an unfilled template token. */
export function placeholderProblems(name: string, facts: unknown): string[] {
  return collectStrings(facts).flatMap((value) => [
    ...(RAW_PLACEHOLDER.test(value) ? [`data/site/${name}: raw placeholder: ${value}`] : []),
    ...(PLACEHOLDER_TOKEN.test(value) ? [`data/site/${name}: unresolved template token: ${value}`] : []),
  ]);
}

export function sitePath(name: string): string {
  return join(ROOT, "data/site", name);
}

export function main(argv: readonly string[], out: (s: string) => void): number {
  const write = argv.includes("--write");
  let stale = 0;
  for (const [name, facts] of Object.entries(renderSiteFacts())) {
    if (write) writeFileSync(sitePath(name), `${JSON.stringify(facts, null, 2)}\n`);
    else {
      let committed: unknown = null;
      try {
        committed = JSON.parse(readFileSync(sitePath(name), "utf8"));
      } catch {
        committed = null;
      }
      if (!isDeepStrictEqual(committed, facts)) {
        stale++;
        out(`stale: data/site/${name} (run npm run gen:site-facts)\n`);
      }
    }
  }
  return stale === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
