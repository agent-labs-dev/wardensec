import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parse as parseYaml } from "yaml";
import { fullEnv } from "../install/__fixtures__/value-env.js";
import { EDGE_NAME_LIMITS, EDGE_NAME_PREFIX } from "../install/contract.js";
import { gateDocs } from "../install/gate-docs.js";
import { HOSTNAME_CASES } from "./__fixtures__/hostnames.js";
import { ACCOUNT, BOT_TOKEN, EXTERNAL_ID, HMAC_KEY_B64, modelsLock } from "./__fixtures__/samples.js";
import * as configModel from "./config.js";
import {
  Allowlists,
  AllowlistsFile,
  ByteSize,
  ConsoleConfig,
  consoleProvider,
  DormantByDesignKeyed,
  EDGE_CONFIG_KEYS,
  EdgeTargetGroupArn,
  edgeCidrProblem,
  edgeComplete,
  hubAccountOf,
  LOOKUP_SECONDS_DEFAULT,
  LOOKUP_SECONDS_FLOOR,
  ModelRole,
  ModelsLock,
  PolicyFile,
  PolicyOverlay,
  RETIRED_SLACK_SENTENCE,
  retiredConfigIssues,
  ScannerSecrets,
  WardenConfig,
} from "./config.js";

const minimal = () => ({
  state: { bucket: `wardensec-state-${ACCOUNT}-abcdefgh` },
  admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
});

describe("the state bucket's name", () => {
  // The hub names this bucket with the install's id, because it outlives an uninstall. Places that assumed
  // the bare name once refused every digest the install rendered, and callers that took the account by stripping the
  // prefix got "111111111111-abcdefgh". A real install reached the render step — the whole estate read, every finding
  // computed — and died there on the name of its own bucket.
  it("takes the account from the name, with the install id or without it", () => {
    expect(hubAccountOf("wardensec-state-111111111111-abcdefgh")).toBe("111111111111");
    expect(hubAccountOf("wardensec-state-111111111111-abcdefgh")).toBe("111111111111");
  });

  it("refuses the shape with an instance and an environment, which no hub creates any more", () => {
    expect(hubAccountOf("wardensec-state-111111111111-wardensec-dev")).toBeNull();
    expect(hubAccountOf("wardensec-state-111111111111-w-prod")).toBeNull();
  });

  it("is null for a name that is not one of the two shapes the hub gives", () => {
    expect(hubAccountOf("wardensec-state-01660931832")).toBeNull();
    expect(hubAccountOf("somebody-elses-bucket")).toBeNull();
    expect(hubAccountOf("wardensec-state-111111111111-")).toBeNull();
  });
});

describe("WardenConfig", () => {
  it("keeps the tagged config identities and secret sources", () => {
    expect(WardenConfig.parse(minimal()).identity.mode).toBe("pod-identity");
    expect(WardenConfig.parse({ ...minimal(), identity: { mode: "irsa" } }).identity.mode).toBe("irsa");
    expect(WardenConfig.safeParse({ ...minimal(), identity: { mode: "unknown" } }).success).toBe(false);
    expect(WardenConfig.safeParse({ ...minimal(), identity: { mode: "ecs-task-role" } }).success).toBe(false);
    expect(WardenConfig.safeParse({ ...minimal(), secret: { source: "secrets-manager" } }).success).toBe(false);
    expect(WardenConfig.safeParse({ ...minimal(), admission: { managers: [] } }).success).toBe(false);
    expect(
      WardenConfig.safeParse({ ...minimal(), authority: { generation: 1, layout: "elected-v1", reader: 1 } }).success,
    ).toBe(false);
  });
  it("fills every schema default from a minimal document", () => {
    const c = WardenConfig.parse(minimal());
    expect(c).toMatchObject({
      instance_id: "wardensec",
      aws: { enabled: true },
      partition: "aws",
      identity: { mode: "pod-identity" },
      accounts: "auto",
      org: { mode: "auto" },
      spoke_role_name: "Wardensec-Spoke-ReadOnly",
      regions: "all",
      used_regions: "auto",
      cloudtrail: {
        source: "auto",
        log_group_arn: "auto",
        lookup_seconds_per_scope: 300,
        trail_stream: { max_gb_scanned_per_hour: 4 },
      },
      kubernetes: { enabled: true, security_relevant_crd_groups: [] },
      workload: { dedicated_node: false },
      network: { vpc_endpoints: "auto" },
      state: { retention_days: 400 },
      ledger: { log_group: "/wardensec/ledger" },
      sink: { url: "http://wardensec-sink.wardensec-sink.svc:8080" },
      digest: { analyst_role_name: "wardensec-analyst" },
      llm: {
        max_calls_per_run: 3,
      },
      admission: { manager_groups: ["wardensec-breakglass"] },
      secret: { source: "eso-namespaced" },
    });
  });

  it("always keeps wardensec-breakglass among the manager groups", () => {
    const c = WardenConfig.parse({ ...minimal(), admission: { ...minimal().admission, manager_groups: ["ops"] } });
    expect(c.admission.manager_groups).toEqual(["ops", "wardensec-breakglass"]);
  });

  it("parses byte sizes", () => {
    expect(ByteSize.parse("200MiB")).toBe(209715200);
    expect(ByteSize.parse("1GiB")).toBe(1073741824);
    expect(ByteSize.parse(4096)).toBe(4096);
    expect(ByteSize.safeParse("200MB").success).toBe(false);
  });

  it.each([
    ["missing state.bucket", { ...minimal(), state: {} }],
    ["bucket name outside the pattern", { ...minimal(), state: { bucket: "my-bucket" } }],
    ["instance_id outside ^[a-z0-9-]{1,32}$", { ...minimal(), instance_id: "Wardensec_Prod" }],
    ["unsupported partition", { ...minimal(), partition: "aws-cn" }],
    ["regions omitting the global region", { ...minimal(), regions: ["eu-west-1"] }],
    ["used_regions omitting the global region", { ...minimal(), used_regions: ["eu-west-1"] }],
    ["cloudtrail.source lake, which no collector reads", { ...minimal(), cloudtrail: { source: "lake" } }],
    [
      "lake_eds_arn, which nothing reads",
      { ...minimal(), cloudtrail: { lake_eds_arn: "arn:aws:cloudtrail:us-east-1:123456789012:eventdatastore/x" } },
    ],
    ["llm.tier4_enabled, which nothing reads", { ...minimal(), llm: { tier4_enabled: false } }],
    ["notify.pager_topic_arn, which nothing reads", { ...minimal(), notify: { pager_topic_arn: "x" } }],
    ["lookup budget under the 120 s floor", { ...minimal(), cloudtrail: { lookup_seconds_per_scope: 10 } }],
    ["lookup budget one second under the floor", { ...minimal(), cloudtrail: { lookup_seconds_per_scope: 119 } }],
    ["lookup budget at the old minimum", { ...minimal(), cloudtrail: { lookup_seconds_per_scope: 30 } }],
    ["lookup budget over 900", { ...minimal(), cloudtrail: { lookup_seconds_per_scope: 901 } }],
    // the trail stream's scan cap is the image default and lowerable only.
    [
      "trail-stream scan over the image default",
      { ...minimal(), cloudtrail: { trail_stream: { max_gb_scanned_per_hour: 5 } } },
    ],
    ["trail-stream scan of nothing", { ...minimal(), cloudtrail: { trail_stream: { max_gb_scanned_per_hour: 0 } } }],
    ["trail bucket region not a region", { ...minimal(), cloudtrail: { trail_bucket_region: "nowhere" } }],
    [
      "trail bucket region list with a non-region",
      { ...minimal(), cloudtrail: { trail_bucket_region: ["us-west-2", "nowhere"] } },
    ],
    [
      "trail bucket region listed twice",
      { ...minimal(), cloudtrail: { trail_bucket_region: ["us-west-2", "us-east-1", "us-west-2"] } },
    ],
    ["trail bucket region null", { ...minimal(), cloudtrail: { trail_bucket_region: null } }],
    [
      "proxied home host without its account",
      { ...minimal(), network: { proxied_home_hosts: ["s3-control.eu-west-1.amazonaws.com"] } },
    ],
    [
      "proxied home host in the leading-dot suffix form",
      { ...minimal(), network: { proxied_home_hosts: [".s3-control.eu-west-1.amazonaws.com"] } },
    ],
    [
      "proxied home host outside amazonaws.com",
      { ...minimal(), network: { proxied_home_hosts: ["111122223333.s3-control.eu-west-1.example"] } },
    ],
    [
      "proxied home host of another service",
      { ...minimal(), network: { proxied_home_hosts: ["111122223333.s3.eu-west-1.amazonaws.com"] } },
    ],
    [
      "proxied home host with a wildcard",
      { ...minimal(), network: { proxied_home_hosts: ["*.s3-control.eu-west-1.amazonaws.com"] } },
    ],
    ["accounts auto without delegation", { ...minimal(), org: { mode: "member" } }],
    ["aws disabled on the primary", { ...minimal(), aws: { enabled: false } }],
    [
      "nothing to scan",
      { ...minimal(), instance_id: "sat-1", aws: { enabled: false }, kubernetes: { enabled: false } },
    ],
    ["llm.provider, retired (Bedrock only)", { ...minimal(), llm: { provider: "bedrock" } }],
    ["the retired model spend caps", { ...minimal(), llm: { spend_cap_run_usd: 3, spend_cap_day_usd: 2 } }],
    ["empty admission.managers", { ...minimal(), admission: { managers: [] } }],
    ["unknown key", { ...minimal(), extra: true }],
    ["the retired slack block", { ...minimal(), slack: { team_id: "T0ABC123", bot_id: "B0ABC123" } }],
    ["digest.timezone, retired (a policy row)", { ...minimal(), digest: { timezone: "Etc/UTC" } }],
    ["sink url with a bad scheme", { ...minimal(), sink: { url: "ftp://sink" } }],
    // the console serves the runbooks; no key names where they live.
    [
      "digest.runbooks_url, retired (the console serves /runbooks)",
      { ...minimal(), digest: { runbooks_url: "https://github.invalid/your-org/wardensec/tree/main/runbooks" } },
    ],
  ])("rejects %s", (_name, doc) => {
    expect(WardenConfig.safeParse(doc).success).toBe(false);
  });

  // digest.dashboard is the signed row's now; config.yaml refuses it.
  it("reads digest.analyst_role_name: the INSTALL role name, an IAM role name shape; refuses digest.dashboard", () => {
    const named = WardenConfig.parse({ ...minimal(), digest: { analyst_role_name: "Sec+Ops=a,b.c@d_e" } });
    expect(named.digest.analyst_role_name).toBe("Sec+Ops=a,b.c@d_e");
    expect(WardenConfig.safeParse({ ...minimal(), digest: { dashboard: false } }).success).toBe(false);
    for (const bad of ["", "has space", "slash/name", "x".repeat(65), "arn:aws:iam::000000000000:role/x"]) {
      expect(WardenConfig.safeParse({ ...minimal(), digest: { analyst_role_name: bad } }).success, bad).toBe(false);
    }
  });

  // The spoke role is created by Warden's stacks, which create and guard only Wardensec- role names.
  it("reads spoke_role_name only as a Wardensec- role name", () => {
    const named = WardenConfig.parse({ ...minimal(), spoke_role_name: "Wardensec-Spoke-Audit" });
    expect(named.spoke_role_name).toBe("Wardensec-Spoke-Audit");
    // At most the length the stacks' SpokeRoleName accepts.
    expect(WardenConfig.safeParse({ ...minimal(), spoke_role_name: `Wardensec-${"x".repeat(14)}` }).success).toBe(true);
    for (const bad of ["SecurityAuditRole", "wardensec-spoke", "Wardensec-", `Wardensec-${"x".repeat(15)}`])
      expect(WardenConfig.safeParse({ ...minimal(), spoke_role_name: bad }).success, bad).toBe(false);
  });

  it("reads network.proxied_home_hosts as a list, the rendered empty list (null) as []", () => {
    expect(WardenConfig.parse(minimal()).network.proxied_home_hosts).toEqual([]);
    expect(
      WardenConfig.parse({ ...minimal(), network: { proxied_home_hosts: null } }).network.proxied_home_hosts,
    ).toEqual([]);
    const host = "111122223333.s3-control.eu-west-1.amazonaws.com";
    expect(WardenConfig.parse({ ...minimal(), network: { proxied_home_hosts: [host] } }).network).toEqual({
      vpc_endpoints: "auto",
      proxied_home_hosts: [host],
    });
  });

  it("reads cloudtrail.trail_bucket_region as a list: the legacy single region, a list, absent as []", () => {
    expect(WardenConfig.parse(minimal()).cloudtrail.trail_bucket_region).toEqual([]);
    // The shape every ConfigMap rendered before the list carries: this image must keep booting on it.
    const legacy = WardenConfig.parse({ ...minimal(), cloudtrail: { trail_bucket_region: "us-west-2" } });
    expect(legacy.cloudtrail.trail_bucket_region).toEqual(["us-west-2"]);
    const listed = WardenConfig.parse({
      ...minimal(),
      cloudtrail: { trail_bucket_region: ["us-west-2", "us-east-1"] },
    });
    expect(listed.cloudtrail.trail_bucket_region).toEqual(["us-west-2", "us-east-1"]);
    const twice = WardenConfig.safeParse({
      ...minimal(),
      cloudtrail: { trail_bucket_region: ["us-east-1", "us-east-1"] },
    });
    expect(twice.error?.issues.map((i) => i.message)).toContain("trail_bucket_region lists us-east-1 twice");
    const none = WardenConfig.parse({ ...minimal(), cloudtrail: { trail_bucket_region: [] } });
    expect(none.cloudtrail.trail_bucket_region).toEqual([]);
    // A parsed config parses again to itself (budgets and fixtures re-parse one), so the normalised [] is an input too.
    for (const c of [WardenConfig.parse(minimal()), legacy, listed]) expect(WardenConfig.parse(c)).toEqual(c);
  });

  it("accepts an explicit account list on a member org and a satellite", () => {
    const listed = { ...minimal(), org: { mode: "member" }, accounts: [{ id: ACCOUNT, alias: "prod" }] };
    expect(WardenConfig.safeParse(listed).success).toBe(true);
    const satellite = { ...minimal(), instance_id: "sat-1", aws: { enabled: false } };
    expect(WardenConfig.safeParse(satellite).success).toBe(true);
  });

  // Notifications are optional and the console is the default reader. Slack is not structurally required — if the bot
  // token were the only transport, a config without it would not parse at all, and an operator who wanted the board
  // and nothing else had no way to say so.
  describe("console-only is a configuration, not a gap", () => {
    const consoleOnly = minimal;

    it("parses with no slack block and no destinations", () => {
      const c = WardenConfig.parse(consoleOnly());
      expect("slack" in c).toBe(false);
      expect(c.notify.destinations).toEqual([]);
      expect("pager_topic_arn" in c.notify).toBe(false);
      // And parses again to itself: the normalised shape is an input too.
      expect(WardenConfig.parse(c)).toEqual(c);
    });

    // The subject changed: the slack block is retired, so slack is refused as a destination with the sentence that
    // says where Slack went (the loader refuses it first, on the raw document).
    it("refuses a destination it has no transport for, at boot rather than at 06:00", () => {
      const noSlack = WardenConfig.safeParse({ ...consoleOnly(), notify: { destinations: ["slack"] } });
      expect(noSlack.error?.issues.map((i) => i.message)).toContain(RETIRED_SLACK_SENTENCE);
    });

    // e-mail publishes to the hub's pager topic, and no deployed principal may hold sns:Publish — the topic policy
    // admits CloudWatch and EventBridge and no principal at all. On top of that nothing in the run calls the notify
    // boundary in this release. So an operator who names it would get a config that validates, a run that reports
    // success and no mail, with nothing anywhere saying so. It is refused at boot instead, with the reason.
    it("refuses email outright, with the reason, however it is configured", () => {
      for (const notify of [{ destinations: ["email"] }, { destinations: ["slack", "email"] }]) {
        const parsed = WardenConfig.safeParse({ ...minimal(), notify });
        expect(parsed.success).toBe(false);
        expect(parsed.error?.issues.map((i) => i.message).join(" ")).toContain(
          "email is not a push destination this build can deliver",
        );
      }
    });

    // The subject changed: the list refuses slack as a destination, and still refuses a repeat.
    it("refuses slack in the one list, and refuses a repeat", () => {
      const one = WardenConfig.safeParse({ ...minimal(), notify: { destinations: ["slack"] } });
      expect(one.error?.issues.map((i) => i.message)).toEqual([RETIRED_SLACK_SENTENCE]);
      const twice = WardenConfig.safeParse({
        ...minimal(),
        notify: { destinations: ["slack", "slack"] },
      });
      expect(twice.error?.issues.map((i) => i.message)).toContain("notify.destinations lists slack twice");
    });

    // The console is never a configurable destination: it sends nothing, it is always present, and naming it
    // would make "no destinations" look like a state the product has to handle.
    it("has no console destination to configure", () => {
      expect(WardenConfig.safeParse({ ...minimal(), notify: { destinations: ["console"] } }).success).toBe(false);
    });
  });
});

// The cluster register is an overlay on what eks:ListClusters returns, so its defaults matter as much as its
// checks: the shipped ConfigMap carries no `clusters` key at all, and that document must read as "every cluster
// discovery finds is watched in `aws` mode", never as "no clusters".
describe("lookup floors", () => {
  it("keeps the setting, defaults it to the image default above the floor and accepts the floor and the ceiling", () => {
    expect(LOOKUP_SECONDS_FLOOR).toBe(120);
    expect(LOOKUP_SECONDS_DEFAULT).toBe(300);
    expect(WardenConfig.parse(minimal()).cloudtrail.lookup_seconds_per_scope).toBe(LOOKUP_SECONDS_DEFAULT);
    for (const v of [120, 300, 900]) {
      const c = WardenConfig.parse({ ...minimal(), cloudtrail: { lookup_seconds_per_scope: v } });
      expect(c.cloudtrail.lookup_seconds_per_scope).toBe(v);
    }
  });

  it("refuses every value under the floor, naming the floor", () => {
    for (const v of [0, 30, 60, 119]) {
      const r = WardenConfig.safeParse({ ...minimal(), cloudtrail: { lookup_seconds_per_scope: v } });
      expect(r.success, String(v)).toBe(false);
      expect(JSON.stringify(r.error?.issues), String(v)).toContain("120");
    }
  });
});

describe("the cluster register", () => {
  const entry = (over: Record<string, unknown> = {}) => ({
    account: ACCOUNT,
    region: "us-west-2",
    name: "reports",
    mode: "aws",
    ...over,
  });
  const withRegister = (kubernetes: Record<string, unknown>) => ({ ...minimal(), kubernetes });
  const issues = (doc: Record<string, unknown>): string[] => {
    const r = WardenConfig.safeParse(doc);
    return r.success ? [] : r.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`);
  };

  it("defaults to an empty register and an eks_audit block, and a document with no kubernetes key still parses", () => {
    const c = WardenConfig.parse(minimal());
    expect(c.kubernetes.clusters).toEqual([]);
    expect(c.kubernetes.eks_audit).toEqual({
      enabled: true,
      window_hours: 24,
      max_gb_scanned_per_run: 32,
      max_gb_scanned_per_hour: 2,
      streams: ["audit", "authenticator"],
    });
    expect("inbox" in c.kubernetes).toBe(false);
  });

  it("accepts the three modes and refuses a mode it does not know", () => {
    for (const mode of ["resident", "aws", "excluded"]) {
      const over: Record<string, unknown> = { mode };
      if (mode === "excluded") over.reason = "no_wardensec_reader";
      expect(issues(withRegister({ clusters: [entry(over)] }))).toEqual([]);
    }
    expect(issues(withRegister({ clusters: [entry({ mode: "ignored" })] }))).not.toEqual([]);
  });

  it("refuses two resident entries, a duplicate, and a same-named cluster twice in one account", () => {
    const two = issues(
      withRegister({ clusters: [entry({ mode: "resident" }), entry({ name: "ops-main", mode: "resident" })] }),
    );
    expect(two.join(" ")).toContain("at most one cluster may be mode: resident");
    const dup = issues(withRegister({ clusters: [entry(), entry()] }));
    expect(dup.join(" ")).toContain("registered twice");
    // Two regions, one name, one account: the receipt scope key is <account>/<cluster>, so one would vanish.
    const collide = issues(withRegister({ clusters: [entry(), entry({ region: "us-west-1" })] }));
    expect(collide.join(" ")).toContain("receipt scopes collide");
  });

  it("refuses an exclusion with no reason, and a reason anywhere else", () => {
    expect(issues(withRegister({ clusters: [entry({ mode: "excluded" })] })).join(" ")).toContain(
      "mode: excluded requires a reason token",
    );
    expect(issues(withRegister({ clusters: [entry({ reason: "why" })] })).join(" ")).toContain(
      "reason belongs to mode: excluded only",
    );
    // A Token, never a sentence: nothing from the register reaches a model payload as prose.
    expect(
      issues(withRegister({ clusters: [entry({ mode: "excluded", reason: "not read, see the ticket" })] })),
    ).not.toEqual([]);
  });

  it("refuses collector mode with the step that replaces it", () => {
    expect(issues(withRegister({ clusters: [entry({ mode: "collector" })] })).join(" ")).toContain(
      "Collector mode is not part of Warden; set this cluster to aws mode, which is counted and read.",
    );
    expect(issues(withRegister({ clusters: [entry({ collector: { cluster_uid: "x" } })] }))).not.toEqual([]);
    expect(
      issues(
        withRegister({ clusters: [entry()], inbox: { bucket: `wardensec-inbox-${ACCOUNT}`, region: "us-west-2" } }),
      ),
    ).not.toEqual([]);
  });
});

describe("PolicyFile and AllowlistsFile", () => {
  it("fill defaults from empty documents", () => {
    expect(PolicyFile.parse({})).toMatchObject({
      rules: { packs: ["core"] },
      digest: { min_severity: "high" },
      llm: { enabled: true },
      kubernetes: { configmap_values: "scan-values" },
      detectors: { packs: ["core"] },
      assets: { classes: [], sensitive_buckets: [], public_by_design: [], signing_apis: [] },
      network: { org_egress_cidrs: [] },
      cognito: { pools: {} },
      revocations: [],
      dns: { providers: [] },
    });
    expect(AllowlistsFile.parse({}).allowlists).toEqual({
      deployer_principals: [],
      known_external_accounts: [],
      intentionally_public_buckets: [],
      weak_imds_asgs: [],
      image_registries: [],
      dormant_by_design: [],
      cluster_admins: [],
      cdn_provider: "none",
    });
  });

  it("accepts the documented shapes", () => {
    const policy = PolicyFile.safeParse({
      rules: { packs: ["core", "crypto-signing"] },
      assets: {
        classes: [{ match: { tag: "tier=signing" }, class: "signing_key" }],
        signing_apis: [
          "arn:aws:execute-api:us-west-2:123456789012:abcde12345",
          "arn:aws:execute-api:*:123456789012:abcde12345/prod/POST/sign",
        ],
      },
      network: { org_egress_cidrs: ["203.0.113.0/24"] },
      cognito: { pools: { "us-east-1_AbCdEf123": { self_signup: false, auth_flows: ["ALLOW_USER_SRP_AUTH"] } } },
      revocations: [{ kind: "access_key", id: "AKIAIOSFODNN7EXAMPLE", revoked_at: "2026-08-20T00:00:00Z" }],
    });
    expect(policy.success).toBe(true);
    const allow = AllowlistsFile.safeParse({
      allowlists: {
        deployer_principals: ["arn:aws:iam::123456789012:role/gitops-deployer"],
        known_external_accounts: [{ id: "210987654321", reason: "vendor", expires: "2026-12-01" }],
        weak_imds_asgs: [{ asg_or_lt_tag: "asg=build", max_count: 5 }],
        cdn_provider: "cloudfront",
      },
    });
    expect(allow.success).toBe(true);
  });

  it("rejects dropping core, phase-3 keys, patterns without a match, bad CIDRs and signing APIs without a literal account or API id", () => {
    // A signing API names whose API it is: the funds tier joins Resource * on the account.
    const apis = (list: string[]) => PolicyFile.safeParse({ assets: { signing_apis: list } }).success;
    expect(apis(["arn:aws:execute-api:us-west-2:*:abcde12345/*"])).toBe(false);
    expect(apis(["arn:aws:execute-api:us-west-2:123456789012:*"])).toBe(false);
    expect(apis(["arn:aws:lambda:us-west-2:123456789012:function:signer"])).toBe(false);
    expect(PolicyFile.safeParse({ rules: { packs: ["edge"] } }).success).toBe(false);
    expect(PolicyFile.safeParse({ detectors: { packs: ["crypto"] } }).success).toBe(false);
    expect(PolicyFile.safeParse({ dns: { providers: ["route53"] } }).success).toBe(false);
    expect(PolicyFile.safeParse({ assets: { classes: [{ match: {}, class: "identity" }] } }).success).toBe(false);
    expect(PolicyFile.safeParse({ assets: { classes: [{ match: { tag: "a=b" }, class: "none" }] } }).success).toBe(
      false,
    );
    expect(PolicyFile.safeParse({ network: { org_egress_cidrs: ["203.0.113.5"] } }).success).toBe(false);
    expect(AllowlistsFile.safeParse({ allowlists: { cdn_provider: "akamai" } }).success).toBe(false);
    expect(AllowlistsFile.safeParse({ deployer_principals: [] }).success).toBe(false);
    // A deployer is an exact principal: the account may be *, the name may not carry a wildcard (I7).
    const deployers = (list: string[]) =>
      AllowlistsFile.safeParse({ allowlists: { deployer_principals: list } }).success;
    expect(deployers(["arn:aws:iam::*:role/gitops-deployer"])).toBe(true);
    expect(deployers(["arn:aws:iam::123456789012:role/gitops-*"])).toBe(false);
    expect(deployers(["arn:aws:iam::123456789012:role/*"])).toBe(false);
    expect(deployers(["arn:aws:iam::123456789012:role/gitops-deploye?"])).toBe(false);
  });

  // The same exact identity, review and window as dormant_by_design, refused in this list's own words.
  it("cluster_admins: an exact role or user ARN, expiry within 90 days of review, once per identity", () => {
    const entry = {
      arn: "arn:aws:iam::123456789012:user/alice",
      owner: "platform",
      reason: "cluster owner, MFA console only",
      reviewed: "2026-09-12",
      expires: "2026-12-10",
    };
    const admins = (list: unknown[]) => AllowlistsFile.safeParse({ allowlists: { cluster_admins: list } });
    const messages = (list: unknown[]) => admins(list).error?.issues.map((i) => i.message) ?? [];
    expect(admins([entry]).success).toBe(true);
    expect(admins([{ ...entry, arn: "arn:aws:iam::123456789012:role/ops/cluster-owner" }]).success).toBe(true);
    expect(messages([{ ...entry, arn: "arn:aws:iam::123456789012:user/*" }])).toContain(
      "cluster_admins: the ARN must be exact, no * or ?",
    );
    expect(messages([{ ...entry, arn: "arn:aws:s3:::alice" }])).toContain(
      "cluster_admins: expected an IAM role or user ARN",
    );
    // No kind: the entry says who, not why the identity idles.
    expect(admins([{ ...entry, kind: "break_glass" }]).success).toBe(false);
    expect(messages([{ ...entry, expires: "2026-12-12" }])).toContain(
      "cluster_admins: expires at most 90 days after reviewed",
    );
    expect(messages([{ ...entry, expires: "2026-09-12" }])).toContain("cluster_admins: expires must follow reviewed");
    expect(messages([entry, { ...entry, owner: "security" }])).toContain("cluster_admins lists one identity twice");
    expect(PolicyOverlay.safeParse({ cluster_admins: [entry, { ...entry, owner: "security" }] }).success).toBe(false);
    expect(PolicyOverlay.safeParse({ cluster_admins: [entry] }).success).toBe(true);
  });

  it("dormant_by_design: an exact role or user ARN, a known kind, expiry within 90 days of review, once per identity", () => {
    const entry = {
      arn: "arn:aws:iam::123456789012:role/break-glass",
      kind: "break_glass",
      owner: "security",
      reason: "emergency admin, used only under the incident runbook",
      reviewed: "2026-09-12",
      expires: "2026-12-10",
    };
    const dormant = (list: unknown[]) => AllowlistsFile.safeParse({ allowlists: { dormant_by_design: list } });
    const messages = (list: unknown[]) => dormant(list).error?.issues.map((i) => i.message) ?? [];
    expect(dormant([entry]).success).toBe(true);
    expect(dormant([{ ...entry, arn: "arn:aws:iam::123456789012:user/ops/break-glass" }]).success).toBe(true);
    // No wildcard anywhere, the account included: a pattern lowers identities nobody reviewed (I7).
    for (const arn of [
      "arn:aws:iam::123456789012:role/break-*",
      "arn:aws:iam::123456789012:role/break-glas?",
      "arn:aws:iam::123456789012:role/*",
      "arn:aws:iam::*:role/break-glass",
    ]) {
      expect(messages([{ ...entry, arn }]), arn).toContain("dormant_by_design: the ARN must be exact, no * or ?");
    }
    // Roles and users only: nothing else carries a use IAM records.
    for (const arn of ["arn:aws:iam::123456789012:saml-provider/Google", "arn:aws:s3:::break-glass", "break-glass"]) {
      expect(messages([{ ...entry, arn }]), arn).toContain("dormant_by_design: expected an IAM role or user ARN");
    }
    // An IAM path takes characters a name may not (U+0021 upwards), and refusing one costs the whole file, not
    // just the entry. The name after the last slash keeps the narrow alphabet IAM enforces for it.
    for (const arn of [
      "arn:aws:iam::123456789012:role/team!ops/break-glass",
      "arn:aws:iam::123456789012:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig",
      "arn:aws:iam::123456789012:role/#3/break-glass",
      "arn:aws:iam::123456789012:user/~ops~/svc.deploy",
    ]) {
      expect(dormant([{ ...entry, arn }]).success, arn).toBe(true);
    }
    for (const arn of [
      "arn:aws:iam::123456789012:role/ops/break glass",
      "arn:aws:iam::123456789012:role/ops/break!glass",
      "arn:aws:iam::123456789012:role/ops/",
    ]) {
      expect(messages([{ ...entry, arn }]), arn).toContain("dormant_by_design: expected an IAM role or user ARN");
    }
    expect(dormant([{ ...entry, kind: "vendor" }]).success).toBe(false);
    expect(dormant([{ ...entry, expires: "2026-12-10T00:00:00Z" }]).success).toBe(false);
    // 2026-09-12 + 90 d is 2026-12-11: the last expiry that review allows.
    expect(dormant([{ ...entry, expires: "2026-12-11" }]).success).toBe(true);
    expect(messages([{ ...entry, expires: "2026-12-12" }])).toContain(
      "dormant_by_design: expires at most 90 days after reviewed",
    );
    expect(messages([{ ...entry, expires: "2026-09-12" }])).toContain(
      "dormant_by_design: expires must follow reviewed",
    );
    expect(messages([entry, { ...entry, kind: "org_access" }])).toContain("dormant_by_design lists one identity twice");
    // Merged lists may carry a git entry beside the overlay that renews it; the file may not.
    const renewal = { ...entry, reviewed: "2026-10-01", expires: "2026-12-30" };
    expect(Allowlists.safeParse({ dormant_by_design: [entry, renewal] }).success).toBe(true);
    // A console overlay takes the same entries, one identity once.
    expect(PolicyOverlay.safeParse({ dormant_by_design: [entry] }).success).toBe(true);
    expect(PolicyOverlay.safeParse({ dormant_by_design: [entry, renewal] }).success).toBe(false);
    const wildcard = { ...entry, arn: "arn:aws:iam::123456789012:role/*" };
    expect(PolicyOverlay.safeParse({ dormant_by_design: [wildcard] }).success).toBe(false);
    // The keyed form a rule reads holds the same window, so no fixture seeds an entry the loader refuses.
    const keyed = { h: "1".repeat(32), kind: "warden", reviewed: "2026-09-12", expires: "2026-12-10" };
    expect(DormantByDesignKeyed.safeParse(keyed).success).toBe(true);
    expect(DormantByDesignKeyed.safeParse({ ...keyed, expires: "2027-01-01" }).success).toBe(false);
  });
});

describe("secret files", () => {
  it("validates the scanner secrets", () => {
    expect(ScannerSecrets.safeParse({ fingerprint_hmac_key: HMAC_KEY_B64, external_id: EXTERNAL_ID }).success).toBe(
      true,
    );
    expect(ScannerSecrets.safeParse({ fingerprint_hmac_key: Buffer.alloc(16, 1).toString("base64") }).success).toBe(
      false,
    );
    expect(ScannerSecrets.safeParse({ fingerprint_hmac_key: "not base64!" }).success).toBe(false);
    expect(ScannerSecrets.safeParse({ fingerprint_hmac_key: HMAC_KEY_B64, external_id: "tenant-1" }).success).toBe(
      false,
    );
  });

  // The subject changed: the sink holds no secret file, and the empty schema that said so is gone: the model now has
  // no sink-secrets type at all, so no bot token, model key or webhook URL can be one (a Slack URL is a staged channel
  // secret, never a sink file).
  it("defines no sink secrets at all", () => {
    expect(Object.keys(configModel)).not.toContain("SinkSecrets");
    expect(Object.keys(configModel)).not.toContain("SINK_SECRET_FILES");
    expect(Object.keys(ScannerSecrets.shape)).not.toContain("slack_bot_token");
  });
});

describe("ModelsLock", () => {
  // The family split is now the maker split. The refuter never shares a maker with a drafting role, and a drafting role
  // holds only its declared maker's models.
  it("parses a valid v3 lock and enforces the maker split", () => {
    expect(ModelsLock.parse(modelsLock())).toEqual(modelsLock());
    const same = modelsLock();
    same.roles.refuter.allow = ["openai.model-c-v1:0", "anthropic.model-x-v1:0"];
    expect(ModelsLock.safeParse(same).success).toBe(false);
    const geo = modelsLock();
    geo.roles.refuter.allow = ["us.anthropic.model-x-v1:0"];
    expect(ModelsLock.safeParse(geo).success).toBe(false);
    const drafter = modelsLock();
    drafter.roles.hunt.allow = ["meta.model-l-v1:0"];
    expect(ModelsLock.safeParse(drafter).success).toBe(false);
    const unknown = modelsLock();
    unknown.roles.refuter.allow = ["acme.model-q-v1:0"];
    expect(ModelsLock.safeParse(unknown).success).toBe(false);
    const v2 = { ...modelsLock(), lock_version: 2 };
    expect(ModelsLock.safeParse(v2).success).toBe(false);
  });

  // The Proof swarm's attacker class: Claude models only, base ids only, and never one of Watch's agent roles.
  it("takes an attacker class of Claude models that no Watch agent role can name", () => {
    const attacker = {
      maker: "anthropic",
      class: "sonnet",
      allow: ["anthropic.model-s-v1:0"],
      max_in: 32000,
      max_out: 2000,
    };
    const lock = { ...modelsLock(), roles: { ...modelsLock().roles, attacker } };
    expect(ModelsLock.parse(lock).roles.attacker).toEqual(attacker);
    expect(ModelsLock.parse(modelsLock()).roles.attacker).toBeUndefined();
    const other = { ...lock, roles: { ...lock.roles, attacker: { ...attacker, allow: ["openai.model-c-v1:0"] } } };
    expect(ModelsLock.safeParse(other).success).toBe(false);
    const profile = {
      ...lock,
      roles: { ...lock.roles, attacker: { ...attacker, allow: ["us.anthropic.model-s-v1:0"] } },
    };
    expect(ModelsLock.safeParse(profile).success).toBe(false);
    expect(ModelRole.options).not.toContain("attacker");
  });
});

describe("Slack transport config", () => {
  // the bot token is gone, so the sink holds none whatever config.yaml says.
  it("holds no bot token at all", () => {
    expect(Object.keys(configModel)).not.toContain("SinkSecrets");
    expect(ScannerSecrets.safeParse({ fingerprint_hmac_key: HMAC_KEY_B64, slack_bot_token: BOT_TOKEN }).success).toBe(
      false,
    );
  });

  // The subject changed: the slack block is retired, so no channel id is read; the block is refused whatever it holds.
  it("refuses the slack block whatever channel it names", () => {
    const parse = (v: unknown) => WardenConfig.safeParse({ ...minimal(), slack: v }).success;
    expect(parse({ team_id: "T0ABC123", bot_id: "B0ABC123", channel_id: "C0DIGEST01" })).toBe(false);
    expect(retiredConfigIssues({ ...minimal(), slack: {} })).toEqual([
      { path: "slack", message: RETIRED_SLACK_SENTENCE },
    ]);
  });
});

const EDGE_ARN_PREFIX = `arn:aws:elasticloadbalancing:eu-central-1:${ACCOUNT}`;
const TEAM_DOMAIN = "example-team.cloudflareaccess.com";
const AUD = "0123456789abcdef".repeat(4);

function edge(): Record<string, unknown> {
  return {
    alb_arn: `${EDGE_ARN_PREFIX}:loadbalancer/app/wardensec-wardensec-dev/0123456789abcdef`,
    user_pool_id: "eu-central-1_Example123",
    client_id: "1example23456789abcdefghij",
    cognito_domain: "wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com",
    zone: "wardensec.example.com",
    zone_name_servers: ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"],
    edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
    setup_secret_name: "wardensec/abcdefgh/bootstrap-operator",
    tg_console_arn: `${EDGE_ARN_PREFIX}:targetgroup/wardensec-wardensec-dev-con/0123456789abcdef`,
    tg_signer_arn: `${EDGE_ARN_PREFIX}:targetgroup/wardensec-wardensec-dev-sig/fedcba9876543210`,
  };
}

function albConsole(block: Record<string, unknown> = {}, edgeOverrides: Record<string, unknown> = {}) {
  return {
    ...minimal(),
    console: {
      enabled: true,
      hostname: "console.wardensec.example.com",
      signing_hostname: "sign.wardensec.example.com",
      ...block,
      edge: { ...edge(), ...edgeOverrides },
    },
  };
}

function messages(doc: unknown): string[] {
  return WardenConfig.safeParse(doc).error?.issues.map((i) => i.message) ?? [];
}

describe("console providers", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  // Cloudflare Access is deleted. These two replace the tests of inferring it and of choosing between the two
  // providers: there is one, and the other's keys are refused as unknown.
  it("infers alb-cognito from any edge key, and nothing from none", () => {
    expect(consoleProvider(ConsoleConfig.parse({ edge: { zone: "wardensec.example.com" } }))).toBe("alb-cognito");
    expect(consoleProvider(ConsoleConfig.parse({}))).toBeNull();
    expect(consoleProvider(ConsoleConfig.parse({ provider: "alb-cognito" }))).toBe("alb-cognito");
  });

  it("refuses the deleted provider and its keys", () => {
    expect(messages({ ...minimal(), console: { provider: "cloudflare-access" } })).not.toEqual([]);
    expect(messages({ ...minimal(), console: { team_domain: TEAM_DOMAIN } })).not.toEqual([]);
    expect(messages({ ...minimal(), console: { aud: AUD } })).not.toEqual([]);
    expect(messages({ ...minimal(), console: { provider: "okta" } })).not.toEqual([]);
    expect(messages(albConsole({ team_domain: TEAM_DOMAIN }))).not.toEqual([]);
  });

  it("parses an enabled alb-cognito console, which parses again to itself", () => {
    const c = WardenConfig.parse(albConsole());
    expect(consoleProvider(c.console)).toBe("alb-cognito");
    expect(edgeComplete(c.console)).toBe(true);
    expect(c.console.edge).toEqual(edge());
    expect(WardenConfig.parse(c)).toEqual(c);
    expect(WardenConfig.parse(albConsole({ provider: "alb-cognito" })).console.provider).toBe("alb-cognito");
  });

  it("refuses an enabled alb-cognito console missing any key", () => {
    for (const key of ["hostname", "signing_hostname"]) {
      expect(messages(albConsole({ [key]: null })), key).toContain(`console.enabled needs console.${key}`);
    }
    expect(EDGE_CONFIG_KEYS).toHaveLength(10);
    for (const key of EDGE_CONFIG_KEYS) {
      expect(messages(albConsole({}, { [key]: null })), key).toEqual([
        `console.enabled with alb-cognito needs console.edge.${key}`,
      ]);
    }
    expect(edgeComplete(ConsoleConfig.parse({ edge: { ...edge(), zone: null } }))).toBe(false);
  });

  it("refuses an edge in more than one region, or outside the state bucket's account", () => {
    expect(messages(albConsole({}, { user_pool_id: "us-east-2_Example123" }))).toEqual([
      "every console.edge ARN, the user pool and the Cognito domain must be in one region: alb_arn eu-central-1, tg_console_arn eu-central-1, tg_signer_arn eu-central-1, user_pool_id us-east-2, cognito_domain eu-central-1",
    ]);
    expect(
      messages(albConsole({}, { cognito_domain: "wardensec-edge-abcdefgh.auth.us-east-2.amazoncognito.com" }))[0],
    ).toMatch(/cognito_domain us-east-2$/);
    expect(
      messages(
        albConsole(
          {},
          {
            tg_signer_arn: `arn:aws:elasticloadbalancing:us-east-2:${ACCOUNT}:targetgroup/wardensec-wardensec-dev-sig/fedcba9876543210`,
          },
        ),
      )[0],
    ).toMatch(/tg_signer_arn us-east-2/);
    expect(
      messages(
        albConsole(
          {},
          {
            tg_console_arn:
              "arn:aws:elasticloadbalancing:eu-central-1:222222222222:targetgroup/wardensec-wardensec-dev-con/0123456789abcdef",
          },
        ),
      ),
    ).toEqual([
      `console.edge.tg_console_arn names account 222222222222, but state.bucket is in account ${ACCOUNT}: the edge lives in the hub account`,
    ]);
  });

  it.each(HOSTNAME_CASES)("applies the hostname fixture table through the schema: $name", (c) => {
    const found = messages(albConsole({ hostname: c.console, signing_hostname: c.signer }, { zone: c.zone }));
    if (c.refused.length === 0) expect(found).toEqual([]);
    for (const pattern of c.refused) {
      expect(
        found.some((m) => pattern.test(m)),
        `${pattern} in: ${found.join(" | ")}`,
      ).toBe(true);
    }
  });

  it("accepts any nullable subset while the console is disabled", () => {
    for (const block of [
      {},
      { hostname: null, signing_hostname: null, session_hours: 8 },
      { enabled: false, provider: "alb-cognito", edge: {} },
      { enabled: false, edge: Object.fromEntries(EDGE_CONFIG_KEYS.map((key) => [key, null])) },
      { enabled: false, edge: { alb_arn: edge().alb_arn, zone: null, user_pool_id: "us-east-2_Example123" } },
    ]) {
      expect(messages({ ...minimal(), console: block }), JSON.stringify(block)).toEqual([]);
    }
    expect(
      messages({ ...minimal(), console: { edge: { edge_subnet_cidrs: ["54.240.0.0/26", "10.0.192.64/26"] } } }),
    ).toEqual(["expected a private (RFC 1918) range inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16"]);
  });

  it("needs a provider when enabled", () => {
    expect(messages({ ...minimal(), console: { enabled: true } })).toEqual([
      "console.enabled needs a provider: console.edge from the console endpoint stack (alb-cognito)",
    ]);
  });

  it("shapes each edge value", () => {
    for (const ok of ["10.0.192.0/26", "10.0.192.64/27", "172.31.255.192/26", "192.168.1.0/27"]) {
      expect(edgeCidrProblem(ok), ok).toBeNull();
    }
    const refused: [string, RegExp][] = [
      ["54.240.0.0/26", /private/],
      ["172.32.0.0/26", /private/],
      ["10.0.192.0/24", /\/26 or \/27/],
      ["10.0.192.5/26", /network address/],
      ["010.0.192.0/26", /IPv4 CIDR/],
      ["10.0.192.0", /IPv4 CIDR/],
      ["10.0.256.0/26", /IPv4 CIDR/],
    ];
    for (const [bad, why] of refused) expect(edgeCidrProblem(bad), bad).toMatch(why);
    const shapes: [string, unknown][] = [
      ["alb_arn", `${EDGE_ARN_PREFIX}:loadbalancer/app/k8s-ingress-x/0123456789abcdef`],
      ["alb_arn", `${EDGE_ARN_PREFIX}:loadbalancer/net/wardensec-wardensec-dev/0123456789abcdef`],
      ["tg_console_arn", `${EDGE_ARN_PREFIX}:targetgroup/k8s-ingress-x/0123456789abcdef`],
      ["cognito_domain", "auth.example.com"],
      ["setup_secret_name", "wardensec/wardensec/sink"],
      ["zone_name_servers", ["ns-1.awsdns-01.org"]],
      ["edge_subnet_cidrs", ["10.0.192.0/26"]],
      ["edge_subnet_cidrs", ["10.0.192.0/26", "10.0.192.0/27"]],
      ["client_id", "Upper123"],
      ["user_pool_id", "pool"],
      ["zone", "Wardensec.Example.com"],
    ];
    for (const [key, bad] of shapes) {
      expect(ConsoleConfig.safeParse({ edge: { [key]: bad } }).success, `${key} ${JSON.stringify(bad)}`).toBe(false);
    }
    expect(ConsoleConfig.safeParse({ edge: { unknown: "x" } }).success).toBe(false);
  });

  it("reports a Public Suffix List it cannot read as a config issue, never as a crash or a pass", () => {
    vi.stubEnv("WARDEN_PSL_PATH", join(fileURLToPath(new URL(".", import.meta.url)), "no-such-list.dat"));
    const found = messages(albConsole());
    expect(found).toHaveLength(1);
    expect(found[0]).toMatch(
      /^the console addresses could not be checked against the pinned Public Suffix List: WARDEN_PSL_PATH names /,
    );
  });
});

// The target group ARN pattern carries its own copy of AWS's 32-character target group name limit, less the
// product's prefix. Nothing else holds the number, so the boundary is asserted from the contract's constants.
describe("the target group ARN pattern", () => {
  const tg = (name: string) => `${EDGE_ARN_PREFIX}:targetgroup/${name}/0123456789abcdef`;
  const longest = EDGE_NAME_PREFIX + "a".repeat(EDGE_NAME_LIMITS.targetGroup - EDGE_NAME_PREFIX.length);
  it("accepts a name at AWS's limit and refuses one past it", () => {
    expect(longest.length).toBe(EDGE_NAME_LIMITS.targetGroup);
    expect(EdgeTargetGroupArn.safeParse(tg(longest)).success).toBe(true);
    expect(EdgeTargetGroupArn.safeParse(tg(`${longest}a`)).success).toBe(false);
    expect(EdgeTargetGroupArn.safeParse(tg(EDGE_NAME_PREFIX)).success).toBe(false);
  });
});

// This suite's subject changed: the kustomize overlay that rendered config.yaml is deleted, and the gate writes the
// chart's two config.yaml documents from its own reads (src/install/gate-docs.ts). Both must load.
describe("config.yaml as the gate writes it", () => {
  it("parses both config.yaml documents the gate builds for a fully read environment", () => {
    const d = gateDocs(fullEnv());
    if (!d.ok) throw new Error(d.reasons.join("; "));
    for (const [name, doc] of [
      ["config", d.docs.config],
      ["logConfig", d.docs.logConfig],
    ] as const) {
      const text = doc["config.yaml"];
      expect(typeof text, name).toBe("string");
      expect(WardenConfig.safeParse(parseYaml(String(text))).error?.issues ?? [], name).toEqual([]);
    }
  });
});

describe("run profiles", () => {
  // the log profile's cadence and digest shape are code (run/schedule.ts LOG_CADENCE, notify/digest-shape.ts), so its
  // ConfigMap names only the profile, and config.yaml refuses the retired keys.
  it("defaults to full; a log profile parses from its profile alone; a run never hands its own profile off", () => {
    expect(WardenConfig.parse(minimal()).scan.profile).toBe("full");
    const log = WardenConfig.parse({ ...minimal(), scan: { profile: "log" } });
    expect(log.scan.profile).toBe("log");
    expect(WardenConfig.safeParse({ ...minimal(), scan: { profile: "log", interval_seconds: 3600 } }).success).toBe(
      false,
    );
    expect(WardenConfig.safeParse({ ...minimal(), digest: { quiet_posts: false } }).success).toBe(false);
    expect(WardenConfig.safeParse({ ...minimal(), digest: { companion_profiles: ["full"] } }).success).toBe(false);
    expect(
      WardenConfig.parse({ ...minimal(), digest: { companion_profiles: ["log"] } }).digest.companion_profiles,
    ).toEqual(["log"]);
  });
});
