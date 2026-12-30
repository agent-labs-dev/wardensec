// biome-ignore lint/style/noRestrictedImports: verify the published checksum snippet in a real shell
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { LAUNCHER_HELP } from "../src/cli/catalogue.js";
import { AGENT_JOB_CADENCE } from "../src/console/words/agents.js";
import { VENDOR_CONTACT } from "../src/install/vendor-contact.js";
import { KUBERNETES_FALLBACK } from "../src/launch/network.js";
import { DEFAULT_AGENT_CEILINGS, PolicyFile } from "../src/model/config.js";
import { INSTALLED_MODEL_CHOICE } from "../src/model/scanner-words.js";
import { CONTROLLER_SERVICE_ACCOUNT_NEED } from "../src/setup/controller-identity.js";
import { SETUP_SESSION_WORDS, sessionCard } from "../src/setup/session-card.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { createBsdShims } from "./bsd-shims.js";
import { buildLauncher } from "./launcher.js";
import { harvestProductCommands } from "./printed-commands.js";
import {
  LICENSING_CLAIMS,
  placeholderProblems,
  renderSiteFacts,
  SITE_FACTS,
  setupCallsModelProbe,
  sitePath,
} from "./site-facts.js";

// The website states these facts; this repository holds what they are. Each data/site/<name>.json is exactly what
// tools/site-facts.ts renders from the build, so a changed default, failure name, state, constant, command, exit code,
// act or stack parameter fails here until the file is regenerated, and the regenerated diff is what the website's own
// pages are checked against.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const rendered = renderSiteFacts();
const read = <T>(name: keyof typeof SITE_FACTS): T => JSON.parse(readFileSync(sitePath(name), "utf8")) as T;

describe("data/site facts", () => {
  it("publishes the verified local trial command without claiming a first-result time", () => {
    expect(rendered["release-truth.json"]).toMatchObject({
      first_command: { local_trial: { status: "verified", command: "warden try", time_to_first_result: null } },
    });
  });

  it("says setup sends a model probe exactly when a setup source calls the model-access check", () => {
    expect(setupCallsModelProbe()).toBe(false);
    expect(
      read<{ installed_ai: { setup_model_probe: boolean } }>("release-truth.json").installed_ai.setup_model_probe,
    ).toBe(setupCallsModelProbe());
    const defines = "export async function checkModelAccess(lock) {}";
    const probe = (source: string) =>
      setupCallsModelProbe(
        new Map([
          ["agents.ts", defines],
          ["go.ts", source],
        ]),
      );
    expect(probe("")).toBe(false);
    expect(probe("// await checkModelAccess(lock, ports);\nconst words = 'checkModelAccess(';")).toBe(false);
    expect(probe("await checkModelAccess(lock, ports);")).toBe(true);
    expect(probe("await checkModelAccess (lock, ports);")).toBe(true);
    expect(probe("await agents.checkModelAccess(lock, ports, { maxProbes: 0 });")).toBe(true);
  });

  it("exports the same command catalogue in the product and command facts", () => {
    const { launcher, relocated, setup } = read<Record<string, unknown>>("commands.json");
    expect(read<{ commands: { catalogue: unknown } }>("product-facts.json").commands.catalogue).toEqual({
      launcher,
      relocated,
      setup,
    });
  });

  it("publishes each registered setup refusal and the exit for each classified stop", () => {
    const registered = readFileSync(join(ROOT, "data/setup-refusals.tsv"), "utf8").trimEnd().split("\n").slice(1);
    const { refusals } = read<{ refusals: { code: string; exit?: number; launcher_exit?: number }[] }>("commands.json");
    const codes = new Set(refusals.map(({ code }) => code));
    for (const row of registered) expect(codes.has(row.split("\t")[0] ?? ""), row).toBe(true);
    const byCode = new Map(refusals.map((entry) => [entry.code, entry]));
    expect(byCode.get("GO_SESSION_ENDED")?.exit).toBe(65);
    expect(byCode.get("LAUNCHER_LOCK_STALE")?.exit).toBe(78);
    expect(byCode.get("GATE_DEPLOY_WINDOW_BUSY")?.exit).toBe(75);
    expect(byCode.get("LAUNCHER_LOCK_STALE")?.launcher_exit).toBe(78);
    expect(byCode.get("RELEASE_HASH")?.launcher_exit).toBe(1);
    expect(byCode.get("ENGINE_DOWN")?.launcher_exit).toBe(65);
  });

  it("publishes checkpoint renewal failures and the profile recovery limits", () => {
    const facts = read<{ refusals: { code: string; reason: string }[] }>("commands.json");
    const reason = facts.refusals.find((row) => row.code === "GO_SESSION_RENEW_REFUSED")?.reason ?? "";
    for (const cause of [
      "outcome",
      "window",
      "account",
      "caller",
      "plan",
      "environment",
      "cached",
      "token",
      "expiry",
      "read",
      "save",
      "limit",
      "denied",
      "throttled",
      "timed out",
    ])
      expect(reason, cause).toContain(cause);
  });

  it("offers only Slack in the optional A11b setup handoff", () => {
    const setup = read<{ acts: { id: string; title: string }[] }>("setup-acts.json");
    expect(setup.acts.find((a) => a.id === "A11b")?.title).toBe("Slack notifications");
  });

  for (const name of Object.keys(SITE_FACTS) as (keyof typeof SITE_FACTS)[]) {
    it(`data/site/${name} is exactly what tools/site-facts.ts renders`, () => {
      expect(existsSync(sitePath(name)), `run npm run gen:site-facts`).toBe(true);
      expect(JSON.parse(readFileSync(sitePath(name), "utf8")), "run npm run gen:site-facts").toStrictEqual(
        rendered[name],
      );
    });
  }

  it("renders no raw placeholder or unresolved template token", () => {
    expect(Object.entries(rendered).flatMap(([name, facts]) => placeholderProblems(name, facts))).toEqual([]);
  });

  it.each([
    ["TODO", "raw placeholder"],
    ["{pending}", "unresolved template token"],
  ])("names a rendered fact that holds %s while the committed file does not", (planted, problem) => {
    const facts = { ...(rendered["vendor.json"] as object), nested: [{ statement: `Support is ${planted}.` }] };
    expect(placeholderProblems("vendor.json", facts)).toEqual([
      `data/site/vendor.json: ${problem}: Support is ${planted}.`,
    ]);
    expect(placeholderProblems("vendor.json", read("vendor.json"))).toEqual([]);
  });
});

describe("the agents' cadence", () => {
  const flat = (t: string) => t.replace(/\s+/g, " ");
  const doc = flat(readFileSync(join(ROOT, "docs/architecture.md"), "utf8"));

  it("distinguishes scanner ticks from install service reconciliation on both hosts", () => {
    expect(doc).toContain(
      "An ECS Fargate task by default, or a Kubernetes Job on EKS; checks every 5 minutes with a daily full scan, under a read-only identity",
    );
    expect(doc).toContain("An ECS Fargate task by default, or a pod on EKS, behind the console endpoint");
    expect(doc).toContain("tick (5 min)");
    expect(doc).toContain("The verifier (`wardensec-defend`) runs on a schedule.");
    expect(doc).toContain('S3 event / 15-minute schedule ─► gate {op: "reconcile"}');
  });

  it("is stated in the docs as the Agents page and data/site/agents.json state it", () => {
    expect(read<{ offline: { cadence: unknown } }>("agents.json").offline.cadence).toEqual({
      intro: AGENT_JOB_CADENCE.intro,
      jobs: [...AGENT_JOB_CADENCE.jobs],
    });
    expect(doc).toContain(AGENT_JOB_CADENCE.intro);
    for (const line of AGENT_JOB_CADENCE.jobs) expect(doc).toContain(`- ${line}`);
  });

  it("says once a day only while that is the signed policy's default full-scan interval", () => {
    expect(AGENT_JOB_CADENCE.intro).toContain("once a day");
    expect(PolicyFile.shape.scan.parse({}).interval_seconds).toBe(86_400);
  });
});

describe("the cost facts", () => {
  type OfflineCosts = {
    agents: {
      day_usd: number;
      attack_reserve_usd: number;
      chat_day_usd: number;
      policy_cents: { day_usd: number; attack_reserve_usd: number; chat_day_usd: number };
      hard_ceiling: string;
    };
  };
  const costs = read<{ offline: { costs: OfflineCosts } }>("agents.json").offline.costs;

  it("publishes no model budget or price for the install page", () => {
    expect(read("costs.json")).toEqual({
      page: "/docs/install",
      installed_ai_checks: expect.stringContaining("Approvers can choose a Bedrock model"),
    });
  });

  it("states the agents' day pool and attack reserve the sink enforces", () => {
    expect(costs.agents.day_usd).toBe(DEFAULT_AGENT_CEILINGS.day_usd);
    expect(costs.agents.attack_reserve_usd).toBe(DEFAULT_AGENT_CEILINGS.attack_reserve_usd);
    expect(costs.agents.hard_ceiling).toContain(`$${String(costs.agents.day_usd)} a day`);
  });

  it("holds the signed policy's defaults (cents) equal to the ceilings' defaults (dollars)", () => {
    const { policy_cents: cents } = costs.agents;
    expect(cents.day_usd / 100).toBe(costs.agents.day_usd);
    expect(cents.attack_reserve_usd / 100).toBe(costs.agents.attack_reserve_usd);
    expect(cents.chat_day_usd / 100).toBe(costs.agents.chat_day_usd);
  });
});

describe("the signed records facts", () => {
  const facts = read<{ commands: string[]; exit_codes: number[] }>("authority.json");

  it("names the five authority verbs available in customer help", () => {
    expect([...new Set(facts.commands.map((c) => c.split(" ")[2]))]).toEqual([
      "verify",
      "show",
      "export",
      "sign-offline",
      "submit",
    ]);
    expect(facts.commands.join("\n")).not.toMatch(/--(?:publication|withdrawal)\b/);
  });

  it("states the exit codes the signed records commands can end with", () => {
    expect(facts.exit_codes).toEqual([0, 1, 64]);
  });
});

describe("the licensing facts", () => {
  const facts = read<{ states: string[]; commands: string[] }>("licensing.json");

  it("names the five license states and both license commands", () => {
    expect(facts.states).toEqual(["expired", "expiring", "invalid", "unlicensed", "valid"]);
    expect(facts.commands).toEqual(["warden license", "warden license check <file> [--hub <12 digits>]"]);
  });

  // Proof or silence: a sentence the page may state is held to a test that proves it, by its exact title.
  it("states a claim only while the test that proves it is in the suite", () => {
    for (const claim of LICENSING_CLAIMS) {
      const proof = readFileSync(join(ROOT, claim.proven_by), "utf8");
      expect(proof, claim.text).toContain(`it("${claim.test}"`);
    }
  });
});

describe("the cluster facts", () => {
  const facts = read<{
    kubernetes: { min: string; max: string; sentence: string };
    preflight_needs: { CONTROLLER_SERVICE_ACCOUNT: string };
  }>("setup-acts.json");

  it("publishes the checked controller service account requirement", () => {
    expect(facts.preflight_needs?.CONTROLLER_SERVICE_ACCOUNT).toBe(CONTROLLER_SERVICE_ACCOUNT_NEED);
    expect(facts.preflight_needs.CONTROLLER_SERVICE_ACCOUNT).toMatch(/verified IRSA.*ECS hosting.*Pod Identity/);
  });

  // The install page states which Kubernetes versions the preflight admits: every version EKS currently supports. The
  // range it prints is the release's fallback pin (what A00 judges by when EKS's own list cannot be read), 1.32 to 1.37
  // today, and the sentence says it follows EKS.
  it("states the Kubernetes range the preflight admits, both ends, and that it follows what EKS supports", () => {
    expect(facts.kubernetes).toEqual({
      min: KUBERNETES_FALLBACK.min,
      max: KUBERNETES_FALLBACK.max,
      sentence: "every version EKS currently supports",
    });
    expect(facts.kubernetes.min).toBe("1.32");
    expect(facts.kubernetes.max).toBe("1.37");
  });
});

describe("the install manifest", () => {
  type InstallManifest = {
    page: string;
    checksum_check: string;
    install_commands: {
      after_age_floor: string;
      inside_age_floor: string;
      age_floor_hours: number;
      age_floor_sentence: string;
    };
    documented_commands: {
      concrete: string[];
      templated: string[];
    };
    product_samples: { path: string; language: string; function: string }[];
  };

  it("keeps the required organization target after optional release flags", () => {
    const prefix = "warden --root-sha256=<root-sha256> org --to <release>";
    const expected = [`${prefix} --admin-door`, `${prefix} <account>`];
    const manifest = read<InstallManifest>("install-manifest.json");
    for (const templates of [harvestProductCommands().templated, manifest.documented_commands.templated]) {
      expect(templates.filter((line) => line.startsWith(prefix))).toEqual(expected);
    }
  });

  it("emits post-72h and inside-72h install commands, documented commands, and product samples", () => {
    const manifestPath = sitePath("install-manifest.json");
    expect(existsSync(manifestPath), "run npm run gen:site-facts").toBe(true);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as InstallManifest;
    expect(manifest.page).toBe("/docs/install");
    expect(manifest.checksum_check).toContain("shasum -a 256 -c -");
    expect(manifest.checksum_check).toContain("sha256sum -c -");
    expect(manifest.install_commands.age_floor_hours).toBe(72);
    expect(manifest.install_commands.age_floor_sentence).toContain("72 hours");
    expect(manifest.install_commands.age_floor_sentence).toContain("--now");
    expect(manifest.install_commands.after_age_floor).toContain(manifest.checksum_check);
    expect(manifest.install_commands.after_age_floor).not.toContain("--now");
    expect(manifest.install_commands.inside_age_floor).toContain(manifest.checksum_check);
    expect(manifest.install_commands.inside_age_floor).toContain("--now");

    const harvested = harvestProductCommands();
    const commands = read<{ launcher: unknown[]; setup: unknown[]; relocated: Record<string, string> }>(
      "commands.json",
    );
    expect(harvested.catalogue.length).toBe(
      commands.launcher.length + commands.setup.length + Object.keys(commands.relocated).length,
    );
    expect(manifest.documented_commands.concrete).toEqual(harvested.concrete);
    expect(manifest.documented_commands.templated).toEqual(harvested.templated);
    expect(harvested.concrete).not.toContain("warden setup recover");
    expect(harvested.concrete).toContain("warden setup recover --window");
    expect(harvested.concrete).toContain("warden setup recover --clear-stale-window");
    expect(manifest.product_samples).toContainEqual({
      path: "data/webhook/receiver-sample.json",
      language: "js",
      function: "verifyWardenWebhookAsync",
    });
  });

  it("verifies both stdin checksum shapes under shasum-only, strict BSD sha256sum-only, and dual macOS environments", () => {
    const manifestPath = sitePath("install-manifest.json");
    expect(existsSync(manifestPath), "run npm run gen:site-facts").toBe(true);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as InstallManifest;
    const checkCmd = manifest.checksum_check;
    const dir = makeTempDir("site-facts-checksum-");
    try {
      const payload = "#!/bin/sh\necho ok\n";
      const goodHash = createHash("sha256").update(payload).digest("hex");
      const badHash = "0".repeat(64);
      writeFileSync(join(dir, "install.sh"), payload);

      const modes = [
        { name: "shasum-only", skipSha256sum: true, skipShasum: false },
        { name: "strict-bsd-sha256sum-only", skipSha256sum: false, skipShasum: true },
        { name: "macos-both-present", skipSha256sum: false, skipShasum: false },
      ] as const;

      for (const mode of modes) {
        const bin = join(dir, `bin-${mode.name}`);
        mkdirSync(bin, { recursive: true });
        createBsdShims(bin, { skipSha256sum: mode.skipSha256sum, skipShasum: mode.skipShasum });
        // Isolate PATH to only the shim bin so missing tools are truly absent.
        const env = { ...process.env, PATH: bin };
        const sh = process.env.WD_BASH32_SH ?? "/bin/sh";

        for (const shape of [`${goodHash}  install.sh`, `${goodHash} *install.sh`]) {
          const ok = spawnSync(sh, ["-c", `printf '%s\\n' "$LINE" | (${checkCmd})`], {
            cwd: dir,
            encoding: "utf8",
            env: { ...env, LINE: shape },
          });
          expect(ok.status, `${mode.name} (${shape}): ${ok.stdout}${ok.stderr}`).toBe(0);
        }

        for (const badShape of [`${badHash}  install.sh`, `${badHash} *install.sh`]) {
          const fail = spawnSync(sh, ["-c", `printf '%s\\n' "$LINE" | (${checkCmd})`], {
            cwd: dir,
            encoding: "utf8",
            env: { ...env, LINE: badShape },
          });
          expect(fail.status, `${mode.name} bad (${badShape}) must fail closed`).not.toBe(0);
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the vendor disclosure facts", () => {
  const facts = read<{
    security_contact: string;
    support_contact: string;
    outside_review: { completed: boolean; statement: string };
    post_quantum: { console_alb_ssl_policy: string; signing_key_classes: Record<string, unknown> };
  }>("vendor.json");

  it("publishes the pinned security contact, honest outside-review status, and post-quantum signing inventory", () => {
    expect(facts.security_contact).toBe(VENDOR_CONTACT.security);
    expect(facts.support_contact).toBe(VENDOR_CONTACT.support);
    expect(facts.outside_review.completed).toBe(false);
    expect(facts.outside_review.statement).toContain("No third-party penetration test");
    expect(facts.post_quantum.console_alb_ssl_policy).toBe("ELBSecurityPolicy-TLS13-1-3-PQ-2025-09");
    expect(Object.keys(facts.post_quantum.signing_key_classes).sort()).toEqual([
      "feed",
      "licence",
      "release",
      "root",
      "webhook",
    ]);
  });
});

describe("the release facts every page states once", () => {
  const truth = read<{
    setup_session: Record<string, string>;
    prerequisites: { ecs: { elastic_ips: { watch: number; with_defend: number } } };
    standing_orders: { templates: { id: string; in_simulation: string }[]; acting: string[]; held: string[] };
    notices: { file: string; packages: number };
    installed_ai: { model_route: boolean; words: string };
  }>("release-truth.json");

  it("exports exactly what `warden help` prints and lists every command in expanded help", () => {
    const { help_text } = read<{ help_text: string[] }>("commands.json");
    const dir = makeTempDir("wd-site-help-");
    try {
      writeFileSync(join(dir, "warden"), buildLauncher(ROOT));
      const options = {
        env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: dir, XDG_DATA_HOME: join(dir, "data") },
        encoding: "utf8" as const,
      };
      const r = spawnSync("sh", [join(dir, "warden"), "help"], options);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.trimEnd().split("\n")).toEqual(help_text);

      const all = spawnSync("sh", [join(dir, "warden"), "help", "--all"], options);
      expect(all.status, all.stderr).toBe(0);
      for (const [usage] of LAUNCHER_HELP) expect(all.stdout, usage).toContain(`  ${usage.split(" ")[0]} `);

      const reportHelp = spawnSync("sh", [join(dir, "warden"), "help", "post-quantum"], options);
      expect(reportHelp.status, reportHelp.stderr).toBe(0);
      expect(reportHelp.stdout.split("\n").filter((line) => line.startsWith("  warden "))).toEqual([
        "  warden post-quantum --regions <regions> --out <file-name> [--json]",
        "  warden post-quantum --local [--region <region>]",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    const { launcher } = read<{ launcher: { usage: string; help: string[]; flags: string[] }[] }>("commands.json");
    expect(launcher.map((row) => row.usage)).toEqual(LAUNCHER_HELP.map(([usage]) => usage));
    expect(help_text.join("\n")).not.toMatch(/\b(door|selfplay|embers|handoff)\b/);
    expect(launcher.find((row) => row.usage === "handoff org")?.help[0]).toContain("EKS only");
    expect(launcher.find((row) => row.usage === "embers create")?.help[0]).toBe("Create decoys for keeper approval");
    const removal = launcher.find((row) => row.usage.startsWith("uninstall "));
    expect(removal?.help.join(" ")).toMatch(/Signed removal.*adopted release.*stopped install.*fall back/);
    for (const flag of removal?.flags ?? []) {
      expect(
        removal?.help.filter((line) => line.startsWith(`  ${flag} `)),
        flag,
      ).toHaveLength(1);
    }
  });

  it("explains when shared settings checks and restoration are skipped in both command catalogues", () => {
    type Commands = { launcher: { usage: string; help: string[] }[] };
    for (const { launcher } of [
      read<Commands>("commands.json"),
      read<{ commands: { catalogue: Commands } }>("product-facts.json").commands.catalogue,
    ]) {
      const help = launcher.find((row) => row.usage.startsWith("uninstall "))?.help;
      expect(help?.find((line) => line.includes("--skip-restoration ") && !line.includes("warden"))).toMatch(
        /Skip shared settings checks and restoration if their evidence is unavailable\./,
      );
      expect(help).toContain("A stopped install has not received its first signature.");
    }
  });

  it("uses License spelling throughout the published command facts", () => {
    const commands = read<unknown>("commands.json");
    const product = read<{ commands: unknown }>("product-facts.json");
    for (const facts of [commands, product.commands]) {
      const words = JSON.stringify(facts);
      expect(words).toContain("Read the signed license record from AWS");
      expect(words).not.toMatch(/\blicence\b/i);
    }
    expect(JSON.stringify(commands)).toContain("deployment license and receipt");
  });

  it("covers all five standing orders in the release simulation", () => {
    expect(truth.standing_orders.acting).toEqual([
      "T1-fresh-key",
      "T2-fresh-identity",
      "T3-escalation",
      "T4-console-door",
      "T6-trail-tamper",
    ]);
    expect(truth.standing_orders.held).toEqual([]);
    expect(truth.standing_orders.acting).toHaveLength(
      truth.standing_orders.templates.filter((t) => t.in_simulation === "acts").length,
    );
  });

  it("states setup's use of the person's session in whoami's own words, the ones the session card prints", () => {
    expect(truth.setup_session).toEqual({ ...SETUP_SESSION_WORDS });
    const card = sessionCard({
      columns: 400,
      session: {
        region: "us-east-1",
        profile: null,
        expiresAt: new Date("2026-12-08T01:00:00Z"),
        recordedExpiry: null,
        auth: "unknown",
      },
      arn: "arn:aws:sts::111122223333:assumed-role/Admin/x",
      account: "111122223333",
      now: Date.parse("2026-12-08T00:00:00Z"),
      callerVerified: true,
      env: {},
    });
    for (const words of Object.values(SETUP_SESSION_WORDS)) expect(card).toContain(words);
  });

  it("gives the ECS prerequisites the preflight checks: one spare Elastic IP for Watch, two with Defend", () => {
    expect(truth.prerequisites.ecs.elastic_ips).toEqual({ watch: 1, with_defend: 2 });
  });

  it("names the release's notices file and says installed scanners run no model", () => {
    expect(truth.notices.file).toBe("THIRD-PARTY-NOTICES.txt");
    expect(truth.notices.packages).toBeGreaterThan(100);
    expect(truth.installed_ai).toMatchObject({ model_route: true, words: INSTALLED_MODEL_CHOICE });
  });

  it("keeps the 72-hour install command and its inside-the-wait form", () => {
    const m = read<{
      install_commands: { after_age_floor: string; inside_age_floor: string; age_floor_hours: number };
    }>("install-manifest.json");
    expect(m.install_commands.age_floor_hours).toBe(72);
    expect(m.install_commands.inside_age_floor.endsWith(" --now")).toBe(true);
    expect(m.install_commands.after_age_floor).not.toContain("--now");
  });
});
