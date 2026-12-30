import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { testCommands } from "../cli/__fixtures__/table.js";
import { dispatch, ledgerLicenseSource } from "../cli/dispatch.js";
import { scanLimits } from "../collectors/budget.js";
import { createObsLogger } from "../log.js";
import {
  BOT_TOKEN,
  CONSOLE_ONLY_CONFIG_YAML,
  EXTERNAL_ID,
  HMAC_KEY_B64,
  MINIMAL_CONFIG_YAML,
  RETIRED_SLACK_BLOCK_YAML,
  suppression,
} from "../model/__fixtures__/samples.js";
import { RETIRED_SLACK_SENTENCE } from "../model/config.js";
import { ConfigInvalidError, SecretMissingError, WardenError } from "../model/errors.js";
import { makeEstate } from "./__fixtures__/estate.js";
import { kernelDefaultPolicy } from "./ledger-policy.js";
import { documentHash, loadConfig, loadConfigOrExit, NEEDS_RUN, POLICY_FILES, readYamlDocument } from "./load.js";
import { resolvePaths } from "./paths.js";

function failure(fn: () => unknown): WardenError {
  try {
    fn();
  } catch (e) {
    if (e instanceof WardenError) return e;
    throw e;
  }
  throw new Error("expected a WardenError");
}

const SLACK_BLOCK_YAML = `${MINIMAL_CONFIG_YAML}${RETIRED_SLACK_BLOCK_YAML}`;
const SLACK_DESTINATION_YAML = `${MINIMAL_CONFIG_YAML}notify:\n  destinations: [slack]\n`;

const SUPPRESSIONS_YAML = `suppressions:
  - ${JSON.stringify(suppression())}
  - ${JSON.stringify({ ...suppression(), id: "S-0013", max_severity: "critical" })}
  - ${JSON.stringify({ ...suppression(), id: "S-0012" })}
`;

describe("loadConfig", () => {
  it("loads a minimal estate with schema defaults, policy defaults, secrets and models.lock", () => {
    const paths = makeEstate();
    const loaded = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    expect(loaded.config.instance_id).toBe("wardensec");
    expect(scanLimits(loaded).bytes_per_collector).toBe(209715200);
    expect(loaded.config.admission.manager_groups).toEqual(["wardensec-breakglass"]);
    expect(loaded.policy.rules.packs).toEqual(["core"]);
    expect(loaded.allowlists.cdn_provider).toBe("none");
    expect(loaded.suppressions).toEqual([]);
    expect(loaded.invalid_suppressions).toEqual([]);
    expect(loaded.secrets).toEqual({ external_id: EXTERNAL_ID, fingerprint_hmac_key: HMAC_KEY_B64 });
    expect(loaded.models?.roles.lead.allow[0]).toBe("anthropic.model-a-v1:0");
    expect(loaded.hashes.config_hash).toMatch(/^[0-9a-f]{64}$/);
    // suppressions.yaml is retired with policy.yaml and allowlists.yaml; no warning names any of them.
    expect(loaded.warnings.some((w) => /(policy|allowlists|suppressions)\.yaml/.test(w))).toBe(false);
    expect(loadConfig({ paths, env: {}, needs: NEEDS_RUN }).hashes).toEqual(loaded.hashes);
  });

  // policy.yaml and allowlists.yaml are retired. Their keys are the kernel's defaults and signed records; a file left
  // in the mount is never read, whatever it holds; suppressions.yaml likewise (signed `suppress`).
  it("never reads the retired policy.yaml, allowlists.yaml or suppressions.yaml", () => {
    const paths = makeEstate({
      policy: "rules:\n  packs: [core, crypto-signing]\ndigest:\n  min_severity: medium\n",
      allowlists: "allowlists:\n  deployer_principals: ['arn:aws:iam::123456789012:role/gitops-deployer']\n",
      suppressions: SUPPRESSIONS_YAML,
    });
    const loaded = loadConfig({ paths, env: {}, needs: { policy: true } });
    const defaults = kernelDefaultPolicy();
    expect(loaded.policy).toEqual(defaults.policy);
    expect(loaded.allowlists).toEqual(defaults.allowlists);
    expect(loaded.suppressions).toEqual([]);
    expect(loaded.invalid_suppressions).toEqual([]);
    expect(loaded.warnings).toEqual([]);
    expect(loaded.hashes).toEqual(
      loadConfig({ paths: makeEstate({ suppressions: SUPPRESSIONS_YAML }), env: {} }).hashes,
    );
  });

  it("moves no hash for a retired file", () => {
    const a = loadConfig({ paths: makeEstate(), env: {} }).hashes;
    const b = loadConfig({ paths: makeEstate({ suppressions: SUPPRESSIONS_YAML }), env: {} }).hashes;
    expect(b).toEqual(a);
    // The empty shipped file's hash, so an install's earlier records keep it until the ledger holds a suppression.
    expect(a.suppressions_hash).toBe(documentHash({ suppressions: [] }));
    // The hashes of the retired files are those of empty ones, so an install that never wrote them keeps its hashes.
    expect(a.allowlists_hash).toBe(documentHash({}));
  });

  it.each([
    ["a missing config file", { config: undefined, missing: true }, "CONFIG_MISSING", ""],
    ["malformed YAML", { config: "state: [unclosed\nslack: {" }, "CONFIG_INVALID", ""],
    [
      "a bucket outside the pattern",
      { config: MINIMAL_CONFIG_YAML.replace("wardensec-state-", "state-") },
      "CONFIG_INVALID",
      "state.bucket",
    ],
    [
      "an unsupported partition",
      { config: `${MINIMAL_CONFIG_YAML}partition: aws-cn\n` },
      "PARTITION_UNSUPPORTED",
      "partition",
    ],
    [
      "empty admission.managers",
      { config: MINIMAL_CONFIG_YAML.replace(/managers: .*/, "managers: []") },
      "ADMISSION_MANAGERS_UNSET",
      "admission.managers",
    ],
    [
      "regions without the global region",
      { config: `${MINIMAL_CONFIG_YAML}regions: [eu-west-1]\n` },
      "CONFIG_INVALID",
      "regions",
    ],
    [
      "a secrets controller of the install's own namespace",
      {
        config: `${MINIMAL_CONFIG_YAML}  controllers: {external_secrets: "system:serviceaccount:wardensec:wardensec"}\n`,
      },
      "CONFIG_INVALID",
      "admission.controllers.external_secrets",
    ],
    [
      "a secrets controller that is not a service account",
      { config: `${MINIMAL_CONFIG_YAML}  controllers: {external_secrets: "kubernetes-admin"}\n` },
      "CONFIG_INVALID",
      "admission.controllers.external_secrets",
    ],
    ["an unknown key", { config: `${MINIMAL_CONFIG_YAML}debug: true\n` }, "CONFIG_INVALID", ""],
    ["a list at the top level", { config: "- a\n- b\n" }, "CONFIG_INVALID", ""],
  ])("exits 65 on %s", (_name, estate, code, path) => {
    const paths = makeEstate(estate.config === undefined ? {} : { config: estate.config });
    if ("missing" in estate) paths.configFile = `${paths.configFile}.absent`;
    const e = failure(() => loadConfig({ paths, env: {} }));
    expect(e).toBeInstanceOf(ConfigInvalidError);
    expect(e.exitCode).toBe(65);
    expect(e.code).toBe(code);
    if (path !== "" && e instanceof ConfigInvalidError) expect(e.issues.some((i) => i.path === path)).toBe(true);
  });

  it("exits 65 on an invalid models.lock, and never on a retired policy file", () => {
    for (const estate of [
      { policy: "rules:\n  packs: [edge]\n" },
      { allowlists: "allowlists:\n  dormant_by_design: [{arn: 'arn:aws:iam::123456789012:role/break-*'}]\n" },
      { policy: "rules: [unclosed\n" },
      { suppressions: "suppressions: nope\n" },
    ]) {
      expect(loadConfig({ paths: makeEstate(estate), env: {} }).policy).toEqual(kernelDefaultPolicy().policy);
    }
    const badLock = makeEstate({ modelsLock: "{not json" });
    expect(failure(() => loadConfig({ paths: badLock, env: {}, needs: { models: true } })).exitCode).toBe(65);
    const sameFamily = makeEstate({ modelsLock: JSON.stringify({ pinned_at: null }) });
    expect(failure(() => loadConfig({ paths: sameFamily, env: {}, needs: { models: true } })).exitCode).toBe(65);
  });

  it("exits 64 when a required secret file is missing and 65 when one is malformed", () => {
    const noKey = makeEstate({ secrets: { external_id: EXTERNAL_ID } });
    const missing = failure(() => loadConfig({ paths: noKey, env: {}, needs: { secrets: true } }));
    expect(missing).toBeInstanceOf(SecretMissingError);
    expect(missing.exitCode).toBe(64);
    expect(missing.message).toContain("fingerprint_hmac_key");
    // external_id is not a required file (no spoke trust carries sts:ExternalId).
    const noExternalId = makeEstate({ secrets: { fingerprint_hmac_key: HMAC_KEY_B64 } });
    expect(loadConfig({ paths: noExternalId, env: {}, needs: { secrets: true } }).secrets?.external_id).toBeUndefined();
    const shortKey = makeEstate({ secrets: { external_id: EXTERNAL_ID, fingerprint_hmac_key: "c2hvcnQ=" } });
    expect(failure(() => loadConfig({ paths: shortKey, env: {}, needs: { secrets: true } })).exitCode).toBe(65);
  });

  // This case's subject changed: the spoke trust does not require an sts:ExternalId, so a listed spoke in an
  // organisation loads without one. A per-account external_id_ref still names a file that must exist.
  it("does not require an ExternalId for a listed spoke in an organization, but holds an external_id_ref to its file", () => {
    const spoke = makeEstate({
      config: `${MINIMAL_CONFIG_YAML}org:\n  mode: delegated\naccounts:\n  - id: "210987654321"\n`,
      secrets: { fingerprint_hmac_key: HMAC_KEY_B64 },
    });
    expect(loadConfig({ paths: spoke, env: {}, needs: { secrets: true } }).secrets?.external_id).toBeUndefined();
    const perAccount = makeEstate({
      config: `${MINIMAL_CONFIG_YAML}org:\n  mode: delegated\naccounts:\n  - id: "210987654321"\n    external_id_ref: spoke_a\n`,
      secrets: { fingerprint_hmac_key: HMAC_KEY_B64, spoke_a: EXTERNAL_ID },
    });
    expect(loadConfig({ paths: perAccount, env: {}, needs: { secrets: true } }).secrets?.external_id).toBeUndefined();
    const refMissing = makeEstate({
      config: `${MINIMAL_CONFIG_YAML}org:\n  mode: delegated\naccounts:\n  - id: "210987654321"\n    external_id_ref: spoke_a\n`,
      secrets: { fingerprint_hmac_key: HMAC_KEY_B64 },
    });
    const e = failure(() => loadConfig({ paths: refMissing, env: {}, needs: { secrets: true } }));
    expect(e).toBeInstanceOf(SecretMissingError);
    expect(e.exitCode).toBe(64);
    expect(e.message).toContain("spoke_a");
  });

  it("does not require an ExternalId for a single listed account", () => {
    const single = makeEstate({
      config: `${MINIMAL_CONFIG_YAML}org:\n  mode: none\naccounts:\n  - id: "123456789012"\n`,
      secrets: { fingerprint_hmac_key: HMAC_KEY_B64 },
    });
    expect(loadConfig({ paths: single, env: {}, needs: { secrets: true } }).secrets?.external_id).toBeUndefined();
  });

  it("asserts the config's namespace against the downward-API namespace", () => {
    const other = makeEstate({ namespace: "other" });
    const e = failure(() => loadConfig({ paths: other, env: {}, needs: { namespace: true } }));
    expect(e.code).toBe("NAMESPACE_MISMATCH");
    expect(e.exitCode).toBe(65);
    expect(e.message).toContain("namespace other != config namespace wardensec");
    const absent = makeEstate({ namespace: null });
    expect(failure(() => loadConfig({ paths: absent, env: {}, needs: { namespace: true } })).exitCode).toBe(65);
    expect(loadConfig({ paths: makeEstate(), env: {}, needs: { namespace: true } }).config.namespace).toBe("wardensec");
  });

  // The install id is the instance id, the chart's namespace is fixed; only the namespace is asserted.
  it("accepts an install id as instance_id in the chart's namespace", () => {
    const install = makeEstate({ config: `instance_id: 6kk6vwgc\n${MINIMAL_CONFIG_YAML}` });
    const loaded = loadConfig({ paths: install, env: {}, needs: { namespace: true } });
    expect(loaded.config.instance_id).toBe("6kk6vwgc");
    expect(loaded.config.namespace).toBe("wardensec");
    const moved = makeEstate({
      config: `instance_id: 6kk6vwgc\nnamespace: elsewhere\n${MINIMAL_CONFIG_YAML}`,
    });
    expect(() => loadConfig({ paths: moved, env: {}, needs: { namespace: true } })).toThrow(
      /namespace wardensec != config namespace elsewhere/,
    );
  });

  // The subject changed: the sink holds no secret file, so nothing is required and a mounted bot token is never read.
  it("loads no sink secrets: none required, and no warning about Slack", () => {
    const ok = loadConfig({ paths: makeEstate(), env: {}, needs: { models: true } });
    expect("sink_secrets" in ok).toBe(false);
    expect(ok.warnings.some((w) => w.includes("openrouter_api_key"))).toBe(false);
    expect(ok.warnings.filter((w) => w.toLowerCase().includes("slack"))).toEqual([]);
    const none = makeEstate({ sinkSecrets: null });
    expect("sink_secrets" in loadConfig({ paths: none, env: {}, needs: { models: true } })).toBe(false);
  });

  it("console-only: no slack block, no bot token, and the sink still loads", () => {
    // The requirement this build exists to make true: console-only is the default and a supported end state, so an
    // install with no slack block needs no Slack credential and the run starts.
    const paths = makeEstate({ config: CONSOLE_ONLY_CONFIG_YAML, sinkSecrets: null });
    const loaded = loadConfig({ paths, env: {}, needs: { models: true } });
    expect("slack" in loaded.config).toBe(false);
    expect("sink_secrets" in loaded).toBe(false);
    // Nothing here warns about an absent Slack: there is nothing absent.
    expect(loaded.warnings.filter((w) => w.toLowerCase().includes("slack"))).toEqual([]);
    // A router key a deployment still mounts (retired it) is not read: it never reaches the loaded secrets.
    const withKey = makeEstate({
      config: CONSOLE_ONLY_CONFIG_YAML,
      sinkSecrets: { openrouter_api_key: "sk-or-v1-abcdefghijkl" },
    });
    const keyed = loadConfig({ paths: withKey, env: {}, needs: { models: true } });
    expect("sink_secrets" in keyed).toBe(false);
  });

  it("never reads a bot token left in the sink's directory, and never refuses it", () => {
    // The other half of the same mistake: a workspace credential in a workload that will never call Slack. Refusing it
    // would take a scheduled scan down for a secret nothing reads. The chart does
    // not mount the token, so the loader does not name it either.
    const paths = makeEstate({ config: CONSOLE_ONLY_CONFIG_YAML, sinkSecrets: { slack_bot_token: BOT_TOKEN } });
    const loaded = loadConfig({ paths, env: {}, needs: { models: true } });
    expect("sink_secrets" in loaded).toBe(false);
    expect(loaded.warnings.some((w) => w.includes("slack_bot_token"))).toBe(false);
  });

  it("loads nothing but the config when a command needs nothing else", () => {
    const bare = makeEstate({ secrets: null, sinkSecrets: null, namespace: null, modelsLock: null });
    const loaded = loadConfig({ paths: bare, env: {} });
    expect(loaded.secrets).toBeUndefined();
    expect(loaded.models).toBeUndefined();
  });

  it("honors WARDEN_* environment overrides", () => {
    const paths = makeEstate();
    const env = { WARDEN_CONFIG: paths.configFile };
    expect(loadConfig({ env }).config.state.bucket).toBe("wardensec-state-123456789012-abcdefgh");
  });
});

// The operators file has no YAML reader and no suite: nothing reads operators.yaml, as nothing reads the frozen
// decision ledger. The default quorum is held below.

describe("the release a workstation reader is told", () => {
  const release = { release_sha256: "1".repeat(64), kernel_sha256: "2".repeat(64) };
  const bucket = "wardensec-release-123456789012-abcdefgh";
  const INSTALL_YAML = `instance_id: abcdefgh\n${MINIMAL_CONFIG_YAML}`;
  const withBlock = (block: unknown, config = INSTALL_YAML) =>
    makeEstate({ config: `${config}reader_release: ${JSON.stringify(block)}\n` });

  it("takes it off before the schema and moves no hash", () => {
    const plain = loadConfig({ paths: makeEstate({ config: INSTALL_YAML }), env: {} });
    expect(plain).not.toHaveProperty("readerRelease");
    const told = loadConfig({ paths: withBlock({ ...release, bucket }), env: {} });
    expect(told.readerRelease).toEqual({ release, bucket });
    expect(told.config).toEqual(plain.config);
    expect(told.hashes).toEqual(plain.hashes);
  });

  it.each([
    ["null", null],
    ["a string", "v0.1.1"],
    ["a list", []],
    ["a missing field", release],
    ["an extra field", { ...release, bucket, note: "x" }],
    ["a short hash", { ...release, kernel_sha256: "ab", bucket }],
    ["another bucket", { ...release, bucket: "someone-elses-bucket" }],
    ["another account's bucket", { ...release, bucket: "wardensec-release-111122223333-abcdefgh" }],
    ["another install's bucket", { ...release, bucket: "wardensec-release-123456789012-hgfedcba" }],
    ["the state bucket", { ...release, bucket: "wardensec-state-123456789012-abcdefgh" }],
    ["a bucket that is no text", { ...release, bucket: [bucket] }],
  ])("refuses %s in its place", (_name, block) => {
    const e = failure(() => loadConfig({ paths: withBlock(block), env: {} }));
    expect([e.code, e.exitCode]).toEqual(["CONFIG_INVALID", 65]);
    expect((e as ConfigInvalidError).issues.map((i) => i.path)).toEqual(["reader_release"]);
  });

  it("holds the bucket to the install the config names, not to the state bucket's name alone", () => {
    const e = failure(() => loadConfig({ paths: withBlock({ ...release, bucket }, MINIMAL_CONFIG_YAML), env: {} }));
    expect((e as ConfigInvalidError).issues).toEqual([
      { path: "reader_release", message: "bucket is not the release bucket of this install" },
    ]);
  });

  it("is refused where Warden is installed, so config cannot tell a cluster its release", () => {
    const paths = withBlock({ ...release, bucket });
    const clusterArn = "arn:aws:ecs:us-east-1:123456789012:cluster/wardensec";
    for (const o of [{ env: { KUBERNETES_SERVICE_HOST: "10.0.0.1" } }, { env: {}, ecsTask: { clusterArn } }])
      expect(failure(() => loadConfig({ paths, ...o })).code).toBe("CONFIG_INVALID");
  });
});

describe("no policy mount", () => {
  it("never opens an operators.yaml an older install mounted, and ignores WARDEN_POLICY_DIR", () => {
    const yaml = "operators:\n  - email: alice@example.com\n    credentials: []\napprovals:\n  critical_suppress: 2\n";
    const paths = makeEstate({ operators: yaml });
    // A directory where the file was would throw EISDIR on any read: loading proves nothing opened it.
    const blocked = makeEstate();
    mkdirSync(join(blocked.policyDir, "operators.yaml"));
    for (const p of [paths, blocked]) {
      const env = { WARDEN_POLICY_DIR: p.policyDir };
      const loaded = loadConfig({ paths: p, env, needs: { ...NEEDS_RUN, models: false } });
      expect(loaded.operators?.operators).toEqual([]);
      expect(loaded.operators?.approvals).toEqual({ critical_suppress: 1, accept_class: 1, overlay: 1 });
      expect(loaded.warnings).toEqual([]);
    }
    expect(Object.keys(resolvePaths({}, { WARDEN_POLICY_DIR: "/etc/wardensec/policy" }))).not.toContain("policyDir");
    expect(POLICY_FILES).toEqual({});
  });

  it("hashes the config alone, whatever an old mount holds, so no operators file moves a policy line", () => {
    const bare = makeEstate();
    const listed = makeEstate({ operators: "approvals:\n  critical_suppress: 1\n" });
    const config = readYamlDocument(bare.configFile);
    const hash = loadConfig({ paths: bare, env: {} }).hashes.config_hash;
    expect(hash).toBe(documentHash({ config, policy: {} }));
    expect(loadConfig({ paths: listed, env: {} }).hashes.config_hash).toBe(hash);
  });
});

describe("loadConfigOrExit", () => {
  it("logs the failure without secret values and exits with the error's code", () => {
    const lines: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        lines.push(String(chunk));
        callback();
      },
    });
    const log = createObsLogger({ level: "info", destination });
    const paths = makeEstate({ config: `${MINIMAL_CONFIG_YAML}partition: aws-cn\n` });
    let exited: number | undefined;
    const exit = (code: number): never => {
      exited = code;
      throw new Error("exit");
    };
    expect(() => loadConfigOrExit({ paths, env: {} }, log, exit)).toThrow("exit");
    expect(exited).toBe(65);
    const record = JSON.parse(lines[0] ?? "{}") as {
      level: string;
      code: string;
      exit_code: number;
      issues: unknown[];
    };
    expect(record.level).toBe("fatal");
    expect(record.code).toBe("PARTITION_UNSUPPORTED");
    expect(record.exit_code).toBe(65);
    expect(record.issues.length).toBeGreaterThan(0);
    expect(lines.join("")).not.toContain(HMAC_KEY_B64);
  });

  it("returns the loaded config on success", () => {
    const log = createObsLogger({ level: "silent" });
    const loaded = loadConfigOrExit({ paths: makeEstate(), env: {} }, log, () => {
      throw new Error("must not exit");
    });
    expect(loaded.config.instance_id).toBe("wardensec");
  });
});

// A leftover slack block, or slack named as a push destination, is the operator declaring a destination nothing reads.
// It is refused before the schema with one sentence that says where Slack went, whatever the command needs.
describe("a leftover slack config block", () => {
  const needsOf = [{}, { policy: true }, { models: true }, NEEDS_RUN] as const;

  it.each([
    ["a slack block", SLACK_BLOCK_YAML, "slack"],
    ["slack in notify.destinations", SLACK_DESTINATION_YAML, "notify.destinations"],
  ])("refuses %s at load with exit 65 and the sentence naming the webhook channel", (_name, yaml, path) => {
    for (const needs of needsOf) {
      const e = failure(() => loadConfig({ paths: makeEstate({ config: yaml }), env: {}, needs }));
      expect(e).toBeInstanceOf(ConfigInvalidError);
      expect(e.code).toBe("CONFIG_INVALID");
      expect(e.exitCode).toBe(65);
      expect((e as ConfigInvalidError).issues).toEqual([{ path, message: RETIRED_SLACK_SENTENCE }]);
    }
  });

  it("names both when both are left, in one sentence each", () => {
    const yaml = `${SLACK_DESTINATION_YAML}${RETIRED_SLACK_BLOCK_YAML}`;
    const e = failure(() => loadConfig({ paths: makeEstate({ config: yaml }), env: {} })) as ConfigInvalidError;
    expect(e.issues.map((i) => i.path)).toEqual(["slack", "notify.destinations"]);
  });

  it("says one sentence: delete the block, then add the webhook channel signed in the console", () => {
    expect(RETIRED_SLACK_SENTENCE.split(/[.!?](\s|$)/u).filter((x) => x.trim() !== "")).toHaveLength(1);
    expect(RETIRED_SLACK_SENTENCE).toMatch(
      /delete .*then add Slack as an incoming-webhook channel signed in the console/,
    );
  });

  it.each([
    ["notify as a string", `${MINIMAL_CONFIG_YAML}notify: slack\n`],
    ["notify as a list", `${MINIMAL_CONFIG_YAML}notify: [slack]\n`],
    ["destinations as a string", `${MINIMAL_CONFIG_YAML}notify:\n  destinations: slack\n`],
    ["notify null", `${MINIMAL_CONFIG_YAML}notify: null\n`],
    ["a destination that is not a string", `${MINIMAL_CONFIG_YAML}notify:\n  destinations: [{slack: true}]\n`],
  ])("tolerates a malformed notify (%s) and leaves it to the schema's own issues", (_name, yaml) => {
    const e = failure(() => loadConfig({ paths: makeEstate({ config: yaml }), env: {} })) as ConfigInvalidError;
    expect(e).toBeInstanceOf(ConfigInvalidError);
    expect(e.exitCode).toBe(65);
    expect(e.issues.length).toBeGreaterThan(0);
    expect(e.issues.some((i) => i.message === RETIRED_SLACK_SENTENCE)).toBe(false);
  });

  it("refuses through the boot wrapper with exit 65", () => {
    const log = createObsLogger({ level: "silent" });
    let exited: number | undefined;
    const exit = (code: number): never => {
      exited = code;
      throw new Error("exit");
    };
    expect(() => loadConfigOrExit({ paths: makeEstate({ config: SLACK_BLOCK_YAML }), env: {} }, log, exit)).toThrow(
      "exit",
    );
    expect(exited).toBe(65);
  });

  it("loads the same document once the block is gone, and an empty destinations list", () => {
    const loaded = loadConfig({
      paths: makeEstate({ config: `${MINIMAL_CONFIG_YAML}notify:\n  destinations: []\n` }),
      env: {},
    });
    expect(loaded.config.notify.destinations).toEqual([]);
    expect("slack" in loaded.config).toBe(false);
  });
});

// Every entry that loads config.yaml goes through loadConfig, so the refusal reaches the run, the console, every other
// command and the licence read alike. The console is where the sentence sends the operator, so it does not boot on a
// leftover block either: the block is deleted first.
describe("the leftover slack block on every load site", () => {
  const silent = createObsLogger({ level: "silent" });
  async function exitOf(argv: readonly string[], yaml: string): Promise<{ code: number; ran: boolean }> {
    let ran = false;
    const handler = () => {
      ran = true;
      return Promise.resolve({ kind: "exit" as const, code: 0 });
    };
    const code = await dispatch(argv, {
      commands: testCommands({ run: handler, console: handler, verify: handler, authority: handler }),
      paths: makeEstate({ config: yaml }),
      env: {},
      log: silent,
      stdout: () => undefined,
      stderr: () => undefined,
      license: { source: () => Promise.resolve(null) },
    });
    return { code, ran };
  }

  it.each([["run"], ["console"], ["verify"], ["authority", "verify"]])(
    "wardensec %s exits 65 before the command runs",
    async (...argv) => {
      for (const yaml of [SLACK_BLOCK_YAML, SLACK_DESTINATION_YAML]) {
        expect(await exitOf(argv, yaml)).toEqual({ code: 65, ran: false });
      }
      expect(await exitOf(argv, MINIMAL_CONFIG_YAML)).toEqual({ code: 0, ran: true });
    },
  );

  it("the licence read refuses the same config with the same sentence", async () => {
    const src = ledgerLicenseSource({ env: {}, log: silent, paths: makeEstate({ config: SLACK_BLOCK_YAML }) });
    const e = await src("authority").then(
      () => null,
      (x: unknown) => x,
    );
    expect(e).toBeInstanceOf(ConfigInvalidError);
    expect((e as ConfigInvalidError).exitCode).toBe(65);
    expect((e as ConfigInvalidError).issues).toEqual([{ path: "slack", message: RETIRED_SLACK_SENTENCE }]);
  });
});
