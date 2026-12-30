import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadTemplate, TEMPLATES, type Template } from "../../tools/policy-docs.js";
import { loadConfig } from "../config/load.js";
import { AwsCallError } from "../install/aws-call.js";
import { OPERATOR_ROLE_DEFAULTS } from "../install/context.js";
import { WardenConfig } from "../model/config.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  DEFEND_UNDO_UNREAD,
  LEDGER_READ_REMEDY,
  LEDGER_READER_ROLES,
  READER_FILE,
  readerConfig,
  writeReaderConfig,
} from "./reader.js";

const ACCOUNT = "111122223333";
const BASE = { InstallId: "abcdefgh" };
const HUB = {
  StateBucketName: `wardensec-state-${ACCOUNT}-abcdefgh`,
  LedgerLogGroupArn: `arn:aws:logs:us-east-1:${ACCOUNT}:log-group:/wardensec/ledger/abcdefgh:*`,
  AuthorityBucketName: `wardensec-authority-${ACCOUNT}-abcdefgh-g02`,
};

describe("setup reader: the read-only commands' config", () => {
  it("reads each output as the gate does, turns the cluster side off and passes the deployed schema", () => {
    const r = readerConfig({ base: BASE, hub: HUB });
    if (!r.ok) throw new Error(r.reasons.join("; "));
    const tree = JSON.parse(r.text) as Record<string, unknown>;
    expect(tree).toEqual({
      kubernetes: { enabled: false },
      instance_id: "abcdefgh",
      aws: { enabled: true },
      partition: "aws",
      spoke_role_name: "Wardensec-Spoke-ReadOnly",
      state: { bucket: `wardensec-state-${ACCOUNT}-abcdefgh` },
      ledger: { log_group: "/wardensec/ledger/abcdefgh" },
      authority: { generation: 2 },
      admission: { managers: ["wardensec-gate"] },
    });
    const c = WardenConfig.parse(tree);
    expect(c.instance_id).toBe("abcdefgh");
    expect(c.authority.generation).toBe(2);
    // Names only: nothing in it is a secret, a key or a credential.
    expect(r.text).not.toMatch(/secret|key|token|password/i);
  });

  it("records the release the hub runs, only when its parameters name one whole", () => {
    const RELEASE = {
      ReleaseSha256: "1".repeat(64),
      KernelSha256: "2".repeat(64),
      ReleaseBucket: `wardensec-release-${ACCOUNT}-abcdefgh`,
    };
    const read = (parameters: Record<string, string>) => {
      const r = readerConfig({ base: BASE, hub: HUB, release: { account: ACCOUNT, parameters } });
      if (!r.ok) throw new Error(r.reasons.join("; "));
      return r.text;
    };
    const plain = readerConfig({ base: BASE, hub: HUB });
    if (!plain.ok) throw new Error(plain.reasons.join("; "));
    const text = read(RELEASE);
    expect((JSON.parse(text) as Record<string, unknown>).reader_release).toEqual({
      release_sha256: RELEASE.ReleaseSha256,
      kernel_sha256: RELEASE.KernelSha256,
      bucket: RELEASE.ReleaseBucket,
    });
    expect(text).not.toMatch(/secret|key|token|password/i);
    for (const parameters of [
      {},
      { ...RELEASE, ReleaseSha256: "", KernelSha256: "" },
      { ...RELEASE, KernelSha256: "" },
      { ...RELEASE, ReleaseSha256: "A".repeat(64) },
      { ...RELEASE, ReleaseBucket: "" },
      { ...RELEASE, ReleaseBucket: "wardensec-release-444455556666-abcdefgh" },
      { ...RELEASE, ReleaseBucket: `wardensec-release-${ACCOUNT}-zzzzzzzz` },
    ])
      expect(read(parameters), JSON.stringify(parameters)).toBe(plain.text);

    // The loader takes the block off and gives the reader its release.
    const dir = makeTempDir("wd-reader-config-");
    try {
      const configFile = join(dir, READER_FILE);
      writeFileSync(configFile, text);
      const loaded = loadConfig({ paths: { configFile }, env: {} });
      expect(loaded.readerRelease).toEqual({
        release: { release_sha256: RELEASE.ReleaseSha256, kernel_sha256: RELEASE.KernelSha256 },
        bucket: RELEASE.ReleaseBucket,
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("says which stack is missing, and refuses an output that is not the shape its source reads", () => {
    expect(readerConfig({ base: null, hub: HUB })).toEqual({
      ok: false,
      reasons: ["wardensec-base does not exist in this account and region"],
    });
    expect(readerConfig({ base: BASE, hub: null })).toMatchObject({ ok: false });
    const bad = readerConfig({ base: BASE, hub: { ...HUB, StateBucketName: "someone-elses-bucket" } });
    expect(bad.ok).toBe(false);
  });

  it("writes the file whole, through a temporary name, and writes nothing when a stack is missing", async () => {
    const writes: [string, string][] = [];
    const renames: [string, string][] = [];
    const parameters = {
      ReleaseSha256: "1".repeat(64),
      KernelSha256: "2".repeat(64),
      ReleaseBucket: `wardensec-release-${ACCOUNT}-abcdefgh`,
    };
    const stacks: Record<string, Record<string, string> | null> = { "wardensec-base": BASE, "wardensec-hub": HUB };
    const readOnly = {
      call: (_svc: string, _op: string, input: { StackName: string }) => {
        const outputs = stacks[input.StackName];
        if (outputs === null || outputs === undefined) {
          return Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400));
        }
        return Promise.resolve({
          Stacks: [
            {
              StackId: "id",
              StackName: input.StackName,
              StackStatus: "UPDATE_COMPLETE",
              CreationTime: new Date(0),
              Parameters: Object.entries(input.StackName === "wardensec-hub" ? parameters : {}).map(
                ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
              ),
              Outputs: Object.entries(outputs).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
            },
          ],
        });
      },
    } as unknown as Parameters<typeof writeReaderConfig>[0]["readOnly"];
    const d = {
      readOnly,
      account: ACCOUNT,
      region: "us-east-1",
      dir: "/journal",
      write: (p: string, t: string) => void writes.push([p, t]),
      rename: (a: string, b: string) => void renames.push([a, b]),
    };
    expect(await writeReaderConfig(d)).toEqual({ ok: true, lines: [] });
    expect(writes.map(([p]) => p)).toEqual([`/journal/${READER_FILE}.tmp`]);
    expect(JSON.parse(writes[0]?.[1] ?? "")).toMatchObject({
      reader_release: { bucket: parameters.ReleaseBucket, release_sha256: parameters.ReleaseSha256 },
    });
    expect(renames).toEqual([[`/journal/${READER_FILE}.tmp`, `/journal/${READER_FILE}`]]);
    stacks["wardensec-hub"] = null;
    writes.length = 0;
    const missing = await writeReaderConfig(d);
    expect(missing.ok).toBe(false);
    const words = missing.lines.join("\n");
    expect(words, "case 1").toContain("HUB_NOT_CREATED: The hub stack does not exist.");
    expect(words).toContain("warden setup plan");
    expect(words).not.toContain("repeat this command in the hub account");
    expect(words).not.toContain("configured analyst role");
    expect(writes).toEqual([]);
    const denied = await writeReaderConfig({
      ...d,
      readOnly: {
        call: () => Promise.reject(new Error("AccessDenied")),
      },
    });
    expect(denied.ok).toBe(false);
    expect(denied.lines.join(" ")).toContain("configured analyst role");
    expect(denied.lines.join("\n")).not.toContain("warden setup plan");
    expect(writes).toEqual([]);
  });
});

describe("setup reader and the gate read the same outputs the same way", () => {
  it("agrees with the in-cluster config's sources for every key both name", async () => {
    const { CONFIG_WIRING_SOURCES } = await import("../install/gate-docs.js");
    const { Resolver } = await import("../install/param-sources.js");
    const env = {
      context: { region: "us-east-1", accountId: ACCOUNT },
      outputs: { base: BASE, hub: HUB },
      estate: {},
      release: {},
      keeper: {},
      docs: {},
    };
    const r = readerConfig({ base: BASE, hub: HUB });
    if (!r.ok) throw new Error(r.reasons.join("; "));
    const tree = JSON.parse(r.text) as Record<string, Record<string, unknown> | unknown>;
    const at = (path: string): unknown =>
      path.split(".").reduce<unknown>((o, k) => (o as Record<string, unknown> | undefined)?.[k], tree);
    const resolver = new Resolver(env, CONFIG_WIRING_SOURCES);
    for (const path of [
      "instance_id",
      "aws.enabled",
      "partition",
      "spoke_role_name",
      "state.bucket",
      "ledger.log_group",
      "authority.generation",
    ]) {
      const got = resolver.value(path);
      expect(got.ok, path).toBe(true);
      expect(at(path), path).toEqual(got.ok ? got.value : null);
    }
  });
});

describe("what an unread ledger tells a person to do", () => {
  type Node = Record<string, unknown>;
  const template = (name: string) => loadTemplate(TEMPLATES.find((t) => t.name === name) as Template) as Node;
  const resources = (name: string) => template(name).Resources as Record<string, Node>;
  // The roles the signed-records bucket lets through its DenyEveryoneElse statement, by name, with the hub's analyst
  // role at the name setup gives it.
  const admitted = (() => {
    const policy = ((resources("hub").AuthorityBucketPolicy as Node).Properties as Node).PolicyDocument as Node;
    const deny = (policy.Statement as Node[]).find((s) => s.Sid === "DenyEveryoneElse") as Node;
    const text = JSON.stringify((deny.Condition as Node).ArnNotEquals).replaceAll(
      ["$", "{AnalystRoleName}"].join(""),
      OPERATOR_ROLE_DEFAULTS.AnalystRoleName,
    );
    return new Set([...text.matchAll(/:role\/([\w+=,.@-]+)"/g)].map((m) => m[1]));
  })();
  // A role a person signs in to: its trust names an account principal, not only a service.
  const personal = (name: string) =>
    ["base", "hub"].some((t) =>
      Object.values(resources(t)).some((r) => {
        const p = r.Properties as Node | undefined;
        return (
          r.Type === "AWS::IAM::Role" &&
          p?.RoleName === name &&
          JSON.stringify(p.AssumeRolePolicyDocument).includes('"AWS"')
        );
      }),
    );

  it("names only roles the bucket admits and a person can sign in to, each by its exact name", () => {
    expect(admitted.has("Wardensec-Installer")).toBe(true);
    for (const role of LEDGER_READER_ROLES) {
      expect(admitted.has(role), role).toBe(true);
      expect(personal(role), role).toBe(true);
      expect(LEDGER_READ_REMEDY).toContain(role);
    }
    const named = [...LEDGER_READ_REMEDY.matchAll(/\b[Ww]ardensec-[\w-]+/g)].map((m) => m[0]);
    expect(named.filter((n) => !admitted.has(n))).toEqual([]);
    // Setup go never runs the step that reads it, and the bucket refuses a profile an administrator merely granted.
    expect(LEDGER_READ_REMEDY).not.toContain("setup go");
    expect(LEDGER_READ_REMEDY).not.toMatch(/AWS_PROFILE|granted those reads|audit (role|session)/i);
    // As installed, wardensec-analyst lacks authority-bucket IAM permissions of its own.
    expect(LEDGER_READ_REMEDY).toContain("installed IAM policy lacks the required grants");
    expect(LEDGER_READ_REMEDY).toContain("s3:ListBucketVersions");
    expect(LEDGER_READ_REMEDY).toContain("s3:GetObjectVersion");
  });

  it("names, for the Defend undo, the role it reads the ledger through and that a person can be trusted by", () => {
    expect(DEFEND_UNDO_UNREAD).toContain("Wardensec-Installer");
    expect(personal("Wardensec-Installer")).toBe(true);
    expect(DEFEND_UNDO_UNREAD).not.toMatch(/analyst/);
  });
});
