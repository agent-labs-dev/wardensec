import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FakeS3 } from "../src/lane/__fixtures__/fake-s3.js";
import { HMAC_KEY_B64, MINIMAL_CONFIG_YAML } from "../src/model/__fixtures__/samples.js";
import { ECS_BOOT_FILES, ECS_BOOT_GIVEN, type EcsWorkload, startOnEcs } from "../src/runtime/ecs-boot.js";
import {
  ECS_BOOT_ENV,
  ECS_BOOT_ROOT,
  ECS_EGRESS_CONFIG_PATH,
  ECS_PUSH_STAGED_ENV,
  ECS_SCANNER_SECRET_ENV,
} from "../src/runtime/ecs-paths.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { ECS_TEMPLATE_FILE, ROOT } from "./ecs-template.js";

// The ECS template and the ECS start (src/runtime/ecs-boot.ts) are two halves of one contract: what each task
// definition puts in its container's environment is exactly what the start reads, and the Node permission flags each
// task runs under let the start write and read its files. Each task here is started from the template as AWS would
// render it, not from a hand-written environment or command.

const template = parseTemplate(readFileSync(join(ROOT, ECS_TEMPLATE_FILE), "utf8"));
const resources = template.Resources as Record<string, CfnObject>;

const ACCOUNT = "111122223333";
const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const RELEASE = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const TASK_ID = "0123456789abcdef0123456789abcdef";
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

const DOCS = {
  Config: Buffer.from(MINIMAL_CONFIG_YAML),
  LogConfig: Buffer.from(`${MINIMAL_CONFIG_YAML}scan:\n  profile: log\n`),
  EgressConfig: Buffer.from('{"v":1}\n'),
} as const;
const SNAPSHOT = Buffer.from("[]");
const SNAPSHOT_PIN = JSON.stringify({
  key: `gate/runtime/${sha(SNAPSHOT)}`,
  version: "snapshot-v1",
  sha256: sha(SNAPSHOT),
});
const VERSIONS = { Config: "cfg.v1", LogConfig: "log.v1", EgressConfig: "egr.v1" } as const;

function mapFor(): NormaliseMap {
  const refs: Record<string, string> = {};
  for (const [name, p] of Object.entries(template.Parameters as Record<string, CfnObject>))
    refs[name] = String(p.Default ?? `<${name}>`);
  for (const id of Object.keys(resources)) refs[id] ??= `<${id}>`;
  refs.InstallParams = SNAPSHOT_PIN;
  Object.assign(refs, { InstallId: INSTALL, Workload: "on", ImageDigest: `sha256:${"a".repeat(64)}` });
  for (const [doc, bytes] of Object.entries(DOCS)) {
    refs[`${doc}Sha256`] = sha(bytes);
    refs[`${doc}Version`] = VERSIONS[doc as keyof typeof DOCS];
  }
  const base = {
    pseudo: {
      "AWS::Partition": "aws",
      "AWS::AccountId": ACCOUNT,
      "AWS::Region": REGION,
      "AWS::URLSuffix": "amazonaws.com",
    },
    refs,
    getAtts: Object.fromEntries(Object.keys(resources).map((id) => [`${id}.Arn`, `<${id}.Arn>`])),
    conditions: {},
  };
  return { ...base, conditions: evaluateConditions(template, base) };
}

const TASKS: readonly (readonly [string, EcsWorkload])[] = [
  ["ScannerTaskDefinition", "scanner"],
  ["LaneTaskDefinition", "lane"],
  ["PreviewTaskDefinition", "preview"],
  ["ConsoleTaskDefinition", "console"],
  ["EgressTaskDefinition", "egress"],
];

/** The one container of a task definition, rendered with this install's values. */
function containerOf(id: string): CfnObject {
  const props = normalise(resources[id]?.Properties as CfnValue, mapFor()) as CfnObject;
  const [c] = props.ContainerDefinitions as CfnObject[];
  return c as CfnObject;
}
/** The arguments after the image's entry point, which name the workload (none is the scanner). */
const entryArgs = (command: readonly string[]): string[] => command.slice(command.indexOf("/app/dist/main.js") + 1);

/** The container's environment as ECS gives it: its variables, its secrets' values, and what Fargate adds. */
function taskEnv(c: CfnObject): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/abc-123",
    ECS_CONTAINER_METADATA_URI_V4: "http://169.254.170.2/v4/abc-123",
    AWS_EXECUTION_ENV: "AWS_ECS_FARGATE",
  };
  for (const e of c.Environment as CfnObject[]) env[String(e.Name)] = String(e.Value);
  for (const s of (c.Secrets ?? []) as CfnObject[])
    env[String(s.Name)] = JSON.stringify(
      s.Name === ECS_PUSH_STAGED_ENV
        ? { notify_address: "", webhook_signing_key: "" }
        : { fingerprint_hmac_key: HMAC_KEY_B64, external_id: "x-1" },
    );
  return env;
}

describe("each ECS task starts from what its task definition gives it", () => {
  it.each(TASKS)(
    "%s: the start reads every pinned object and the secret it is given, and refuses nothing",
    async (id, workload) => {
      const c = containerOf(id);
      const env = taskEnv(c);
      const clock = { now: Date.UTC(2026, 10, 19, 12) };
      const s3 = new FakeS3(clock);
      s3.versions.set(`${RELEASE}/gate/runtime/${sha(SNAPSHOT)}`, new Map([["snapshot-v1", SNAPSHOT]]));
      for (const [doc, bytes] of Object.entries(DOCS))
        s3.versions.set(
          `${RELEASE}/gate/runtime/${sha(bytes)}`,
          new Map([[VERSIONS[doc as keyof typeof DOCS], bytes]]),
        );
      const root = join(makeTempDir("wd-ecs-contract-"), "boot");
      const refused: string[] = [];
      const r = await startOnEcs(entryArgs(c.Command as string[]), env, {
        root,
        metadata: async () => ({
          Cluster: `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/wardensec`,
          TaskARN: `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${TASK_ID}`,
          LaunchType: "FARGATE",
        }),
        s3: () => s3,
        clock: () => clock.now,
        suffix: () => "0000bee1",
        deadline: () => () => undefined,
        exit: () => undefined,
        stderr: (t) => void refused.push(t),
      });
      expect(refused, id).toEqual([]);
      expect(r, id).toMatchObject({ ok: true, started: { workload } });
      // Every object it is given comes from the install's release bucket by its exact version, and lands on disk.
      const given = ECS_BOOT_GIVEN[workload];
      const pinned = Object.keys(JSON.parse(String(taskEnv(c)[ECS_BOOT_ENV]))).sort();
      expect(pinned, id).toEqual([...given.must, ...given.may].sort());
      expect(new Set(s3.reads.map((x) => x.bucket))).toEqual(new Set([RELEASE]));
      for (const name of pinned) expect(existsSync(join(root, ECS_BOOT_FILES[name as "config"].file)), name).toBe(true);
      expect(existsSync(join(root, "secrets", "fingerprint_hmac_key")), id).toBe(given.secret);
      expect(env[ECS_SCANNER_SECRET_ENV]).toBeUndefined();
      expect(env[ECS_PUSH_STAGED_ENV]).toBeUndefined();
      expect(env.WARDEN_PUSH_STAGED_DIR).toBe(workload === "scanner" ? join(root, "push") : undefined);
      for (const field of ["notify_address", "webhook_signing_key"])
        expect(existsSync(join(root, "push", field))).toBe(workload === "scanner");
    },
  );

  it("puts in no task a WARDEN_ variable that nothing in the start or the entry points reads", () => {
    for (const [id] of TASKS)
      for (const e of containerOf(id).Environment as CfnObject[])
        expect(String(e.Name), id).not.toMatch(/^WARDEN_ECS_(?!BOOT$)|_DIR$|BOOT_BUCKET|DEADLINE/);
  });
});

/**
 * Runs the start's own file writes (ecs-boot.ts writeAll: the root, each object's directory and file, then the
 * secrets) and reads, under exactly the permission flags the task definition gives Node. `/tmp` is moved under a fresh
 * directory that exists, as /tmp does in the image, so a path under it that the start creates does not exist yet.
 */
function underFlags(command: readonly string[], workload: EcsWorkload): { out: string; status: number | null } {
  const tmp = join(makeTempDir("wd-ecs-flags-"), "tmp");
  mkdirSync(tmp);
  const moved = (p: string) => (p === "/tmp" || p.startsWith("/tmp/") ? tmp + p.slice("/tmp".length) : p);
  const flags = command
    .filter((a) => a === "--permission" || a.startsWith("--allow-fs-"))
    .map((a) => a.replace(/^(--allow-fs-(?:read|write)=)(.*)$/, (_, f: string, p: string) => f + moved(p)));
  const given = ECS_BOOT_GIVEN[workload];
  const plan = {
    root: moved(ECS_BOOT_ROOT),
    files: [...given.must, ...given.may].map((n) => ECS_BOOT_FILES[n].file),
    secret: given.secret,
    egress: workload === "egress" ? moved(ECS_EGRESS_CONFIG_PATH) : null,
    outside: join(tmp, "elsewhere"),
  };
  const script = `
    const fs = require("node:fs"), path = require("node:path");
    const p = JSON.parse(process.argv[1]);
    const out = [];
    try {
      fs.mkdirSync(p.root, { mode: 0o700 });
      for (const f of p.files) {
        const file = path.join(p.root, f);
        fs.mkdirSync(path.join(file, ".."), { mode: 0o700 });
        fs.writeFileSync(file, "x", { mode: 0o400, flag: "wx" });
        fs.readFileSync(file);
      }
      if (p.secret) {
        fs.mkdirSync(path.join(p.root, "secrets"), { mode: 0o700 });
        fs.writeFileSync(path.join(p.root, "secrets", "k"), "v", { mode: 0o400, flag: "wx" });
        fs.readFileSync(path.join(p.root, "secrets", "k"));
      }
      if (p.egress !== null) fs.readFileSync(p.egress);
      out.push("start ok");
    } catch (e) { out.push("start " + e.code); }
    try { fs.writeFileSync(p.outside, "x"); out.push("outside written"); } catch (e) { out.push("outside " + e.code); }
    process.stdout.write(out.join("\\n"));
  `;
  const r = spawnSync(process.execPath, [...flags, "-e", script, JSON.stringify(plan)], { encoding: "utf8" });
  return { out: `${r.stdout}${r.stderr}`, status: r.status };
}

describe("each ECS task's Node permission flags admit its own start", () => {
  it.each(TASKS)("%s: the start writes and reads its files under the rendered flags", (id, workload) => {
    const { out, status } = underFlags(containerOf(id).Command as string[], workload);
    expect(status, out).toBe(0);
    expect(out.split("\n")[0], out).toBe("start ok");
  });

  it("lets the egress proxy write nowhere else in /tmp", () => {
    const { out } = underFlags(containerOf("EgressTaskDefinition").Command as string[], "egress");
    expect(out.split("\n")[1], out).toBe("outside ERR_ACCESS_DENIED");
  });
});
