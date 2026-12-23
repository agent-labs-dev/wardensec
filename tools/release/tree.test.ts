import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../../src/install/contract.js";
import { HUB_DEPLOYMENT_ARCHIVES } from "../../src/install/deployment-intent.js";
import { builtInRootBytes } from "../../src/release/builtin-root.js";
import { parseTemplateStrict } from "../../src/release/canon.js";
import { INSTALL_SKILL_SOURCE, isTemplate, PROOF_FILES, WITNESS_FILES } from "../../src/release/files.js";
import { INLINE_TEMPLATE_MAX, parseManifest, TEMPLATE_URL_MAX } from "../../src/release/manifest.js";
import { parseReleaseText } from "../../src/release/text.js";
import { MEMBER_DEFEND_STACK, MEMBER_STACK } from "../../src/setup/stackset.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { ROOT } from "../build-lambda.js";
import { embedSshsigOk, sshsigOkSource } from "../launcher.js";
import { zipEntry, zipNames } from "../zip.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { releaseImageTar } from "./__fixtures__/oci.js";
import { main as assembleMain, digestSet, prepare, type ReleaseFacts } from "./assemble.js";
import { BuildError, buildRelease, dockerfileStages, type Exec, platformNeutralCopies } from "./build.js";
import {
  assembledSkill,
  buildTree,
  missingFromTree,
  pinHubTemplate,
  releaseFoundationTemplate,
  releaseSbom,
  SKILL_INSTALLER_SHA,
  SKILL_RELEASE,
  SKILL_RELEASE_ORIGIN,
  SKILL_ROOT_SHA,
  signedReleaseTemplates,
  TreeError,
  ZERO_COMMIT,
} from "./tree.js";

it("carries the fresh foundation in the signed release template without changing the release file set", () => {
  const templates = signedReleaseTemplates(ROOT);
  const carrier = templates.find(({ name }) => name === `${RELEASE_STACK}.yaml`);
  expect(carrier).toBeDefined();
  expect(templates.some(({ name }) => name === `${RELEASE_FOUNDATION_STACK}.yaml`)).toBe(false);
  const encoded = parseTemplateStrict(carrier?.bytes ?? Buffer.alloc(0));
  expect(encoded).toMatchObject({ Metadata: { WardensecReleaseFoundation: expect.any(String) } });
  const metadata = encoded && typeof encoded === "object" && !Array.isArray(encoded) ? encoded.Metadata : null;
  if (metadata === null || typeof metadata !== "object" || Array.isArray(metadata))
    throw new Error("The released template omitted the foundation metadata.");
  const foundation = Buffer.from(String(metadata.WardensecReleaseFoundation), "base64");
  expect(parseTemplateStrict(foundation)).toMatchObject({
    Resources: { ReleaseBucket: { Type: "AWS::S3::Bucket" }, ReleaseBucketPolicy: { Type: "AWS::S3::BucketPolicy" } },
  });
  expect(carrier?.bytes.length).toBeLessThan(INLINE_TEMPLATE_MAX);
});

it("pins the released Hub functions to the protected archive digests", () => {
  const source = readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"));
  const artifacts = {
    "wardensec-notary.zip": "a".repeat(64),
    "wardensec-checks.zip": "b".repeat(64),
    "wardensec-advisories.zip": "c".repeat(64),
  };
  const pinned = pinHubTemplate(source, artifacts).toString("utf8");
  expect([...pinned.matchAll(/S3Key: "code\/([0-9a-f]{64})"/g)].map((row) => row[1])).toEqual([
    artifacts["wardensec-notary.zip"],
    artifacts["wardensec-checks.zip"],
    artifacts["wardensec-advisories.zip"],
    artifacts["wardensec-advisories.zip"],
  ]);
  expect(() => pinHubTemplate(source, {})).toThrow("the hub archive digest is unread");
});

// `buildRelease` on the checkout writes the whole launch release tree, with no fixture tree: `assemble.ts
// prepare`, `digest-set` (what ceremony.sh reads) and `assemble` accept it, the verifier zip it carries holds pinned
// address lists, two builds of the tree agree byte for byte, and a tree short of a file is refused. Only docker is
// stood in for: it writes a valid single-platform OCI layout where a build asks for one.

const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const HEAD = spawnSync("git", ["-C", ROOT, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
const SDE = 1_760_000_000;
// The tree carries the commit and its ancestry, so it needs the repository's history: the policy job runs it with the
// full history; the image's offline test stage has none (WD_NO_GIT_HISTORY=1) and skips it.
const NO_GIT = process.env.WD_NO_GIT_HISTORY === "1";

/** The layers the release image copies from its build-platform stages, by the real Dockerfile. */
const COPIES = platformNeutralCopies(dockerfileStages(readFileSync(join(ROOT, "Dockerfile"), "utf8")));

function fakeDocker(): Exec {
  return (_cmd, args) => {
    if (args[0] !== "buildx" || args[1] !== "build" || args[args.indexOf("--target") + 1] !== "runtime") return;
    const p = args[args.indexOf("--platform") + 1] as string;
    const out = args[args.indexOf("--output") + 1] as string;
    const dest = (out.split(",").find((x) => x.startsWith("dest=")) as string).slice("dest=".length);
    const arch = p.slice("linux/".length);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, releaseImageTar(arch, COPIES));
  };
}

/** A website installer: a template carrying the product's one sshsig_ok block. */
function installer(dir: string): { path: string; sha256: string } {
  const body = embedSshsigOk("#!/bin/sh\nset -eu\n# @warden:sshsig_ok\nmain() { :; }\nmain\n", sshsigOkSource());
  const path = join(dir, "install.sh");
  writeFileSync(path, body);
  return { path, sha256: sha(Buffer.from(body)) };
}

const facts: ReleaseFacts = {
  release: "v1.0.0",
  seq: 2,
  channel: "stable",
  commit: HEAD,
  sourceDateEpoch: SDE,
  root: 1,
  from: 1,
  rollbackFloor: 1,
  schema: {
    authority: { writes: 1, reads_min: 1 },
    config: { writes: 1, reads_min: 1 },
    ledger: { writes: 1, reads_min: 1 },
    state: { writes: 1, reads_min: 1 },
  },
  minLauncher: 1,
};

let work: string;
let out: string;
let inst: { path: string; sha256: string };
let released: string[] = [];

beforeAll(async () => {
  if (NO_GIT) return;
  work = makeTempDir("wd-tree-");
  out = join(work, "tree");
  inst = installer(work);
  await buildRelease(
    {
      context: ROOT,
      out,
      commit: HEAD,
      sourceDateEpoch: SDE,
      release: facts.release,
      hostArch: "amd64",
      exec: fakeDocker(),
      hostEnv: { PATH: "/usr/bin:/bin" },
      from: ZERO_COMMIT,
      installSh: inst.path,
      installShSha256: inst.sha256,
    },
    ROOT,
  );
  prepare(out);
}, 600_000);
afterAll(() => {
  if (work !== undefined) rmSync(work, { recursive: true, force: true });
});

describe.skipIf(NO_GIT)("the release build writes the whole release tree", () => {
  it("is every v1.0 release file, with no Witness file, and nothing a fixture wrote", () => {
    const names = readdirSync(out);
    expect(
      missingFromTree(out, /^warden-(.+)\.tgz$/.exec(names.find((n) => n.endsWith(".tgz")) ?? "")?.[1] ?? ""),
    ).toEqual([]);
    for (const w of WITNESS_FILES) expect(names).not.toContain(w);
    for (const n of ["rule-fields.json", "source-delta.txt", "install.sh", "asn-prefixes.bin", "sbom.spdx.json"]) {
      expect(names).toContain(n);
    }
    expect(readFileSync(join(out, "acts.json"), "utf8")).not.toMatch(/^acts\.json\n$/);
    expect(readFileSync(join(out, "sbom.spdx.json"))).toEqual(releaseSbom({ ...facts, root: ROOT, out }));
  });

  it("carries the install skill with the real installer and root 1 hashes, so release.txt signs the line to run", () => {
    const shipped = readFileSync(join(out, "warden-install.md"), "utf8");
    const source = readFileSync(join(ROOT, INSTALL_SKILL_SOURCE), "utf8");
    const root1 = sha(Buffer.from(builtInRootBytes() as Uint8Array));
    expect(shipped).toBe(
      source
        .replaceAll(SKILL_INSTALLER_SHA, inst.sha256)
        .replaceAll(SKILL_ROOT_SHA, root1)
        .replaceAll(SKILL_RELEASE, facts.release)
        .replaceAll(SKILL_RELEASE_ORIGIN, "https://wardensec.ai/releases/v1"),
    );
    const commands = [...shipped.matchAll(/(?:^\s*|`)(warden [^`\n]*)/gm)].map(([, line]) => line as string);
    const releaseCommands = commands.filter((line) =>
      /^warden (?:--root-sha256=\S+ )?(?:setup(?: (?!code\b)|$)|bundle|verify|org|base-update)/.test(line),
    );
    expect(releaseCommands.length).toBeGreaterThanOrEqual(10);
    for (const line of releaseCommands) {
      expect(line).toContain(`warden --root-sha256=${root1} `);
      expect(line).toContain(`--to ${facts.release}`);
    }
    const installers = shipped.split("\n").filter((line) => line.includes("sh install.sh "));
    expect(installers).toHaveLength(1);
    expect(installers[0]).toContain(`https://wardensec.ai/releases/v1/sha256/${inst.sha256}`);
    expect(installers[0]).toContain(`sh install.sh --root-sha256=${root1} --to=${facts.release}`);
    expect(shipped).toContain(`echo "${inst.sha256} *install.sh"`);
    expect(shipped).toContain(`--root-sha256=${root1}`);
    // No sha256 fill-in survives assembly.
    expect(shipped).not.toMatch(/<[^<>\n]*sha256>/);
  });

  it("refuses an invalid release name, invalid hashes or missing release fill-ins", () => {
    const slots = Buffer.from(`${SKILL_INSTALLER_SHA} ${SKILL_ROOT_SHA} ${SKILL_RELEASE} ${SKILL_RELEASE_ORIGIN}`);
    const installer = "a".repeat(64);
    const root = "b".repeat(64);
    expect(() => assembledSkill(Buffer.from("no line"), installer, root, facts.release)).toThrow(TreeError);
    expect(() => assembledSkill(slots, "nothex", root, facts.release)).toThrow(TreeError);
    expect(() => assembledSkill(slots, installer, root, "latest")).toThrow(TreeError);
    const origin = "https://release.example.com/releases";
    expect(assembledSkill(slots, installer, root, facts.release, origin).toString()).toBe(
      `${installer} ${root} ${facts.release} ${origin}`,
    );
  });

  // Proof is out of the product: the tree and the digest set list none of the Proof's seven files,
  // whatever tools/release/proof.ts proofGaps says.
  it("lists none of the Proof's seven files", () => {
    const names = readdirSync(out);
    for (const f of Object.values(PROOF_FILES)) expect(names).not.toContain(f);
    const set = digestSet(out).toString("latin1");
    for (const f of Object.values(PROOF_FILES)) expect(set).not.toContain(`file ${f} `);
  });

  it("is read by `assemble.ts digest-set`, the command ceremony.sh runs", () => {
    const printed: string[] = [];
    expect(assembleMain(["digest-set", out], (s) => void printed.push(s))).toBe(0);
    expect(printed.join("")).toBe(digestSet(out).toString("latin1"));
  });

  // wardensec-cluster.yaml carries no ClusterCheck, so the real tree, as the build left it and with no template
  // swapped, assembles into a release.txt and release.json the product reads.
  it("assembles the real tree into a release the product reads", () => {
    const real = join(work, "assembled-real");
    mkdirSync(real);
    for (const f of readdirSync(out)) copyFileSync(join(out, f), join(real, f));
    const actualBench = readFileSync(join(real, "contain-bench.json"));
    const set = digestSet(real);
    const { digestSetSha256 } = assembleLegacy(real, facts, { ci: set, "ceremony-a": set }, ROOT);
    expect(digestSetSha256).toBe(sha(set));
    const text = parseReleaseText(readFileSync(join(real, "release.txt")));
    expect(text.ok).toBe(true);
    if (!text.ok) return;
    expect(text.text.files.find(({ name }) => name === "contain-bench.json")?.sha256).toBe(sha(actualBench));
    const names = text.text.files.map((f) => f.name);
    expect(names).not.toContain("witness-duties.json");
    // the signed release.txt lists none of the Proof's seven files.
    for (const f of Object.values(PROOF_FILES)) expect(names).not.toContain(f);
    // Every template is a file line and a canon line: the gate refuses a stack whose template has no canon line.
    for (const t of names.filter(isTemplate))
      expect(
        text.text.canon.map((c) => c.name),
        t,
      ).toContain(t);
    const manifest = parseManifest(readFileSync(join(real, "release.json")));
    expect(manifest.ok).toBe(true);
    if (manifest.ok) expect(Object.keys(manifest.manifest.files).sort()).toEqual([...names].sort());
    released = names;
  });

  // An inline template goes into the request (TemplateBody, 51,200 bytes); a bucket one is read by TemplateURL (1 MB).
  it("holds every inline template to TemplateBody's limit and the gate, read from the bucket, to TemplateURL's", () => {
    const manifest = parseManifest(readFileSync(join(work, "assembled-real", "release.json")));
    expect(manifest.ok).toBe(true);
    if (!manifest.ok) return;
    const files = manifest.manifest.files;
    expect(files["wardensec-gate.yaml"]?.delivery).toEqual(["bucket"]);
    expect(files["wardensec-gate.yaml"]?.bytes).toBeLessThanOrEqual(TEMPLATE_URL_MAX);
    const inline = Object.entries(files).filter(([n, f]) => isTemplate(n) && f.delivery.includes("inline"));
    expect(inline.map(([n]) => n)).toEqual(
      expect.arrayContaining(["wardensec-base.yaml", "wardensec-base-deploy.yaml"]),
    );
    for (const [n, f] of inline) expect(f.bytes, n).toBeLessThanOrEqual(INLINE_TEMPLATE_MAX);
    for (const [n, f] of Object.entries(files).filter(([n]) => isTemplate(n)))
      expect(f.bytes, n).toBeLessThanOrEqual(TEMPLATE_URL_MAX);
  });

  // Every template the install deploys is in the release: the gate's stacks (STACK_NAMES, the gate client plans
  // `<stack>.yaml` and refuses one the release lacks), the member stacks the setup rolls out per account, and every
  // template the repository holds, with each template's parameters classed in params.json.
  it("carries every template the walk deploys and every template in infra/cloudformation", () => {
    expect(released.length).toBeGreaterThan(0);
    const deployed = [...Object.values(STACK_NAMES), MEMBER_STACK, MEMBER_DEFEND_STACK].map((s) => `${s}.yaml`);
    for (const t of deployed) expect(released, t).toContain(t);
    const repo = readdirSync(join(ROOT, "infra", "cloudformation")).filter(isTemplate);
    for (const t of ["wardensec-member.yaml", "wardensec-spoke.yaml", "wardensec-flowlogs.yaml"]) {
      expect(repo).toContain(t);
    }
    const foundation = releaseFoundationTemplate(ROOT);
    const carrier = readFileSync(join(out, `${RELEASE_STACK}.yaml`));
    expect(parseTemplateStrict(carrier)).toMatchObject({
      Metadata: { WardensecReleaseFoundation: foundation.bytes.toString("base64") },
    });
    for (const t of repo) {
      if (t !== foundation.name) expect(released, t).toContain(t);
    }
    const params = JSON.parse(readFileSync(join(out, "params.json"), "utf8")) as {
      templates: Record<string, Record<string, unknown>>;
    };
    for (const t of repo) {
      const body = readFileSync(join(ROOT, "infra", "cloudformation", t), "utf8");
      expect(params.templates[t], t).toBeDefined();
      if (/^Parameters:/m.test(body)) expect(Object.keys(params.templates[t] ?? {}).length, t).toBeGreaterThan(0);
    }
  });

  it("the cluster template carries no custom resource and no helper function (distribution 3.11.5)", () => {
    const body = readFileSync(join(out, "wardensec-cluster.yaml"), "utf8");
    expect(body).not.toMatch(/Custom::|AWS::Lambda::Function|wardensec-helper\.zip|ClusterCheck/);
  });

  it("the advisories zip carries its bundle and its notices only: the built-in root is code", () => {
    expect(zipNames(readFileSync(join(out, "wardensec-advisories.zip")))).toEqual(["THIRD_PARTY_NOTICES", "index.js"]);
  });

  it("writes the source delta the ceremony computes for the first release", () => {
    const delta = readFileSync(join(out, "source-delta.txt"), "latin1");
    expect(delta.startsWith(`source-delta ${ZERO_COMMIT}..${HEAD} `)).toBe(true);
    expect(delta).toContain("\nsrc/release/files.ts\n");
    expect(delta.endsWith("end\n")).toBe(true);
  });

  it("carries a verifier zip whose address lists are pinned: a sync token and a pinned shared list", () => {
    const zip = readFileSync(join(out, "wardensec-verifier.zip"));
    const json = (suffix: string) => {
      const name = zipNames(zip).find((n) => n.endsWith(suffix));
      expect(name, suffix).toBeDefined();
      return JSON.parse(zipEntry(zip, name as string).toString("utf8")) as Record<string, unknown>;
    };
    const aws = json("data/aws-ranges.json");
    const shared = json("data/shared-egress.json");
    expect(aws.syncToken).toMatch(/^[0-9]+$/);
    expect((aws.ipv4 as string[]).length).toBeGreaterThan(0);
    expect(shared.pinned).toMatch(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/);
    for (const r of shared.ranges as { name: string; ipv4: string[]; ipv6: string[] }[]) {
      expect(r.ipv4.length + r.ipv6.length, r.name).toBeGreaterThan(0);
    }
  });

  it("refuses a tree missing a required file: digest-set names it", () => {
    const short = join(work, "short");
    mkdirSync(short);
    for (const f of readdirSync(out)) if (f !== "params.json") copyFileSync(join(out, f), join(short, f));
    expect(() => digestSet(short)).toThrow(/missing: params\.json/);
    const printed: string[] = [];
    expect(assembleMain(["digest-set", short], (s) => void printed.push(s))).toBe(1);
    expect(missingFromTree(short, "0.0.0").includes("params.json")).toBe(true);
  });

  it("refuses a partial Witness: one Witness file present makes the other four missing", () => {
    const partial = join(work, "partial");
    mkdirSync(partial);
    for (const f of readdirSync(out)) copyFileSync(join(out, f), join(partial, f));
    writeFileSync(join(partial, "witness-duties.json"), "{}\n");
    expect(() => digestSet(partial)).toThrow(/missing: .*wardensec-witness/);
  });

  it("builds the same tree twice, byte for byte (the double build)", () => {
    const again = join(work, "again");
    mkdirSync(again);
    for (const f of readdirSync(out).filter((n) => n.endsWith(".oci.tar") || n.endsWith(".zip"))) {
      copyFileSync(join(out, f), join(again, f));
    }
    const input = {
      root: ROOT,
      out: again,
      release: "v1.0.0",
      commit: HEAD,
      sourceDateEpoch: SDE,
      from: ZERO_COMMIT,
      installSh: inst.path,
      installShSha256: inst.sha256,
      gateZipSha256: sha(readFileSync(join(again, "wardensec-gate.zip"))),
      hubArchives: Object.fromEntries(
        Object.values(HUB_DEPLOYMENT_ARCHIVES).map((name) => [name, sha(readFileSync(join(again, name)))]),
      ),
    };
    const lines = buildTree(input);
    for (const l of lines) expect(sha(readFileSync(join(out, l.name))), l.name).toBe(l.sha256);
  }, 300_000);

  it("refuses an installer that is not the pinned bytes, or whose sshsig_ok is edited", () => {
    const base = {
      root: ROOT,
      out: join(work, "inst"),
      release: "v1.0.0",
      commit: HEAD,
      sourceDateEpoch: SDE,
      from: ZERO_COMMIT,
    };
    expect(() => buildTree({ ...base, installSh: inst.path, installShSha256: "0".repeat(64) })).toThrow(
      new TreeError("install.sh: not the installer the release tag pins"),
    );
    const edited = readFileSync(inst.path, "utf8").replace("sshsig_ok() {", "sshsig_ok()  {");
    const path = join(work, "edited-installer");
    writeFileSync(path, edited);
    expect(() => buildTree({ ...base, installSh: path, installShSha256: sha(Buffer.from(edited)) })).toThrow(TreeError);
  });

  it("refuses a previous commit this one does not descend from, and an unchecked commit", () => {
    const base = {
      root: ROOT,
      out: join(work, "from"),
      release: "v1.0.0",
      commit: HEAD,
      sourceDateEpoch: SDE,
      installSh: inst.path,
      installShSha256: inst.sha256,
    };
    expect(() => buildTree({ ...base, from: "f".repeat(40) })).toThrow(/does not descend/);
    expect(() => buildTree({ ...base, from: "HEAD~1" })).toThrow(TreeError);
  });

  it("the build command requires the previous commit and the pinned installer", async () => {
    const { main } = await import("./build.js");
    const printed: string[] = [];
    const code = await main(
      ["--out", join(work, "cli"), "--commit", HEAD, "--source-date-epoch", String(SDE), "--release", "v1.0.0"],
      (s) => void printed.push(s),
    );
    expect(code).toBe(1);
    expect(printed.join("")).toMatch(/--from is required/);
    expect(BuildError).toBeDefined();
  });
});
