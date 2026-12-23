import {
  copyFileSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, it } from "vitest";
import { R1_RELEASE, R1_ROOT } from "../../src/release/__fixtures__/root-1.js";
import { rootText } from "../../src/release/__fixtures__/roots.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { bundleEntry, bundleJs } from "../build-lambda.js";
import { ROOT } from "../policy-docs.js";
import { writeTree } from "./__fixtures__/tree.js";
import { buildLauncherFile, spawnExec } from "./build.js";
import {
  assertBuildSource,
  canonicalProfile,
  PROFILE_NAMESPACE,
  profileArtifactInput,
  profileSources,
  readBuildProfile,
  withProfileBundleSources,
} from "./build-profile.js";
import { git } from "./tree.js";

const root = rootText({
  serial: 1,
  root: R1_ROOT,
  release: R1_RELEASE,
  test: false,
  distinctCustody: true,
  custody: Object.fromEntries([...R1_ROOT, ...R1_RELEASE].map((key, i) => [key.kid, `file-${i}`])),
}).toString("utf8");
const profile = {
  version: 1,
  root,
  origin: "https://127.0.0.1:5443/releases",
  hub_account: "111122223333",
  licence: {
    kid: "wd1-aaaaaaaaaaaaaaaa",
    alg: "Ed25519",
    public_key: Buffer.alloc(32, 1).toString("base64url"),
    not_after: "2027-01-31T00:00:00Z",
  },
};
const signed = (value: unknown, bytes = canonicalProfile(value)) => {
  return {
    bytes,
    signatures: R1_RELEASE.slice(0, 2).map((key) => Buffer.from(key.sign(bytes, PROFILE_NAMESPACE))),
  };
};

it("keeps the public build profile on the hybrid release path", () => {
  const origin = "https://wardensec.ai/releases/v1";
  const ok = signed({ ...profile, origin });
  expect(readBuildProfile(ok.bytes, ok.signatures).origin).toBe(origin);
  for (const path of ["", "/v2", "/v1/", "/v1/../v1"]) {
    const bad = signed({ ...profile, origin: origin.slice(0, -3) + path });
    expect(() => readBuildProfile(bad.bytes, bad.signatures)).toThrow();
  }
});

it("accepts only the release role signing the exact profile bytes", () => {
  const { bytes, signatures } = signed(profile);
  expect(readBuildProfile(bytes, signatures).hub_account).toBe(profile.hub_account);
  expect(() => readBuildProfile(bytes, signatures.slice(0, 1))).toThrow(/threshold/);
  expect(() => readBuildProfile(canonicalProfile({ ...profile, timings: {} }), signatures)).toThrow(/threshold/);
});

it.each([{ extra: true }, { timings: { authority_lock_cap_s: 0 } }])(
  "refuses undeclared or out-of-bounds build data",
  (change) => {
    const { bytes, signatures } = signed({ ...profile, ...change });
    expect(() => readBuildProfile(bytes, signatures)).toThrow();
  },
);

it("refuses changed tracked files and new source paths after a clean build boundary", () => {
  let tracked = "";
  let added = "";
  const read = (_root: string, args: readonly string[]) => {
    if (args[0] === "rev-parse") return "exact\n";
    return args[0] === "status" ? tracked : added;
  };
  expect(() => assertBuildSource("/repo", "exact", "/outside", read)).not.toThrow();
  tracked = " M src/main.ts\n";
  expect(() => assertBuildSource("/repo", "exact", "/outside", read)).toThrow(/tracked changes/);
  tracked = "";
  added = "src/extra.ts\0";
  expect(() => assertBuildSource("/repo", "exact", "/outside", read)).toThrow(/added source/);
});

it.each([
  ["duplicate keys", (text: string) => text.replace('"version":1', '"version":1,"version":1')],
  ["alternate number form", (text: string) => text.replace('"version":1', '"version":1e0')],
  ["a byte-order mark", (text: string) => `\uFEFF${text}`],
  ["trailing data", (text: string) => `${text}{}`],
  ["insignificant whitespace", (text: string) => `${text}\n`],
  ["non-normalized text", (text: string) => text.replace('"root":"', '"root":"e\u0301')],
] as const)("refuses signed profile bytes with %s", (_name, mutate) => {
  const { bytes, signatures } = signed(profile, Buffer.from(mutate(canonicalProfile(profile).toString("utf8"))));
  expect(() => readBuildProfile(bytes, signatures)).toThrow(/canonical|NFC|JSON/);
});

it("loads compiler-emitted profile modules in Node from their installed image paths", () => {
  const input = profileArtifactInput(
    {
      "src/release/data/root-1.ts": 'export const ROOT_1_TEXT: string = "root";',
      "src/release/root-pin.ts": 'export const BUILT_IN_ROOT_SHA256: string = "pin";',
      "src/authority/kernel/data/license-keys.json": '{"keys":[]}',
      "src/authority/kernel/release-timings.ts": "export const AUTHORITY_SETTLE_S: number = 5;",
      "src/awslite/publication-origin.ts": `export const RELEASE_ORIGIN = "${profile.origin}";`,
      "src/awslite/build-kind.ts": "export const TEST_BUILD: boolean = true; export function loaded(): void {}",
    },
    ROOT,
  );
  const image = join(writeTree(makeTempDir("profile-emission-")), "rootfs");
  const app = join(image, "app");
  const setup = join(image, "opt/wardensec");
  const modules = [
    "release/data/root-1.js",
    "release/root-pin.js",
    "awslite/build-kind.js",
    "awslite/publication-origin.js",
    "authority/kernel/data/license-keys.json",
    "authority/kernel/release-timings.js",
  ];
  for (const tree of ["dist", "setup-dist"]) {
    for (const name of modules) mkdirSync(dirname(join(app, tree, name)), { recursive: true });
  }
  const dockerfile = readFileSync(join(ROOT, "Dockerfile"), "utf8").split("\n");
  expect(dockerfile).toContain("RUN --network=none node tools/release/profile-artifacts.mjs");
  expect(dockerfile).toContain("COPY --from=setup-build /app/dist ./dist");
  expect(dockerfile).toContain("COPY --from=setup-build /app/setup-dist/ /opt/wardensec/");
  mkdirSync(dirname(setup), { recursive: true });
  copyFileSync(join(ROOT, "package.json"), join(app, "package.json"));
  // Both architectures use the same compiled JavaScript from the build-platform stage.
  spawnExec(
    process.execPath,
    [
      "--input-type=module",
      "--eval",
      `
        import { writeProfileArtifacts } from ${JSON.stringify(pathToFileURL(join(ROOT, "tools/release/profile-artifacts.mjs")).href)};
        writeProfileArtifacts(process.argv[1], process.argv[2]);
      `,
      input,
      app,
    ],
    {},
  );
  renameSync(join(app, "setup-dist"), setup);
  copyFileSync(join(ROOT, "setup/package.json"), join(setup, "package.json"));
  spawnExec(
    process.execPath,
    [
      "--input-type=module",
      "--eval",
      `
        import assert from "node:assert/strict";
        import { join } from "node:path";
        import { pathToFileURL } from "node:url";
        const [image, modules] = process.argv.slice(1);
        for (const root of ["app/dist", "opt/wardensec"]) {
          const load = (name, options) => import(pathToFileURL(join(image, root, name)), options);
          for (const name of JSON.parse(modules)) {
            const options = name.endsWith(".json") ? { with: { type: "json" } } : undefined;
            await load(name, options);
          }
          const kind = await load("awslite/build-kind.js");
          assert.equal((await load("awslite/publication-origin.js")).RELEASE_ORIGIN, "${profile.origin}");
          assert.equal(kind.TEST_BUILD, true);
          assert.equal(typeof kind.loaded, "function");
        }
      `,
      image,
      JSON.stringify(modules),
    ],
    {},
  );
});

async function withFixtureRepo(
  setup: (repo: string, outside: string) => void,
  run: (repo: string, outside: string) => Promise<void>,
): Promise<void> {
  const work = makeTempDir("profile-symlinks-");
  const repo = join(work, "repo");
  const outside = join(work, "outside");
  try {
    mkdirSync(join(repo, "node_modules"), { recursive: true });
    mkdirSync(outside, { recursive: true });
    expect(git(repo, ["init", "-q", "-b", "main"]).status).toBe(0);
    setup(repo, outside);
    expect(git(repo, ["add", "-A"]).status).toBe(0);
    await run(repo, outside);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

it("stages the allowlisted symlink inside artifactRoot and writes regular generated sources", async () => {
  await withFixtureRepo(
    (repo) => {
      mkdirSync(join(repo, ".claude/skills/warden-install"), { recursive: true });
      mkdirSync(join(repo, ".agents"), { recursive: true });
      mkdirSync(join(repo, "src"), { recursive: true });
      writeFileSync(join(repo, ".claude/skills/warden-install/SKILL.md"), "# skill\n");
      writeFileSync(join(repo, "src/out.ts"), "export const v = 1;\n");
      symlinkSync("../.claude/skills", join(repo, ".agents/skills"));
    },
    async (repo) => {
      const seen = await withProfileBundleSources(repo, { "src/out.ts": "export const v = 2;\n" }, (artifactRoot) => {
        const link = join(artifactRoot, ".agents/skills");
        expect(lstatSync(link).isSymbolicLink()).toBe(true);
        expect(readlinkSync(link)).toBe("../.claude/skills");
        expect(readFileSync(join(artifactRoot, "src/out.ts"), "utf8")).toBe("export const v = 2;\n");
        return Promise.resolve("ok");
      });
      expect(seen).toBe("ok");
    },
  );
});

it("refuses a tracked symlink with an absolute target or outside the allowlist", async () => {
  await withFixtureRepo(
    (repo, outside) => {
      const secret = join(outside, "secret.txt");
      writeFileSync(secret, "outside\n");
      mkdirSync(join(repo, ".agents"), { recursive: true });
      symlinkSync(secret, join(repo, ".agents/skills"));
    },
    async (repo) => {
      await expect(withProfileBundleSources(repo, {}, () => Promise.resolve("ok"))).rejects.toThrow(/absolute target/);
    },
  );

  await withFixtureRepo(
    (repo) => {
      writeFileSync(join(repo, "a.txt"), "a\n");
      mkdirSync(join(repo, "extra"), { recursive: true });
      symlinkSync("../a.txt", join(repo, "extra/link"));
    },
    async (repo) => {
      await expect(withProfileBundleSources(repo, {}, () => Promise.resolve("ok"))).rejects.toThrow(
        /outside allowlist/,
      );
    },
  );
});

it("refuses a tracked symlink whose relative target escapes artifactRoot", async () => {
  await withFixtureRepo(
    (repo) => {
      mkdirSync(join(repo, ".agents"), { recursive: true });
      symlinkSync("../../../outside-target", join(repo, ".agents/skills"));
    },
    async (repo) => {
      await expect(withProfileBundleSources(repo, {}, () => Promise.resolve("ok"))).rejects.toThrow(
        /escaping artifact root/,
      );
    },
  );
});

it("refuses writing a generated source onto or through a symlink", async () => {
  await withFixtureRepo(
    (repo, outside) => {
      const victim = join(outside, "victim.txt");
      writeFileSync(victim, "original");
      mkdirSync(join(repo, "src"), { recursive: true });
      symlinkSync(victim, join(repo, "src/generated.ts"));
    },
    async (repo, outside) => {
      await expect(
        withProfileBundleSources(repo, { "src/generated.ts": "overwritten" }, () => Promise.resolve("ok")),
      ).rejects.toThrow();
      expect(readFileSync(join(outside, "victim.txt"), "utf8")).toBe("original");
    },
  );

  await withFixtureRepo(
    (repo) => {
      mkdirSync(join(repo, ".claude"), { recursive: true });
      mkdirSync(join(repo, ".agents"), { recursive: true });
      writeFileSync(join(repo, ".claude/skills"), "original");
      symlinkSync("../.claude/skills", join(repo, ".agents/skills"));
    },
    async (repo) => {
      await expect(
        withProfileBundleSources(repo, { ".agents/skills": "overwritten" }, () => Promise.resolve("ok")),
      ).rejects.toThrow(/symlink/);
      expect(readFileSync(join(repo, ".claude/skills"), "utf8")).toBe("original");
    },
  );

  await withFixtureRepo(
    (repo) => {
      writeFileSync(join(repo, "a.txt"), "a\n");
    },
    async (repo) => {
      await expect(
        withProfileBundleSources(repo, { "node_modules/victim.txt": "overwritten" }, () => Promise.resolve("ok")),
      ).rejects.toThrow(/symlink/);
      expect(existsSync(join(repo, "node_modules/victim.txt"))).toBe(false);
    },
  );
});

it("derives community identity from a signed profile without enabling proof", () => {
  const { bytes, signatures } = signed({ ...profile, kind: "community" });
  const sources = profileSources(readBuildProfile(bytes, signatures), ROOT);
  expect(sources["src/awslite/publication-origin.ts"]).toContain(profile.origin);
  expect(sources["src/awslite/build-kind.ts"]).toContain('= "community"');
  expect(sources["src/awslite/build-kind.ts"]).not.toContain("TEST_BUILD");
  const other = signed({ ...profile, kind: "commercial" });
  expect(() => readBuildProfile(other.bytes, other.signatures)).toThrow();
});

it("packs the signed origin into the launcher, setup links and advisory bundle", async () => {
  const { bytes, signatures } = signed(profile);
  const checked = readBuildProfile(bytes, signatures);
  const sources = profileSources(checked, ROOT);
  const staged = makeTempDir("profile-bundle-");
  try {
    cpSync(join(ROOT, "src"), join(staged, "src"), { recursive: true });
    copyFileSync(join(ROOT, "package.json"), join(staged, "package.json"));
    copyFileSync(join(ROOT, "tsconfig.json"), join(staged, "tsconfig.json"));
    symlinkSync(join(ROOT, "node_modules"), join(staged, "node_modules"));
    for (const [rel, text] of Object.entries(sources)) {
      const target = join(staged, rel);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, text);
    }
    const output = makeTempDir("profile-origin-");
    buildLauncherFile(output, ROOT, checked.origin);
    expect(readFileSync(join(output, "warden"), "utf8")).toContain(`WD_BASE=${profile.origin}\n`);
    const js = await bundleJs("advisories", staged);
    expect(js.toString()).toContain(profile.origin);
    const setup = await bundleEntry("src/install/checks/types.ts", staged);
    expect(setup.js.toString()).toContain(profile.origin);
  } finally {
    rmSync(join(staged, "node_modules"), { force: true });
    rmSync(staged, { recursive: true, force: true });
  }
});
