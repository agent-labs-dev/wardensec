import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { RELEASE_NAME } from "../../src/release/index.js";
import { BUILT_IN_ROOT_SHA256 } from "../../src/release/root-pin.js";
import { ROOT } from "../launcher.js";
import { type OpenCore, openCore, publicLinks } from "../open-core-paths.js";
import { checkoutLockfiles, noticesText, RELEASE_NOTICES_FILE } from "./notices.js";
import { checkedInstaller, TreeError } from "./tree.js";

// The npm entry: `wardensec` carries the released install.sh byte for byte and runs it with sh (launcher/npm/). This
// tool packs it. The installer goes through the same check the release tree applies (the tag's pinned SHA-256 and this
// checkout's one sshsig_ok), so the tarball holds the bytes the trust record names and nothing else is a verifier.

const NPM_DIR = "launcher/npm";
const NAME = "wardensec";
const HEX64 = /^[0-9a-f]{64}$/;
const FILL_IN = /@@[A-Z0-9_]+@@/;

export class NpmPackError extends Error {}

/** The version npm publishes for a release name: the name without its `v`. */
export function npmVersion(release: string): string {
  if (!RELEASE_NAME.test(release)) throw new NpmPackError(`${release} is not a release name`);
  return release.slice(1);
}

/** The dist-tag for a release: its prerelease channel, or `latest` for a stable release. Always passed explicitly. */
export function distTag(release: string): "alpha" | "beta" | "rc" | "latest" {
  const m = /-(alpha|beta|rc)\.[1-9][0-9]*$/.exec(npmVersion(release));
  return m === null ? "latest" : (m[1] as "alpha" | "beta" | "rc");
}

const privateSource = "The Warden source repository is private during early access.";
export const CORE_LICENCE = "FSL-1.1-ALv2";
type Publication = OpenCore["publication"];

// The public cut must explicitly pin the reviewed grant and publishing repository together.
// An altered availability statement without that decision must never inherit the private package.
export function packageMetadata(pkg: Record<string, unknown>, publication: Publication, licence: string) {
  if (publication.source === privateSource) {
    if (publication.npm !== undefined || licence.includes(CORE_LICENCE) || pkg.license !== "SEE LICENSE IN LICENSE")
      throw new NpmPackError("Private source and npm licence disagree");
    return pkg;
  }
  const cut = publication.npm;
  if (
    !cut ||
    !/^agent-labs-dev\/[a-z0-9][a-z0-9.-]+$/.test(cut.repository) ||
    !publication.source.split(/\s+/).includes(`https://github.com/${cut.repository}`) ||
    publication.core.licence !== CORE_LICENCE ||
    !licence.includes(CORE_LICENCE) ||
    /draft|grants no licence|all rights reserved|use is permitted only under/i.test(licence) ||
    createHash("sha256").update(licence).digest("hex") !== cut.licence_sha256
  )
    throw new NpmPackError("Public core requires a matching source, licence and reviewed npm cut");
  return {
    ...pkg,
    license: CORE_LICENCE,
    ...publicLinks(cut.repository, NPM_DIR),
  };
}

export interface PackInput {
  installSh: string;
  installShSha256: string;
  release: string;
  out: string;
  root?: string;
}

export interface Packed {
  tarball: string;
  /** The tarball's SHA-512 in the form the registry reports as dist.integrity. */
  integrity: string;
  installerSha256: string;
  version: string;
}

function filled(name: string, text: string, fills: Record<string, string>): Buffer {
  let out = text;
  for (const [k, v] of Object.entries(fills)) out = out.replaceAll(`@@${k}@@`, v);
  if (FILL_IN.test(out)) throw new NpmPackError(`${name}: a fill-in is left`);
  return Buffer.from(out, "utf8");
}

export function packageLicence(root: string, publication: Publication): string {
  const draft = join(root, publication.core.draft);
  return readFileSync(publication.npm && existsSync(draft) ? draft : join(root, "LICENSE"), "utf8");
}

export function packNpm(i: PackInput): Packed {
  const root = i.root ?? ROOT;
  const version = npmVersion(i.release);
  const installer = checkedInstaller(readFileSync(i.installSh), i.installShSha256, root);
  const fills = { VERSION: version, INSTALLER_SHA256: i.installShSha256, ROOT_SHA256: BUILT_IN_ROOT_SHA256 };
  const src = (rel: string) => readFileSync(join(root, rel), "utf8");

  const pkg = JSON.parse(src(`${NPM_DIR}/package.json`)) as Record<string, unknown>;
  if (pkg.name !== NAME) throw new NpmPackError(`package name is ${String(pkg.name)}, not ${NAME}`);
  pkg.version = version;

  const dir = join(resolve(i.out), "package");
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(join(dir, "bin"), { recursive: true });
  const put = (rel: string, bytes: Buffer, mode: number) => {
    writeFileSync(join(dir, rel), bytes);
    chmodSync(join(dir, rel), mode);
  };
  put("bin/wardensec.cjs", filled("wardensec.cjs", src(`${NPM_DIR}/wardensec.cjs`), fills), 0o755);
  put("install.sh", installer, 0o644);
  const readme = src(`${NPM_DIR}/README.md`).replace(/^> \*\*Packaging template\.\*\* .*\n\n/, "");
  put("README.md", filled("README.md", readme, fills), 0o644);
  const { publication } = openCore(root);
  const licence = packageLicence(root, publication);
  const metadata = packageMetadata(pkg, publication, licence);
  put("LICENSE", Buffer.from(licence, "utf8"), 0o644);
  put("package.json", filled("package.json", `${JSON.stringify(metadata, null, 2)}\n`, fills), 0o644);
  // The notices of the release this installer installs, from the same lockfiles (tools/release/notices.ts).
  put(RELEASE_NOTICES_FILE, noticesText(checkoutLockfiles(root)), 0o644);

  const r = spawnSync("npm", ["pack", "--ignore-scripts", "--silent", "--pack-destination", resolve(i.out)], {
    cwd: dir,
    encoding: "utf8",
  });
  if (r.status !== 0) throw new NpmPackError(`npm pack exited ${String(r.status)}: ${r.stderr.slice(-300)}`);
  const tarball = join(resolve(i.out), `${NAME}-${version}.tgz`);
  if (!readdirSync(resolve(i.out)).includes(`${NAME}-${version}.tgz`))
    throw new NpmPackError("npm pack wrote no tarball");
  const integrity = `sha512-${createHash("sha512").update(readFileSync(tarball)).digest("base64")}`;
  return { tarball, integrity, installerSha256: i.installShSha256, version };
}

function flag(argv: string[], name: string): string {
  const k = argv.indexOf(name);
  const v = k === -1 ? undefined : argv[k + 1];
  if (v === undefined) throw new NpmPackError(`${name} is required`);
  return v;
}

export function main(argv: string[], write: (s: string) => void): number {
  try {
    const sha = flag(argv, "--install-sha256");
    if (!HEX64.test(sha)) throw new NpmPackError("--install-sha256 is 64 lowercase hex");
    const p = packNpm({
      installSh: resolve(flag(argv, "--install-sh")),
      installShSha256: sha,
      release: flag(argv, "--release"),
      out: flag(argv, "--out"),
    });
    write(`TARBALL: ${p.tarball}\nTARBALL_SHA512: ${p.integrity}\nINSTALLER_SHA256: ${p.installerSha256}\n`);
    write(`VERSION: ${p.version}\nDIST_TAG: ${distTag(`v${p.version}`)}\n`);
    return 0;
  } catch (e) {
    write(`npm-pack: ${e instanceof NpmPackError || e instanceof TreeError ? e.message : "failed"}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
