import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// THIRD-PARTY-NOTICES.txt: every npm package a release ships, read from the two lockfiles the signed provenance pins
// (package-lock.json for the deployed tree, setup/package-lock.json for the setup tree). The same lockfile bytes give
// the same file, so anyone holding a release's provenance can rebuild it and compare. Each package's own licence text
// travels with it in the image, under node_modules/<name>/.

export const RELEASE_NOTICES_FILE = "THIRD-PARTY-NOTICES.txt";
/**
 * The name the site serves the same notices under, beside a release's record. Anyone may make an offline bundle from the
 * served releases directory, and every installed launcher must open it: the alpha.4 launcher's bundle extractor admits
 * only lower-case plain names under wdb/, and refused the upper-case name before it read anything.
 */
export const SERVED_NOTICES_FILE = "third-party-notices.txt";

/** The lockfiles a release installs from, in the order the provenance lists them. */
export const NOTICE_LOCKFILES = ["package-lock.json", "setup/package-lock.json"] as const;

/**
 * Licences a lockfile entry leaves out (npm writes the field only when the registry metadata it read carried it).
 * Each is the `license` field of the package's own published package.json at that exact version; every one is part of
 * the AWS SDK for JavaScript v3, published under Apache-2.0. A package missing here and in its lockfile entry stops the
 * generator, so a new dependency without a stated licence never ships silently.
 */
export const LOCKFILE_OMITTED_LICENCES: Readonly<Record<string, string>> = Object.freeze({
  "@aws-sdk/checksums@3.1001.0": "Apache-2.0",
  "@aws-sdk/client-acm@3.1123.0": "Apache-2.0",
  "@aws-sdk/client-athena@3.1123.0": "Apache-2.0",
  "@aws-sdk/client-cloudformation@3.1123.0": "Apache-2.0",
  "@aws-sdk/client-cognito-identity-provider@3.1123.0": "Apache-2.0",
  "@aws-sdk/client-elastic-load-balancing-v2@3.1123.0": "Apache-2.0",
  "@aws-sdk/client-route-53-domains@3.1123.0": "Apache-2.0",
  "@aws-sdk/client-route-53@3.1123.0": "Apache-2.0",
  "@aws-sdk/client-wafv2@3.1123.0": "Apache-2.0",
  "@aws-sdk/core@3.978.0": "Apache-2.0",
  "@aws-sdk/credential-provider-env@3.972.71": "Apache-2.0",
  "@aws-sdk/credential-provider-http@3.972.73": "Apache-2.0",
  "@aws-sdk/credential-provider-ini@3.973.16": "Apache-2.0",
  "@aws-sdk/credential-provider-login@3.972.78": "Apache-2.0",
  "@aws-sdk/credential-provider-node@3.972.83": "Apache-2.0",
  "@aws-sdk/credential-provider-process@3.972.71": "Apache-2.0",
  "@aws-sdk/credential-provider-sso@3.973.15": "Apache-2.0",
  "@aws-sdk/credential-provider-web-identity@3.972.77": "Apache-2.0",
  "@aws-sdk/middleware-sdk-ec2@3.972.59": "Apache-2.0",
  "@aws-sdk/middleware-sdk-route53@3.972.26": "Apache-2.0",
  "@aws-sdk/middleware-sdk-s3@3.972.76": "Apache-2.0",
  "@aws-sdk/nested-clients@3.997.45": "Apache-2.0",
  "@aws-sdk/token-providers@3.1129.0": "Apache-2.0",
  "@smithy/core@3.34.1": "Apache-2.0",
  "@smithy/fetch-http-handler@5.8.0": "Apache-2.0",
  "@smithy/types@4.18.0": "Apache-2.0",
});

export class NoticesError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NoticesError";
  }
}

export interface Lockfile {
  readonly path: string;
  readonly bytes: Uint8Array;
}

export interface NoticePackage {
  readonly name: string;
  readonly version: string;
  readonly licence: string;
  /** Where npm fetched it: the registry tarball the lockfile pins. */
  readonly source: string;
  readonly integrity: string;
  /** The lockfiles that install it. */
  readonly trees: readonly string[];
}

interface LockEntry {
  version?: unknown;
  resolved?: unknown;
  integrity?: unknown;
  license?: unknown;
  dev?: unknown;
  link?: unknown;
  os?: readonly string[];
  cpu?: readonly string[];
}

const nameOf = (path: string): string => path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const sha256 = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

const permits = (list: readonly string[] | undefined, platform: string): boolean =>
  list === undefined ||
  (!list.includes(`!${platform}`) && (list.includes(platform) || list.every((v) => v.startsWith("!"))));

/** Every production package the lockfiles install for the release platforms, once per name and version. */
export function noticePackages(locks: readonly Lockfile[]): NoticePackage[] {
  const entries: { tree: string; name: string; e: LockEntry }[] = [];
  for (const lock of locks) {
    let doc: { lockfileVersion?: unknown; packages?: Record<string, LockEntry> };
    try {
      doc = JSON.parse(Buffer.from(lock.bytes).toString("utf8")) as typeof doc;
    } catch {
      throw new NoticesError(`${lock.path}: not JSON`);
    }
    if (doc.lockfileVersion !== 3 || doc.packages === undefined) {
      throw new NoticesError(`${lock.path}: not a version 3 lockfile`);
    }
    for (const [path, e] of Object.entries(doc.packages)) {
      if (
        path === "" ||
        e.dev === true ||
        !permits(e.os, "linux") ||
        (!permits(e.cpu, "x64") && !permits(e.cpu, "arm64"))
      )
        continue;
      if (e.link === true) throw new NoticesError(`${lock.path}: ${path} is a link, not a published package`);
      entries.push({ tree: lock.path, name: nameOf(path), e });
    }
  }
  // A licence one lockfile states names the same published bytes in the other.
  const stated = new Map<string, string>();
  for (const { name, e } of entries) {
    if (typeof e.license === "string" && e.license.trim()) {
      const id = `${name}@${String(e.version)}`;
      if (stated.has(id) && stated.get(id) !== e.license) throw new NoticesError(`${id}: conflicting licences`);
      stated.set(id, e.license);
    }
  }
  const out = new Map<string, NoticePackage & { trees: string[] }>();
  for (const { tree, name, e } of entries) {
    if (typeof e.version !== "string" || typeof e.resolved !== "string" || typeof e.integrity !== "string") {
      throw new NoticesError(`${tree}: ${name} has no version, resolved URL or integrity`);
    }
    const id = `${name}@${e.version}`;
    const licence = stated.get(id) ?? LOCKFILE_OMITTED_LICENCES[id];
    if (licence === undefined) {
      throw new NoticesError(
        `${tree}: ${id} states no licence; add the licence its published package.json states to LOCKFILE_OMITTED_LICENCES`,
      );
    }
    const have = out.get(id);
    if (have !== undefined) {
      if (e.integrity !== have.integrity || e.resolved !== have.source)
        throw new NoticesError(`${id}: conflicting package bytes or source`);
      if (!have.trees.includes(tree)) have.trees.push(tree);
      continue;
    }
    out.set(id, { name, version: e.version, licence, source: e.resolved, integrity: e.integrity, trees: [tree] });
  }
  return [...out.values()].sort((a, b) => byteOrder(a.name, b.name) || byteOrder(a.version, b.version));
}

/** The file's bytes for these lockfiles. */
export function noticesText(locks: readonly Lockfile[]): Buffer {
  const packages = noticePackages(locks);
  const licences = new Map<string, number>();
  for (const p of packages) licences.set(p.licence, (licences.get(p.licence) ?? 0) + 1);
  const lines = [
    "Third-party notices",
    "",
    `This release ships ${packages.length} npm packages that are not Warden's own work. Each is listed below with its`,
    "version, its licence as an SPDX expression, and the registry archive it was installed from. The list is generated",
    "from the lockfiles below, whose SHA-256 the release's signed provenance names. The same lockfiles always give",
    "the same npm list. The image keeps licence files under each node_modules tree. See /app/NOTICE for the",
    "licences supplied from sibling packages, console typefaces and data, including Emerging Threats Open (BSD).",
    "",
    "Lockfiles",
    ...locks.map((l) => `  ${l.path}  sha256:${sha256(l.bytes)}`),
    "",
    "Licences",
    ...[...licences]
      .sort(([a], [b]) => byteOrder(a, b))
      .map(([l, n]) => `  ${l}: ${n} ${n === 1 ? "package" : "packages"}`),
    "",
    "Packages",
  ];
  for (const p of packages) {
    lines.push("", `${p.name} ${p.version}`, `  Licence: ${p.licence}`, `  Source: ${p.source}`);
    lines.push(`  Integrity: ${p.integrity}`, `  Installed by: ${p.trees.join(", ")}`);
  }
  return Buffer.from(`${lines.join("\n")}\n`, "utf8");
}

/** Include the complete signed image inventory, including OS and data licences absent from npm. */
export function releaseNoticesText(locks: readonly Lockfile[], sbom: Buffer): Buffer {
  const doc = JSON.parse(sbom.toString("utf8"));
  if (!Array.isArray(doc?.packages) || !doc.packages.length) throw new NoticesError("Missing SPDX packages");
  const lines = ["", "Release inventory (licence references resolve in sbom.spdx.json)"];
  for (const pkg of doc.packages) {
    const fields = [pkg.name, pkg.versionInfo ?? "-", pkg.licenseDeclared, pkg.SPDXID];
    if (
      fields.some((value) => typeof value !== "string" || !value.trim() || /[\r\n\t]/.test(value)) ||
      ["NONE", "NOASSERTION"].includes(pkg.licenseDeclared)
    )
      throw new NoticesError("Incomplete SPDX package or licence");
    lines.push(fields.join("\t"));
  }
  return Buffer.concat([noticesText(locks), Buffer.from(lines.join("\n") + "\n")]);
}

/** The lockfiles of the checkout at `root`, as the provenance reads them. */
export function checkoutLockfiles(root: string): Lockfile[] {
  return NOTICE_LOCKFILES.map((path) => ({ path, bytes: readFileSync(join(root, path)) }));
}

/** The lockfile digests a notices file states, in its order. */
export function noticesLockDigests(text: Uint8Array): { path: string; sha256: string }[] {
  const body = Buffer.from(text).toString("utf8");
  const block = /\nLockfiles\n((?: {2}\S+ {2}sha256:[0-9a-f]{64}\n)+)/.exec(body)?.[1] ?? "";
  return [...block.matchAll(/^ {2}(\S+) {2}sha256:([0-9a-f]{64})$/gm)].map((m) => ({
    path: m[1] as string,
    sha256: m[2] as string,
  }));
}

export function main(argv: readonly string[], write: (s: string) => void): number {
  const at = argv.indexOf("--out");
  const out = at === -1 ? undefined : argv[at + 1];
  try {
    const bytes = noticesText(checkoutLockfiles(resolve(fileURLToPath(new URL("../..", import.meta.url)))));
    if (out === undefined) write(bytes.toString("utf8"));
    else writeFileSync(out, bytes);
    return 0;
  } catch (e) {
    write(`notices: ${e instanceof NoticesError ? e.message : "failed"}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
