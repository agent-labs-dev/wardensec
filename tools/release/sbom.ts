import { createHash } from "node:crypto";
import { posix } from "node:path";
import { PSL_FILE } from "../../src/model/psl.js";
import { type Lockfile as NoticeLockfile, noticePackages } from "./notices.js";
import { NOTICES_FILE } from "./shipped.js";
import { readMaybeGzipTar, readOciImage, type TarEntry } from "./tar.js";

export class SbomError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SbomError";
  }
}

export type OsPackage = { name: string; version: string; arch: string };
export type LambdaFiles = { zip: string; files: { name: string; data: Buffer }[] };

export interface SbomInput {
  release: string;
  sourceDateEpoch: number;
  lockfiles: readonly NoticeLockfile[];
  productLicense: Buffer;
  /** The built runtime image of each platform, as a single-platform OCI layout tar. */
  runtimeImages: { platform: string; tar: Buffer }[];
  lambdas?: LambdaFiles[];
}

const hex = (alg: string, b: Uint8Array) => createHash(alg).update(b).digest("hex");

function stanzas(text: string): OsPackage[] {
  const out: OsPackage[] = [];
  for (const block of text.split(/\n\s*\n/)) {
    const f = new Map<string, string>();
    for (const line of block.split("\n")) {
      const m = /^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$/.exec(line);
      if (m) f.set((m[1] as string).toLowerCase(), (m[2] as string).trim());
    }
    const status = f.get("status");
    if (status !== undefined && !status.endsWith(" installed")) continue;
    const name = f.get("package");
    const version = f.get("version");
    if (name === undefined || version === undefined) continue;
    out.push({ name, version, arch: f.get("architecture") ?? "all" });
  }
  return out;
}

const NPM_MANIFEST = /^(?:app|opt\/wardensec)\/node_modules\/(?:.*\/node_modules\/)?(?:@[^/]+\/)?[^/]+\/package\.json$/;
const DPKG_STATUS = /^var\/lib\/dpkg\/(?:status|status\.d\/[^/]+)$/;
const DOC_PATH = "usr/share/doc";

function inventoryPath(path: string): boolean {
  return (
    NPM_MANIFEST.test(path) ||
    DPKG_STATUS.test(path) ||
    path.startsWith(`${DOC_PATH}/`) ||
    path === "nodejs/LICENSE" ||
    path.endsWith(`/${PSL_FILE}`)
  );
}

function imageInventory(imageTar: Buffer): Map<string, TarEntry> {
  const img = readOciImage(imageTar);
  const files = new Map<string, TarEntry>();
  for (const layer of img.layers) {
    const entries = readMaybeGzipTar(img.blob(layer));
    for (const e of entries) {
      const path = e.path.replace(/\/$/, "");
      const parent = posix.dirname(path);
      const base = posix.basename(path);
      if (!base.startsWith(".wh.")) continue;
      const opaque = base === ".wh..wh..opq";
      const target = opaque ? parent : posix.join(parent, base.slice(4));
      for (const prior of files.keys()) {
        if ((!opaque && prior === target) || prior.startsWith(`${target}/`) || target === ".") files.delete(prior);
      }
    }
    for (const e of entries) {
      const path = e.path.replace(/\/$/, "");
      if (inventoryPath(path) && !posix.basename(path).startsWith(".wh.")) files.set(path, e);
    }
  }
  return files;
}

/** The dpkg packages recorded in the shipped filesystem, including distroless status.d stanzas. */
function packagesFromStatus(files: ReadonlyMap<string, TarEntry>): OsPackage[] {
  const packages = new Map<string, OsPackage>();
  for (const [path, entry] of files) {
    if (entry.type !== "file" || !DPKG_STATUS.test(path) || path.endsWith(".md5sums")) continue;
    for (const pkg of stanzas(entry.data.toString("utf8"))) {
      packages.set(`${pkg.name}@${pkg.version}@${pkg.arch}`, pkg);
    }
  }
  return [...packages.values()];
}

export function osPackages(imageTar: Buffer): OsPackage[] {
  return packagesFromStatus(imageInventory(imageTar));
}

function copyright(files: ReadonlyMap<string, TarEntry>, name: string): Buffer | undefined {
  let path = `${DOC_PATH}/${name}`;
  const visited = new Set<string>();
  while (path.startsWith(`${DOC_PATH}/`) && !visited.has(path)) {
    visited.add(path);
    const link = files.get(path);
    if (link?.type !== "symlink") return files.get(`${path}/copyright`)?.data;
    path = link.link.startsWith("/") ? link.link.slice(1) : posix.normalize(posix.join(posix.dirname(path), link.link));
  }
  return undefined;
}

const SPDX_TERM = "[A-Za-z0-9][A-Za-z0-9.+-]*";
const SPDX_COMPOSITE = `${SPDX_TERM}(?: WITH ${SPDX_TERM})?(?: (?:AND|OR) ${SPDX_TERM}(?: WITH ${SPDX_TERM})?)*`;
const SPDX_EXPRESSION = new RegExp(`^(?:${SPDX_COMPOSITE}|\\(${SPDX_COMPOSITE}\\))$`);
const npmKey = (pkg: { name: string; version: string }) => `${pkg.name}@${pkg.version}`;

function npmManifest(bytes: Buffer, path: string): { name: string; version: string; license?: string } {
  const pkg = JSON.parse(bytes.toString("utf8")) as { name?: unknown; version?: unknown; license?: unknown };
  if (typeof pkg.name !== "string" || typeof pkg.version !== "string")
    throw new SbomError(`${path}: no name or version`);
  return { name: pkg.name, version: pkg.version, ...(typeof pkg.license === "string" ? { license: pkg.license } : {}) };
}

function bundledPackages(notice: Buffer): { name: string; version: string; license: string }[] {
  const text = notice.toString("utf8").trim();
  if (text === "This function bundles no third-party code.") return [];
  return text.split("\n\n----\n\n").map((block) => {
    const header = block.split("\n", 1)[0] ?? "";
    const match = /^(@?[^\s]+)@([^\s]+) \((.+)\)$/.exec(header);
    if (match?.[1] === undefined || match[2] === undefined || match[3] === undefined)
      throw new SbomError("invalid bundled package notice");
    return { name: match[1], version: match[2], license: match[3] };
  });
}

function integrityHex(integrity: string | undefined): { algorithm: string; checksumValue: string }[] {
  const m =
    integrity === undefined ? null : /^sha(512|384|256|1)-([A-Za-z0-9+/=]+)$/.exec(integrity.split(" ")[0] ?? "");
  if (m === null) return [];
  return [{ algorithm: `SHA${m[1]}`, checksumValue: Buffer.from(m[2] as string, "base64").toString("hex") }];
}

function npmPurl(name: string, version: string): string {
  return `pkg:npm/${name.startsWith("@") ? `%40${name.slice(1)}` : name}@${version}`;
}

const id = (kind: string, key: string) => `SPDXRef-${kind}-${hex("sha256", Buffer.from(key)).slice(0, 16)}`;

/** The SPDX 2.3 document, as the exact bytes the release carries. */
export function sbom(i: SbomInput): Buffer {
  if (!Number.isSafeInteger(i.sourceDateEpoch) || i.sourceDateEpoch < 1) throw new SbomError("SOURCE_DATE_EPOCH");
  if (i.lockfiles.length === 0 || i.runtimeImages.length === 0)
    throw new SbomError("lockfiles and runtime images required");
  const packages: Record<string, unknown>[] = [];
  const licensing = new Map<string, { licenseId: string; extractedText: string }>();
  const extracted = (name: string, text: Buffer | undefined, subject = name): string => {
    const content = text?.toString("utf8").trim();
    if (!content) throw new SbomError(`${subject}: shipped licence text missing`);
    const licenseId = `LicenseRef-${name}-${hex("sha256", Buffer.from(content)).slice(0, 16)}`;
    licensing.set(licenseId, { licenseId, extractedText: content });
    return licenseId;
  };
  const pkg = (kind: string, key: string, name: string, licenseDeclared: string, details: Record<string, unknown>) => {
    packages.push({
      SPDXID: id(kind, key),
      name,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseDeclared,
      licenseConcluded: "NOASSERTION",
      copyrightText: "NOASSERTION",
      ...details,
    });
  };

  pkg("product", i.release, "Warden", extracted("Warden", i.productLicense), { versionInfo: i.release });
  const locked = new Map(noticePackages(i.lockfiles).map((notice) => [npmKey(notice), notice]));
  const npm = new Map<string, { name: string; version: string; licence: string; locations: Set<string> }>();
  const recordNpm = (item: { name: string; version: string; license?: string }, location: string) => {
    const key = npmKey(item);
    const pin = locked.get(key);
    if (pin === undefined) throw new SbomError(`${location}: ${key} has no release package notice`);
    const licence = item.license ?? pin.licence;
    if (
      licence === undefined ||
      !SPDX_EXPRESSION.test(licence) ||
      licence === "UNLICENSED" ||
      licence === "NOASSERTION" ||
      licence === "NONE"
    )
      throw new SbomError(`${location}: ${key} has no declared SPDX licence`);
    const previous = npm.get(key);
    if (previous !== undefined && previous.licence !== licence)
      throw new SbomError(`${location}: ${key} has conflicting licences`);
    if (pin.licence !== licence) throw new SbomError(`${location}: ${key} differs from its notice`);
    if (previous === undefined)
      npm.set(key, { name: item.name, version: item.version, licence, locations: new Set([location]) });
    else previous.locations.add(location);
  };

  const psl = new Map<string, { licence: string; locations: string[] }>();
  const recordPsl = (data: Buffer, location: string) => {
    const digest = hex("sha256", data);
    const prior = psl.get(digest);
    if (prior !== undefined) {
      prior.locations.push(location);
      return;
    }
    const header = data.subarray(0, 1024).toString("utf8");
    const terms = /https:\/\/mozilla\.org\/(MPL)\/(2\.0)\//.exec(header);
    if (terms === null) throw new SbomError(`${location}: the suffix list's licence header is unreadable`);
    psl.set(digest, { licence: `${terms[1]}-${terms[2]}`, locations: [location] });
  };
  for (const { platform, tar } of i.runtimeImages) {
    const files = imageInventory(tar);
    const os = packagesFromStatus(files);
    if (os.length === 0) throw new SbomError(`${platform}: the runtime image records no operating-system package`);
    for (const { name, version, arch } of os) {
      pkg("deb", `${platform} ${name}@${version}@${arch}`, name, extracted("Debian", copyright(files, name), name), {
        versionInfo: version,
        externalRefs: [
          {
            referenceCategory: "PACKAGE-MANAGER",
            referenceType: "purl",
            referenceLocator: `pkg:deb/debian/${encodeURIComponent(name)}@${encodeURIComponent(version)}?arch=${encodeURIComponent(arch)}`,
          },
        ],
        comment: `runtime image ${platform}`,
      });
    }
    const nodeLicense = files.get("nodejs/LICENSE");
    if (nodeLicense !== undefined)
      pkg("runtime", platform, "Node.js", extracted("Node", nodeLicense.data), {
        comment: `runtime image ${platform}`,
      });
    for (const [path, entry] of files) {
      if (entry.type !== "file") continue;
      if (NPM_MANIFEST.test(path)) recordNpm(npmManifest(entry.data, path), `${platform}: ${posix.dirname(path)}`);
      if (path.endsWith(`/${PSL_FILE}`)) recordPsl(entry.data, `${platform}: ${path}`);
    }
  }
  for (const { zip, files } of i.lambdas ?? []) {
    const notices = files.find((file) => file.name === NOTICES_FILE);
    if (notices !== undefined) for (const item of bundledPackages(notices.data)) recordNpm(item, zip);
    for (const { name, data } of files) {
      if (posix.basename(name) === PSL_FILE) recordPsl(data, `${zip}/${name}`);
    }
  }
  for (const [key, { name, version, licence, locations }] of npm) {
    const notice = locked.get(key);
    pkg("npm", key, name, licence, {
      versionInfo: version,
      downloadLocation: notice?.source ?? "NOASSERTION",
      checksums: integrityHex(notice?.integrity),
      externalRefs: [
        { referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: npmPurl(name, version) },
      ],
      comment: [...locations].sort().join(", "),
    });
  }
  for (const [digest, { licence, locations }] of psl) {
    pkg("data", digest, PSL_FILE, licence, {
      checksums: [{ algorithm: "SHA256", checksumValue: digest }],
      comment: locations.sort().join(", "),
    });
  }
  const files = (i.lambdas ?? []).flatMap((z) =>
    z.files.map((f) => ({
      SPDXID: id("file", `${z.zip}/${f.name}`),
      fileName: `./${z.zip}/${f.name}`,
      checksums: [
        { algorithm: "SHA1", checksumValue: hex("sha1", f.data) },
        { algorithm: "SHA256", checksumValue: hex("sha256", f.data) },
      ],
    })),
  );
  const bySpdxId = (a: Record<string, unknown>, b: Record<string, unknown>) =>
    (a.SPDXID as string) < (b.SPDXID as string) ? -1 : 1;
  packages.sort(bySpdxId);
  const ids = [...packages, ...files].map((p) => p.SPDXID as string);
  if (new Set(ids).size !== ids.length) throw new SbomError("two elements share one SPDX id");
  files.sort(bySpdxId);
  const hasExtractedLicensingInfos = [...licensing.values()].sort((a, b) => (a.licenseId < b.licenseId ? -1 : 1));
  const body = { packages, files, hasExtractedLicensingInfos };
  const doc = {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: `wardensec-${i.release}`,
    documentNamespace: `https://wardensec.ai/spdx/${i.release}/${hex("sha256", Buffer.from(JSON.stringify(body)))}`,
    creationInfo: {
      created: new Date(i.sourceDateEpoch * 1000).toISOString().replace(".000Z", "Z"),
      creators: ["Organization: Agent Labs Inc.", "Tool: wardensec-sbom"],
    },
    ...body,
    relationships: packages.map((p) => ({
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES",
      relatedSpdxElement: p.SPDXID,
    })),
  };
  return Buffer.from(`${JSON.stringify(doc, null, 1)}\n`, "utf8");
}
