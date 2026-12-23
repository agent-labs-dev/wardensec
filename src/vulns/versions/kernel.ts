// Distro kernel identities.

import { type Comparison, compareDigits, isDigitCode, isLowerCode, type Ordering, withinCaps } from "./common.js";
import { type DpkgVersion, dpkg, verrevcmp } from "./dpkg.js";
import { type RpmVersion, rpm } from "./rpm.js";

export const KERNEL_DISTROS = ["ubuntu", "debian", "amzn", "rhel", "bottlerocket"] as const;
export type KernelDistro = (typeof KERNEL_DISTROS)[number];

export type KernelVersion =
  | {
      readonly distro: "ubuntu";
      readonly flavour: string;
      readonly series: string;
      readonly abi: string;
      readonly upload?: string;
    }
  | {
      readonly distro: "debian";
      readonly form: "abi";
      readonly flavour: string;
      readonly series: string;
      readonly abi: string;
    }
  | { readonly distro: "debian"; readonly form: "package"; readonly source: string; readonly version: DpkgVersion }
  | { readonly distro: "amzn" | "rhel"; readonly series: string; readonly marker: string; readonly evr: RpmVersion }
  | { readonly distro: "bottlerocket"; readonly series: string; readonly version: string };

function allDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) if (!isDigitCode(s.charCodeAt(i))) return false;
  return true;
}

// "5.15.0" with exactly `n` numeric parts.
function dotted(s: string, n: number): string[] | null {
  const parts = s.split(".");
  if (parts.length !== n || !parts.every(allDigits)) return null;
  return parts;
}

// A flavour or source token: lower-case letters, digits and "-", starting with a letter or digit.
function isFlavour(s: string): boolean {
  if (s.length === 0 || s.length > 48 || s.charCodeAt(0) === 0x2d || s.charCodeAt(s.length - 1) === 0x2d) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!(isLowerCode(c) || isDigitCode(c) || c === 0x2d)) return false;
  }
  return true;
}

// A package name: a flavour token that may also carry "." ("linux-aws-5.15", "kernel-6.1").
function isPackageName(s: string): boolean {
  let plain = "";
  for (let i = 0; i < s.length; i++) plain += s.charCodeAt(i) === 0x2e ? "0" : s[i];
  return isFlavour(plain);
}

// Ubuntu's upload part ("72", "72~20.04.1"): digits first, then dpkg revision characters.
function isUpload(s: string): boolean {
  return s.length > 0 && isDigitCode(s.charCodeAt(0)) && dpkg.parse(`0-${s}`) !== null;
}

function ubuntuVersion(flavour: string, version: string, allowNoUpload: boolean): KernelVersion | null {
  const dash = version.indexOf("-");
  if (dash === -1) return null;
  const series = version.slice(0, dash);
  if (dotted(series, 3) === null) return null;
  const rest = version.slice(dash + 1);
  const dot = rest.indexOf(".");
  const abi = dot === -1 ? rest : rest.slice(0, dot);
  if (!allDigits(abi)) return null;
  if (dot === -1) return allowNoUpload ? { distro: "ubuntu", flavour, series, abi } : null;
  const upload = rest.slice(dot + 1);
  return isUpload(upload) ? { distro: "ubuntu", flavour, series, abi, upload } : null;
}

function stripArch(s: string): string {
  for (const arch of [".x86_64", ".aarch64"]) if (s.endsWith(arch)) return s.slice(0, -arch.length);
  return s;
}

// The release marker of an Amazon Linux ("amzn2", "amzn2023") or RHEL-family ("el9" from "el9_3") release.
function markerOf(distro: "amzn" | "rhel", release: string): string | null {
  for (const seg of release.split(".")) {
    if (distro === "amzn" && seg.startsWith("amzn") && allDigits(seg.slice(4))) return seg;
    if (distro === "rhel" && seg.startsWith("el")) {
      let e = 2;
      while (e < seg.length && isDigitCode(seg.charCodeAt(e))) e++;
      if (e > 2 && (e === seg.length || seg.charCodeAt(e) === 0x5f)) return seg.slice(0, e);
    }
  }
  return null;
}

function rpmKernel(distro: "amzn" | "rhel", text: string): KernelVersion | null {
  const evr = rpm.parse(stripArch(text));
  if (evr === null || evr.release === "") return null;
  const parts = evr.version.split(".");
  if (parts.length < 2 || !allDigits(parts[0] as string) || !allDigits(parts[1] as string)) return null;
  const marker = markerOf(distro, evr.release);
  if (marker === null) return null;
  return { distro, series: `${parts[0]}.${parts[1]}`, marker, evr };
}

function bottlerocket(version: string, series?: string): KernelVersion | null {
  const parts = dotted(version, 3);
  if (parts === null) return null;
  const s = `${parts[0]}.${parts[1]}`;
  if (series !== undefined && series !== s) return null;
  return { distro: "bottlerocket", series: s, version };
}

function debianAbi(flavour: string, version: string): KernelVersion | null {
  const dash = version.indexOf("-");
  if (dash === -1) return null;
  const series = version.slice(0, dash);
  const abi = version.slice(dash + 1);
  if (dotted(series, 3) === null || !allDigits(abi) || !isFlavour(flavour)) return null;
  return { distro: "debian", form: "abi", flavour, series, abi };
}

// The kernel release a node or instance reports (uname -r, the kubelet's kernelVersion).
export function kernelFromUname(distro: KernelDistro, release: string): KernelVersion | null {
  if (!withinCaps(release)) return null;
  switch (distro) {
    case "ubuntu":
    case "debian": {
      // X.Y.Z-ABI-flavour
      const d1 = release.indexOf("-");
      const d2 = d1 === -1 ? -1 : release.indexOf("-", d1 + 1);
      if (d2 === -1) return null;
      const flavour = release.slice(d2 + 1);
      if (!isFlavour(flavour)) return null;
      const version = release.slice(0, d2);
      return distro === "ubuntu" ? ubuntuVersion(flavour, version, true) : debianAbi(flavour, version);
    }
    case "amzn":
    case "rhel":
      return rpmKernel(distro, release);
    case "bottlerocket":
      return bottlerocket(release);
  }
}

// A kernel package version as a distro's advisory names it: Ubuntu's linux-<flavour>[-X.Y] source with ABI.upload,
// Debian's linux source with a dpkg version, Amazon Linux's and RHEL's kernel EVR, Bottlerocket's kernel-X.Y.
export function kernelFromPackage(distro: KernelDistro, name: string, version: string): KernelVersion | null {
  if (!withinCaps(version) || !isPackageName(name)) return null;
  switch (distro) {
    case "ubuntu": {
      if (name !== "linux" && !name.startsWith("linux-")) return null;
      let flavour = name === "linux" ? "generic" : name.slice(6);
      // linux-aws-5.15: the series suffix names a backport of the same flavour.
      const last = flavour.lastIndexOf("-");
      if (last !== -1 && dotted(flavour.slice(last + 1), 2) !== null) flavour = flavour.slice(0, last);
      if (!isFlavour(flavour)) return null;
      return ubuntuVersion(flavour, version, false);
    }
    case "debian": {
      if (name !== "linux" && !name.startsWith("linux-")) return null;
      const v = dpkg.parse(version);
      return v === null ? null : { distro: "debian", form: "package", source: name, version: v };
    }
    case "amzn":
    case "rhel":
      return name === "kernel" ? rpmKernel(distro, version) : null;
    case "bottlerocket":
      return name.startsWith("kernel-") ? bottlerocket(version, name.slice(7)) : null;
  }
}

// The canonical identity, the only printed form: "kernel:ubuntu/linux-aws 5.15.0-1066.72".
export function printKernel(k: KernelVersion): string {
  switch (k.distro) {
    case "ubuntu": {
      const name = k.flavour === "generic" ? "linux" : `linux-${k.flavour}`;
      return `kernel:ubuntu/${name} ${k.series}-${k.abi}${k.upload === undefined ? "" : `.${k.upload}`}`;
    }
    case "debian":
      return k.form === "abi"
        ? `kernel:debian/abi-${k.flavour} ${k.series}-${k.abi}`
        : `kernel:debian/${k.source} ${dpkg.print(k.version)}`;
    case "amzn":
    case "rhel":
      return `kernel:${k.distro}/kernel ${rpm.print(k.evr)}`;
    case "bottlerocket":
      return `kernel:bottlerocket/kernel-${k.series} ${k.version}`;
  }
}

export function parseKernelIdentity(s: string): KernelVersion | null {
  if (!withinCaps(s) || !s.startsWith("kernel:")) return null;
  const slash = s.indexOf("/");
  const space = s.indexOf(" ");
  if (slash === -1 || space === -1 || space < slash || s.indexOf(" ", space + 1) !== -1) return null;
  const distro = KERNEL_DISTROS.find((d) => d === s.slice(7, slash));
  if (distro === undefined) return null;
  const name = s.slice(slash + 1, space);
  const version = s.slice(space + 1);
  if (distro === "ubuntu") {
    if (name !== "linux" && !name.startsWith("linux-")) return null;
    return ubuntuVersion(name === "linux" ? "generic" : name.slice(6), version, true);
  }
  if (distro === "debian" && name.startsWith("abi-")) return debianAbi(name.slice(4), version);
  return kernelFromPackage(distro, name, version);
}

export function compareKernel(a: KernelVersion, b: KernelVersion): Comparison {
  if (a.distro === "ubuntu" && b.distro === "ubuntu") {
    if (a.flavour !== b.flavour || a.series !== b.series) return "unknown";
    const abi = compareDigits(a.abi, b.abi);
    if (abi !== 0) return abi;
    if (a.upload === undefined && b.upload === undefined) return 0;
    if (a.upload === undefined || b.upload === undefined) return "unknown";
    return verrevcmp(a.upload, b.upload);
  }
  if (a.distro === "debian" && b.distro === "debian") {
    if (a.form === "abi" && b.form === "abi") {
      return a.flavour === b.flavour && a.series === b.series ? compareDigits(a.abi, b.abi) : "unknown";
    }
    if (a.form === "package" && b.form === "package") {
      return a.source === b.source ? dpkg.compareParsed(a.version, b.version) : "unknown";
    }
    return "unknown";
  }
  if ((a.distro === "amzn" || a.distro === "rhel") && (b.distro === "amzn" || b.distro === "rhel")) {
    if (a.distro !== b.distro || a.marker !== b.marker || a.series !== b.series) return "unknown";
    return rpm.compareParsed(a.evr, b.evr);
  }
  if (a.distro === "bottlerocket" && b.distro === "bottlerocket") {
    if (a.series !== b.series) return "unknown";
    const x = a.version.split(".");
    const y = b.version.split(".");
    for (let i = 0; i < 3; i++) {
      const c: Ordering = compareDigits(x[i] as string, y[i] as string);
      if (c !== 0) return c;
    }
    return 0;
  }
  return "unknown";
}
