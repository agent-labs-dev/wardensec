import { type PlatformRaw, platformRaw } from "../../vulns/inventory.js";
import { type KernelDistro, type KernelVersion, kernelFromUname, printKernel } from "../../vulns/versions/kernel.js";

// A node's distro kernel identity from what the kubelet wrote.

// The leading words of osImage a distro writes, then the release token that follows them.
interface OsEntry {
  readonly words: readonly string[];
  readonly distro: KernelDistro;
  // The family member inside a distro with several downstream names (RHEL, Rocky, Alma, CentOS, Oracle).
  readonly member: string;
  // How many dot-separated segments of the release token form the release ("22.04.4" -> "22.04" is 2).
  readonly segments: 1 | 2;
  // The releases accepted; anything else leaves the release unknown (the distro is still known).
  readonly releases: readonly string[];
}

const UBUNTU_RELEASES = ["18.04", "20.04", "22.04", "24.04", "26.04"] as const;
const RHEL_MAJORS = ["7", "8", "9", "10"] as const;

const OS_TABLE: readonly OsEntry[] = [
  { words: ["Ubuntu"], distro: "ubuntu", member: "ubuntu", segments: 2, releases: UBUNTU_RELEASES },
  { words: ["Amazon", "Linux"], distro: "amzn", member: "amzn", segments: 1, releases: ["2", "2023"] },
  {
    words: ["Debian", "GNU/Linux"],
    distro: "debian",
    member: "debian",
    segments: 1,
    releases: ["10", "11", "12", "13"],
  },
  { words: ["Bottlerocket", "OS"], distro: "bottlerocket", member: "bottlerocket", segments: 2, releases: [] },
  { words: ["Red", "Hat", "Enterprise", "Linux"], distro: "rhel", member: "rhel", segments: 1, releases: RHEL_MAJORS },
  { words: ["Rocky", "Linux"], distro: "rhel", member: "rocky", segments: 1, releases: RHEL_MAJORS },
  { words: ["AlmaLinux"], distro: "rhel", member: "alma", segments: 1, releases: RHEL_MAJORS },
  { words: ["CentOS", "Stream"], distro: "rhel", member: "centos", segments: 1, releases: RHEL_MAJORS },
  { words: ["CentOS", "Linux"], distro: "rhel", member: "centos", segments: 1, releases: RHEL_MAJORS },
  { words: ["Oracle", "Linux", "Server"], distro: "rhel", member: "oracle", segments: 1, releases: RHEL_MAJORS },
];

// Bottlerocket names its variant in parentheses: "(aws-k8s-1.31)", "(aws-k8s-1.31-nvidia)".
const BOTTLEROCKET_VARIANTS: ReadonlySet<string> = new Set(
  Array.from({ length: 30 }, (_, i) => 20 + i).flatMap((minor) => [`aws-k8s-1.${minor}`, `aws-k8s-1.${minor}-nvidia`]),
);

// The flavours a kernel release may end in, per distro. A flavour outside the list yields no kernel identity.
const UBUNTU_FLAVOURS: ReadonlySet<string> = new Set([
  "aws",
  "generic",
  "azure",
  "gcp",
  "gke",
  "kvm",
  "lowlatency",
  "oracle",
  "ibm",
  "raspi",
  "realtime",
  "nvidia",
]);
const DEBIAN_FLAVOURS: ReadonlySet<string> = new Set([
  "amd64",
  "arm64",
  "cloud-amd64",
  "cloud-arm64",
  "rt-amd64",
  "rt-arm64",
]);
// Bottlerocket's kernel series that EKS variants ship; the series otherwise comes from node text.
const BOTTLEROCKET_SERIES: ReadonlySet<string> = new Set(["5.4", "5.10", "5.15", "6.1", "6.12"]);

export interface NodeOs {
  // null: the osImage is not in the table ("other") or was not reported.
  readonly distro: KernelDistro | null;
  readonly member: string | null;
  // The release, only from the table's accepted list; null when absent or outside it.
  readonly release: string | null;
  readonly variant: string | null;
}

const UNKNOWN_OS: NodeOs = { distro: null, member: null, release: null, variant: null };

function startsWithWords(tokens: readonly string[], words: readonly string[]): boolean {
  if (tokens.length < words.length) return false;
  for (let i = 0; i < words.length; i++) if (tokens[i] !== words[i]) return false;
  return true;
}

function releaseOf(token: string | undefined, entry: OsEntry): string | null {
  if (token === undefined) return null;
  const segs = token.split(".");
  const release = segs.slice(0, entry.segments).join(".");
  return entry.releases.includes(release) ? release : null;
}

// osImage is split on single spaces and compared word by word with the table; nothing is searched for inside it.
export function nodeOsOf(osImage: string | undefined): NodeOs {
  if (osImage === undefined || osImage.length === 0 || osImage.length > 200) return UNKNOWN_OS;
  const tokens = osImage.split(" ");
  const entry = OS_TABLE.find((e) => startsWithWords(tokens, e.words));
  if (entry === undefined) return UNKNOWN_OS;
  const release = releaseOf(tokens[entry.words.length], entry);
  // Bottlerocket's version is the release token ("1.40.0"), checked only for the series join; its variant follows.
  const variantToken = entry.distro === "bottlerocket" ? tokens[entry.words.length + 1] : undefined;
  const inner =
    variantToken?.startsWith("(") === true && variantToken.endsWith(")") ? variantToken.slice(1, -1) : undefined;
  const variant = inner !== undefined && BOTTLEROCKET_VARIANTS.has(inner) ? inner : null;
  return { distro: entry.distro, member: entry.member, release, variant };
}

export interface NodeKernel {
  readonly kernel: KernelVersion;
  // "ubuntu/linux-aws": the distro and source package, built only from table strings and the parsed kernel.
  readonly name: string;
  // "5.15.0-1066": the version part of the printed identity. It carries node text and is only ever an untrusted value
  // (platformRaw's version_reported), never a label.
  readonly version: string;
  readonly flavour: string | null;
}

function flavourAllowed(distro: KernelDistro, flavour: string): boolean {
  if (distro === "ubuntu") return UBUNTU_FLAVOURS.has(flavour);
  if (distro === "debian") return DEBIAN_FLAVOURS.has(flavour);
  return true;
}

// The marker an Amazon Linux release implies; the uname's marker must agree or the identity is refused (an "amzn2023"
// kernel on an "Amazon Linux 2" osImage is two reports that do not fit one node).
const AMZN_MARKERS: Readonly<Record<string, string>> = { "2": "amzn2", "2023": "amzn2023" };

export function nodeKernelOf(os: NodeOs, kernelVersion: string | undefined): NodeKernel | null {
  if (os.distro === null || kernelVersion === undefined) return null;
  const kernel = kernelFromUname(os.distro, kernelVersion);
  if (kernel === null) return null;
  let flavour: string | null = null;
  switch (kernel.distro) {
    case "ubuntu":
    case "debian":
      if (kernel.distro === "debian" && kernel.form !== "abi") return null;
      flavour = (kernel as { flavour: string }).flavour;
      if (!flavourAllowed(kernel.distro, flavour)) return null;
      break;
    case "amzn":
      if (os.release !== null && AMZN_MARKERS[os.release] !== kernel.marker) return null;
      if (!Object.values(AMZN_MARKERS).includes(kernel.marker)) return null;
      break;
    case "rhel": {
      // el7..el10 only, and consistent with the osImage's major release when it gave one.
      const major = kernel.marker.slice(2);
      if (!(RHEL_MAJORS as readonly string[]).includes(major)) return null;
      if (os.release !== null && os.release !== major) return null;
      break;
    }
    case "bottlerocket":
      if (!BOTTLEROCKET_SERIES.has(kernel.series)) return null;
      break;
  }
  const printed = printKernel(kernel);
  const space = printed.indexOf(" ");
  return { kernel, name: printed.slice(7, space), version: printed.slice(space + 1), flavour };
}

// The sw.platform rows a node's status yields, through the inventory builder: the distro kernel (version "reported by
// the node", so a handle) and the OS release for lifecycle (a table string, still reported by the node).
export function nodePlatforms(resource: string, info: { osImage?: string; kernelVersion?: string }): PlatformRaw[] {
  const os = nodeOsOf(info.osImage);
  const rows: PlatformRaw[] = [];
  const kernel = nodeKernelOf(os, info.kernelVersion);
  if (kernel !== null) {
    const row = platformRaw({
      resource,
      identity_class: "distro_kernel",
      name: kernel.name,
      version: kernel.version,
      reported_by: "node",
    });
    if (row !== null) rows.push(row);
  }
  if (os.member !== null && os.release !== null) {
    const row = platformRaw({
      resource,
      identity_class: "os",
      name: os.member,
      version: os.release,
      reported_by: "node",
    });
    if (row !== null) rows.push(row);
  }
  return rows;
}
