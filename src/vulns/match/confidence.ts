// Confidence.

export const CONFIDENCES = ["confirmed", "likely", "unconfirmed", "name_only"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const BASES = [
  // A distro package matched against its own distro's advisory.
  "distro_advisory",
  // A distro kernel matched against that distro's kernel advisory.
  "distro_kernel_advisory",
  // A language package nothing ties to a distro, matched against its ecosystem's advisory.
  "ecosystem_advisory",
  // A binary no distro package owns, outside every distro path, matched by CPE.
  "cpe_unowned",
  // An AWS API version inside an AWS-engine range.
  "aws_engine_advisory",
  // An upstream range on an engine AWS runs as the upstream project ships it.
  "engine_upstream",
  // A Kubernetes component that is not a vendor build, or the vendor's own advisory for its build.
  "k8s_advisory",
  // A curated official image's tag inside the product's range, nothing better known for the digest.
  "declared_image",
  // Upstream-only on a component or binary a distro package owns, before the distro publishes.
  "owned_upstream_only",
  // Upstream-only on an unowned component or binary under a distro path.
  "distro_path_upstream_only",
  // Upstream-only on a distro kernel.
  "kernel_upstream_only",
  // Upstream-only on an engine or component AWS builds itself.
  "aws_built_upstream",
  // Malicious-package artefact evidence: the component's hash, the public registry, or a squatter's version.
  "malicious_artefact_hash",
  "malicious_registry",
  "malicious_squat_version",
  // A malicious-package name and version with no artefact evidence.
  "malicious_name_only",
] as const;
export type Basis = (typeof BASES)[number];

export const CONFIDENCE_OF: Readonly<Record<Basis, Confidence>> = {
  distro_advisory: "confirmed",
  distro_kernel_advisory: "confirmed",
  ecosystem_advisory: "confirmed",
  cpe_unowned: "confirmed",
  aws_engine_advisory: "confirmed",
  engine_upstream: "confirmed",
  k8s_advisory: "confirmed",
  declared_image: "likely",
  owned_upstream_only: "unconfirmed",
  distro_path_upstream_only: "unconfirmed",
  kernel_upstream_only: "unconfirmed",
  aws_built_upstream: "unconfirmed",
  malicious_artefact_hash: "confirmed",
  malicious_registry: "confirmed",
  malicious_squat_version: "confirmed",
  malicious_name_only: "name_only",
};

/** Bases on a distro kernel: keeps these at most Plan in every case. */
export const KERNEL_BASES: ReadonlySet<Basis> = new Set<Basis>(["distro_kernel_advisory", "kernel_upstream_only"]);
/** Bases of a malicious-package record (V-046 / V-047). */
export const MALICIOUS_BASES: ReadonlySet<Basis> = new Set<Basis>([
  "malicious_artefact_hash",
  "malicious_registry",
  "malicious_squat_version",
  "malicious_name_only",
]);

// What the distro, the range or the version says. `not_affected` and `will_not_fix` are the distro's word, shown as
// such and never as something to patch; `could_not_tell` carries one of the closed reasons.
export const MATCH_STATUSES = ["affected", "not_affected", "will_not_fix", "could_not_tell"] as const;
export type MatchStatus = (typeof MATCH_STATUSES)[number];
export const UNKNOWN_REASONS = ["version_not_understood", "version_too_coarse"] as const;
export type UnknownReason = (typeof UNKNOWN_REASONS)[number];

// What kind of thing the identity is: reads it for fix units and power (a node component, a kernel).
export const TARGETS = ["package", "binary", "kernel", "engine", "k8s", "image"] as const;
export type Target = (typeof TARGETS)[number];
