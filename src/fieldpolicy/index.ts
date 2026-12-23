// Field policy (stage 3): detectors, keyed hashes and the policy that turns content-bearing values into {field,
// detector, hmac}. Values enter here and never leave.
export {
  BAIT_MAX_NODES,
  BAIT_SCAN_CHARS,
  BENIGN_DETECTOR_IDS,
  baitPaths,
  CREDENTIAL_DETECTOR_IDS,
  DETECTORS,
  type Detection,
  type Detector,
  type DetectorKind,
  type DetectorPack,
  detect,
  detectorById,
  detectorsFor,
  isInstructionBait,
  type ScanContext,
  TEXT_DETECTOR_IDS,
} from "./detectors.js";
export { type KeyedHashPair, Keyring, keyedHash, keyringFromSecrets, MIN_KEY_BYTES } from "./hmac.js";
export { CORE_DETECTORS, HIGH_ENTROPY_BITS, HIGH_ENTROPY_MIN_LEN, shannonEntropy } from "./packs/core.js";
export { BIP39_MIN_WORDS, CRYPTO_DETECTORS } from "./packs/crypto.js";
export {
  type ConfigMapReduction,
  type ConfigMapValuesMode,
  FieldPolicy,
  FieldPolicyError,
  type FieldPolicyOptions,
  MAX_SCAN_CHARS,
  type ScanInput,
} from "./policy.js";

export const AREA_INDEX = {
  area: "Handling of credential-shaped values: detectors and keyed hashes, never stored.",
  short: "Credential-shaped value handling",
  site: { label: "security model", path: "security-model" },
} as const;
